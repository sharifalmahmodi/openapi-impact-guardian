"""Real consumer usage: logs in, blast radius out, secrets never out.

A breaking change on an endpoint nobody calls is a footnote; the same
change on the endpoint carrying 40% of traffic from 300 clients is an
incident. This module joins diff findings with actual usage so a release
decision can be made on evidence instead of severity counts alone.

Privacy is structural, not a filter applied later:

* URLs are reduced to the matched OpenAPI **template** immediately; raw
  paths, query strings and their values are never stored.
* Client identifiers (API keys, client ids, IPs) are stored only as
  truncated SHA-256 hashes.
* Headers, bodies and cookies in HAR files are never read.

Supported inputs: JSONL, CSV, HAR 1.2, and Apache/Nginx common or
combined access logs. Format is detected from the extension, with content
sniffing as a fallback.
"""

from __future__ import annotations

import csv
import hashlib
import io
import json
import math
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Optional
from urllib.parse import urlsplit

from .models import BREAKING, RISKY, EndpointUsage, Finding

_SEVERITY_WEIGHT = {BREAKING: 100.0, RISKY: 35.0, "safe": 5.0, "info": 1.0}
_LOG_RE = re.compile(
    r'^(?P<client>\S+) \S+ \S+ \[(?P<time>[^\]]+)\] '
    r'"(?P<method>[A-Z]+) (?P<target>\S+)[^"]*" (?P<status>\d{3})')
_METHOD_FIELDS = ("method", "http_method", "verb")
_PATH_FIELDS = ("path", "url", "uri", "endpoint", "request_uri")
_CLIENT_FIELDS = ("client", "client_id", "api_key", "consumer", "ip",
                  "remote_addr", "user", "user_id", "tenant")
_TIME_FIELDS = ("timestamp", "time", "ts", "datetime", "date", "@timestamp")
_STATUS_FIELDS = ("status", "status_code", "code", "response_status")


class UsageError(ValueError):
    pass


def hash_client(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()[:12]


def _pick(row: dict[str, Any], fields: tuple[str, ...]) -> Optional[Any]:
    lowered = {str(k).lower(): v for k, v in row.items()}
    for field in fields:
        if lowered.get(field) not in (None, ""):
            return lowered[field]
    return None


def _clean_path(raw: str) -> str:
    """Path component only — scheme, host, query and fragment dropped here."""
    text = str(raw).strip()
    if "://" in text:
        text = urlsplit(text).path
    else:
        text = text.split("?", 1)[0].split("#", 1)[0]
    if not text.startswith("/"):
        text = "/" + text
    return text.rstrip("/") or "/"


class TemplateMatcher:
    """Maps concrete paths to OpenAPI templates, most specific first."""

    def __init__(self, templates: Iterable[str]):
        self._compiled: list[tuple[int, str, re.Pattern]] = []
        for template in templates:
            parts, static = [], 0
            for segment in template.strip("/").split("/") if template != "/" else []:
                if segment.startswith("{") and segment.endswith("}"):
                    parts.append(r"[^/]+")
                else:
                    parts.append(re.escape(segment))
                    static += 1
            pattern = re.compile("^/" + "/".join(parts) + "$") if parts \
                else re.compile(r"^/$")
            self._compiled.append((static, template, pattern))
        # /users/me must win over /users/{id}
        self._compiled.sort(key=lambda item: (-item[0], item[1]))

    def match(self, concrete: str) -> Optional[str]:
        for _, template, pattern in self._compiled:
            if pattern.match(concrete):
                return template
        return None


def _records_from_rows(rows: Iterable[dict[str, Any]]):
    for row in rows:
        if not isinstance(row, dict):
            continue
        method, target = _pick(row, _METHOD_FIELDS), _pick(row, _PATH_FIELDS)
        if not method or not target:
            continue
        yield {
            "method": str(method).lower(),
            "path": _clean_path(str(target)),
            "client": _pick(row, _CLIENT_FIELDS),
            "time": _pick(row, _TIME_FIELDS),
            "status": _pick(row, _STATUS_FIELDS),
            "count": row.get("count") or row.get("calls") or 1,
        }


def parse_usage_text(text: str, suffix: str = "") -> list[dict[str, Any]]:
    suffix = suffix.lower()
    stripped = text.lstrip()
    if suffix == ".har" or (stripped.startswith("{") and '"log"' in text[:200]):
        try:
            har = json.loads(text)
            entries = har["log"]["entries"]
        except (json.JSONDecodeError, KeyError, TypeError) as exc:
            raise UsageError(f"invalid HAR file ({exc})") from exc
        rows = []
        for entry in entries:
            request = entry.get("request") or {}
            rows.append({
                "method": request.get("method"), "url": request.get("url"),
                "timestamp": entry.get("startedDateTime"),
                "status": (entry.get("response") or {}).get("status"),
                "client": entry.get("serverIPAddress") or "har-capture",
            })
        return list(_records_from_rows(rows))
    if suffix == ".csv":
        return list(_records_from_rows(csv.DictReader(io.StringIO(text))))
    if suffix in (".jsonl", ".ndjson") or stripped.startswith("{"):
        rows, bad = [], 0
        for line in text.splitlines():
            if not line.strip():
                continue
            try:
                rows.append(json.loads(line))
            except json.JSONDecodeError:
                bad += 1
        if rows:
            return list(_records_from_rows(rows))
        if bad and suffix in (".jsonl", ".ndjson"):
            raise UsageError("no valid JSON lines in usage file")
    # Apache / Nginx common and combined logs
    records = []
    for line in text.splitlines():
        match = _LOG_RE.match(line)
        if match:
            records.append({
                "method": match.group("method").lower(),
                "path": _clean_path(match.group("target")),
                "client": match.group("client"),
                "time": match.group("time"),
                "status": match.group("status"),
                "count": 1,
            })
    if records:
        return records
    if "," in text.splitlines()[0] if text.splitlines() else False:
        return list(_records_from_rows(csv.DictReader(io.StringIO(text))))
    raise UsageError(
        "could not detect usage format; expected JSONL, CSV, HAR, or an "
        "Apache/Nginx access log")


def load_usage(path: str | Path) -> list[dict[str, Any]]:
    path = Path(path)
    if not path.is_file():
        raise UsageError(f"no such usage file: {path}")
    return parse_usage_text(path.read_text(encoding="utf-8", errors="replace"),
                            path.suffix)


def aggregate(records: list[dict[str, Any]], templates: Iterable[str],
              base_path: str = "") -> tuple[dict[tuple[str, str], EndpointUsage], dict]:
    """Aggregate records onto templates; unmatched traffic is counted, not kept."""
    matcher = TemplateMatcher(templates)
    usage: dict[tuple[str, str], EndpointUsage] = {}
    total = matched = 0
    for record in records:
        try:
            count = max(1, int(record.get("count") or 1))
        except (TypeError, ValueError):
            count = 1
        total += count
        concrete = record["path"]
        if base_path and concrete.startswith(base_path):
            concrete = concrete[len(base_path):] or "/"
        template = matcher.match(concrete)
        if template is None:
            continue
        matched += count
        key = (record["method"], template)
        entry = usage.setdefault(
            key, EndpointUsage(method=record["method"], path=template))
        entry.calls += count
        if record.get("client"):
            entry.clients.add(hash_client(str(record["client"])))
        if record.get("status"):
            status = str(record["status"])
            entry.statuses[status] = entry.statuses.get(status, 0) + count
        moment = _normalize_time(record.get("time"))
        if moment and (entry.last_seen is None or moment > entry.last_seen):
            entry.last_seen = moment
    summary = {"records": len(records), "calls": total, "matched_calls": matched,
               "unmatched_calls": total - matched,
               "endpoints_seen": len(usage)}
    return usage, summary


def _normalize_time(value: Any) -> Optional[str]:
    if value in (None, ""):
        return None
    text = str(value).strip()
    for fmt in (None, "%d/%b/%Y:%H:%M:%S %z", "%Y-%m-%d %H:%M:%S", "%Y-%m-%d"):
        try:
            if fmt is None:
                moment = datetime.fromisoformat(text.replace("Z", "+00:00"))
            else:
                moment = datetime.strptime(text, fmt)
            if moment.tzinfo is None:
                moment = moment.replace(tzinfo=timezone.utc)
            return moment.astimezone(timezone.utc).isoformat()
        except ValueError:
            continue
    return None


def blast_radius(severity: str, calls: int, clients: int,
                 last_seen: Optional[str],
                 now: Optional[datetime] = None) -> dict[str, Any]:
    """Explainable priority score; every component is returned, none hidden.

    score = severity_weight x (1 + log10(calls+1)) x (1 + log10(clients+1)/2)
            x recency_factor

    Log scaling keeps one hot endpoint from drowning everything else while
    still ranking it first; recency decays to 0.5 over 90 days because
    traffic from last quarter is weaker evidence than traffic from today.
    """
    now = now or datetime.now(timezone.utc)
    recency = 1.0
    if last_seen:
        try:
            seen = datetime.fromisoformat(last_seen)
            days = max(0.0, (now - seen).total_seconds() / 86400)
            recency = max(0.5, 1.0 - days / 180.0)
        except ValueError:
            pass
    weight = _SEVERITY_WEIGHT.get(severity, 1.0)
    traffic = 1.0 + math.log10(calls + 1)
    spread = 1.0 + math.log10(clients + 1) / 2.0
    return {
        "score": round(weight * traffic * spread * recency, 1),
        "severity_weight": weight,
        "traffic_factor": round(traffic, 3),
        "client_spread_factor": round(spread, 3),
        "recency_factor": round(recency, 3),
    }


def attach_impact(findings: list[Finding],
                  usage: dict[tuple[str, str], EndpointUsage],
                  now: Optional[datetime] = None) -> None:
    """Join findings to usage. Unused endpoints get an explicit zero, because
    'nobody calls this' is exactly the evidence a release decision needs."""
    by_path: dict[str, list[EndpointUsage]] = {}
    for entry in usage.values():
        by_path.setdefault(entry.path, []).append(entry)
    for finding in findings:
        if not finding.path:
            continue
        if finding.method:
            entries = [usage[(finding.method, finding.path)]] \
                if (finding.method, finding.path) in usage else []
        else:
            entries = by_path.get(finding.path, [])
        calls = sum(e.calls for e in entries)
        clients = set().union(*(e.clients for e in entries)) if entries else set()
        last_seen = max((e.last_seen for e in entries if e.last_seen), default=None)
        finding.impact = {
            "calls": calls,
            "clients": len(clients),
            "last_seen": last_seen,
            "used": calls > 0,
            **blast_radius(finding.severity, calls, len(clients), last_seen, now),
        }
