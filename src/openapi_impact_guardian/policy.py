"""Release policy and time-bounded waivers.

A waiver is a decision with an owner and an expiry date, not a permanent
``ignore`` line. Expired waivers stop suppressing and are reported by name,
so yesterday's accepted risk cannot silently become forever's.
"""

from __future__ import annotations

import fnmatch
import json
from dataclasses import dataclass, field
from datetime import date, datetime, timezone
from pathlib import Path
from typing import Any, Optional

from .models import BREAKING, RISKY, SEVERITY_RANK, Finding


class PolicyError(ValueError):
    pass


@dataclass
class Waiver:
    rule: str
    owner: str
    reason: str
    expires: date
    path: str = "*"                 # glob over the path template
    method: Optional[str] = None

    def matches(self, finding: Finding) -> bool:
        if self.rule not in ("*", finding.rule):
            return False
        if self.method and (finding.method or "") != self.method.lower():
            return False
        return fnmatch.fnmatch(finding.path or "", self.path)

    def to_dict(self) -> dict[str, Any]:
        return {"rule": self.rule, "path": self.path, "method": self.method,
                "owner": self.owner, "reason": self.reason,
                "expires": self.expires.isoformat()}


@dataclass
class Policy:
    fail_on: str = BREAKING
    max_breaking: Optional[int] = None
    max_risky: Optional[int] = None
    # When usage data is present, a breaking change with real callers can
    # be gated harder than one nobody touches.
    fail_on_used_breaking: bool = False
    waivers: list[Waiver] = field(default_factory=list)


def _parse_date(value: Any, context: str) -> date:
    if isinstance(value, date) and not isinstance(value, datetime):
        return value
    try:
        return date.fromisoformat(str(value)[:10])
    except ValueError:
        raise PolicyError(f"{context}: expires must be an ISO date, got {value!r}") from None


def policy_from_dict(data: dict[str, Any]) -> Policy:
    if not isinstance(data, dict):
        raise PolicyError("policy must be an object")
    unknown = sorted(set(data) - {"fail_on", "max_breaking", "max_risky",
                                   "fail_on_used_breaking", "waivers"})
    if unknown:
        raise PolicyError(f"unknown policy key(s): {', '.join(unknown)}")
    for key in ("max_breaking", "max_risky"):
        value = data.get(key)
        if value is not None and (isinstance(value, bool)
                                  or not isinstance(value, int) or value < 0):
            raise PolicyError(f"{key} must be a non-negative integer or null")
    if not isinstance(data.get("fail_on_used_breaking", False), bool):
        raise PolicyError("fail_on_used_breaking must be true or false")
    if data.get("waivers") is not None and not isinstance(data["waivers"], list):
        raise PolicyError("waivers must be a list")
    fail_on = str(data.get("fail_on", BREAKING)).lower()
    if fail_on not in SEVERITY_RANK and fail_on != "never":
        raise PolicyError(f"fail_on must be one of {sorted(SEVERITY_RANK)} or 'never'")
    waivers = []
    for index, raw in enumerate(data.get("waivers") or []):
        if not isinstance(raw, dict):
            raise PolicyError(f"waivers[{index}] must be an object")
        unknown_w = sorted(set(raw) - {"rule", "path", "method", "owner",
                                       "reason", "expires"})
        if unknown_w:
            raise PolicyError(
                f"waivers[{index}] has unknown key(s): {', '.join(unknown_w)}")
        missing = [k for k in ("rule", "owner", "reason", "expires") if not raw.get(k)]
        if missing:
            raise PolicyError(
                f"waivers[{index}] is missing {', '.join(missing)}; a waiver "
                "without an owner, a reason and an expiry is just an ignore")
        waivers.append(Waiver(
            rule=str(raw["rule"]), owner=str(raw["owner"]),
            reason=str(raw["reason"]),
            expires=_parse_date(raw["expires"], f"waivers[{index}]"),
            path=str(raw.get("path", "*")),
            method=str(raw["method"]).lower() if raw.get("method") else None))
    return Policy(
        fail_on=fail_on,
        max_breaking=data.get("max_breaking"),
        max_risky=data.get("max_risky"),
        fail_on_used_breaking=bool(data.get("fail_on_used_breaking", False)),
        waivers=waivers)


def load_policy(path: str | Path) -> Policy:
    path = Path(path)
    if not path.is_file():
        raise PolicyError(f"no such policy file: {path}")
    text = path.read_text(encoding="utf-8")
    if path.suffix.lower() in (".yaml", ".yml"):
        try:
            import yaml
        except ModuleNotFoundError:
            raise PolicyError("YAML policy needs PyYAML (pip install pyyaml)") from None
        data = yaml.safe_load(text)
    else:
        try:
            data = json.loads(text)
        except json.JSONDecodeError as exc:
            raise PolicyError(f"{path}: invalid JSON ({exc})") from exc
    return policy_from_dict(data or {})


def apply_policy(findings: list[Finding], policy: Policy,
                 today: Optional[date] = None) -> dict[str, Any]:
    """Mark waived findings and return an explicit pass/fail verdict."""
    today = today or datetime.now(timezone.utc).date()
    active = [w for w in policy.waivers if w.expires >= today]
    expired = [w for w in policy.waivers if w.expires < today]
    for finding in findings:
        for waiver in active:
            if waiver.matches(finding):
                finding.waived = True
                finding.waiver = waiver.to_dict()
                break
    live = [f for f in findings if not f.waived]
    counts = {severity: sum(1 for f in live if f.severity == severity)
              for severity in SEVERITY_RANK}
    reasons: list[str] = []
    if policy.fail_on != "never":
        threshold = SEVERITY_RANK[policy.fail_on]
        offenders = [f for f in live if SEVERITY_RANK[f.severity] >= threshold]
        if offenders:
            reasons.append(
                f"{len(offenders)} unwaived finding(s) at or above "
                f"fail_on={policy.fail_on}")
    if policy.max_breaking is not None and counts[BREAKING] > policy.max_breaking:
        reasons.append(f"breaking {counts[BREAKING]} exceeds max_breaking "
                       f"{policy.max_breaking}")
    if policy.max_risky is not None and counts[RISKY] > policy.max_risky:
        reasons.append(f"risky {counts[RISKY]} exceeds max_risky {policy.max_risky}")
    if policy.fail_on_used_breaking:
        used = [f for f in live if f.severity == BREAKING
                and (f.impact or {}).get("used")]
        if used:
            reasons.append(
                f"{len(used)} unwaived breaking finding(s) on endpoints "
                "with real traffic")
    return {
        "passed": not reasons,
        "reasons": reasons,
        "counts_unwaived": counts,
        "waived": sum(1 for f in findings if f.waived),
        "expired_waivers": [w.to_dict() for w in expired],
        "fail_on": policy.fail_on,
    }
