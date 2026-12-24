"""Declared consumer expectations: the field-level evidence logs cannot give.

Access logs prove that an operation was called; they do not prove which
response fields a client reads. A small, version-controlled consumer
manifest closes that gap without requiring a contract-testing platform:

.. code-block:: yaml

    consumers:
      - name: mobile-app
        operations:
          - method: GET
            path: /books/{book_id}
            reads: [id, title, subtitle]
            headers: [X-Rate-Limit]
          - method: POST
            path: /orders
            sends: [book_id, quantity]
            reads: [id, total, state]

Evidence is additive and deliberately conservative. A matching manifest
names the affected service and says why it matched; a missing or incomplete
manifest never downgrades a finding, suppresses it, or turns "not declared"
into "not used". Use service/team names here, never credentials.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Optional

from .models import BREAKING, RISKY, Finding


class ConsumerError(ValueError):
    pass


@dataclass(frozen=True)
class ConsumerOperation:
    name: str
    method: str
    path: str
    reads: tuple[str, ...] = ()
    sends: tuple[str, ...] = ()
    parameters: tuple[str, ...] = ()
    headers: tuple[str, ...] = ()


# Changes that can affect every declared caller of an operation, including
# callers that do not currently send/read the named item. For example, a
# newly required request field matters precisely because existing callers
# omit it.
_OPERATION_WIDE = {
    "path-removed", "path-template-renamed", "operation-removed",
    "operation-deprecated",
    "operation-id-changed", "security-requirement-added",
    "security-requirement-removed", "security-scope-added",
    "parameter-added-required", "parameter-became-required",
    "request-body-added-required", "request-body-removed",
    "request-body-became-required", "request-media-type-removed",
    "response-status-removed", "response-status-added",
    "response-media-type-removed", "request-property-added-required",
    "request-property-became-required", "request-default-changed",
}


def _strings(value: Any, context: str) -> tuple[str, ...]:
    if value is None:
        return ()
    if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
        raise ConsumerError(f"{context} must be a list of strings")
    return tuple(value)


def consumers_from_dict(data: dict[str, Any]) -> list[ConsumerOperation]:
    if not isinstance(data, dict) or not isinstance(data.get("consumers"), list):
        raise ConsumerError("consumer manifest must contain a consumers list")
    result: list[ConsumerOperation] = []
    for ci, consumer in enumerate(data["consumers"]):
        if not isinstance(consumer, dict) or not consumer.get("name"):
            raise ConsumerError(f"consumers[{ci}] needs a name")
        operations = consumer.get("operations")
        if not isinstance(operations, list) or not operations:
            raise ConsumerError(f"consumers[{ci}] needs a non-empty operations list")
        for oi, operation in enumerate(operations):
            context = f"consumers[{ci}].operations[{oi}]"
            if not isinstance(operation, dict) or not operation.get("method") \
                    or not operation.get("path"):
                raise ConsumerError(f"{context} needs method and path")
            result.append(ConsumerOperation(
                name=str(consumer["name"]),
                method=str(operation["method"]).lower(),
                path=str(operation["path"]),
                reads=_strings(operation.get("reads"), f"{context}.reads"),
                sends=_strings(operation.get("sends"), f"{context}.sends"),
                parameters=_strings(operation.get("parameters"),
                                    f"{context}.parameters"),
                headers=_strings(operation.get("headers"), f"{context}.headers"),
            ))
    return result


def load_consumers(path: str | Path) -> list[ConsumerOperation]:
    path = Path(path)
    if not path.is_file():
        raise ConsumerError(f"no such consumer manifest: {path}")
    text = path.read_text(encoding="utf-8")
    if path.suffix.lower() in (".yaml", ".yml"):
        try:
            import yaml
        except ModuleNotFoundError:
            raise ConsumerError(
                "YAML consumer manifest needs PyYAML (pip install pyyaml)") from None
        try:
            data = yaml.safe_load(text)
        except Exception as exc:
            raise ConsumerError(f"{path}: invalid YAML ({exc})") from exc
    else:
        try:
            data = json.loads(text)
        except json.JSONDecodeError as exc:
            raise ConsumerError(f"{path}: invalid JSON ({exc})") from exc
    return consumers_from_dict(data or {})


def _normalize_field(value: str) -> str:
    value = value.strip()
    if value.startswith("$."):
        value = value[2:]
    value = value.replace("[]", "")
    return value.strip(".")


def _field_matches(declared: str, changed: str) -> bool:
    declared, changed = _normalize_field(declared), _normalize_field(changed)
    return bool(declared and changed) and (
        declared == changed
        or changed.startswith(declared + ".")
        or declared.startswith(changed + "."))


def _changed_field(finding: Finding) -> Optional[str]:
    location = finding.location
    if " request body" in location:
        tail = location.split(" request body", 1)[1]
        return _normalize_field(tail) or None
    if " -> " in location:
        tail = location.rsplit(" -> ", 1)[1]
        tail = re.sub(r"^[^.\[]+", "", tail)  # drop status/default token
        return _normalize_field(tail) or None
    return None


def _same_wire_path(a: str, b: str) -> bool:
    # /pets/{petId} and /pets/{name} are the same templated path; a
    # manifest written against the old variable name still declares the
    # operation a renamed-path finding is about.
    return a == b or (re.sub(r"\{[^}/]+\}", "{}", a)
                      == re.sub(r"\{[^}/]+\}", "{}", b))


def _evidence(finding: Finding, operation: ConsumerOperation) -> Optional[dict[str, Any]]:
    if not finding.path or not _same_wire_path(finding.path, operation.path):
        return None
    if finding.method and finding.method != operation.method:
        return None
    if finding.rule in _OPERATION_WIDE:
        return {"name": operation.name, "evidence": "declared-operation"}

    parameter = re.search(r" \?([^.\s]+)", finding.location)
    if parameter:
        name = parameter.group(1)
        if name in operation.parameters:
            return {"name": operation.name, "evidence": "declared-parameter",
                    "item": name}
        return None

    if finding.rule in ("response-header-removed", "response-header-added"):
        header = re.search(r"header '([^']+)'", finding.message)
        if header and header.group(1).lower() in {
                value.lower() for value in operation.headers}:
            return {"name": operation.name, "evidence": "declared-header",
                    "item": header.group(1)}
        return None

    changed = _changed_field(finding)
    if changed is None:
        # A root schema/body change has no narrower field to test.
        return {"name": operation.name, "evidence": "declared-operation"}
    declared = operation.sends if finding.rule.startswith("request-") else operation.reads
    for item in declared:
        if _field_matches(item, changed):
            return {"name": operation.name, "evidence": "declared-field",
                    "item": item}
    return None


def attach_consumer_evidence(
        findings: list[Finding],
        operations: list[ConsumerOperation]) -> dict[str, Any]:
    """Name declared consumers for breaking/risky findings; never reclassify."""
    affected: set[str] = set()
    matched = 0
    for finding in findings:
        if finding.severity not in (BREAKING, RISKY) or not finding.path:
            continue
        evidence = []
        seen = set()
        for operation in operations:
            item = _evidence(finding, operation)
            if item and item["name"] not in seen:
                evidence.append(item)
                seen.add(item["name"])
        if evidence:
            finding.consumers = evidence
            matched += 1
            affected.update(seen)
    return {
        "consumers": sorted({operation.name for operation in operations}),
        "declared_operations": len(operations),
        "findings_with_declared_consumers": matched,
        "affected_consumers": sorted(affected),
        "note": "Declared evidence names affected services; absence from a "
                "manifest never downgrades or suppresses a finding.",
    }
