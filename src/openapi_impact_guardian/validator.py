"""Verify recorded payloads against a contract.

Diffing two documents proves the *documents* are compatible. This module
closes the other half of the loop: replaying recorded request/response
samples (``{method, path, status, body}`` JSONL) against the new contract,
so a team can ask "would yesterday's real traffic still validate?" before
shipping. It is a deliberately scoped JSON-Schema subset — types, required,
properties, enums, numeric/string/array bounds, pattern, additional
properties, allOf/oneOf/anyOf — and says so instead of pretending to be a
full draft-2020-12 validator.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from .diff import Differ
from .loader import Document
from .usage import TemplateMatcher, _clean_path

_TYPES = {
    "string": str, "boolean": bool, "object": dict, "array": list,
}


def _is_number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def validate_instance(doc: Document, schema: Any, value: Any,
                      location: str = "$", depth: int = 0) -> list[str]:
    if depth > 60:
        return [f"{location}: nesting too deep to validate safely"]
    schema = Differ(doc, doc)._normalize(doc, schema) \
        if isinstance(schema, (dict, bool)) else {}
    errors: list[str] = []

    for keyword in ("oneOf", "anyOf"):
        if keyword in schema:
            results = [validate_instance(doc, variant, value, location, depth + 1)
                       for variant in schema[keyword] or []]
            passed = sum(1 for r in results if not r)
            if keyword == "anyOf" and passed == 0:
                return [f"{location}: matches no anyOf variant"]
            if keyword == "oneOf" and passed != 1:
                return [f"{location}: matches {passed} oneOf variants, expected 1"]
            return []

    if "const" in schema and value != schema["const"]:
        errors.append(f"{location}: expected constant {schema['const']!r}")
    if isinstance(schema.get("enum"), list) and value not in schema["enum"]:
        errors.append(f"{location}: {value!r} is not one of the allowed values")

    raw_type = schema.get("type")
    types = list(raw_type) if isinstance(raw_type, list) else [raw_type] if raw_type else []
    if value is None:
        if types and "null" not in types and not schema.get("nullable"):
            errors.append(f"{location}: null is not allowed")
        return errors
    expected = [t for t in types if t != "null"]
    if expected and not any(_matches_type(t, value) for t in expected):
        return errors + [f"{location}: expected {' or '.join(expected)}, "
                         f"got {type(value).__name__}"]

    if _is_number(value):
        if isinstance(schema.get("minimum"), (int, float)) and value < schema["minimum"]:
            errors.append(f"{location}: {value} is below minimum {schema['minimum']}")
        if isinstance(schema.get("maximum"), (int, float)) and value > schema["maximum"]:
            errors.append(f"{location}: {value} exceeds maximum {schema['maximum']}")
    if isinstance(value, str):
        if isinstance(schema.get("minLength"), int) and len(value) < schema["minLength"]:
            errors.append(f"{location}: shorter than minLength {schema['minLength']}")
        if isinstance(schema.get("maxLength"), int) and len(value) > schema["maxLength"]:
            errors.append(f"{location}: longer than maxLength {schema['maxLength']}")
        if schema.get("pattern"):
            try:
                if not re.search(str(schema["pattern"]), value):
                    errors.append(f"{location}: does not match the documented pattern")
            except re.error:
                errors.append(f"{location}: contract pattern is not a valid regex")
    if isinstance(value, list):
        if isinstance(schema.get("minItems"), int) and len(value) < schema["minItems"]:
            errors.append(f"{location}: fewer than minItems {schema['minItems']}")
        if isinstance(schema.get("maxItems"), int) and len(value) > schema["maxItems"]:
            errors.append(f"{location}: more than maxItems {schema['maxItems']}")
        if schema.get("uniqueItems") and len({json.dumps(v, sort_keys=True, default=str)
                                              for v in value}) != len(value):
            errors.append(f"{location}: items are not unique")
        if "items" in schema:
            for index, item in enumerate(value):
                errors += validate_instance(
                    doc, schema["items"], item, f"{location}[{index}]", depth + 1)
    if isinstance(value, dict):
        properties = schema.get("properties") or {}
        for name in schema.get("required") or []:
            if name not in value:
                errors.append(f"{location}: required property {name!r} is missing")
        additional = schema.get("additionalProperties", True)
        for name, item in value.items():
            if name in properties:
                errors += validate_instance(
                    doc, properties[name], item, f"{location}.{name}", depth + 1)
            elif additional is False:
                errors.append(f"{location}: additional property {name!r} is not allowed")
            elif isinstance(additional, dict):
                errors += validate_instance(
                    doc, additional, item, f"{location}.{name}", depth + 1)
    return errors


def _matches_type(name: str, value: Any) -> bool:
    if name == "integer":
        return isinstance(value, int) and not isinstance(value, bool)
    if name == "number":
        return _is_number(value)
    python_type = _TYPES.get(name)
    if python_type is bool:
        return isinstance(value, bool)
    return isinstance(value, python_type) if python_type else True


def verify_samples(doc: Document, samples: list[dict[str, Any]]) -> dict[str, Any]:
    """Check recorded samples against response (or request) schemas."""
    operations = doc.operations()
    matcher = TemplateMatcher(doc.paths)
    results = []
    for index, sample in enumerate(samples):
        method = str(sample.get("method", "get")).lower()
        concrete = _clean_path(str(sample.get("path") or sample.get("url") or "/"))
        template = matcher.match(concrete)
        label = f"sample {index + 1}: {method.upper()} {template or concrete}"
        if template is None or (template, method) not in operations:
            results.append({"sample": index + 1, "endpoint": label, "ok": False,
                            "errors": ["endpoint does not exist in the contract"]})
            continue
        operation = operations[(template, method)]
        if "request_body" in sample or str(sample.get("direction", "")).lower() == "request":
            body = sample.get("request_body", sample.get("body"))
            request = doc.deref(operation.get("requestBody") or {})
            schema = _first_schema(request.get("content") or {})
            errors = validate_instance(doc, schema, body) if schema else \
                ["contract documents no request body schema"]
        else:
            status = str(sample.get("status", "200"))
            responses = {str(k): doc.deref(v)
                         for k, v in (operation.get("responses") or {}).items()}
            response = responses.get(status) or responses.get("default")
            if response is None:
                errors = [f"status {status} is not documented for this operation"]
            else:
                schema = _first_schema(response.get("content") or {})
                errors = validate_instance(doc, schema, sample.get("body")) \
                    if schema else []
        results.append({"sample": index + 1, "endpoint": label,
                        "ok": not errors, "errors": errors})
    return {"samples": len(results),
            "passed": sum(1 for r in results if r["ok"]),
            "failed": sum(1 for r in results if not r["ok"]),
            "results": results}


def _first_schema(content: dict[str, Any]) -> Any:
    for media in sorted(content, key=lambda m: ("json" not in m, m)):
        schema = (content[media] or {}).get("schema")
        if schema is not None:
            return schema
    return None


def load_samples(path: str | Path) -> list[dict[str, Any]]:
    path = Path(path)
    samples = []
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        try:
            samples.append(json.loads(line))
        except json.JSONDecodeError as exc:
            raise ValueError(f"{path}:{number}: invalid JSON ({exc})") from exc
    return samples
