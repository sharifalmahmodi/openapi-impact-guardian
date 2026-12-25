#!/usr/bin/env python3
"""Outbound-contract benchmark: seed three breaking edits into a real spec
(remove one webhook, remove one webhook payload property, change one
response-header schema type) and count findings. Usage:
    python scripts/outbound_benchmark.py <spec.json>
Legacy (1.1.0) result on the GitHub REST description, measured before the
fix: 0 findings for all three edits; 278 x-webhook operations invisible.
"""
import copy
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from openapi_impact_guardian.diff import diff_documents  # noqa: E402
from openapi_impact_guardian.loader import Document  # noqa: E402


def main(path):
    spec = json.loads(Path(path).read_text())
    webhooks = spec.get("webhooks") or spec.get("x-webhooks") or {}
    new = copy.deepcopy(spec)
    new_wh = new.get("webhooks") or new.get("x-webhooks")
    names = sorted(new_wh)
    removed = names[0]
    del new_wh[removed]
    op = new_wh[names[1]]["post"]
    ref = op["requestBody"]["content"]["application/json"]["schema"]["$ref"]
    comp = ref.split("/")[-1]
    props = new["components"]["schemas"][comp]["properties"]
    prop = sorted(props)[0]
    del props[prop]
    header = None
    for p, item in new["paths"].items():
        for m, o in (item or {}).items():
            if not isinstance(o, dict):
                continue
            for status, r in (o.get("responses") or {}).items():
                if isinstance(r, dict):
                    for h, hv in (r.get("headers") or {}).items():
                        if isinstance(hv, dict) and isinstance(
                                hv.get("schema"), dict) and hv["schema"].get("type"):
                            hv["schema"]["type"] = "boolean"
                            header = [p, m, status, h]
                            break
                if header:
                    break
            if header:
                break
        if header:
            break
    findings = diff_documents(Document(spec, "old"), Document(new, "new"))
    print(json.dumps({
        "webhooks_in_spec": len(webhooks),
        "edits": {"webhook_removed": removed,
                  "payload_property_removed": [names[1], prop],
                  "header_schema_type_changed": header},
        "findings": [{"severity": f.severity, "rule": f.rule,
                      "location": f.location} for f in findings],
    }, indent=2))


if __name__ == "__main__":
    main(sys.argv[1])
