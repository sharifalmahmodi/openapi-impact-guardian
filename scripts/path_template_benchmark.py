"""Path-template rename benchmark.

Renames every template variable in a copy of a real spec (parameter
declarations renamed to match) and diffs original vs renamed. The wire
contract is unchanged, so any breaking finding is a false positive;
before 1.1.0 every templated path was reported path-removed (breaking)
+ path-added and operations under it were never diffed.

Usage: python scripts/path_template_benchmark.py <spec.json>
The spec is not vendored; scripts/fetch_real_specs.py downloads the
pinned GitHub REST descriptions used for the published numbers.
"""
from __future__ import annotations

import collections
import copy
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from openapi_impact_guardian.diff import diff_documents  # noqa: E402
from openapi_impact_guardian.loader import Document, load_document  # noqa: E402


def renamed_copy(data: dict) -> dict:
    renamed = copy.deepcopy(data)
    paths = {}
    for path, item in renamed["paths"].items():
        new_path = re.sub(r"\{([^}]+)\}", r"{\1_renamed}", path)
        text = json.dumps(item)
        for var in re.findall(r"\{([^}]+)\}", path):
            text = text.replace(f'"name": "{var}"', f'"name": "{var}_renamed"')
        paths[new_path] = json.loads(text)
    renamed["paths"] = paths
    # A real rename also renames shared component path parameters.
    for param in ((renamed.get("components") or {}).get("parameters")
                  or {}).values():
        if isinstance(param, dict) and param.get("in") == "path" \
                and isinstance(param.get("name"), str):
            param["name"] += "_renamed"
    return renamed


def main() -> int:
    if len(sys.argv) != 2:
        print(__doc__)
        return 2
    doc = load_document(sys.argv[1])
    findings = diff_documents(doc, Document(renamed_copy(doc.data), "<renamed>"))
    by_rule = collections.Counter(f.rule for f in findings)
    by_severity = collections.Counter(f.severity for f in findings)
    templated = sum(1 for p in doc.paths if "{" in p)
    print(json.dumps({
        "spec": sys.argv[1], "paths": len(doc.paths),
        "templated_paths": templated,
        "findings_by_rule": dict(sorted(by_rule.items())),
        "findings_by_severity": dict(sorted(by_severity.items())),
    }, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
