#!/usr/bin/env python3
"""Reproduce the measured run in the README, byte for byte.

Downloads two commit-pinned snapshots of GitHub's official REST API
OpenAPI description (github/rest-api-description, MIT licence, Copyright
(c) 2020 GitHub) and verifies their SHA-256 before writing anything.
The specs are not vendored into this repository: they are ~12-15 MB each
and belong to GitHub; pinning plus checksums gives the same reproducibility.
"""

import hashlib
import sys
import urllib.request
from pathlib import Path

SPECS = [
    ("github-rest-old.json",
     "https://raw.githubusercontent.com/github/rest-api-description/"
     "8fcf2850bf7699b117f63cd2f385f792dde1d760/descriptions/"
     "api.github.com/api.github.com.json",
     "5676650d81619dc6628753b6e5be2a314bccd60bec46d00e34acb26233ac55ac",
     "commit 8fcf285, 2025-12-12"),
    ("github-rest-new.json",
     "https://raw.githubusercontent.com/github/rest-api-description/"
     "327d59ae6e66587352cfc71d0d669fb0f971b5fc/descriptions/"
     "api.github.com/api.github.com.json",
     "a55b57fcffc39630cf31a4f16f9b61dac3a2377af7e8a4ae57a721b4cd279d6d",
     "commit 327d59a, 2026-12-15"),
]


def main() -> int:
    target = Path(sys.argv[1] if len(sys.argv) > 1 else "real-specs")
    target.mkdir(parents=True, exist_ok=True)
    for name, url, expected, label in SPECS:
        print(f"downloading {name} ({label})")
        with urllib.request.urlopen(url, timeout=120) as response:
            data = response.read()
        digest = hashlib.sha256(data).hexdigest()
        if digest != expected:
            print(f"error: {name} sha256 {digest} != pinned {expected}",
                  file=sys.stderr)
            return 1
        (target / name).write_bytes(data)
        print(f"  {len(data):,} bytes, sha256 verified")
    print("\nNow run:\n  openapi-impact-guardian audit "
          f"{target}/github-rest-old.json {target}/github-rest-new.json "
          "--html report.html --json report.json --migration migration.md")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
