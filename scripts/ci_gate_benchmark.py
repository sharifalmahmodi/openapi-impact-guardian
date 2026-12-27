"""Reproduce docs/ci-gate.json: gate exit codes on shipped fixtures."""
import json, subprocess, sys, tempfile
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
def run(*args):
    env = {"PYTHONPATH": str(ROOT / "src"), "PATH": "/usr/bin:/bin:/usr/local/bin"}
    return subprocess.run([sys.executable, "-m", "openapi_impact_guardian", *args],
                          capture_output=True, text=True, env=env).returncode
b = "examples/ci-gate/baseline-policy.yml"
cases = {
 "identical": run("gate", "--baseline", b, "--candidate", "examples/ci-gate/candidate-policy.yml"),
 "regressed": run("gate", "--baseline", b, "--candidate", "examples/ci-gate/regressed-policy.yml"),
 "regressed_allowed": run("gate", "--baseline", b, "--candidate", "examples/ci-gate/regressed-policy.yml", "--allow-weakening"),
 "missing_file": run("gate", "--baseline", b, "--candidate", "/no/such.yml"),
}
with tempfile.TemporaryDirectory() as tmp:
    for name, text in [("unknown_key", "bogus: 1\n"), ("negative_budget", "max_breaking: -1\n"),
                       ("waiver_no_expiry", "waivers:\n  - rule: x\n    owner: o\n    reason: r\n")]:
        f = Path(tmp) / f"{name}.yml"; f.write_text(text)
        cases[name] = run("gate", "--baseline", b, "--candidate", str(f))
print(json.dumps(cases, indent=2))
(ROOT / "docs/ci-gate.json").write_text(json.dumps(
    {"exit_codes": cases,
     "note": "1 = weakening named; 2 = invalid/missing policy refused"}, indent=2) + "\n")
