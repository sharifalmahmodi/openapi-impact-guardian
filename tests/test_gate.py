import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from openapi_impact_guardian.cli import main
from openapi_impact_guardian.gate import compare_policies
from openapi_impact_guardian.policy import PolicyError, policy_from_dict

ROOT = Path(__file__).resolve().parents[1]
BASE = {"fail_on": "breaking", "max_breaking": 0, "fail_on_used_breaking": True,
        "waivers": [{"rule": "path-removed", "path": "/legacy/*", "owner": "t",
                     "reason": "r", "expires": "2027-03-31"}]}

class GateTests(unittest.TestCase):
    def test_identical_passes(self):
        self.assertTrue(compare_policies(policy_from_dict(BASE),
                                         policy_from_dict(BASE))["passed"])
    def test_every_weakening_named(self):
        cand = {"fail_on": "never", "max_risky": 9,
                "waivers": [dict(BASE["waivers"][0], expires="2028-03-31"),
                            {"rule": "*", "owner": "x", "reason": "y",
                             "expires": "2027-12-31"}]}
        r = compare_policies(policy_from_dict(BASE), policy_from_dict(cand))
        self.assertFalse(r["passed"]); self.assertEqual(len(r["weakening"]), 5)
    def test_strengthening_allowed(self):
        cand = {"fail_on": "risky", "max_breaking": 0, "max_risky": 1,
                "fail_on_used_breaking": True, "waivers": []}
        r = compare_policies(policy_from_dict(BASE), policy_from_dict(cand))
        self.assertTrue(r["passed"]); self.assertTrue(r["strengthening"])
    def test_strict_validation(self):
        for bad in ({"nope": 1}, {"max_breaking": -1}, {"max_breaking": True},
                    {"fail_on_used_breaking": "yes"}, {"waivers": {}},
                    {"waivers": [dict(BASE["waivers"][0], bogus=1)]}):
            with self.assertRaises(PolicyError): policy_from_dict(bad)
    def test_cli_fixtures(self):
        b = str(ROOT / "examples/ci-gate/baseline-policy.yml")
        self.assertEqual(main(["gate", "--baseline", b, "--candidate",
                               str(ROOT / "examples/ci-gate/candidate-policy.yml")]), 0)
        self.assertEqual(main(["gate", "--baseline", b, "--candidate",
                               str(ROOT / "examples/ci-gate/regressed-policy.yml")]), 1)
        self.assertEqual(main(["gate", "--baseline", b, "--candidate",
                               str(ROOT / "examples/ci-gate/regressed-policy.yml"),
                               "--allow-weakening"]), 0)
        self.assertEqual(main(["gate", "--baseline", b, "--candidate",
                               "/no/such.yml"]), 2)

if __name__ == "__main__":
    unittest.main()
