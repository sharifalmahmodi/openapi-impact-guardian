import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from openapi_impact_guardian.cli import main  # noqa: E402
from openapi_impact_guardian.diff import diff_documents  # noqa: E402
from openapi_impact_guardian.loader import load_document  # noqa: E402
from openapi_impact_guardian.policy import Policy, apply_policy  # noqa: E402
from openapi_impact_guardian.report import build_report, migration_guide, to_html, to_sarif  # noqa: E402
from openapi_impact_guardian.validator import validate_instance, verify_samples  # noqa: E402
from test_diff import one_path, operation, spec  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
EXAMPLES = ROOT / "examples"


def sample_report():
    old = load_document(EXAMPLES / "bookstore-v1.json")
    new = load_document(EXAMPLES / "bookstore-v2.json")
    findings = diff_documents(old, new)
    return build_report(old, new, findings, apply_policy(findings, Policy()))


class ExampleTests(unittest.TestCase):
    def test_bookstore_example_exercises_the_engine(self):
        report = sample_report()
        self.assertGreater(report["counts"]["breaking"], 3)
        self.assertGreater(report["counts"]["risky"], 0)
        self.assertIn("path-removed", report["counts_by_rule"])
        self.assertIn("request-property-added-required", report["counts_by_rule"])


class OutputTests(unittest.TestCase):
    def test_json_report_shape(self):
        report = sample_report()
        self.assertEqual(report["tool"], "openapi-impact-guardian")
        self.assertTrue(all("rule" in f and "severity" in f
                            for f in report["findings"]))
        json.dumps(report)      # must be serialisable

    def test_sarif_structure(self):
        sarif = to_sarif(sample_report())
        run = sarif["runs"][0]
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertTrue(run["results"])
        rule_ids = {r["id"] for r in run["tool"]["driver"]["rules"]}
        self.assertTrue({r["ruleId"] for r in run["results"]} <= rule_ids)
        self.assertTrue(all(r["level"] in ("error", "warning")
                            for r in run["results"]))

    def test_html_is_self_contained_and_escaped(self):
        page = to_html(sample_report())
        self.assertIn("OpenAPI Impact Guardian", page)
        self.assertNotIn("http://", page.split("<style>")[1].split("</style>")[0])
        self.assertNotIn("<script", page)

    def test_html_escapes_spec_content(self):
        old = spec(one_path(operation(summary="<script>alert(1)</script>")))
        new = spec(one_path(operation(summary="safe")))
        old.data["info"]["title"] = "<b>x</b>"
        new.data["info"]["title"] = "<b>x</b>"
        findings = diff_documents(old, new)
        page = to_html(build_report(old, new, findings,
                                    apply_policy(findings, Policy())))
        self.assertNotIn("<b>x</b>", page)
        self.assertIn("&lt;b&gt;", page)

    def test_migration_guide_has_actions(self):
        guide = migration_guide(sample_report())
        self.assertIn("## Breaking changes", guide)
        self.assertIn("**Do:**", guide)


class ValidatorTests(unittest.TestCase):
    def setUp(self):
        self.doc = spec({}, {"Thing": {"type": "object", "required": ["id"],
                                       "additionalProperties": False,
                                       "properties": {
                                           "id": {"type": "string"},
                                           "n": {"type": "integer",
                                                 "minimum": 1, "maximum": 5},
                                           "state": {"enum": ["a", "b"]}}}})
        self.schema = {"$ref": "#/components/schemas/Thing"}

    def test_valid_instance(self):
        self.assertEqual(validate_instance(
            self.doc, self.schema, {"id": "x", "n": 3, "state": "a"}), [])

    def test_missing_required_and_additional(self):
        errors = validate_instance(self.doc, self.schema, {"extra": 1})
        self.assertEqual(len(errors), 2)

    def test_bounds_and_enum(self):
        errors = validate_instance(self.doc, self.schema,
                                   {"id": "x", "n": 99, "state": "z"})
        self.assertEqual(len(errors), 2)

    def test_bool_is_not_an_integer(self):
        errors = validate_instance(self.doc, {"type": "integer"}, True)
        self.assertTrue(errors)

    def test_null_handling(self):
        self.assertTrue(validate_instance(self.doc, {"type": "string"}, None))
        self.assertEqual(validate_instance(
            self.doc, {"type": "string", "nullable": True}, None), [])

    def test_oneof(self):
        schema = {"oneOf": [{"type": "string"}, {"type": "integer"}]}
        self.assertEqual(validate_instance(self.doc, schema, "x"), [])
        self.assertTrue(validate_instance(self.doc, schema, 1.5))

    def test_verify_samples_against_example(self):
        doc = load_document(EXAMPLES / "bookstore-v2.json")
        result = verify_samples(doc, [
            {"method": "GET", "path": "/books/bk1", "status": 200,
             "body": {"id": "bk1", "title": "Dune", "price": 1.0}},
            {"method": "GET", "path": "/legacy/reports", "status": 200, "body": {}},
            {"method": "GET", "path": "/books/bk2", "status": 418, "body": {}},
        ])
        self.assertEqual(result["passed"], 1)
        self.assertEqual(result["failed"], 2)


class CliTests(unittest.TestCase):
    def run_cli(self, argv):
        buffer = io.StringIO()
        with redirect_stdout(buffer):
            code = main(argv)
        return code, buffer.getvalue()

    def test_diff_exit_1_on_breaking(self):
        code, out = self.run_cli(["diff", str(EXAMPLES / "bookstore-v1.json"),
                                  str(EXAMPLES / "bookstore-v2.json")])
        self.assertEqual(code, 1)
        self.assertIn("FAIL", out)

    def test_identical_specs_exit_0(self):
        code, out = self.run_cli(["diff", str(EXAMPLES / "bookstore-v1.json"),
                                  str(EXAMPLES / "bookstore-v1.json")])
        self.assertEqual(code, 0)
        self.assertIn("PASS", out)

    def test_bad_input_exit_2(self):
        code, _ = self.run_cli(["diff", "/nonexistent/a.json",
                                str(EXAMPLES / "bookstore-v1.json")])
        self.assertEqual(code, 2)

    def test_audit_writes_all_outputs(self):
        with tempfile.TemporaryDirectory() as tmp:
            code, _ = self.run_cli([
                "audit", str(EXAMPLES / "bookstore-v1.json"),
                str(EXAMPLES / "bookstore-v2.json"),
                "--usage", str(EXAMPLES / "usage.example.jsonl"),
                "--policy", str(EXAMPLES / "policy.yml"),
                "--html", f"{tmp}/r.html", "--json", f"{tmp}/r.json",
                "--sarif", f"{tmp}/r.sarif", "--migration", f"{tmp}/m.md"])
            self.assertEqual(code, 1)      # unwaived breaking changes remain
            for name in ("r.html", "r.json", "r.sarif", "m.md"):
                self.assertTrue((Path(tmp) / name).is_file(), name)
            report = json.loads((Path(tmp) / "r.json").read_text())
            self.assertGreater(report["usage"]["matched_calls"], 2000)
            self.assertEqual(len(report["verdict"]["expired_waivers"]), 1)
            self.assertNotIn("client-001", (Path(tmp) / "r.json").read_text())

    def test_rules_and_explain(self):
        code, out = self.run_cli(["rules"])
        self.assertEqual(code, 0)
        self.assertIn("response-property-removed", out)
        code, out = self.run_cli(["explain", "response-nullable-added"])
        self.assertIn("null", out)

    def test_unknown_rule_exit_2(self):
        code, _ = self.run_cli(["explain", "no-such-rule"])
        self.assertEqual(code, 2)

    def test_verify_command(self):
        code, out = self.run_cli(["verify", str(EXAMPLES / "bookstore-v2.json"),
                                  str(EXAMPLES / "samples.jsonl")])
        self.assertEqual(code, 1)          # legacy sample no longer validates
        self.assertIn("samples validate", out)


if __name__ == "__main__":
    unittest.main()
