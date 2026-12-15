import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from openapi_impact_guardian.consumers import (  # noqa: E402
    ConsumerError, attach_consumer_evidence, consumers_from_dict)
from openapi_impact_guardian.models import Finding  # noqa: E402

MANIFEST = {"consumers": [
    {"name": "mobile-app", "operations": [
        {"method": "GET", "path": "/books/{id}",
         "reads": ["id", "owner.name"], "headers": ["X-Rate-Limit"]},
        {"method": "GET", "path": "/books", "parameters": ["limit"],
         "reads": ["id"]}]},
    {"name": "checkout", "operations": [
        {"method": "POST", "path": "/orders", "sends": ["quantity"],
         "reads": ["total"]}]},
]}


def finding(rule, location, path, method="get", severity="breaking", message="m"):
    return Finding(rule=rule, severity=severity, location=location,
                   message=message, path=path, method=method)


class ConsumerManifestTests(unittest.TestCase):
    def setUp(self):
        self.operations = consumers_from_dict(MANIFEST)

    def attach(self, item):
        summary = attach_consumer_evidence([item], self.operations)
        return item, summary

    def test_declared_response_field_matches(self):
        item, _ = self.attach(finding(
            "response-property-removed", "GET /books/{id} -> 200.id", "/books/{id}"))
        self.assertEqual(item.consumers[0]["evidence"], "declared-field")

    def test_undeclared_field_is_not_claimed_or_downgraded(self):
        item, _ = self.attach(finding(
            "response-property-removed", "GET /books/{id} -> 200.internal",
            "/books/{id}"))
        self.assertIsNone(item.consumers)
        self.assertEqual(item.severity, "breaking")

    def test_parent_removal_matches_nested_expectation(self):
        item, _ = self.attach(finding(
            "response-property-removed", "GET /books/{id} -> 200.owner",
            "/books/{id}"))
        self.assertEqual(item.consumers[0]["name"], "mobile-app")

    def test_new_required_field_affects_operation_caller(self):
        item, _ = self.attach(finding(
            "request-property-added-required",
            "POST /orders request body.currency", "/orders", "post"))
        self.assertEqual(item.consumers[0]["evidence"], "declared-operation")

    def test_sent_field_and_parameter_evidence(self):
        sent, _ = self.attach(finding(
            "request-constraint-tightened", "POST /orders request body.quantity",
            "/orders", "post"))
        param, _ = self.attach(finding(
            "request-constraint-tightened", "GET /books ?limit", "/books"))
        self.assertEqual(sent.consumers[0]["item"], "quantity")
        self.assertEqual(param.consumers[0]["evidence"], "declared-parameter")

    def test_header_evidence_is_case_insensitive(self):
        item, _ = self.attach(finding(
            "response-header-removed", "GET /books/{id} -> 200", "/books/{id}",
            message="Response header 'x-rate-limit' was removed"))
        self.assertEqual(item.consumers[0]["evidence"], "declared-header")

    def test_path_removal_matches_declared_operation(self):
        item, summary = self.attach(finding(
            "path-removed", "/books/{id}", "/books/{id}", method=None))
        self.assertEqual(summary["affected_consumers"], ["mobile-app"])

    def test_safe_findings_are_not_called_affected(self):
        item, _ = self.attach(finding(
            "response-property-added-optional", "GET /books/{id} -> 200.id",
            "/books/{id}", severity="safe"))
        self.assertIsNone(item.consumers)

    def test_manifest_validation(self):
        with self.assertRaises(ConsumerError):
            consumers_from_dict({"consumers": [{"name": "x", "operations": []}]})
        with self.assertRaises(ConsumerError):
            consumers_from_dict({"consumers": [{"name": "x", "operations": [
                {"method": "GET", "path": "/a", "reads": "id"}]}]})


if __name__ == "__main__":
    unittest.main()
