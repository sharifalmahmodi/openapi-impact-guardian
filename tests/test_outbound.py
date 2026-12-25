import copy
import json
import unittest

from openapi_impact_guardian.diff import diff_documents
from openapi_impact_guardian.loader import Document, SpecError, parse_document


def doc(data):
    return Document(data, "test")


BASE = {
    "openapi": "3.1.0",
    "info": {"title": "t", "version": "1"},
    "paths": {"/orders": {"post": {
        "operationId": "createOrder",
        "callbacks": {"done": {"{$request.body#/cb}": {"post": {
            "parameters": [{"name": "X-Sig", "in": "header",
                            "required": True,
                            "schema": {"type": "string"}}],
            "requestBody": {"content": {"application/json": {"schema": {
                "type": "object",
                "properties": {"id": {"type": "string"},
                               "total": {"type": "number"}}}}}},
            "responses": {"200": {"description": "ok"}}}}}},
        "responses": {"200": {"description": "ok", "headers": {
            "ETag": {"required": True, "schema": {"type": "string"}}}}}}}},
    "webhooks": {"orderShipped": {"post": {
        "operationId": "orderShipped",
        "parameters": [{"name": "X-Event", "in": "header",
                        "required": True, "schema": {"type": "string"}}],
        "requestBody": {"content": {"application/json": {"schema": {
            "type": "object",
            "properties": {"id": {"type": "string"}}}}}},
        "responses": {"200": {"description": "ok"}}}}},
}


def rules(old, new):
    return [f.rule for f in diff_documents(doc(old), doc(new))]


class OutboundTests(unittest.TestCase):
    def test_identical_is_clean(self):
        self.assertEqual(rules(BASE, copy.deepcopy(BASE)), [])

    def test_webhook_removed_and_payload_property_removed(self):
        new = copy.deepcopy(BASE)
        del new["webhooks"]["orderShipped"]
        self.assertIn("webhook-removed", rules(BASE, new))
        new = copy.deepcopy(BASE)
        props = new["webhooks"]["orderShipped"]["post"]["requestBody"][
            "content"]["application/json"]["schema"]["properties"]
        del props["id"]
        self.assertIn("response-property-removed", rules(BASE, new))

    def test_x_webhooks_and_outbound_parameter(self):
        old = copy.deepcopy(BASE)
        old["x-webhooks"] = old.pop("webhooks")
        new = copy.deepcopy(old)
        del new["x-webhooks"]["orderShipped"]["post"]["parameters"][0]
        self.assertIn("outbound-parameter-removed", rules(old, new))

    def test_callback_removed_and_payload(self):
        new = copy.deepcopy(BASE)
        del new["paths"]["/orders"]["post"]["callbacks"]["done"]
        self.assertIn("callback-removed", rules(BASE, new))
        new = copy.deepcopy(BASE)
        props = new["paths"]["/orders"]["post"]["callbacks"]["done"][
            "{$request.body#/cb}"]["post"]["requestBody"]["content"][
            "application/json"]["schema"]["properties"]
        del props["total"]
        self.assertIn("response-property-removed", rules(BASE, new))

    def test_header_schema_and_required(self):
        new = copy.deepcopy(BASE)
        header = new["paths"]["/orders"]["post"]["responses"]["200"][
            "headers"]["ETag"]
        header["schema"]["type"] = "integer"
        header["required"] = False
        found = rules(BASE, new)
        self.assertIn("response-type-changed", found)
        self.assertIn("response-header-became-optional", found)

    def test_webhook_only_document_loads(self):
        data = {"openapi": "3.1.0", "info": {"title": "t", "version": "1"},
                "webhooks": BASE["webhooks"]}
        parsed = parse_document(json.dumps(data), source="wh")
        self.assertEqual(parsed.stats()["webhooks"], 1)
        with self.assertRaises(SpecError):
            parse_document(json.dumps(
                {"openapi": "3.1.0", "info": {"title": "t", "version": "1"}}),
                source="empty")


if __name__ == "__main__":
    unittest.main()
