import copy
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from openapi_impact_guardian.diff import Differ, diff_documents  # noqa: E402
from openapi_impact_guardian.loader import Document, SpecError, parse_document  # noqa: E402
from openapi_impact_guardian.rules import RULES  # noqa: E402


def spec(paths=None, schemas=None, **extra):
    data = {"openapi": "3.0.3", "info": {"title": "T", "version": "1"},
            "paths": paths or {}}
    if schemas:
        data["components"] = {"schemas": schemas}
    data.update(extra)
    return Document(data, "<test>")


def operation(response_schema=None, request_schema=None, **extra):
    op = {"responses": {"200": {"description": "ok", "content": {
        "application/json": {"schema": response_schema or {"type": "object"}}}}}}
    if request_schema is not None:
        op["requestBody"] = {"required": True, "content": {
            "application/json": {"schema": request_schema}}}
    op.update(extra)
    return op


def one_path(op, path="/things", method="get"):
    return {path: {method: op}}


def rules_of(findings):
    return {f.rule for f in findings}


def diff_schemas(old, new, direction="response"):
    differ = Differ(spec(), spec())
    return differ.diff_schema(old, new, direction)


class StructuralTests(unittest.TestCase):
    def test_path_removed_and_added(self):
        old = spec({"/a": {"get": operation()}, "/b": {"get": operation()}})
        new = spec({"/a": {"get": operation()}, "/c": {"post": operation()}})
        found = rules_of(diff_documents(old, new))
        self.assertIn("path-removed", found)
        self.assertIn("path-added", found)

    def test_operation_removed_added(self):
        old = spec({"/a": {"get": operation(), "delete": operation()}})
        new = spec({"/a": {"get": operation(), "post": operation()}})
        found = rules_of(diff_documents(old, new))
        self.assertEqual({"operation-removed", "operation-added"} & found,
                         {"operation-removed", "operation-added"})

    def test_deprecation_and_operation_id(self):
        old = spec(one_path(operation(operationId="getThings")))
        new = spec(one_path(operation(operationId="fetchThings", deprecated=True)))
        found = rules_of(diff_documents(old, new))
        self.assertIn("operation-deprecated", found)
        self.assertIn("operation-id-changed", found)

    def test_docs_change_is_info_only(self):
        old = spec(one_path(operation(summary="A")))
        new = spec(one_path(operation(summary="B")))
        findings = diff_documents(old, new)
        self.assertEqual([f.severity for f in findings], ["info"])

    def test_server_removed(self):
        old = spec(one_path(operation()), servers=[{"url": "https://a"}, {"url": "https://b"}])
        new = spec(one_path(operation()), servers=[{"url": "https://b"}])
        self.assertIn("server-removed", rules_of(diff_documents(old, new)))

    def test_identical_documents_have_no_findings(self):
        doc = spec(one_path(operation({"type": "object",
                                       "properties": {"id": {"type": "string"}}})))
        self.assertEqual(diff_documents(doc, copy.deepcopy(doc)), [])

    def test_status_removed_added_and_headers(self):
        old_op = operation()
        old_op["responses"]["404"] = {"description": "no"}
        old_op["responses"]["200"]["headers"] = {"ETag": {"schema": {"type": "string"}}}
        new_op = operation()
        new_op["responses"]["429"] = {"description": "slow down"}
        found = rules_of(diff_documents(spec(one_path(old_op)), spec(one_path(new_op))))
        self.assertTrue({"response-status-removed", "response-status-added",
                         "response-header-removed"} <= found)

    def test_media_type_removed(self):
        old_op = operation()
        old_op["responses"]["200"]["content"]["text/csv"] = {"schema": {"type": "string"}}
        found = rules_of(diff_documents(spec(one_path(old_op)),
                                        spec(one_path(operation()))))
        self.assertIn("response-media-type-removed", found)


class ParameterTests(unittest.TestCase):
    def _diff(self, old_params, new_params):
        return diff_documents(
            spec(one_path(operation(parameters=old_params))),
            spec(one_path(operation(parameters=new_params))))

    def test_required_parameter_added_is_breaking(self):
        findings = self._diff([], [{"name": "q", "in": "query", "required": True,
                                    "schema": {"type": "string"}}])
        self.assertEqual(findings[0].rule, "parameter-added-required")
        self.assertEqual(findings[0].severity, "breaking")

    def test_optional_parameter_added_is_safe(self):
        findings = self._diff([], [{"name": "q", "in": "query",
                                    "schema": {"type": "string"}}])
        self.assertEqual(findings[0].severity, "safe")

    def test_parameter_removed(self):
        findings = self._diff([{"name": "q", "in": "query",
                                "schema": {"type": "string"}}], [])
        self.assertIn("parameter-removed", rules_of(findings))

    def test_parameter_became_required(self):
        before = [{"name": "q", "in": "query", "schema": {"type": "string"}}]
        after = [{"name": "q", "in": "query", "required": True,
                  "schema": {"type": "string"}}]
        self.assertIn("parameter-became-required", rules_of(self._diff(before, after)))

    def test_parameter_location_move_is_one_finding(self):
        before = [{"name": "token", "in": "query", "schema": {"type": "string"}}]
        after = [{"name": "token", "in": "header", "schema": {"type": "string"}}]
        found = rules_of(self._diff(before, after))
        self.assertIn("parameter-location-changed", found)
        self.assertNotIn("parameter-removed", found)

    def test_path_level_parameters_are_inherited(self):
        old = spec({"/a": {"parameters": [{"name": "q", "in": "query",
                                           "schema": {"type": "string"}}],
                           "get": operation()}})
        new = spec({"/a": {"get": operation()}})
        self.assertIn("parameter-removed", rules_of(diff_documents(old, new)))

    def test_parameter_schema_tightening_is_request_direction(self):
        before = [{"name": "n", "in": "query",
                   "schema": {"type": "integer", "maximum": 100}}]
        after = [{"name": "n", "in": "query",
                  "schema": {"type": "integer", "maximum": 10}}]
        findings = self._diff(before, after)
        self.assertIn("request-constraint-tightened", rules_of(findings))


class SecurityTests(unittest.TestCase):
    def test_auth_now_required(self):
        old = spec(one_path(operation(security=[])))
        new = spec(one_path(operation(security=[{"bearer": []}])))
        self.assertIn("security-requirement-added",
                      rules_of(diff_documents(old, new)))

    def test_adding_an_alternative_is_not_breaking(self):
        old = spec(one_path(operation(security=[{"bearer": []}])))
        new = spec(one_path(operation(security=[{"bearer": []}, {"apiKey": []}])))
        self.assertNotIn("security-requirement-added",
                         rules_of(diff_documents(old, new)))

    def test_replacing_scheme_is_breaking(self):
        old = spec(one_path(operation(security=[{"bearer": []}])))
        new = spec(one_path(operation(security=[{"oauth": []}])))
        self.assertIn("security-requirement-added",
                      rules_of(diff_documents(old, new)))

    def test_scope_added(self):
        old = spec(one_path(operation(security=[{"oauth": ["read"]}])))
        new = spec(one_path(operation(security=[{"oauth": ["read", "write"]}])))
        self.assertIn("security-scope-added", rules_of(diff_documents(old, new)))

    def test_global_security_applies(self):
        old = spec(one_path(operation()))
        new = spec(one_path(operation()), security=[{"bearer": []}])
        self.assertIn("security-requirement-added",
                      rules_of(diff_documents(old, new)))

    def test_scheme_removed(self):
        old = spec(one_path(operation()))
        old.data["components"] = {"securitySchemes": {"bearer": {"type": "http"}}}
        self.assertIn("security-scheme-removed",
                      rules_of(diff_documents(old, spec(one_path(operation())))))


class SchemaDirectionTests(unittest.TestCase):
    def check(self, old, new, direction, rule, severity):
        results = diff_schemas(old, new, direction)
        ids = [r[0] for r in results]
        self.assertIn(rule, ids, results)
        self.assertEqual(RULES[rule].severity, severity)

    def test_response_property_removed_breaking_request_risky(self):
        old = {"type": "object", "properties": {"a": {"type": "string"}}}
        new = {"type": "object", "properties": {}}
        self.check(old, new, "response", "response-property-removed", "breaking")
        self.check(old, new, "request", "request-property-removed", "risky")

    def test_required_property_added_request_breaking_response_safe(self):
        old = {"type": "object", "properties": {}}
        new = {"type": "object", "required": ["a"],
               "properties": {"a": {"type": "string"}}}
        self.check(old, new, "request", "request-property-added-required", "breaking")
        self.check(old, new, "response", "response-property-added-required", "safe")

    def test_property_became_optional_response_breaking(self):
        old = {"type": "object", "required": ["a"],
               "properties": {"a": {"type": "string"}}}
        new = {"type": "object", "properties": {"a": {"type": "string"}}}
        self.check(old, new, "response", "response-property-became-optional", "breaking")
        self.check(old, new, "request", "request-property-became-optional", "safe")

    def test_nullable_both_directions(self):
        plain, nullable = {"type": "string"}, {"type": "string", "nullable": True}
        self.check(plain, nullable, "response", "response-nullable-added", "breaking")
        self.check(nullable, plain, "request", "request-nullable-removed", "breaking")

    def test_openapi_31_null_type(self):
        self.check({"type": "string"}, {"type": ["string", "null"]},
                   "response", "response-nullable-added", "breaking")

    def test_type_changed_and_widened(self):
        self.check({"type": "string"}, {"type": "integer"},
                   "response", "response-type-changed", "breaking")
        self.check({"type": "integer"}, {"type": "number"},
                   "request", "request-type-widened", "safe")
        self.check({"type": "number"}, {"type": "integer"},
                   "request", "request-type-narrowed", "breaking")

    def test_enum_value_removed_request_breaking(self):
        self.check({"type": "string", "enum": ["a", "b"]},
                   {"type": "string", "enum": ["a"]},
                   "request", "request-enum-value-removed", "breaking")

    def test_enum_value_added_response_risky(self):
        self.check({"type": "string", "enum": ["a"]},
                   {"type": "string", "enum": ["a", "b"]},
                   "response", "response-enum-value-added", "risky")

    def test_enum_constraint_introduced(self):
        self.check({"type": "string"}, {"type": "string", "enum": ["a"]},
                   "request", "request-enum-constraint-added", "breaking")

    def test_constraints_tightened_and_loosened(self):
        self.check({"type": "string", "maxLength": 100},
                   {"type": "string", "maxLength": 10},
                   "request", "request-constraint-tightened", "breaking")
        self.check({"type": "string", "maxLength": 10},
                   {"type": "string", "maxLength": 100},
                   "response", "response-constraint-loosened", "risky")
        self.check({"type": "array"}, {"type": "array", "minItems": 1},
                   "request", "request-constraint-tightened", "breaking")

    def test_pattern_and_format(self):
        self.check({"type": "string", "pattern": "^a+$"},
                   {"type": "string", "pattern": "^b+$"},
                   "request", "request-pattern-changed", "risky")
        self.check({"type": "string", "format": "date"},
                   {"type": "string", "format": "date-time"},
                   "response", "response-format-changed", "risky")

    def test_additional_properties_closed(self):
        self.check({"type": "object"},
                   {"type": "object", "additionalProperties": False},
                   "request", "request-additional-properties-closed", "breaking")

    def test_nested_and_array_locations(self):
        old = {"type": "array", "items": {"type": "object", "properties": {
            "owner": {"type": "object", "properties": {"name": {"type": "string"}}}}}}
        new = copy.deepcopy(old)
        del new["items"]["properties"]["owner"]["properties"]["name"]
        results = diff_schemas(old, new, "response")
        self.assertEqual(results[0][1], "[].owner.name")

    def test_composition_flagged_not_guessed(self):
        old = {"oneOf": [{"type": "string"}, {"type": "integer"}]}
        new = {"oneOf": [{"type": "string"}]}
        self.check(old, new, "response", "response-composition-changed", "risky")

    def test_default_and_deprecated(self):
        self.check({"type": "integer", "default": 20},
                   {"type": "integer", "default": 50},
                   "request", "request-default-changed", "risky")
        self.check({"type": "string"}, {"type": "string", "deprecated": True},
                   "response", "response-property-deprecated", "risky")

    def test_catalog_is_complete_and_consistent(self):
        self.assertGreaterEqual(len(RULES), 80)
        for rule in RULES.values():
            self.assertTrue(rule.rationale and rule.action and rule.title)


class RefTests(unittest.TestCase):
    def test_ref_resolution_and_reuse(self):
        schemas_old = {"Thing": {"type": "object",
                                 "properties": {"id": {"type": "string"}}}}
        schemas_new = {"Thing": {"type": "object", "properties": {}}}
        paths = {f"/t{i}": {"get": operation({"$ref": "#/components/schemas/Thing"})}
                 for i in range(5)}
        findings = diff_documents(spec(paths, schemas_old),
                                  spec(copy.deepcopy(paths), schemas_new))
        removed = [f for f in findings if f.rule == "response-property-removed"]
        self.assertEqual(len(removed), 5)   # once per affected operation

    def test_recursive_schema_terminates(self):
        def tree(extra):
            props = {"name": {"type": "string"},
                     "children": {"type": "array",
                                  "items": {"$ref": "#/components/schemas/Node"}}}
            props.update(extra)
            return {"Node": {"type": "object", "properties": props}}
        paths = one_path(operation({"$ref": "#/components/schemas/Node"}))
        findings = diff_documents(
            spec(paths, tree({"old_field": {"type": "string"}})),
            spec(copy.deepcopy(paths), tree({})))
        self.assertIn("response-property-removed", rules_of(findings))

    def test_allof_flattening(self):
        old = {"allOf": [{"type": "object", "required": ["id"],
                          "properties": {"id": {"type": "string"}}},
                         {"type": "object",
                          "properties": {"name": {"type": "string"}}}]}
        new = {"type": "object", "required": ["id"],
               "properties": {"id": {"type": "string"}}}
        results = diff_schemas(old, new, "response")
        self.assertIn("response-property-removed", [r[0] for r in results])

    def test_missing_ref_is_a_clear_error(self):
        doc = spec(one_path(operation({"$ref": "#/components/schemas/Nope"})))
        with self.assertRaises(SpecError):
            diff_documents(doc, spec(one_path(operation())))

    def test_external_ref_is_never_fetched(self):
        doc = spec()
        with self.assertRaises(SpecError) as ctx:
            doc.deref({"$ref": "https://example.com/schema.json"})
        self.assertIn("bundle", str(ctx.exception))

    def test_circular_ref_chain(self):
        doc = spec({}, {"A": {"$ref": "#/components/schemas/B"},
                        "B": {"$ref": "#/components/schemas/A"}})
        with self.assertRaises(SpecError):
            doc.deref({"$ref": "#/components/schemas/A"})

    def test_ref_siblings_merge(self):
        doc = spec({}, {"A": {"type": "string"}})
        merged = doc.deref({"$ref": "#/components/schemas/A", "nullable": True})
        self.assertEqual(merged, {"type": "string", "nullable": True})


class LoaderTests(unittest.TestCase):
    def test_yaml_document(self):
        doc = parse_document(
            "openapi: 3.1.0\ninfo: {title: Y, version: '1'}\npaths: {}\n",
            suffix=".yaml")
        self.assertEqual(doc.title, "Y")

    def test_swagger_2_rejected_with_guidance(self):
        with self.assertRaises(SpecError):
            parse_document('{"swagger": "2.0", "paths": {}}', suffix=".json")

    def test_invalid_json(self):
        with self.assertRaises(SpecError):
            parse_document("{nope", suffix=".json")

    def test_missing_paths(self):
        with self.assertRaises(SpecError):
            parse_document('{"openapi": "3.0.0"}', suffix=".json")


if __name__ == "__main__":
    unittest.main()


class PathTemplateRenameTests(unittest.TestCase):
    def _op(self, param_name, param_schema=None, status="200"):
        return {"parameters": [{"name": param_name, "in": "path",
                                "required": True,
                                "schema": param_schema or {"type": "integer"}}],
                "responses": {status: {"description": "ok"}}}

    def test_rename_is_risky_not_removed_added(self):
        old = spec({"/pets/{petId}": {"get": self._op("petId")}})
        new = spec({"/pets/{name}": {"get": self._op("name")}})
        findings = diff_documents(old, new)
        self.assertEqual([f.rule for f in findings], ["path-template-renamed"])
        self.assertEqual(findings[0].severity, "risky")
        self.assertEqual(findings[0].detail["renames"], [["petId", "name"]])

    def test_inner_changes_still_diffed_across_rename(self):
        old = spec({"/pets/{petId}": {"get": self._op("petId")}})
        new = spec({"/pets/{name}": {"get": self._op(
            "name", {"type": "string"}, status="201")}})
        found = rules_of(diff_documents(old, new))
        self.assertIn("path-template-renamed", found)
        self.assertIn("response-status-removed", found)
        self.assertIn("request-type-changed", found)
        self.assertNotIn("parameter-removed", found)
        self.assertNotIn("parameter-added-required", found)

    def test_ambiguous_template_keeps_removed_added(self):
        old = spec({"/a/{x}": {"get": self._op("x")},
                    "/a/{y}": {"get": self._op("y")}})
        new = spec({"/a/{z}": {"get": self._op("z")}})
        found = rules_of(diff_documents(old, new))
        self.assertIn("path-removed", found)
        self.assertIn("path-added", found)
        self.assertNotIn("path-template-renamed", found)

    def test_static_segment_change_is_not_a_rename(self):
        old = spec({"/pets/{petId}": {"get": self._op("petId")}})
        new = spec({"/animals/{petId}": {"get": self._op("petId")}})
        found = rules_of(diff_documents(old, new))
        self.assertEqual(found, {"path-removed", "path-added"})
