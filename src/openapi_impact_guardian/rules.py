"""The rule catalog: one stable ID, one severity, one rationale per change.

Direction matters. The same schema edit is harmless in a request and fatal
in a response (and vice versa), because requests are produced by clients
and responses are consumed by them:

* **Narrowing what a request may contain** breaks existing callers.
* **Widening what a response may contain** — or removing what it used to
  guarantee — breaks existing readers.

Schema rules are therefore generated from an explicit matrix below, so the
classification of every direction/change pair is auditable in one place
instead of scattered through the diff engine. ``openapi-impact-guardian rules`` prints
this catalog; ``openapi-impact-guardian explain <id>`` prints one rule.
"""

from __future__ import annotations

from dataclasses import dataclass

from .models import BREAKING, INFO, RISKY, SAFE


@dataclass(frozen=True)
class Rule:
    id: str
    severity: str
    title: str
    rationale: str
    action: str          # what a consumer must do; used in migration guides


def _r(rule_id, severity, title, rationale, action):
    return Rule(rule_id, severity, title, rationale, action)


_STRUCTURAL = [
    _r("path-removed", BREAKING, "Path removed",
       "Every operation under the path stops existing; callers get 404.",
       "Stop calling this path or move to its replacement before upgrading."),
    _r("path-template-renamed", RISKY, "Path template variable renamed",
       "The templated path is wire-identical (OpenAPI treats "
       "/pets/{petId} and /pets/{name} as the same path), so existing "
       "callers keep working; generated SDKs rename the parameter, which "
       "is a source-level break for typed clients.",
       "Regenerate SDKs and update named-argument call sites; URLs and "
       "positional callers need no change."),
    _r("path-added", SAFE, "Path added",
       "New surface cannot break existing callers.",
       "No action required."),
    _r("operation-removed", BREAKING, "Operation removed",
       "The method is gone; callers get 404/405.",
       "Remove or replace calls to this operation."),
    _r("operation-added", SAFE, "Operation added",
       "New operation on an existing path is additive.",
       "No action required."),
    _r("operation-deprecated", RISKY, "Operation deprecated",
       "Deprecation is a removal announcement; the clock is running.",
       "Plan migration off this operation and watch the sunset date."),
    _r("operation-deprecation-removed", SAFE, "Deprecation lifted",
       "A previously deprecated operation is supported again.",
       "No action required."),
    _r("operation-id-changed", RISKY, "operationId changed",
       "Generated SDKs rename the method; source compatibility breaks even "
       "though the wire contract is unchanged.",
       "Regenerate SDKs and update call sites to the new name."),
    _r("docs-changed", INFO, "Documentation changed",
       "Summary/description text changed; no wire effect.",
       "No action required; re-read the docs if behaviour notes changed."),
    _r("server-removed", RISKY, "Server URL removed",
       "Clients pinned to the removed base URL may stop reaching the API.",
       "Point clients at a remaining server URL."),
    _r("server-added", SAFE, "Server URL added",
       "An additional base URL is additive.",
       "No action required."),
    _r("security-scheme-removed", BREAKING, "Security scheme removed",
       "Clients authenticating with this scheme can no longer authenticate.",
       "Migrate credentials to a remaining security scheme."),
    _r("security-scheme-added", SAFE, "Security scheme added",
       "An additional way to authenticate is additive.",
       "No action required."),
    _r("security-scheme-changed", RISKY, "Security scheme changed",
       "Type, location or flow URLs changed; existing tokens/headers may "
       "no longer be accepted as-is.",
       "Re-check how credentials are obtained and sent."),
    _r("security-requirement-added", BREAKING, "Authentication now required",
       "Previously anonymous (or differently authenticated) calls will be "
       "rejected with 401/403.",
       "Send credentials for the newly required scheme."),
    _r("security-requirement-removed", RISKY, "Authentication requirement removed",
       "Safe for callers, but an endpoint becoming public is a security "
       "review event, not a routine edit.",
       "Confirm the endpoint is intentionally public."),
    _r("security-scope-added", BREAKING, "OAuth scope added",
       "Existing tokens without the new scope will be rejected.",
       "Re-authorize tokens with the additional scope."),
    _r("security-scope-removed", SAFE, "OAuth scope removed",
       "Fewer scopes are required than before.",
       "No action required."),
    _r("parameter-removed", BREAKING, "Parameter removed",
       "Callers relying on it (filtering, pagination, versioning) silently "
       "lose that behaviour or are rejected.",
       "Stop sending the parameter and re-check the behaviour it controlled."),
    _r("parameter-added-required", BREAKING, "Required parameter added",
       "Existing calls do not send it and will fail validation.",
       "Send the new required parameter on every call."),
    _r("parameter-added-optional", SAFE, "Optional parameter added",
       "Optional inputs are additive.",
       "No action required."),
    _r("parameter-became-required", BREAKING, "Parameter became required",
       "Calls that omitted it will now fail validation.",
       "Always send this parameter."),
    _r("parameter-became-optional", SAFE, "Parameter became optional",
       "The server accepts strictly more than before.",
       "No action required."),
    _r("parameter-location-changed", BREAKING, "Parameter moved",
       "The same name in a different location (query/header/path/cookie) "
       "is a different wire contract.",
       "Send the parameter in its new location."),
    _r("request-body-added-required", BREAKING, "Required request body added",
       "Existing calls send no body and will fail validation.",
       "Send a request body matching the new schema."),
    _r("request-body-added-optional", SAFE, "Optional request body added",
       "Optional bodies are additive.",
       "No action required."),
    _r("request-body-removed", BREAKING, "Request body removed",
       "Data clients used to send is now ignored or rejected.",
       "Stop sending the body and re-check the behaviour it drove."),
    _r("request-body-became-required", BREAKING, "Request body became required",
       "Calls without a body will now fail validation.",
       "Always send a request body."),
    _r("request-body-became-optional", SAFE, "Request body became optional",
       "The server accepts strictly more than before.",
       "No action required."),
    _r("request-media-type-removed", BREAKING, "Request media type removed",
       "Clients sending this Content-Type get 415.",
       "Switch request encoding to a remaining media type."),
    _r("request-media-type-added", SAFE, "Request media type added",
       "More encodings are accepted than before.",
       "No action required."),
    _r("response-status-removed", BREAKING, "Response status removed",
       "A documented outcome disappeared; client branches for it are dead "
       "and the real outcome may now be something else.",
       "Remove handling for this status and check what replaces it."),
    _r("response-status-added", RISKY, "Response status added",
       "Clients with exhaustive status handling may hit an unhandled case.",
       "Handle the new status code explicitly."),
    _r("response-media-type-removed", BREAKING, "Response media type removed",
       "Clients negotiating this Accept type get 406 or a different body.",
       "Accept a remaining media type and adjust parsing."),
    _r("response-media-type-added", SAFE, "Response media type added",
       "More representations are available than before.",
       "No action required."),
    _r("response-header-removed", BREAKING, "Response header removed",
       "Clients reading it (rate limits, pagination, ETags) lose that data.",
       "Stop depending on this header."),
    _r("response-header-added", SAFE, "Response header added",
       "Additional headers are additive.",
       "No action required."),
    _r("response-header-became-optional", BREAKING, "Response header became optional",
       "A header clients assumed always present may now be absent.",
       "Handle this header being absent."),
    _r("response-header-became-required", SAFE, "Response header became required",
       "A stronger presence guarantee cannot break readers.",
       "No action required."),
    _r("webhook-removed", BREAKING, "Webhook removed",
       "An event consumers subscribed to will no longer be delivered.",
       "Stop depending on this event or move to its replacement."),
    _r("webhook-added", SAFE, "Webhook added",
       "A new event type is additive for existing consumers.",
       "No action required; subscribe if useful."),
    _r("webhook-operation-removed", BREAKING, "Webhook operation removed",
       "The delivery method for this event is gone.",
       "Update the receiver for the remaining delivery method."),
    _r("webhook-operation-added", SAFE, "Webhook operation added",
       "An additional delivery method is additive.",
       "No action required."),
    _r("callback-removed", BREAKING, "Callback removed",
       "An out-of-band notification consumers relied on will no longer fire.",
       "Stop depending on this callback or poll instead."),
    _r("callback-added", SAFE, "Callback added",
       "A new callback is additive for existing consumers.",
       "No action required; implement a receiver if useful."),
    _r("callback-operation-removed", BREAKING, "Callback operation removed",
       "The delivery method for this callback is gone.",
       "Update the receiver for the remaining delivery method."),
    _r("callback-operation-added", SAFE, "Callback operation added",
       "An additional delivery method is additive.",
       "No action required."),
    _r("outbound-parameter-removed", BREAKING, "Outbound parameter removed",
       "A header/query value the provider used to send with webhooks or "
       "callbacks (event name, delivery id, signature) is gone; receivers "
       "routing or verifying on it break.",
       "Stop routing/verifying on this parameter."),
    _r("outbound-parameter-added", RISKY, "Outbound parameter added",
       "Receivers with strict header handling may need to accept the new "
       "value the provider now sends.",
       "Accept the new parameter in your receiver."),
    _r("outbound-parameter-became-optional", BREAKING,
       "Outbound parameter became optional",
       "A value receivers assumed always sent may now be absent.",
       "Handle this parameter being absent."),
    _r("outbound-parameter-became-required", SAFE,
       "Outbound parameter became required",
       "A stronger presence guarantee cannot break receivers.",
       "No action required."),
    _r("outbound-payload-removed", BREAKING, "Outbound payload removed",
       "The webhook/callback body consumers parsed is no longer sent.",
       "Stop parsing a body for this event."),
    _r("outbound-payload-added", RISKY, "Outbound payload added",
       "Receivers may now get a body they did not expect.",
       "Accept and ignore or parse the new body."),
]

# (change, request severity, response severity, title, rationale, action)
_SCHEMA_MATRIX = [
    ("property-added-required", BREAKING, SAFE, "Required property added",
     "In a request, existing callers do not send it. In a response, a new "
     "always-present field is additive.",
     "Send the new required field (requests); no action for responses."),
    ("property-added-optional", SAFE, SAFE, "Optional property added",
     "Optional fields are additive in both directions.",
     "No action required."),
    ("property-removed", RISKY, BREAKING, "Property removed",
     "In a response, readers lose data they may depend on. In a request, "
     "strict servers reject the unknown field and lenient ones silently "
     "drop it — either way the behaviour it drove is gone.",
     "Stop reading/sending this field and re-check dependent logic."),
    ("property-became-required", BREAKING, SAFE, "Property became required",
     "Request callers that omitted it now fail; a response field that is "
     "always present is a stronger guarantee.",
     "Always send this field (requests)."),
    ("property-became-optional", SAFE, BREAKING, "Property became optional",
     "A response field clients assumed present may now be absent.",
     "Handle the field being absent (responses)."),
    ("type-changed", BREAKING, BREAKING, "Type changed",
     "The JSON type changed; serializers and typed clients break.",
     "Update types and (de)serialization for this field."),
    ("type-widened", SAFE, RISKY, "Type widened (integer to number)",
     "Requests may send more; response readers typed as integer may now "
     "receive fractions.",
     "Widen response field types to a floating-point type."),
    ("type-narrowed", BREAKING, SAFE, "Type narrowed (number to integer)",
     "Request callers sending fractions now fail; responses guarantee more.",
     "Send whole numbers only (requests)."),
    ("nullable-added", SAFE, BREAKING, "Field became nullable",
     "Response readers may now receive null where a value was guaranteed.",
     "Handle null for this field (responses)."),
    ("nullable-removed", BREAKING, SAFE, "Field no longer nullable",
     "Request callers sending null now fail validation.",
     "Never send null for this field (requests)."),
    ("enum-value-removed", BREAKING, SAFE, "Enum value removed",
     "Request callers sending the removed value now fail; responses "
     "produce a subset of what readers already handle.",
     "Stop sending the removed value (requests)."),
    ("enum-value-added", SAFE, RISKY, "Enum value added",
     "Response readers with exhaustive switches may hit an unknown value.",
     "Handle the new value, or add a tolerant default branch."),
    ("enum-constraint-added", BREAKING, SAFE, "Enum constraint introduced",
     "A free-form request field now accepts only listed values.",
     "Send only the listed values (requests)."),
    ("enum-constraint-removed", SAFE, RISKY, "Enum constraint removed",
     "Responses may now contain values outside the old list.",
     "Treat this field as free-form (responses)."),
    ("constraint-tightened", BREAKING, SAFE, "Validation constraint tightened",
     "Previously valid requests (length, range, item count) may now be "
     "rejected; tightened responses guarantee more.",
     "Bring sent values inside the new bounds (requests)."),
    ("constraint-loosened", SAFE, RISKY, "Validation constraint loosened",
     "Responses may now exceed bounds readers were built around.",
     "Re-check buffers, pagination and display limits (responses)."),
    ("pattern-changed", RISKY, RISKY, "Pattern changed",
     "A different regular expression accepts a different set of strings; "
     "subset relations between regexes are not decidable by inspection, so "
     "this is flagged for human review rather than guessed.",
     "Verify your values still match the new pattern."),
    ("format-changed", RISKY, RISKY, "Format changed",
     "Format (date-time, uuid, int64, ...) drives code generation and "
     "validation even when the JSON type is unchanged.",
     "Regenerate clients and re-check parsing of this field."),
    ("additional-properties-closed", BREAKING, SAFE, "Object closed to extra properties",
     "Request callers sending extra fields now fail strict validation.",
     "Send only documented fields (requests)."),
    ("additional-properties-opened", SAFE, RISKY, "Object opened to extra properties",
     "Responses may carry undocumented fields; strict deserializers that "
     "reject unknown fields will fail.",
     "Make response parsing tolerant of unknown fields."),
    ("default-changed", RISKY, RISKY, "Default value changed",
     "Callers relying on the old default get different behaviour without "
     "changing a byte of their code.",
     "Send the value explicitly if you depended on the old default."),
    ("property-deprecated", RISKY, RISKY, "Property deprecated",
     "Deprecation is a removal announcement for this field.",
     "Plan migration off this field."),
    ("composition-changed", RISKY, RISKY, "oneOf/anyOf composition changed",
     "The set of alternative shapes changed. Variant-level compatibility "
     "needs human review; this tool flags it instead of pretending to "
     "prove it.",
     "Review the new variants against your payloads."),
    ("access-changed", RISKY, RISKY, "readOnly/writeOnly changed",
     "A field moving between read-only and write-only changes where it "
     "may appear.",
     "Check where you send and read this field."),
]


def _build_catalog() -> dict[str, Rule]:
    catalog = {rule.id: rule for rule in _STRUCTURAL}
    for change, req, resp, title, rationale, action in _SCHEMA_MATRIX:
        for direction, severity in (("request", req), ("response", resp)):
            rule_id = f"{direction}-{change}"
            catalog[rule_id] = Rule(
                rule_id, severity, f"{title} ({direction})", rationale, action)
    return catalog


RULES: dict[str, Rule] = _build_catalog()


def get_rule(rule_id: str) -> Rule:
    try:
        return RULES[rule_id]
    except KeyError:
        raise KeyError(f"unknown rule id: {rule_id}") from None
