# Changelog

## 1.3.0 — 2026-12-27

- Policy-weakening gate: `openapi-impact-guardian gate --baseline
  --candidate [--allow-weakening] [--format text|json]` fails (exit 1)
  naming every weakening vs the baseline policy — `fail_on` lowered,
  breaking/risky budget raised or removed, `fail_on_used_breaking`
  dropped, waiver added or expiry extended. Strengthening always
  passes. Policies are now strict-validated (unknown keys, negative or
  boolean budgets, non-boolean flags refused, exit 2). Composite action
  gains baseline-policy/candidate-policy gate mode; CI runs it.
  Measured before: on 1.2.0 `gate` was an invalid choice and a
  `fail_on: never` policy flipped the bookstore audit FAIL -> PASS
  silently. Exit-code matrix in `docs/ci-gate.json`, reproduce with
  `scripts/ci_gate_benchmark.py`. Residual: policy-vs-policy only;
  waiver identity is rule+path+method, so broadening any of them shows
  as an added waiver.

## 1.2.0 — 2026-12-26

- Outbound contracts are now diffed: top-level `webhooks` (3.1),
  `x-webhooks` (3.0, GitHub REST style), and operation `callbacks`.
  Payload schemas diff in the provider-to-consumer (response) direction,
  so a removed payload property is breaking; outbound parameters
  (event/delivery/signature headers) and receiver responses are compared
  too. Response-header schemas and `required` changes are now diffed.
  Webhook-only 3.1 documents (no `paths`) load instead of being rejected.
  Measured on the GitHub REST description (278 `x-webhooks`, previously
  invisible): three seeded breaking edits went from 0 findings (1.1.0,
  measured before the fix) to 3 breaking findings; identical documents
  still produce 0. Numbers in `docs/outbound.json`; reproduce with
  `scripts/outbound_benchmark.py <spec.json>`.
- Rule catalog grows 85 -> 101.

## 1.1.0 — 2026-12-24

- Path-template variable renames (`/pets/{petId}` -> `/pets/{name}`) are now
  matched by normalized template and reported once as the new risky rule
  `path-template-renamed`, instead of a breaking `path-removed` plus
  `path-added`. Operations under a renamed path are diffed across the pair,
  with path parameters matched by template position. Ambiguous template
  groups (two paths sharing one normalized template) still report
  removed/added rather than guessing. Declared-consumer evidence matches
  manifests written against the old variable name. Measured in
  `docs/path-template.json`; reproduce with
  `scripts/path_template_benchmark.py`.
- Rule catalog grows 84 -> 85. The pinned GitHub old->new headline counts
  are unchanged (1,961 findings; that pair contains no template renames).

## 1.0.0

- Initial release: direction-aware semantic diff, traffic blast radius,
  declared consumers, waivers, payload replay, HTML/JSON/SARIF/migration
  outputs, composite GitHub Action.
