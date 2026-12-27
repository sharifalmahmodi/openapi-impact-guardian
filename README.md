# OpenAPI Impact Guardian

**Know who an OpenAPI change breaks before you ship it.**

OpenAPI Impact Guardian is a fully local, open-source Python tool that joins
four kinds of evidence that are usually reviewed separately:

1. a **direction-aware semantic diff** of two OpenAPI 3.0/3.1 contracts;
2. **privacy-safe traffic aggregates** from JSONL, CSV, HAR, or Apache/Nginx logs;
3. **declared consumer manifests** saying which services read or send which fields;
4. **recorded payload verification** against the proposed contract.

It then applies a release policy with owner-and-expiry waivers and produces a
terminal verdict, HTML report, JSON, SARIF for GitHub Code Scanning, and a
Markdown migration guide with a concrete consumer action for every breaking
or risky finding.

No account, hosted engine, telemetry, or network access is involved in an
audit. The only runtime dependency is PyYAML.

![Real GitHub REST API audit overview](docs/screenshots/01-real-github-overview.png)

*Actual output from the reproducible real-spec run described below: two
commit-pinned GitHub REST API descriptions, 367 days apart.*

## Why this problem is current

Breaking API changes are not rare edge cases, and version numbers are weak
protection:

- Postman's 2025 State of the API survey of more than 5,700 developers,
  architects, and executives found that only **17%** of teams reported
  contract testing, while **60%** version APIs and only **26%** use semantic
  versioning. It is a self-selected industry survey, so the figures are
  directional rather than a census.
  ([Postman, 2025](https://voyager.postman.com/doc/postman-state-of-the-api-report-2025.pdf))
- A 2024 study of **3,075 Web APIs** and **132,909 commits** reported, in its
  best case, only **517 APIs** that consistently released major upgrades when
  introducing breaking changes, while **1,970 APIs** would not always
  correctly inform clients about breaking changes in minor or patch upgrades.
  ([Serbout & Pautasso, 2024](https://souhaila-serbout.me/pdfs/2024_APIACE_ICWE_VersioningVsChange.pdf))
- An ICSME study of 2,224 OpenAPI specifications found that, among **251 API
  versions that introduced breaking changes, 87.3% had deprecated no
  operations in the previous version**.
  ([Yasmin, Tian & Yang, 2020](https://ar5iv.labs.arxiv.org/html/2008.12808))

A severity count alone still does not answer the release question. Removing
a field from an endpoint nobody calls, removing one that a mobile app reads,
and tightening a request limit used by 40 clients are different decisions.
This project keeps those evidence types separate and auditable instead of
collapsing them into an unexplained risk number.

## Measured run on a large real API

The headline test is not a synthetic pet store. It compares two unedited,
commit-pinned snapshots of GitHub's official REST API OpenAPI description
from [`github/rest-api-description`](https://github.com/github/rest-api-description)
(MIT licence, Copyright © 2020 GitHub):

| | Old | New |
|---|---:|---:|
| Commit | `8fcf2850bf7699b117f63cd2f385f792dde1d760` | `327d59ae6e66587352cfc71d0d669fb0f971b5fc` |
| Commit date | 2025-12-12 | 2026-12-15 |
| File size | 11,707,826 bytes | 14,637,011 bytes |
| SHA-256 | `5676650d…33ac55ac` | `a55b57fc…cd279d6d` |
| OpenAPI | 3.0.3 | 3.0.3 |
| Paths | 731 | 853 |
| Operations under `paths` | 1,106 | 1,301 |
| Component schemas | 904 | 1,023 |
| Internal `$ref`s | 9,453 | 11,070 |

The specs are not vendored here. `scripts/fetch_real_specs.py` downloads the
exact pinned files and refuses to write them if either full SHA-256 differs.

Result on 15 December 2026:

- **1,961 findings:** 211 breaking, 252 risky, 1,416 safe, 82 documentation-only.
- Largest breaking classes: 127 response fields became nullable, 31 paths
  were removed, 15 documented response statuses were removed, and 15 request
  constraints were tightened.
- Largest risky classes: 81 response enum values added, 70 response statuses
  added, and 56 `oneOf`/`anyOf` composition changes flagged for human review.
- Analysis time recorded in the report: **0.736 seconds** on the development
  VM. That is a measured run, not a cross-machine benchmark.
- `x-webhooks` were excluded; operation counts cover HTTP methods under
  `paths` only.
- Counts are findings at contract locations. A changed component reused by
  several operations can therefore appear once per affected operation; the
  total is not a count of unique root causes.

A sample was checked manually against both source documents:

- GitHub Classroom assignment/classroom operations lost their 200/404
  responses, gained deprecation, and the new document describes the closed
  endpoints with 410.
- `team_discussions` really disappeared from the app-permissions schema.
- The code-security configuration `description` really changed from a plain
  string to `nullable: true`.
- `/enterprises/{enterprise}/teams` is present in the old document and absent
  in the new one.
- Code-scanning analysis changed its SARIF media type from
  `application/json+sarif` to `application/sarif+json`, so removal of the old
  media type is a real negotiation change.

![Real breaking findings](docs/screenshots/02-real-breaking-findings.png)

*The same real GitHub run. These are contract findings, not a claim that
GitHub broke production clients: a public description can document planned,
versioned, or already-announced changes.*

Reproduce it:

```bash
python scripts/fetch_real_specs.py real-specs
openapi-impact-guardian audit real-specs/github-rest-old.json real-specs/github-rest-new.json \
  --html report.html --json report.json \
  --sarif report.sarif --migration migration.md
```

The command exits `1`, correctly, because the default policy gates on
unwaived breaking findings.

## What the semantic diff understands

The catalog contains **101 stable rules**, each with one severity, a rationale,
and a consumer action. Run `openapi-impact-guardian rules` or
`openapi-impact-guardian explain response-nullable-added`.

Coverage includes:

- paths, operations, deprecation/sunset signals, `operationId`, servers;
- path-template variable renames matched by normalized template (below);
- security schemes, OR-of-AND security requirements, and OAuth scopes;
- path/query/header/cookie parameters, moves, and requiredness;
- request bodies, media types, response statuses, headers, and media types;
- object properties and requiredness, nested objects, arrays, and
  `additionalProperties`;
- types, integer/number widening and narrowing, OpenAPI 3.0 `nullable`, and
  3.1 `type: [..., "null"]`;
- enums/constants, numeric/string/array/object bounds, patterns, formats,
  defaults, `readOnly`/`writeOnly`, and deprecated fields;
- local `$ref` chains, recursive schemas, flattened `allOf`, and explicitly
  flagged `oneOf`/`anyOf` variant changes.

Direction is part of the rule, not a display label. For example:

| Change | Request | Response |
|---|---|---|
| Property removed | risky | breaking |
| Required property added | breaking | safe |
| Property became optional | safe | breaking |
| Field became nullable | safe | breaking |
| Enum value removed | breaking | safe |
| Enum value added | safe | risky |
| Constraint tightened | breaking | safe |
| Constraint loosened | safe | risky |

Security uses OpenAPI semantics too: adding another acceptable credential
alternative is not misreported as breaking, while removing every previously
sufficient credential set is.

At large scale, schema comparison is memoized by `($ref, $ref, direction)`
and returns relative findings, so a component reused by hundreds of
operations is analysed once and instantiated at each affected location.
Recursive schemas terminate through an in-progress pair set.

### 1.1.0: path-template renames are not removals

OpenAPI treats `/pets/{petId}` and `/pets/{name}` as the same templated
path: the wire contract is unchanged and only generated-SDK parameter
names move. Before 1.1.0 the differ matched path strings exactly, so a
rename was reported as a breaking `path-removed` plus `path-added` — and
operations under the renamed path were never diffed at all, hiding real
changes inside it.

Measured on the pinned GitHub REST description above (853 paths, 779
templated) with every template variable renamed in a copy
(`scripts/path_template_benchmark.py`, numbers in
`docs/path-template.json`): before, **779 false breaking removals** and a
seeded inner response-status removal was missed; after, **775 risky
`path-template-renamed`** findings, operations diffed across each pair
with path parameters matched by template position, and only **4**
removals remain — two real templates (`/orgs/{}/attestations/{}` and
`/users/{}/attestations/{}`) each name two distinct paths in that spec,
so ambiguous groups stay removed/added rather than guessed. The
old-to-new headline counts above are unchanged: that pair contains no
template renames.

![Path-template rename benchmark output](docs/screenshots/04-path-template-rename.png)

*Rendering of the real benchmark output above (agent-rendered image,
numbers from the run).*

### 1.2.0: outbound contracts (webhooks, callbacks, header schemas)

The differ used to walk only `paths`: top-level `webhooks` (3.1),
`x-webhooks` (3.0), operation `callbacks`, and response-header schemas were
never compared, and a webhook-only 3.1 document was rejected for having no
`paths`. Payloads are produced by the provider and read by the consumer, so
they now diff in the response direction — a removed payload property is
breaking, exactly like a removed response property — and outbound
parameters (event, delivery, and signature headers) get their own rules.

Measured on the GitHub REST description fetched 2026-12-26
(`scripts/outbound_benchmark.py`, numbers in `docs/outbound.json`): the
spec carries **278 `x-webhook` operations** that were invisible before.
Three seeded breaking edits — removing the
`branch-protection-configuration-disabled` webhook, removing the `action`
payload property from `branch-protection-configuration-enabled`, and
changing the `Link` response-header schema type on
`GET /agents/automations` — produced **0 findings on 1.1.0** (measured
before the fix) and **3 breaking findings on 1.2.0**, each at its exact
location. Identical documents still produce 0 findings. The rule catalog
grows 85 -> 101.

![Outbound-contract benchmark output](docs/screenshots/05-outbound-contracts.png)

*Rendering of the real benchmark output above (agent-rendered image,
numbers from the run).*

## Traffic blast radius without storing traffic secrets

```bash
openapi-impact-guardian audit old.json new.json \
  --usage traffic.jsonl \
  --consumers consumers.yml \
  --policy policy.yml \
  --html report.html --json report.json --migration migration.md
```

Supported usage inputs are JSONL/NDJSON, CSV, HAR 1.2, and Apache/Nginx
common or combined access logs. Concrete URLs are matched to the most
specific OpenAPI template (`/users/me` wins over `/users/{id}`), with calls,
hashed clients, statuses, and last-seen time aggregated per operation.

Privacy is structural:

- raw paths, query strings, and query values are discarded during parsing;
- HAR headers, cookies, and bodies are never read;
- client IDs, API keys, and IPs are stored only as truncated SHA-256 hashes;
- unmatched traffic is counted, not retained;
- external `$ref`s are never fetched, avoiding an SSRF path in CI.

The explainable score is:

```text
severity weight × (1 + log10(calls + 1))
                × (1 + log10(clients + 1) / 2)
                × recency factor
```

Every component is emitted in JSON. Log scaling ranks hot endpoints first
without letting one endpoint erase the rest of the report.

![Blast radius and declared consumers in the bundled example](docs/screenshots/03-blast-radius-example.png)

*Bundled bookstore example. Its traffic and consumer manifest are synthetic
and labelled as examples; no public GitHub consumer logs exist for the real
run, so none were invented.*

## Declared consumers: evidence logs cannot provide

Access logs prove an operation was called, not which response fields were
read. A version-controlled manifest can declare that missing half:

```yaml
consumers:
  - name: mobile-app
    operations:
      - method: GET
        path: /books/{book_id}
        reads: [id, title, subtitle, warehouse_code]
        headers: [X-Rate-Limit]
  - name: checkout-web
    operations:
      - method: POST
        path: /orders
        sends: [book_id, quantity, coupon]
        reads: [id, total, state]
```

The matcher distinguishes `declared-field`, `declared-parameter`,
`declared-header`, and `declared-operation` evidence. A newly required field
matches declared callers even though they do not send it yet; an undeclared
response field is not attributed to a service. Most importantly, **absence
from a manifest never downgrades or suppresses a finding**. Manifests name
known impact; they do not prove unknown consumers are safe.

In the bundled example, 12 breaking/risky findings name one or more of
`mobile-app`, `catalog-sync`, and `checkout-web`, while the remaining
findings stay visible and gated.

## Policy, waivers, and recorded payloads

A waiver must have a rule, scope, owner, reason, and expiry:

```yaml
fail_on: breaking
fail_on_used_breaking: true
waivers:
  - rule: path-removed
    path: /legacy/*
    owner: platform-team
    reason: Removal announced two quarters ago; remaining clients notified.
    expires: 2027-03-31
```

Expired waivers stop suppressing and are reported by owner and date. Policies
also support breaking/risky budgets and a harder gate for breaking findings
on endpoints with supplied traffic.

Recorded samples can be replayed against the proposed contract:

```bash
openapi-impact-guardian verify examples/bookstore-v2.json examples/samples.jsonl
```

Samples are JSONL objects such as
`{"method":"GET","path":"/books/bk1","status":200,"body":{...}}`.
The validator intentionally implements a scoped JSON-Schema subset: refs,
types, required fields, properties, enums/constants, bounds, patterns,
additional properties, arrays, and `allOf`/`oneOf`/`anyOf`. It does not claim
to be a complete JSON Schema draft implementation.

Exit codes are stable: `0` passed, `1` policy/sample failure, `2` invalid
input or another audit error.

### 1.3.0: the policy itself is gated

A breaking change must not ship by quietly weakening the policy that would
have caught it in the same pull request. Measured on 1.2.0: `gate` was an
invalid choice, and replacing the example policy with `fail_on: never`
flipped the bookstore audit from FAIL (10 unwaived breaking) to PASS,
silently. Now:

```bash
openapi-impact-guardian gate \
  --baseline examples/ci-gate/baseline-policy.yml \
  --candidate examples/ci-gate/regressed-policy.yml
# WEAKENING  fail_on weakened breaking -> never
# WEAKENING  max_breaking budget removed (was 0)
# ... 6 named weakenings, exit 1
```

Every weakening dimension is named (`fail_on` lowered, budgets raised or
removed, `fail_on_used_breaking` dropped, waiver added or expiry
extended); strengthening always passes; `--allow-weakening` is the explicit
reviewed escape. Policies are strict-validated — unknown keys and invalid
budgets are refused (exit 2). The composite action takes
`baseline-policy`/`candidate-policy` for the same check in CI. Exit-code
matrix: `docs/ci-gate.json` (`scripts/ci_gate_benchmark.py`). Residual:
policy-vs-policy only, no audit is run; waiver identity is
rule+path+method, so broadening any of them appears as an added waiver.

![Policy-weakening gate output](docs/screenshots/06-policy-gate.png)

*Rendering of the real gate output above (agent-rendered image, numbers
from the run).*

## Install and run

Requires Python 3.10–3.12.

```bash
pip install .
openapi-impact-guardian --help

# Bundled example, including synthetic traffic and consumer declarations
openapi-impact-guardian audit examples/bookstore-v1.json examples/bookstore-v2.json \
  --usage examples/usage.example.jsonl \
  --consumers examples/consumers.yml \
  --policy examples/policy.yml \
  --html report.html --json report.json \
  --sarif report.sarif --migration migration.md

# Diff only
openapi-impact-guardian diff old.yaml new.yaml

# Auditable rule catalog
openapi-impact-guardian rules
openapi-impact-guardian explain request-property-added-required
```

Without installing:

```bash
pip install pyyaml
PYTHONPATH=src python -m openapi_impact_guardian rules
```

The repository also contains a composite GitHub Action (`action.yml`) with
inputs for the old/new documents, usage, consumers, policy, gate, and report
paths.

## Architecture

```text
src/openapi_impact_guardian/
  loader.py     JSON/YAML loading, local $ref resolution, cycle errors
  rules.py      101-rule catalog and request/response severity matrix
  diff.py       memoized semantic diff engine
  usage.py      log parsers, template matching, privacy-safe aggregation
  consumers.py  declared field/parameter/header/operation evidence
  policy.py     thresholds and time-bounded waivers
  gate.py       baseline-vs-candidate policy-weakening gate
  validator.py  recorded payload verification
  report.py     HTML, JSON, SARIF, Markdown migration guide
  cli.py        audit, diff, gate, rules, explain, verify
```

Spec and log content is always treated as data. YAML uses `safe_load`; HTML
output escapes document content; no spec expression or external reference is
executed or fetched.

## Tests

```bash
PYTHONPATH=src python -m unittest discover -s tests -v
```

**118 offline tests** cover both schema directions, structural and security
semantics, refs/cycles/recursion, `allOf`, malformed documents, all usage
formats and privacy properties, blast-radius components, consumer evidence,
waiver expiry, payload validation, report formats, HTML escaping, CLI output,
and exit codes. CI is configured for Python 3.10, 3.11, and 3.12.

## Alternatives and honest positioning

This is not the first or only usage-aware API tool, and the README should not
pretend otherwise.

| Tool | Strength | Difference here |
|---|---|---|
| [oasdiff](https://www.oasdiff.com/docs/migrate-from-optic) | Much deeper, mature Go diff; its documentation lists 813 checks, composed specs, stability levels, and PR annotations | This project has a smaller published catalog, but joins the diff to local traffic, declared fields, expiring waivers, payload replay, and migration actions in Python |
| [SpecShield](https://www.specshield.io/docs) | Direct competitor: usage import, blast radius, waivers, SARIF, deprecation workflows, and more log formats | This implementation keeps every included check and report in the local open-source CLI, adds a simple declared-field manifest and recorded-sample verification, and is Python-native; it has no hosted dashboard, registry, or auto-fix |
| [APImpact](https://pypi.org/project/apimpact/1.0.0/) | Broader contract formats — OpenAPI, GraphQL, protobuf, and JSON Schema — with breaking/warning classification and an optional consumer-graph lookup for blast radius | This project is OpenAPI-only and fully local: it joins the diff to traffic-log aggregates, a declared-field manifest, expiring waivers, and recorded-payload replay, with no consumer-graph service |
| [Pact](https://docs.pact.io/getting_started/how_pact_works) | Real consumer-driven contracts and provider verification | Stronger proof when consumers adopt it; this tool works from documents, logs, manifests, and samples without running the provider |
| [Spectral](https://github.com/stoplightio/spectral) | Excellent single-document style and governance linting | Complementary: Spectral does not replace a two-version semantic compatibility audit |
| Azure/OpenAPITools `openapi-diff` | Established CI diff tools in .NET/Node and Java ecosystems | This project focuses on combined consumer evidence and Python CI rather than diff breadth alone |

If maximum OpenAPI diff coverage is the only requirement, use oasdiff. If a
team can adopt consumer-driven contract tests everywhere, Pact gives stronger
provider proof. OpenAPI Impact Guardian is for Python teams that want one
auditable, offline release decision from the contract, traffic they already
have, fields services declare, and payloads they recorded.

This is an independent implementation and is not affiliated with similarly
named projects or any tool above.

## Known limits

- Structural analysis cannot see meaning changes, such as a price silently
  changing from cents to whole currency units.
- Access logs cannot prove a response field is unread. Sampled, filtered,
  stale, or single-node logs can make used endpoints look unused; traffic
  therefore ranks findings but does not erase severity.
- Consumer manifests can be incomplete. They name known impact only.
- `oneOf`/`anyOf` changes are flagged for review rather than proved
  compatible. Discriminator-specific reasoning is not implemented.
- External `$ref`s must be bundled before auditing.
- Ambiguous path templates (two paths differing only in variable names)
  are not rename-matched; they report removed/added for human review.
- Encoding objects and examples are not yet diffed. Parameter `content`
  schemas are also outside the current catalog. Webhook/callback security
  requirements are not compared.
- Regex subset relations are not guessed: a changed pattern is risky and
  requires review.
- The payload validator is a scoped schema subset, not full JSON Schema.
- No production adoption, customer, or accuracy percentage is claimed. The
  GitHub run demonstrates scale and reproducibility, and selected findings
  were manually checked; it is not a labelled precision/recall benchmark.

## Roadmap

- Compare against oasdiff on a labelled corpus and publish precision/recall
  and known misses.
- Import Pact consumer contracts as another declared-evidence source.
- Diff discriminators and encodings.
- Add ALB, Kong, Envoy, and cloud gateway log presets.
- Track deprecation drain across several dated usage windows.
- Publish signed releases and a PyPI package after the corpus evaluation.

## Development disclosure

This project was developed with AI assistance. The rule classifications,
examples, tests, real-spec measurements, and limitations are published so the
work can be inspected and reproduced rather than taken on trust.

## Licence

MIT. The optional real-spec fetch script downloads GitHub's MIT-licensed API
description from its official repository; those documents remain GitHub's.
