# Changelog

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
