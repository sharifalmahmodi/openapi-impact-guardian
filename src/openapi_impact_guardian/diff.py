"""The semantic, direction-aware diff engine.

Design notes that matter at real-world scale (the measured run in the
README diffs two ~12-15 MB GitHub REST descriptions):

* Schema comparison is **memoized on ($ref, $ref, direction)** and returns
  findings relative to the schema root, so a component reused by 400
  operations is analysed once and instantiated per location.
* Recursive schemas (trees, linked structures) terminate via an
  in-progress set: re-entering the same pair adds no new information.
* ``allOf`` is flattened (properties merged, required unioned) because
  that is what it means; ``oneOf``/``anyOf`` variant changes are flagged
  for human review instead of being guessed at.
* Security requirements use real OpenAPI semantics — a list of
  alternatives (OR) of scheme sets (AND) — so adding an *alternative*
  login method is not misreported as breaking.
"""

from __future__ import annotations

import json
import re
from typing import Any, Optional

from .loader import Document
from .models import SEVERITY_RANK, Finding
from .rules import get_rule

# constraint -> True if a larger value is tighter
_LOWER_BOUNDS = ("minimum", "minLength", "minItems", "minProperties")
_UPPER_BOUNDS = ("maximum", "maxLength", "maxItems", "maxProperties")

Relative = tuple  # (rule_id, location_suffix, message, detail)

_TEMPLATE_VAR = re.compile(r"\{([^}/]+)\}")


def _template_vars(path: str) -> list[str]:
    return _TEMPLATE_VAR.findall(path)


def _normalized_template(path: str) -> str:
    return _TEMPLATE_VAR.sub("{}", path)


class Differ:
    def __init__(self, old: Document, new: Document):
        self.old = old
        self.new = new
        self.findings: list[Finding] = []
        self._memo: dict[tuple, list[Relative]] = {}
        self._in_progress: set[tuple] = set()

    # -- plumbing ---------------------------------------------------------- #
    def add(self, rule_id: str, location: str, message: str,
            path: Optional[str] = None, method: Optional[str] = None,
            detail: Optional[dict] = None) -> None:
        rule = get_rule(rule_id)
        self.findings.append(Finding(
            rule=rule_id, severity=rule.severity, location=location,
            message=message, path=path, method=method, detail=detail or {}))

    def run(self) -> list[Finding]:
        self._servers()
        self._security_schemes()
        self._paths()
        self._webhooks()
        seen: set[tuple] = set()
        unique: list[Finding] = []
        for finding in self.findings:
            key = (finding.rule, finding.location, finding.message)
            if key not in seen:
                seen.add(key)
                unique.append(finding)
        unique.sort(key=lambda f: (-SEVERITY_RANK[f.severity], f.path or "",
                                   f.method or "", f.rule, f.location))
        return unique

    # -- document level ------------------------------------------------------ #
    def _servers(self) -> None:
        def urls(doc: Document) -> set[str]:
            return {str(s.get("url")) for s in doc.data.get("servers") or []
                    if isinstance(s, dict) and s.get("url")}
        old, new = urls(self.old), urls(self.new)
        for url in sorted(old - new):
            self.add("server-removed", "servers", f"Server {url} was removed")
        for url in sorted(new - old):
            self.add("server-added", "servers", f"Server {url} was added")

    def _security_schemes(self) -> None:
        def schemes(doc: Document) -> dict[str, Any]:
            return (doc.data.get("components") or {}).get("securitySchemes") or {}
        old, new = schemes(self.old), schemes(self.new)
        for name in sorted(set(old) - set(new)):
            self.add("security-scheme-removed", f"securitySchemes.{name}",
                     f"Security scheme {name!r} was removed")
        for name in sorted(set(new) - set(old)):
            self.add("security-scheme-added", f"securitySchemes.{name}",
                     f"Security scheme {name!r} was added")
        for name in sorted(set(old) & set(new)):
            def shape(scheme: Any) -> str:
                scheme = scheme if isinstance(scheme, dict) else {}
                keep = {k: scheme.get(k) for k in
                        ("type", "scheme", "in", "name", "bearerFormat",
                         "openIdConnectUrl", "flows") if k in scheme}
                return json.dumps(keep, sort_keys=True, default=str)
            if shape(old[name]) != shape(new[name]):
                self.add("security-scheme-changed", f"securitySchemes.{name}",
                         f"Security scheme {name!r} changed definition")

    # -- paths and operations ------------------------------------------------ #
    def _paths(self) -> None:
        old_ops, new_ops = self.old.operations(), self.new.operations()
        old_paths, new_paths = set(self.old.paths), set(self.new.paths)
        removed, added = old_paths - new_paths, new_paths - old_paths
        # A renamed template variable (/pets/{petId} -> /pets/{name}) is
        # the same wire path, not a removal plus an addition. Match such
        # pairs by normalized template, but only when unambiguous: if two
        # removed (or added) paths share one template, guessing which
        # pairs with which could hide a real removal, so those stay
        # reported as removed/added.
        def by_template(paths):
            groups: dict[str, list[str]] = {}
            for path in paths:
                groups.setdefault(_normalized_template(path), []).append(path)
            return groups
        removed_groups, added_groups = by_template(removed), by_template(added)
        renamed: list[tuple[str, str]] = []
        for template in sorted(set(removed_groups) & set(added_groups)):
            if "{}" not in template:
                continue
            olds, news = removed_groups[template], added_groups[template]
            if len(olds) == 1 and len(news) == 1:
                renamed.append((olds[0], news[0]))
        for old_path, new_path in renamed:
            removed.discard(old_path)
            added.discard(new_path)
            pairs = list(zip(_template_vars(old_path),
                             _template_vars(new_path)))
            changes = ", ".join(f"{{{o}}} -> {{{n}}}" for o, n in pairs if o != n)
            self.add("path-template-renamed", new_path,
                     f"Path template variable(s) renamed: {changes} "
                     f"(was {old_path}); wire path unchanged",
                     path=new_path,
                     detail={"old_path": old_path, "new_path": new_path,
                             "renames": [[o, n] for o, n in pairs if o != n]})
            self._path_operations(old_path, new_path, old_ops, new_ops,
                                  dict(pairs))
        for path in sorted(removed):
            methods = sorted(m for (p, m) in old_ops if p == path)
            self.add("path-removed", path,
                     f"Path removed with {len(methods)} operation(s): "
                     f"{', '.join(m.upper() for m in methods)}",
                     path=path, detail={"methods": methods})
        for path in sorted(added):
            methods = sorted(m for (p, m) in new_ops if p == path)
            self.add("path-added", path,
                     f"Path added with {len(methods)} operation(s): "
                     f"{', '.join(m.upper() for m in methods)}",
                     path=path, detail={"methods": methods})
        for path in sorted(old_paths & new_paths):
            self._path_operations(path, path, old_ops, new_ops, {})

    def _path_operations(self, old_path, new_path, old_ops, new_ops,
                         param_renames) -> None:
        old_methods = {m for (p, m) in old_ops if p == old_path}
        new_methods = {m for (p, m) in new_ops if p == new_path}
        for method in sorted(old_methods - new_methods):
            self.add("operation-removed", f"{method.upper()} {new_path}",
                     "Operation was removed", path=new_path, method=method)
        for method in sorted(new_methods - old_methods):
            self.add("operation-added", f"{method.upper()} {new_path}",
                     "Operation was added", path=new_path, method=method)
        for method in sorted(old_methods & new_methods):
            self._operation(old_path, new_path, method,
                            old_ops[(old_path, method)],
                            new_ops[(new_path, method)], param_renames)

    def _operation(self, old_path: str, path: str, method: str,
                   old: dict, new: dict, param_renames=None) -> None:
        where = f"{method.upper()} {path}"
        if new.get("deprecated") and not old.get("deprecated"):
            sunset = new.get("x-sunset") or new.get("x-sunset-date")
            self.add("operation-deprecated", where,
                     "Operation was deprecated"
                     + (f" (sunset: {sunset})" if sunset else ""),
                     path=path, method=method,
                     detail={"sunset": sunset} if sunset else {})
        elif old.get("deprecated") and not new.get("deprecated"):
            self.add("operation-deprecation-removed", where,
                     "Operation is no longer deprecated", path=path, method=method)
        if old.get("operationId") and new.get("operationId") \
                and old["operationId"] != new["operationId"]:
            self.add("operation-id-changed", where,
                     f"operationId changed from {old['operationId']!r} "
                     f"to {new['operationId']!r}", path=path, method=method)
        if (old.get("summary"), old.get("description")) != \
                (new.get("summary"), new.get("description")):
            self.add("docs-changed", where, "Summary or description changed",
                     path=path, method=method)
        self._security_requirements(path, method, old, new)
        self._parameters(old_path, path, method, old, new,
                         param_renames or {})
        self._request_body(path, method, old, new)
        self._responses(path, method, old, new)
        self._callbacks(path, method, old, new)


    # -- outbound contracts: webhooks and callbacks ------------------------ #
    # The provider produces these and the consumer reads them, so payload
    # schemas diff in the *response* direction: a removed payload property
    # breaks receivers exactly like a removed response property.
    def _webhooks(self) -> None:
        old, new = self.old.webhooks(), self.new.webhooks()
        for name in sorted(set(old) - set(new)):
            self.add("webhook-removed", f"webhooks.{name}",
                     f"Webhook {name!r} was removed", path=f"webhooks.{name}")
        for name in sorted(set(new) - set(old)):
            self.add("webhook-added", f"webhooks.{name}",
                     f"Webhook {name!r} was added", path=f"webhooks.{name}")
        for name in sorted(set(old) & set(new)):
            self._outbound_item(f"webhook {name}", "webhook",
                                self.old.deref(old[name]),
                                self.new.deref(new[name]))

    def _callbacks(self, path, method, old_op, new_op) -> None:
        old = old_op.get("callbacks") or {}
        new = new_op.get("callbacks") or {}
        where = f"{method.upper()} {path}"
        for name in sorted(set(old) - set(new)):
            self.add("callback-removed", where,
                     f"Callback {name!r} was removed",
                     path=path, method=method)
        for name in sorted(set(new) - set(old)):
            self.add("callback-added", where,
                     f"Callback {name!r} was added",
                     path=path, method=method)
        for name in sorted(set(old) & set(new)):
            old_expr = self.old.deref(old[name]) or {}
            new_expr = self.new.deref(new[name]) or {}
            if not isinstance(old_expr, dict) or not isinstance(new_expr, dict):
                continue
            for expr in sorted(set(old_expr) - set(new_expr)):
                self.add("callback-operation-removed", where,
                         f"Callback {name!r} target {expr!r} was removed",
                         path=path, method=method)
            for expr in sorted(set(new_expr) - set(old_expr)):
                self.add("callback-operation-added", where,
                         f"Callback {name!r} target {expr!r} was added",
                         path=path, method=method)
            for expr in sorted(set(old_expr) & set(new_expr)):
                self._outbound_item(f"{where} callback {name}",
                                    "callback",
                                    self.old.deref(old_expr[expr]),
                                    self.new.deref(new_expr[expr]),
                                    path=path, method=method)

    def _outbound_item(self, label, kind, old_item, new_item,
                       path=None, method=None) -> None:
        if not isinstance(old_item, dict) or not isinstance(new_item, dict):
            return
        from .loader import HTTP_METHODS
        old_methods = {m for m in HTTP_METHODS
                       if isinstance(old_item.get(m), dict)}
        new_methods = {m for m in HTTP_METHODS
                       if isinstance(new_item.get(m), dict)}
        for m in sorted(old_methods - new_methods):
            self.add(f"{kind}-operation-removed", label,
                     f"{m.upper()} delivery was removed",
                     path=path or label, method=method or m)
        for m in sorted(new_methods - old_methods):
            self.add(f"{kind}-operation-added", label,
                     f"{m.upper()} delivery was added",
                     path=path or label, method=method or m)
        for m in sorted(old_methods & new_methods):
            self._outbound_operation(label, m, old_item, new_item,
                                     old_item[m], new_item[m],
                                     path=path, method=method)

    def _outbound_operation(self, label, delivery, old_item, new_item,
                            old, new, path=None, method=None) -> None:
        where = f"{label} {delivery.upper()}"
        loc_path, loc_method = path or label, method or delivery
        if new.get("deprecated") and not old.get("deprecated"):
            self.add("operation-deprecated", where,
                     "Outbound operation was deprecated",
                     path=loc_path, method=loc_method)
        if old.get("operationId") and new.get("operationId") \
                and old["operationId"] != new["operationId"]:
            self.add("operation-id-changed", where,
                     f"operationId changed from {old['operationId']!r} "
                     f"to {new['operationId']!r}",
                     path=loc_path, method=loc_method)
        # parameters the provider sends (event/delivery/signature headers)
        def collect(doc, item, op):
            result = {}
            for raw in list(item.get("parameters") or []) + list(op.get("parameters") or []):
                param = doc.deref(raw)
                if isinstance(param, dict) and param.get("name"):
                    result[(str(param["name"]),
                            str(param.get("in", "query")))] = param
            return result
        old_params = collect(self.old, old_item, old)
        new_params = collect(self.new, new_item, new)
        for name, location in sorted(set(old_params) - set(new_params)):
            self.add("outbound-parameter-removed", f"{where} ?{name}",
                     f"{location} parameter {name!r} is no longer sent",
                     path=loc_path, method=loc_method)
        for name, location in sorted(set(new_params) - set(old_params)):
            self.add("outbound-parameter-added", f"{where} ?{name}",
                     f"{location} parameter {name!r} is now sent",
                     path=loc_path, method=loc_method)
        for key in sorted(set(old_params) & set(new_params)):
            name = key[0]
            before, after = old_params[key], new_params[key]
            if bool(before.get("required")) and not bool(after.get("required")):
                self.add("outbound-parameter-became-optional",
                         f"{where} ?{name}",
                         f"Parameter {name!r} became optional",
                         path=loc_path, method=loc_method)
            elif bool(after.get("required")) and not bool(before.get("required")):
                self.add("outbound-parameter-became-required",
                         f"{where} ?{name}",
                         f"Parameter {name!r} became required",
                         path=loc_path, method=loc_method)
            if "schema" in before or "schema" in after:
                self._emit_schema(before.get("schema") or {},
                                  after.get("schema") or {}, "response",
                                  f"{where} ?{name}", loc_path, loc_method)
        # payload: provider -> consumer, so response direction
        old_body = self.old.deref(old["requestBody"]) if "requestBody" in old else None
        new_body = self.new.deref(new["requestBody"]) if "requestBody" in new else None
        if old_body is not None and new_body is None:
            self.add("outbound-payload-removed", where,
                     "Payload body is no longer sent",
                     path=loc_path, method=loc_method)
        elif old_body is None and new_body is not None:
            self.add("outbound-payload-added", where,
                     "Payload body is now sent",
                     path=loc_path, method=loc_method)
        elif old_body is not None and new_body is not None:
            self._content(old_body.get("content") or {},
                          new_body.get("content") or {},
                          "response", f"{where} payload",
                          loc_path, loc_method)
        # what the receiver must answer
        self._responses(loc_path, loc_method, old, new)

    def _security_requirements(self, path, method, old_op, new_op) -> None:
        def effective(doc: Document, op: dict) -> list[dict[str, list]]:
            req = op["security"] if "security" in op else doc.data.get("security")
            return [r for r in req or [] if isinstance(r, dict)]
        old, new = effective(self.old, old_op), effective(self.new, new_op)
        where = f"{method.upper()} {path}"
        if not old and new:
            self.add("security-requirement-added", where,
                     "Authentication is now required ("
                     + ", ".join(sorted({s for r in new for s in r})) + ")",
                     path=path, method=method)
            return
        if old and not new:
            self.add("security-requirement-removed", where,
                     "Authentication is no longer required",
                     path=path, method=method)
            return
        if not old:
            return
        # OR of ANDs: compatible iff some new alternative requires no more
        # schemes than some old alternative the client already satisfies.
        old_sets = [set(r) for r in old]
        new_sets = [set(r) for r in new]
        if not any(n <= o for n in new_sets for o in old_sets):
            self.add("security-requirement-added", where,
                     "No previously sufficient credential set is accepted "
                     f"any more (was {sorted(map(sorted, old_sets))}, "
                     f"now {sorted(map(sorted, new_sets))})",
                     path=path, method=method)
        def scopes(reqs):
            result: dict[str, set] = {}
            for req in reqs:
                for scheme, values in req.items():
                    result.setdefault(scheme, set()).update(values or [])
            return result
        old_scopes, new_scopes = scopes(old), scopes(new)
        for scheme in sorted(set(old_scopes) & set(new_scopes)):
            added = new_scopes[scheme] - old_scopes[scheme]
            removed = old_scopes[scheme] - new_scopes[scheme]
            if added:
                self.add("security-scope-added", where,
                         f"Scope(s) {', '.join(sorted(added))} now required "
                         f"for {scheme!r}", path=path, method=method)
            if removed:
                self.add("security-scope-removed", where,
                         f"Scope(s) {', '.join(sorted(removed))} no longer "
                         f"required for {scheme!r}", path=path, method=method)

    def _parameters(self, old_path, path, method, old_op, new_op,
                    param_renames=None) -> None:
        def collect(doc: Document, op: dict,
                    doc_path: str) -> dict[tuple[str, str], dict]:
            result: dict[tuple[str, str], dict] = {}
            for raw in list(doc.path_parameters(doc_path)) + list(op.get("parameters") or []):
                param = doc.deref(raw)
                if isinstance(param, dict) and param.get("name"):
                    result[(str(param["name"]), str(param.get("in", "query")))] = param
            return result
        old = collect(self.old, old_op, old_path)
        # Path parameters matched by template position across a rename:
        # rekey the old side so the pair is diffed (schema changes still
        # reported) instead of reported as removed + added.
        for old_name, new_name in (param_renames or {}).items():
            if old_name != new_name and (old_name, "path") in old:
                old[(new_name, "path")] = old.pop((old_name, "path"))
        new = collect(self.new, new_op, path)
        where = f"{method.upper()} {path}"
        removed, added = set(old) - set(new), set(new) - set(old)
        # Same name, different location is one move, not a remove + add.
        for name, location in sorted(removed):
            moved = [k for k in added if k[0] == name]
            if moved:
                target = moved[0]
                added.discard(target)
                self.add("parameter-location-changed", f"{where} ?{name}",
                         f"Parameter {name!r} moved from {location} to {target[1]}",
                         path=path, method=method)
            else:
                self.add("parameter-removed", f"{where} ?{name}",
                         f"{location} parameter {name!r} was removed",
                         path=path, method=method)
        for name, location in sorted(added):
            required = bool(new[(name, location)].get("required")) or location == "path"
            self.add("parameter-added-required" if required
                     else "parameter-added-optional",
                     f"{where} ?{name}",
                     f"{'Required' if required else 'Optional'} {location} "
                     f"parameter {name!r} was added", path=path, method=method)
        for key in sorted(set(old) & set(new)):
            name, location = key
            before, after = old[key], new[key]
            if bool(after.get("required")) and not bool(before.get("required")):
                self.add("parameter-became-required", f"{where} ?{name}",
                         f"Parameter {name!r} became required",
                         path=path, method=method)
            elif bool(before.get("required")) and not bool(after.get("required")):
                self.add("parameter-became-optional", f"{where} ?{name}",
                         f"Parameter {name!r} became optional",
                         path=path, method=method)
            if "schema" in before or "schema" in after:
                self._emit_schema(before.get("schema") or {},
                                  after.get("schema") or {}, "request",
                                  f"{where} ?{name}", path, method)

    def _request_body(self, path, method, old_op, new_op) -> None:
        where = f"{method.upper()} {path}"
        old = self.old.deref(old_op["requestBody"]) if "requestBody" in old_op else None
        new = self.new.deref(new_op["requestBody"]) if "requestBody" in new_op else None
        if old is None and new is None:
            return
        if old is None:
            required = bool(new.get("required"))
            self.add("request-body-added-required" if required
                     else "request-body-added-optional", where,
                     f"{'Required' if required else 'Optional'} request body added",
                     path=path, method=method)
            return
        if new is None:
            self.add("request-body-removed", where, "Request body was removed",
                     path=path, method=method)
            return
        if bool(new.get("required")) and not bool(old.get("required")):
            self.add("request-body-became-required", where,
                     "Request body became required", path=path, method=method)
        elif bool(old.get("required")) and not bool(new.get("required")):
            self.add("request-body-became-optional", where,
                     "Request body became optional", path=path, method=method)
        self._content(old.get("content") or {}, new.get("content") or {},
                      "request", f"{where} request body", path, method)

    def _responses(self, path, method, old_op, new_op) -> None:
        where = f"{method.upper()} {path}"
        old = {str(k): self.old.deref(v) for k, v in (old_op.get("responses") or {}).items()}
        new = {str(k): self.new.deref(v) for k, v in (new_op.get("responses") or {}).items()}
        for status in sorted(set(old) - set(new)):
            self.add("response-status-removed", f"{where} -> {status}",
                     f"Response {status} was removed", path=path, method=method)
        for status in sorted(set(new) - set(old)):
            self.add("response-status-added", f"{where} -> {status}",
                     f"Response {status} was added", path=path, method=method)
        for status in sorted(set(old) & set(new)):
            before, after = old[status] or {}, new[status] or {}
            old_headers = set(before.get("headers") or {})
            new_headers = set(after.get("headers") or {})
            for header in sorted(old_headers - new_headers):
                self.add("response-header-removed", f"{where} -> {status}",
                         f"Response header {header!r} was removed",
                         path=path, method=method)
            for header in sorted(new_headers - old_headers):
                self.add("response-header-added", f"{where} -> {status}",
                         f"Response header {header!r} was added",
                         path=path, method=method)
            for header in sorted(old_headers & new_headers):
                h_old = self.old.deref((before.get("headers") or {})[header]) or {}
                h_new = self.new.deref((after.get("headers") or {})[header]) or {}
                if not isinstance(h_old, dict) or not isinstance(h_new, dict):
                    continue
                if bool(h_old.get("required")) and not bool(h_new.get("required")):
                    self.add("response-header-became-optional",
                             f"{where} -> {status}",
                             f"Response header {header!r} became optional",
                             path=path, method=method)
                elif bool(h_new.get("required")) and not bool(h_old.get("required")):
                    self.add("response-header-became-required",
                             f"{where} -> {status}",
                             f"Response header {header!r} became required",
                             path=path, method=method)
                if "schema" in h_old or "schema" in h_new:
                    self._emit_schema(h_old.get("schema") or {},
                                      h_new.get("schema") or {}, "response",
                                      f"{where} -> {status} header {header}",
                                      path, method)
            self._content(before.get("content") or {}, after.get("content") or {},
                          "response", f"{where} -> {status}", path, method)

    def _content(self, old: dict, new: dict, direction: str,
                 where: str, path, method) -> None:
        for media in sorted(set(old) - set(new)):
            self.add(f"{direction}-media-type-removed", where,
                     f"Media type {media!r} was removed", path=path, method=method)
        for media in sorted(set(new) - set(old)):
            self.add(f"{direction}-media-type-added", where,
                     f"Media type {media!r} was added", path=path, method=method)
        for media in sorted(set(old) & set(new)):
            before = (old[media] or {}).get("schema")
            after = (new[media] or {}).get("schema")
            if before is not None or after is not None:
                self._emit_schema(before or {}, after or {}, direction,
                                  where, path, method)

    def _emit_schema(self, old, new, direction, where, path, method) -> None:
        for rule_id, suffix, message, detail in self.diff_schema(old, new, direction):
            self.add(rule_id, where + suffix, message,
                     path=path, method=method, detail=detail)

    # -- schemas ------------------------------------------------------------- #
    def diff_schema(self, old_node: Any, new_node: Any,
                    direction: str) -> list[Relative]:
        key = (Document.ref_name(old_node) or id(old_node),
               Document.ref_name(new_node) or id(new_node), direction)
        if key in self._memo:
            return self._memo[key]
        if key in self._in_progress:
            return []          # recursive schema: already being compared
        self._in_progress.add(key)
        try:
            result = self._diff_schema(
                self._normalize(self.old, old_node),
                self._normalize(self.new, new_node), direction)
        finally:
            self._in_progress.discard(key)
        self._memo[key] = result
        return result

    def _normalize(self, doc: Document, node: Any, depth: int = 0) -> dict:
        """Deref, flatten allOf, and coerce boolean schemas (3.1)."""
        node = doc.deref(node)
        if node is True or node is None:
            return {}
        if node is False:
            return {"type": "__nothing__"}
        if not isinstance(node, dict):
            return {}
        if "allOf" not in node or depth > 10:
            return node
        merged: dict[str, Any] = {}
        properties: dict[str, Any] = {}
        required: set[str] = set()
        parts = list(node.get("allOf") or []) + [
            {k: v for k, v in node.items() if k != "allOf"}]
        for part in parts:
            flat = self._normalize(doc, part, depth + 1)
            properties.update(flat.get("properties") or {})
            required.update(flat.get("required") or [])
            for key, value in flat.items():
                if key not in ("properties", "required"):
                    merged[key] = value
        if properties:
            merged["properties"] = properties
        if required:
            merged["required"] = sorted(required)
        return merged

    def _diff_schema(self, old: dict, new: dict, d: str) -> list[Relative]:
        out: list[Relative] = []

        def emit(change: str, suffix: str, message: str, detail=None):
            out.append((f"{d}-{change}", suffix, message, detail or {}))

        # composition first: variant sets are flagged, not guessed
        for keyword in ("oneOf", "anyOf"):
            if keyword in old or keyword in new:
                def signature(schema):
                    variants = schema.get(keyword) or []
                    return sorted(
                        Document.ref_name(v) or json.dumps(v, sort_keys=True, default=str)
                        for v in variants)
                if signature(old) != signature(new):
                    emit("composition-changed", "",
                         f"{keyword} variants changed "
                         f"({len(old.get(keyword) or [])} -> "
                         f"{len(new.get(keyword) or [])}); review manually")
                return out

        self._types(old, new, emit)
        self._enums(old, new, emit)
        self._constraints(old, new, emit)

        if old.get("format") != new.get("format") and (old.get("format") or new.get("format")):
            emit("format-changed", "",
                 f"Format changed from {old.get('format')!r} to {new.get('format')!r}")
        if "default" in old and "default" in new and old["default"] != new["default"]:
            emit("default-changed", "",
                 f"Default changed from {old['default']!r} to {new['default']!r}")
        if new.get("deprecated") and not old.get("deprecated"):
            emit("property-deprecated", "", "Field was deprecated")
        for flag in ("readOnly", "writeOnly"):
            if bool(old.get(flag)) != bool(new.get(flag)):
                emit("access-changed", "", f"{flag} changed to {bool(new.get(flag))}")

        # object shape
        old_props = old.get("properties") or {}
        new_props = new.get("properties") or {}
        old_required = set(old.get("required") or [])
        new_required = set(new.get("required") or [])
        for name in sorted(set(old_props) - set(new_props)):
            emit("property-removed", f".{name}", f"Property {name!r} was removed")
        for name in sorted(set(new_props) - set(old_props)):
            required = name in new_required
            emit("property-added-required" if required else "property-added-optional",
                 f".{name}",
                 f"{'Required' if required else 'Optional'} property {name!r} was added")
        for name in sorted(set(old_props) & set(new_props)):
            if name in new_required and name not in old_required:
                emit("property-became-required", f".{name}",
                     f"Property {name!r} became required")
            elif name in old_required and name not in new_required:
                emit("property-became-optional", f".{name}",
                     f"Property {name!r} became optional")
            for rule_id, suffix, message, detail in self.diff_schema(
                    old_props[name], new_props[name], d):
                out.append((rule_id, f".{name}{suffix}", message, detail))

        old_additional = old.get("additionalProperties", True)
        new_additional = new.get("additionalProperties", True)
        if old_additional is not False and new_additional is False:
            emit("additional-properties-closed", "",
                 "Object no longer allows additional properties")
        elif old_additional is False and new_additional is not False:
            emit("additional-properties-opened", "",
                 "Object now allows additional properties")
        elif isinstance(old_additional, dict) and isinstance(new_additional, dict):
            for rule_id, suffix, message, detail in self.diff_schema(
                    old_additional, new_additional, d):
                out.append((rule_id, f".*{suffix}", message, detail))

        if "items" in old or "items" in new:
            for rule_id, suffix, message, detail in self.diff_schema(
                    old.get("items") or {}, new.get("items") or {}, d):
                out.append((rule_id, f"[]{suffix}", message, detail))
        return out

    @staticmethod
    def _type_info(schema: dict) -> tuple[set[str], bool]:
        raw = schema.get("type")
        types = set(raw) if isinstance(raw, list) else {raw} if raw else set()
        nullable = bool(schema.get("nullable")) or "null" in types
        return {t for t in types if t != "null"}, nullable

    def _types(self, old, new, emit) -> None:
        old_types, old_nullable = self._type_info(old)
        new_types, new_nullable = self._type_info(new)
        if new_nullable and not old_nullable:
            emit("nullable-added", "", "Field became nullable")
        elif old_nullable and not new_nullable:
            emit("nullable-removed", "", "Field is no longer nullable")
        if old_types == new_types:
            return
        if not old_types and new_types:
            emit("constraint-tightened", "",
                 f"Type constraint introduced: {', '.join(sorted(new_types))}")
        elif old_types and not new_types:
            emit("constraint-loosened", "", "Type constraint removed")
        elif old_types == {"integer"} and new_types == {"number"}:
            emit("type-widened", "", "Type widened from integer to number")
        elif old_types == {"number"} and new_types == {"integer"}:
            emit("type-narrowed", "", "Type narrowed from number to integer")
        else:
            emit("type-changed", "",
                 f"Type changed from {', '.join(sorted(old_types))} "
                 f"to {', '.join(sorted(new_types))}")

    @staticmethod
    def _enum_values(schema: dict) -> Optional[list]:
        if "const" in schema:
            return [schema["const"]]
        values = schema.get("enum")
        return list(values) if isinstance(values, list) else None

    def _enums(self, old, new, emit) -> None:
        old_values, new_values = self._enum_values(old), self._enum_values(new)
        if old_values is None and new_values is None:
            return
        if old_values is None:
            emit("enum-constraint-added", "",
                 f"Enum constraint introduced ({len(new_values)} values)")
            return
        if new_values is None:
            emit("enum-constraint-removed", "", "Enum constraint removed")
            return
        def keyed(values):
            return {json.dumps(v, sort_keys=True, default=str): v for v in values}
        before, after = keyed(old_values), keyed(new_values)
        for key in sorted(set(before) - set(after)):
            emit("enum-value-removed", "", f"Enum value {before[key]!r} was removed")
        for key in sorted(set(after) - set(before)):
            emit("enum-value-added", "", f"Enum value {after[key]!r} was added")

    def _constraints(self, old, new, emit) -> None:
        for name in _LOWER_BOUNDS + _UPPER_BOUNDS:
            before, after = old.get(name), new.get(name)
            if not isinstance(before, (int, float)) and before is not None:
                continue
            if not isinstance(after, (int, float)) and after is not None:
                continue
            if before == after:
                continue
            lower = name in _LOWER_BOUNDS
            if before is None:
                tightened = True
            elif after is None:
                tightened = False
            else:
                tightened = after > before if lower else after < before
            emit("constraint-tightened" if tightened else "constraint-loosened",
                 "", f"{name} changed from {before!r} to {after!r}")
        if old.get("pattern") != new.get("pattern"):
            if old.get("pattern") is None:
                emit("constraint-tightened", "", "Pattern constraint introduced")
            elif new.get("pattern") is None:
                emit("constraint-loosened", "", "Pattern constraint removed")
            else:
                emit("pattern-changed", "", "Pattern changed; review manually")
        if bool(old.get("uniqueItems")) != bool(new.get("uniqueItems")):
            emit("constraint-tightened" if new.get("uniqueItems")
                 else "constraint-loosened", "",
                 f"uniqueItems changed to {bool(new.get('uniqueItems'))}")


def diff_documents(old: Document, new: Document) -> list[Finding]:
    return Differ(old, new).run()
