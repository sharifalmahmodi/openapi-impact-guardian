"""OpenAPI loading and local ``$ref`` resolution.

Spec content is data, never code: JSON via :mod:`json`, YAML via
``yaml.safe_load`` only. Only local refs (``#/...``) are resolved — a
contract gate that fetches URLs from the document it is auditing would be
an SSRF vector in CI, so external refs are a clear error telling the user
to bundle first.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

HTTP_METHODS = ("get", "put", "post", "delete", "options", "head", "patch", "trace")


class SpecError(ValueError):
    """Raised when a document cannot be loaded or a ref cannot be resolved."""


class Document:
    def __init__(self, data: dict[str, Any], source: str):
        self.data = data
        self.source = source
        self._ref_cache: dict[str, Any] = {}

    # -- basic accessors -------------------------------------------------- #
    @property
    def openapi_version(self) -> str:
        return str(self.data.get("openapi", ""))

    @property
    def title(self) -> str:
        return str((self.data.get("info") or {}).get("title", self.source))

    @property
    def version(self) -> str:
        return str((self.data.get("info") or {}).get("version", ""))

    @property
    def paths(self) -> dict[str, Any]:
        paths = self.data.get("paths")
        return paths if isinstance(paths, dict) else {}

    def operations(self) -> dict[tuple[str, str], dict[str, Any]]:
        """(path, method) -> operation object, path-item refs resolved."""
        result: dict[tuple[str, str], dict[str, Any]] = {}
        for path, item in self.paths.items():
            if not isinstance(item, dict):
                continue
            item = self.deref(item)
            for method in HTTP_METHODS:
                operation = item.get(method)
                if isinstance(operation, dict):
                    result[(path, method)] = operation
        return result

    def webhooks(self) -> dict[str, Any]:
        """Named outbound path items: 3.1 ``webhooks`` plus the 3.0
        ``x-webhooks`` extension (GitHub REST style); 3.1 wins on clash."""
        result: dict[str, Any] = {}
        for key in ("x-webhooks", "webhooks"):
            value = self.data.get(key)
            if isinstance(value, dict):
                result.update(value)
        return result

    def path_parameters(self, path: str) -> list[dict[str, Any]]:
        item = self.paths.get(path)
        if not isinstance(item, dict):
            return []
        item = self.deref(item)
        params = item.get("parameters")
        return params if isinstance(params, list) else []

    def stats(self) -> dict[str, int]:
        components = self.data.get("components") or {}
        return {
            "paths": len(self.paths),
            "operations": len(self.operations()),
            "schemas": len(components.get("schemas") or {}),
            "parameters": len(components.get("parameters") or {}),
            "responses": len(components.get("responses") or {}),
            "security_schemes": len(components.get("securitySchemes") or {}),
            "webhooks": len(self.webhooks()),
        }

    # -- $ref resolution ---------------------------------------------------- #
    def resolve_ref(self, ref: str) -> Any:
        if ref in self._ref_cache:
            return self._ref_cache[ref]
        if not ref.startswith("#/"):
            raise SpecError(
                f"{self.source}: external $ref {ref!r} is not fetched; "
                "bundle the document first (e.g. redocly bundle) so the "
                "audit stays offline and reproducible")
        node: Any = self.data
        for raw in ref[2:].split("/"):
            key = raw.replace("~1", "/").replace("~0", "~")
            if isinstance(node, dict) and key in node:
                node = node[key]
            elif isinstance(node, list) and key.isdigit() and int(key) < len(node):
                node = node[int(key)]
            else:
                raise SpecError(f"{self.source}: unresolvable $ref {ref!r}")
        self._ref_cache[ref] = node
        return node

    def deref(self, node: Any) -> Any:
        """Follow a chain of ``$ref``\\ s, merging sibling keys (3.1 style).

        A pure ref cycle (A -> B -> A with no other content) is a spec bug
        and raises; recursive *schemas* (a tree node containing tree
        nodes) are normal and are handled by the diff engine's visited set,
        not here, because dereferencing is shallow.
        """
        seen: list[str] = []
        siblings: dict[str, Any] = {}
        while isinstance(node, dict) and "$ref" in node:
            ref = str(node["$ref"])
            if ref in seen:
                raise SpecError(
                    f"{self.source}: circular $ref chain {' -> '.join(seen + [ref])}")
            seen.append(ref)
            for key, value in node.items():
                if key != "$ref":
                    siblings.setdefault(key, value)
            node = self.resolve_ref(ref)
        if siblings and isinstance(node, dict):
            merged = dict(node)
            merged.update(siblings)
            return merged
        return node

    @staticmethod
    def ref_name(node: Any) -> str | None:
        if isinstance(node, dict) and isinstance(node.get("$ref"), str):
            return node["$ref"]
        return None


def load_document(path: str | Path) -> Document:
    path = Path(path)
    if not path.is_file():
        raise SpecError(f"no such file: {path}")
    text = path.read_text(encoding="utf-8", errors="strict")
    return parse_document(text, source=str(path), suffix=path.suffix.lower())


def parse_document(text: str, source: str = "<memory>", suffix: str = "") -> Document:
    data: Any = None
    if suffix in (".yaml", ".yml"):
        data = _load_yaml(text, source)
    else:
        try:
            data = json.loads(text)
        except json.JSONDecodeError:
            if suffix == ".json":
                raise SpecError(f"{source}: invalid JSON") from None
            data = _load_yaml(text, source)
    if not isinstance(data, dict):
        raise SpecError(f"{source}: top level must be an object")
    version = str(data.get("openapi", ""))
    if not version.startswith("3."):
        raise SpecError(
            f"{source}: expected OpenAPI 3.0/3.1, found "
            f"{version or data.get('swagger') or 'no version field'!r}; "
            "convert Swagger 2.0 documents first")
    if not isinstance(data.get("paths"), dict) and not (
            isinstance(data.get("webhooks"), dict)
            or isinstance(data.get("x-webhooks"), dict)):
        raise SpecError(
            f"{source}: document has no paths or webhooks object")
    return Document(data, source)


def _load_yaml(text: str, source: str) -> Any:
    try:
        import yaml
    except ModuleNotFoundError:
        raise SpecError(
            f"{source}: YAML input needs PyYAML (pip install pyyaml)") from None
    try:
        return yaml.safe_load(text)
    except Exception as exc:  # yaml.YAMLError and friends
        raise SpecError(f"{source}: invalid YAML ({exc})") from exc
