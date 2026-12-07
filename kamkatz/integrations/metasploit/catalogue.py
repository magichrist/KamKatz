"""Searchable, versioned catalogue of statically indexed Metasploit modules.

The catalogue is a plain JSON document: a schema version, the framework
version/signature it was produced from and the module metadata list.  It never
contains module source code, only paths and hashes, so loading a catalogue can
never execute anything.
"""

from __future__ import annotations

import json
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .indexer import (
    SCHEMA_VERSION,
    IndexDiff,
    MetasploitIndex,
    ModuleMetadata,
    diff_indexes,
)

_CATALOGUE_SUFFIX = ".json"


class CatalogueError(ValueError):
    """Raised when a catalogue document is unreadable or incompatible."""


def _normalize_module_type(value: str | None) -> str | None:
    if value is None:
        return None
    text = value.strip().lower()
    return {"exploits": "exploit", "auxiliaries": "auxiliary"}.get(text, text)


def _haystack(module: ModuleMetadata) -> str:
    parts = [
        module.module_path,
        module.name,
        module.description,
        *module.authors,
        *module.references,
        *module.targets,
        *module.platforms,
        *module.tags,
        *(f"{key}={value}" for key, value in module.default_options.items()),
    ]
    return " ".join(parts).lower()


@dataclass(slots=True)
class ModuleCatalogue:
    """An in-memory catalogue with filtering, persistence and diffing."""

    modules: list[ModuleMetadata] = field(default_factory=list)
    schema_version: str = SCHEMA_VERSION
    framework_version: str | None = None
    framework_root: str | None = None
    modules_path: str | None = None
    generated_at: str = ""
    tree_signature: str | None = None

    # -- container ------------------------------------------------------------
    def __len__(self) -> int:
        return len(self.modules)

    def __iter__(self) -> Iterable[ModuleMetadata]:
        return iter(self.modules)

    def add(self, module: ModuleMetadata) -> None:
        self.modules.append(module)

    # -- lookup ---------------------------------------------------------------
    def get(self, module_path: str) -> ModuleMetadata | None:
        """Exact module path lookup (``auxiliary/scanner/http/foo``)."""
        needle = module_path.strip().lower().removesuffix(".rb")
        for module in self.modules:
            if module.module_path.lower() == needle:
                return module
        return None

    def find(self, query: str) -> ModuleMetadata | None:
        """Resolve a module by exact path, path suffix, then substring."""
        needle = query.strip().lower().removesuffix(".rb")
        if not needle:
            return None
        exact = self.get(needle)
        if exact is not None:
            return exact
        for module in self.modules:
            if module.module_path.lower().endswith("/" + needle):
                return module
        for module in self.modules:
            if needle in module.module_path.lower() or needle in module.name.lower():
                return module
        return None

    # -- search ---------------------------------------------------------------
    def search(
        self,
        *,
        vendor: str | None = None,
        cve: str | None = None,
        protocol: str | None = None,
        service: str | None = None,
        port: int | None = None,
        platform: str | None = None,
        rank: str | None = None,
        check_supported: bool | None = None,
        module_type: str | None = None,
        text: str | None = None,
    ) -> list[ModuleMetadata]:
        """Return modules matching every supplied filter, best match first."""
        results: list[ModuleMetadata] = []
        kind = _normalize_module_type(module_type)
        for module in self.modules:
            haystack = _haystack(module)
            if vendor and vendor.strip().lower() not in haystack:
                continue
            if cve and not self._matches_cve(module, cve):
                continue
            if protocol and protocol.strip().lower() not in haystack:
                continue
            if service and service.strip().lower() not in haystack:
                continue
            if port is not None and port not in module.ports:
                continue
            if platform and platform.strip().lower() not in {
                item.lower() for item in module.platforms
            }:
                continue
            if rank and (module.rank or "").lower() != rank.strip().lower():
                continue
            if check_supported is not None and module.check_supported != check_supported:
                continue
            if kind and module.module_type.lower() != kind:
                continue
            if text and text.strip().lower() not in haystack:
                continue
            results.append(module)
        return sorted(
            results, key=lambda module: (-module.relevance_score, module.module_path)
        )

    @staticmethod
    def _matches_cve(module: ModuleMetadata, cve: str) -> bool:
        needle = cve.strip().upper()
        if needle and not needle.startswith("CVE-"):
            needle = f"CVE-{needle}"
        for reference in module.references:
            if needle in reference.upper():
                return True
        return any(needle in tag.upper() for tag in module.tags)

    # -- serialization --------------------------------------------------------
    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "framework_version": self.framework_version,
            "framework_root": self.framework_root,
            "modules_path": self.modules_path,
            "generated_at": self.generated_at,
            "tree_signature": self.tree_signature,
            "modules": [module.to_dict() for module in self.modules],
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any], source: str = "<memory>") -> ModuleCatalogue:
        if not isinstance(data, dict):
            raise CatalogueError(f"{source}: catalogue document must be an object")
        version = str(data.get("schema_version") or SCHEMA_VERSION)
        if version != SCHEMA_VERSION:
            raise CatalogueError(
                f"{source}: unsupported catalogue schema_version {version!r} "
                f"(this build reads {SCHEMA_VERSION!r})"
            )
        modules_raw = data.get("modules") or []
        if not isinstance(modules_raw, list):
            raise CatalogueError(f"{source}: 'modules' must be a list")
        modules: list[ModuleMetadata] = []
        for item in modules_raw:
            if not isinstance(item, dict):
                raise CatalogueError(f"{source}: every module must be an object")
            try:
                modules.append(ModuleMetadata.from_dict(item))
            except (TypeError, ValueError) as exc:
                raise CatalogueError(f"{source}: invalid module entry: {exc}") from exc
        return cls(
            modules=modules,
            schema_version=version,
            framework_version=data.get("framework_version"),
            framework_root=data.get("framework_root"),
            modules_path=data.get("modules_path"),
            generated_at=str(data.get("generated_at", "")),
            tree_signature=data.get("tree_signature"),
        )

    @classmethod
    def from_index(cls, index: MetasploitIndex) -> ModuleCatalogue:
        return cls(
            modules=list(index.modules),
            schema_version=index.schema_version,
            framework_version=index.framework_version,
            framework_root=index.framework_root,
            modules_path=index.modules_path,
            generated_at=index.generated_at,
            tree_signature=index.tree_signature,
        )

    def save(self, path: str | Path) -> Path:
        file = Path(path)
        if file.suffix == "":
            file = file.with_suffix(_CATALOGUE_SUFFIX)
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_text(
            json.dumps(self.to_dict(), indent=2) + "\n", encoding="utf-8"
        )
        return file

    @classmethod
    def load(cls, path: str | Path) -> ModuleCatalogue:
        file = Path(path)
        try:
            text = file.read_text(encoding="utf-8")
        except OSError as exc:
            raise CatalogueError(f"{file}: cannot read catalogue: {exc}") from exc
        try:
            data = json.loads(text)
        except ValueError as exc:
            raise CatalogueError(f"{file}: invalid JSON: {exc}") from exc
        return cls.from_dict(data, source=str(file))

    # -- diff -----------------------------------------------------------------
    def diff(self, other: ModuleCatalogue) -> IndexDiff:
        """Compare this catalogue with ``other`` (newer) by path and hash."""
        return diff_indexes(self, other)
