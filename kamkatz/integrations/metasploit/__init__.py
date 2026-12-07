"""Metasploit Framework integration: discovery, indexing and catalogue.

The catalogue path (Phase 8a) is metadata-only.  Ruby module files are treated
as untrusted executable code and are only ever read as text; nothing in the
indexing/search code loads them.  A module ``check`` and a module ``run`` are
distinct operations; the separately governed RPC workflow lives in
:mod:`kamkatz.integrations.metasploit.rpc` and is never reachable from
indexing or searching.

The RPC token is never read, stored or displayed by the catalogue code: only
the endpoint URL is ever surfaced.
"""

from __future__ import annotations

from pathlib import Path

from ..base import Integration, IntegrationStatus
from .catalogue import CatalogueError, ModuleCatalogue
from .discovery import (
    MetasploitInstall,
    detect_rpc_endpoint,
    discover_metasploit,
    read_framework_version,
)
from .indexer import (
    IndexDiff,
    MetasploitIndex,
    MetasploitIndexer,
    ModuleMetadata,
    diff_indexes,
)
from .info import (
    ModuleInfo,
    ModuleNotFound,
    module_info,
    options_to_target,
    target_to_options,
    validate_option_names,
    validate_options,
)


class MetasploitIntegration(Integration):
    """Discovery/status adapter for a local Metasploit installation."""

    name = "metasploit"

    def __init__(
        self,
        explicit_path: str | Path | None = None,
        rpc_url: str | None = None,
    ) -> None:
        self._explicit_path = explicit_path
        self._rpc_url = rpc_url
        self._install: MetasploitInstall | None = discover_metasploit(
            explicit_path, rpc_url=rpc_url
        )

    @property
    def install(self) -> MetasploitInstall | None:
        return self._install

    def refresh(self) -> MetasploitInstall | None:
        """Re-run discovery (useful after an installation changes)."""
        self._install = discover_metasploit(self._explicit_path, rpc_url=self._rpc_url)
        return self._install

    def status(self) -> IntegrationStatus:
        install = self._install
        if install is None:
            return IntegrationStatus(
                name=self.name,
                available=False,
                rpc_endpoint=self._rpc_url or detect_rpc_endpoint(),
                details=("module source not found",),
            )
        details: list[str] = []
        if install.modules_path is not None:
            details.append(f"module tree: {install.modules_path}")
        if install.rpc_endpoint:
            details.append(f"RPC endpoint configured: {install.rpc_endpoint}")
        else:
            details.append("RPC endpoint not configured (optional)")
        return IntegrationStatus(
            name=self.name,
            available=True,
            version=install.version,
            location=str(install.root),
            source_kind=install.source_kind,
            rpc_endpoint=install.rpc_endpoint,
            details=tuple(details),
        )

    def version(self) -> str | None:
        return self._install.version if self._install else None

    def capabilities(self) -> tuple[str, ...]:
        capabilities = ["module-discovery"]
        install = self._install
        if install is not None and install.modules_path is not None:
            capabilities.extend(
                ["static-module-index", "catalogue-search", "module-info", "option-validation"]
            )
        if install is not None and install.rpc_endpoint:
            capabilities.append("rpc-endpoint-configured")
        return tuple(capabilities)

    def diagnose(self) -> list[str]:
        problems = super().diagnose()
        install = self._install
        if install is not None and install.modules_path is None:
            problems.append(
                f"{install.root}: modules/ directory not found; indexing is unavailable"
            )
        return problems

    def missing_tool_report(self) -> str:
        return (
            "Metasploit Framework was not found. Install it, or pass --msf-path "
            "pointing at the directory containing modules/ and lib/msf/. "
            "RPC is optional and configured separately."
        )


__all__ = [
    "CatalogueError",
    "IndexDiff",
    "MetasploitIndex",
    "MetasploitIndexer",
    "MetasploitInstall",
    "MetasploitIntegration",
    "ModuleCatalogue",
    "ModuleInfo",
    "ModuleMetadata",
    "ModuleNotFound",
    "detect_rpc_endpoint",
    "diff_indexes",
    "discover_metasploit",
    "module_info",
    "options_to_target",
    "read_framework_version",
    "target_to_options",
    "validate_option_names",
    "validate_options",
]
