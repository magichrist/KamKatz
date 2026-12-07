"""Application services: stable interfaces the CLI delegates to.

Each service owns one concern of a scan run. The CLI parses arguments and
renders output; it no longer builds :class:`~kamkatz.core.engine.ScanOptions`
orchestration or drives :class:`~kamkatz.core.engine.Engine` directly.  Every
service is a thin seam over the existing core/report/recon modules, so behaviour
is unchanged - only the seam through which the CLI reaches the scanner changes.

The services are intentionally small: they delegate to the existing engine and
report writers rather than reimplementing scanner internals.  This keeps the
refactor behaviour-preserving while establishing the boundaries a future TUI or
other front-end can consume without reaching into scanner internals.
"""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path

from .core.engine import Engine, ScanOptions
from .core.net import NetConfig
from .core.runmeta import RunMetadata, prepare
from .core.targets import iter_targets
from .report.writers import write_all

ProgressFn = Callable[[str, dict], None]


class ScopeService:
    """Scope validation/parsing: turns raw CLI target specs into a run record
    and the expanded host list.

    No sockets are opened here; this is purely target expansion and metadata
    construction (delegates to :func:`kamkatz.core.runmeta.prepare`).
    """

    def prepare(
        self,
        targets: list[str],
        *,
        target_file: str | None = None,
        operator: str = "",
        label: str = "",
    ) -> tuple[RunMetadata, list[str]]:
        """Expand targets and build the run metadata record."""
        return prepare(targets, target_file=target_file, operator=operator, label=label)

    def expand(self, specs: list[str], target_file: str | None = None) -> list[str]:
        """Return the unique, expanded host list for ``specs``."""
        return list(iter_targets(specs, target_file))


class DiscoveryService:
    """Port scan orchestration: which hosts answer on which ports."""

    def __init__(self, engine: Engine) -> None:
        self.engine = engine

    async def scan(self, hosts: list[str]):
        """Run the port-scan stage and return the discovered devices."""
        return await self.engine._portscan(hosts)


class FingerprintService:
    """Fingerprint correlation: match live devices against the vendor database."""

    def __init__(self, engine: Engine) -> None:
        self.engine = engine

    async def run(self, devices, probe) -> None:
        """Fingerprint every live device in place, updating ``device.vendor``."""
        await self.engine._fingerprint(devices, probe)


class ReconPlanner:
    """Probe planning: which knowledge-base entries to test against a device."""

    def __init__(self, engine: Engine) -> None:
        self.engine = engine

    def plan(self, device):
        """Return the KB entries worth testing against ``device``."""
        return self.engine.plan(device)


class AssetInventoryService:
    """Device inventory: the discovered devices and their derived attributes."""

    def __init__(self, engine: Engine) -> None:
        self.engine = engine

    def alive(self, devices):
        """Devices with at least one open service."""
        return [device for device in devices if device.services]


class AssessmentService:
    """Checks/templates orchestration: the full scan pipeline behind one call.

    Composes the discovery, fingerprint, planning and inventory services, then
    runs the engine pipeline (port scan -> fingerprint -> checks -> enrichment
    -> templates -> finalise).
    """

    def __init__(
        self,
        cfg: NetConfig,
        options: ScanOptions,
        meta: RunMetadata,
        progress: ProgressFn | None = None,
    ) -> None:
        self.engine = Engine(cfg, options, meta, progress=progress)
        self.discovery = DiscoveryService(self.engine)
        self.fingerprint = FingerprintService(self.engine)
        self.planner = ReconPlanner(self.engine)
        self.inventory = AssetInventoryService(self.engine)

    async def run(self, hosts: list[str]):
        """Run the complete assessment pipeline and return the scan result."""
        return await self.engine.run(hosts)


class ReportService:
    """Report writing: JSON, CSV, Markdown and HTML outputs."""

    def write_all(self, result, outdir: Path, formats: list[str]) -> list[Path]:
        """Write every requested report format and return the written paths."""
        return write_all(result, outdir, formats)
