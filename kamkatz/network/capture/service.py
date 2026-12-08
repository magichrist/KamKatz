"""Capture orchestration: preflight, lifecycle, import, inspection, hooks.

The service is the only place that ties the pieces together:

* :meth:`CaptureService.preflight` resolves the interface, compiles the filter,
  checks limits and disk space, reports privileges read-only and asks the
  supplied :class:`~kamkatz.scope.policy.ScopePolicy` for a
  :data:`~kamkatz.scope.models.ActionClass.PASSIVE` decision for every asset
  address *before* any handle could be opened;
* :meth:`CaptureService.start` writes the manifest and job record first, then
  starts the backend, and finalizes to FAILED with cleanup if it raises;
* :meth:`CaptureService.import_file` / :meth:`inspect` work offline with no
  capture privileges and no scope requirement, because reading an existing
  file touches no network.

Audit reuses :class:`kamkatz.app.audit.AuditLog` and evidence reuses
:class:`kamkatz.evidence.EvidenceStore`; there is no second audit or
evidence store here.  Because packet payloads are sensitive, evidence
registration stores provenance metadata with ``redaction_state="withheld"``
instead of copying the capture bytes into the evidence journal.
"""

from __future__ import annotations

import os
import shutil
import threading
from collections.abc import Sequence
from contextlib import suppress
from dataclasses import asdict, dataclass, replace
from pathlib import Path
from typing import Any

from kamkatz import __version__
from kamkatz.app.audit import AuditDecision, AuditLog
from kamkatz.evidence import EvidenceArtifact, EvidenceStore, RedactionState
from kamkatz.scope.models import ActionClass
from kamkatz.scope.policy import ScopePolicy

from .backends import (
    CaptureBackend,
    DumpcapBackend,
    ImportedFileBackend,
)
from .filters import BROAD_CAPTURE_EXPRESSION, compile_filter, validate_filter
from .interfaces import InterfaceInfo, resolve_interface
from .jobs import TERMINAL_STATUSES, CaptureJob, CaptureJobManager
from .manifest import (
    CaptureManifest,
    CaptureManifestCounters,
    CaptureManifestIntegrity,
    CaptureManifestSource,
    CaptureManifestTiming,
    CaptureManifestTool,
    ManifestStatus,
    hash_capture_file,
    integrity_for_files,
    load_manifest,
    write_manifest,
)
from .models import (
    CaptureBackendError,
    CaptureError,
    CaptureFilter,
    CaptureIntegrityError,
    CaptureInterfaceError,
    CaptureJobError,
    CaptureLimits,
    CaptureManifestError,
    CaptureRequest,
    CaptureScopeError,
    CaptureSource,
    CaptureSourceType,
    CaptureStatus,
    CaptureValidationError,
    link_type_name,
    utc_now,
)
from .pcapng import DEFAULT_MAX_FILE_BYTES, InterfaceMetadata, PcapFormatError, PcapReader
from .visibility import VisibilityAdvice, advise

__all__ = [
    "SENSITIVE_TRAFFIC_WARNING",
    "CaptureInspection",
    "CaptureService",
    "PreflightReport",
]

#: Shown on every preflight: a capture can contain video, audio and credentials.
SENSITIVE_TRAFFIC_WARNING = (
    "Captured camera traffic can contain video/audio streams, credentials and "
    "personal data. Treat PCAP files as sensitive evidence: restrictive "
    "permissions, bounded retention, and no payloads in ordinary logs."
)

_PCAP_MIME_TYPE = "application/vnd.tcpdump.pcap"
#: Where manifest timestamps come from: wall clock UTC for absolute times,
#: monotonic time for durations (never mixed silently).
_CLOCK_SOURCE = (
    "system wall clock (UTC) for start/end timestamps; monotonic clock for durations"
)


@dataclass(frozen=True, slots=True)
class PreflightReport:
    """Everything checked before a capture handle may be opened."""

    ok: bool
    source_type: CaptureSourceType
    interface: InterfaceInfo | None
    link_type: int
    addresses: tuple[str, ...]
    visibility: VisibilityAdvice
    filter: CaptureFilter
    limits: CaptureLimits
    output_path: str
    free_bytes: int
    min_free_bytes: int
    privileged: bool | None
    privilege_note: str
    backend: str
    backend_available: bool
    backend_reason: str
    scope_decision: str
    sensitive_warning: str = SENSITIVE_TRAFFIC_WARNING
    errors: tuple[str, ...] = ()
    warnings: tuple[str, ...] = ()

    @property
    def scope_denied(self) -> bool:
        """Whether the scope policy explicitly refused this capture."""
        return self.scope_decision.startswith("denied")

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "source_type": self.source_type.value,
            "interface": self.interface.to_dict() if self.interface is not None else None,
            "link_type": self.link_type,
            "addresses": list(self.addresses),
            "visibility": self.visibility.to_dict(),
            "filter": self.filter.to_dict(),
            "limits": self.limits.to_dict(),
            "output_path": self.output_path,
            "free_bytes": self.free_bytes,
            "min_free_bytes": self.min_free_bytes,
            "privileged": self.privileged,
            "privilege_note": self.privilege_note,
            "backend": self.backend,
            "backend_available": self.backend_available,
            "backend_reason": self.backend_reason,
            "scope_decision": self.scope_decision,
            "sensitive_warning": self.sensitive_warning,
            "errors": list(self.errors),
            "warnings": list(self.warnings),
        }


@dataclass(frozen=True, slots=True)
class CaptureInspection:
    """Offline, dissection-free summary of one capture file."""

    path: str
    format: str
    link_types: tuple[int, ...]
    interfaces: tuple[InterfaceMetadata, ...]
    record_count: int
    byte_count: int
    file_size: int
    first_timestamp: float | None
    last_timestamp: float | None
    truncated: bool
    sha256: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "path": self.path,
            "format": self.format,
            "link_types": list(self.link_types),
            "interfaces": [asdict(item) for item in self.interfaces],
            "record_count": self.record_count,
            "byte_count": self.byte_count,
            "file_size": self.file_size,
            "first_timestamp": self.first_timestamp,
            "last_timestamp": self.last_timestamp,
            "truncated": self.truncated,
            "sha256": self.sha256,
        }


class CaptureService:
    """Scope-checked, audited, bounded capture orchestration."""

    def __init__(
        self,
        root: str | Path,
        *,
        scope_policy: ScopePolicy | None = None,
        audit_log: AuditLog | None = None,
        evidence_store: EvidenceStore | None = None,
        live_backend: CaptureBackend | None = None,
        import_backend: ImportedFileBackend | None = None,
        max_concurrent: int = 4,
        operator: str = "",
        max_import_bytes: int = DEFAULT_MAX_FILE_BYTES,
    ) -> None:
        self.root = Path(root)
        self._scope_policy = scope_policy
        self._audit_log = audit_log
        self._evidence_store = evidence_store
        self._live_backend = live_backend if live_backend is not None else DumpcapBackend()
        self._import_backend = (
            import_backend
            if import_backend is not None
            else ImportedFileBackend(max_bytes=max_import_bytes)
        )
        self._jobs = CaptureJobManager(self.root / "jobs", max_concurrent=max_concurrent)
        self._manifests = self.root / "manifests"
        self._captures = self.root / "captures"
        self._active: dict[str, CaptureBackend] = {}
        self._lock = threading.RLock()
        self._operator = operator
        self._max_import_bytes = max_import_bytes

    # ------------------------------------------------------------------ queries
    def list(self) -> list[CaptureJob]:
        """Every known capture job, oldest first."""
        return self._jobs.list()

    def status(self, capture_id: str) -> CaptureJob:
        """The persisted record for one capture."""
        return self._jobs.get(capture_id)

    def recover_incomplete(self) -> list[CaptureJob]:
        """Mark crash-orphaned RUNNING/STOPPING jobs as INTERRUPTED."""
        return self._jobs.recover_incomplete()

    # ------------------------------------------------------------------ preflight
    def preflight(
        self,
        *,
        source_type: CaptureSourceType | str = CaptureSourceType.INTERFACE,
        interface: str | None = None,
        output: str | Path | None = None,
        limits: CaptureLimits | None = None,
        filter: CaptureFilter | None = None,
        asset_ids: Sequence[str] = (),
        asset_addresses: Sequence[str] = (),
        scope_id: str = "",
        backend_name: str | None = None,
    ) -> PreflightReport:
        """Check every precondition without opening a capture handle."""
        errors: list[str] = []
        warnings: list[str] = []
        try:
            source = CaptureSourceType(source_type)
        except ValueError as exc:
            raise CaptureValidationError(f"unknown capture source type: {source_type!r}") from exc
        effective_limits = limits if limits is not None else CaptureLimits()
        addresses = tuple(str(item) for item in asset_addresses)

        if filter is None:
            try:
                effective_filter = compile_filter(asset_ips=addresses)
            except CaptureError as exc:
                errors.append(str(exc))
                effective_filter = CaptureFilter(expression=BROAD_CAPTURE_EXPRESSION)
        else:
            effective_filter = filter
        if effective_filter.is_display:
            errors.append(
                "display filters cannot be used for capture; compile a BPF capture filter"
            )
        else:
            try:
                validate_filter(effective_filter.expression)
            except CaptureValidationError as exc:
                errors.append(f"invalid capture filter: {exc}")
        if effective_filter.normalized == " ".join(BROAD_CAPTURE_EXPRESSION.split()):
            warnings.append(
                "broad capture: no asset addresses, MACs or subnets selected - "
                "unrelated sensitive traffic may be collected; keep retention bounded"
            )

        interface_info: InterfaceInfo | None = None
        link_type = 1
        interface_addresses: tuple[str, ...] = ()
        if source is not CaptureSourceType.IMPORT:
            if interface is None:
                errors.append("a capture interface is required for live capture")
            else:
                try:
                    interface_info = resolve_interface(interface)
                except CaptureInterfaceError as exc:
                    errors.append(str(exc))
                if interface_info is not None:
                    link_type = interface_info.link_type_hint
                    interface_addresses = interface_info.addresses

        scope_decision = "not-checked"
        if self._scope_policy is not None:
            if not addresses:
                scope_decision = "not-checked: no asset addresses supplied"
                warnings.append(
                    "a scope was supplied but no asset addresses were given; "
                    "authorization was not evaluated"
                )
            else:
                denials: list[str] = []
                for address in addresses:
                    decision = self._scope_policy.authorize(address, ActionClass.PASSIVE)
                    if not decision.allowed:
                        denials.append(f"{address}: {decision.reason}")
                if denials:
                    scope_decision = "denied: " + "; ".join(denials)
                    errors.append("capture scope denied: " + "; ".join(denials))
                else:
                    scope_decision = "allowed"

        output_path = Path(output) if output is not None else self._captures / "capture.pcapng"
        free_bytes = self._free_bytes(output_path)
        if free_bytes < effective_limits.min_free_bytes:
            errors.append(
                f"insufficient free disk space: {free_bytes} bytes available, "
                f"{effective_limits.min_free_bytes} required"
            )
        else:
            projected = effective_limits.max_bytes
            if projected is None and effective_limits.ring_enabled:
                projected = effective_limits.ring_max_bytes * effective_limits.ring_files
            if projected is not None and free_bytes < projected + effective_limits.min_free_bytes:
                warnings.append(
                    "requested capture size limit may exhaust free disk space before it is reached"
                )

        privileged, privilege_note = self._privilege_status()
        if privileged is False and source is not CaptureSourceType.IMPORT:
            warnings.append(privilege_note)
        backend = self._select_backend(source, backend_name)
        probe = backend.probe()
        if not probe.available:
            errors.append(f"capture backend {backend.name!r} unavailable: {probe.reason}")
        visibility = advise(source)

        report = PreflightReport(
            ok=not errors,
            source_type=source,
            interface=interface_info,
            link_type=link_type,
            addresses=interface_addresses,
            visibility=visibility,
            filter=effective_filter,
            limits=effective_limits,
            output_path=str(output_path),
            free_bytes=free_bytes,
            min_free_bytes=effective_limits.min_free_bytes,
            privileged=privileged,
            privilege_note=privilege_note,
            backend=backend.name,
            backend_available=probe.available,
            backend_reason=probe.reason,
            scope_decision=scope_decision,
            errors=tuple(errors),
            warnings=tuple(warnings),
        )
        self._audit(
            "capture.preflight",
            target=interface_info.name if interface_info is not None else str(output_path),
            decision=AuditDecision.ALLOW if report.ok else AuditDecision.DENY,
            reason="; ".join(errors) if errors else scope_decision,
            metadata={"scope_decision": scope_decision, "backend": backend.name},
        )
        return report

    # ------------------------------------------------------------------ start/stop
    def start(
        self,
        *,
        source_type: CaptureSourceType | str = CaptureSourceType.INTERFACE,
        interface: str | None = None,
        output: str | Path | None = None,
        limits: CaptureLimits | None = None,
        filter: CaptureFilter | None = None,
        asset_ids: Sequence[str] = (),
        asset_addresses: Sequence[str] = (),
        scope_id: str = "",
        backend_name: str | None = None,
    ) -> CaptureJob:
        """Preflight, persist manifest+job, then start the backend."""
        report = self.preflight(
            source_type=source_type,
            interface=interface,
            output=output,
            limits=limits,
            filter=filter,
            asset_ids=asset_ids,
            asset_addresses=asset_addresses,
            scope_id=scope_id,
            backend_name=backend_name,
        )
        if not report.ok:
            message = "; ".join(report.errors)
            if report.scope_denied:
                raise CaptureScopeError(message)
            raise CaptureValidationError(message)

        backend = self._select_backend(report.source_type, backend_name)
        capture_id = CaptureJobManager.new_capture_id()
        output_path = self._resolve_output_path(output, capture_id, report.limits)
        source = CaptureSource(
            type=report.source_type,
            interface_id=report.interface.stable_id if report.interface is not None else "",
            interface_name=report.interface.name if report.interface is not None else "",
            link_type=report.link_type,
            addresses=report.addresses,
            visibility_note=report.visibility.note,
        )
        job = self._jobs.create(
            capture_id=capture_id,
            backend=backend.name,
            output_path=str(output_path),
            manifest_path=str(self._manifest_path(capture_id)),
            source=source,
            asset_ids=tuple(asset_ids),
            scope_id=scope_id,
        )
        manifest = CaptureManifest(
            capture_id=capture_id,
            asset_ids=tuple(asset_ids),
            scope_id=scope_id,
            operator=self._operator,
            source=CaptureManifestSource(
                type=source.type,
                interface_id=source.interface_id,
                interface_name_at_capture=source.interface_name,
                link_type=link_type_name(source.link_type),
                addresses=source.addresses,
                visibility_note=source.visibility_note,
            ),
            timing=CaptureManifestTiming(
                started_at=utc_now(),
                clock_source=_CLOCK_SOURCE,
            ),
            capture=CaptureManifestCounters(
                format="pcapng",
                filter=report.filter.expression,
                snaplen=report.limits.snaplen,
            ),
            integrity=CaptureManifestIntegrity(),
            tool=CaptureManifestTool(
                kamkatz_version=__version__,
                backend=backend.name,
                backend_version=backend.version,
            ),
            status=ManifestStatus.PLANNED,
        )
        try:
            write_manifest(Path(job.manifest_path), manifest)
            job = self._jobs.transition(capture_id, "preflighted", note="preflight passed")
        except (OSError, CaptureError):
            self._fail_job(capture_id, "could not persist capture plan")
            raise

        request = CaptureRequest(
            source=source,
            output_path=output_path,
            filter=report.filter,
            limits=report.limits,
        )
        try:
            result = backend.start(request)
        except Exception as exc:
            with suppress(CaptureError):
                backend.stop()
            self._fail_job(capture_id, f"backend start failed: {exc}")
            if isinstance(exc, CaptureError):
                raise
            raise CaptureBackendError(f"backend start failed: {exc}") from exc
        if not result.started:
            self._fail_job(capture_id, result.message or "backend did not start")
            raise CaptureBackendError(result.message or "backend did not start")

        with self._lock:
            self._active[capture_id] = backend
        try:
            job = self._jobs.transition(
                capture_id, "running", note=result.message, pid=result.pid
            )
        except CaptureJobError as exc:
            with suppress(CaptureError):
                backend.stop()
            with self._lock:
                self._active.pop(capture_id, None)
            self._fail_job(capture_id, f"could not record running state: {exc}")
            raise
        self._update_manifest(capture_id, status=ManifestStatus.RUNNING)
        self._audit(
            "capture.start",
            run_id=capture_id,
            target=source.interface_name or str(output_path),
            reason="preflight passed",
            metadata={
                "capture_id": capture_id,
                "backend": backend.name,
                "filter": report.filter.expression,
                "scope_decision": report.scope_decision,
                "scope_id": scope_id,
            },
        )
        return job

    def stop(self, capture_id: str) -> CaptureJob:
        """Stop one capture, finalize its manifest and register evidence."""
        job = self._jobs.get(capture_id)
        if job.status in TERMINAL_STATUSES:
            return job
        job = self._jobs.stop(capture_id)
        if job.status is CaptureStatus.CANCELLED:
            self._update_manifest(capture_id, status=ManifestStatus.CANCELLED, ended=True)
            self._audit(
                "capture.stop",
                run_id=capture_id,
                target=capture_id,
                decision=AuditDecision.SKIP,
                reason="cancelled before start",
            )
            return job
        with self._lock:
            backend = self._active.get(capture_id)
        if backend is None:
            job = self._jobs.transition(
                capture_id,
                "interrupted",
                note="no live backend handle",
                error="capture was interrupted: backend handle unavailable",
            )
            self._update_manifest(capture_id, status=ManifestStatus.INTERRUPTED, ended=True)
            return job

        try:
            result = backend.stop()
        except CaptureError as exc:
            with self._lock:
                self._active.pop(capture_id, None)
            self._fail_job(capture_id, f"backend stop failed: {exc}")
            raise
        observed = backend.status()
        self._jobs.update_counters(
            capture_id,
            packet_count=observed.packet_count,
            byte_count=observed.byte_count,
            dropped_packets=observed.dropped_packets,
            rotation_segments=observed.rotation_segments,
        )
        finalizing_note = result.message
        if observed.metrics_note:
            finalizing_note = f"{finalizing_note}; {observed.metrics_note}"
        self._jobs.transition(capture_id, "finalizing", note=finalizing_note)
        finalized = self._finalize(capture_id, stopped=result.stopped)
        with self._lock:
            self._active.pop(capture_id, None)
        return finalized

    # ------------------------------------------------------------------ import/inspect
    def import_file(self, path: str | Path, asset_ids: Sequence[str] = ()) -> CaptureJob:
        """Validate, hash and register an existing PCAP/PCAPNG file."""
        source_path = Path(path)
        backend = self._import_backend
        request = CaptureRequest(
            source=CaptureSource(type=CaptureSourceType.IMPORT),
            output_path=source_path,
            filter=CaptureFilter(expression="ip or ip6 or arp"),
            limits=CaptureLimits(),
        )
        try:
            result = backend.start(request)
        except CaptureError:
            self._audit(
                "capture.import",
                target=str(source_path),
                decision=AuditDecision.DENY,
                reason="invalid capture file",
            )
            raise
        imported = backend.imported
        if imported is None or not result.started:
            raise CaptureBackendError("import backend produced no capture metadata")

        capture_id = CaptureJobManager.new_capture_id()
        manifest = CaptureManifest(
            capture_id=capture_id,
            asset_ids=tuple(asset_ids),
            operator=self._operator,
            source=CaptureManifestSource(
                type=CaptureSourceType.IMPORT,
                link_type="unknown",
                visibility_note=advise(CaptureSourceType.IMPORT).note,
            ),
            timing=CaptureManifestTiming(
                started_at=utc_now(),
                ended_at=utc_now(),
                timestamp_precision="original-capture",
                clock_source="imported: original capture timestamps are preserved",
            ),
            capture=CaptureManifestCounters(
                format=imported.format,
                filter="",
                packet_count=None,
                byte_count=imported.size_bytes,
                dropped_packets=None,
            ),
            integrity=CaptureManifestIntegrity(
                sha256=imported.sha256, size_bytes=imported.size_bytes
            ),
            tool=CaptureManifestTool(
                kamkatz_version=__version__,
                backend=backend.name,
                backend_version=backend.version,
            ),
            status=ManifestStatus.IMPORTED,
        )
        manifest_path = self._manifest_path(capture_id)
        write_manifest(manifest_path, manifest)
        try:
            job = self._jobs.create(
                capture_id=capture_id,
                backend=backend.name,
                output_path=str(source_path),
                manifest_path=str(manifest_path),
                source=CaptureSource(type=CaptureSourceType.IMPORT),
                asset_ids=tuple(asset_ids),
            )
        except Exception:
            manifest_path.unlink(missing_ok=True)
            raise
        for status, note in (
            ("preflighted", "offline import validated"),
            ("running", "importing capture file"),
            ("finalizing", "hashing complete"),
            ("complete", "import finished"),
        ):
            job = self._jobs.transition(capture_id, status, note=note)
        self._jobs.update_counters(
            capture_id, byte_count=imported.size_bytes, dropped_packets=None
        )
        job = self._jobs.get(capture_id)
        self.register_evidence(job, source_path)
        self._audit(
            "capture.import",
            run_id=capture_id,
            target=str(source_path),
            reason=f"imported {imported.format} capture",
            metadata={
                "sha256": imported.sha256,
                "size_bytes": imported.size_bytes,
                "asset_ids": list(asset_ids),
            },
        )
        return job

    def inspect(self, path: str | Path) -> CaptureInspection:
        """Summarize a capture file offline (no dissection, no privileges)."""
        target = Path(path)
        try:
            digest, file_size = hash_capture_file(target)
        except OSError as exc:
            raise CaptureValidationError(f"cannot read capture file {target}: {exc}") from exc
        reader = PcapReader(target, max_file_bytes=self._max_import_bytes)
        record_count = 0
        captured_bytes = 0
        first_timestamp: float | None = None
        last_timestamp: float | None = None
        link_types: set[int] = set()
        try:
            for record in reader:
                record_count += 1
                captured_bytes += record.captured_len
                link_types.add(record.link_type)
                if first_timestamp is None:
                    first_timestamp = record.timestamp
                last_timestamp = record.timestamp
        except PcapFormatError as exc:
            raise CaptureValidationError(f"invalid capture file {target}: {exc}") from exc
        return CaptureInspection(
            path=str(target),
            format=reader.format,
            link_types=tuple(sorted(link_types)),
            interfaces=reader.interfaces,
            record_count=record_count,
            byte_count=captured_bytes,
            file_size=file_size,
            first_timestamp=first_timestamp,
            last_timestamp=last_timestamp,
            truncated=reader.truncated,
            sha256=digest,
        )

    # ------------------------------------------------------------------ derived exports
    def export_derived(self, source: str | Path, destination: str | Path) -> Path:
        """Copy a capture to a new derived artifact without touching the original.

        The source is only ever opened for reading and the destination must not
        already exist, so an export can never overwrite evidence (directly or
        through a symlink).  Packet payloads are copied verbatim: text redaction
        would corrupt binary capture bytes, so redaction applies only to derived
        *text* exports, never to the original capture file.
        """
        src = Path(source)
        dst = Path(destination)
        if not src.is_file():
            raise CaptureValidationError(f"capture file not found: {src}")
        try:
            same_target = src.resolve() == dst.resolve()
        except OSError as exc:
            raise CaptureValidationError(f"cannot resolve capture paths: {exc}") from exc
        if same_target:
            raise CaptureValidationError("derived export must not target the source capture")
        if dst.exists() or dst.is_symlink():
            raise CaptureValidationError(f"derived export destination already exists: {dst}")
        _ensure_private_dir(dst.parent)
        try:
            shutil.copyfile(src, dst)
        except OSError as exc:
            raise CaptureValidationError(f"cannot write derived export {dst}: {exc}") from exc
        if os.name == "posix":
            with suppress(OSError):
                os.chmod(dst, 0o600)
        return dst

    # ------------------------------------------------------------------ evidence hook
    def register_evidence(
        self, job: CaptureJob, path: str | Path | None = None
    ) -> EvidenceArtifact | None:
        """Register a finished/imported capture with the supplied EvidenceStore.

        The artifact records provenance and hashes only: packet payloads are
        never copied into the evidence journal (``redaction_state`` is
        ``withheld``), because a text-redaction pass would silently corrupt
        binary capture bytes.
        """
        store = self._evidence_store
        if store is None:
            return None
        target = Path(path) if path is not None else Path(job.output_path)
        evidence_id = f"capture-{job.capture_id}"
        existing = store.get(evidence_id)
        if existing is not None:
            return existing
        try:
            digest, size = hash_capture_file(target)
        except OSError as exc:
            raise CaptureIntegrityError(f"cannot hash capture for evidence: {exc}") from exc
        artifact = EvidenceArtifact(
            evidence_id=evidence_id,
            run_id=job.capture_id,
            asset_id=job.asset_ids[0] if job.asset_ids else "",
            check_id="capture",
            check_version="1.0",
            target_id=job.source.interface_name if job.source is not None else "",
            source_protocol="pcap",
            mime_type=_PCAP_MIME_TYPE,
            redaction_state=RedactionState.WITHHELD.value,
            retention_metadata={
                "capture_path": str(target),
                "capture_sha256": digest,
                "capture_size_bytes": size,
                "capture_manifest": job.manifest_path,
                "capture_status": job.status.value,
            },
        )
        return store.add(artifact, b"")

    # ------------------------------------------------------------------ internals
    def _select_backend(
        self, source_type: CaptureSourceType, backend_name: str | None
    ) -> CaptureBackend:
        if source_type is CaptureSourceType.IMPORT:
            return self._import_backend
        live = self._live_backend
        if backend_name in (None, "", "auto", live.name):
            return live
        if backend_name == self._import_backend.name:
            return self._import_backend
        raise CaptureBackendError(f"unknown capture backend: {backend_name!r}")

    def _manifest_path(self, capture_id: str) -> Path:
        return self._manifests / f"{capture_id}.json"

    def _resolve_output_path(
        self, output: str | Path | None, capture_id: str, limits: CaptureLimits
    ) -> Path:
        target = Path(output) if output is not None else self._captures / f"{capture_id}.pcapng"
        if limits.ring_enabled:
            if target.suffix:
                directory = target.parent
                primary = target
            else:
                directory = target
                primary = directory / f"{capture_id}.pcapng"
            _ensure_private_dir(directory)
            return primary
        _ensure_private_dir(target.parent)
        return target

    def _capture_files(self, output: Path, segments: tuple[str, ...]) -> list[Path]:
        if not segments:
            return [output]
        parent = output.parent.resolve()
        files: list[Path] = []
        for name in dict.fromkeys(segments):
            candidate = output.parent / name
            try:
                resolved = candidate.resolve()
            except OSError:
                continue
            if resolved.parent == parent and candidate.is_file():
                files.append(candidate)
        return files

    def _finalize(self, capture_id: str, *, stopped: bool) -> CaptureJob:
        job = self._jobs.get(capture_id)
        output = Path(job.output_path) if job.output_path else None
        files = self._capture_files(output, job.rotation_segments) if output is not None else []
        if not files or not all(item.is_file() for item in files):
            job = self._jobs.transition(
                capture_id,
                "interrupted",
                note="capture output missing",
                error="capture output missing; cannot attest integrity",
            )
            self._update_manifest(capture_id, status=ManifestStatus.INTERRUPTED, ended=True)
            self._audit(
                "capture.finalize",
                run_id=capture_id,
                target=capture_id,
                decision=AuditDecision.SKIP,
                reason="capture output missing",
            )
            return job
        try:
            integrity = integrity_for_files(files)
        except OSError as exc:
            job = self._jobs.transition(
                capture_id,
                "interrupted",
                note="capture hashing failed",
                error=f"capture hashing failed: {exc}",
            )
            self._update_manifest(capture_id, status=ManifestStatus.INTERRUPTED, ended=True)
            return job
        target_status = "complete" if stopped else "interrupted"
        manifest_status = ManifestStatus.COMPLETE if stopped else ManifestStatus.INTERRUPTED
        job = self._jobs.transition(
            capture_id,
            target_status,
            note="capture finalized" if stopped else "backend did not stop cleanly",
        )
        self._update_manifest(
            capture_id, status=manifest_status, integrity=integrity, ended=True
        )
        self.register_evidence(job)
        self._audit(
            "capture.finalize",
            run_id=capture_id,
            target=capture_id,
            decision=AuditDecision.ALLOW if stopped else AuditDecision.SKIP,
            reason=manifest_status.value,
            metadata={"sha256": integrity.sha256, "size_bytes": integrity.size_bytes},
        )
        return job

    def _fail_job(self, capture_id: str, message: str) -> CaptureJob:
        try:
            job = self._jobs.transition(
                capture_id, "failed", note="capture failed", error=message
            )
        except CaptureJobError:
            job = self._jobs.get(capture_id)
        self._update_manifest(capture_id, status=ManifestStatus.FAILED, ended=True)
        if job.output_path:
            partial = Path(job.output_path)
            try:
                if partial.is_file() and partial.stat().st_size == 0:
                    partial.unlink()
            except OSError:
                pass
        self._audit(
            "capture.fail",
            run_id=capture_id,
            target=capture_id,
            decision=AuditDecision.DENY,
            reason=message,
        )
        return job

    def _update_manifest(
        self,
        capture_id: str,
        *,
        status: ManifestStatus | None = None,
        integrity: CaptureManifestIntegrity | None = None,
        ended: bool = False,
    ) -> None:
        try:
            job = self._jobs.get(capture_id)
        except CaptureJobError:
            return
        if not job.manifest_path:
            return
        path = Path(job.manifest_path)
        try:
            manifest = load_manifest(path)
        except CaptureManifestError:
            return
        counters = replace(
            manifest.capture,
            packet_count=job.packet_count,
            byte_count=job.byte_count,
            dropped_packets=job.dropped_packets,
            rotation_segments=job.rotation_segments or manifest.capture.rotation_segments,
        )
        updated = replace(
            manifest,
            status=status if status is not None else manifest.status,
            capture=counters,
            integrity=integrity if integrity is not None else manifest.integrity,
            timing=(
                replace(manifest.timing, ended_at=utc_now())
                if ended
                else manifest.timing
            ),
        )
        try:
            write_manifest(path, updated)
        except OSError:
            return

    def _audit(
        self,
        action: str,
        *,
        run_id: str = "capture",
        target: str = "",
        decision: AuditDecision | str = AuditDecision.ALLOW,
        reason: str = "",
        metadata: dict[str, Any] | None = None,
    ) -> None:
        log = self._audit_log
        if log is None:
            return
        merged: dict[str, Any] = {"action": action}
        if metadata:
            merged.update(metadata)
        policy = self._scope_policy
        log.record(
            run_id=run_id,
            operator=self._operator,
            scope_id=policy.scope.scope_id if policy is not None else "",
            action_class=ActionClass.PASSIVE,
            target=target,
            decision=decision,
            reason=reason,
            metadata=merged,
        )

    @staticmethod
    def _free_bytes(path: Path) -> int:
        candidate = path
        while not candidate.exists() and candidate != candidate.parent:
            candidate = candidate.parent
        try:
            return shutil.disk_usage(candidate).free
        except OSError:
            return 0

    @staticmethod
    def _privilege_status() -> tuple[bool | None, str]:
        if os.name != "posix" or not hasattr(os, "geteuid"):
            return None, "capture privileges cannot be inspected on this platform"
        if os.geteuid() == 0:
            return True, "running as root (uid 0): live capture is permitted"
        return (
            False,
            "live capture normally requires root, a setuid dumpcap or BPF device "
            "permissions; KAMKATZ never elevates privileges",
        )


def _ensure_private_dir(path: Path) -> Path:
    """Create ``path`` as ``0700``; never chmod a directory that already exists."""
    path = Path(path)
    if path.is_dir():
        return path
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    if os.name == "posix":
        with suppress(OSError):
            os.chmod(path, 0o700)
    return path
