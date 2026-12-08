"""Isolated-lab raw network replay: the only replay mode that transmits.

The service is disabled by default.  A run needs a named, approved
:class:`~kamkatz.network.replay.models.LabProfile`, a passing preflight,
``confirm_isolated_lab=True`` *and* a second ``confirm=True``.  There is no
force/bypass path: any failed or unverifiable preflight gate yields a
``PREFLIGHT_REJECTED`` job and no transmit handle is opened.

Budgets are enforced inside the transmit loop (packets, elapsed time, rate),
not only by CLI flags, and the loop stops immediately on operator request,
topology drift, interface disappearance or backend error.  Sender counts are
never presented as receiver success: ``RECEIVER_OBSERVED`` requires a
receiver-side capture and ``APPLICATION_ACCEPTED`` requires simulator or
test-receiver evidence.
"""

from __future__ import annotations

import hashlib
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
from collections import Counter
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field, replace
from enum import Enum
from pathlib import Path
from typing import Any, Protocol

from kamkatz.app.audit import AuditDecision, AuditLog
from kamkatz.network.capture.manifest import CaptureManifest, hash_capture_file
from kamkatz.network.capture.pcapng import PcapReader, PcapRecord, write_pcap
from kamkatz.storage.io import write_private_json

from .environment import LabEnvironment, LabEnvironmentProvider, SystemEnvironmentProvider
from .jobs import ReplayJobStore, audit_replay_operation, new_replay_job_id, record_replay_audit
from .lab import LabProfileStore
from .models import (
    REPLAY_SCHEMA_VERSION,
    LabProfile,
    ReplayBackendError,
    ReplayBudgets,
    ReplayConfirmationError,
    ReplayEvidenceError,
    ReplayJob,
    ReplayJobError,
    ReplayMetrics,
    ReplayMode,
    ReplayProfileError,
    ReplayState,
    ReplayTransition,
    utc_now,
)
from .preflight import PreflightReport, ReplayPreflight, capture_inventory

__all__ = [
    "RAW_REPLAY_SESSION_CAVEATS",
    "BackendAvailability",
    "ExtraPacket",
    "RawNetworkReplayService",
    "ReceiverComparison",
    "ReceiverMismatchReason",
    "ReplayPlan",
    "SocketTransmitBackend",
    "TcpreplayBackend",
    "TcpreplayDelivery",
    "TransmitBackend",
    "UnmatchedPacket",
    "compare_receiver",
]

#: Why delivered packets are not a working camera session.  Raw replay copies
#: frames from a capture; it cannot recreate the live TCP/TLS/application state
#: the original parties shared.
RAW_REPLAY_SESSION_CAVEATS = (
    "Raw replay retransmits captured frames; it does not recreate the session.",
    "TCP sequence/ack numbers and window state are stale: receivers may RST or drop segments.",
    "TLS and other encrypted transports cannot be resumed: no session keys are present.",
    "Authentication state, cookies, nonces and timestamps are from the capture and are usually rejected.",
    "Application protocols that depend on live state may fail even when packets are delivered.",
    "Packet delivery is not application-session success; receiver/simulator evidence is required.",
)


# ---------------------------------------------------------------------- backend


@dataclass(frozen=True, slots=True)
class BackendAvailability:
    """Whether a transmit backend can be used here, and why not."""

    available: bool
    reason: str

    def __post_init__(self) -> None:
        if not isinstance(self.available, bool):
            raise ReplayBackendError("backend availability must be a boolean")
        if not self.reason.strip():
            raise ReplayBackendError("backend availability needs an explicit reason")


class TransmitBackend(Protocol):
    """Minimal capability-guarded transmit interface."""

    @property
    def name(self) -> str:
        """Stable backend name for reports."""
        ...

    def available(self) -> BackendAvailability:
        """Whether a transmit handle can be opened on this platform."""
        ...

    def open(self, interface: str, *, link_type: int = 1) -> None:
        """Open the transmit handle on one interface."""
        ...

    def send(self, packet: bytes) -> int:
        """Send one frame; returns the number of bytes written."""
        ...

    def close(self) -> None:
        """Close the handle; safe to call when already closed."""
        ...


class SocketTransmitBackend:
    """Linux ``AF_PACKET`` raw send socket, capability-guarded.

    On platforms where a raw send socket cannot be opened (or without the
    privileges it needs) :meth:`available` reports an explicit reason and
    :meth:`open` refuses.  The check itself opens no socket.
    """

    name = "socket-raw"

    def __init__(self) -> None:
        self._socket: socket.socket | None = None

    def available(self) -> BackendAvailability:
        """Probe capabilities without creating a socket."""
        if not sys.platform.startswith("linux"):
            return BackendAvailability(
                False,
                "raw transmit sockets are only implemented for Linux AF_PACKET "
                f"in this build (platform: {sys.platform})",
            )
        if not hasattr(socket, "AF_PACKET"):
            return BackendAvailability(False, "this Python build has no AF_PACKET support")
        if hasattr(os, "geteuid") and os.geteuid() != 0:
            return BackendAvailability(False, "raw transmit requires root or CAP_NET_RAW")
        return BackendAvailability(True, "Linux AF_PACKET raw send socket")

    def open(self, interface: str, *, link_type: int = 1) -> None:
        """Open and bind the raw send socket on ``interface``."""
        del link_type  # AF_PACKET sends the captured frame unchanged.
        availability = self.available()
        if not availability.available:
            raise ReplayBackendError(availability.reason)
        if self._socket is not None:
            raise ReplayBackendError("transmit backend is already open")
        raw = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
        try:
            raw.bind((interface, 0))
        except OSError:
            raw.close()
            raise
        self._socket = raw

    def send(self, packet: bytes) -> int:
        """Write one frame to the bound interface."""
        if self._socket is None:
            raise ReplayBackendError("transmit backend is not open")
        if not isinstance(packet, (bytes, bytearray, memoryview)):
            raise ReplayBackendError("packets must be bytes-like")
        return self._socket.send(bytes(packet))

    def close(self) -> None:
        """Close the handle if open."""
        if self._socket is not None:
            self._socket.close()
            self._socket = None


@dataclass(frozen=True, slots=True)
class TcpreplayDelivery:
    """What one bounded ``tcpreplay`` invocation reported.

    ``returncode`` and the captured output describe packet *delivery* by the
    backend, never application-session success.
    """

    argv: tuple[str, ...]
    returncode: int | None
    stdout: str = ""
    stderr: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "argv": list(self.argv),
            "returncode": self.returncode,
            "stdout": self.stdout,
            "stderr": self.stderr,
        }


class TcpreplayBackend:
    """Optional ``tcpreplay`` backend that degrades gracefully when absent.

    ``tcpreplay`` sends whole capture files, so this backend buffers the frames
    the service submits and runs a single, bounded ``tcpreplay`` process on
    :meth:`close`.  ``send`` returns the number of bytes buffered - it is NOT
    proof of delivery; delivery is whatever ``tcpreplay`` reports and still
    needs receiver-side evidence before any success claim.

    When the executable is missing, :meth:`available` reports that explicitly
    and :meth:`open` refuses, while every other replay mode keeps working.  The
    argv is a fixed allowlist: no stealth, evasion, fuzzing or loop options are
    ever passed, and the subprocess is bounded by a timeout.
    """

    name = "tcpreplay"

    def __init__(
        self,
        *,
        executable: str | None = None,
        runner: Callable[..., Any] | None = None,
        pps: float = 100.0,
        duration_seconds: float = 60.0,
        which: Callable[[str], str | None] | None = None,
    ) -> None:
        if not (0 < float(pps) < float("inf")):
            raise ReplayBackendError("tcpreplay pps must be a finite positive number")
        if not (0 < float(duration_seconds) < float("inf")):
            raise ReplayBackendError("tcpreplay duration must be a finite positive number")
        self._executable = executable
        self._runner = runner if runner is not None else subprocess.run
        self._pps = float(pps)
        self._duration_seconds = float(duration_seconds)
        self._which = which if which is not None else shutil.which
        self._interface: str | None = None
        self._link_type = 1
        self._buffer: list[bytes] = []
        self._delivery: TcpreplayDelivery | None = None

    @property
    def delivery(self) -> TcpreplayDelivery | None:
        """The last completed invocation's report, if any."""
        return self._delivery

    @classmethod
    def from_profile(
        cls,
        profile: LabProfile,
        *,
        executable: str | None = None,
        runner: Callable[..., Any] | None = None,
        which: Callable[[str], str | None] | None = None,
    ) -> TcpreplayBackend:
        """Build a backend whose rate and duration come from the lab profile.

        The profile's budgets are the upper bound for both the service loop and
        the ``tcpreplay`` process, so the optional backend can never run faster
        or longer than the approved lab profile allows.
        """
        if not isinstance(profile, LabProfile):
            raise ReplayBackendError("from_profile requires an approved LabProfile")
        return cls(
            executable=executable,
            runner=runner,
            which=which,
            pps=profile.budgets.max_rate_pps,
            duration_seconds=profile.budgets.max_duration_seconds,
        )

    def _binary(self) -> str | None:
        if self._executable:
            return self._executable
        try:
            return self._which("tcpreplay")
        except OSError:
            return None

    def available(self) -> BackendAvailability:
        """Report whether ``tcpreplay`` exists; never runs or opens anything."""
        binary = self._binary()
        if not binary:
            return BackendAvailability(
                False,
                "tcpreplay is not installed; raw network replay has no transmit "
                "backend on this host (offline and semantic replay still work)",
            )
        return BackendAvailability(True, f"tcpreplay backend at {binary}")

    def open(self, interface: str, *, link_type: int = 1) -> None:
        """Start buffering for one bounded replay on ``interface``."""
        availability = self.available()
        if not availability.available:
            raise ReplayBackendError(availability.reason)
        if self._interface is not None:
            raise ReplayBackendError("tcpreplay backend is already open")
        self._interface = interface
        self._link_type = link_type
        self._buffer = []

    def send(self, packet: bytes) -> int:
        """Buffer one frame; the return value is bytes buffered, not delivered."""
        if self._interface is None:
            raise ReplayBackendError("tcpreplay backend is not open")
        if not isinstance(packet, (bytes, bytearray, memoryview)):
            raise ReplayBackendError("packets must be bytes-like")
        data = bytes(packet)
        self._buffer.append(data)
        return len(data)

    def close(self) -> None:
        """Run one bounded, allowlisted ``tcpreplay`` on the buffered frames."""
        interface = self._interface
        packets = list(self._buffer)
        link_type = self._link_type
        self._interface = None
        self._buffer = []
        if interface is None or not packets:
            return
        binary = self._binary()
        if not binary:
            raise ReplayBackendError("tcpreplay disappeared before transmission")
        workdir = Path(tempfile.mkdtemp(prefix="kamkatz-tcpreplay-"))
        try:
            capture = write_pcap(workdir / "replay.pcap", packets, link_type=link_type)
            argv = [
                binary,
                f"--intf1={interface}",
                f"--pps={self._pps:g}",
                str(capture),
            ]
            try:
                completed = self._runner(argv, timeout=self._duration_seconds)
            except subprocess.TimeoutExpired as exc:
                raise ReplayBackendError(
                    "tcpreplay exceeded the bounded replay duration"
                ) from exc
            except OSError as exc:
                raise ReplayBackendError(f"tcpreplay could not be executed: {exc}") from exc
            self._delivery = TcpreplayDelivery(
                argv=tuple(argv),
                returncode=getattr(completed, "returncode", None),
                stdout=str(getattr(completed, "stdout", "") or ""),
                stderr=str(getattr(completed, "stderr", "") or ""),
            )
            if self._delivery.returncode not in (0, None):
                raise ReplayBackendError(
                    f"tcpreplay exited with {self._delivery.returncode}"
                )
        finally:
            shutil.rmtree(workdir, ignore_errors=True)


# ---------------------------------------------------------------------- receiver comparison


class ReceiverMismatchReason(str, Enum):
    """Why a source packet was not matched in the receiver capture."""

    NOT_OBSERVED = "not-observed"
    LINK_LAYER = "link-layer-context"
    TRUNCATED = "truncated-or-unsupported-encapsulation"


@dataclass(frozen=True, slots=True)
class UnmatchedPacket:
    """One source packet missing from the receiver capture."""

    index: int
    timestamp: float
    captured_len: int
    reason: ReceiverMismatchReason
    detail: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "index": self.index,
            "timestamp": self.timestamp,
            "captured_len": self.captured_len,
            "reason": self.reason.value,
            "detail": self.detail,
        }


@dataclass(frozen=True, slots=True)
class ExtraPacket:
    """One receiver packet that was not in the source capture."""

    index: int
    timestamp: float
    captured_len: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "index": self.index,
            "timestamp": self.timestamp,
            "captured_len": self.captured_len,
        }


def _fingerprint(record: PcapRecord) -> tuple[int, str]:
    return (record.link_type, hashlib.sha256(record.data).hexdigest())


@dataclass(frozen=True, slots=True)
class ReceiverComparison:
    """Honest sender-vs-receiver packet inventory diff."""

    source_packets: int
    receiver_packets: int
    matched: int
    unmatched: tuple[UnmatchedPacket, ...] = ()
    extra: tuple[ExtraPacket, ...] = ()
    reason_counts: Mapping[str, int] = field(default_factory=dict)

    @property
    def observed(self) -> bool:
        """Whether the receiver saw at least one source packet."""
        return self.matched > 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "source_packets": self.source_packets,
            "receiver_packets": self.receiver_packets,
            "matched": self.matched,
            "unmatched": [item.to_dict() for item in self.unmatched],
            "extra": [item.to_dict() for item in self.extra],
            "reason_counts": dict(self.reason_counts),
            "observed": self.observed,
        }


def compare_receiver(source_pcap: str | Path, receiver_pcap: str | Path) -> ReceiverComparison:
    """Compare a source capture with what a receiver-side capture observed.

    Packets are matched by exact link type plus payload hash.  Unmatched source
    packets are classified with a reason class; receiver-only packets are
    reported as extras.  Nothing here opens a network handle.
    """
    source_records = list(PcapReader(source_pcap))
    receiver_records = list(PcapReader(receiver_pcap))
    remaining = Counter(_fingerprint(record) for record in receiver_records)
    receiver_link_types = {record.link_type for record in receiver_records}
    matched = 0
    unmatched: list[UnmatchedPacket] = []
    for record in source_records:
        key = _fingerprint(record)
        if remaining[key] > 0:
            remaining[key] -= 1
            matched += 1
            continue
        reason = ReceiverMismatchReason.NOT_OBSERVED
        detail = "no identical frame reached the receiver capture"
        if receiver_link_types and record.link_type not in receiver_link_types:
            reason = ReceiverMismatchReason.LINK_LAYER
            detail = (
                f"source link type {record.link_type} does not appear at the receiver "
                f"(saw {', '.join(str(item) for item in sorted(receiver_link_types))})"
            )
        elif any(
            item.link_type == record.link_type
            and len(item.data) < len(record.data)
            and record.data.startswith(item.data)
            for item in receiver_records
        ):
            reason = ReceiverMismatchReason.TRUNCATED
            detail = "receiver has a truncated prefix of this frame"
        unmatched.append(
            UnmatchedPacket(
                index=record.index,
                timestamp=record.timestamp,
                captured_len=record.captured_len,
                reason=reason,
                detail=detail,
            )
        )
    extra: list[ExtraPacket] = []
    seen: Counter[tuple[int, str]] = Counter()
    for record in receiver_records:
        key = _fingerprint(record)
        if remaining[key] > seen[key]:
            seen[key] += 1
            extra.append(
                ExtraPacket(
                    index=record.index,
                    timestamp=record.timestamp,
                    captured_len=record.captured_len,
                )
            )
    reason_counts = Counter(item.reason.value for item in unmatched)
    return ReceiverComparison(
        source_packets=len(source_records),
        receiver_packets=len(receiver_records),
        matched=matched,
        unmatched=tuple(unmatched),
        extra=tuple(extra),
        reason_counts=dict(sorted(reason_counts.items())),
    )


# ---------------------------------------------------------------------- plan


@dataclass(frozen=True, slots=True)
class ReplayPlan:
    """A dry-run plan: preflight outcome, inventory and budgets."""

    profile_id: str
    capture_path: str
    capture_sha256: str
    state: ReplayState
    preflight: PreflightReport
    packets: int = 0
    destinations: tuple[str, ...] = ()
    interface: str = ""
    budgets: ReplayBudgets | None = None
    receiver_identity: str = ""
    receiver_observation_point: str = ""

    @property
    def ready(self) -> bool:
        """Whether the plan may proceed to the confirmation step."""
        return self.state is ReplayState.READY_FOR_OPERATOR_CONFIRMATION

    def to_dict(self) -> dict[str, Any]:
        return {
            "profile_id": self.profile_id,
            "capture_path": self.capture_path,
            "capture_sha256": self.capture_sha256,
            "state": self.state.value,
            "packets": self.packets,
            "destinations": list(self.destinations),
            "interface": self.interface,
            "budgets": self.budgets.to_dict() if self.budgets is not None else None,
            "receiver_identity": self.receiver_identity,
            "receiver_observation_point": self.receiver_observation_point,
            "preflight": self.preflight.to_dict(),
        }

    def render(self) -> str:
        """Human-readable plan followed by the full preflight report."""
        budgets = (
            f"{self.budgets.max_packets} packets, {self.budgets.max_duration_seconds:g}s, "
            f"{self.budgets.max_rate_pps:g} pps"
            if self.budgets is not None
            else "<no profile>"
        )
        lines = [
            f"Replay plan: {self.capture_path}",
            f"Profile: {self.profile_id}",
            f"Interface: {self.interface or '<unknown>'}",
            f"Packets: {self.packets}",
            f"Destinations: {', '.join(self.destinations) or '<none>'}",
            f"Budgets: {budgets}",
            f"Receiver: {self.receiver_identity or '<none>'} "
            f"({self.receiver_observation_point or 'no observation point'})",
            f"State: {self.state.value}",
            "",
            self.preflight.render(),
        ]
        return "\n".join(lines)


# ---------------------------------------------------------------------- service


class RawNetworkReplayService:
    """Isolated-lab transmit service with enforced budgets and honest states."""

    def __init__(
        self,
        root: str | Path,
        *,
        profiles: LabProfileStore | None = None,
        environment: LabEnvironmentProvider | None = None,
        backend: TransmitBackend | None = None,
        audit: AuditLog | None = None,
        jobs: ReplayJobStore | None = None,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] = time.sleep,
        topology_check_interval: int = 100,
    ) -> None:
        if topology_check_interval < 1:
            raise ValueError("topology_check_interval must be positive")
        self.root = Path(root)
        self.profiles = profiles if profiles is not None else LabProfileStore(self.root)
        self.environment = (
            environment if environment is not None else SystemEnvironmentProvider()
        )
        self.backend = backend if backend is not None else SocketTransmitBackend()
        self.audit = audit
        self.jobs = jobs if jobs is not None else ReplayJobStore(self.root)
        self.clock = clock
        self.sleep = sleep
        self.topology_check_interval = topology_check_interval
        self._stop_events: dict[str, threading.Event] = {}
        self._lock = threading.Lock()

    # ------------------------------------------------------------------ planning
    def preflight(
        self,
        capture_path: str | Path,
        profile_id: str,
        *,
        manifest: CaptureManifest | None = None,
        expected_capture_hash: str | None = None,
    ) -> PreflightReport:
        """Run every isolation gate; never opens a transmit handle."""
        preflight = ReplayPreflight(self.profiles, self.environment)
        return preflight.run(
            capture_path,
            profile_id,
            manifest=manifest,
            expected_capture_hash=expected_capture_hash,
        )

    def plan(
        self,
        capture_path: str | Path,
        profile_id: str,
        *,
        manifest: CaptureManifest | None = None,
        expected_capture_hash: str | None = None,
    ) -> ReplayPlan:
        """Dry-run: preflight plus packet inventory, no transmission."""
        report = self.preflight(
            capture_path,
            profile_id,
            manifest=manifest,
            expected_capture_hash=expected_capture_hash,
        )
        packets = 0
        destinations: tuple[str, ...] = ()
        try:
            inventory = capture_inventory(capture_path)
        except (OSError, ValueError):
            inventory = None
        if inventory is not None:
            packets = inventory.packets
            destinations = inventory.destinations
        profile: LabProfile | None = None
        try:
            profile = self.profiles.load(profile_id)
        except ReplayProfileError:
            profile = None
        return ReplayPlan(
            profile_id=profile_id,
            capture_path=str(capture_path),
            capture_sha256=report.capture_sha256,
            state=report.state,
            preflight=report,
            packets=packets,
            destinations=destinations,
            interface=report.interface,
            budgets=profile.budgets if profile is not None else None,
            receiver_identity=profile.receiver_identity if profile is not None else "",
            receiver_observation_point=(
                profile.receiver_observation_point if profile is not None else ""
            ),
        )

    # ------------------------------------------------------------------ run
    def run(
        self,
        capture_path: str | Path,
        profile_id: str,
        *,
        confirm_isolated_lab: bool = False,
        confirm: bool = False,
        operator: str = "",
        manifest: CaptureManifest | None = None,
        expected_capture_hash: str | None = None,
        on_packet: Callable[[str, int], None] | None = None,
    ) -> ReplayJob:
        """Transmit a capture into the isolated lab after all gates pass.

        Both confirmations are mandatory; without them nothing is created and
        :class:`ReplayConfirmationError` is raised.
        """
        if not (confirm_isolated_lab and confirm):
            audit_replay_operation(
                self.audit,
                mode=ReplayMode.RAW_NETWORK,
                action="confirmations",
                outcome=(
                    "denied: raw network replay requires confirm_isolated_lab=True "
                    "and confirm=True"
                ),
                profile_id=profile_id,
                operator=operator,
                target=profile_id,
                decision=AuditDecision.DENY,
                parameters={
                    "confirm_isolated_lab": bool(confirm_isolated_lab),
                    "confirm": bool(confirm),
                },
            )
            raise ReplayConfirmationError(
                "raw network replay is disabled by default: pass confirm_isolated_lab=True "
                "and a second confirm=True after reviewing the preflight report"
            )
        report = self.preflight(
            capture_path,
            profile_id,
            manifest=manifest,
            expected_capture_hash=expected_capture_hash,
        )
        job_id = new_replay_job_id(ReplayMode.RAW_NETWORK)
        params: dict[str, Any] = {
            "capture_path": str(capture_path),
            "profile_id": profile_id,
            "interface": report.interface,
            "confirm_isolated_lab": True,
            "confirm": True,
            "expected_capture_hash": expected_capture_hash or "",
        }
        report_path = str(self.root / "reports" / f"{job_id}.json")
        now = utc_now()
        if not report.passed:
            job = ReplayJob(
                job_id=job_id,
                mode=ReplayMode.RAW_NETWORK,
                source_capture_hash=report.capture_sha256,
                state=ReplayState.PREFLIGHT_REJECTED,
                profile_id=profile_id,
                params=params,
                operator=operator,
                created_at=now,
                updated_at=now,
                ended_at=now,
                report_path=report_path,
                errors=tuple(check.reason for check in report.failed_checks),
                history=(ReplayTransition(ReplayState.PREFLIGHT_REJECTED, now, "preflight rejected"),),
            )
            self.jobs.create(job)
            self._write_report(job, preflight=report)
            record_replay_audit(
                self.audit,
                job=job,
                action="preflight",
                outcome="preflight rejected",
                target=profile_id,
                interface=report.interface,
                decision=AuditDecision.DENY,
                parameters={"failed_checks": [check.name for check in report.failed_checks]},
            )
            return job
        job = ReplayJob(
            job_id=job_id,
            mode=ReplayMode.RAW_NETWORK,
            source_capture_hash=report.capture_sha256,
            state=ReplayState.READY_FOR_OPERATOR_CONFIRMATION,
            profile_id=profile_id,
            params=params,
            operator=operator,
            created_at=now,
            updated_at=now,
            report_path=report_path,
            history=(
                ReplayTransition(
                    ReplayState.READY_FOR_OPERATOR_CONFIRMATION, now, "preflight passed"
                ),
            ),
        )
        self.jobs.create(job)
        record_replay_audit(
            self.audit,
            job=job,
            action="preflight",
            outcome="preflight passed; awaiting confirmations",
            target=profile_id,
            interface=report.interface,
        )
        job = self.jobs.transition(
            job_id,
            ReplayState.RUNNING,
            note="operator confirmed isolated lab and transmission",
        )
        return self._transmit(job, Path(capture_path), profile_id, on_packet=on_packet)

    def _facts(self, profile: LabProfile) -> LabEnvironment | None:
        try:
            return self.environment.facts(profile.interface_stable_id)
        except Exception:
            return None

    def _transmit(
        self,
        job: ReplayJob,
        capture_path: Path,
        profile_id: str,
        *,
        on_packet: Callable[[str, int], None] | None,
    ) -> ReplayJob:
        try:
            profile = self.profiles.load(profile_id)
        except ReplayProfileError as exc:
            metrics = job.metrics
            note = f"lab profile disappeared before transmission: {exc}"
            return self._finish(job, ReplayState.FAILED, metrics, note, [note])
        initial = self._facts(profile)
        stop_event = threading.Event()
        with self._lock:
            self._stop_events[job.job_id] = stop_event
        backend = self.backend
        metrics = job.metrics
        errors: list[str] = []
        opened = False
        final_state = ReplayState.TRANSMISSION_COMPLETE_UNVERIFIED
        note = "all captured packets submitted to the transmit backend"
        try:
            availability = backend.available()
            if not availability.available:
                final_state = ReplayState.FAILED
                note = f"transmit backend unavailable: {availability.reason}"
                errors.append(note)
            elif initial is None:
                final_state = ReplayState.STOPPED_BY_TOPOLOGY_CHANGE
                note = "interface facts unavailable before transmission; failing closed"
            else:
                self._enforce_transmit_guard(job, profile, initial, capture_path)
                interval = 1.0 / profile.budgets.max_rate_pps
                start = self.clock()
                last_send = start
                reader = PcapReader(capture_path)
                for record in reader:
                    if stop_event.is_set():
                        final_state = ReplayState.STOPPED_BY_OPERATOR
                        note = "stopped immediately by operator request"
                        break
                    now = self.clock()
                    if now - start >= profile.budgets.max_duration_seconds:
                        final_state = ReplayState.STOPPED_BY_BUDGET
                        note = (
                            f"duration budget {profile.budgets.max_duration_seconds:g}s exhausted"
                        )
                        break
                    if metrics.attempted >= profile.budgets.max_packets:
                        final_state = ReplayState.STOPPED_BY_BUDGET
                        note = f"packet budget {profile.budgets.max_packets} exhausted"
                        break
                    if metrics.attempted % self.topology_check_interval == 0:
                        current = self._facts(profile)
                        if (
                            current is None
                            or current.topology_signature() != initial.topology_signature()
                        ):
                            final_state = ReplayState.STOPPED_BY_TOPOLOGY_CHANGE
                            note = (
                                "topology changed or interface disappeared during transmission"
                            )
                            break
                    elapsed = self.clock() - last_send
                    if elapsed < interval:
                        self.sleep(interval - elapsed)
                    last_send = self.clock()
                    if not opened:
                        backend.open(initial.interface_name, link_type=record.link_type)
                        opened = True
                    metrics = replace(metrics, attempted=metrics.attempted + 1)
                    written = backend.send(record.data)
                    if written != len(record.data):
                        final_state = ReplayState.FAILED
                        note = (
                            f"backend wrote {written} of {len(record.data)} bytes for packet "
                            f"{record.index}"
                        )
                        errors.append(note)
                        break
                    metrics = replace(metrics, transmitted=metrics.transmitted + 1)
                    if on_packet is not None:
                        on_packet(job.job_id, metrics.attempted)
                if (
                    final_state is ReplayState.TRANSMISSION_COMPLETE_UNVERIFIED
                    and reader.truncated
                ):
                    final_state = ReplayState.FAILED
                    note = "capture file was truncated during transmission"
                    errors.append(note)
        except Exception as exc:
            final_state = ReplayState.FAILED
            note = f"transmit failed: {exc}"
            errors.append(note)
        finally:
            if opened:
                try:
                    backend.close()
                except Exception as exc:
                    errors.append(f"backend close failed: {exc}")
            with self._lock:
                self._stop_events.pop(job.job_id, None)
        return self._finish(job, final_state, metrics, note, errors)

    def _enforce_transmit_guard(
        self,
        job: ReplayJob,
        profile: LabProfile,
        initial: LabEnvironment,
        capture_path: Path,
    ) -> None:
        """Fail closed unless the capture and interface are still approved.

        Preflight ran before the confirmations were recorded; this re-checks
        the exact bytes about to be sent (capture hash) and the live interface
        facts (allowlist, production/default-route, VPN, Wi-Fi, management,
        bridge, topology) immediately before any transmit handle opens.
        """
        if job.source_capture_hash:
            try:
                actual_hash, _size = hash_capture_file(capture_path)
            except OSError as exc:
                raise ReplayBackendError(
                    f"cannot re-verify the capture hash before transmission: {exc}"
                ) from exc
            if actual_hash != job.source_capture_hash:
                raise ReplayBackendError(
                    "capture changed after preflight; refusing to transmit different bytes"
                )
        checks = ReplayPreflight(self.profiles, self.environment).transmit_checks(
            profile, initial
        )
        failed = [check for check in checks if not check.passed]
        if failed:
            summary = "; ".join(f"{check.name}: {check.reason}" for check in failed)
            raise ReplayBackendError(f"isolation re-check failed before transmission: {summary}")

    def _finish(
        self,
        job: ReplayJob,
        state: ReplayState,
        metrics: ReplayMetrics,
        note: str,
        errors: list[str],
    ) -> ReplayJob:
        updated = self.jobs.transition(
            job.job_id,
            state,
            note=note,
            metrics=metrics,
            errors=tuple(errors),
        )
        self._write_report(updated)
        record_replay_audit(
            self.audit,
            job=updated,
            action="transmit",
            outcome=note,
            target=updated.profile_id,
            interface=str(updated.params.get("interface", "")),
            decision=AuditDecision.DENY if state is ReplayState.FAILED else AuditDecision.ALLOW,
            parameters={"metrics": metrics.to_dict()},
        )
        return updated

    # ------------------------------------------------------------------ control
    def stop(self, job_id: str) -> ReplayJob:
        """Stop a running job immediately, or cancel one before transmission."""
        with self._lock:
            event = self._stop_events.get(job_id)
        if event is not None:
            event.set()
            return self.jobs.get(job_id)
        job = self.jobs.get(job_id)
        if job.state is ReplayState.READY_FOR_OPERATOR_CONFIRMATION:
            return self.jobs.transition(
                job_id, ReplayState.STOPPED_BY_OPERATOR, note="stopped before transmission"
            )
        if job.state.terminal:
            raise ReplayJobError(f"replay job {job_id} already finished in {job.state.value}")
        raise ReplayJobError(
            "the replay is running in another process; cross-process stop is not "
            "implemented in this build"
        )

    def status(self, job_id: str) -> ReplayJob:
        """Load one persisted job record."""
        return self.jobs.get(job_id)

    def render_report(self, job_id: str) -> str:
        """Human-readable report for one job, with claims kept separate."""
        job = self.jobs.get(job_id)
        application = (
            str(job.metrics.application_accepted)
            if job.metrics.application_accepted
            else "NOT VERIFIED"
        )
        lines = [
            f"Replay job: {job.job_id}",
            f"Mode: {job.mode.value}",
            f"Source capture hash: {job.source_capture_hash or '<unavailable>'}",
            f"Lab profile: {job.profile_id or '<none>'}",
            f"Interface: {job.params.get('interface', '<unknown>')}",
            f"Operator: {job.operator or '<none>'}",
            f"State: {job.state.value}",
            f"Packets attempted: {job.metrics.attempted}",
            f"Packets reported transmitted: {job.metrics.transmitted}",
            f"Packets observed by receiver capture: {job.metrics.receiver_observed}",
            f"Application acceptance: {application}",
            "Note: packet delivery is not application-session success; stale TCP/TLS/"
            "auth state usually prevents a working session.",
            f"Started: {job.started_at or '-'}",
            f"Ended: {job.ended_at or '-'}",
            f"Report: {job.report_path or '-'}",
        ]
        if job.errors:
            lines.append("Errors:")
            lines.extend(f"  - {item}" for item in job.errors)
        return "\n".join(lines)

    # ------------------------------------------------------------------ receiver evidence
    def record_receiver_evidence(
        self,
        job_id: str,
        receiver_capture: str | Path,
        *,
        application_accepted: bool = False,
        application_evidence: str = "",
    ) -> ReplayJob:
        """Upgrade a job only with actual receiver/simulator evidence.

        A receiver capture that observed none of the source packets never
        upgrades the state.  Application acceptance additionally requires
        explicit simulator/test-receiver evidence text.
        """
        job = self.jobs.get(job_id)
        if job.state not in (
            ReplayState.TRANSMISSION_COMPLETE_UNVERIFIED,
            ReplayState.RECEIVER_OBSERVED,
        ):
            raise ReplayEvidenceError(
                f"receiver evidence cannot be applied in state {job.state.value}"
            )
        source = str(job.params.get("capture_path", ""))
        if not source:
            raise ReplayEvidenceError("job does not record its source capture path")
        comparison = compare_receiver(source, receiver_capture)
        if not comparison.observed:
            raise ReplayEvidenceError(
                "receiver capture contains none of the source packets; "
                "sender counts alone are not observation evidence"
            )
        metrics = replace(job.metrics, receiver_observed=comparison.matched)
        if application_accepted:
            if not application_evidence.strip():
                raise ReplayEvidenceError(
                    "application acceptance requires simulator or test-receiver evidence"
                )
            metrics = replace(metrics, application_accepted=1)
            target = ReplayState.APPLICATION_ACCEPTED
            note = f"application accepted: {application_evidence.strip()}"
        else:
            target = ReplayState.RECEIVER_OBSERVED
            note = f"receiver capture observed {comparison.matched} of {comparison.source_packets} packets"
        updated = self.jobs.transition(job_id, target, note=note, metrics=metrics)
        self._write_report(updated, comparison=comparison)
        record_replay_audit(
            self.audit,
            job=updated,
            action="receiver-evidence",
            outcome=note,
            target=updated.profile_id,
            interface=str(updated.params.get("interface", "")),
            parameters={
                "receiver_capture": str(receiver_capture),
                "matched": comparison.matched,
                "extra": len(comparison.extra),
                "reason_counts": dict(comparison.reason_counts),
            },
        )
        return updated

    # ------------------------------------------------------------------ reports
    def _write_report(
        self,
        job: ReplayJob,
        *,
        preflight: PreflightReport | None = None,
        comparison: ReceiverComparison | None = None,
    ) -> Path:
        path = Path(job.report_path) if job.report_path else (
            self.root / "reports" / f"{job.job_id}.json"
        )
        document = {
            "schema_version": REPLAY_SCHEMA_VERSION,
            "job": job.to_dict(),
            "preflight": preflight.to_dict() if preflight is not None else None,
            "receiver_comparison": comparison.to_dict() if comparison is not None else None,
        }
        return write_private_json(path, document)
