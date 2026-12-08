"""Independent tests for isolated-lab enforcement of raw network replay.

These tests do not reuse the Phase 10 fixtures: every packet, profile,
environment and backend is built locally.  No test opens a real transmit
socket; a recording backend stands in for the wire and all environment facts
are injected or produced by a fake argv runner.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

import kamkatz.network.replay.environment as environment_module
import kamkatz.network.replay.network as network_module
from kamkatz.app.audit import AuditDecision, AuditLog
from kamkatz.network.capture.interfaces import InterfaceInfo
from kamkatz.network.capture.manifest import hash_capture_file
from kamkatz.network.capture.pcapng import PcapReader, write_pcapng
from kamkatz.network.replay.environment import LabEnvironment, SystemEnvironmentProvider
from kamkatz.network.replay.lab import LabProfileStore
from kamkatz.network.replay.models import (
    InterfaceExpectation,
    LabProfile,
    ReplayBackendError,
    ReplayBudgets,
    ReplayConfirmationError,
    ReplayJob,
    ReplayMode,
    ReplayState,
    TopologyExpectation,
    utc_now,
)
from kamkatz.network.replay.network import (
    BackendAvailability,
    RawNetworkReplayService,
    SocketTransmitBackend,
    TcpreplayBackend,
)
from kamkatz.network.replay.preflight import ReplayPreflight
from kamkatz.scope.models import ActionClass

# ---------------------------------------------------------------------- fixtures


def _packet(index: int = 0, dst: str = "10.55.0.50") -> bytes:
    payload = f"ENFORCE {index}\r\n".encode()
    eth = bytes.fromhex("001122334455") + bytes.fromhex("66778899aabb") + b"\x08\x00"
    total = 20 + 8 + len(payload)
    ip = (
        bytes([0x45, 0])
        + total.to_bytes(2, "big")
        + b"\x00\x00\x00\x00"
        + b"\x40\x11"
        + b"\x00\x00"
        + bytes((10, 55, 0, 2))
        + bytes(map(int, dst.split(".")))
    )
    udp = (
        (40000).to_bytes(2, "big")
        + (554).to_bytes(2, "big")
        + (8 + len(payload)).to_bytes(2, "big")
        + b"\x00\x00"
    )
    return eth + ip + udp + payload


def _capture(tmp_path, packets: list[bytes] | None = None, name: str = "lab.pcapng") -> Path:
    items = packets if packets is not None else [_packet(index) for index in range(5)]
    return write_pcapng(
        tmp_path / name, items, timestamps=[10.0 + index for index in range(len(items))]
    )


def _hash(path: Path) -> str:
    return hash_capture_file(path)[0]


def _profile(**overrides) -> LabProfile:
    values = {
        "lab_id": "lab-01",
        "owner": "ops",
        "interface_stable_id": "mac-001122334455",
        "expected_interface": InterfaceExpectation(
            name="en7", mac="00:11:22:33:44:55", addresses=("10.55.0.2",)
        ),
        "bridge_identity": "br-lab",
        "approved_targets": ("10.55.0.50",),
        "topology": TopologyExpectation(
            description="isolated switch",
            permitted_directions=("egress",),
            expected_receiver_addresses=("10.55.0.50",),
        ),
        "egress_deny_required": True,
        "egress_deny_evidence": ("lab switch has no uplink",),
        "budgets": ReplayBudgets(max_duration_seconds=30, max_packets=100, max_rate_pps=10),
        "receiver_identity": "test-receiver",
        "receiver_observation_point": "mirror port 3",
        "created_at": utc_now(),
        "approved_at": utc_now(),
    }
    values.update(overrides)
    return LabProfile(**values)


def _environment(**overrides) -> LabEnvironment:
    values = {
        "interface_name": "en7",
        "interface_stable_id": "mac-001122334455",
        "mac": "00:11:22:33:44:55",
        "addresses": ("10.55.0.2",),
        "default_route": False,
        "default_gateway": "10.55.0.1",
        "routes": ("10.55.0.0/24 dev en7",),
        "vpn_interfaces": (),
        "wifi_uplink": False,
        "bridge_membership": ("br-lab",),
        "platform": "linux",
        "management_interfaces": (),
        "route_table_read": True,
    }
    values.update(overrides)
    return LabEnvironment(**values)


class _StaticProvider:
    def __init__(self, environment: LabEnvironment) -> None:
        self.environment = environment

    def facts(self, interface_selector: str) -> LabEnvironment:
        return self.environment


class _SequenceProvider:
    """Returns each fact in turn (repeating the last); exceptions propagate."""

    def __init__(self, sequence: list[LabEnvironment | Exception]) -> None:
        self.sequence = sequence
        self.calls = 0

    def facts(self, interface_selector: str) -> LabEnvironment:
        item = self.sequence[min(self.calls, len(self.sequence) - 1)]
        self.calls += 1
        if isinstance(item, Exception):
            raise item
        return item


class _FailingProvider:
    def facts(self, interface_selector: str) -> LabEnvironment:
        raise OSError(f"no interface matches {interface_selector!r}")


class _RecordingBackend:
    name = "recording"

    def __init__(self, *, available: bool = True) -> None:
        self._available = available
        self.sent: list[bytes] = []
        self.opened: tuple[str, int] | None = None
        self.closed = False

    def available(self) -> BackendAvailability:
        return BackendAvailability(
            self._available,
            "recording backend ready" if self._available else "recording backend unavailable",
        )

    def open(self, interface: str, *, link_type: int = 1) -> None:
        self.opened = (interface, link_type)

    def send(self, packet: bytes) -> int:
        self.sent.append(bytes(packet))
        return len(packet)

    def close(self) -> None:
        self.closed = True


class _SteppingClock:
    def __init__(self, step: float) -> None:
        self.step = step
        self.value = 0.0

    def __call__(self) -> float:
        current = self.value
        self.value += self.step
        return current


def _preflight(
    tmp_path,
    capture: Path,
    *,
    profile: LabProfile | None = None,
    environment: LabEnvironment | None = None,
    provider=None,
    save_profile: bool = True,
):
    store = LabProfileStore(tmp_path)
    if save_profile:
        store.save(profile or _profile())
    environment_provider = (
        provider
        if provider is not None
        else _StaticProvider(environment or _environment())
    )
    return ReplayPreflight(store, environment_provider).run(
        capture, "lab-01", expected_capture_hash=_hash(capture)
    )


def _service(
    tmp_path,
    *,
    profile: LabProfile | None = None,
    provider=None,
    backend=None,
    audit: AuditLog | None = None,
    clock=None,
    sleep=None,
) -> RawNetworkReplayService:
    store = LabProfileStore(tmp_path)
    store.save(profile or _profile())
    return RawNetworkReplayService(
        tmp_path,
        profiles=store,
        environment=provider if provider is not None else _StaticProvider(_environment()),
        backend=backend if backend is not None else _RecordingBackend(),
        audit=audit,
        clock=clock if clock is not None else (lambda: 0.0),
        sleep=sleep if sleep is not None else (lambda _seconds: None),
        topology_check_interval=1,
    )


def _run(service: RawNetworkReplayService, capture: Path, **kwargs) -> ReplayJob:
    return service.run(
        capture,
        "lab-01",
        confirm_isolated_lab=True,
        confirm=True,
        expected_capture_hash=_hash(capture),
        **kwargs,
    )


def _failed(report) -> set[str]:
    return {check.name for check in report.failed_checks}


# ---------------------------------------------------------------------- disabled by default


def test_raw_network_replay_is_disabled_by_default(tmp_path):
    capture = _capture(tmp_path)
    backend = _RecordingBackend()
    service = _service(tmp_path, backend=backend)
    for confirmations in ({}, {"confirm_isolated_lab": True}, {"confirm": True}):
        with pytest.raises(ReplayConfirmationError):
            service.run(capture, "lab-01", **confirmations)
    assert backend.sent == []
    assert backend.opened is None
    assert not (tmp_path / "jobs").exists()
    # The default backend is the capability-guarded raw socket, never an
    # implicitly selected tcpreplay process.
    assert isinstance(RawNetworkReplayService(tmp_path).backend, SocketTransmitBackend)


def test_denied_confirmation_is_audited(tmp_path):
    capture = _capture(tmp_path)
    audit = AuditLog()
    service = _service(tmp_path, audit=audit)
    with pytest.raises(ReplayConfirmationError):
        service.run(capture, "lab-01", confirm_isolated_lab=True, operator="alice")
    assert len(audit.events) == 1
    event = audit.events[0]
    assert event.decision == AuditDecision.DENY.value
    assert event.action_class == ActionClass.EXTERNAL_NETWORK.value
    assert event.profile == "lab-01"
    assert event.operator == "alice"
    assert event.metadata["outcome"].startswith("denied")
    assert audit.verify() is True


def test_allowed_run_is_audited_with_capture_and_profile(tmp_path):
    capture = _capture(tmp_path)
    audit = AuditLog()
    service = _service(tmp_path, audit=audit)
    job = _run(service, capture, operator="bob")
    decisions = [event.decision for event in audit.events]
    assert AuditDecision.ALLOW.value in decisions
    for event in audit.events:
        assert event.metadata["capture_sha256"] == job.source_capture_hash
        assert event.metadata["profile"] == "lab-01"
        assert event.metadata["operator"] == "bob"
    assert audit.verify() is True


# ---------------------------------------------------------------------- interface allowlist


def test_profile_interface_allowlist_includes_primary_and_roundtrips():
    profile = _profile(allowed_interfaces=("en8", "mac-aabbccddeeff"))
    assert profile.interface_allowlist == ("mac-001122334455", "en8", "mac-aabbccddeeff")
    assert LabProfile.from_dict(profile.to_dict()) == profile


def test_interface_outside_allowlist_fails_closed(tmp_path):
    capture = _capture(tmp_path)
    profile = _profile(allowed_interfaces=("mac-approved-other",))
    environment = _environment(interface_name="en9", interface_stable_id="mac-unlisted")
    report = _preflight(tmp_path, capture, profile=profile, environment=environment)
    assert report.passed is False
    assert "interface-allowlist" in _failed(report)

    backend = _RecordingBackend()
    service = _service(
        tmp_path, profile=profile, provider=_StaticProvider(environment), backend=backend
    )
    job = _run(service, capture)
    assert job.state is ReplayState.PREFLIGHT_REJECTED
    assert backend.sent == []


def test_production_interface_is_rejected_even_when_allowlisted(tmp_path):
    capture = _capture(tmp_path)
    profile = _profile(
        interface_stable_id="mac-production",
        expected_interface=InterfaceExpectation(name="en0", addresses=("10.55.0.2",)),
        allowed_interfaces=("en0", "mac-production"),
    )
    environment = _environment(
        interface_name="en0",
        interface_stable_id="mac-production",
        default_route=True,
        default_gateway="192.168.1.1",
        routes=("default via 192.168.1.1 dev en0",),
    )
    report = _preflight(tmp_path, capture, profile=profile, environment=environment)
    assert report.passed is False
    failed = _failed(report)
    assert "default-route" in failed
    # Being on the allowlist does not excuse a production interface.
    assert "interface-allowlist" not in failed

    backend = _RecordingBackend()
    service = _service(
        tmp_path, profile=profile, provider=_StaticProvider(environment), backend=backend
    )
    job = _run(service, capture)
    assert job.state is ReplayState.PREFLIGHT_REJECTED
    assert backend.sent == []
    assert backend.opened is None


def test_allowlisted_interface_with_global_route_is_rejected(tmp_path):
    capture = _capture(tmp_path)
    profile = _profile(
        allowed_interfaces=("en7",),
        expected_interface=InterfaceExpectation(name="en7", addresses=("10.55.0.2",)),
    )
    environment = _environment(routes=("8.8.8.0/24 dev en7",))
    report = _preflight(tmp_path, capture, profile=profile, environment=environment)
    assert report.passed is False
    assert "production" in _failed(report)


def test_unknown_interface_fails_closed(tmp_path):
    capture = _capture(tmp_path)
    report = _preflight(tmp_path, capture, provider=_FailingProvider())
    assert report.passed is False
    failed = _failed(report)
    assert "environment" in failed
    assert "default-route" in failed

    backend = _RecordingBackend()
    service = _service(tmp_path, provider=_FailingProvider(), backend=backend)
    job = _run(service, capture)
    assert job.state is ReplayState.PREFLIGHT_REJECTED
    assert backend.sent == []


# ---------------------------------------------------------------------- targets and approval


def test_unapproved_destination_is_rejected(tmp_path):
    capture = _capture(tmp_path, [_packet(dst="10.99.0.5")])
    backend = _RecordingBackend()
    service = _service(tmp_path, backend=backend)
    report = _preflight(tmp_path, capture)
    assert report.passed is False
    assert "target-binding" in _failed(report)
    job = _run(service, capture)
    assert job.state is ReplayState.PREFLIGHT_REJECTED
    assert backend.sent == []


def test_unapproved_profile_is_rejected(tmp_path):
    capture = _capture(tmp_path)
    report = _preflight(tmp_path, capture, profile=_profile(approved_at=None))
    assert report.passed is False
    assert "profile-approval" in _failed(report)


# ---------------------------------------------------------------------- budgets and stop


def test_packet_budget_is_enforced_in_the_loop(tmp_path):
    capture = _capture(tmp_path)
    backend = _RecordingBackend()
    profile = _profile(budgets=ReplayBudgets(max_duration_seconds=30, max_packets=3, max_rate_pps=10))
    service = _service(tmp_path, profile=profile, backend=backend)
    job = _run(service, capture)
    assert job.state is ReplayState.STOPPED_BY_BUDGET
    assert job.metrics.transmitted == 3
    assert len(backend.sent) == 3


def test_duration_budget_is_enforced_in_the_loop(tmp_path):
    capture = _capture(tmp_path)
    profile = _profile(budgets=ReplayBudgets(max_duration_seconds=3, max_packets=100, max_rate_pps=10))
    service = _service(tmp_path, profile=profile, clock=_SteppingClock(step=2.0))
    job = _run(service, capture)
    assert job.state is ReplayState.STOPPED_BY_BUDGET
    assert job.metrics.transmitted == 1


def test_rate_budget_paces_the_transmit_loop(tmp_path):
    capture = _capture(tmp_path)
    sleeps: list[float] = []
    profile = _profile(budgets=ReplayBudgets(max_duration_seconds=30, max_packets=100, max_rate_pps=4))
    service = _service(tmp_path, profile=profile, sleep=sleeps.append)
    _run(service, capture)
    assert len(sleeps) == 5
    assert all(value == pytest.approx(0.25) for value in sleeps)


def test_operator_stop_halts_transmission_immediately(tmp_path):
    capture = _capture(tmp_path)
    service = _service(tmp_path)

    def stop_after(job_id: str, packet_number: int) -> None:
        if packet_number == 1:
            service.stop(job_id)

    job = _run(service, capture, on_packet=stop_after)
    assert job.state is ReplayState.STOPPED_BY_OPERATOR
    assert job.metrics.transmitted == 1


# ---------------------------------------------------------------------- transmit-time guards


def test_transmit_guard_rejects_interface_that_became_default_route(tmp_path):
    capture = _capture(tmp_path)
    backend = _RecordingBackend()
    provider = _SequenceProvider(
        [_environment(), _environment(default_route=True, default_gateway="192.168.1.1")]
    )
    service = _service(tmp_path, provider=provider, backend=backend)
    job = _run(service, capture)
    assert job.state is ReplayState.FAILED
    assert backend.opened is None
    assert backend.sent == []
    assert any("isolation re-check" in error for error in job.errors)


def test_transmit_guard_rejects_capture_changed_after_preflight(tmp_path, monkeypatch):
    capture = _capture(tmp_path)
    backend = _RecordingBackend()
    monkeypatch.setattr(
        network_module, "hash_capture_file", lambda path: ("0" * 64, 0)
    )
    service = _service(tmp_path, backend=backend)
    job = _run(service, capture)
    assert job.state is ReplayState.FAILED
    assert backend.opened is None
    assert backend.sent == []
    assert any("capture changed" in error for error in job.errors)


# ---------------------------------------------------------------------- tcpreplay backend


class _Completed:
    def __init__(self, returncode: int = 0, stdout: str = "packets sent", stderr: str = "") -> None:
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = stderr


def _tcpreplay(monkeypatch, *, pps: float = 3, duration: float = 7):
    calls: list[tuple[list[str], float | None]] = []

    def runner(argv, timeout=None):
        calls.append((list(argv), timeout))
        return _Completed()

    backend = TcpreplayBackend(
        executable="/usr/bin/tcpreplay", runner=runner, pps=pps, duration_seconds=duration
    )
    return backend, calls


def test_tcpreplay_argv_is_a_strict_allowlist_without_evasion_flags():
    calls: list[tuple[list[str], float | None]] = []

    def runner(argv, timeout=None):
        calls.append((list(argv), timeout))
        return _Completed()

    backend = TcpreplayBackend(
        executable="/usr/bin/tcpreplay", runner=runner, pps=3, duration_seconds=7
    )
    backend.open("en7", link_type=1)
    buffered = backend.send(_packet())
    assert buffered == len(_packet())
    # Buffering is not delivery: nothing has run yet.
    assert backend.delivery is None
    backend.close()

    argv, timeout = calls[0]
    assert argv[0] == "/usr/bin/tcpreplay"
    assert [token for token in argv if token.startswith("--")] == ["--intf1=en7", "--pps=3"]
    assert timeout == 7
    joined = " ".join(argv)
    for forbidden in (
        "--fuzz",
        "--preload",
        "--loop",
        "--seed",
        "--multiplier",
        "--mtu",
        "--mtu-trunc",
        "--enet-dmac",
        "--enet-smac",
        "--dstipmap",
        "--srcipmap",
        "--skipbroadcast",
    ):
        assert forbidden not in joined


def test_tcpreplay_absent_degrades_gracefully():
    backend = TcpreplayBackend(which=lambda _name: None)
    availability = backend.available()
    assert availability.available is False
    assert "not installed" in availability.reason
    with pytest.raises(ReplayBackendError):
        backend.open("en7")
    assert backend.delivery is None
    # Other replay modes are unaffected by a missing transmit backend.
    assert ReplayMode.OFFLINE.transmits is False
    assert ReplayMode.SEMANTIC.transmits is False


def test_tcpreplay_from_profile_uses_profile_bounds_and_degrades():
    profile = _profile(
        budgets=ReplayBudgets(max_duration_seconds=9, max_packets=5, max_rate_pps=2)
    )
    absent = TcpreplayBackend.from_profile(profile, which=lambda _name: None)
    assert absent.available().available is False

    calls: list[tuple[list[str], float | None]] = []

    def runner(argv, timeout=None):
        calls.append((list(argv), timeout))
        return _Completed()

    backend = TcpreplayBackend.from_profile(
        profile, executable="/usr/bin/tcpreplay", runner=runner
    )
    backend.open("en7")
    backend.send(_packet())
    backend.close()
    argv, timeout = calls[0]
    assert "--pps=2" in argv
    assert timeout == 9


def test_tcpreplay_delivery_report_never_claims_session_success(tmp_path):
    backend, _calls = _tcpreplay(None)
    backend.open("en7")
    backend.send(_packet())
    backend.close()
    assert backend.delivery is not None
    document = backend.delivery.to_dict()
    assert set(document) == {"argv", "returncode", "stdout", "stderr"}
    rendered = json.dumps(document).lower()
    for claim in ("session success", "accepted", "authenticated", "application"):
        assert claim not in rendered

    capture = _capture(tmp_path)
    service = _service(tmp_path)
    job = _run(service, capture)
    report = service.render_report(job.job_id)
    assert "Application acceptance: NOT VERIFIED" in report
    assert "not application-session success" in report.lower()
    assert ReplayState.TRANSMISSION_COMPLETE_UNVERIFIED.value in report


# ---------------------------------------------------------------------- no address rewriting


def test_captured_frames_are_sent_unchanged_not_rewritten(tmp_path):
    packets = [_packet(0, dst="10.55.0.50"), _packet(1, dst="10.55.0.51")]
    capture = _capture(tmp_path, packets)
    profile = _profile(
        approved_targets=("10.55.0.0/24",),
        topology=TopologyExpectation(
            description="isolated switch", permitted_directions=("egress",)
        ),
    )
    backend = _RecordingBackend()
    service = _service(tmp_path, profile=profile, backend=backend)
    job = _run(service, capture)
    assert job.state is ReplayState.TRANSMISSION_COMPLETE_UNVERIFIED
    source = [record.data for record in PcapReader(capture)]
    assert backend.sent == source


# ---------------------------------------------------------------------- route-table inspection


def test_system_environment_reads_linux_route_table_with_argv_only(monkeypatch):
    calls: list[list[str]] = []

    def runner(argv, timeout):
        calls.append(list(argv))
        if argv == ["ip", "route", "show"]:
            return "10.55.0.0/24 dev en7 scope link\n"
        return ""

    monkeypatch.setattr(environment_module, "platform_name", lambda: "linux")
    info = InterfaceInfo(
        stable_id="mac-001122334455",
        name="en7",
        index=2,
        mac="00:11:22:33:44:55",
        addresses=("10.55.0.2",),
        is_wireless=False,
    )
    provider = SystemEnvironmentProvider(runner=runner, inventory_fn=lambda: (info,))
    facts = provider.facts("en7")
    assert ["ip", "route", "show"] in calls
    assert all(isinstance(argv, list) for argv in calls)
    assert facts.route_table_read is True
    assert facts.default_route is False


def test_system_environment_reads_macos_route_table_with_argv_only(monkeypatch):
    calls: list[list[str]] = []

    def runner(argv, timeout):
        calls.append(list(argv))
        if argv == ["netstat", "-rn", "-f", "inet"]:
            return (
                "Destination        Gateway            Flags        Netif\n"
                "default            192.168.1.1        UGScg          en0\n"
                "10.55.0/24         link#4             UCS            en7\n"
            )
        if argv == ["ifconfig"]:
            return "en7: flags=8863<UP>\n"
        return ""

    monkeypatch.setattr(environment_module, "platform_name", lambda: "darwin")
    info = InterfaceInfo(
        stable_id="mac-001122334455",
        name="en7",
        index=2,
        mac="00:11:22:33:44:55",
        addresses=("10.55.0.2",),
        is_wireless=False,
    )
    provider = SystemEnvironmentProvider(runner=runner, inventory_fn=lambda: (info,))
    facts = provider.facts("en7")
    assert ["netstat", "-rn", "-f", "inet"] in calls
    assert all(isinstance(argv, list) for argv in calls)
    assert facts.default_route is False
    assert any("default" in route for route in facts.routes)
