"""Code-only tests for isolated-lab raw network replay.

No test opens a real transmit socket: a recording backend stands in for the
wire and the environment provider is always a fake facts object.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from kamkatz.app.audit import AuditLog
from kamkatz.network.capture.manifest import hash_capture_file
from kamkatz.network.capture.pcapng import write_pcap, write_pcapng
from kamkatz.network.replay.environment import LabEnvironment
from kamkatz.network.replay.jobs import ReplayJobStore
from kamkatz.network.replay.lab import LabProfileStore
from kamkatz.network.replay.models import (
    InterfaceExpectation,
    LabProfile,
    ReplayBackendError,
    ReplayBudgets,
    ReplayConfirmationError,
    ReplayEvidenceError,
    ReplayJob,
    ReplayMode,
    ReplayState,
    TopologyExpectation,
    utc_now,
)
from kamkatz.network.replay.network import (
    RAW_REPLAY_SESSION_CAVEATS,
    BackendAvailability,
    RawNetworkReplayService,
    ReceiverMismatchReason,
    SocketTransmitBackend,
    TcpreplayBackend,
    compare_receiver,
)

# ---------------------------------------------------------------------- fixtures


def _udp_packet(index: int = 0, dst: str = "10.55.0.50") -> bytes:
    payload = f"OPTIONS RTSP/1.0 CSeq: {index}\r\n\r\n".encode()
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


def _packets(count: int = 5) -> list[bytes]:
    return [_udp_packet(index) for index in range(count)]


def _capture(tmp_path, packets: list[bytes] | None = None, name: str = "lab.pcapng") -> Path:
    items = packets if packets is not None else _packets()
    return write_pcapng(
        tmp_path / name, items, timestamps=[1.0 + 0.1 * index for index in range(len(items))]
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
    """Returns each fact in turn (repeating the last); an exception is raised."""

    def __init__(self, sequence: list[LabEnvironment | Exception]) -> None:
        self.sequence = sequence
        self.calls = 0

    def facts(self, interface_selector: str) -> LabEnvironment:
        item = self.sequence[min(self.calls, len(self.sequence) - 1)]
        self.calls += 1
        if isinstance(item, Exception):
            raise item
        return item


class _RecordingBackend:
    name = "recording"

    def __init__(self, *, available: bool = True, fail_on_send: int | None = None) -> None:
        self._available = available
        self.fail_on_send = fail_on_send
        self.sent: list[bytes] = []
        self.opened: tuple[str, int] | None = None
        self.closed = False

    def available(self) -> BackendAvailability:
        return BackendAvailability(
            self._available,
            "recording backend ready" if self._available else "recording backend unavailable here",
        )

    def open(self, interface: str, *, link_type: int = 1) -> None:
        self.opened = (interface, link_type)

    def send(self, packet: bytes) -> int:
        if self.fail_on_send is not None and len(self.sent) >= self.fail_on_send:
            raise ReplayBackendError("fake send failure")
        self.sent.append(packet)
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


def _service(
    tmp_path,
    *,
    provider=None,
    backend=None,
    save_profile: bool = True,
    **kwargs,
) -> RawNetworkReplayService:
    profiles = LabProfileStore(tmp_path)
    if save_profile:
        profiles.save(kwargs.pop("profile", _profile()))
    return RawNetworkReplayService(
        tmp_path,
        profiles=profiles,
        environment=provider if provider is not None else _StaticProvider(_environment()),
        backend=backend if backend is not None else _RecordingBackend(),
        clock=kwargs.pop("clock", lambda: 0.0),
        sleep=kwargs.pop("sleep", lambda _seconds: None),
        topology_check_interval=kwargs.pop("topology_check_interval", 1),
        **kwargs,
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


# ---------------------------------------------------------------------- gating tests


def test_raw_replay_is_disabled_by_default(tmp_path):
    capture = _capture(tmp_path)
    backend = _RecordingBackend()
    service = _service(tmp_path, backend=backend)
    for confirmations in ({}, {"confirm_isolated_lab": True}, {"confirm": True}):
        with pytest.raises(ReplayConfirmationError):
            service.run(capture, "lab-01", **confirmations)
    assert backend.sent == []
    assert not (tmp_path / "jobs").exists()


def test_both_confirmations_are_required_even_with_a_valid_preflight(tmp_path):
    capture = _capture(tmp_path)
    backend = _RecordingBackend()
    service = _service(tmp_path, backend=backend)
    with pytest.raises(ReplayConfirmationError):
        service.run(
            capture,
            "lab-01",
            confirm_isolated_lab=True,
            expected_capture_hash=_hash(capture),
        )
    assert backend.sent == []


def test_named_profile_is_mandatory(tmp_path):
    capture = _capture(tmp_path)
    backend = _RecordingBackend()
    service = _service(tmp_path, backend=backend, save_profile=False)
    job = _run(service, capture)
    assert job.state is ReplayState.PREFLIGHT_REJECTED
    assert backend.sent == []
    assert backend.opened is None


def test_preflight_rejection_prevents_transmission(tmp_path):
    capture = _capture(tmp_path)
    backend = _RecordingBackend()
    service = _service(
        tmp_path, backend=backend, provider=_StaticProvider(_environment(default_route=True))
    )
    job = _run(service, capture)
    assert job.state is ReplayState.PREFLIGHT_REJECTED
    assert backend.sent == []
    assert backend.opened is None
    assert any("default-route" in item or "default route" in item for item in job.errors)


def test_unapproved_destination_is_refused(tmp_path):
    capture = _capture(tmp_path, [_udp_packet(dst="10.99.0.5")])
    backend = _RecordingBackend()
    service = _service(tmp_path, backend=backend)
    job = _run(service, capture)
    assert job.state is ReplayState.PREFLIGHT_REJECTED
    assert backend.sent == []
    assert backend.opened is None


def test_unverifiable_capture_hash_fails_closed(tmp_path):
    capture = _capture(tmp_path)
    backend = _RecordingBackend()
    service = _service(tmp_path, backend=backend)
    job = service.run(capture, "lab-01", confirm_isolated_lab=True, confirm=True)
    assert job.state is ReplayState.PREFLIGHT_REJECTED
    assert backend.sent == []


# ---------------------------------------------------------------------- run tests


def test_successful_run_reports_unverified_not_success(tmp_path):
    capture = _capture(tmp_path)
    backend = _RecordingBackend()
    service = _service(tmp_path, backend=backend)
    job = _run(service, capture)
    assert job.state is ReplayState.TRANSMISSION_COMPLETE_UNVERIFIED
    assert job.metrics.attempted == 5
    assert job.metrics.transmitted == 5
    assert job.metrics.receiver_observed == 0
    assert job.metrics.application_accepted == 0
    assert backend.opened == ("en7", 1)
    assert backend.closed is True
    assert len(backend.sent) == 5
    rendered = service.render_report(job.job_id)
    assert "Application acceptance: NOT VERIFIED" in rendered
    assert "Packets observed by receiver capture: 0" in rendered


def test_packet_budget_is_enforced_in_the_loop(tmp_path):
    capture = _capture(tmp_path)
    backend = _RecordingBackend()
    profile = _profile(
        budgets=ReplayBudgets(max_duration_seconds=30, max_packets=2, max_rate_pps=10)
    )
    service = _service(tmp_path, backend=backend, profile=profile)
    job = _run(service, capture)
    assert job.state is ReplayState.STOPPED_BY_BUDGET
    assert job.metrics.attempted == 2
    assert job.metrics.transmitted == 2
    assert len(backend.sent) == 2


def test_time_budget_is_enforced_in_the_loop(tmp_path):
    capture = _capture(tmp_path)
    profile = _profile(
        budgets=ReplayBudgets(max_duration_seconds=1.5, max_packets=100, max_rate_pps=10)
    )
    service = _service(
        tmp_path, profile=profile, clock=_SteppingClock(step=1.0)
    )
    job = _run(service, capture)
    assert job.state is ReplayState.STOPPED_BY_BUDGET
    assert job.metrics.transmitted == 1


def test_rate_budget_paces_the_transmit_loop(tmp_path):
    capture = _capture(tmp_path)
    sleeps: list[float] = []
    service = _service(tmp_path, sleep=sleeps.append)
    _run(service, capture)
    assert len(sleeps) == 5
    assert all(value == pytest.approx(0.1) for value in sleeps)


def test_operator_stop_is_immediate(tmp_path):
    capture = _capture(tmp_path)
    service = _service(tmp_path)

    def stop_after(job_id: str, packet_number: int) -> None:
        if packet_number == 2:
            service.stop(job_id)

    job = _run(service, capture, on_packet=stop_after)
    assert job.state is ReplayState.STOPPED_BY_OPERATOR
    assert job.metrics.transmitted == 2


def test_topology_drift_stops_transmission(tmp_path):
    capture = _capture(tmp_path)
    backend = _RecordingBackend()
    provider = _SequenceProvider(
        [_environment(), _environment(), _environment(), _environment(addresses=("10.55.0.9",))]
    )
    service = _service(tmp_path, backend=backend, provider=provider)
    job = _run(service, capture)
    assert job.state is ReplayState.STOPPED_BY_TOPOLOGY_CHANGE
    assert job.metrics.transmitted == 1
    assert len(backend.sent) == 1


def test_interface_disappearance_stops_transmission(tmp_path):
    capture = _capture(tmp_path)
    provider = _SequenceProvider(
        [_environment(), _environment(), _environment(), OSError("interface vanished")]
    )
    service = _service(tmp_path, provider=provider)
    job = _run(service, capture)
    assert job.state is ReplayState.STOPPED_BY_TOPOLOGY_CHANGE
    assert job.metrics.transmitted == 1


def test_unavailable_backend_fails(tmp_path):
    capture = _capture(tmp_path)
    backend = _RecordingBackend(available=False)
    service = _service(tmp_path, backend=backend)
    job = _run(service, capture)
    assert job.state is ReplayState.FAILED
    assert job.metrics.transmitted == 0
    assert any("unavailable" in item for item in job.errors)


def test_backend_error_fails(tmp_path):
    capture = _capture(tmp_path)
    backend = _RecordingBackend(fail_on_send=1)
    service = _service(tmp_path, backend=backend)
    job = _run(service, capture)
    assert job.state is ReplayState.FAILED
    assert job.metrics.transmitted == 1
    assert backend.closed is True


def test_plan_is_a_dry_run(tmp_path):
    capture = _capture(tmp_path)
    backend = _RecordingBackend()
    service = _service(tmp_path, backend=backend)
    plan = service.plan(capture, "lab-01", expected_capture_hash=_hash(capture))
    assert plan.ready is True
    assert plan.packets == 5
    assert "Replay plan" in plan.render()
    assert backend.sent == []
    rejected = service.plan(capture, "missing-profile", expected_capture_hash=_hash(capture))
    assert rejected.ready is False


# ---------------------------------------------------------------------- receiver evidence


def test_receiver_observed_requires_receiver_capture(tmp_path):
    capture = _capture(tmp_path)
    service = _service(tmp_path)
    job = _run(service, capture)
    receiver = _capture(tmp_path, _packets(), name="receiver.pcapng")
    updated = service.record_receiver_evidence(job.job_id, receiver)
    assert updated.state is ReplayState.RECEIVER_OBSERVED
    assert updated.metrics.receiver_observed == 5
    assert updated.metrics.transmitted == 5
    assert updated.metrics.application_accepted == 0


def test_receiver_capture_without_matches_never_upgrades(tmp_path):
    capture = _capture(tmp_path)
    service = _service(tmp_path)
    job = _run(service, capture)
    unrelated = _capture(
        tmp_path, [_udp_packet(99, dst="10.55.0.99")], name="unrelated.pcapng"
    )
    with pytest.raises(ReplayEvidenceError):
        service.record_receiver_evidence(job.job_id, unrelated)
    assert service.status(job.job_id).state is ReplayState.TRANSMISSION_COMPLETE_UNVERIFIED


def test_application_acceptance_requires_evidence(tmp_path):
    capture = _capture(tmp_path)
    service = _service(tmp_path)
    job = _run(service, capture)
    receiver = _capture(tmp_path, _packets(), name="receiver.pcapng")
    with pytest.raises(ReplayEvidenceError):
        service.record_receiver_evidence(
            job.job_id, receiver, application_accepted=True, application_evidence="  "
        )
    updated = service.record_receiver_evidence(
        job.job_id,
        receiver,
        application_accepted=True,
        application_evidence="simulator returned 200 OK",
    )
    assert updated.state is ReplayState.APPLICATION_ACCEPTED
    assert updated.metrics.application_accepted == 1
    assert updated.metrics.receiver_observed == 5


def test_compare_receiver_reports_matches_misses_and_extras(tmp_path):
    source_packets = _packets(3)
    source = _capture(tmp_path, source_packets, name="source.pcapng")
    receiver = _capture(
        tmp_path,
        [source_packets[0], source_packets[1], _udp_packet(50)],
        name="receiver.pcapng",
    )
    comparison = compare_receiver(source, receiver)
    assert comparison.source_packets == 3
    assert comparison.receiver_packets == 3
    assert comparison.matched == 2
    assert comparison.observed is True
    assert len(comparison.unmatched) == 1
    assert comparison.unmatched[0].reason is ReceiverMismatchReason.NOT_OBSERVED
    assert comparison.reason_counts == {"not-observed": 1}
    assert len(comparison.extra) == 1


def test_compare_receiver_classifies_link_layer_mismatch(tmp_path):
    source = _capture(tmp_path, _packets(2), name="source.pcapng")
    receiver = write_pcap(
        tmp_path / "raw.pcap", [b"\x00" * 40, b"\x01" * 40], link_type=101, timestamps=[1.0, 2.0]
    )
    comparison = compare_receiver(source, receiver)
    assert comparison.matched == 0
    assert comparison.observed is False
    assert all(item.reason is ReceiverMismatchReason.LINK_LAYER for item in comparison.unmatched)
    assert comparison.reason_counts == {"link-layer-context": 2}


# ---------------------------------------------------------------------- backend and control


def test_socket_backend_is_capability_guarded(monkeypatch):
    monkeypatch.setattr("kamkatz.network.replay.network.sys.platform", "win32")
    backend = SocketTransmitBackend()
    availability = backend.available()
    assert availability.available is False
    assert availability.reason
    with pytest.raises(ReplayBackendError):
        backend.open("en0")


def test_stop_before_transmission_cancels_the_job(tmp_path):
    service = _service(tmp_path)
    job = ReplayJob(
        job_id="replay-20260101T000000Z-00000000",
        mode=ReplayMode.RAW_NETWORK,
        source_capture_hash="a" * 64,
        state=ReplayState.READY_FOR_OPERATOR_CONFIRMATION,
        profile_id="lab-01",
    )
    service.jobs.create(job)
    stopped = service.stop(job.job_id)
    assert stopped.state is ReplayState.STOPPED_BY_OPERATOR


def test_report_file_is_private_and_records_the_job(tmp_path):
    capture = _capture(tmp_path)
    service = _service(tmp_path)
    job = _run(service, capture)
    report_path = Path(job.report_path)
    assert report_path.is_file()
    document = json.loads(report_path.read_text())
    assert document["job"]["job_id"] == job.job_id
    assert report_path.stat().st_mode & 0o777 == 0o600


def test_audit_records_every_required_field(tmp_path):
    capture = _capture(tmp_path)
    audit = AuditLog()
    service = _service(tmp_path, audit=audit)
    job = _run(service, capture, operator="alice")
    assert len(audit.events) >= 2
    for event in audit.events:
        metadata = dict(event.metadata)
        assert metadata["capture_sha256"] == job.source_capture_hash
        assert metadata["profile"] == "lab-01"
        assert "parameters" in metadata
        assert metadata["operator"] == "alice"
        assert "created_at" in metadata
        assert "started_at" in metadata
        assert "ended_at" in metadata
        assert metadata["outcome"]
    final = dict(audit.events[-1].metadata)
    assert final["started_at"] is not None
    # TRANSMISSION_COMPLETE_UNVERIFIED is not terminal (receiver evidence may
    # still upgrade it), so ended_at is legitimately absent from the record.
    assert "ended_at" in final
    assert audit.verify() is True


def test_jobs_are_persisted_and_listed(tmp_path):
    capture = _capture(tmp_path)
    service = _service(tmp_path)
    job = _run(service, capture)
    store = ReplayJobStore(tmp_path)
    assert [item.job_id for item in store.list()] == [job.job_id]
    assert store.get(job.job_id).state is ReplayState.TRANSMISSION_COMPLETE_UNVERIFIED


# ---------------------------------------------------------------------- tcpreplay backend


def test_tcpreplay_backend_degrades_when_absent():
    backend = TcpreplayBackend(which=lambda name: None)
    availability = backend.available()
    assert availability.available is False
    assert "not installed" in availability.reason
    with pytest.raises(ReplayBackendError):
        backend.open("en7")
    assert backend.delivery is None


def test_tcpreplay_backend_is_bounded_and_never_passes_evasion_flags():
    calls = []

    class _Done:
        returncode = 0
        stdout = "sent"
        stderr = ""

    def runner(argv, timeout=None):
        calls.append((argv, timeout))
        return _Done()

    backend = TcpreplayBackend(
        executable="/usr/bin/tcpreplay", runner=runner, pps=5, duration_seconds=2
    )
    assert backend.available().available is True
    backend.open("en7", link_type=1)
    backend.send(_udp_packet())
    backend.close()
    assert len(calls) == 1
    argv, timeout = calls[0]
    assert argv[0] == "/usr/bin/tcpreplay"
    assert "--intf1=en7" in argv
    assert "--pps=5" in argv
    assert timeout == 2
    joined = " ".join(argv)
    for forbidden in ("--fuzz", "--preload", "--loop", "--mtu", "--seed", "--multiplier"):
        assert forbidden not in joined
    assert backend.delivery is not None
    assert backend.delivery.returncode == 0


def test_tcpreplay_backend_records_a_nonzero_exit_as_failure():
    class _Done:
        returncode = 3
        stdout = ""
        stderr = "interface down"

    backend = TcpreplayBackend(
        executable="/usr/bin/tcpreplay", runner=lambda argv, timeout=None: _Done()
    )
    backend.open("en7")
    backend.send(_udp_packet())
    with pytest.raises(ReplayBackendError, match="exited with 3"):
        backend.close()
    assert backend.delivery is not None
    assert backend.delivery.returncode == 3


def test_raw_replay_session_caveats_are_explicit():
    text = " ".join(RAW_REPLAY_SESSION_CAVEATS).lower()
    for token in ("tcp", "tls", "authentication", "session"):
        assert token in text
    assert any("not application-session success" in line.lower() for line in RAW_REPLAY_SESSION_CAVEATS)
