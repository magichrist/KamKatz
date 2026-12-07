"""Code-only tests for the fail-closed replay preflight gates."""

from __future__ import annotations

import inspect

from kamkatz.network.capture.manifest import (
    CaptureManifest,
    CaptureManifestIntegrity,
    CaptureManifestSource,
    CaptureManifestTiming,
    hash_capture_file,
    integrity_for_files,
)
from kamkatz.network.capture.models import CaptureSourceType
from kamkatz.network.capture.pcapng import write_pcapng
from kamkatz.network.replay.environment import LabEnvironment
from kamkatz.network.replay.lab import LabProfileStore
from kamkatz.network.replay.models import (
    InterfaceExpectation,
    LabProfile,
    ReplayBudgets,
    ReplayState,
    TopologyExpectation,
    utc_now,
)
from kamkatz.network.replay.preflight import ReplayPreflight


def _udp_packet(dst: str = "10.55.0.50", payload: bytes = b"OPTIONS RTSP/1.0\r\n\r\n") -> bytes:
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


def _capture(tmp_path, packets: list[bytes] | None = None, name: str = "capture.pcapng"):
    payloads = packets if packets is not None else [_udp_packet()]
    return write_pcapng(
        tmp_path / name, payloads, timestamps=[1.0 + index for index in range(len(payloads))]
    )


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


class _Provider:
    def __init__(self, environment: LabEnvironment) -> None:
        self.environment = environment

    def facts(self, interface_selector: str) -> LabEnvironment:
        return self.environment


def _report(
    tmp_path,
    *,
    capture=None,
    profile: LabProfile | None = None,
    environment: LabEnvironment | None = None,
    profile_id: str = "lab-01",
    store_profile: bool = True,
    expected_hash: str | object | None = "auto",
    manifest: CaptureManifest | None = None,
):
    store = LabProfileStore(tmp_path)
    if store_profile:
        store.save(profile or _profile())
    if capture is None:
        capture = _capture(tmp_path)
    if expected_hash == "auto":
        expected_hash = hash_capture_file(capture)[0]
    preflight = ReplayPreflight(store, _Provider(environment or _environment()))
    return preflight.run(
        capture,
        profile_id,
        manifest=manifest,
        expected_capture_hash=expected_hash,  # type: ignore[arg-type]
    )


def _failed(report) -> set[str]:
    return {check.name for check in report.failed_checks}


def test_preflight_accepts_a_fully_valid_fake_environment(tmp_path):
    report = _report(tmp_path)
    assert report.passed is True, report.render()
    assert report.state is ReplayState.READY_FOR_OPERATOR_CONFIRMATION
    assert report.source_hash_verified is True
    assert report.failed_checks == ()


def test_preflight_accepts_a_verified_manifest(tmp_path):
    capture = _capture(tmp_path)
    manifest = CaptureManifest(
        capture_id="cap-1",
        source=CaptureManifestSource(type=CaptureSourceType.IMPORT),
        timing=CaptureManifestTiming(started_at="2026-01-01T00:00:00Z"),
        integrity=integrity_for_files([capture]),
    )
    report = _report(tmp_path, capture=capture, expected_hash=None, manifest=manifest)
    assert report.passed is True, report.render()


def test_preflight_rejects_a_modified_capture(tmp_path):
    capture = _capture(tmp_path)
    manifest = CaptureManifest(
        capture_id="cap-1",
        source=CaptureManifestSource(type=CaptureSourceType.IMPORT),
        timing=CaptureManifestTiming(started_at="2026-01-01T00:00:00Z"),
        integrity=CaptureManifestIntegrity(sha256="0" * 64, size_bytes=1),
    )
    report = _report(tmp_path, capture=capture, expected_hash=None, manifest=manifest)
    assert report.passed is False
    assert "source-capture" in _failed(report)


def test_preflight_rejects_without_hash_evidence(tmp_path):
    report = _report(tmp_path, expected_hash=None)
    assert report.passed is False
    assert "source-capture" in _failed(report)
    assert report.state is ReplayState.PREFLIGHT_REJECTED


def test_preflight_rejects_missing_profile(tmp_path):
    report = _report(tmp_path, store_profile=False)
    assert report.passed is False
    assert "lab-profile" in _failed(report)


def test_preflight_rejects_unapproved_profile(tmp_path):
    report = _report(tmp_path, profile=_profile(approved_at=None))
    assert report.passed is False
    assert "profile-approval" in _failed(report)


def test_preflight_rejects_default_route_interface(tmp_path):
    report = _report(tmp_path, environment=_environment(default_route=True))
    assert report.passed is False
    assert "default-route" in _failed(report)


def test_preflight_rejects_vpn_interface(tmp_path):
    report = _report(tmp_path, environment=_environment(vpn_interfaces=("en7",)))
    assert report.passed is False
    assert "vpn" in _failed(report)


def test_preflight_rejects_wifi_uplink(tmp_path):
    report = _report(tmp_path, environment=_environment(wifi_uplink=True))
    assert report.passed is False
    assert "wifi-uplink" in _failed(report)


def test_preflight_rejects_unknown_wifi_state(tmp_path):
    report = _report(tmp_path, environment=_environment(wifi_uplink=None))
    assert report.passed is False
    assert "wifi-uplink" in _failed(report)


def test_preflight_rejects_management_interface(tmp_path):
    report = _report(tmp_path, environment=_environment(management_interfaces=("en7",)))
    assert report.passed is False
    assert "management" in _failed(report)


def test_preflight_rejects_unapproved_interface_identity(tmp_path):
    report = _report(
        tmp_path, environment=_environment(interface_stable_id="mac-ffffffffffff")
    )
    assert report.passed is False
    assert "interface-identity" in _failed(report)


def test_preflight_rejects_expected_property_mismatch(tmp_path):
    report = _report(tmp_path, environment=_environment(mac="aa:bb:cc:dd:ee:ff"))
    assert report.passed is False
    assert "interface-identity" in _failed(report)


def test_preflight_rejects_missing_egress_deny_evidence(tmp_path):
    report = _report(tmp_path, profile=_profile(egress_deny_required=False))
    assert report.passed is False
    assert "egress-deny" in _failed(report)


def test_preflight_rejects_unapproved_target(tmp_path):
    capture = _capture(tmp_path, [_udp_packet(dst="10.99.0.5")])
    report = _report(tmp_path, capture=capture)
    assert report.passed is False
    assert "target-binding" in _failed(report)


def test_preflight_rejects_public_interface_address(tmp_path):
    report = _report(tmp_path, environment=_environment(addresses=("8.8.8.8",)))
    assert report.passed is False
    assert "interface-addresses" in _failed(report)


def test_preflight_rejects_unreadable_route_table(tmp_path):
    report = _report(tmp_path, environment=_environment(route_table_read=False))
    assert report.passed is False
    assert "route-table" in _failed(report)


def test_preflight_rejects_production_route(tmp_path):
    report = _report(tmp_path, environment=_environment(routes=("8.8.8.0/24 dev en7",)))
    assert report.passed is False
    assert "production" in _failed(report)


def test_preflight_rejects_ingress_only_topology(tmp_path):
    profile = _profile(
        topology=TopologyExpectation(description="sensor only", permitted_directions=("ingress",))
    )
    report = _report(tmp_path, profile=profile)
    assert report.passed is False
    assert "topology" in _failed(report)


def test_preflight_rejects_truncated_capture(tmp_path):
    capture = _capture(tmp_path)
    data = capture.read_bytes()
    capture.write_bytes(data[:-4])
    report = _report(tmp_path, capture=capture)
    assert report.passed is False
    assert "capture-inventory" in _failed(report)


def test_preflight_rejects_empty_capture(tmp_path):
    capture = write_pcapng(tmp_path / "empty.pcapng", [], timestamps=[])
    report = _report(tmp_path, capture=capture)
    assert report.passed is False
    assert "capture-inventory" in _failed(report)


def test_preflight_reports_capture_over_packet_budget(tmp_path):
    capture = _capture(tmp_path, [_udp_packet(), _udp_packet(payload=b"x")])
    profile = _profile(budgets=ReplayBudgets(max_duration_seconds=30, max_packets=1, max_rate_pps=10))
    report = _report(tmp_path, capture=capture, profile=profile)
    assert report.passed is True, report.render()
    budget = next(check for check in report.checks if check.name == "budgets")
    assert "transmit loop will stop" in budget.reason


def test_preflight_has_no_force_or_bypass_option():
    parameters = set(inspect.signature(ReplayPreflight.run).parameters)
    assert not {name for name in parameters if "force" in name or "bypass" in name}
    public = {name for name in dir(ReplayPreflight) if not name.startswith("_")}
    assert not {name for name in public if "force" in name or "bypass" in name}
