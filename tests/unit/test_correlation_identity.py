"""Code-only tests for capture-to-asset identity resolution."""

from __future__ import annotations

import pytest

from kamkatz.core.models import Device
from kamkatz.network.correlation.identity import (
    AssetMatch,
    IdentityEvidence,
    IdentityResolver,
)
from kamkatz.network.correlation.models import (
    CorrelationIdentityError,
    MatchConfidence,
)
from kamkatz.storage.asset_history import AssetSnapshot

CAMERA = {
    "asset_id": "cam-1",
    "host": "10.0.0.5",
    "serial": "SN-CAM-1",
    "extra": {"mac": "aa:bb:cc:dd:ee:ff"},
}
NVR = {"asset_id": "nvr-1", "host": "10.0.0.2"}


def _resolver(*records: object, operator: dict[str, str] | None = None) -> IdentityResolver:
    return IdentityResolver(list(records), operator_mapping=operator)


def test_ip_match_is_attributed_but_not_confirmed() -> None:
    match = _resolver(CAMERA).resolve(IdentityEvidence(ip="10.0.0.5"))
    assert match.asset_id == "cam-1"
    assert match.confidence is MatchConfidence.MEDIUM
    assert match.attributed is True
    assert "ip-match" in match.evidence


def test_mac_match_outranks_ip() -> None:
    match = _resolver(CAMERA).resolve(IdentityEvidence(mac="AA:BB:CC:DD:EE:FF"))
    assert match.asset_id == "cam-1"
    assert match.confidence is MatchConfidence.HIGH


def test_serial_match_is_confirmed() -> None:
    match = _resolver(CAMERA).resolve(IdentityEvidence(serial="sn-cam-1"))
    assert match.asset_id == "cam-1"
    assert match.confidence is MatchConfidence.CONFIRMED


def test_mac_wins_over_conflicting_ip() -> None:
    other = {"asset_id": "cam-2", "host": "10.0.0.5"}
    match = _resolver(other, CAMERA).resolve(
        IdentityEvidence(ip="10.0.0.5", mac="aa:bb:cc:dd:ee:ff")
    )
    assert match.asset_id == "cam-1"
    assert match.confidence is MatchConfidence.HIGH


def test_port_or_banner_alone_never_invents_identity() -> None:
    match = _resolver(CAMERA).resolve(
        IdentityEvidence(ip="10.9.9.9", port=554, protocol="rtsp")
    )
    assert match.asset_id == "unattributed:10.9.9.9"
    assert match.confidence is MatchConfidence.UNATTRIBUTED
    assert match.attributed is False
    assert "no-identifier-match" in match.evidence


def test_without_any_address_the_candidate_is_unknown() -> None:
    match = _resolver().resolve(IdentityEvidence(port=80, protocol="http"))
    assert match.asset_id == "unattributed:unknown"
    assert match.attributed is False


def test_operator_mapping_wins_over_records() -> None:
    resolver = _resolver(CAMERA, operator={"10.0.0.5": "cam-operator"})
    match = resolver.resolve(IdentityEvidence(ip="10.0.0.5"))
    assert match.asset_id == "cam-operator"
    assert match.confidence is MatchConfidence.OPERATOR


def test_a_bare_mapping_is_an_operator_mapping() -> None:
    resolver = IdentityResolver({"aa:bb:cc:dd:ee:ff": "cam-op"})
    assert resolver.resolve(IdentityEvidence(mac="aa-bb-cc-dd-ee-ff")).asset_id == "cam-op"


def test_asset_snapshot_pseudonymized_identity_matches() -> None:
    snapshot = AssetSnapshot(asset_id="cam-snap", run_id="run-1", identity={"ip": "10.0.0.8"})
    assert snapshot.identity["ip"] != "10.0.0.8"  # stored as a stable pseudonym
    match = IdentityResolver([snapshot]).resolve(IdentityEvidence(ip="10.0.0.8"))
    assert match.asset_id == "cam-snap"
    assert match.confidence is MatchConfidence.MEDIUM


def test_device_objects_are_accepted() -> None:
    device = Device(host="10.0.0.7", serial="SER-7")
    resolver = IdentityResolver([device])
    assert resolver.resolve(IdentityEvidence(ip="10.0.0.7")).asset_id == "10.0.0.7"
    by_serial = resolver.resolve(IdentityEvidence(serial="ser-7"))
    assert by_serial.asset_id == "10.0.0.7"
    assert by_serial.confidence is MatchConfidence.CONFIRMED


def test_custom_resolver_object_is_used() -> None:
    class Custom:
        def resolve(self, evidence: IdentityEvidence) -> AssetMatch:
            return AssetMatch("cam-custom", MatchConfidence.HIGH, ("custom",))

    match = IdentityResolver(Custom()).resolve(IdentityEvidence(ip="10.0.0.9"))
    assert match.asset_id == "cam-custom"
    assert match.confidence is MatchConfidence.HIGH


def test_custom_resolver_returning_none_falls_back_to_candidate() -> None:
    class Custom:
        def resolve(self, evidence: IdentityEvidence) -> None:
            return None

    match = IdentityResolver(Custom()).resolve(IdentityEvidence(ip="10.0.0.9"))
    assert match.asset_id == "unattributed:10.0.0.9"


def test_ambiguous_ip_match_is_deterministic() -> None:
    first = {"asset_id": "cam-b", "host": "10.0.0.5"}
    second = {"asset_id": "cam-a", "host": "10.0.0.5"}
    match = IdentityResolver([first, second]).resolve(IdentityEvidence(ip="10.0.0.5"))
    assert match.asset_id == "cam-a"
    assert any(note.startswith("ambiguous:") for note in match.evidence)


def test_mapping_evidence_is_coerced() -> None:
    match = _resolver(CAMERA).resolve({"ip": "10.0.0.5"})
    assert match.asset_id == "cam-1"


def test_invalid_source_is_rejected() -> None:
    with pytest.raises(CorrelationIdentityError):
        IdentityResolver(42)
