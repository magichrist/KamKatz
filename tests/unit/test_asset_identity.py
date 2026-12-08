"""Unit tests for asset identity continuity (address changes vs. real duplicates).

Code behavior only: in-memory history, no files, no network.
"""

from __future__ import annotations

from kamkatz.storage.asset_history import (
    AssetHistory,
    AssetSnapshot,
    IdentityVerdict,
    identity_verdict,
)

MAC = "aa:bb:cc:dd:ee:ff"
OTHER_MAC = "11:22:33:44:55:66"


def _snapshot(asset_id: str, run_id: str, timestamp: float, **identity) -> AssetSnapshot:
    return AssetSnapshot(
        asset_id=asset_id, run_id=run_id, timestamp=timestamp, identity=identity
    )


def test_address_change_is_continuity_not_a_new_asset() -> None:
    history = AssetHistory(path=None)
    history.record(_snapshot("cam-1", "run-1", 100.0, mac=MAC, ip="10.0.0.5", vendor="Hikvision"))
    history.record(_snapshot("cam-2", "run-2", 200.0, mac=MAC, ip="10.0.0.9", vendor="Hikvision"))
    assert history.identity_verdict("cam-1", "cam-2") is IdentityVerdict.SAME
    assert history.canonical_id("cam-2") == "cam-1"
    assert history.canonical_id("cam-1") == "cam-1"


def test_shared_model_is_ambiguous_and_never_merges() -> None:
    history = AssetHistory(path=None)
    history.record(_snapshot("cam-1", "run-1", 100.0, vendor="Hikvision", model="DS-2CD"))
    history.record(_snapshot("cam-2", "run-2", 200.0, vendor="Hikvision", model="DS-2CD"))
    assert history.identity_verdict("cam-1", "cam-2") is IdentityVerdict.AMBIGUOUS
    assert history.canonical_id("cam-2") == "cam-2"


def test_shared_address_without_hardware_evidence_is_ambiguous() -> None:
    history = AssetHistory(path=None)
    history.record(_snapshot("cam-1", "run-1", 100.0, mac=MAC, ip="10.0.0.5"))
    history.record(_snapshot("cam-2", "run-2", 200.0, ip="10.0.0.5"))
    assert history.identity_verdict("cam-1", "cam-2") is IdentityVerdict.AMBIGUOUS
    assert history.canonical_id("cam-1") == "cam-1"


def test_shared_address_with_conflicting_mac_is_distinct() -> None:
    history = AssetHistory(path=None)
    history.record(_snapshot("cam-1", "run-1", 100.0, mac=MAC, ip="10.0.0.5"))
    history.record(_snapshot("cam-2", "run-2", 200.0, mac=OTHER_MAC, ip="10.0.0.5"))
    assert history.identity_verdict("cam-1", "cam-2") is IdentityVerdict.DISTINCT
    assert history.canonical_id("cam-1") == "cam-1"


def test_conflicting_hardware_identifiers_are_distinct() -> None:
    left = _snapshot("cam-1", "run-1", 100.0, mac=MAC, serial="SER-1")
    right = _snapshot("cam-2", "run-2", 200.0, mac=OTHER_MAC, serial="SER-2")
    assert identity_verdict(left, right) is IdentityVerdict.DISTINCT


def test_no_shared_evidence_is_distinct() -> None:
    left = _snapshot("cam-1", "run-1", 100.0, vendor="Axis")
    right = _snapshot("cam-2", "run-2", 200.0, vendor="Dahua")
    assert identity_verdict(left, right) is IdentityVerdict.DISTINCT


def test_serial_survives_an_address_change() -> None:
    history = AssetHistory(path=None)
    history.record(_snapshot("cam-1", "run-1", 100.0, serial="SER-9", ip="10.0.0.1"))
    history.record(_snapshot("cam-2", "run-2", 200.0, serial="SER-9", ip="10.0.0.2"))
    assert history.canonical_id("cam-2") == "cam-1"


def test_transitive_hardware_matches_resolve_to_one_component() -> None:
    history = AssetHistory(path=None)
    history.record(_snapshot("cam-b", "run-1", 100.0, mac=MAC))
    history.record(_snapshot("cam-c", "run-2", 200.0, mac=MAC))
    history.record(_snapshot("cam-a", "run-3", 300.0, mac=MAC))
    assert history.canonical_id("cam-b") == "cam-a"
    assert history.canonical_id("cam-c") == "cam-a"


def test_unknown_asset_is_not_merged() -> None:
    history = AssetHistory(path=None)
    history.record(_snapshot("cam-1", "run-1", 100.0))
    history.record(_snapshot("cam-2", "run-2", 200.0, mac=MAC))
    assert history.identity_verdict("cam-1", "cam-2") is IdentityVerdict.DISTINCT
    assert history.canonical_id("cam-1") == "cam-1"
