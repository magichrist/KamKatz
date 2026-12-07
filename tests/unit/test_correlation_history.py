"""Code-only tests for the append-only traffic history journal."""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from kamkatz.network.correlation.history import (
    JOURNAL_NAME,
    TrafficHistoryStore,
)
from kamkatz.network.correlation.models import (
    CorrelationIntegrityError,
    CorrelationLinkError,
    CorrelationLookupError,
    TrafficRecord,
    canonical_json,
    traffic_record_id,
)

SHA_A = "a" * 64
SHA_B = "b" * 64


def _record(
    *,
    capture_id: str = "cap-1",
    sha256: str = SHA_A,
    assets: tuple[str, ...] = ("cam-1",),
    observed_at: str = "2026-01-01T00:00:00Z",
    **overrides,
) -> TrafficRecord:
    values = {
        "record_id": traffic_record_id(sha256, assets),
        "asset_ids": assets,
        "asset_confidence": {asset: "operator" for asset in assets},
        "capture_id": capture_id,
        "capture_sha256": sha256,
        "observed_at": observed_at,
        "observation_point": "interface:en0",
        "protocols": ("dns", "rtsp"),
    }
    values.update(overrides)
    return TrafficRecord(**values)


def _store(tmp_path: Path, **kwargs) -> TrafficHistoryStore:
    return TrafficHistoryStore(tmp_path / "traffic", **kwargs)


def _journal_lines(store: TrafficHistoryStore) -> list[str]:
    return [
        line
        for line in (store.root / JOURNAL_NAME).read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]


def test_link_and_query_per_asset(tmp_path: Path) -> None:
    store = _store(tmp_path)
    first = _record()
    second = _record(
        capture_id="cap-2",
        sha256=SHA_B,
        observed_at="2026-02-01T00:00:00Z",
    )
    assert store.link(first) is True
    assert store.link(second) is True
    assert store.records("cam-1") == [first, second]
    assert store.latest("cam-1") == second
    assert store.list_assets() == ["cam-1"]
    assert len(store) == 2


def test_link_is_idempotent_by_capture_and_asset(tmp_path: Path) -> None:
    store = _store(tmp_path)
    record = _record()
    assert store.link(record) is True
    assert store.link(record) is False
    assert len(_journal_lines(store)) == 1


def test_relinking_with_a_new_asset_appends_one_version(tmp_path: Path) -> None:
    store = _store(tmp_path)
    single = _record(assets=("cam-1",))
    extended = _record(assets=("cam-1", "nvr-1"))
    assert store.link(single) is True
    assert store.link(extended) is True
    assert store.records("cam-1") == [extended]  # newest version per capture
    assert store.records("nvr-1") == [extended]
    assert len(_journal_lines(store)) == 2


def test_limit_keeps_the_newest_records(tmp_path: Path) -> None:
    store = _store(tmp_path)
    records = [
        _record(capture_id=f"cap-{index}", sha256=str(index) * 64, observed_at=f"2026-0{index}-01T00:00:00Z")
        for index in range(1, 4)
    ]
    for record in records:
        store.link(record)
    assert store.records("cam-1", limit=2) == records[1:]


def test_empty_history_is_well_defined(tmp_path: Path) -> None:
    store = _store(tmp_path)
    assert store.records("cam-1") == []
    assert store.latest("cam-1") is None
    assert store.list_assets() == []
    assert len(store) == 0
    verification = store.verify()
    assert verification.ok is True
    assert verification.entries == 0


def test_records_round_trip_through_the_journal(tmp_path: Path) -> None:
    store = _store(tmp_path)
    record = _record(
        media_streams=(),
        external_destinations=("93.184.216.34",),
        dns_observations=("query:cam.local:A",),
        ntp_observations=("peer:10.0.0.1:v4:server:stratum=2",),
        finding_counts={"anomalous": 1},
        reconstruction_artifacts=("c" * 64,),
        hardware_snapshots=("cam-1@2026-01-01T00:00:00Z[onvif]",),
    )
    store.link(record)
    reopened = _store(tmp_path)
    assert reopened.records("cam-1") == [record]


def test_tampering_is_detected_and_not_served(tmp_path: Path) -> None:
    store = _store(tmp_path)
    record = _record(capture_id="cap-original")
    store.link(record)
    path = store.root / JOURNAL_NAME
    event = json.loads(path.read_text(encoding="utf-8").splitlines()[0])
    event["record"]["capture_id"] = "cap-tampered"
    path.write_text(canonical_json(event) + "\n", encoding="utf-8")

    reopened = _store(tmp_path)
    verification = reopened.verify()
    assert verification.ok is False
    assert verification.valid == 0
    assert verification.issues[0].kind == "tampered"
    assert verification.issues[0].line == 1
    assert reopened.records("cam-1") == []  # fail closed: never serve a bad record


def test_verify_is_clean_after_normal_appends(tmp_path: Path) -> None:
    store = _store(tmp_path)
    store.link(_record())
    store.link(_record(capture_id="cap-2", sha256=SHA_B))
    verification = store.verify()
    assert verification.ok is True
    assert verification.entries == 2
    assert verification.valid == 2
    assert "intact" in verification.describe()


@pytest.mark.skipif(os.name != "posix", reason="file modes are POSIX-only")
def test_journal_permissions(tmp_path: Path) -> None:
    store = _store(tmp_path)
    store.link(_record())
    assert (store.root.stat().st_mode & 0o777) == 0o700
    assert ((store.root / JOURNAL_NAME).stat().st_mode & 0o777) == 0o600


def test_malformed_journal_raises(tmp_path: Path) -> None:
    store = _store(tmp_path)
    store.link(_record())
    with (store.root / JOURNAL_NAME).open("a", encoding="utf-8") as handle:
        handle.write("this is not json\n")
    with pytest.raises(CorrelationIntegrityError):
        _store(tmp_path)


def test_unsupported_schema_version_raises(tmp_path: Path) -> None:
    store = _store(tmp_path)
    store.link(_record())
    path = store.root / JOURNAL_NAME
    event = json.loads(path.read_text(encoding="utf-8").splitlines()[0])
    event["schema_version"] = "9.0"
    path.write_text(canonical_json(event) + "\n", encoding="utf-8")
    with pytest.raises(CorrelationIntegrityError):
        _store(tmp_path)


def test_bounded_entry_read(tmp_path: Path) -> None:
    store = _store(tmp_path)
    store.link(_record())
    store.link(_record(capture_id="cap-2", sha256=SHA_B))
    with pytest.raises(CorrelationIntegrityError):
        _store(tmp_path, max_entries=1)


def test_bounded_line_read(tmp_path: Path) -> None:
    store = _store(tmp_path)
    store.link(_record())
    with pytest.raises(CorrelationIntegrityError):
        _store(tmp_path, max_line_bytes=32)


def test_link_requires_asset_ids(tmp_path: Path) -> None:
    store = _store(tmp_path)
    record = _record(assets=())
    with pytest.raises(CorrelationLinkError):
        store.link(record)


def test_empty_asset_query_is_rejected(tmp_path: Path) -> None:
    with pytest.raises(CorrelationLookupError):
        _store(tmp_path).records("")
