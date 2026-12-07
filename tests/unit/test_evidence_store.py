"""Unit tests for kamkatz.recon.evidence_store.

Code behavior only: no documentation files are read, no sockets are opened and
no subprocesses are started.
"""

from __future__ import annotations

import hashlib
import os
import stat
import threading

import pytest

from kamkatz.evidence.models import (
    EvidenceArtifact,
    EvidenceConflictError,
    EvidenceValidationError,
)
from kamkatz.evidence.redaction import Redactor
from kamkatz.evidence.storage import EvidenceStore as ArtifactStore
from kamkatz.recon.evidence_store import EvidenceStore
from kamkatz.recon.models import Observation


def _observation(
    oid: str,
    asset_id: str = "asset-1",
    probe_id: str = "probe-1",
    source_module: str = "recon.test",
) -> Observation:
    return Observation(
        observation_id=oid,
        run_id="run-1",
        asset_id=asset_id,
        protocol="tcp",
        source_module=source_module,
        probe_id=probe_id,
        confidence=0.5,
        evidence_quality="observed",
    )


# ------------------------------------------------------------------ add / get

def test_add_and_get_observation() -> None:
    store = EvidenceStore()
    obs = _observation("obs-1")
    store.add(obs)
    assert store.get("obs-1") is obs
    assert store.get("missing") is None


def test_re_add_same_id_is_noop() -> None:
    store = EvidenceStore()
    obs = _observation("obs-1", probe_id="probe-1")
    store.add(obs)
    store.add(_observation("obs-1", probe_id="probe-2"))
    # first registration wins
    assert store.get("obs-1") is obs
    assert store.get_by_probe("probe-1") == [obs]
    assert store.get_by_probe("probe-2") == []


# ------------------------------------------------------------------ lookups

def test_all_for_asset() -> None:
    store = EvidenceStore()
    store.add(_observation("obs-1", asset_id="a-1", probe_id="p-1"))
    store.add(_observation("obs-2", asset_id="a-1", probe_id="p-2"))
    store.add(_observation("obs-3", asset_id="a-2", probe_id="p-3"))
    ids = [o.observation_id for o in store.all_for_asset("a-1")]
    assert ids == ["obs-1", "obs-2"]
    assert store.all_for_asset("unknown") == []


def test_get_by_probe() -> None:
    store = EvidenceStore()
    store.add(_observation("obs-1", probe_id="p-1"))
    store.add(_observation("obs-2", probe_id="p-1"))
    store.add(_observation("obs-3", probe_id="p-2"))
    ids = [o.observation_id for o in store.get_by_probe("p-1")]
    assert ids == ["obs-1", "obs-2"]
    assert store.get_by_probe("missing") == []


# ------------------------------------------------------------------ skipped probes

def test_record_skipped_and_skipped_probes() -> None:
    store = EvidenceStore()
    store.record_skipped(
        "port-scan:1.2.3.4", "out of scope", asset_id="a-1", source_module="recon.stage3"
    )
    store.record_skipped("ssdp", "dry-run: no network activity")
    skipped = store.skipped_probes()
    assert len(skipped) == 2
    assert skipped[0].probe_id == "port-scan:1.2.3.4"
    assert skipped[0].reason == "out of scope"
    assert skipped[0].asset_id == "a-1"
    assert skipped[0].source_module == "recon.stage3"
    assert skipped[1].probe_id == "ssdp"
    assert skipped[1].reason == "dry-run: no network activity"
    assert skipped[1].asset_id is None


# ------------------------------------------------------------------ bounded memory

def test_eviction_removes_oldest_observations() -> None:
    store = EvidenceStore(max_observations=3)
    for i in range(5):
        store.add(_observation(f"obs-{i}", probe_id=f"p-{i}"))
    assert len(store) == 3
    assert store.get("obs-0") is None
    assert store.get("obs-1") is None
    assert store.get("obs-2") is not None
    assert store.get("obs-4") is not None
    # probe indexes are evicted together with the observation
    assert store.get_by_probe("p-0") == []
    assert store.get_by_probe("p-4") == [store.get("obs-4")]
    # asset index stays consistent
    assert store.all_for_asset("asset-1") == [store.get(f"obs-{i}") for i in (2, 3, 4)]


def test_max_observations_must_be_positive() -> None:
    with pytest.raises(ValueError):
        EvidenceStore(max_observations=0)


# ------------------------------------------------------------------ thread safety

def test_concurrent_adds_do_not_lose_observations() -> None:
    store = EvidenceStore(max_observations=100_000)
    errors: list[BaseException] = []

    def worker(start: int) -> None:
        try:
            for i in range(start, start + 500):
                store.add(_observation(f"obs-{i}", probe_id="p"))
        except BaseException as exc:
            errors.append(exc)

    threads = [threading.Thread(target=worker, args=(i * 500,)) for i in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert not errors
    assert len(store) == 2000


def test_clear_removes_everything() -> None:
    store = EvidenceStore()
    store.add(_observation("obs-1"))
    store.record_skipped("p", "dry-run")
    store.clear()
    assert len(store) == 0
    assert store.get("obs-1") is None
    assert store.skipped_probes() == []


# ------------------------------------------------------------------ artifact store
# kamkatz.evidence.storage is a different, persistent store: it keeps
# immutable artifacts on disk instead of observations in memory.


def _artifact(evidence_id: str = "ev-1", run_id: str = "run-1", **kwargs) -> EvidenceArtifact:
    return EvidenceArtifact(evidence_id=evidence_id, run_id=run_id, **kwargs)


def _artifact_store(tmp_path, **kwargs) -> ArtifactStore:
    return ArtifactStore(tmp_path / "evidence", **kwargs)


def test_artifact_add_get_and_list_for_run(tmp_path) -> None:
    store = _artifact_store(tmp_path)
    first = store.add(_artifact("ev-1"), b"one")
    store.add(_artifact("ev-2", run_id="run-2"), b"two")
    assert store.get("ev-1") == first
    assert store.get("missing") is None
    assert [item.evidence_id for item in store.list_for_run("run-1")] == ["ev-1"]
    assert [item.evidence_id for item in store.artifacts()] == ["ev-1", "ev-2"]
    assert first.size == 3
    assert first.sha256 != ""


def test_artifact_duplicate_id_is_rejected(tmp_path) -> None:
    store = _artifact_store(tmp_path)
    store.add(_artifact(), b"one")
    with pytest.raises(EvidenceConflictError):
        store.add(_artifact(), b"other")


def test_artifact_verify_detects_tampering(tmp_path) -> None:
    store = _artifact_store(tmp_path)
    artifact = store.add(_artifact(), b"payload")
    assert store.verify("ev-1")
    path = store.root / artifact.path
    os.chmod(path, 0o600)
    path.write_bytes(b"tampered")
    os.chmod(path, 0o444)
    assert not store.verify("ev-1")
    assert store.verify_all() == ["ev-1"]


def test_artifact_verify_unknown_or_withheld(tmp_path) -> None:
    store = _artifact_store(tmp_path)
    assert not store.verify("missing")
    withheld = store.add(_artifact(redaction_state="withheld"), b"never stored")
    assert withheld.path == ""
    assert not store.verify("ev-1")
    assert store.read("ev-1") is None


def test_artifact_redaction_runs_before_storage(tmp_path) -> None:
    secret = "canary-SECRET-123"
    store = _artifact_store(tmp_path, redactor=Redactor([secret]))
    data = f"Authorization: Bearer {secret}\nrtsp://admin:{secret}@10.0.0.5/live".encode()
    artifact = store.add(_artifact(), data)
    stored = (store.root / artifact.path).read_bytes()
    assert secret.encode() not in stored
    assert b"[REDACTED]" in stored
    assert artifact.redaction_state == "redacted"
    assert artifact.sha256 == hashlib.sha256(stored).hexdigest()
    assert store.read("ev-1") == stored


def test_artifact_correction_creates_a_new_version(tmp_path) -> None:
    store = _artifact_store(tmp_path)
    original = store.add(_artifact(), b"first")
    corrected, correction = store.correct("ev-1", b"second", "wrong capture", "alice")
    assert corrected.evidence_id != original.evidence_id
    assert correction.original_evidence_id == "ev-1"
    assert correction.new_evidence_id == corrected.evidence_id
    assert store.get("ev-1").sha256 == original.sha256
    assert (store.root / original.path).is_file()
    assert store.corrections("ev-1") == [correction]
    assert store.verify(corrected.evidence_id)
    with pytest.raises(EvidenceValidationError):
        store.correct("missing", b"x", "reason", "alice")
    with pytest.raises(EvidenceValidationError):
        store.correct("ev-1", b"x", "", "alice")


def test_artifact_privacy_mode_scrubs_identifiers_and_withholds_images(tmp_path) -> None:
    store = _artifact_store(tmp_path, privacy_mode=True)
    artifact = store.add(
        _artifact(target_id="cam-01.lab.local", mime_type="text/plain"),
        b"mac 00:11:22:33:44:55 host cam-01.lab.local",
    )
    assert artifact.target_id == "[REDACTED]"
    stored = store.read(artifact.evidence_id)
    assert b"00:11:22:33:44:55" not in stored
    assert b"cam-01.lab.local" not in stored
    image = store.add(_artifact("ev-img", mime_type="image/png"), b"\x89PNG fake")
    assert image.redaction_state == "withheld"
    assert image.path == ""
    assert store.read("ev-img") is None


def test_artifact_retention_report_and_purge(tmp_path) -> None:
    store = _artifact_store(tmp_path)
    expired = store.add(
        _artifact("ev-old", retention_metadata={"retain_until": "2000-01-01T00:00:00Z"}),
        b"old",
    )
    kept = store.add(
        _artifact("ev-keep", retention_metadata={"retain_until": "2999-01-01T00:00:00Z"}),
        b"keep",
    )
    held = store.add(
        _artifact(
            "ev-hold",
            retention_metadata={"retain_until": "2000-01-01T00:00:00Z", "legal_hold": True},
        ),
        b"hold",
    )
    report = store.retention_report()
    assert [item["evidence_id"] for item in report["expired"]] == ["ev-old"]
    assert report["legal_hold"] == ["ev-hold"]
    assert report["artifact_count"] == 3
    with pytest.raises(EvidenceValidationError):
        store.delete("ev-keep")
    assert store.purge_expired() == ["ev-old"]
    assert store.get("ev-old") is None
    assert store.get("ev-keep") == kept
    assert store.get("ev-hold") == held
    assert not (store.root / expired.path).exists()
    assert (store.root / kept.path).is_file()


def test_artifact_shared_blob_survives_deletion(tmp_path) -> None:
    store = _artifact_store(tmp_path)
    first = store.add(_artifact("ev-1"), b"same")
    store.add(_artifact("ev-2"), b"same")
    assert first.path == store.get("ev-2").path
    store.delete("ev-1", force=True)
    assert (store.root / first.path).is_file()
    store.delete("ev-2", force=True)
    assert not (store.root / first.path).exists()


def test_artifact_permissions_are_private(tmp_path) -> None:
    if os.name != "posix":
        pytest.skip("POSIX permissions only")
    store = _artifact_store(tmp_path)
    artifact = store.add(_artifact(), b"payload")
    assert stat.S_IMODE(store.root.stat().st_mode) == 0o700
    assert stat.S_IMODE((store.root / artifact.path).stat().st_mode) == 0o444
    assert stat.S_IMODE(store.journal_path.stat().st_mode) == 0o600
    assert stat.S_IMODE(store.manifest_path.stat().st_mode) == 0o600


def test_artifact_supplied_hash_must_match_stored_content(tmp_path) -> None:
    store = _artifact_store(tmp_path)
    with pytest.raises(EvidenceValidationError):
        store.add(_artifact(sha256="0" * 64), b"data")


def test_artifact_journal_is_append_only(tmp_path) -> None:
    store = _artifact_store(tmp_path)
    store.add(_artifact(), b"one")
    before = store.journal_path.read_text(encoding="utf-8").splitlines()
    store.add(_artifact("ev-2"), b"two")
    after = store.journal_path.read_text(encoding="utf-8").splitlines()
    assert after[: len(before)] == before
    assert len(after) == 2


def test_artifact_store_reopens_from_the_journal(tmp_path) -> None:
    store = _artifact_store(tmp_path)
    store.add(_artifact(), b"one")
    store.correct("ev-1", b"two", "recapture", "alice")
    reopened = _artifact_store(tmp_path)
    assert [item.evidence_id for item in reopened.artifacts()] == ["ev-1", "ev-1-c1"]
    assert len(reopened.corrections()) == 1
    assert reopened.verify_all() == []
