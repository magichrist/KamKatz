"""Phase 14: sensitive-data handling, reveal flow, secret store and audit helper.

Code behavior only: temporary directories, no network, no real Keychain access.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from kamkatz.evidence.audit import EvidenceAuditLog
from kamkatz.evidence.models import EvidenceArtifact, EvidenceValidationError
from kamkatz.evidence.redaction import REDACTED, Redactor
from kamkatz.evidence.reveal import (
    EvidenceConfirmationRequired,
    export_evidence,
    reveal_evidence,
)
from kamkatz.evidence.secretstore import (
    KeychainSecretStore,
    MemorySecretStore,
    SecretStoreUnavailable,
)
from kamkatz.evidence.storage import EvidenceStore

CANARY = "canary-SUPER-SECRET-42"
PRIVATE_KEY = (
    "-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA1234567890abcdef\n-----END RSA PRIVATE KEY-----"
)


def _store(tmp_path: Path, name: str = "evidence", **kwargs) -> EvidenceStore:
    return EvidenceStore(tmp_path / name, **kwargs)


def _artifact(evidence_id: str = "ev-1", **kwargs) -> EvidenceArtifact:
    return EvidenceArtifact(evidence_id=evidence_id, run_id="run-1", **kwargs)


# ------------------------------------------------------------------ redaction §8
def test_authenticated_url_is_redacted() -> None:
    url = "https://admin:hunter2@camera.local/stream?token=abc123&lang=en"
    result = Redactor().redact_url(url)
    assert "admin" not in result
    assert "hunter2" not in result
    assert "abc123" not in result
    assert "camera.local/stream" in result
    assert "lang=en" in result


def test_exception_output_is_redacted() -> None:
    error = RuntimeError(f"login failed with password={CANARY}")
    result = Redactor([CANARY]).redact_exception(error)
    assert CANARY not in result
    assert "RuntimeError" in result


def test_debug_style_output_is_redacted() -> None:
    payload = {
        "headers": {"Authorization": "Bearer abcdef123456"},
        "password": CANARY,
        "request": {"url": "http://user:pass@192.0.2.10/x", "token": "t0ken"},
        "body": f"key material: {PRIVATE_KEY}",
    }
    result = Redactor([CANARY]).redact_debug(payload)
    text = repr(result)
    assert CANARY not in text
    assert "abcdef123456" not in text
    assert "user:pass@" not in text
    assert "MIIEpAIBAAKCAQEA" not in text
    assert REDACTED in text


def test_process_argument_strings_are_redacted() -> None:
    argv = [
        "curl",
        "-u",
        "admin:hunter2",
        "--token",
        CANARY,
        "--password=inline-secret",
        "http://user:pass@192.0.2.10/",
        "--output",
        "capture.pcap",
    ]
    result = Redactor([CANARY]).redact_argv(argv)
    text = " ".join(result)
    assert "hunter2" not in text
    assert CANARY not in text
    assert "inline-secret" not in text
    assert "user:pass@" not in text
    assert "capture.pcap" in text
    assert result[0] == "curl"


def test_private_key_blocks_are_redacted_across_a_chunk_boundary() -> None:
    redactor = Redactor()
    # Force the block to straddle the internal 8192-char chunk boundary.
    padding = "x" * (8192 - 100)
    text = f"{padding}\n{PRIVATE_KEY}\n"
    result = redactor.redact_text(text)
    assert "MIIEpAIBAAKCAQEA" not in result
    assert "BEGIN RSA PRIVATE KEY" not in result


def test_redaction_happens_before_storage(tmp_path: Path) -> None:
    store = _store(tmp_path, redactor=Redactor([CANARY]))
    artifact = store.add(_artifact(), f"Authorization: Bearer {CANARY}".encode())
    assert artifact.redaction_state == "redacted"
    assert CANARY.encode() not in store.read("ev-1")


# ------------------------------------------------------------------ reveal §8
def test_reveal_requires_explicit_confirmation(tmp_path: Path) -> None:
    store = _store(tmp_path)
    store.add(_artifact(), b"payload")
    with pytest.raises(EvidenceConfirmationRequired):
        reveal_evidence(store, "ev-1")
    with pytest.raises(EvidenceConfirmationRequired):
        reveal_evidence(store, "ev-1", confirm=lambda action: False)
    assert reveal_evidence(store, "ev-1", confirm=True) == b"payload"


def test_reveal_of_withheld_or_unknown_evidence_is_rejected(tmp_path: Path) -> None:
    store = _store(tmp_path)
    store.add(_artifact("ev-withheld", redaction_state="withheld"), b"payload")
    with pytest.raises(EvidenceValidationError):
        reveal_evidence(store, "missing", confirm=True)
    with pytest.raises(EvidenceValidationError):
        reveal_evidence(store, "ev-withheld", confirm=True)


def test_export_evidence_requires_confirmation(tmp_path: Path) -> None:
    store = _store(tmp_path)
    store.add(_artifact(), b"payload")
    destination = tmp_path / "out.bin"
    with pytest.raises(EvidenceConfirmationRequired):
        export_evidence(store, "ev-1", destination)
    export_evidence(store, "ev-1", destination, confirm=True)
    assert destination.read_bytes() == b"payload"


# ------------------------------------------------------------------ secret store §8
def test_memory_secret_store_round_trips_and_deletes() -> None:
    store = MemorySecretStore()
    assert store.available and store.backend == "memory"
    store.set("camera/admin", CANARY)
    assert store.get("camera/admin") == CANARY
    assert store.delete("camera/admin") is True
    assert store.get("camera/admin") is None
    assert store.delete("camera/admin") is False


def test_keychain_store_degrades_when_the_tool_is_missing() -> None:
    store = KeychainSecretStore(security_binary="/nonexistent/security")
    assert store.available is False
    with pytest.raises(SecretStoreUnavailable):
        store.set("name", CANARY)
    with pytest.raises(SecretStoreUnavailable):
        store.get("name")


# ------------------------------------------------------------------ audit helper
def test_audit_helper_records_append_only_lifecycle_events(tmp_path: Path) -> None:
    audit = EvidenceAuditLog(operator="alice", run_id="run-1")
    audit.add_secret(CANARY)
    audit.record_collection(evidence_id="ev-1", sha256="ab" * 32)
    audit.record_reveal(evidence_id="ev-1")
    audit.record_export(path="/tmp/export.json", key_id="ops-key", evidence_count=1)
    audit.record_import(path="/tmp/export.json", key_id="ops-key", imported=1)
    audit.record_deletion(evidence_id="ev-1", reason="retention")

    events = audit.entries
    assert [event.sequence for event in events] == [1, 2, 3, 4, 5]
    actions = [event.metadata["event"] for event in events]
    assert actions == [
        "evidence_collected",
        "evidence_revealed",
        "evidence_exported",
        "evidence_imported",
        "evidence_deleted",
    ]
    exported = audit.log.export_jsonl()
    assert CANARY not in exported
    assert audit.log.verify() is True


def test_audit_helper_rejects_out_of_order_events() -> None:
    from kamkatz.app.audit import AuditChainError, AuditEvent

    audit = EvidenceAuditLog()
    with pytest.raises(AuditChainError):
        audit.log.append(AuditEvent(run_id="run-1", sequence=2))


def test_audit_entries_never_contain_registered_secrets() -> None:
    audit = EvidenceAuditLog()
    audit.add_secret(CANARY)
    event = audit.record_collection(evidence_id="ev-1", path=f"/tmp/{CANARY}")
    assert CANARY not in repr(event)
    assert CANARY not in str(event.to_dict())


def test_export_import_and_reveal_emit_audit_events(tmp_path: Path) -> None:
    from kamkatz.evidence.export import export_engagement, import_engagement

    source = _store(tmp_path, "source")
    source.add(_artifact(), b"payload")
    audit = EvidenceAuditLog(operator="alice")
    export_path = tmp_path / "engagement.json"
    export_engagement(source, export_path, key_id="ops-key", hmac_key="key", audit_log=audit)
    target = _store(tmp_path, "target")
    import_engagement(export_path, target, hmac_key="key", audit_log=audit)
    reveal_evidence(target, "ev-1", confirm=True, audit_log=audit)
    assert [event.metadata["event"] for event in audit.entries] == [
        "evidence_exported",
        "evidence_imported",
        "evidence_revealed",
    ]
    assert audit.log.verify() is True
