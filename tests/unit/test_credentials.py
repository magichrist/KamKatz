"""Unit tests for credential references and secret vaults.

No real keychain is touched and no secret is ever written to disk.
"""

from __future__ import annotations

from dataclasses import FrozenInstanceError, fields
from datetime import datetime, timezone

import pytest

from kamkatz.credentials import (
    CredentialReference,
    EphemeralInput,
    KeychainVault,
    SecretVault,
    redact_secret,
)

STAMP = datetime(2030, 1, 1, tzinfo=timezone.utc)


def _ref(**overrides: object) -> CredentialReference:
    values = {
        "reference_id": "cam-01",
        "type": "vault",
        "scope_id": "lab-01",
        "label": "front camera",
        "created_at": STAMP,
    }
    values.update(overrides)
    return CredentialReference(**values)


# --- reference model --------------------------------------------------------


def test_credential_reference_has_no_secret_field() -> None:
    names = {field.name for field in fields(CredentialReference)}
    assert not names.intersection(
        {"password", "token", "secret", "value", "api_key", "cookie", "private_key"}
    )
    with pytest.raises(TypeError):
        _ref(password="hunter2")  # type: ignore[call-arg]


def test_credential_reference_validates_type() -> None:
    for bad in ("password", "plaintext", "nonexistent", "KEYCHAIN"):
        with pytest.raises(ValueError):
            _ref(type=bad)  # type: ignore[arg-type]


def test_credential_reference_defaults_and_immutable() -> None:
    ref = _ref()
    assert ref.redacted is True
    assert ref.last_used is None
    assert ref.reference_id == "cam-01"
    assert ref.scope_id == "lab-01"
    with pytest.raises(FrozenInstanceError):
        ref.redacted = False  # frozen dataclass


# --- redaction --------------------------------------------------------------


def test_redact_secret_returns_marker_without_the_secret() -> None:
    secret = "canary-HUNTER2-NOT-A-REAL-PASSWORD"
    assert redact_secret(secret) == "[REDACTED]"
    assert secret not in redact_secret(secret)


def test_redact_secret_hashed_marker_is_deterministic_and_secret_free() -> None:
    secret = "canary-HUNTER2-NOT-A-REAL-PASSWORD"
    first = redact_secret(secret, hashed=True)
    second = redact_secret(secret, hashed=True)
    assert first.startswith("[REDACTED:")
    assert first == second
    assert first != "[REDACTED]"
    assert secret not in first
    assert redact_secret("a-different-secret", hashed=True) != first


def test_redact_secret_empty_is_redacted() -> None:
    assert redact_secret("") == "[REDACTED]"


# --- vault ------------------------------------------------------------------


def test_secret_vault_is_abstract() -> None:
    with pytest.raises(TypeError):
        SecretVault()  # type: ignore[abstract]


def test_keychain_vault_degrades_without_any_backend(monkeypatch) -> None:
    monkeypatch.setattr(
        "kamkatz.credentials.references.KeychainVault._load_keyring",
        lambda self: None,
    )
    monkeypatch.setattr("shutil.which", lambda _cmd: None)
    vault = KeychainVault()
    assert vault.available() is False
    assert vault.get("does-not-exist") is None
    # store must be a no-op: never raise, never persist
    vault.store("any-ref", "secret")


def test_keychain_vault_get_missing_reference_returns_none() -> None:
    vault = KeychainVault()
    assert isinstance(vault.available(), bool)
    # read-only lookup of an unknown reference must not raise or mutate
    assert vault.get("no-such-reference-id") is None


# --- ephemeral input --------------------------------------------------------


def test_ephemeral_input_holds_secret_in_memory_only(monkeypatch) -> None:
    import getpass

    monkeypatch.setattr(getpass, "getpass", lambda prompt: "in-memory-secret")
    prompt = EphemeralInput("pw: ")
    assert prompt.value() is None
    assert prompt.read() == "in-memory-secret"
    assert prompt.value() == "in-memory-secret"
    # read is cached: the underlying prompt is only invoked once
    assert prompt.read() == "in-memory-secret"
    prompt.clear()
    assert prompt.value() is None
