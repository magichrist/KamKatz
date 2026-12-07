"""Unit tests for signed data packs.

Every pack is a local temporary fixture; no network is used. Signing is
symmetric HMAC integrity, so the tests cover the round trip, tamper detection
and refusal of unsigned packs when a signature is required.
"""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest
import yaml

from kamkatz.app.data_packs import (
    DataPackError,
    update_from_bundle,
    validate_data_pack,
)
from kamkatz.app.data_signing import (
    DEFAULT_HMAC_ENV,
    SIGNATURE_NAME,
    DataPackSignatureError,
    PackSignature,
    load_hmac_key,
    read_signature,
    sign_pack,
    verify_pack,
)

KEY = "test-shared-secret-do-not-print"
KEY_ID = "test-key-1"

_VENDOR_PROFILE = {
    "schema_version": 1,
    "profile_id": "acme",
    "kind": "manufacturer",
    "names": {"canonical": "Acme", "aliases": []},
    "fingerprints": [
        {
            "observation_type": "http_title",
            "pattern": "Acme",
            "weight": 0.8,
            "confidence": "high",
            "source": "fixture:acme",
            "last_verified": None,
        }
    ],
    "status": "research",
}


def _write_pack(
    root: Path,
    *,
    version: str = "1.0",
    pack_id: str = "acme-pack",
    profile: dict | None = None,
) -> Path:
    pack = root / "pack"
    (pack / "vendors").mkdir(parents=True, exist_ok=True)
    manifest = {
        "schema_version": 1,
        "pack_id": pack_id,
        "version": version,
        "description": "test pack",
    }
    (pack / "manifest.yaml").write_text(yaml.safe_dump(manifest), encoding="utf-8")
    data = profile if profile is not None else _VENDOR_PROFILE
    (pack / "vendors" / "acme.yaml").write_text(yaml.safe_dump(data), encoding="utf-8")
    return pack


# ------------------------------------------------------------------ sign/verify
def test_sign_and_verify_round_trip(tmp_path: Path) -> None:
    pack = _write_pack(tmp_path)
    signature = sign_pack(pack, KEY_ID, KEY)
    assert isinstance(signature, PackSignature)
    assert signature.pack_id == "acme-pack"
    assert signature.version == "1.0"
    assert signature.key_id == KEY_ID
    assert signature.signed_at
    assert (pack / SIGNATURE_NAME).is_file()

    assert verify_pack(pack, hmac_key=KEY)
    assert verify_pack(pack, signature, KEY)
    assert verify_pack(pack, signature.to_dict(), hmac_key=KEY)
    assert verify_pack(pack, signature.signature, hmac_key=KEY)


def test_signature_file_is_private(tmp_path: Path) -> None:
    pack = _write_pack(tmp_path)
    sign_pack(pack, KEY_ID, KEY)
    if os.name == "posix":
        assert (pack / SIGNATURE_NAME).stat().st_mode & 0o777 == 0o600


def test_signature_document_is_versioned(tmp_path: Path) -> None:
    pack = _write_pack(tmp_path)
    sign_pack(pack, KEY_ID, KEY)
    document = json.loads((pack / SIGNATURE_NAME).read_text(encoding="utf-8"))
    assert document["schema_version"] == 1
    assert read_signature(pack) == PackSignature.from_dict(document)


def test_verify_without_a_key_fails_closed(tmp_path: Path) -> None:
    pack = _write_pack(tmp_path)
    sign_pack(pack, KEY_ID, KEY)
    assert not verify_pack(pack)


def test_verify_with_the_wrong_key_fails(tmp_path: Path) -> None:
    pack = _write_pack(tmp_path)
    sign_pack(pack, KEY_ID, KEY)
    assert not verify_pack(pack, hmac_key="another-secret")


def test_tampered_data_file_is_detected(tmp_path: Path) -> None:
    pack = _write_pack(tmp_path)
    sign_pack(pack, KEY_ID, KEY)
    target = pack / "vendors" / "acme.yaml"
    target.write_text(target.read_text(encoding="utf-8") + "\n# changed\n", encoding="utf-8")
    assert not verify_pack(pack, hmac_key=KEY)


def test_tampered_manifest_is_detected(tmp_path: Path) -> None:
    pack = _write_pack(tmp_path)
    sign_pack(pack, KEY_ID, KEY)
    manifest = pack / "manifest.yaml"
    manifest.write_text(manifest.read_text(encoding="utf-8").replace("1.0", "2.0"), encoding="utf-8")
    assert not verify_pack(pack, hmac_key=KEY)


def test_added_file_is_detected(tmp_path: Path) -> None:
    pack = _write_pack(tmp_path)
    sign_pack(pack, KEY_ID, KEY)
    (pack / "vendors" / "extra.yaml").write_text("extra: true\n", encoding="utf-8")
    assert not verify_pack(pack, hmac_key=KEY)


def test_removed_signature_is_detected(tmp_path: Path) -> None:
    pack = _write_pack(tmp_path)
    sign_pack(pack, KEY_ID, KEY)
    (pack / SIGNATURE_NAME).unlink()
    assert not verify_pack(pack, hmac_key=KEY)


def test_resigning_is_stable(tmp_path: Path) -> None:
    pack = _write_pack(tmp_path)
    first = sign_pack(pack, KEY_ID, KEY)
    second = sign_pack(pack, KEY_ID, KEY)
    assert first.signature == second.signature
    assert verify_pack(pack, hmac_key=KEY)


def test_signing_requires_a_key_id_and_a_key(tmp_path: Path) -> None:
    pack = _write_pack(tmp_path)
    with pytest.raises(DataPackSignatureError):
        sign_pack(pack, "  ", KEY)
    with pytest.raises(DataPackSignatureError):
        sign_pack(pack, KEY_ID, "")


def test_malformed_signature_document_is_not_trusted(tmp_path: Path) -> None:
    pack = _write_pack(tmp_path)
    (pack / SIGNATURE_NAME).write_text('{"schema_version": 99}', encoding="utf-8")
    assert read_signature(pack) is None
    assert not verify_pack(pack, hmac_key=KEY)


# ----------------------------------------------------------- data_packs gate
def test_validate_verifies_a_signed_pack_when_a_key_is_supplied(tmp_path: Path) -> None:
    pack = _write_pack(tmp_path)
    sign_pack(pack, KEY_ID, KEY)
    report = validate_data_pack(pack, hmac_key=KEY)
    assert report.valid, report.errors


def test_validate_rejects_a_bad_signature(tmp_path: Path) -> None:
    pack = _write_pack(tmp_path)
    sign_pack(pack, KEY_ID, KEY)
    (pack / "vendors" / "acme.yaml").write_text("tampered: true\n", encoding="utf-8")
    report = validate_data_pack(pack, hmac_key=KEY)
    assert not report.valid
    assert any("signature verification failed" in error for error in report.errors)


def test_validate_rejects_a_missing_signature_when_a_key_is_supplied(tmp_path: Path) -> None:
    report = validate_data_pack(_write_pack(tmp_path), hmac_key=KEY)
    assert not report.valid
    assert any("signature is missing" in error for error in report.errors)


def test_validate_warns_but_accepts_a_signed_pack_without_a_key(tmp_path: Path) -> None:
    pack = _write_pack(tmp_path)
    sign_pack(pack, KEY_ID, KEY)
    report = validate_data_pack(pack)
    assert report.valid, report.errors
    assert any("not verified" in warning for warning in report.warnings)


def test_update_refuses_an_unsigned_pack_when_a_signature_is_required(tmp_path: Path) -> None:
    pack = _write_pack(tmp_path)
    store = tmp_path / "store"
    with pytest.raises(DataPackError):
        update_from_bundle(pack, store, require_signed=True, hmac_key=KEY)
    assert not (store / "packs").exists()


def test_update_accepts_a_signed_pack(tmp_path: Path) -> None:
    pack = _write_pack(tmp_path)
    sign_pack(pack, KEY_ID, KEY)
    store = tmp_path / "store"
    result = update_from_bundle(pack, store, require_signed=True, hmac_key=KEY)
    assert result.changed
    assert (result.installed_path / SIGNATURE_NAME).is_file()


def test_update_require_signed_needs_a_key(tmp_path: Path) -> None:
    pack = _write_pack(tmp_path)
    with pytest.raises(DataPackError):
        update_from_bundle(pack, tmp_path / "store", require_signed=True)


# -------------------------------------------------------------------- key IO
def test_load_hmac_key_from_environment_and_file(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv(DEFAULT_HMAC_ENV, KEY)
    assert load_hmac_key() == KEY

    key_file = tmp_path / "hmac.key"
    key_file.write_text(KEY + "\n", encoding="utf-8")
    assert load_hmac_key(key_file=key_file) == KEY

    monkeypatch.delenv(DEFAULT_HMAC_ENV)
    with pytest.raises(DataPackSignatureError):
        load_hmac_key()


def test_load_hmac_key_rejects_an_empty_file(tmp_path: Path) -> None:
    key_file = tmp_path / "hmac.key"
    key_file.write_text("\n", encoding="utf-8")
    with pytest.raises(DataPackSignatureError):
        load_hmac_key(key_file=key_file)


# ------------------------------------------------------------------------- CLI
def test_data_cli_sign_and_verify(tmp_path: Path, capsys, monkeypatch) -> None:
    from kamkatz.cli import main

    monkeypatch.setenv(DEFAULT_HMAC_ENV, KEY)
    pack = _write_pack(tmp_path)

    assert main(["data", "sign", str(pack), "--key-id", KEY_ID]) == 0
    output = capsys.readouterr().out
    assert "signed acme-pack 1.0" in output
    assert KEY not in output

    assert main(["data", "verify", str(pack)]) == 0
    assert "signature verified" in capsys.readouterr().out

    (pack / "vendors" / "acme.yaml").write_text("tampered: true\n", encoding="utf-8")
    assert main(["data", "verify", str(pack)]) == 1
    assert "did NOT verify" in capsys.readouterr().out


def test_data_cli_verify_without_key_returns_one(tmp_path: Path, capsys, monkeypatch) -> None:
    from kamkatz.cli import main

    monkeypatch.delenv(DEFAULT_HMAC_ENV, raising=False)
    pack = _write_pack(tmp_path)
    assert main(["data", "verify", str(pack)]) == 1
    assert "no HMAC key supplied" in capsys.readouterr().out


def test_data_cli_sign_reads_key_from_file(tmp_path: Path, capsys) -> None:
    from kamkatz.cli import main

    key_file = tmp_path / "hmac.key"
    key_file.write_text(KEY, encoding="utf-8")
    pack = _write_pack(tmp_path)
    args = ["data", "sign", str(pack), "--key-id", KEY_ID, "--key-file", str(key_file)]
    assert main(args) == 0
    assert KEY not in capsys.readouterr().out
    assert main(["data", "verify", str(pack), "--key-file", str(key_file)]) == 0


def test_data_cli_sign_without_a_key_returns_one(tmp_path: Path, capsys, monkeypatch) -> None:
    from kamkatz.cli import main

    monkeypatch.delenv(DEFAULT_HMAC_ENV, raising=False)
    pack = _write_pack(tmp_path)
    assert main(["data", "sign", str(pack), "--key-id", KEY_ID]) == 1
    assert "no HMAC key supplied" in capsys.readouterr().out
    assert not (pack / SIGNATURE_NAME).exists()


def test_data_cli_update_require_signed(tmp_path: Path, capsys, monkeypatch) -> None:
    from kamkatz.cli import main

    monkeypatch.setenv(DEFAULT_HMAC_ENV, KEY)
    pack = _write_pack(tmp_path)
    store = tmp_path / "store"
    base = ["data", "update", str(pack), "--require-signed", "--store", str(store)]
    assert main(base) == 1
    assert "signature is missing" in " ".join(capsys.readouterr().out.split())
    assert not (store / "packs").exists()

    sign_pack(pack, KEY_ID, KEY)
    assert main(base) == 0
    assert "installed acme-pack 1.0" in capsys.readouterr().out
