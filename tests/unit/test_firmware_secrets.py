"""Tests for static secret/debug discovery in extracted firmware."""

from __future__ import annotations

import hashlib
import json

import pytest

from kamkatz.firmware import secrets as secrets_mod
from kamkatz.firmware.secrets import (
    SecretFinding,
    scan_firmware_secrets,
    scan_for_debug_surfaces,
    scan_for_secrets,
)

FAKE_KEY = (
    "-----BEGIN RSA PRIVATE KEY-----\n"
    "MIIBOgIBAAJBAKfakefakefakefakefake\n"
    "-----END RSA PRIVATE KEY-----"
)
CONFIG_PASSWORD = "S3cretPass!"
SHADOW_HASH = "$1$deadbeef$abcdefghij"


def _sha256(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _rootfs(tmp_path):
    root = tmp_path / "rootfs"
    (root / "etc/ssl/private").mkdir(parents=True)
    (root / "etc/ssl/private/server.key").write_text(FAKE_KEY + "\n", encoding="utf-8")
    (root / "etc/config.ini").write_text(
        "[system]\nadmin_user = admin\nadmin:admin\npassword = " + CONFIG_PASSWORD + "\n",
        encoding="utf-8",
    )
    (root / "etc/shadow").write_text(
        f"root:{SHADOW_HASH}:19000:0:99999:7:::\n", encoding="utf-8"
    )
    (root / "etc/passwd").write_text(
        "root:x:0:0:root:/root:/bin/sh\ntest:x:0:0:test:/:/bin/sh\n", encoding="utf-8"
    )
    (root / "etc/inittab").write_text(
        "ttyS0::respawn:/sbin/getty -L ttyS0 115200 vt100\n::askfirst:-/bin/sh\n",
        encoding="utf-8",
    )
    (root / "usr/sbin").mkdir(parents=True)
    (root / "usr/sbin/telnetd").write_bytes(b"\x00binary\x01")
    (root / "etc/init.d").mkdir(parents=True)
    (root / "etc/init.d/rcS").write_text(
        "#!/bin/sh\n/sbin/telnetd -l /bin/sh &\ndropbear -p 22\n", encoding="utf-8"
    )
    return root


# ------------------------------------------------------------------ kinds
def test_finds_the_expected_kinds(tmp_path):
    findings = scan_firmware_secrets(_rootfs(tmp_path))
    kinds = {finding.kind for finding in findings}
    assert {
        "private_key",
        "password",
        "debug_interface",
        "test_account",
        "hardcoded_cred",
        "weak_crypto",
    } <= kinds


def test_private_key_hash_matches_the_block(tmp_path):
    findings = scan_for_secrets(_rootfs(tmp_path))
    key = next(f for f in findings if f.kind == "private_key")
    assert key.path == "etc/ssl/private/server.key"
    assert key.sha256_of_value == _sha256(FAKE_KEY)
    assert key.redacted_value == "[REDACTED:private_key]"


def test_config_password_is_redacted_but_hashed(tmp_path):
    findings = scan_for_secrets(_rootfs(tmp_path))
    passwords = [f for f in findings if f.kind == "password" and f.path == "etc/config.ini"]
    assert len(passwords) == 1
    assert passwords[0].redacted_value == "[REDACTED:password]"
    assert passwords[0].sha256_of_value == _sha256(CONFIG_PASSWORD)


def test_shadow_hash_is_a_high_confidence_password(tmp_path):
    findings = scan_for_secrets(_rootfs(tmp_path))
    shadow = next(f for f in findings if f.kind == "password" and f.path == "etc/shadow")
    assert shadow.confidence == "high"
    assert shadow.sha256_of_value == _sha256(SHADOW_HASH)
    assert any(f.kind == "weak_crypto" and f.path == "etc/shadow" for f in findings)


def test_empty_shadow_password_is_high_confidence(tmp_path):
    root = tmp_path / "rootfs"
    (root / "etc").mkdir(parents=True)
    (root / "etc/shadow").write_text("root::19000:0:99999:7:::\n", encoding="utf-8")
    finding = next(
        f for f in scan_for_secrets(root) if f.kind == "password" and f.path == "etc/shadow"
    )
    assert finding.confidence == "high"


def test_authorization_header_token_is_found(tmp_path):
    root = tmp_path / "rootfs"
    root.mkdir()
    (root / "app.conf").write_text(
        "Authorization: Bearer abcdef1234567890\n", encoding="utf-8"
    )
    finding = next(f for f in scan_for_secrets(root) if f.kind == "token")
    assert finding.redacted_value == "[REDACTED:token]"
    assert finding.sha256_of_value == _sha256("abcdef1234567890")


def test_no_raw_secret_survives_serialization(tmp_path):
    findings = scan_firmware_secrets(_rootfs(tmp_path))
    dumped = json.dumps([finding.to_dict() for finding in findings])
    rendered = "\n".join(repr(finding) for finding in findings)
    for raw in (CONFIG_PASSWORD, SHADOW_HASH, "MIIBOgIBAAJBAKfakefakefakefakefake"):
        assert raw not in dumped
        assert raw not in rendered


def test_repeated_secret_shares_the_same_hash(tmp_path):
    root = tmp_path / "rootfs"
    root.mkdir()
    (root / "a.conf").write_text("password = ReusedValue\n", encoding="utf-8")
    (root / "b.conf").write_text("password = ReusedValue\n", encoding="utf-8")
    findings = scan_for_secrets(root)
    hashes = {f.sha256_of_value for f in findings if f.kind == "password"}
    assert hashes == {_sha256("ReusedValue")}


# ------------------------------------------------------------------ debug surfaces
def test_debug_surfaces_are_reported_separately(tmp_path):
    root = _rootfs(tmp_path)
    secret_findings = scan_for_secrets(root)
    debug = scan_for_debug_surfaces(root)
    assert all(f.kind != "debug_interface" for f in secret_findings)
    assert debug
    assert all(f.kind == "debug_interface" for f in debug)
    paths = {f.path for f in debug}
    assert "usr/sbin/telnetd" in paths
    assert "etc/inittab" in paths
    assert "etc/init.d/rcS" in paths


def test_dropbear_with_empty_root_password_is_high_confidence(tmp_path):
    root = tmp_path / "rootfs"
    (root / "etc/init.d").mkdir(parents=True)
    (root / "etc/shadow").write_text("root::19000:0:99999:7:::\n", encoding="utf-8")
    (root / "etc/init.d/rcS").write_text("dropbear\n", encoding="utf-8")
    debug = scan_for_debug_surfaces(root)
    assert any(
        f.kind == "debug_interface"
        and f.path == "etc/shadow"
        and f.confidence == "high"
        for f in debug
    )


# ------------------------------------------------------------------ untrusted input
def test_symlinks_are_not_followed(tmp_path):
    outside = tmp_path / "outside.conf"
    outside.write_text("password = OutsideSecret\n", encoding="utf-8")
    root = tmp_path / "rootfs"
    (root / "etc").mkdir(parents=True)
    (root / "etc/leak").symlink_to(outside)
    assert scan_for_secrets(root) == []


def test_binary_files_are_skipped(tmp_path):
    root = tmp_path / "rootfs"
    root.mkdir()
    (root / "blob.bin").write_bytes(b"\x00\x01password = BinarySecret\n")
    assert scan_for_secrets(root) == []


def test_file_size_cap_limits_the_scan(tmp_path, monkeypatch):
    monkeypatch.setattr(secrets_mod, "MAX_FILE_BYTES", 32)
    root = tmp_path / "rootfs"
    root.mkdir()
    (root / "big.conf").write_text("a" * 64 + "\npassword = TooFarIn\n", encoding="utf-8")
    assert scan_for_secrets(root) == []


def test_total_bytes_cap_stops_scanning(tmp_path, monkeypatch):
    monkeypatch.setattr(secrets_mod, "MAX_TOTAL_BYTES", 10)
    root = tmp_path / "rootfs"
    root.mkdir()
    (root / "big.conf").write_text("a" * 100 + "\npassword = TooFarIn\n", encoding="utf-8")
    assert scan_for_secrets(root) == []


def test_missing_rootfs_raises(tmp_path):
    with pytest.raises(FileNotFoundError):
        scan_for_secrets(tmp_path / "missing")


# ------------------------------------------------------------------ filtering
def test_placeholder_values_are_not_findings(tmp_path):
    root = tmp_path / "rootfs"
    root.mkdir()
    (root / "app.conf").write_text(
        "password = ${PASSWORD}\npassword = {{password}}\npassword = xxxxxxxx\n",
        encoding="utf-8",
    )
    assert scan_for_secrets(root) == []


def test_duplicate_matches_on_one_line_are_deduplicated(tmp_path):
    root = tmp_path / "rootfs"
    root.mkdir()
    (root / "app.conf").write_text(
        "password = SameValue password = SameValue\n", encoding="utf-8"
    )
    findings = [f for f in scan_for_secrets(root) if f.kind == "password"]
    assert len(findings) == 1


def test_single_file_input_is_scanned(tmp_path):
    path = tmp_path / "config.txt"
    path.write_text("password = SingleFileSecret\n", encoding="utf-8")
    findings = scan_for_secrets(path)
    assert findings and findings[0].path == "config.txt"


# ------------------------------------------------------------------ model
def test_finding_rejects_unknown_kind():
    with pytest.raises(ValueError):
        SecretFinding(
            kind="nope",
            path="x",
            line=1,
            redacted_value="[REDACTED]",
            sha256_of_value="0" * 64,
        )


def test_finding_rejects_bad_hash():
    with pytest.raises(ValueError):
        SecretFinding(
            kind="password",
            path="x",
            line=1,
            redacted_value="[REDACTED:password]",
            sha256_of_value="not-a-hash",
        )
