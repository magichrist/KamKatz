"""Tests for hardened firmware security analysis (v3 plan 06 §7)."""

from __future__ import annotations

import hashlib
import subprocess

import pytest

from kamkatz.firmware.elf_inventory import ELFInfo
from kamkatz.firmware.sbom import SBOMComponent
from kamkatz.firmware.security import (
    CLASSIFICATION_EXPLOITABLE,
    CLASSIFICATION_SUSPICIOUS,
    SecretVault,
    build_security_report,
    correlate_security,
    run_yara,
    scan_binaries,
    scan_configuration,
    sort_findings,
)
from kamkatz.vuln.matching import AdvisorySpec, ComponentSpec, VersionRangeSpec

FW_HASH = "a" * 64
CONFIG_PASSWORD = "S3cretPass!"


def _rootfs(tmp_path):
    root = tmp_path / "rootfs"
    (root / "etc").mkdir(parents=True, exist_ok=True)
    (root / "etc/config.ini").write_text(
        "[system]\nadmin_user = admin\nadmin:admin\npassword = " + CONFIG_PASSWORD + "\n",
        encoding="utf-8",
    )
    (root / "etc/shadow").write_text(
        "root:$1$deadbeef$abcdefghij:19000:0:99999:7:::\n", encoding="utf-8"
    )
    (root / "etc/passwd").write_text(
        "root:x:0:0:root:/root:/bin/sh\ntest:x:0:0:test:/:/bin/sh\n", encoding="utf-8"
    )
    (root / "etc/ssl").mkdir(parents=True)
    (root / "etc/ssl/server.key").write_text(
        "-----BEGIN RSA PRIVATE KEY-----\nMIIBOgIBAAJBAKfake\n-----END RSA PRIVATE KEY-----\n",
        encoding="utf-8",
    )
    (root / "etc/snmpd.conf").write_text("rocommunity public\n", encoding="utf-8")
    (root / "etc/init.d").mkdir(parents=True)
    (root / "etc/init.d/rcS").write_text(
        "#!/bin/sh\n/sbin/telnetd -l /bin/sh -p 23 &\nchmod 777 /var/run\nssl_version=SSLv3\n",
        encoding="utf-8",
    )
    return root


def _elf(tmp_path, rpath="", runpath="", stripped=True):
    binary = tmp_path / "rootfs/usr/bin/app"
    binary.parent.mkdir(parents=True, exist_ok=True)
    binary.write_bytes(b"\x7fELF" + b"system\x00strcpy\x00" + b"\x00" * 32)
    return ELFInfo(
        path=str(binary),
        architecture="mips",
        bits=32,
        endianness="big",
        type="exec",
        rpath=rpath,
        runpath=runpath,
        needed_libraries=("libc.so",),
        stripped=stripped,
    )


# ------------------------------------------------------------------ secrets
def test_hardcoded_secret_detected_and_redacted(tmp_path):
    findings = scan_configuration(_rootfs(tmp_path), firmware_sha256=FW_HASH)
    secret = next(f for f in findings if f.category == "hardcoded_secret")
    assert secret.redacted_value == "[REDACTED:password]"
    assert CONFIG_PASSWORD not in repr(secret.to_dict())
    assert secret.secret_sha256 == hashlib.sha256(CONFIG_PASSWORD.encode()).hexdigest()


def test_explicit_reveal_flow_returns_secret(tmp_path):
    vault = SecretVault()
    root = _rootfs(tmp_path)
    findings = scan_configuration(root, firmware_sha256=FW_HASH, vault=vault)
    secret = next(f for f in findings if f.category == "hardcoded_secret")
    with pytest.raises(PermissionError):
        secret.reveal(vault)
    assert secret.reveal(vault, acknowledge_sensitive=True) == CONFIG_PASSWORD
    # And the whole-report reveal path works the same way.
    report = build_security_report(root, firmware_sha256=FW_HASH, vault=vault)
    assert report.reveal(secret.finding_id, vault, acknowledge_sensitive=True) == CONFIG_PASSWORD


# ------------------------------------------------------------------ config
def test_default_account_and_hash_detection(tmp_path):
    findings = scan_configuration(_rootfs(tmp_path), firmware_sha256=FW_HASH)
    categories = {f.category for f in findings}
    assert "default_account" in categories
    assert "password_hash" in categories
    # The weak MD5-crypt hash is also flagged as weak crypto.
    assert any(f.category == "weak_crypto" and "MD5" in f.evidence for f in findings)


def test_private_key_detection(tmp_path):
    findings = scan_configuration(_rootfs(tmp_path), firmware_sha256=FW_HASH)
    key = next(f for f in findings if f.category == "private_key")
    assert key.path == "etc/ssl/server.key"
    assert key.classification == CLASSIFICATION_SUSPICIOUS
    assert key.to_dict()["redacted_value"] == "[REDACTED:private_key]"


def test_snmp_default_and_insecure_startup(tmp_path):
    findings = scan_configuration(_rootfs(tmp_path), firmware_sha256=FW_HASH)
    categories = {f.category for f in findings}
    assert "snmp_default" in categories
    assert "telnet_config" in categories
    assert "writable_system_area" in categories
    assert "obsolete_protocol" in categories


def test_every_finding_links_to_hash_and_path(tmp_path):
    findings = scan_configuration(_rootfs(tmp_path), firmware_sha256=FW_HASH)
    assert findings
    for finding in findings:
        assert finding.firmware_sha256 == FW_HASH
        assert finding.path  # path inside the image
        assert finding.to_dict()["path"] == finding.path
        assert finding.to_dict()["firmware_sha256"] == FW_HASH


# ------------------------------------------------------------------ binary
def test_rpath_anomaly_and_binary_hints(tmp_path):
    root = tmp_path / "rootfs"
    root.mkdir()
    elf = _elf(tmp_path, rpath="/tmp:/usr/lib")
    findings = scan_binaries([elf], firmware_sha256=FW_HASH, root=root)
    rpath = next(f for f in findings if f.category == "rpath_anomaly")
    assert "writable directory" in rpath.evidence
    assert rpath.path == "usr/bin/app"
    # Dangerous-symbol hits are triage hints, never exploitable claims.
    hints = {f.category for f in findings} & {"dangerous_command", "memory_safety"}
    assert hints
    assert all(f.classification == CLASSIFICATION_SUSPICIOUS for f in findings if f.category in hints)


def test_weak_crypto_from_shadow_is_low_confidence(tmp_path):
    findings = scan_configuration(_rootfs(tmp_path), firmware_sha256=FW_HASH)
    weak = [f for f in findings if f.category == "weak_crypto"]
    assert weak
    assert all(f.classification == CLASSIFICATION_SUSPICIOUS for f in weak)


# ------------------------------------------------------------------ classification
def test_suspicious_vs_exploitable_distinction(tmp_path):
    # A default credential is suspicious, never automatically exploitable.
    config = scan_configuration(_rootfs(tmp_path), firmware_sha256=FW_HASH)
    assert all(f.classification == CLASSIFICATION_SUSPICIOUS for f in config)

    # An exact-version, affected, reachable CVE correlation is exploitable.
    component = SBOMComponent(
        name="openssl",
        version="1.2.3",
        identifier="pkg:generic/openssl@1.2.3",
        evidence_path="usr/lib/libssl.so",
        detection_method="package-manifest",
        version_confidence="exact",
    )
    advisory = AdvisorySpec(
        advisory_id="ADV-1",
        cve="CVE-2024-0001",
        components=(ComponentSpec(name="openssl", version="1.2.3"),),
        version_ranges=(
            VersionRangeSpec(affected_from="1.0.0", fixed_from="2.0.0", scheme="semver"),
        ),
    )
    correlation = correlate_security(
        [component], [advisory], firmware_sha256=FW_HASH, reachable_names={"openssl"}
    )
    assert correlation.findings
    assert correlation.findings[0].classification == CLASSIFICATION_EXPLOITABLE
    assert correlation.findings[0].is_exploitable
    # Present but unused is only suspicious.
    unused = correlate_security([component], [advisory], firmware_sha256=FW_HASH)
    assert unused.findings[0].classification == CLASSIFICATION_SUSPICIOUS


def test_unknown_version_handled_cautiously():
    fuzzy = SBOMComponent(
        name="openssl",
        version="1.1",
        identifier="pkg:generic/libssl@1.1",
        evidence_path="usr/lib/libssl.so.1.1",
        detection_method="shared-library-filename",
        version_confidence="uncertain",
    )
    advisory = AdvisorySpec(
        advisory_id="ADV-1",
        cve="CVE-2024-0001",
        components=(ComponentSpec(name="openssl", version="1.2.3"),),
        version_ranges=(VersionRangeSpec(affected_from="1.0.0", fixed_from="2.0.0"),),
    )
    correlation = correlate_security([fuzzy], [advisory], firmware_sha256=FW_HASH)
    assert correlation.findings == ()
    assert any("uncertain" in note for note in correlation.limitations)


# ------------------------------------------------------------------ YARA
def test_yara_absent_degrades_gracefully(tmp_path):
    result = run_yara(tmp_path, None, which=lambda _name: None)
    assert result.available is False
    assert "not installed" in result.note
    assert result.matches == ()


def test_yara_match_keeps_rule_provenance(tmp_path):
    root = tmp_path / "rootfs"
    (root / "etc").mkdir(parents=True)
    (root / "etc/x.conf").write_text("hi", encoding="utf-8")
    rules = tmp_path / "rules.yar"
    rules.write_text("rule demo { condition: true }", encoding="utf-8")

    def fake_run(argv, **kwargs):
        assert argv[0] == "yara"
        return subprocess.CompletedProcess(
            argv, 0, stdout=f"demo {root / 'etc/x.conf'}\n", stderr=""
        )

    result = run_yara(root, rules, firmware_sha256=FW_HASH, which=lambda _n: "/usr/bin/yara", run=fake_run)
    assert result.available is True
    assert len(result.matches) == 1
    match = result.matches[0]
    assert match.category == "yara_match"
    assert match.provenance == "demo"
    assert match.path == "etc/x.conf"
    assert match.classification == CLASSIFICATION_SUSPICIOUS


# ------------------------------------------------------------------ ordering
def test_deterministic_ordering(tmp_path):
    root = _rootfs(tmp_path)
    first = scan_configuration(root, firmware_sha256=FW_HASH)
    second = scan_configuration(root, firmware_sha256=FW_HASH)
    assert [f.finding_id for f in first] == [f.finding_id for f in second]
    assert first == sort_findings(list(reversed(first)))


def test_report_summary_and_truncation(tmp_path):
    report = build_security_report(
        _rootfs(tmp_path), firmware_sha256=FW_HASH, max_findings=3, which=lambda _n: None
    )
    assert len(report.findings) <= 3
    assert report.truncated is True
    summary = report.summary()
    assert summary["total"] == len(report.findings)
    assert "by_classification" in summary
    assert report.to_dict()["firmware_sha256"] == FW_HASH
