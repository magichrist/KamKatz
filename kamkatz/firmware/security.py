"""Hardened static security analysis for extracted firmware (v3 plan 06 §7).

This module turns the raw inventory of an extracted image into *findings*, and
every finding is deliberately explicit about how strong it is:

* a **suspicious pattern** (``CLASSIFICATION_SUSPICIOUS``) is something an
  assessor should look at - a default credential, a shipped private key, a
  writable system path, a ``strcpy`` reference.  It is not proof of anything
  reachable being exploitable.
* an **exploitable vulnerability** (``CLASSIFICATION_EXPLOITABLE``) is only
  claimed when an exact-version CVE correlation is both *affected* and
  *reachable* - the one case where version evidence proves the vulnerable code
  is present and an observed service starts it.  Even then the confidence is
  bounded because a version string cannot prove a missing backport.

Secrets are never reproduced.  A finding keeps a fixed redaction placeholder and
the SHA-256 of the value; the raw value is only retained in an in-memory
:class:`SecretVault` and only handed back through an explicit,
``acknowledge_sensitive``-guarded reveal.  Terminal output and reports (the
``to_dict`` form) never contain raw secret material.

Everything here is read-only: firmware files are read as data, symlinks are
never followed, and nothing extracted from the image is executed or imported.
"""

from __future__ import annotations

import hashlib
import os
import re
import shutil
import stat
import subprocess
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Any

from ..vuln.matching import AdvisorySpec
from ._paths import walk_files
from .component_vuln import (
    EXPOSURE_REACHABLE,
    ComponentVulnReport,
    correlate_components,
)
from .elf_inventory import ELFInfo
from .sbom import SBOMComponent

__all__ = [
    "CLASSIFICATION_EXPLOITABLE",
    "CLASSIFICATION_SUSPICIOUS",
    "CONFIDENCE_LEVELS",
    "DEFAULT_MAX_FINDINGS",
    "SECURITY_CATEGORIES",
    "SecretVault",
    "SecurityFinding",
    "SecurityReport",
    "YaraResult",
    "build_security_report",
    "correlate_security",
    "run_yara",
    "scan_binaries",
    "scan_configuration",
    "sort_findings",
]

#: Two explicit classes so a pattern is never silently promoted to a vuln.
CLASSIFICATION_SUSPICIOUS = "suspicious-pattern"
CLASSIFICATION_EXPLOITABLE = "exploitable-vulnerability"
CLASSIFICATIONS = (CLASSIFICATION_SUSPICIOUS, CLASSIFICATION_EXPLOITABLE)
CONFIDENCE_LEVELS = ("low", "medium", "high")

#: Every category a finding can carry, grouped as in the specification.
SECURITY_CATEGORIES = frozenset(
    {
        # configuration / filesystem checks
        "default_account",
        "password_hash",
        "hardcoded_secret",
        "private_key",
        "certificate",
        "debug_service",
        "exposed_port",
        "weak_permissions",
        "writable_system_area",
        "insecure_service_startup",
        "telnet_config",
        "ssh_config",
        "http_config",
        "rtsp_config",
        "snmp_default",
        "trust_store_anomaly",
        "insecure_update",
        # binary / static checks
        "elf_architecture",
        "rpath_anomaly",
        "stripped_binary",
        "known_library_version",
        "dangerous_command",
        "memory_safety",
        "weak_crypto",
        "obsolete_protocol",
        "yara_match",
        # correlation
        "cve_correlation",
    }
)

#: Upper bound on findings kept for one report.
DEFAULT_MAX_FINDINGS = 20_000
#: File read caps for config scanning (mirrors the secrets scanner).
MAX_FILE_BYTES = 2 * 1024 * 1024
MAX_TOTAL_BYTES = 512 * 1024 * 1024
MAX_FILES = 50_000
#: How much of each ELF is scanned for dangerous-symbol strings.
MAX_ELF_SCAN_BYTES = 8 * 1024 * 1024
#: Wall-clock cap for one YARA run.
YARA_TIMEOUT = 120.0

_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_BINARY_PROBE_BYTES = 8192

#: Path prefixes that are writable by an unprivileged process on a real device.
_WRITABLE_PREFIXES = ("tmp", "var/tmp", "var/run", "run", "dev/shm", "mnt", "media")
#: Directories where a private key is an anomaly rather than expected.
_WEB_DIRS = frozenset({"www", "htdocs", "web", "html", "cgi-bin"})

_LOGIN_SHELL_RE = re.compile(r"(?:^|/)(?:sh|ash|bash|login|zsh)$")
_DEFAULT_USERS = frozenset(
    {"root", "admin", "guest", "test", "support", "default", "user", "operator", "supervisor"}
)
_NOT_A_HASH = frozenset({"x", "*", "!", "!!", "!*", "*!", "-", ""})

_PEM_PRIVATE_RE = re.compile(r"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----")
_PEM_CERT_RE = re.compile(r"-----BEGIN CERTIFICATE-----")
_PASSWORD_ASSIGN_RE = re.compile(
    r"""(?i)\b(?:password|passwd|pwd|pass)\b\s*[=:]\s*"""
    r"""(?P<quote>["']?)(?P<value>[^\s"'`;#]{3,128})(?P=quote)"""
)
_API_ASSIGN_RE = re.compile(
    r"(?i)\b(?:api[_-]?key|apikey|secret[_-]?key|access[_-]?key|client[_-]?secret|"
    r"auth[_-]?token|access[_-]?token|bearer)\b\s*[=:]\s*['\"]?"
    r"(?P<value>[A-Za-z0-9_\-./+=]{8,256})"
)
_DEFAULT_PAIR_RE = re.compile(
    r"(?i)\b(?P<user>admin|root|guest|support|test|user|default|supervisor|operator)\s*[:=]\s*"
    r"(?P<password>admin|root|guest|support|test|user|default|password|pass|"
    r"1234|12345|123456|12345678|changeme|888888|666666)\b"
)
_SNMP_COMMUNITY_RE = re.compile(
    r"(?i)\b(?P<directive>rocommunity|rwcommunity|community|com2sec)\s+"
    r"(?P<value>public|private|community)\b"
)
_TELNET_LINE_RE = re.compile(r"(?i)\btelnetd\b|\bservice\s+telnet\b|\butelnetd\b")
_SSH_LINE_RE = re.compile(r"(?i)\bdropbear\b|\bsshd\b|\bopenssh\b")
_HTTP_LINE_RE = re.compile(r"(?i)\b(?:httpd|lighttpd|goahead|boa|thttpd|nginx|mini_httpd)\b")
_RTSP_LINE_RE = re.compile(r"(?i)\brtsp(?:d| server)?\b|\blive555\b|\bonvif\b")
_PORT_RE = re.compile(r"(?i)(?:-p|--port|port[=: ])\s*(?P<port>\d{1,5})\b")
_CHMOD_777_RE = re.compile(r"\bchmod\s+(?:-R\s+)?(?:0?777|a\+rwx)\b")
_CHOWN_ROOT_RE = re.compile(r"\bchown\s+(?:-R\s+)?root[:. ]")
_INSECURE_UPDATE_RE = re.compile(
    r"(?i)\b(?:wget|curl)\s+[^\n]*http://|--no-check-certificate\b|"
    r"\btftp\b[^\n]*(?:update|upgrade|firmware)|"
    r"\bupgrade[^\n]*--force\b|\bverify[_-]?(?:signature|ssl)\s*[=:]\s*(?:0|false|off|no)\b"
)
_SSL_VERSION_RE = re.compile(r"(?i)\b(?:ssl_?version|sslv2|sslv3|tls1\.0)\b")
_WEAK_CRYPTO_LINE_RE = re.compile(
    r"(?i)\b(?:md5|des|rc4|sha1)\b\s*(?:\(|=|:)|hashlib\.(?:md5|sha1)\b"
)

#: Byte tokens searched inside ELF files, with the category they map to.
_ELF_TOKEN_RULES: tuple[tuple[bytes, str, str, str], ...] = (
    (b"system", "dangerous_command", "medium", "system() reference"),
    (b"popen", "dangerous_command", "medium", "popen() reference"),
    (b"execve", "dangerous_command", "low", "execve() reference"),
    (b"strcpy", "memory_safety", "medium", "strcpy() reference"),
    (b"strcat", "memory_safety", "medium", "strcat() reference"),
    (b"sprintf", "memory_safety", "medium", "sprintf() reference"),
    (b"gets", "memory_safety", "high", "gets() reference"),
    (b"SSLv3_method", "obsolete_protocol", "high", "SSLv3 support"),
    (b"SSLv2_method", "obsolete_protocol", "high", "SSLv2 support"),
    (b"RC4", "weak_crypto", "medium", "RC4 reference"),
    (b"MD5_Init", "weak_crypto", "low", "MD5 reference"),
    (b"DES_", "weak_crypto", "low", "DES reference"),
)


# ------------------------------------------------------------------ vault
class SecretVault:
    """In-memory store of raw secret material for an explicit reveal.

    Nothing is written to disk and nothing is serialized.  Values are keyed by
    their SHA-256, which is what a finding keeps, so a reveal has to be asked
    for by hash *and* acknowledged as sensitive.
    """

    def __init__(self) -> None:
        self._values: dict[str, str] = {}

    def store(self, value: str) -> str:
        """Remember ``value`` and return its SHA-256 (first value wins)."""
        digest = hashlib.sha256(value.encode("utf-8", "replace")).hexdigest()
        self._values.setdefault(digest, value)
        return digest

    def reveal(self, sha256: str, *, acknowledge_sensitive: bool = False) -> str:
        """Return the raw value for ``sha256``; requires explicit acknowledgement."""
        if not acknowledge_sensitive:
            raise PermissionError(
                "revealing secret material requires acknowledge_sensitive=True"
            )
        try:
            return self._values[sha256]
        except KeyError:
            raise KeyError(f"no stored secret material for sha256 {sha256!r}") from None

    def __len__(self) -> int:
        return len(self._values)


# ------------------------------------------------------------------ finding
@dataclass(frozen=True, slots=True)
class SecurityFinding:
    """One firmware security observation, never carrying raw secret material.

    ``firmware_sha256`` and ``path`` link the finding back to the exact artifact
    and the file inside the image that produced it.  ``classification`` states
    whether this is only a suspicious pattern or a proven exploitable
    vulnerability, and ``confidence`` how sure that claim is.
    """

    category: str
    classification: str
    confidence: str
    firmware_sha256: str
    path: str
    title: str = ""
    evidence: str = ""
    line: int = 0
    redacted_value: str = ""
    secret_sha256: str = ""
    provenance: str = ""
    rationale: str = ""

    def __post_init__(self) -> None:
        if self.category not in SECURITY_CATEGORIES:
            raise ValueError(f"unsupported category: {self.category!r}")
        if self.classification not in CLASSIFICATIONS:
            raise ValueError(f"unsupported classification: {self.classification!r}")
        if self.confidence not in CONFIDENCE_LEVELS:
            raise ValueError(f"unsupported confidence: {self.confidence!r}")
        if self.firmware_sha256 and not _SHA256_RE.match(self.firmware_sha256):
            raise ValueError("firmware_sha256 must be a lowercase hex SHA-256 digest")
        if self.secret_sha256 and not _SHA256_RE.match(self.secret_sha256):
            raise ValueError("secret_sha256 must be a lowercase hex SHA-256 digest")
        if self.line < 0:
            raise ValueError("line must be zero (file-level) or a 1-based line number")

    @property
    def finding_id(self) -> str:
        """Content-derived id, stable across runs for the same finding."""
        material = "\x00".join(
            (
                self.category,
                self.classification,
                self.path,
                str(self.line),
                self.secret_sha256,
                self.provenance,
                self.firmware_sha256,
            )
        )
        return "FS-" + hashlib.sha256(material.encode("utf-8")).hexdigest()[:12]

    @property
    def is_exploitable(self) -> bool:
        return self.classification == CLASSIFICATION_EXPLOITABLE

    def reveal(self, vault: SecretVault, *, acknowledge_sensitive: bool = False) -> str:
        """Explicitly reveal the redacted value from ``vault`` (opt-in only)."""
        if not self.secret_sha256:
            raise ValueError("this finding has no redacted secret material to reveal")
        return vault.reveal(self.secret_sha256, acknowledge_sensitive=acknowledge_sensitive)

    def to_dict(self) -> dict[str, Any]:
        """Redacted, serializable form - safe for terminal output and reports."""
        return {
            "finding_id": self.finding_id,
            "category": self.category,
            "classification": self.classification,
            "confidence": self.confidence,
            "firmware_sha256": self.firmware_sha256,
            "path": self.path,
            "line": self.line,
            "title": self.title,
            "evidence": self.evidence,
            "redacted_value": self.redacted_value,
            "secret_sha256": self.secret_sha256,
            "provenance": self.provenance,
            "rationale": self.rationale,
        }


def sort_findings(
    findings: tuple[SecurityFinding, ...] | list[SecurityFinding],
) -> tuple[SecurityFinding, ...]:
    """Deterministic order independent of walk order: path, line, category, id."""
    return tuple(
        sorted(
            findings,
            key=lambda item: (
                item.path,
                item.line,
                item.category,
                item.provenance,
                item.secret_sha256,
                item.finding_id,
            ),
        )
    )


# ------------------------------------------------------------------ report
@dataclass(frozen=True, slots=True)
class SecurityReport:
    """All findings for one firmware artifact plus their limits."""

    firmware_sha256: str = ""
    findings: tuple[SecurityFinding, ...] = ()
    limitations: tuple[str, ...] = ()
    tool_availability: dict[str, bool] = field(default_factory=dict)
    truncated: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "firmware_sha256": self.firmware_sha256,
            "findings": [finding.to_dict() for finding in self.findings],
            "summary": self.summary(),
            "limitations": list(self.limitations),
            "tool_availability": dict(sorted(self.tool_availability.items())),
            "truncated": self.truncated,
        }

    def summary(self) -> dict[str, Any]:
        by_category: dict[str, int] = {}
        by_classification: dict[str, int] = {}
        for finding in self.findings:
            by_category[finding.category] = by_category.get(finding.category, 0) + 1
            by_classification[finding.classification] = (
                by_classification.get(finding.classification, 0) + 1
            )
        return {
            "total": len(self.findings),
            "by_category": dict(sorted(by_category.items())),
            "by_classification": dict(sorted(by_classification.items())),
            "exploitable": sum(1 for finding in self.findings if finding.is_exploitable),
        }

    def by_category(self, category: str) -> tuple[SecurityFinding, ...]:
        return tuple(finding for finding in self.findings if finding.category == category)

    def reveal(
        self,
        finding_id: str,
        vault: SecretVault,
        *,
        acknowledge_sensitive: bool = False,
    ) -> str:
        """Reveal one finding's secret by id - the explicit opt-in flow."""
        for finding in self.findings:
            if finding.finding_id == finding_id:
                return finding.reveal(vault, acknowledge_sensitive=acknowledge_sensitive)
        raise KeyError(f"no finding with id {finding_id!r}")


# ------------------------------------------------------------------ helpers
def _text_files(root: Path) -> list[tuple[str, Path]]:
    walk = walk_files(root, max_files=MAX_FILES, max_bytes=MAX_TOTAL_BYTES)
    out: list[tuple[str, Path]] = []
    for path in walk.files:
        rel = path.relative_to(root).as_posix()
        out.append((rel, path))
    return out


def _read_text(path: Path) -> str | None:
    try:
        with path.open("rb") as handle:
            data = handle.read(MAX_FILE_BYTES)
    except OSError:
        return None
    if b"\x00" in data[:_BINARY_PROBE_BYTES]:
        return None
    return data.decode("utf-8", "replace")


def _rel_parts(path: str) -> tuple[str, ...]:
    return PurePosixPath(path).parts


# ------------------------------------------------------------------ config scan
def scan_configuration(
    rootfs: str | Path,
    *,
    firmware_sha256: str = "",
    vault: SecretVault | None = None,
    max_findings: int = DEFAULT_MAX_FINDINGS,
) -> tuple[SecurityFinding, ...]:
    """Configuration/filesystem security checks over one extracted rootfs.

    When ``vault`` is supplied, raw secret values are stored there (in memory)
    so a finding can later be revealed explicitly; otherwise only the redacted
    placeholder and the value hash are kept.
    """
    root = Path(rootfs)
    if not root.exists():
        raise FileNotFoundError(f"firmware rootfs does not exist: {root}")
    findings: list[SecurityFinding] = []

    def add(
        category: str,
        path: str,
        *,
        classification: str = CLASSIFICATION_SUSPICIOUS,
        confidence: str = "medium",
        title: str = "",
        evidence: str = "",
        line: int = 0,
        raw: str = "",
        kind: str = "",
        provenance: str = "",
        rationale: str = "",
    ) -> None:
        if len(findings) >= max_findings:
            return
        redacted = f"[REDACTED:{kind}]" if kind else ""
        secret_sha = vault.store(raw) if (vault is not None and raw) else (
            hashlib.sha256(raw.encode("utf-8", "replace")).hexdigest() if raw else ""
        )
        findings.append(
            SecurityFinding(
                category=category,
                classification=classification,
                confidence=confidence,
                firmware_sha256=firmware_sha256,
                path=path,
                title=title,
                evidence=evidence,
                line=line,
                redacted_value=redacted,
                secret_sha256=secret_sha if raw else "",
                provenance=provenance,
                rationale=rationale,
            )
        )

    for rel, path in _text_files(root):
        parts = _rel_parts(rel)
        basename = parts[-1] if parts else rel
        _check_permissions(add, rel, path)
        text = _read_text(path)
        if text is None:
            continue
        _check_account_files(add, rel, basename, text)
        _check_config_lines(add, rel, basename, text)
    return sort_findings(findings)


def _check_permissions(add: Callable[..., None], rel: str, path: Path) -> None:
    try:
        mode = os.lstat(path).st_mode
    except OSError:
        return
    if not stat.S_ISREG(mode):
        return
    if mode & 0o002:
        add(
            "weak_permissions",
            rel,
            confidence="high",
            title="World-writable file in firmware",
            evidence=f"mode {oct(stat.S_IMODE(mode))} is world-writable",
            rationale="Any local process can modify this file.",
        )
    if mode & 0o6000:
        add(
            "weak_permissions",
            rel,
            confidence="medium",
            title="Setuid/setgid binary in firmware",
            evidence=f"mode {oct(stat.S_IMODE(mode))} sets privilege bits",
            rationale="A setuid binary is a common local-privilege-escalation target.",
        )
    if rel.endswith(("etc/shadow", "etc/gshadow")) and mode & 0o077:
        add(
            "weak_permissions",
            rel,
            confidence="high",
            title="Password database readable beyond owner",
            evidence=f"mode {oct(stat.S_IMODE(mode))} exposes the hash file",
            rationale="Group/other permissions on shadow let any user read hashes.",
        )


def _check_account_files(
    add: Callable[..., None], rel: str, basename: str, text: str
) -> None:
    if basename not in {"passwd", "shadow", "master.passwd", "gshadow"}:
        return
    for lineno, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        fields = stripped.split(":")
        if len(fields) < 2:
            continue
        user, secret = fields[0], fields[1]
        shell = fields[6] if len(fields) > 6 else ""
        if basename in {"passwd", "master.passwd"}:
            if user.casefold() in _DEFAULT_USERS and (
                not shell or _LOGIN_SHELL_RE.search(shell) or "login" in shell
            ):
                add(
                    "default_account",
                    rel,
                    confidence="medium",
                    line=lineno,
                    title=f"Default-vendor account '{user}' with a login shell",
                    evidence=f"account {user!r} has shell {shell!r}",
                    rationale="Vendor default accounts are frequently left with weak credentials.",
                )
            continue
        # shadow / master.passwd / gshadow
        if secret == "":
            add(
                "default_account",
                rel,
                confidence="high",
                line=lineno,
                title=f"Account '{user}' has an empty password",
                evidence=f"empty password field for {user!r}",
                rationale="An empty password means no authentication at all.",
            )
            continue
        if secret in _NOT_A_HASH or secret.startswith(("!", "*")):
            continue
        add(
            "password_hash",
            rel,
            confidence="high",
            line=lineno,
            title=f"Password hash for '{user}' shipped in firmware",
            evidence=f"{user!r} has a password hash",
            raw=secret,
            kind="password",
            rationale="A shipped hash can be cracked offline.",
        )
        if secret.startswith("$1$") or (not secret.startswith("$") and len(secret) == 13):
            add(
                "weak_crypto",
                rel,
                confidence="medium",
                line=lineno,
                title="Weak password hashing algorithm",
                evidence="MD5/DES crypt hash",
                rationale="MD5-crypt and DES-crypt are trivially crackable.",
            )


def _check_config_lines(
    add: Callable[..., None], rel: str, basename: str, text: str
) -> None:
    for lineno, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or stripped.startswith("//"):
            continue

        if _PEM_PRIVATE_RE.search(line):
            add(
                "private_key",
                rel,
                confidence="high",
                line=lineno,
                title="Private key material in firmware",
                evidence="PEM private key block",
                raw=stripped,
                kind="private_key",
                rationale="A shipped private key can be used to impersonate the device or its services.",
            )
            _check_trust_store(add, rel, lineno)
        elif _PEM_CERT_RE.search(line):
            add(
                "certificate",
                rel,
                confidence="low",
                line=lineno,
                title="Certificate material in firmware",
                evidence="PEM certificate block",
                rationale="Certificates are normal; investigate only if the private key is also present.",
            )
            _check_trust_store(add, rel, lineno)

        pair = _DEFAULT_PAIR_RE.search(line)
        if pair is not None:
            add(
                "default_account",
                rel,
                confidence="high",
                line=lineno,
                title=f"Default credential for '{pair.group('user')}'",
                evidence=f"default user/password pair for {pair.group('user')!r}",
                raw=pair.group("password"),
                kind="hardcoded_cred",
                rationale="A well-known default credential is a direct authentication bypass.",
            )

        for match in _PASSWORD_ASSIGN_RE.finditer(line):
            value = match.group("value")
            if _is_placeholder(value):
                continue
            add(
                "hardcoded_secret",
                rel,
                confidence="medium",
                line=lineno,
                title="Hardcoded password in configuration",
                evidence=f"password assignment in {basename}",
                raw=value,
                kind="password",
                rationale="Credentials baked into the image are shared by every device.",
            )
        for match in _API_ASSIGN_RE.finditer(line):
            value = match.group("value")
            if _is_placeholder(value):
                continue
            add(
                "hardcoded_secret",
                rel,
                confidence="medium",
                line=lineno,
                title="Hardcoded API key/token in configuration",
                evidence=f"token assignment in {basename}",
                raw=value,
                kind="token",
                rationale="A shared API token lets an attacker impersonate the device fleet.",
            )

        snmp = _SNMP_COMMUNITY_RE.search(line)
        if snmp is not None:
            add(
                "snmp_default",
                rel,
                confidence="high",
                line=lineno,
                title="Default SNMP community string",
                evidence=f"{snmp.group('directive')} {snmp.group('value')}",
                raw=snmp.group("value"),
                kind="hardcoded_cred",
                rationale="The default SNMP community is public knowledge and grants device access.",
            )

        _check_service_lines(add, rel, basename, line, lineno)

        if _CHMOD_777_RE.search(line):
            add(
                "writable_system_area",
                rel,
                confidence="high",
                line=lineno,
                title="Init script makes a path world-writable",
                evidence="chmod 777 in startup script",
                rationale="A world-writable system path lets any local process tamper with services.",
            )
        if _CHOWN_ROOT_RE.search(line):
            add(
                "insecure_service_startup",
                rel,
                confidence="low",
                line=lineno,
                title="Startup script chowns files to root",
                evidence="recursive chown to root in init script",
                rationale="Broad ownership changes often accompany insecure service setup.",
            )
        if _INSECURE_UPDATE_RE.search(line):
            add(
                "insecure_update",
                rel,
                confidence="medium",
                line=lineno,
                title="Insecure update/recovery path",
                evidence="cleartext transport or disabled signature verification",
                rationale="Unsigned or cleartext updates allow firmware substitution.",
            )
        if _SSL_VERSION_RE.search(line):
            add(
                "obsolete_protocol",
                rel,
                confidence="medium",
                line=lineno,
                title="Obsolete TLS/SSL configuration",
                evidence="SSLv2/SSLv3/TLS1.0 reference",
                rationale="Obsolete TLS versions have known protocol weaknesses.",
            )
        weak = _WEAK_CRYPTO_LINE_RE.search(line)
        if weak is not None:
            add(
                "weak_crypto",
                rel,
                confidence="low",
                line=lineno,
                title="Weak cryptography reference",
                evidence=f"reference to {weak.group(0).strip()!r}",
                rationale="MD5/DES/RC4/SHA1 are unsuitable for security decisions.",
            )


def _check_trust_store(add: Callable[..., None], rel: str, lineno: int) -> None:
    """Flag key/cert material shipped in a web-served directory."""
    parts = {part.lower() for part in _rel_parts(rel)[:-1]}
    if parts & _WEB_DIRS:
        add(
            "trust_store_anomaly",
            rel,
            confidence="high",
            line=lineno,
            title="Key or certificate material under a web root",
            evidence="PEM block in a web-served directory",
            rationale="Web-served key material can be downloaded by an unauthenticated client.",
        )


def _check_service_lines(
    add: Callable[..., None], rel: str, basename: str, line: str, lineno: int
) -> None:
    is_script = basename in {"inittab", "rcS", "rc.local", "rc"} or "init.d" in rel
    if _TELNET_LINE_RE.search(line):
        add(
            "telnet_config",
            rel,
            confidence="high",
            line=lineno,
            title="Telnet service configured",
            evidence="telnetd reference",
            rationale="Telnet sends credentials in cleartext.",
        )
    if _SSH_LINE_RE.search(line):
        add(
            "ssh_config",
            rel,
            confidence="low",
            line=lineno,
            title="SSH service configured",
            evidence="ssh daemon reference",
            rationale="SSH is expected; verify authentication and host keys.",
        )
    if _HTTP_LINE_RE.search(line):
        add(
            "http_config",
            rel,
            confidence="low",
            line=lineno,
            title="Embedded HTTP server configured",
            evidence="http daemon reference",
            rationale="The management interface is the primary remote attack surface.",
        )
    if _RTSP_LINE_RE.search(line):
        add(
            "rtsp_config",
            rel,
            confidence="low",
            line=lineno,
            title="RTSP/ONVIF service configured",
            evidence="rtsp/onvif reference",
            rationale="Media services often run with weak or no authentication.",
        )
    if is_script:
        port = _PORT_RE.search(line)
        if port is not None:
            add(
                "exposed_port",
                rel,
                confidence="medium",
                line=lineno,
                title=f"Service listens on port {port.group('port')}",
                evidence=f"port {port.group('port')} in init script",
                rationale="An init-configured listener is reachable when the interface is up.",
            )


def _is_placeholder(value: str) -> bool:
    folded = value.strip().casefold()
    if not folded:
        return True
    if folded[0] in "$%{<(@":
        return True
    if set(folded) <= {"*", "x", "."}:
        return True
    return folded in {"none", "null", "nil", "empty", "true", "false", "on", "off"}


# ------------------------------------------------------------------ binary scan
def scan_binaries(
    elf_inventory: tuple[ELFInfo, ...] | list[ELFInfo],
    *,
    firmware_sha256: str = "",
    root: str | Path | None = None,
    max_findings: int = DEFAULT_MAX_FINDINGS,
) -> tuple[SecurityFinding, ...]:
    """Static ELF checks: RPATH anomalies, stripping, dangerous-symbol hints.

    ``ELFInfo.path`` is an absolute host path; ``root`` (when given) is stripped
    so a finding's ``path`` names the file inside the image.  String-based hits
    are triage hints only - a symbol reference is not an exploitable bug.
    """
    root_path = Path(root) if root is not None else None
    findings: list[SecurityFinding] = []

    def add(
        category: str,
        rel: str,
        *,
        confidence: str,
        title: str,
        evidence: str,
        provenance: str = "",
        rationale: str = "",
        classification: str = CLASSIFICATION_SUSPICIOUS,
    ) -> None:
        if len(findings) >= max_findings:
            return
        findings.append(
            SecurityFinding(
                category=category,
                classification=classification,
                confidence=confidence,
                firmware_sha256=firmware_sha256,
                path=rel,
                title=title,
                evidence=evidence,
                provenance=provenance,
                rationale=rationale,
            )
        )

    for info in sorted(elf_inventory, key=lambda item: item.path):
        rel = _image_relative(info.path, root_path)
        for field_name, value in (("RPATH", info.rpath), ("RUNPATH", info.runpath)):
            if not value:
                continue
            anomaly = _rpath_anomaly(value)
            if anomaly:
                add(
                    "rpath_anomaly",
                    rel,
                    confidence="high",
                    title=f"Suspicious {field_name} search path",
                    evidence=f"{field_name}={value!r} ({anomaly})",
                    provenance=f"elf:{field_name.lower()}",
                    rationale="A relative or writable library search path allows library hijacking.",
                )
        if info.stripped:
            add(
                "stripped_binary",
                rel,
                confidence="low",
                title="Stripped ELF binary",
                evidence="no symbol table present",
                provenance="elf:sections",
                rationale="Stripped binaries slow reverse engineering but are not a vulnerability.",
            )
        if info.architecture and not info.needed_libraries and info.type in ("exec", "shared"):
            add(
                "elf_architecture",
                rel,
                confidence="low",
                title="ELF with no recorded dependencies",
                evidence=f"architecture {info.architecture}, no DT_NEEDED entries",
                provenance="elf:dynamic",
                rationale="Statically linked or truncated metadata; note it, do not over-read it.",
            )
        if root_path is not None:
            _scan_elf_strings(add, rel, root_path / PurePosixPath(rel))
    return sort_findings(findings)


def _image_relative(path: str, root: Path | None) -> str:
    if root is None:
        return PurePosixPath(path).as_posix().lstrip("/")
    try:
        return Path(path).resolve().relative_to(root.resolve()).as_posix()
    except (OSError, ValueError):
        return PurePosixPath(path).name


def _rpath_anomaly(value: str) -> str:
    for element in value.split(":"):
        if element in ("", "."):
            return "relative or empty path element"
        if not element.startswith("/"):
            return "relative path element"
        if any(element == f"/{prefix}" or element.startswith(f"/{prefix}/") for prefix in _WRITABLE_PREFIXES):
            return "writable directory in search path"
    return ""


def _scan_elf_strings(add: Callable[..., None], rel: str, path: Path) -> None:
    try:
        with open(path, "rb") as handle:
            data = handle.read(MAX_ELF_SCAN_BYTES)
    except OSError:
        return
    for token, category, confidence, description in _ELF_TOKEN_RULES:
        if token in data:
            add(
                category,
                rel,
                confidence=confidence,
                title=f"Binary references {description}",
                evidence=f"string {token.decode('ascii', 'replace')!r} present in binary",
                provenance=f"strings:{token.decode('ascii', 'replace')}",
                rationale="A static symbol reference is a triage hint, not a proven bug.",
            )


# ------------------------------------------------------------------ YARA
@dataclass(frozen=True, slots=True)
class YaraResult:
    """Outcome of an optional YARA pass; matches keep rule provenance."""

    available: bool
    matches: tuple[SecurityFinding, ...] = ()
    rule_source: str = ""
    note: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "available": self.available,
            "rule_source": self.rule_source,
            "matches": [match.to_dict() for match in self.matches],
            "note": self.note,
        }


def run_yara(
    rootfs: str | Path,
    rules_path: str | Path | None = None,
    *,
    firmware_sha256: str = "",
    which: Callable[[str], str | None] = shutil.which,
    run: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
    timeout: float = YARA_TIMEOUT,
) -> YaraResult:
    """Run YARA over ``rootfs`` when both the tool and rules exist.

    Absence of the ``yara`` binary or of rules is a clear optional-capability
    state, never an error.  Every match records the rule name as provenance.
    """
    if which("yara") is None:
        return YaraResult(available=False, note="yara is not installed; YARA matches unavailable")
    if rules_path is None:
        return YaraResult(available=True, note="no YARA rules supplied")
    rules = Path(rules_path)
    if not rules.is_file():
        return YaraResult(available=True, note=f"YARA rules not found: {rules}")
    try:
        completed = run(
            ["yara", "-r", "-s", str(rules), str(rootfs)],
            capture_output=True,
            text=True,
            errors="replace",
            timeout=timeout,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return YaraResult(available=True, note=f"yara could not run: {exc}")
    if completed.returncode != 0:
        detail = (completed.stderr or "").strip().splitlines()
        return YaraResult(
            available=True,
            note=f"yara exited {completed.returncode}: {detail[0] if detail else 'unknown error'}",
        )
    findings: list[SecurityFinding] = []
    root = Path(rootfs)
    for raw in (completed.stdout or "").splitlines():
        if not raw or raw[0].isspace():
            continue  # string-match detail lines from -s
        parts = raw.split(None, 1)
        if len(parts) != 2:
            continue
        rule, target = parts
        try:
            rel = Path(target).relative_to(root).as_posix()
        except ValueError:
            rel = PurePosixPath(target).name
        findings.append(
            SecurityFinding(
                category="yara_match",
                classification=CLASSIFICATION_SUSPICIOUS,
                confidence="medium",
                firmware_sha256=firmware_sha256,
                path=rel,
                title=f"YARA rule matched: {rule}",
                evidence=f"rule {rule!r} matched {rel}",
                provenance=rule,
                rationale="A rule match is a lead for manual review, not a vulnerability by itself.",
            )
        )
    return YaraResult(
        available=True,
        matches=sort_findings(findings),
        rule_source=str(rules),
        note="" if findings else "yara ran with no matches",
    )


# ------------------------------------------------------------------ correlation
@dataclass(frozen=True, slots=True)
class SecurityCorrelation:
    """Exact-version CVE correlation plus the findings it justifies."""

    component_report: ComponentVulnReport
    findings: tuple[SecurityFinding, ...] = ()
    limitations: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "component_report": self.component_report.to_dict(),
            "findings": [finding.to_dict() for finding in self.findings],
            "limitations": list(self.limitations),
        }


def correlate_security(
    components: tuple[SBOMComponent, ...] | list[SBOMComponent],
    advisories: tuple[AdvisorySpec, ...] | list[AdvisorySpec],
    *,
    firmware_sha256: str = "",
    reachable_names: tuple[str, ...] | set[str] | frozenset[str] = (),
) -> SecurityCorrelation:
    """Correlate exact-version components to CVEs and classify them cautiously.

    Reuses :func:`kamkatz.firmware.component_vuln.correlate_components`, so an
    unknown/uncertain version or a name-only hit never becomes a vulnerability.
    Only a correlation that is *affected* and *reachable* is called an
    exploitable vulnerability; everything else stays a suspicious pattern.
    """
    report = correlate_components(
        components,
        advisories,
        reachable_names=reachable_names,
        source_sha256=firmware_sha256,
    )
    findings: list[SecurityFinding] = []
    for item in report.correlations:
        reachable = item.exposure == EXPOSURE_REACHABLE
        affected = item.fixed_version_state == "affected"
        exploitable = reachable and affected
        findings.append(
            SecurityFinding(
                category="cve_correlation",
                classification=(
                    CLASSIFICATION_EXPLOITABLE if exploitable else CLASSIFICATION_SUSPICIOUS
                ),
                confidence="high" if exploitable else "medium",
                firmware_sha256=firmware_sha256,
                path=item.evidence_path,
                title=(
                    f"{item.cve or item.advisory_id} affects "
                    f"{item.component_name} {item.component_version}"
                ),
                evidence=f"advisory {item.advisory_id}: {item.fixed_version_state} ({item.exposure})",
                provenance=f"cve:{item.advisory_id}",
                rationale=item.rationale,
            )
        )
    limitations = tuple(
        f"component {component.name} version {component.version or '<unknown>'!r} is "
        "uncertain; not treated as vulnerable"
        for component in report.uncertain
    )
    return SecurityCorrelation(
        component_report=report,
        findings=sort_findings(findings),
        limitations=limitations,
    )


# ------------------------------------------------------------------ orchestration
def build_security_report(
    rootfs: str | Path,
    *,
    firmware_sha256: str = "",
    elf_inventory: tuple[ELFInfo, ...] | list[ELFInfo] = (),
    yara_rules: str | Path | None = None,
    components: tuple[SBOMComponent, ...] | list[SBOMComponent] = (),
    advisories: tuple[AdvisorySpec, ...] | list[AdvisorySpec] = (),
    reachable_names: tuple[str, ...] | set[str] | frozenset[str] = (),
    vault: SecretVault | None = None,
    max_findings: int = DEFAULT_MAX_FINDINGS,
    which: Callable[[str], str | None] = shutil.which,
    run: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
) -> SecurityReport:
    """Run every static security check and return one deterministically ordered report."""
    root = Path(rootfs)
    findings: list[SecurityFinding] = list(
        scan_configuration(root, firmware_sha256=firmware_sha256, vault=vault, max_findings=max_findings)
    )
    findings.extend(
        scan_binaries(
            elf_inventory, firmware_sha256=firmware_sha256, root=root, max_findings=max_findings
        )
    )
    limitations: list[str] = []
    yara = run_yara(
        root, yara_rules, firmware_sha256=firmware_sha256, which=which, run=run
    )
    if yara.note:
        limitations.append(yara.note)
    findings.extend(yara.matches)
    tool_availability = {"yara": which("yara") is not None}

    if components and advisories:
        correlation = correlate_security(
            components,
            advisories,
            firmware_sha256=firmware_sha256,
            reachable_names=reachable_names,
        )
        findings.extend(correlation.findings)
        limitations.extend(correlation.limitations)

    ordered = sort_findings(findings)
    truncated = len(ordered) >= max_findings
    if truncated:
        limitations.append(f"findings truncated at {max_findings}")
    return SecurityReport(
        firmware_sha256=firmware_sha256,
        findings=ordered,
        limitations=tuple(dict.fromkeys(limitations)),
        tool_availability=tool_availability,
        truncated=truncated,
    )
