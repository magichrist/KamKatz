"""Static secret and debug-surface discovery in extracted firmware.

Everything here is read-only.  Extracted firmware is untrusted input: files
are opened as data, symlinks are never followed (so a hostile rootfs cannot
point the scanner at the host), and nothing found is ever executed.

Raw secret values are never stored.  A finding keeps only a fixed redaction
placeholder and the SHA-256 of the value, which is enough to recognize the
same secret repeated across files without reproducing it.
"""

from __future__ import annotations

import hashlib
import os
import re
import stat
from dataclasses import dataclass
from pathlib import Path

__all__ = [
    "MAX_FILE_BYTES",
    "SECRET_KINDS",
    "SecretFinding",
    "scan_firmware_secrets",
    "scan_for_debug_surfaces",
    "scan_for_secrets",
]

#: Files larger than this are only scanned up to the cap.
MAX_FILE_BYTES = 2 * 1024 * 1024
#: A NUL byte in the first block marks a file as binary and it is skipped.
_BINARY_PROBE_BYTES = 8192
#: Hard stops so a huge or hostile rootfs cannot exhaust time or memory.
MAX_FILES = 50_000
MAX_TOTAL_BYTES = 512 * 1024 * 1024
MAX_FINDINGS = 10_000
#: Regex work per line and per captured value stays bounded.
MAX_LINE_CHARS = 4096
MAX_MATCH_CHARS = 16 * 1024
_MAX_PEM_LINES = 400

#: The eight kinds from the specification, plus ``weak_crypto`` for the
#: insecure-crypto markers (md5/des) the firmware workspace must also report.
SECRET_KINDS = frozenset(
    {
        "private_key",
        "password",
        "token",
        "api_key",
        "certificate",
        "test_account",
        "debug_interface",
        "hardcoded_cred",
        "weak_crypto",
    }
)
_CONFIDENCE = frozenset({"low", "medium", "high"})
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")

#: Directories where a shipped daemon binary is a debug surface.
_DEBUG_BIN_DIRS = frozenset(
    {
        "bin",
        "sbin",
        "usr/bin",
        "usr/sbin",
        "usr/libexec",
        "usr/local/bin",
        "usr/local/sbin",
    }
)
_DEBUG_BINARIES: dict[str, tuple[str, str]] = {
    "telnetd": ("telnet daemon", "high"),
    "dropbear": ("ssh daemon", "medium"),
    "dropbearmulti": ("ssh daemon", "medium"),
    "gdbserver": ("remote debugger", "high"),
    "gdbserverd": ("remote debugger", "high"),
    "ttyd": ("web terminal", "medium"),
    "adbd": ("android debug bridge daemon", "high"),
    "rlogind": ("remote login daemon", "high"),
    "rshd": ("remote shell daemon", "high"),
}
#: Uncommented markers in init scripts / configs.
_DEBUG_LINE_MARKERS: tuple[tuple[str, re.Pattern[str], str, str], ...] = (
    ("telnetd", re.compile(r"\btelnetd\b"), "telnet daemon enabled", "high"),
    ("dropbear", re.compile(r"\bdropbear\b"), "ssh daemon enabled", "medium"),
    ("gdbserver", re.compile(r"\bgdbserver\b"), "remote debugger enabled", "high"),
    ("ttyd", re.compile(r"\bttyd\b"), "web terminal enabled", "medium"),
)
_INETD_RE = re.compile(r"^\s*(?P<svc>telnet|shell|login|exec)\s+(?:stream|dgram)\b")
_CONSOLE_SHELL_RE = re.compile(
    r"^\s*(?:ttyS0|ttyAMA0|console|tty\w+)?::(?:respawn|askfirst|sysinit):.*"
    r"(?:/bin/sh\b|[-/]sh\b)"
)
_SERIAL_GETTY_RE = re.compile(
    r"^\s*(?:ttyS0|ttyAMA0|ttyO0|ttyMSM0)\b.*(?:getty|login|/bin/sh)"
)
_SERIAL_CONSOLE_RE = re.compile(r"\bconsole\s*=\s*ttyS0\b")

_PEM_BEGIN_RE = re.compile(r"-----BEGIN (?P<label>[A-Z0-9 ]+?)-----")
_PASSWORD_ASSIGN_RE = re.compile(
    r"""(?i)\b(?:password|passwd|pwd|pass)\b\s*[=:]\s*"""
    r"""(?P<quote>["']?)(?P<value>[^\s"'`;#]{3,128})(?P=quote)"""
)
_API_ASSIGN_RE = re.compile(
    r"(?i)\b(?P<name>api[_-]?key|apikey|secret[_-]?key|access[_-]?key|client[_-]?secret|"
    r"auth[_-]?token|access[_-]?token|bearer)\b\s*[=:]\s*['\"]?"
    r"(?P<value>[A-Za-z0-9_\-./+=]{8,256})"
)
_AWS_KEY_RE = re.compile(r"\bAKIA[0-9A-Z]{16}\b")
_GITHUB_TOKEN_RE = re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b")
_AUTH_HEADER_RE = re.compile(
    r"(?i)\bauthorization\s*:\s*(?P<scheme>bearer|basic|token)\s+"
    r"(?P<value>[A-Za-z0-9_\-./+=]{8,256})"
)
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{5,}\b")
_DEFAULT_PAIR_RE = re.compile(
    r"(?i)\b(?P<user>admin|root|guest|support|test|user|default|supervisor|operator)\s*[:=]\s*"
    r"(?P<password>admin|root|guest|support|test|user|default|password|pass|"
    r"1234|12345|123456|12345678|changeme|888888|666666)\b"
)
_USER_PASS_PAIR_RE = re.compile(
    r"(?i)\b(?:username|user|login)\b\s*[=:]\s*['\"]?(?P<user>[\w.-]{2,32})['\"]?"
    r".*?\b(?:password|passwd|pwd)\b\s*[=:]\s*['\"]?(?P<password>[^\s'\";#]{2,64})"
)
_WEAK_CRYPTO_RE = re.compile(
    r"(?i)(?:hashlib\.(?:md5|sha1)\b|\b(?:md5|des|rc4)(?:_crypt|_sum)?\s*\(|"
    r"\bopenssl\s+(?:md5|des|rc4)\b)"
)
_DES_CRYPT_RE = re.compile(r"^[./0-9A-Za-z]{13}$")
_NOT_A_HASH = frozenset({"x", "*", "!", "!!", "!*", "*!", "-", ""})


@dataclass(frozen=True, slots=True)
class SecretFinding:
    """One redacted secret or debug surface found in firmware content.

    ``redacted_value`` never contains any part of the secret; it is a fixed
    placeholder naming the kind.  ``sha256_of_value`` lets an operator match
    repeats of the same secret across files without storing it.
    """

    kind: str
    path: str
    line: int
    redacted_value: str
    sha256_of_value: str
    confidence: str = "medium"

    def __post_init__(self) -> None:
        if self.kind not in SECRET_KINDS:
            raise ValueError(f"unsupported secret kind: {self.kind!r}")
        if self.line < 0:
            raise ValueError("line must be zero (file-level) or a 1-based line number")
        if self.confidence not in _CONFIDENCE:
            raise ValueError(f"unsupported confidence: {self.confidence!r}")
        if not _SHA256_RE.match(self.sha256_of_value):
            raise ValueError("sha256_of_value must be a lowercase hex SHA-256 digest")

    def to_dict(self) -> dict[str, object]:
        return {
            "kind": self.kind,
            "path": self.path,
            "line": self.line,
            "redacted_value": self.redacted_value,
            "sha256_of_value": self.sha256_of_value,
            "confidence": self.confidence,
        }


def _finding(kind: str, path: str, line: int, value: str, confidence: str) -> SecretFinding:
    digest = hashlib.sha256(value.encode("utf-8", "replace")).hexdigest()
    return SecretFinding(
        kind=kind,
        path=path,
        line=line,
        redacted_value=f"[REDACTED:{kind}]",
        sha256_of_value=digest,
        confidence=confidence,
    )


# ------------------------------------------------------------------ scanning
def scan_for_secrets(rootfs: str | Path) -> list[SecretFinding]:
    """Find secrets in an extracted rootfs (debug interfaces excluded)."""
    return _scan(rootfs, secrets=True, debug=False)


def scan_for_debug_surfaces(rootfs: str | Path) -> list[SecretFinding]:
    """Find debug interfaces (telnetd, dropbear, gdbserver, serial console...)."""
    return _scan(rootfs, secrets=False, debug=True)


def scan_firmware_secrets(rootfs: str | Path) -> list[SecretFinding]:
    """Find every secret kind plus debug interfaces in a single walk."""
    return _scan(rootfs, secrets=True, debug=True)


class _State:
    def __init__(self) -> None:
        self.findings: dict[tuple[str, str, int, str], SecretFinding] = {}
        self.dropbear_seen: str = ""
        self.empty_root_shadow: tuple[str, int] | None = None

    def add(self, finding: SecretFinding) -> None:
        if len(self.findings) >= MAX_FINDINGS:
            return
        key = (finding.kind, finding.path, finding.line, finding.sha256_of_value)
        self.findings.setdefault(key, finding)


def _scan(rootfs: str | Path, *, secrets: bool, debug: bool) -> list[SecretFinding]:
    root = Path(rootfs)
    if not root.exists():
        raise FileNotFoundError(f"firmware rootfs does not exist: {root}")
    state = _State()
    seen_files = 0
    seen_bytes = 0
    for path, rel in _iter_files(root):
        seen_files += 1
        if seen_files > MAX_FILES:
            break
        try:
            seen_bytes += path.stat().st_size
        except OSError:
            continue
        if seen_bytes > MAX_TOTAL_BYTES:
            break
        if debug:
            _scan_debug_path(rel, state)
        text = _read_text(path)
        if text is None:
            continue
        _scan_text(rel, text, state, secrets=secrets, debug=debug)
        if len(state.findings) >= MAX_FINDINGS:
            break
    if debug and state.dropbear_seen and state.empty_root_shadow is not None:
        shadow_path, shadow_line = state.empty_root_shadow
        state.add(
            _finding(
                "debug_interface",
                shadow_path,
                shadow_line,
                f"dropbear+empty-root:{state.dropbear_seen}",
                "high",
            )
        )
    return sorted(state.findings.values(), key=lambda item: (item.path, item.line, item.kind))


def _iter_files(root: Path):
    """Yield regular files under ``root`` without following symlinks."""
    if root.is_file():
        if not root.is_symlink():
            yield root, root.name
        return
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        directory = Path(dirpath)
        dirnames[:] = sorted(
            name for name in dirnames if not (directory / name).is_symlink()
        )
        for name in sorted(filenames):
            path = directory / name
            if path.is_symlink():
                continue
            try:
                if not stat.S_ISREG(path.stat().st_mode):
                    continue
            except OSError:
                continue
            try:
                rel = path.relative_to(root).as_posix()
            except ValueError:  # pragma: no cover - os.walk stays under root
                continue
            yield path, rel


def _read_text(path: Path) -> str | None:
    """Read at most :data:`MAX_FILE_BYTES`; ``None`` for binary or unreadable files."""
    try:
        with path.open("rb") as handle:
            data = handle.read(MAX_FILE_BYTES)
    except OSError:
        return None
    if b"\x00" in data[:_BINARY_PROBE_BYTES]:
        return None
    return data.decode("utf-8", "replace")


def _scan_text(rel: str, text: str, state: _State, *, secrets: bool, debug: bool) -> None:
    lines = text.splitlines()
    basename = rel.rsplit("/", 1)[-1].casefold()
    index = 0
    while index < len(lines):
        raw = lines[index]
        line = raw[:MAX_LINE_CHARS]
        lineno = index + 1
        if secrets:
            pem = _PEM_BEGIN_RE.search(line)
            if pem is not None:
                block, end = _consume_pem(lines, index, pem.group("label"))
                kind = "private_key" if "PRIVATE KEY" in pem.group("label") else "certificate"
                confidence = "high" if kind == "private_key" else "medium"
                state.add(_finding(kind, rel, lineno, block, confidence))
                index = end + 1
                continue
        if secrets:
            _scan_secret_line(rel, basename, line, lineno, state)
        if debug:
            if not secrets and basename in {"shadow", "master.passwd"}:
                fields = line.split(":")
                if len(fields) >= 2 and fields[0] == "root" and fields[1] == "":
                    state.empty_root_shadow = (rel, lineno)
            _scan_debug_line(rel, basename, line, lineno, state)
        index += 1


def _consume_pem(lines: list[str], start: int, label: str) -> tuple[str, int]:
    """Return the PEM block starting at ``start`` and its last line index."""
    end_marker = f"-----END {label}-----"
    parts: list[str] = []
    size = 0
    last = min(start + _MAX_PEM_LINES, len(lines) - 1)
    for index in range(start, last + 1):
        part = lines[index].rstrip()[:MAX_LINE_CHARS]
        parts.append(part)
        size += len(part) + 1
        if index > start and part.strip() == end_marker:
            return "\n".join(parts)[:MAX_MATCH_CHARS], index
        if size >= MAX_MATCH_CHARS:
            return "\n".join(parts)[:MAX_MATCH_CHARS], index
    return "\n".join(parts)[:MAX_MATCH_CHARS], last


def _is_placeholder(value: str) -> bool:
    folded = value.strip().casefold()
    if not folded:
        return True
    if folded[0] in "$%{<(@":
        return True
    if set(folded) <= {"*", "x", "."}:
        return True
    return folded in {"none", "null", "nil", "empty", "true", "false", "on", "off"}


def _scan_secret_line(
    rel: str, basename: str, line: str, lineno: int, state: _State
) -> None:
    stripped = line.strip()
    if not stripped or stripped.startswith("#") or stripped.startswith("//"):
        return

    if basename in {"shadow", "passwd", "master.passwd", "gshadow"}:
        _scan_account_line(rel, basename, line, lineno, state)

    pair = _DEFAULT_PAIR_RE.search(line) or _USER_PASS_PAIR_RE.search(line)
    if pair is not None:
        user = pair.group("user")
        password = pair.group("password")
        state.add(_finding("hardcoded_cred", rel, lineno, f"{user}:{password}", "medium"))

    for match in _API_ASSIGN_RE.finditer(line):
        value = match.group("value")
        if _is_placeholder(value):
            continue
        name = match.group("name").casefold()
        kind = "token" if "token" in name or name == "bearer" else "api_key"
        state.add(_finding(kind, rel, lineno, value, "medium"))

    for match in _AUTH_HEADER_RE.finditer(line):
        value = match.group("value")
        if _is_placeholder(value):
            continue
        kind = "hardcoded_cred" if match.group("scheme").casefold() == "basic" else "token"
        state.add(_finding(kind, rel, lineno, value, "medium"))

    for pattern, kind, confidence in (
        (_AWS_KEY_RE, "api_key", "high"),
        (_GITHUB_TOKEN_RE, "token", "high"),
        (_JWT_RE, "token", "medium"),
    ):
        for match in pattern.finditer(line):
            state.add(_finding(kind, rel, lineno, match.group(0), confidence))

    if pair is None:
        for match in _PASSWORD_ASSIGN_RE.finditer(line):
            value = match.group("value")
            if _is_placeholder(value):
                continue
            state.add(_finding("password", rel, lineno, value, "medium"))

    weak = _WEAK_CRYPTO_RE.search(line)
    if weak is not None:
        state.add(_finding("weak_crypto", rel, lineno, weak.group(0), "low"))


def _scan_account_line(
    rel: str, basename: str, line: str, lineno: int, state: _State
) -> None:
    fields = line.split(":")
    if len(fields) < 2:
        return
    user, secret = fields[0], fields[1]
    shell = fields[6] if len(fields) > 6 else ""
    if basename in {"shadow", "master.passwd"} and user == "root" and secret == "":
        state.empty_root_shadow = (rel, lineno)
    if basename in {"shadow", "master.passwd"} and secret == "":
        # An empty password field is the worst case: no password at all.
        state.add(_finding("password", rel, lineno, f"{user}:<empty>", "high"))
    elif secret not in _NOT_A_HASH and not secret.startswith(("!", "*")):
        kind = "password"
        confidence = "high" if basename in {"shadow", "gshadow"} else "medium"
        state.add(_finding(kind, rel, lineno, secret, confidence))
        if secret.startswith("$1$"):
            state.add(_finding("weak_crypto", rel, lineno, "md5-crypt", "medium"))
        elif not secret.startswith("$") and _DES_CRYPT_RE.match(secret):
            state.add(_finding("weak_crypto", rel, lineno, "des-crypt", "medium"))
    if (
        basename in {"passwd", "master.passwd"}
        and user.casefold() in {"test", "guest", "support", "default", "debug", "admin"}
        and (shell == "" or "sh" in shell or "login" in shell)
    ):
        state.add(_finding("test_account", rel, lineno, user, "medium"))


def _scan_debug_path(rel: str, state: _State) -> None:
    parts = rel.split("/")
    if len(parts) < 2:
        return
    name = parts[-1]
    directory = "/".join(parts[:-1])
    if directory not in _DEBUG_BIN_DIRS:
        return
    entry = _DEBUG_BINARIES.get(name)
    if entry is None:
        return
    description, confidence = entry
    state.add(_finding("debug_interface", rel, 0, f"{name}:{description}", confidence))
    if name.startswith("dropbear") and not state.dropbear_seen:
        state.dropbear_seen = rel


def _scan_debug_line(
    rel: str, basename: str, line: str, lineno: int, state: _State
) -> None:
    stripped = line.strip()
    if not stripped or stripped.startswith("#"):
        return
    for name, pattern, description, confidence in _DEBUG_LINE_MARKERS:
        if pattern.search(line):
            state.add(_finding("debug_interface", rel, lineno, f"{name}:{description}", confidence))
            if name == "dropbear" and not state.dropbear_seen:
                state.dropbear_seen = rel
    inetd = _INETD_RE.match(line)
    if inetd is not None:
        state.add(
            _finding(
                "debug_interface",
                rel,
                lineno,
                f"inetd:{inetd.group('svc')}",
                "high",
            )
        )
    if _CONSOLE_SHELL_RE.match(line):
        state.add(
            _finding("debug_interface", rel, lineno, "console-shell", "high")
        )
    if _SERIAL_GETTY_RE.match(line):
        state.add(
            _finding("debug_interface", rel, lineno, "serial-console-getty", "medium")
        )
    if _SERIAL_CONSOLE_RE.search(line):
        state.add(
            _finding("debug_interface", rel, lineno, "serial-console", "medium")
        )
