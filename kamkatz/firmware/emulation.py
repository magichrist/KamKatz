"""Guarded runners for offline firmware analysis and emulation.

Firmware is untrusted input.  EMBA and FirmAE are optional external tools:
when they are not installed the result says so, when they time out or fail the
result never claims success, and an architecture FirmAE cannot emulate is
reported as unsupported instead of being attempted.

Every subprocess is started without a shell, with an argument list, a wall
clock timeout, optional POSIX resource limits and its output redirected to a
file that is read back with a hard cap.  Nothing here executes firmware
scripts or extracted binaries directly.
"""

from __future__ import annotations

import contextlib
import hashlib
import os
import re
import shutil
import signal
import subprocess
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ..evidence.redaction import Redactor

__all__ = [
    "DEFAULT_ANALYSIS_TIMEOUT",
    "DEFAULT_EMULATION_TIMEOUT",
    "DEFAULT_MEMORY_LIMIT_MB",
    "FIRMAE_SUPPORTED_ARCHES",
    "EMBARunner",
    "EmulationResult",
    "FirmAERunner",
    "GhidraHandoff",
    "build_ghidra_handoff",
    "detect_architecture",
    "normalize_architecture",
]

#: EMBA is a long pipeline (extraction, multiple scanners); an hour is the floor.
DEFAULT_ANALYSIS_TIMEOUT = 3600.0
#: FirmAE boots a full QEMU system; give it a quarter of an hour by default.
DEFAULT_EMULATION_TIMEOUT = 900.0
#: Address-space limit inherited by the tool and every child it spawns.
DEFAULT_MEMORY_LIMIT_MB = 4096
#: Only this many characters of a tool log are kept on the result.
MAX_LOG_EXCERPT = 4096
#: Summary files are read with their own cap so a hostile tool cannot blow memory.
MAX_SUMMARY_FILE_BYTES = 64 * 1024
#: How far into a firmware image the ELF architecture probe looks.
MAX_ARCH_SCAN_BYTES = 16 * 1024 * 1024
_ARCH_SCAN_CHUNK = 4 * 1024 * 1024

#: Architectures FirmAE can emulate with QEMU user-mode kernels.  Anything else
#: is reported as UNSUPPORTED_ARCHITECTURE instead of being attempted.
FIRMAE_SUPPORTED_ARCHES = frozenset({"mips", "mipsel", "arm", "armel", "aarch64"})

_ARCH_ALIASES: dict[str, str] = {
    "mips": "mips",
    "mips32": "mips",
    "mips32be": "mips",
    "mipsbe": "mips",
    "mipseb": "mips",
    "mips64": "mips64",
    "mipsel": "mipsel",
    "mipsle": "mipsel",
    "mips32el": "mipsel",
    "mips32le": "mipsel",
    "arm": "arm",
    "arm32": "arm",
    "armel": "armel",
    "armhf": "armel",
    "armv5": "armel",
    "armv7": "armel",
    "armv7l": "armel",
    "aarch64": "aarch64",
    "arm64": "aarch64",
    "x86": "x86",
    "i386": "x86",
    "i486": "x86",
    "i586": "x86",
    "i686": "x86",
    "x86_64": "x86_64",
    "amd64": "x86_64",
    "ppc": "ppc",
    "powerpc": "ppc",
    "ppc64": "ppc64",
    "sparc": "sparc",
}

#: ELF e_machine values worth naming during the architecture probe.
_ELF_MACHINES: dict[int, str] = {
    2: "sparc",
    3: "x86",
    8: "mips",
    20: "ppc",
    21: "ppc64",
    40: "arm",
    62: "x86_64",
    183: "aarch64",
}

_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{5,}\b")
_AWS_KEY_RE = re.compile(r"\bAKIA[0-9A-Z]{16}\b")
#: ``key = value`` / ``key: value`` pairs whose value must never reach a log excerpt.
_ASSIGNMENT_RE = re.compile(
    r"(?i)\b(password|passwd|pwd|secret|token|api[_-]?key|private[_-]?key|credential)"
    r"(\s*[=:]\s*)(\S+)"
)
#: Lines like ``[+] Firmware: foo`` or ``Architecture: MIPS`` become summary entries.
_SUMMARY_LINE_RE = re.compile(
    r"^(?:\[[+*!>-]\]\s*)?(?P<key>[A-Za-z][A-Za-z0-9 /_().-]{2,60}?)\s*:\s*(?P<value>\S.*)$"
)
_MAX_SUMMARY_ENTRIES = 40
_MAX_SUMMARY_VALUE_CHARS = 200

# FirmAE log markers. Success requires a positive marker; the absence of a
# marker is never treated as success, even when the process exits 0.
_FIRMAE_SUCCESS_MARKERS = (
    "emulation success",
    "emulated successfully",
    "successfully emulated",
    "run.sh: success",
    "firmware emulation succeeded",
)
_FIRMAE_UNSUPPORTED_MARKERS = (
    "unsupported architecture",
    "architecture not supported",
    "not supported architecture",
)
_FIRMAE_FAILURE_MARKERS = (
    "failed to emulate",
    "emulation failed",
    "error",
    "timeout",
    "timed out",
    "cannot",
    "can't",
    "not found",
)


# ------------------------------------------------------------------ result model
@dataclass(frozen=True)
class EmulationResult:
    """What one external firmware tool actually did - and nothing it did not.

    ``success`` is tri-state on purpose: ``None`` means the tool never ran
    (missing binary, unsupported architecture), so no dynamic analysis may be
    claimed from it.  ``False`` means it ran and failed.
    """

    tool: str
    available: bool
    ran: bool
    success: bool | None
    architecture: str = ""
    output_dir: str = ""
    log_excerpt: str = ""
    failure_reason: str = ""
    limitations: tuple[str, ...] = ()
    returncode: int | None = None
    summary: dict[str, str] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "tool": self.tool,
            "available": self.available,
            "ran": self.ran,
            "success": self.success,
            "architecture": self.architecture,
            "output_dir": self.output_dir,
            "log_excerpt": self.log_excerpt,
            "failure_reason": self.failure_reason,
            "limitations": list(self.limitations),
            "returncode": self.returncode,
            "summary": dict(self.summary),
        }


@dataclass(frozen=True)
class GhidraHandoff:
    """Metadata for handing one firmware artifact to a later Ghidra session.

    Building this object never launches Ghidra; it only records what the
    operator (or a later, explicitly approved step) would need.
    """

    firmware_path: str
    sha256: str
    architecture: str = ""
    project_path_suggestion: str = ""
    ghidra_available: bool = False
    notes: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "firmware_path": self.firmware_path,
            "sha256": self.sha256,
            "architecture": self.architecture,
            "project_path_suggestion": self.project_path_suggestion,
            "ghidra_available": self.ghidra_available,
            "notes": list(self.notes),
        }


# ------------------------------------------------------------------ helpers
def normalize_architecture(arch: str) -> str:
    """Map common architecture spellings onto the canonical names used here."""
    text = str(arch or "").strip().casefold()
    return _ARCH_ALIASES.get(text, text)


def detect_architecture(firmware_path: str | Path) -> str:
    """Best-effort architecture probe from ELF program headers in a blob.

    Returns the canonical name (``mips``/``mipsel``/``arm``/...) or an empty
    string when no ELF header is found.  Only the first
    :data:`MAX_ARCH_SCAN_BYTES` are read and nothing is executed.
    """
    path = Path(firmware_path)
    if not path.is_file():
        return ""
    overlap = b""
    remaining = MAX_ARCH_SCAN_BYTES
    try:
        with path.open("rb") as handle:
            while remaining > 0:
                chunk = handle.read(min(_ARCH_SCAN_CHUNK, remaining))
                if not chunk:
                    break
                remaining -= len(chunk)
                data = overlap + chunk
                offset = data.find(b"\x7fELF")
                while offset >= 0:
                    arch = _arch_from_elf_header(data[offset : offset + 20])
                    if arch:
                        return arch
                    offset = data.find(b"\x7fELF", offset + 4)
                overlap = data[-19:]
    except OSError:
        return ""
    return ""


def _arch_from_elf_header(header: bytes) -> str:
    if len(header) < 20 or header[:4] != b"\x7fELF":
        return ""
    data_encoding = header[5]
    endian = "little" if data_encoding == 1 else "big"
    machine = int.from_bytes(header[18:20], endian)
    arch = _ELF_MACHINES.get(machine, "")
    if arch == "mips" and data_encoding == 1:
        return "mipsel"
    return arch


def _validate_firmware(firmware_path: str | Path) -> Path:
    path = Path(firmware_path)
    if not path.exists():
        raise FileNotFoundError(f"firmware file does not exist: {path}")
    if not path.is_file():
        raise ValueError(f"firmware path is not a regular file: {path}")
    return path


def _prepare_outdir(outdir: str | Path) -> Path:
    """Create the output directory with owner-only permissions when new."""
    path = Path(outdir)
    created = not path.exists()
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    if created:
        with contextlib.suppress(OSError):
            os.chmod(path, 0o700)
    return path


def _open_private_log(path: Path) -> Any:
    """Open a log file readable by the owner only (firmware logs hold secrets)."""
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    return os.fdopen(descriptor, "wb")


def _resource_limiter(
    memory_limit_mb: int | None, cpu_limit_seconds: int | None
) -> Any:
    """Return a ``preexec_fn`` applying POSIX rlimits to the child process tree.

    ``preexec_fn`` runs between fork and exec, so it must stay tiny.  It is not
    thread-safe, which is acceptable here because runs happen from the CLI's
    main thread.  On platforms without :mod:`resource` no limiter is used and
    the wall-clock timeout remains the only bound.
    """

    def _limit() -> None:
        try:
            import resource
        except ImportError:  # pragma: no cover - POSIX-only feature
            return
        if memory_limit_mb:
            limit = int(memory_limit_mb) * 1024 * 1024
            with contextlib.suppress(ValueError, OSError):
                resource.setrlimit(resource.RLIMIT_AS, (limit, limit))
        if cpu_limit_seconds:
            cpu = int(cpu_limit_seconds)
            with contextlib.suppress(ValueError, OSError):
                resource.setrlimit(resource.RLIMIT_CPU, (cpu, cpu))
        with contextlib.suppress(ValueError, OSError):
            resource.setrlimit(resource.RLIMIT_CORE, (0, 0))

    return _limit


def _terminate(proc: subprocess.Popen[Any]) -> None:
    """Kill the child's whole process group, then reap it."""
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except (AttributeError, OSError):
        with contextlib.suppress(OSError):
            proc.kill()
    with contextlib.suppress(OSError, subprocess.TimeoutExpired):
        proc.wait(timeout=10)


@dataclass(frozen=True)
class _Outcome:
    returncode: int | None
    timed_out: bool = False
    start_error: str = ""


def _run_guarded(
    cmd: Sequence[str],
    *,
    timeout: float,
    log_path: Path,
    cwd: Path | None = None,
    env: Mapping[str, str] | None = None,
    memory_limit_mb: int | None = None,
    cpu_limit_seconds: int | None = None,
) -> _Outcome:
    """Run one untrusted tool with a timeout, rlimits and capped logging."""
    preexec = (
        _resource_limiter(memory_limit_mb, cpu_limit_seconds)
        if os.name == "posix"
        else None
    )
    try:
        log = _open_private_log(log_path)
    except OSError as exc:
        return _Outcome(None, start_error=f"cannot write log file {log_path}: {exc}")
    with log:
        try:
            proc = subprocess.Popen(
                list(cmd),
                stdin=subprocess.DEVNULL,
                stdout=log,
                stderr=subprocess.STDOUT,
                cwd=str(cwd) if cwd is not None else None,
                env=dict(env) if env is not None else None,
                start_new_session=True,
                preexec_fn=preexec,
            )
        except (OSError, ValueError) as exc:
            return _Outcome(None, start_error=f"could not start {cmd[0]}: {exc}")
        try:
            returncode = proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            _terminate(proc)
            return _Outcome(None, timed_out=True)
        return _Outcome(returncode)


_PEM_BEGIN_EXCERPT_RE = re.compile(r"-----BEGIN (?P<label>[A-Z0-9 ]+?)-----")
#: How many lines of a PEM body to swallow when masking a log excerpt.
_MAX_PEM_MASK_LINES = 400


def _mask_pem_blocks(text: str) -> str:
    """Replace PEM bodies (not just headers) so key material never survives."""
    lines = text.splitlines()
    out: list[str] = []
    index = 0
    while index < len(lines):
        match = _PEM_BEGIN_EXCERPT_RE.search(lines[index])
        if match is None:
            out.append(lines[index])
            index += 1
            continue
        label = match.group("label")
        out.append(f"-----BEGIN {label}-----[REDACTED]")
        end_marker = f"-----END {label}-----"
        index += 1
        skipped = 0
        while index < len(lines) and skipped < _MAX_PEM_MASK_LINES:
            if lines[index].strip() == end_marker:
                out.append(end_marker)
                index += 1
                break
            index += 1
            skipped += 1
    return "\n".join(out)


def _redact_excerpt(text: str) -> str:
    """Mask credential assignments and the usual secret locations in a log."""
    text = _mask_pem_blocks(text)
    masked = _ASSIGNMENT_RE.sub(
        lambda match: f"{match.group(1)}{match.group(2)}[REDACTED]", text
    )
    masked = _JWT_RE.sub("[REDACTED-JWT]", masked)
    masked = _AWS_KEY_RE.sub("[REDACTED-AWS-KEY]", masked)
    try:
        return Redactor().redact_text(masked)
    except (TypeError, ValueError):
        return "[log excerpt withheld: could not be redacted safely]"


def _read_log_excerpt(path: Path, limit: int | None = None) -> str:
    """Read at most ``limit`` characters from a log file, redacted.

    Oversized logs keep their tail (where failures are reported) and are
    explicitly marked as truncated.
    """
    cap = MAX_LOG_EXCERPT if limit is None else limit
    try:
        size = path.stat().st_size
        with path.open("rb") as handle:
            if size > cap:
                handle.seek(-cap, os.SEEK_END)
                prefix = "[... earlier output truncated ...]\n"
            else:
                prefix = ""
            data = handle.read(cap)
    except OSError:
        return ""
    return _redact_excerpt(prefix + data.decode("utf-8", "replace"))


def _read_capped_text(path: Path, limit: int) -> str:
    try:
        with path.open("rb") as handle:
            data = handle.read(limit)
    except OSError:
        return ""
    return data.decode("utf-8", "replace")


def parse_emba_summary(text: str) -> dict[str, str]:
    """Extract ``key: value`` summary lines from EMBA output text.

    EMBA's log format is not a stable API, so this parser is deliberately
    tolerant: it accepts an optional ``[+]``-style prefix and keeps the first
    value seen for each key, bounded in count and length.
    """
    summary: dict[str, str] = {}
    for raw in text.splitlines()[:4000]:
        line = raw.strip()
        if not line or len(line) > 400:
            continue
        match = _SUMMARY_LINE_RE.match(line)
        if not match:
            continue
        key = match.group("key").strip()
        value = match.group("value").strip()[:_MAX_SUMMARY_VALUE_CHARS]
        if key.casefold() in {"usage", "note", "warning"}:
            continue
        summary.setdefault(key, value)
        if len(summary) >= _MAX_SUMMARY_ENTRIES:
            break
    return summary


def _summary_value(summary: Mapping[str, str], *needles: str) -> str:
    for key, value in summary.items():
        folded = key.casefold()
        if any(needle in folded for needle in needles):
            return value
    return ""


def _emba_summary_text(outdir: Path, log_excerpt: str) -> str:
    """Read EMBA's own summary files (if any) plus the captured log."""
    parts: list[str] = []
    candidates = (
        outdir / "emba_logs" / "summary.txt",
        outdir / "summary.txt",
        outdir / "emba_logs" / "emba_run.log",
        outdir / "emba_run.log",
    )
    for path in candidates:
        if path.is_file():
            parts.append(_read_capped_text(path, MAX_SUMMARY_FILE_BYTES))
    parts.append(log_excerpt)
    return "\n".join(parts)


# ------------------------------------------------------------------ EMBA
class EMBARunner:
    """Run EMBA (firmware analyzer) as an isolated, time-boxed subprocess.

    The exact EMBA flags are version dependent; ``extra_args`` lets an
    operator adapt the invocation without code changes.
    """

    tool = "emba"

    def __init__(
        self,
        *,
        binary: str | None = None,
        emba_home: str | Path | None = None,
        timeout: float = DEFAULT_ANALYSIS_TIMEOUT,
        memory_limit_mb: int | None = DEFAULT_MEMORY_LIMIT_MB,
        cpu_limit_seconds: int | None = None,
        extra_args: Iterable[str] = (),
    ) -> None:
        self.binary = binary
        self.emba_home = Path(emba_home).expanduser() if emba_home else None
        self.timeout = float(timeout)
        self.memory_limit_mb = memory_limit_mb
        self.cpu_limit_seconds = cpu_limit_seconds
        self.extra_args = tuple(extra_args)

    def binary_path(self) -> str | None:
        """Absolute path to the EMBA entry point, or ``None`` when absent."""
        if self.binary:
            if Path(self.binary).is_file():
                return str(Path(self.binary))
            return shutil.which(self.binary)
        if self.emba_home is not None:
            script = self.emba_home / "emba"
            return str(script) if script.is_file() else None
        return shutil.which("emba")

    @property
    def available(self) -> bool:
        return self.binary_path() is not None

    def command(self, firmware_path: str | Path, outdir: str | Path, profile: str) -> list[str]:
        binary = self.binary_path() or "emba"
        return [
            binary,
            "-f",
            str(firmware_path),
            "-l",
            str(outdir),
            "-p",
            profile,
            *self.extra_args,
        ]

    def analyze(
        self,
        firmware_path: str | Path,
        outdir: str | Path,
        profile: str = "default",
    ) -> EmulationResult:
        """Analyze one firmware file with EMBA and return a structured result."""
        firmware = _validate_firmware(firmware_path)
        out = _prepare_outdir(outdir)
        binary = self.binary_path()
        if binary is None:
            return EmulationResult(
                tool=self.tool,
                available=False,
                ran=False,
                success=None,
                output_dir=str(out),
                failure_reason=(
                    "emba is not installed (add it to PATH or set emba_home); "
                    "no dynamic analysis was performed"
                ),
                limitations=(
                    "install EMBA from https://github.com/e-m-b-a/emba",
                    "EMBA needs a Linux host with many dependencies and usually root",
                ),
            )
        log_path = out / "emba.log"
        outcome = _run_guarded(
            self.command(firmware, out, profile),
            timeout=self.timeout,
            log_path=log_path,
            memory_limit_mb=self.memory_limit_mb,
            cpu_limit_seconds=self.cpu_limit_seconds,
        )
        log_excerpt = _read_log_excerpt(log_path)
        summary = parse_emba_summary(_emba_summary_text(out, log_excerpt))
        architecture = normalize_architecture(_summary_value(summary, "arch", "cpu"))
        limitations = [
            "EMBA is an external tool: coverage depends on its host dependencies and profile",
            "a zero exit code proves the pipeline finished, not that every module ran",
        ]
        if outcome.timed_out:
            failure_reason = f"EMBA timed out after {self.timeout:.0f}s and was killed"
            success: bool | None = False
        elif outcome.start_error:
            failure_reason = outcome.start_error
            success = False
        elif outcome.returncode == 0:
            failure_reason = ""
            success = True
        else:
            failure_reason = f"EMBA exited with status {outcome.returncode}"
            success = False
        return EmulationResult(
            tool=self.tool,
            available=True,
            ran=outcome.start_error == "",
            success=success,
            architecture=architecture,
            output_dir=str(out),
            log_excerpt=log_excerpt,
            failure_reason=failure_reason,
            limitations=tuple(limitations),
            returncode=outcome.returncode,
            summary=summary,
        )


# ------------------------------------------------------------------ FirmAE
class FirmAERunner:
    """Run FirmAE emulation under strict time and memory limits.

    FirmAE is located through ``firmae_home``, ``FIRMAE_HOME`` or a ``firmae``
    wrapper on ``PATH``.  The exact ``run.sh`` flags vary between FirmAE forks;
    the default invocation is ``run.sh -r <arch> <firmware>`` and can be
    adapted with ``extra_args``.
    """

    tool = "firmae"

    def __init__(
        self,
        *,
        firmae_home: str | Path | None = None,
        binary: str | None = None,
        timeout: float = DEFAULT_EMULATION_TIMEOUT,
        memory_limit_mb: int | None = DEFAULT_MEMORY_LIMIT_MB,
        cpu_limit_seconds: int | None = None,
        extra_args: Iterable[str] = (),
    ) -> None:
        self.firmae_home = Path(firmae_home).expanduser() if firmae_home else None
        self.binary = binary
        self.timeout = float(timeout)
        self.memory_limit_mb = memory_limit_mb
        self.cpu_limit_seconds = cpu_limit_seconds
        self.extra_args = tuple(extra_args)

    def _home(self) -> Path | None:
        if self.firmae_home is not None:
            return self.firmae_home
        env_home = os.environ.get("FIRMAE_HOME")
        return Path(env_home).expanduser() if env_home else None

    def binary_path(self) -> str | None:
        """Absolute path to FirmAE's ``run.sh`` (or wrapper), or ``None``."""
        if self.binary:
            if Path(self.binary).is_file():
                return str(Path(self.binary))
            return shutil.which(self.binary)
        home = self._home()
        if home is not None:
            script = home / "run.sh"
            return str(script) if script.is_file() else None
        return shutil.which("firmae")

    @property
    def available(self) -> bool:
        return self.binary_path() is not None

    def _working_dir(self) -> Path | None:
        binary = self.binary_path()
        if binary and Path(binary).name == "run.sh":
            return Path(binary).parent
        return None

    def command(self, firmware_path: str | Path, arch: str) -> list[str]:
        binary = self.binary_path() or "run.sh"
        return [binary, "-r", arch, str(firmware_path), *self.extra_args]

    def emulate(
        self,
        firmware_path: str | Path,
        arch: str,
        outdir: str | Path,
    ) -> EmulationResult:
        """Emulate one firmware file, reporting SUCCESS/FAILURE/UNSUPPORTED honestly."""
        firmware = _validate_firmware(firmware_path)
        out = _prepare_outdir(outdir)
        normalized = normalize_architecture(arch)
        limitations = (
            "FirmAE boots the firmware with QEMU: treat the emulated device as untrusted "
            "and keep it network-isolated",
            "emulation state also lives in FirmAE's own scratch directory; this output "
            "directory holds the captured log and parsed result",
        )
        if not normalized:
            return EmulationResult(
                tool=self.tool,
                available=self.available,
                ran=False,
                success=None,
                output_dir=str(out),
                failure_reason=(
                    "no architecture given and none could be detected; "
                    "pass --arch explicitly (nothing was emulated)"
                ),
                limitations=limitations,
            )
        if normalized not in FIRMAE_SUPPORTED_ARCHES:
            return EmulationResult(
                tool=self.tool,
                available=self.available,
                ran=False,
                success=None,
                architecture=normalized,
                output_dir=str(out),
                failure_reason=(
                    f"unsupported architecture: {normalized} "
                    f"(FirmAE handles {', '.join(sorted(FIRMAE_SUPPORTED_ARCHES))}); "
                    "nothing was emulated"
                ),
                limitations=limitations,
            )
        binary = self.binary_path()
        if binary is None:
            return EmulationResult(
                tool=self.tool,
                available=False,
                ran=False,
                success=None,
                architecture=normalized,
                output_dir=str(out),
                failure_reason=(
                    "FirmAE is not installed (set FIRMAE_HOME or add firmae to PATH); "
                    "nothing was emulated"
                ),
                limitations=(*limitations, "install FirmAE from https://github.com/pr0v3rbs/FirmAE"),
            )
        log_path = out / "firmae.log"
        env = dict(os.environ)
        outcome = _run_guarded(
            self.command(firmware, normalized),
            timeout=self.timeout,
            log_path=log_path,
            cwd=self._working_dir(),
            env=env,
            memory_limit_mb=self.memory_limit_mb,
            cpu_limit_seconds=self.cpu_limit_seconds,
        )
        log_excerpt = _read_log_excerpt(log_path)
        folded = log_excerpt.casefold()
        success: bool | None
        if outcome.timed_out:
            success = False
            failure_reason = f"FirmAE timed out after {self.timeout:.0f}s and was killed"
        elif outcome.start_error:
            success = False
            failure_reason = outcome.start_error
        elif any(marker in folded for marker in _FIRMAE_UNSUPPORTED_MARKERS):
            success = None
            failure_reason = "FirmAE reported the architecture as unsupported; nothing was emulated"
        elif any(marker in folded for marker in _FIRMAE_SUCCESS_MARKERS) and not any(
            marker in folded for marker in _FIRMAE_FAILURE_MARKERS
        ):
            success = outcome.returncode == 0
            failure_reason = (
                ""
                if success
                else f"FirmAE printed a success marker but exited with status {outcome.returncode}"
            )
        else:
            success = False
            failure_reason = (
                f"no success marker in FirmAE output (exit status {outcome.returncode}); "
                "emulation is not claimed"
            )
        return EmulationResult(
            tool=self.tool,
            available=True,
            ran=outcome.start_error == "",
            success=success,
            architecture=normalized,
            output_dir=str(out),
            log_excerpt=log_excerpt,
            failure_reason=failure_reason,
            limitations=limitations,
            returncode=outcome.returncode,
        )


# ------------------------------------------------------------------ Ghidra handoff
def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def ghidra_available() -> bool:
    """Whether a Ghidra launcher is on ``PATH`` (checked, never invoked)."""
    return any(shutil.which(name) for name in ("analyzeHeadless", "ghidraRun", "ghidra"))


def build_ghidra_handoff(
    firmware_path: str | Path,
    *,
    architecture: str = "",
    outdir: str | Path | None = None,
) -> GhidraHandoff:
    """Build Ghidra project metadata for one firmware file without running Ghidra."""
    firmware = _validate_firmware(firmware_path)
    sha256 = _sha256_file(firmware)
    base = Path(outdir) if outdir is not None else Path(".kamkatz-firmware") / "ghidra"
    project_path = base / sha256[:12]
    notes = [
        "Ghidra is not invoked by KAMKATZ; import the file manually in an isolated session.",
        "Open extracted ELF binaries individually; firmware archives are not loadable images.",
    ]
    if not ghidra_available():
        notes.append("Ghidra was not found on PATH; the metadata is still valid for a later host.")
    return GhidraHandoff(
        firmware_path=str(firmware),
        sha256=sha256,
        architecture=normalize_architecture(architecture) if architecture else "",
        project_path_suggestion=str(project_path),
        ghidra_available=ghidra_available(),
        notes=tuple(notes),
    )
