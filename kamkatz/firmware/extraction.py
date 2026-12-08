"""Binwalk integration for firmware identification and extraction.

binwalk only ever runs as a subprocess over a copied input file: no shell, an
argument list, a wall-clock timeout, and a working directory inside the
extraction root.  Extracted content is never executed.

Everything binwalk (and the extractors it drives) produces is untrusted.  After
every extraction level the tree is validated: symlinks are removed rather than
followed, paths must resolve inside the extraction root, and the total number
of files, bytes and the decompression ratio are capped so a crafted image
cannot fill the disk.  Exceeding a cap truncates the extraction and says so.
"""

from __future__ import annotations

import contextlib
import hashlib
import os
import re
import shutil
import subprocess
import tempfile
from dataclasses import dataclass, replace
from pathlib import Path

from ._paths import check_member_name, is_within, secure_dir
from .tool_adapters import BINWALK_SPEC, UNBLOW_SPEC, ToolState, probe_tool

#: Default wall-clock timeout for one binwalk invocation.
DEFAULT_TIMEOUT = 120.0
#: How many extraction rounds to allow (1 = only the top-level image).
DEFAULT_MAX_DEPTH = 2
#: Maximum number of extracted files kept across all rounds.
DEFAULT_MAX_FILES = 10_000
#: Maximum total extracted bytes kept across all rounds.
DEFAULT_MAX_TOTAL_BYTES = 2 * 1024**3
#: Maximum expansion factor relative to the input image.
DEFAULT_MAX_COMPRESSION_RATIO = 200.0
#: Address-space cap inherited by an extraction tool and its children.
DEFAULT_MEMORY_LIMIT_MB = 2048
#: Ratio enforcement only kicks in above this output size, so tiny inputs with
#: a naturally high ratio are not flagged as bombs.
MIN_RATIO_OUTPUT_BYTES = 1024 * 1024
#: Cap on retained warning strings so a hostile image cannot balloon the report.
MAX_WARNINGS = 50
#: Prefix for disposable extraction workspaces.
WORKSPACE_PREFIX = "kamkatz-fw-"
#: Marker written into a disposable workspace so it is recognisable.
WORKSPACE_MARKER = ".kamkatz-disposable"

_SIGNATURE_RE = re.compile(r"^\s*(\d+)\s+(0x[0-9A-Fa-f]+)\s+(.+?)\s*$")
_CONTAINER_TYPES = (
    "gzip",
    "bzip2",
    "xz",
    "zstandard",
    "lz4",
    "lzma",
    "zip",
    "tar",
    "cpio",
    "squashfs",
    "cramfs",
    "7-zip",
    "ubi",
    "jffs2",
    "romfs",
)


class FirmwareExtractionError(RuntimeError):
    """binwalk failed in a way the caller must see (bad input, non-zero exit)."""


class BinwalkUnavailable(FirmwareExtractionError):
    """binwalk is not installed; the message says so explicitly."""


@dataclass(frozen=True, slots=True)
class SignatureEntry:
    """One binwalk signature hit."""

    offset: int
    offset_hex: str
    description: str

    def to_dict(self) -> dict[str, object]:
        return {
            "offset": self.offset,
            "offset_hex": self.offset_hex,
            "description": self.description,
        }


@dataclass(frozen=True, slots=True)
class ToolInvocation:
    """One recorded extraction-tool invocation.

    ``version`` is whatever the adapter actually detected (``""`` when it could
    not be determined); ``status`` is ``ok``, ``failed``, ``timeout`` or
    ``unavailable``.  Nothing here is inferred after the fact.
    """

    tool: str
    options: tuple[str, ...] = ()
    version: str = ""
    status: str = "ok"
    exit_code: int | None = None

    def to_dict(self) -> dict[str, object]:
        return {
            "tool": self.tool,
            "options": list(self.options),
            "version": self.version,
            "status": self.status,
            "exit_code": self.exit_code,
        }


@dataclass(frozen=True, slots=True)
class ExtractedFile:
    """One file kept from an extraction, linked to the source image hash."""

    path: str
    size: int
    sha256: str
    depth: int = 0
    offset: int | None = None
    source_sha256: str = ""

    def to_dict(self) -> dict[str, object]:
        return {
            "path": self.path,
            "size": self.size,
            "sha256": self.sha256,
            "depth": self.depth,
            "offset": self.offset,
            "source_sha256": self.source_sha256,
        }


@dataclass(frozen=True, slots=True)
class ExtractionResult:
    """Outcome of one extraction run.

    ``truncated`` means a limit stopped the extraction early: the result is
    incomplete and must never be presented as a full extraction.
    ``source_sha256`` is the hash of the original image; every ``files`` entry
    repeats it so derived artifacts always link back to their origin.
    """

    entries: tuple[SignatureEntry, ...] = ()
    extracted_root: str = ""
    bytes_extracted: int = 0
    files_extracted: int = 0
    truncated: bool = False
    warnings: tuple[str, ...] = ()
    errors: tuple[str, ...] = ()
    depth_reached: int = 0
    source_sha256: str = ""
    source_sha512: str = ""
    format: str = ""
    tools: tuple[ToolState, ...] = ()
    tool_invocations: tuple[ToolInvocation, ...] = ()
    files: tuple[ExtractedFile, ...] = ()

    def to_dict(self) -> dict[str, object]:
        return {
            "entries": [entry.to_dict() for entry in self.entries],
            "extracted_root": self.extracted_root,
            "bytes_extracted": self.bytes_extracted,
            "files_extracted": self.files_extracted,
            "truncated": self.truncated,
            "warnings": list(self.warnings),
            "errors": list(self.errors),
            "depth_reached": self.depth_reached,
            "source_sha256": self.source_sha256,
            "source_sha512": self.source_sha512,
            "format": self.format,
            "tools": [state.to_dict() for state in self.tools],
            "tool_invocations": [invocation.to_dict() for invocation in self.tool_invocations],
            "files": [file.to_dict() for file in self.files],
        }


def parse_signature_output(output: str) -> list[SignatureEntry]:
    """Parse binwalk's DECIMAL/HEXADECIMAL/DESCRIPTION table into entries.

    Works with binwalk 2.x and 3.x output; headers, separators and the trailing
    "Analyzed N file..." summary line are ignored.
    """
    entries: list[SignatureEntry] = []
    for line in output.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("DECIMAL") or set(stripped) <= {"-"}:
            continue
        match = _SIGNATURE_RE.match(line)
        if not match:
            continue
        entries.append(
            SignatureEntry(
                offset=int(match.group(1)),
                offset_hex=match.group(2).lower(),
                description=match.group(3),
            )
        )
    return entries


class BinwalkRunner:
    """Identify and extract firmware with binwalk, under hard limits.

    The runner is a plain object so tests can substitute a fake without a real
    binwalk installation; nothing here executes extracted content.
    """

    def __init__(
        self,
        binary: str = "binwalk",
        *,
        timeout: float = DEFAULT_TIMEOUT,
        max_depth: int = DEFAULT_MAX_DEPTH,
        max_files: int = DEFAULT_MAX_FILES,
        max_total_bytes: int = DEFAULT_MAX_TOTAL_BYTES,
        max_compression_ratio: float = DEFAULT_MAX_COMPRESSION_RATIO,
        memory_limit_mb: int | None = DEFAULT_MEMORY_LIMIT_MB,
        cpu_limit_seconds: int | None = None,
    ) -> None:
        self.binary = binary
        self.timeout = timeout
        self.max_depth = max(1, max_depth)
        self.max_files = max_files
        self.max_total_bytes = max_total_bytes
        self.max_compression_ratio = max_compression_ratio
        self.memory_limit_mb = memory_limit_mb
        self.cpu_limit_seconds = cpu_limit_seconds

    # ------------------------------------------------------------- availability
    def available(self) -> bool:
        """True when the binwalk executable can be found on ``PATH``."""
        return shutil.which(self.binary) is not None

    def missing_message(self) -> str:
        """Operator-facing explanation used whenever binwalk is missing."""
        return (
            f"binwalk is not installed (looked for {self.binary!r} on PATH); "
            "firmware extraction is disabled, static file metadata still works"
        )

    def tool_state(self) -> ToolState:
        """Probe binwalk's version and supported arguments (never faked)."""
        return probe_tool(
            BINWALK_SPEC,
            which=shutil.which,
            run=subprocess.run,
            timeout=min(self.timeout, 10.0),
        )

    # ------------------------------------------------------------- operations
    def identify(self, path: str | Path) -> list[SignatureEntry]:
        """Return the binwalk signature table for one file (never extracts)."""
        if not self.available():
            raise BinwalkUnavailable(self.missing_message())
        path = Path(path)
        if not path.is_file():
            raise FirmwareExtractionError(f"not a regular file: {path}")
        completed = self._run([self.binary, str(path.resolve())], cwd=path.parent)
        if completed.returncode != 0:
            raise FirmwareExtractionError(
                f"binwalk failed for {path}: {_stderr_excerpt(completed.stderr)}"
            )
        return parse_signature_output(completed.stdout or "")

    def extract(self, path: str | Path, outdir: str | Path) -> ExtractionResult:
        """Extract ``path`` under ``outdir``, enforcing every limit.

        A missing tool returns an error result instead of raising, so callers
        can degrade gracefully.  A failed or partial extraction is reported as
        such; it is never turned into a success.  The original file is only
        read; its hashes are attached to the result and to every kept file.
        """
        path = Path(path)
        outdir = Path(outdir)
        if not path.is_file():
            return ExtractionResult(errors=(f"not a regular file: {path}",))
        source_sha256, source_sha512 = _hash_file(path)
        file_format = _sniff(path)
        if not self.available():
            state = ToolState(
                name="binwalk",
                binary=self.binary,
                available=False,
                notes=(self.missing_message(),),
            )
            return ExtractionResult(
                errors=(self.missing_message(),),
                source_sha256=source_sha256,
                source_sha512=source_sha512,
                format=file_format,
                tools=(state,),
                tool_invocations=(
                    ToolInvocation(tool="binwalk", status="unavailable"),
                ),
            )
        state = self.tool_state()
        secure_dir(outdir)
        budget = _Budget(max_files=self.max_files, max_bytes=self.max_total_bytes)
        input_size = path.stat().st_size
        ratio_cap = max(int(input_size * self.max_compression_ratio), MIN_RATIO_OUTPUT_BYTES)
        entries: list[SignatureEntry] = []
        warnings: _Warnings = _Warnings()
        errors: list[str] = []
        invocations: list[ToolInvocation] = []
        kept_files: list[ExtractedFile] = []
        known_offsets: set[int] = set()
        depth_reached = 0
        queue: list[tuple[Path, int]] = [(path.resolve(), 0)]

        def result(truncated: bool) -> ExtractionResult:
            return ExtractionResult(
                entries=tuple(entries),
                extracted_root=_extracted_root(outdir),
                bytes_extracted=budget.bytes_used,
                files_extracted=budget.files_used,
                truncated=truncated,
                warnings=warnings.items,
                errors=tuple(errors),
                depth_reached=depth_reached,
                source_sha256=source_sha256,
                source_sha512=source_sha512,
                format=file_format,
                tools=(state,),
                tool_invocations=tuple(invocations),
                files=tuple(kept_files),
            )

        while queue:
            current, depth = queue.pop(0)
            depth_reached = max(depth_reached, depth)
            target = outdir if depth == 0 else outdir / f"depth{depth}" / _safe_stem(current)
            secure_dir(target)
            options = ("-e", "-q", "-C", str(target))
            try:
                completed = self._run([self.binary, *options, str(current)], cwd=target)
            except FirmwareExtractionError as exc:
                status = "timeout" if "timed out" in str(exc) else "failed"
                invocations.append(
                    ToolInvocation(
                        tool="binwalk", options=options, version=state.version, status=status
                    )
                )
                errors.append(str(exc))
                continue
            invocations.append(
                ToolInvocation(
                    tool="binwalk",
                    options=options,
                    version=state.version,
                    status="ok" if completed.returncode == 0 else "failed",
                    exit_code=completed.returncode,
                )
            )
            if completed.returncode != 0:
                errors.append(
                    f"binwalk exited {completed.returncode} for {current.name}: "
                    f"{_stderr_excerpt(completed.stderr)}"
                )
                continue
            parsed = parse_signature_output(completed.stdout or "")
            entries.extend(parsed)
            known_offsets.update(entry.offset for entry in parsed)
            level_files, truncated = _enforce_limits(
                target,
                outdir,
                budget,
                ratio_cap,
                self.max_compression_ratio,
                warnings,
                errors,
            )
            for extracted in level_files:
                kept_files.append(
                    ExtractedFile(
                        path=str(extracted.relative_to(outdir)),
                        size=extracted.stat().st_size,
                        sha256=_hash_file(extracted)[0],
                        depth=depth,
                        offset=_offset_for(extracted.relative_to(target), known_offsets),
                        source_sha256=source_sha256,
                    )
                )
            if truncated:
                return result(True)
            if depth + 1 < self.max_depth:
                for extracted in level_files:
                    if _looks_like_container(extracted):
                        queue.append((extracted, depth + 1))
        return result(False)

    # ------------------------------------------------------------- internals
    def _run(self, argv: list[str], *, cwd: Path) -> subprocess.CompletedProcess[str]:
        limiter = _resource_limiter(self.memory_limit_mb, self.cpu_limit_seconds)
        kwargs: dict[str, object] = {}
        if limiter is not None:
            kwargs["preexec_fn"] = limiter
        try:
            return subprocess.run(
                argv,
                cwd=str(cwd),
                capture_output=True,
                text=True,
                errors="replace",
                timeout=self.timeout,
                check=False,
                **kwargs,
            )
        except subprocess.TimeoutExpired as exc:
            raise FirmwareExtractionError(
                f"binwalk timed out after {self.timeout:g}s on {argv[-1]}"
            ) from exc
        except OSError as exc:
            raise FirmwareExtractionError(f"cannot run binwalk: {exc}") from exc

    def _enforce_limits(
        self,
        target: Path,
        root: Path,
        budget: _Budget,
        ratio_cap: int,
        warnings: _Warnings,
        errors: list[str],
    ) -> tuple[list[Path], bool]:
        """Validate one extraction level and delete anything over the caps."""
        return _enforce_limits(
            target, root, budget, ratio_cap, self.max_compression_ratio, warnings, errors
        )


# ------------------------------------------------------------------ helpers
@dataclass
class _Budget:
    max_files: int
    max_bytes: int
    files_used: int = 0
    bytes_used: int = 0

    def can_take(self, size: int) -> bool:
        return self.files_used < self.max_files and self.bytes_used + size <= self.max_bytes

    def take(self, size: int) -> None:
        self.files_used += 1
        self.bytes_used += size


class _Warnings:
    """Bounded warning collector: keeps the first N, then one summary line."""

    def __init__(self) -> None:
        self._items: list[str] = []
        self._dropped = 0

    def add(self, message: str) -> None:
        if len(self._items) < MAX_WARNINGS:
            self._items.append(message)
        else:
            self._dropped += 1

    @property
    def items(self) -> tuple[str, ...]:
        if not self._dropped:
            return tuple(self._items)
        return (*self._items, f"... {self._dropped} more warnings suppressed")


def _walk(root: Path):
    """os.walk that never follows symlinks."""
    return os.walk(root, followlinks=False)


def _remove(path: Path, warnings: _Warnings) -> None:
    try:
        path.unlink()
    except OSError as exc:
        warnings.add(f"cannot remove {path}: {exc}")


def _relative(path: Path, root: Path) -> str:
    try:
        return str(path.relative_to(root))
    except ValueError:
        return str(path)


def _stderr_excerpt(stderr: str | None, limit: int = 400) -> str:
    text = (stderr or "").strip()
    if not text:
        return "no error output"
    return text[:limit] + ("..." if len(text) > limit else "")


def _safe_stem(path: Path) -> str:
    stem = re.sub(r"[^A-Za-z0-9._-]+", "_", path.name).strip("._")
    return (stem or "extracted")[:64]


def _extracted_root(outdir: Path) -> str:
    """The ``*.extracted`` directory binwalk creates, else the output directory."""
    try:
        candidates = sorted(
            entry for entry in outdir.iterdir() if entry.is_dir() and entry.name.endswith(".extracted")
        )
    except OSError:
        candidates = []
    return str(candidates[0] if candidates else outdir)


def _looks_like_container(path: Path) -> bool:
    try:
        with open(path, "rb") as handle:
            head = handle.read(512)
    except OSError:
        return False
    from .artifacts import sniff_file_type

    kind = sniff_file_type(head).lower()
    return any(marker in kind for marker in _CONTAINER_TYPES)


def safe_extraction_member(name: str) -> str:
    """Validate an archive member name before joining it under the root."""
    return check_member_name(name)


# ------------------------------------------------------------------ shared limits
def _enforce_limits(
    target: Path,
    root: Path,
    budget: _Budget,
    ratio_cap: int,
    max_compression_ratio: float,
    warnings: _Warnings,
    errors: list[str],
) -> tuple[list[Path], bool]:
    """Validate one extraction level and delete anything over the caps."""
    kept: list[Path] = []
    truncated = False
    for directory, dirnames, filenames in _walk(target):
        for name in list(dirnames):
            candidate = Path(directory) / name
            if candidate.is_symlink():
                dirnames.remove(name)
                _remove(candidate, warnings)
        for name in sorted(filenames):
            candidate = Path(directory) / name
            if candidate.is_symlink():
                warnings.add(f"removed symlink (never followed): {_relative(candidate, root)}")
                _remove(candidate, warnings)
                continue
            try:
                stat = candidate.lstat()
            except OSError as exc:
                errors.append(f"cannot stat {candidate}: {exc}")
                continue
            if not is_within(root, candidate):
                warnings.add(f"removed path outside the extraction root: {candidate}")
                _remove(candidate, warnings)
                continue
            if not budget.can_take(stat.st_size):
                truncated = True
                _remove(candidate, warnings)
                continue
            if budget.bytes_used + stat.st_size > ratio_cap:
                truncated = True
                warnings.add(
                    "possible decompression bomb: extraction exceeded the "
                    f"{max_compression_ratio:g}x ratio cap, remaining files removed"
                )
                _remove(candidate, warnings)
                continue
            budget.take(stat.st_size)
            kept.append(candidate)
    return kept, truncated


def _resource_limiter(
    memory_limit_mb: int | None, cpu_limit_seconds: int | None
):
    """Return a ``preexec_fn`` applying POSIX rlimits, or ``None``.

    ``preexec_fn`` runs between fork and exec and must stay tiny.  On platforms
    without :mod:`resource` (Windows) no limiter is used; the wall-clock timeout
    and byte/file caps still apply.
    """
    if os.name != "posix" or not (memory_limit_mb or cpu_limit_seconds):
        return None

    def _limit() -> None:
        try:
            import resource
        except ImportError:  # pragma: no cover - POSIX always has resource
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


def _hash_file(path: Path) -> tuple[str, str]:
    sha256 = hashlib.sha256()
    sha512 = hashlib.sha512()
    with open(path, "rb") as handle:
        while chunk := handle.read(1024 * 1024):
            sha256.update(chunk)
            sha512.update(chunk)
    return sha256.hexdigest(), sha512.hexdigest()


def _sniff(path: Path) -> str:
    from .artifacts import sniff_file_type

    try:
        with open(path, "rb") as handle:
            return sniff_file_type(handle.read(4096))
    except OSError:
        return ""


_NUMERIC_COMPONENT_RE = re.compile(r"^[0-9A-Fa-f]+$")


def _offset_for(relative: Path, known: set[int]) -> int | None:
    """Best-effort original offset from binwalk's offset-named directories.

    A component that is all digits is ambiguous (decimal or hex).  It is only
    accepted when exactly one reading matches a signature offset from this run;
    when both match, the hexadecimal reading wins because binwalk names its
    extraction directories in hex.  No match means ``None`` -- never a guess.
    """
    for part in relative.parts:
        if not _NUMERIC_COMPONENT_RE.fullmatch(part):
            continue
        decimal = int(part, 10)
        hexadecimal = int(part, 16)
        decimal_match = decimal in known
        hex_match = hexadecimal in known
        if hex_match and not decimal_match:
            return hexadecimal
        if decimal_match and not hex_match:
            return decimal
        if hex_match and decimal_match:
            return hexadecimal
    return None


# ------------------------------------------------------------------ unblob
class UnblobRunner:
    """Recursive extraction fallback with unblob, under the same hard limits.

    unblob performs its own recursion; KamKatz therefore enforces the budgets
    after the run and records the tool version and options.  A missing unblob
    is an explicit optional-capability state, never a silent success.
    """

    def __init__(
        self,
        binary: str = "unblob",
        *,
        timeout: float = DEFAULT_TIMEOUT * 5,
        max_files: int = DEFAULT_MAX_FILES,
        max_total_bytes: int = DEFAULT_MAX_TOTAL_BYTES,
        max_compression_ratio: float = DEFAULT_MAX_COMPRESSION_RATIO,
        memory_limit_mb: int | None = DEFAULT_MEMORY_LIMIT_MB,
        cpu_limit_seconds: int | None = None,
    ) -> None:
        self.binary = binary
        self.timeout = timeout
        self.max_files = max_files
        self.max_total_bytes = max_total_bytes
        self.max_compression_ratio = max_compression_ratio
        self.memory_limit_mb = memory_limit_mb
        self.cpu_limit_seconds = cpu_limit_seconds

    def available(self) -> bool:
        return shutil.which(self.binary) is not None

    def missing_message(self) -> str:
        return (
            f"unblob is not installed (looked for {self.binary!r} on PATH); "
            "recursive extraction fallback is disabled"
        )

    def tool_state(self) -> ToolState:
        return probe_tool(
            UNBLOW_SPEC,
            which=shutil.which,
            run=subprocess.run,
            timeout=min(self.timeout, 10.0),
        )

    def extract(self, path: str | Path, outdir: str | Path) -> ExtractionResult:
        path = Path(path)
        outdir = Path(outdir)
        if not path.is_file():
            return ExtractionResult(errors=(f"not a regular file: {path}",))
        source_sha256, source_sha512 = _hash_file(path)
        file_format = _sniff(path)
        if not self.available():
            state = ToolState(
                name="unblob",
                binary=self.binary,
                available=False,
                notes=(self.missing_message(),),
            )
            return ExtractionResult(
                errors=(self.missing_message(),),
                source_sha256=source_sha256,
                source_sha512=source_sha512,
                format=file_format,
                tools=(state,),
                tool_invocations=(ToolInvocation(tool="unblob", status="unavailable"),),
            )
        state = self.tool_state()
        secure_dir(outdir)
        budget = _Budget(max_files=self.max_files, max_bytes=self.max_total_bytes)
        input_size = path.stat().st_size
        ratio_cap = max(int(input_size * self.max_compression_ratio), MIN_RATIO_OUTPUT_BYTES)
        warnings = _Warnings()
        errors: list[str] = []
        options = ("-e", str(outdir))
        invocation = self._invoke([self.binary, *options, str(path.resolve())], outdir, state)
        files: list[ExtractedFile] = []
        truncated = False
        if invocation.status != "ok":
            errors.append(
                f"unblob {invocation.status} for {path.name} "
                f"(exit {invocation.exit_code})"
            )
        else:
            level_files, truncated = _enforce_limits(
                outdir,
                outdir,
                budget,
                ratio_cap,
                self.max_compression_ratio,
                warnings,
                errors,
            )
            for extracted in level_files:
                files.append(
                    ExtractedFile(
                        path=str(extracted.relative_to(outdir)),
                        size=extracted.stat().st_size,
                        sha256=_hash_file(extracted)[0],
                        depth=0,
                        source_sha256=source_sha256,
                    )
                )
        return ExtractionResult(
            extracted_root=str(outdir),
            bytes_extracted=budget.bytes_used,
            files_extracted=budget.files_used,
            truncated=truncated,
            warnings=warnings.items,
            errors=tuple(errors),
            depth_reached=0,
            source_sha256=source_sha256,
            source_sha512=source_sha512,
            format=file_format,
            tools=(state,),
            tool_invocations=(invocation,),
            files=tuple(files),
        )

    def _invoke(
        self, argv: list[str], cwd: Path, state: ToolState
    ) -> ToolInvocation:
        limiter = _resource_limiter(self.memory_limit_mb, self.cpu_limit_seconds)
        kwargs: dict[str, object] = {}
        if limiter is not None:
            kwargs["preexec_fn"] = limiter
        try:
            completed = subprocess.run(
                argv,
                cwd=str(cwd),
                capture_output=True,
                text=True,
                errors="replace",
                timeout=self.timeout,
                check=False,
                **kwargs,
            )
        except subprocess.TimeoutExpired:
            return ToolInvocation(
                tool="unblob", options=tuple(argv[1:]), version=state.version, status="timeout"
            )
        except OSError:
            return ToolInvocation(
                tool="unblob", options=tuple(argv[1:]), version=state.version, status="failed"
            )
        return ToolInvocation(
            tool="unblob",
            options=tuple(argv[1:]),
            version=state.version,
            status="ok" if completed.returncode == 0 else "failed",
            exit_code=completed.returncode,
        )


def extract_with_fallback(
    path: str | Path,
    outdir: str | Path,
    *,
    binwalk: BinwalkRunner | None = None,
    unblob: UnblobRunner | None = None,
) -> ExtractionResult:
    """Extract with binwalk first and unblob as fallback when nothing was found.

    The fallback only runs when binwalk produced no files and unblob is
    actually available.  Results are never merged into a fake success: the
    returned result is one real run, with a warning explaining the fallback.
    """
    binwalk = binwalk or BinwalkRunner()
    unblob = unblob or UnblobRunner()
    outdir = Path(outdir)
    primary = binwalk.extract(path, outdir / "binwalk")
    if primary.files_extracted or not unblob.available():
        return primary
    secondary = unblob.extract(path, outdir / "unblob")
    if secondary.files_extracted:
        return replace(
            secondary,
            warnings=(
                *primary.warnings,
                "binwalk produced no files; unblob recursive fallback was used",
                *secondary.warnings,
            ),
        )
    return replace(
        primary,
        warnings=(*primary.warnings, *secondary.warnings),
        errors=(*primary.errors, *secondary.errors),
    )


# ------------------------------------------------------------------ workspace
def make_disposable_workspace(
    parent: str | Path | None = None, *, prefix: str = WORKSPACE_PREFIX
) -> Path:
    """Create a private, clearly-marked disposable extraction workspace."""
    base = Path(parent) if parent is not None else None
    if base is not None:
        secure_dir(base)
    directory = Path(tempfile.mkdtemp(prefix=prefix, dir=base))
    secure_dir(directory)
    marker = directory / WORKSPACE_MARKER
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    descriptor = os.open(marker, flags, 0o600)
    try:
        os.write(descriptor, b"disposable firmware extraction workspace\n")
    finally:
        os.close(descriptor)
    return directory


def dispose_workspace(path: str | Path) -> bool:
    """Remove a disposable workspace, refusing anything it did not create."""
    path = Path(path)
    if path.is_symlink():
        raise ValueError(f"refusing to dispose a symlink: {path}")
    if not path.exists():
        return False
    if not (path / WORKSPACE_MARKER).is_file():
        raise ValueError(f"refusing to remove a non-disposable directory: {path}")
    shutil.rmtree(path)
    return True


__all__ = [
    "DEFAULT_MAX_DEPTH",
    "DEFAULT_MAX_FILES",
    "DEFAULT_MAX_TOTAL_BYTES",
    "DEFAULT_MEMORY_LIMIT_MB",
    "DEFAULT_TIMEOUT",
    "WORKSPACE_MARKER",
    "WORKSPACE_PREFIX",
    "BinwalkRunner",
    "BinwalkUnavailable",
    "ExtractedFile",
    "ExtractionResult",
    "FirmwareExtractionError",
    "SignatureEntry",
    "ToolInvocation",
    "UnblobRunner",
    "dispose_workspace",
    "extract_with_fallback",
    "make_disposable_workspace",
    "parse_signature_output",
    "safe_extraction_member",
]
