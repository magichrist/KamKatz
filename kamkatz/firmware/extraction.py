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

import os
import re
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path

from ._paths import check_member_name, is_within, secure_dir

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
#: Ratio enforcement only kicks in above this output size, so tiny inputs with
#: a naturally high ratio are not flagged as bombs.
MIN_RATIO_OUTPUT_BYTES = 1024 * 1024
#: Cap on retained warning strings so a hostile image cannot balloon the report.
MAX_WARNINGS = 50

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
class ExtractionResult:
    """Outcome of one extraction run.

    ``truncated`` means a limit stopped the extraction early: the result is
    incomplete and must never be presented as a full extraction.
    """

    entries: tuple[SignatureEntry, ...] = ()
    extracted_root: str = ""
    bytes_extracted: int = 0
    files_extracted: int = 0
    truncated: bool = False
    warnings: tuple[str, ...] = ()
    errors: tuple[str, ...] = ()
    depth_reached: int = 0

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
    ) -> None:
        self.binary = binary
        self.timeout = timeout
        self.max_depth = max(1, max_depth)
        self.max_files = max_files
        self.max_total_bytes = max_total_bytes
        self.max_compression_ratio = max_compression_ratio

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
        such; it is never turned into a success.
        """
        path = Path(path)
        outdir = Path(outdir)
        if not self.available():
            return ExtractionResult(errors=(self.missing_message(),))
        if not path.is_file():
            return ExtractionResult(errors=(f"not a regular file: {path}",))
        secure_dir(outdir)
        budget = _Budget(max_files=self.max_files, max_bytes=self.max_total_bytes)
        input_size = path.stat().st_size
        ratio_cap = max(int(input_size * self.max_compression_ratio), MIN_RATIO_OUTPUT_BYTES)
        entries: list[SignatureEntry] = []
        warnings: _Warnings = _Warnings()
        errors: list[str] = []
        kept: list[Path] = []
        depth_reached = 0
        queue: list[tuple[Path, int]] = [(path.resolve(), 0)]
        while queue:
            current, depth = queue.pop(0)
            depth_reached = max(depth_reached, depth)
            target = outdir if depth == 0 else outdir / f"depth{depth}" / _safe_stem(current)
            secure_dir(target)
            try:
                completed = self._run(
                    [self.binary, "-e", "-q", "-C", str(target), str(current)], cwd=target
                )
            except FirmwareExtractionError as exc:
                errors.append(str(exc))
                continue
            if completed.returncode != 0:
                errors.append(
                    f"binwalk exited {completed.returncode} for {current.name}: "
                    f"{_stderr_excerpt(completed.stderr)}"
                )
                continue
            entries.extend(parse_signature_output(completed.stdout or ""))
            level_files, truncated = self._enforce_limits(
                target, outdir, budget, ratio_cap, warnings, errors
            )
            kept.extend(level_files)
            if truncated:
                return ExtractionResult(
                    entries=tuple(entries),
                    extracted_root=_extracted_root(outdir),
                    bytes_extracted=budget.bytes_used,
                    files_extracted=budget.files_used,
                    truncated=True,
                    warnings=warnings.items,
                    errors=tuple(errors),
                    depth_reached=depth_reached,
                )
            if depth + 1 < self.max_depth:
                for extracted in level_files:
                    if _looks_like_container(extracted):
                        queue.append((extracted, depth + 1))
        return ExtractionResult(
            entries=tuple(entries),
            extracted_root=_extracted_root(outdir),
            bytes_extracted=budget.bytes_used,
            files_extracted=budget.files_used,
            truncated=False,
            warnings=warnings.items,
            errors=tuple(errors),
            depth_reached=depth_reached,
        )

    # ------------------------------------------------------------- internals
    def _run(self, argv: list[str], *, cwd: Path) -> subprocess.CompletedProcess[str]:
        try:
            return subprocess.run(
                argv,
                cwd=str(cwd),
                capture_output=True,
                text=True,
                errors="replace",
                timeout=self.timeout,
                check=False,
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
                        f"{self.max_compression_ratio:g}x ratio cap, remaining files removed"
                    )
                    _remove(candidate, warnings)
                    continue
                budget.take(stat.st_size)
                kept.append(candidate)
        return kept, truncated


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


__all__ = [
    "DEFAULT_MAX_DEPTH",
    "DEFAULT_MAX_FILES",
    "DEFAULT_MAX_TOTAL_BYTES",
    "DEFAULT_TIMEOUT",
    "BinwalkRunner",
    "BinwalkUnavailable",
    "ExtractionResult",
    "FirmwareExtractionError",
    "SignatureEntry",
    "parse_signature_output",
    "safe_extraction_member",
]
