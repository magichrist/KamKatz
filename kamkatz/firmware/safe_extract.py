"""Bounded, traversal-safe extraction of common firmware containers.

External firmware tools (binwalk, unblob) are powerful but opaque: whatever
they write is untrusted.  This module is the in-process guard for the
containers Python can read natively (gzip, bzip2, xz, tar and zip) and the
reference implementation of the safety rules the whole extraction pipeline
relies on:

* every member name is validated before it is joined to the workspace root
  (``..``, absolute, drive-qualified and UNC names are rejected);
* symlinks, hardlinks, devices and fifos are never created or followed;
* directories are created one component at a time and existing symlinks in
  the path abort the write;
* file count, total bytes, per-member bytes, decompression ratio and nesting
  depth are capped, and the extraction is marked truncated when a cap hits;
* every written member is hashed and linked back to the source image hash.

Nothing extracted is executed, imported or sourced.
"""

from __future__ import annotations

import bz2
import contextlib
import gzip
import hashlib
import lzma
import os
import stat
import tarfile
import zipfile
from dataclasses import dataclass, field
from pathlib import Path

from ._paths import PathSafetyError, check_member_name, is_within, read_head, secure_dir
from .artifacts import sniff_file_type


class ArchiveExtractionError(ValueError):
    """The input is not a container this module can extract safely."""


@dataclass(frozen=True, slots=True)
class ArchiveLimits:
    """Resource caps for one archive extraction."""

    max_files: int = 10_000
    max_total_bytes: int = 2 * 1024**3
    max_member_bytes: int = 512 * 1024**2
    max_depth: int = 3
    max_compression_ratio: float = 200.0
    #: Ratio enforcement only starts above this output size (bomb guard).
    min_ratio_output_bytes: int = 1 * 1024**2


@dataclass(frozen=True, slots=True)
class ExtractedMember:
    """One file written during extraction, with evidence of its origin."""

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
class SafeExtraction:
    """Outcome of one guarded extraction."""

    root: str
    source_sha256: str
    format: str = ""
    members: tuple[ExtractedMember, ...] = ()
    warnings: tuple[str, ...] = ()
    errors: tuple[str, ...] = ()
    truncated: bool = False
    depth_reached: int = 0
    bytes_written: int = 0

    def to_dict(self) -> dict[str, object]:
        return {
            "root": self.root,
            "source_sha256": self.source_sha256,
            "format": self.format,
            "members": [member.to_dict() for member in self.members],
            "warnings": list(self.warnings),
            "errors": list(self.errors),
            "truncated": self.truncated,
            "depth_reached": self.depth_reached,
            "bytes_written": self.bytes_written,
        }


#: Container families this module extracts natively.
_SINGLE_STREAM_SUFFIXES = (".gz", ".bz2", ".xz", ".lzma")
_NESTED_SUFFIX_SUFFIXES = (".tar", ".tar.gz", ".tgz", ".tar.bz2", ".tbz2", ".tar.xz", ".txz", ".zip")
_MAX_WARNINGS = 50
_CHUNK = 1024 * 1024


def extract_archive(
    path: str | Path,
    destination: str | Path,
    *,
    limits: ArchiveLimits | None = None,
    expected_sha256: str | None = None,
) -> SafeExtraction:
    """Extract ``path`` into ``destination`` under ``limits``.

    ``expected_sha256`` lets a caller reuse a hash it already computed (for
    example the artifact hash) instead of re-reading the image.
    """
    path = Path(path)
    limits = limits or ArchiveLimits()
    if path.is_symlink():
        raise ArchiveExtractionError(f"refusing to extract a symlink: {path}")
    if not path.is_file():
        raise ArchiveExtractionError(f"not a regular file: {path}")
    destination = Path(destination)
    if destination.is_symlink():
        raise ArchiveExtractionError(f"refusing to extract into a symlink: {destination}")
    secure_dir(destination)
    source_sha256 = expected_sha256 or _hash_file(path)
    head = read_head(path, 4096)
    file_format = sniff_file_type(head)
    state = _ExtractionState(
        root=destination,
        limits=limits,
        source_sha256=source_sha256,
        source_size=path.stat().st_size,
    )
    try:
        state.extract(path, depth=0)
    except ArchiveExtractionError as exc:
        state.errors.append(str(exc))
    return state.to_result(file_format)


# ------------------------------------------------------------------ internals
class _Budget:
    def __init__(self, limits: ArchiveLimits) -> None:
        self.limits = limits
        self.files = 0
        self.bytes = 0

    def can_take(self, size: int) -> bool:
        return (
            self.files < self.limits.max_files
            and self.bytes + size <= self.limits.max_total_bytes
        )

    def take(self, size: int) -> None:
        self.files += 1
        self.bytes += size


class _Warnings:
    def __init__(self) -> None:
        self._items: list[str] = []
        self._dropped = 0

    def add(self, message: str) -> None:
        if len(self._items) < _MAX_WARNINGS:
            self._items.append(message)
        else:
            self._dropped += 1

    @property
    def items(self) -> tuple[str, ...]:
        if not self._dropped:
            return tuple(self._items)
        return (*self._items, f"... {self._dropped} more warnings suppressed")


@dataclass
class _ExtractionState:
    root: Path
    limits: ArchiveLimits
    source_sha256: str
    source_size: int
    budget: _Budget = field(init=False)
    warnings: _Warnings = field(default_factory=_Warnings)
    errors: list[str] = field(default_factory=list)
    members: list[ExtractedMember] = field(default_factory=list)
    truncated: bool = False
    depth_reached: int = 0
    workspace_root: Path = field(init=False)

    def __post_init__(self) -> None:
        self.workspace_root = self.root
        self.budget = _Budget(self.limits)
        self._ratio_cap = max(
            int(self.source_size * self.limits.max_compression_ratio),
            self.limits.min_ratio_output_bytes,
        )

    # ------------------------------------------------------------- dispatch
    def extract(self, path: Path, *, depth: int) -> None:
        self.depth_reached = max(self.depth_reached, depth)
        head = read_head(path, 4096)
        kind = sniff_file_type(head).lower()
        if kind.startswith("gzip"):
            self._extract_stream(path, depth, opener=gzip.open)
        elif kind.startswith("bzip2"):
            self._extract_stream(path, depth, opener=bz2.open)
        elif kind.startswith("xz"):
            self._extract_stream(path, depth, opener=lzma.open)
        elif kind.startswith("zip"):
            self._extract_zip(path, depth)
        elif "tar archive" in kind:
            self._extract_tar(path, depth)
        else:
            raise ArchiveExtractionError(f"unsupported container format: {kind or 'unknown'}")

    # ------------------------------------------------------------- streams
    def _extract_stream(self, path: Path, depth: int, *, opener) -> None:
        name = path.name
        for suffix in _SINGLE_STREAM_SUFFIXES:
            if name.lower().endswith(suffix):
                name = name[: -len(suffix)]
                break
        else:
            name = f"{name}.out"
        with opener(path) as stream:
            member = self._write_member(name, stream, depth=depth)
        if member is not None:
            self._maybe_recurse(member, depth)

    # ------------------------------------------------------------- tar
    def _extract_tar(self, path: Path, depth: int) -> None:
        try:
            with tarfile.open(path, mode="r:*") as archive:
                for member in archive:
                    if member.isdir():
                        self._safe_mkdir(member.name, depth)
                        continue
                    if member.issym() or member.islnk():
                        self.warnings.add(
                            f"skipped link member (never created or followed): {member.name}"
                        )
                        continue
                    if not member.isfile():
                        self.warnings.add(f"skipped special member: {member.name}")
                        continue
                    stream = archive.extractfile(member)
                    if stream is None:
                        self.warnings.add(f"cannot read member: {member.name}")
                        continue
                    written = self._write_member(
                        member.name, stream, depth=depth, declared_size=member.size
                    )
                    if written is not None:
                        self._maybe_recurse(written, depth)
        except (tarfile.TarError, OSError) as exc:
            self.errors.append(f"tar extraction failed: {exc}")

    # ------------------------------------------------------------- zip
    def _extract_zip(self, path: Path, depth: int) -> None:
        try:
            with zipfile.ZipFile(path) as archive:
                for info in archive.infolist():
                    mode = info.external_attr >> 16
                    if stat.S_ISLNK(mode):
                        self.warnings.add(
                            f"skipped symlink member (never created or followed): {info.filename}"
                        )
                        continue
                    if info.is_dir():
                        self._safe_mkdir(info.filename, depth)
                        continue
                    with archive.open(info) as stream:
                        written = self._write_member(
                            info.filename, stream, depth=depth, declared_size=info.file_size
                        )
                    if written is not None:
                        self._maybe_recurse(written, depth)
        except (zipfile.BadZipFile, OSError) as exc:
            self.errors.append(f"zip extraction failed: {exc}")

    # ------------------------------------------------------------- writes
    def _safe_mkdir(self, name: str, depth: int) -> Path | None:
        try:
            relative = check_member_name(name)
        except PathSafetyError as exc:
            self.warnings.add(f"rejected directory member: {exc}")
            return None
        if not relative:
            return None
        try:
            return self._mkdir_components(relative)
        except PathSafetyError as exc:
            self.warnings.add(f"rejected directory member: {exc}")
            return None

    def _write_member(
        self,
        name: str,
        stream,
        *,
        depth: int,
        declared_size: int | None = None,
    ) -> ExtractedMember | None:
        try:
            relative = check_member_name(name)
        except PathSafetyError as exc:
            self.warnings.add(f"rejected archive member: {exc}")
            return None
        if not relative:
            return None
        if declared_size is not None:
            if declared_size > self.limits.max_member_bytes:
                self.truncated = True
                self.warnings.add(
                    f"member exceeds the per-file cap and was not written: {relative}"
                )
                return None
            if not self.budget.can_take(declared_size):
                self.truncated = True
                self.warnings.add(f"file/byte cap reached; member not written: {relative}")
                return None
        try:
            parent = self._mkdir_components(str(Path(relative).parent))
        except PathSafetyError as exc:
            self.warnings.add(f"rejected archive member: {exc}")
            return None
        target = parent / Path(relative).name
        if not is_within(self.root, parent):
            self.warnings.add(f"rejected archive member outside the root: {relative}")
            return None
        descriptor = self._open_new(target)
        if descriptor is None:
            self.warnings.add(f"refused to overwrite existing member: {relative}")
            return None
        digest = hashlib.sha256()
        written = 0
        try:
            while chunk := stream.read(_CHUNK):
                if written + len(chunk) > self.limits.max_member_bytes:
                    self.truncated = True
                    self.warnings.add(f"member hit the per-file cap: {relative}")
                    break
                if not self.budget.can_take(len(chunk)):
                    self.truncated = True
                    self.warnings.add(f"file/byte cap reached while writing: {relative}")
                    break
                if self.budget.bytes + written + len(chunk) > self._ratio_cap:
                    self.truncated = True
                    self.warnings.add(
                        "possible decompression bomb: ratio cap reached, member truncated: "
                        f"{relative}"
                    )
                    break
                os.write(descriptor, chunk)
                digest.update(chunk)
                written += len(chunk)
        finally:
            os.close(descriptor)
        if written == 0 and declared_size not in (0, None):
            _quiet_unlink(target)
            return None
        self.budget.take(written)
        member = ExtractedMember(
            path=str(target.relative_to(self.workspace_root)),
            size=written,
            sha256=digest.hexdigest(),
            depth=depth,
            source_sha256=self.source_sha256,
        )
        self.members.append(member)
        return member

    def _open_new(self, target: Path) -> int | None:
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        try:
            return os.open(target, flags, 0o600)
        except FileExistsError:
            return None
        except OSError:
            return None

    def _mkdir_components(self, relative: str) -> Path:
        """Create ``relative`` under the root one component at a time."""
        current = self.root
        if not relative or relative == ".":
            return current
        for part in Path(relative).parts:
            current = current / part
            if current.is_symlink():
                raise PathSafetyError(f"symlink in extraction path: {current}")
            if not current.exists():
                current.mkdir(mode=0o700)
            elif not current.is_dir():
                raise PathSafetyError(f"not a directory in extraction path: {current}")
        return current

    # ------------------------------------------------------------- nesting
    def _maybe_recurse(self, member: ExtractedMember, depth: int) -> None:
        if depth + 1 >= self.limits.max_depth:
            return
        path = self.workspace_root / member.path
        try:
            kind = sniff_file_type(read_head(path, 4096)).lower()
        except OSError:
            return
        if not _is_archive(kind):
            return
        nested_root = self.workspace_root / f"_nested{depth + 1}" / _safe_stem(Path(member.path).name)
        try:
            secure_dir(nested_root)
        except OSError as exc:
            self.warnings.add(f"cannot create nested workspace: {exc}")
            return
        original_root = self.root
        self.root = nested_root
        try:
            self.extract(path, depth=depth + 1)
        except ArchiveExtractionError as exc:
            self.warnings.add(f"nested extraction skipped: {exc}")
        finally:
            self.root = original_root

    # ------------------------------------------------------------- result
    def to_result(self, file_format: str) -> SafeExtraction:
        return SafeExtraction(
            root=str(self.workspace_root),
            source_sha256=self.source_sha256,
            format=file_format,
            members=tuple(self.members),
            warnings=self.warnings.items,
            errors=tuple(self.errors),
            truncated=self.truncated,
            depth_reached=self.depth_reached,
            bytes_written=self.budget.bytes,
        )


def _is_archive(kind: str) -> bool:
    return (
        kind.startswith(("gzip", "bzip2", "xz", "zip"))
        or "tar archive" in kind
    )


def _safe_stem(name: str) -> str:
    cleaned = "".join(char if char.isalnum() or char in "._-" else "_" for char in name)
    return (cleaned.strip("._") or "nested")[:64]


def _hash_file(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        while chunk := handle.read(_CHUNK):
            digest.update(chunk)
    return digest.hexdigest()


def _quiet_unlink(path: Path) -> None:
    with contextlib.suppress(OSError):
        path.unlink()


__all__ = [
    "ArchiveExtractionError",
    "ArchiveLimits",
    "ExtractedMember",
    "SafeExtraction",
    "extract_archive",
]
