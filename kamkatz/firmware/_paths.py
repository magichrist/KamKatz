"""Filesystem-safety helpers shared by the firmware workspace.

Firmware images and the archives inside them are untrusted input: every path
that comes out of one is hostile until it proves it stays inside the workspace
root.  Symlinks are never followed, and directory walks are bounded by file,
byte and depth limits so a crafted image cannot exhaust the host.

Nothing here executes anything; these are read-only checks plus the private
directory/file creation used to store sensitive firmware material.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path


class PathSafetyError(ValueError):
    """A path derived from untrusted firmware content tried to escape its root."""


def is_within(root: Path, path: Path) -> bool:
    """True when ``path`` resolves to ``root`` or something below it.

    Resolution is intentional: a symlink inside the root that points outside
    must answer ``False``.  Unresolvable paths (dangling links, loops) are not
    trusted and answer ``False``.
    """
    try:
        root_resolved = Path(root).resolve(strict=True)
        path_resolved = Path(path).resolve(strict=True)
    except (OSError, RuntimeError):
        return False
    return path_resolved == root_resolved or root_resolved in path_resolved.parents


def check_member_name(name: str) -> str:
    """Validate one archive member name and return it normalized.

    Absolute names (POSIX, Windows drive-qualified, UNC) and any ``..``
    component raise :class:`PathSafetyError`.  Empty/``.`` components are
    dropped so the result can be joined safely under an extraction root.
    """
    cleaned = name.replace("\\", "/")
    if cleaned.startswith("/"):
        raise PathSafetyError(f"absolute path in archive member: {name!r}")
    if len(cleaned) >= 2 and cleaned[1] == ":" and cleaned[0].isalpha():
        raise PathSafetyError(f"drive-qualified path in archive member: {name!r}")
    parts = [part for part in cleaned.split("/") if part not in ("", ".")]
    if any(part == ".." for part in parts):
        raise PathSafetyError(f"path traversal in archive member: {name!r}")
    return "/".join(parts)


def secure_dir(path: Path) -> Path:
    """Create ``path`` (and parents) as a ``0700`` directory and enforce the mode.

    Only directories this call creates are chmodded; existing ancestors (for
    example the operator's home directory) are never touched.
    """
    path = Path(path)
    missing: list[Path] = []
    current = path
    while not current.exists():
        missing.append(current)
        if current.parent == current:
            break
        current = current.parent
    for directory in reversed(missing):
        directory.mkdir(mode=0o700)
        if os.name == "posix":
            os.chmod(directory, 0o700)
    if os.name == "posix" and path.is_dir():
        os.chmod(path, 0o700)
    return path


def secure_write_text(path: Path, text: str) -> Path:
    """Write ``text`` to a ``0600`` file without following a symlink at ``path``."""
    path = Path(path)
    secure_dir(path.parent)
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    descriptor = os.open(path, flags, 0o600)
    try:
        _write_all(descriptor, text.encode("utf-8"))
    finally:
        os.close(descriptor)
    if os.name == "posix":
        os.chmod(path, 0o600)
    return path


def copy_private(source: Path, destination: Path) -> Path:
    """Copy ``source`` to ``destination`` with ``0600`` permissions.

    The destination is created with ``O_NOFOLLOW`` so an existing symlink is
    never written through, and the parent directory is forced to ``0700``.
    """
    destination = Path(destination)
    secure_dir(destination.parent)
    read_flags = os.O_RDONLY
    write_flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
    if hasattr(os, "O_NOFOLLOW"):
        write_flags |= os.O_NOFOLLOW
    source_fd = os.open(source, read_flags)
    try:
        destination_fd = os.open(destination, write_flags, 0o600)
        try:
            while chunk := os.read(source_fd, 1024 * 1024):
                _write_all(destination_fd, chunk)
        finally:
            os.close(destination_fd)
    finally:
        os.close(source_fd)
    if os.name == "posix":
        os.chmod(destination, 0o600)
    return destination


def read_head(path: Path, limit: int = 4096) -> bytes:
    """Read at most ``limit`` bytes from the start of ``path``."""
    with open(path, "rb") as handle:
        return handle.read(limit)


def _write_all(descriptor: int, data: bytes) -> None:
    view = memoryview(data)
    while view:
        written = os.write(descriptor, view)
        view = view[written:]


@dataclass(frozen=True, slots=True)
class WalkResult:
    """Outcome of a bounded, symlink-free walk."""

    files: tuple[Path, ...]
    total_bytes: int
    truncated: bool
    skipped: tuple[str, ...]


def walk_files(
    root: Path,
    *,
    max_files: int = 100_000,
    max_bytes: int = 4 * 1024**3,
    max_depth: int = 64,
) -> WalkResult:
    """Walk ``root`` without following symlinks, bounded by file/byte/depth caps.

    Symlinks and special files (sockets, fifos, devices) are skipped and listed
    in ``skipped`` by relative path; they are never opened.  When a cap is hit
    the walk stops and ``truncated`` is ``True``.
    """
    root = Path(root)
    files: list[Path] = []
    skipped: list[str] = []
    total = 0
    if not root.is_dir():
        return WalkResult((), 0, False, ())
    stack: list[tuple[Path, int]] = [(root, 0)]
    while stack:
        directory, depth = stack.pop()
        if depth > max_depth:
            return WalkResult(tuple(files), total, True, tuple(skipped))
        try:
            with os.scandir(directory) as iterator:
                entries = sorted(iterator, key=lambda entry: entry.name)
        except OSError:
            skipped.append(str(directory))
            continue
        for entry in entries:
            path = Path(entry.path)
            try:
                relative = str(path.relative_to(root))
            except ValueError:  # pragma: no cover - entries always live under root
                relative = entry.name
            if entry.is_symlink():
                skipped.append(relative)
                continue
            try:
                if entry.is_dir(follow_symlinks=False):
                    stack.append((path, depth + 1))
                    continue
                if not entry.is_file(follow_symlinks=False):
                    skipped.append(relative)
                    continue
                size = entry.stat(follow_symlinks=False).st_size
            except OSError:
                skipped.append(relative)
                continue
            if len(files) >= max_files or total + size > max_bytes:
                return WalkResult(tuple(files), total, True, tuple(skipped))
            files.append(path)
            total += size
    return WalkResult(tuple(files), total, False, tuple(skipped))
