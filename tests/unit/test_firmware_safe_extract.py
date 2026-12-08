"""Safe archive extraction: formats, lineage, hostile paths and budgets."""

from __future__ import annotations

import bz2
import gzip
import hashlib
import io
import lzma
import stat
import tarfile
import zipfile
from pathlib import Path

import pytest

from kamkatz.firmware.safe_extract import (
    ArchiveExtractionError,
    ArchiveLimits,
    extract_archive,
)


# ------------------------------------------------------------------ fixtures
def _tar(
    path: Path,
    files: dict[str, bytes],
    *,
    symlinks: dict[str, str] | None = None,
) -> Path:
    with tarfile.open(path, "w") as archive:
        for name, data in files.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            archive.addfile(info, io.BytesIO(data))
        for name, target in (symlinks or {}).items():
            info = tarfile.TarInfo(name)
            info.type = tarfile.SYMTYPE
            info.linkname = target
            archive.addfile(info)
    return path


def _zip(
    path: Path,
    files: dict[str, bytes],
    *,
    symlinks: dict[str, str] | None = None,
) -> Path:
    with zipfile.ZipFile(path, "w") as archive:
        for name, data in files.items():
            archive.writestr(name, data)
        for name, target in (symlinks or {}).items():
            info = zipfile.ZipInfo(name)
            info.external_attr = (stat.S_IFLNK | 0o777) << 16
            archive.writestr(info, target)
    return path


def _sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


# ------------------------------------------------------------------ formats
@pytest.mark.parametrize("kind", ["gzip", "bzip2", "xz", "tar", "zip", "tar.gz"])
def test_supported_formats_extract(kind: str, tmp_path: Path) -> None:
    payload = b"rootfs-marker\n" * 4
    source = tmp_path / f"image-{kind.replace('.', '_')}.bin"
    if kind == "gzip":
        source.write_bytes(gzip.compress(payload))
    elif kind == "bzip2":
        source.write_bytes(bz2.compress(payload))
    elif kind == "xz":
        source.write_bytes(lzma.compress(payload))
    elif kind == "tar":
        _tar(source, {"etc/passwd": payload})
    elif kind == "zip":
        _zip(source, {"etc/passwd": payload})
    else:
        inner = _tar(tmp_path / "inner.tar", {"etc/passwd": payload})
        source.write_bytes(gzip.compress(inner.read_bytes()))
    result = extract_archive(source, tmp_path / "out", limits=ArchiveLimits(max_depth=3))
    assert result.errors == ()
    assert result.format
    assert result.members
    assert result.source_sha256 == _sha(source)


def test_every_member_links_to_the_source_hash(tmp_path: Path) -> None:
    source = _tar(tmp_path / "image.tar", {"a.txt": b"a", "sub/b.txt": b"b"})
    result = extract_archive(source, tmp_path / "out")
    assert {member.source_sha256 for member in result.members} == {result.source_sha256}
    assert result.source_sha256 == _sha(source)
    for member in result.members:
        extracted = tmp_path / "out" / member.path
        assert hashlib.sha256(extracted.read_bytes()).hexdigest() == member.sha256


def test_unsupported_format_is_an_error_not_a_guess(tmp_path: Path) -> None:
    source = tmp_path / "plain.bin"
    source.write_bytes(b"\x00\x01\x02\x03not-an-archive")
    result = extract_archive(source, tmp_path / "out")
    assert result.members == ()
    assert any("unsupported container format" in error for error in result.errors)


def test_symlink_destination_is_refused(tmp_path: Path) -> None:
    source = _tar(tmp_path / "image.tar", {"a.txt": b"a"})
    outside = tmp_path / "outside"
    outside.mkdir()
    link = tmp_path / "out-link"
    link.symlink_to(outside)
    with pytest.raises(ArchiveExtractionError, match="symlink"):
        extract_archive(source, link)


# ------------------------------------------------------------------ hostile paths
@pytest.mark.parametrize("member", ["../escape.txt", "/absolute.txt", "a/../../b.txt", "..\\..\\win.txt"])
def test_tar_rejects_traversal_and_absolute_members(member: str, tmp_path: Path) -> None:
    source = _tar(tmp_path / "evil.tar", {member: b"owned"})
    result = extract_archive(source, tmp_path / "out")
    assert result.members == ()
    assert any("rejected archive member" in warning for warning in result.warnings)
    assert not (tmp_path / "escape.txt").exists()
    assert not (tmp_path / "absolute.txt").exists()


@pytest.mark.parametrize("member", ["../escape.txt", "/absolute.txt", "a/../../b.txt"])
def test_zip_rejects_traversal_and_absolute_members(member: str, tmp_path: Path) -> None:
    source = _zip(tmp_path / "evil.zip", {member: b"owned"})
    result = extract_archive(source, tmp_path / "out")
    assert result.members == ()
    assert any("rejected archive member" in warning for warning in result.warnings)
    assert not (tmp_path / "escape.txt").exists()


def test_tar_symlink_member_is_never_created(tmp_path: Path) -> None:
    outside = tmp_path / "secret.txt"
    outside.write_text("secret", encoding="utf-8")
    source = _tar(tmp_path / "links.tar", {"ok.txt": b"ok"}, symlinks={"link": str(outside)})
    result = extract_archive(source, tmp_path / "out")
    assert not (tmp_path / "out" / "link").exists()
    assert any("link member" in warning for warning in result.warnings)
    assert outside.read_text(encoding="utf-8") == "secret"


def test_zip_symlink_member_is_never_created(tmp_path: Path) -> None:
    source = _zip(tmp_path / "links.zip", {"ok.txt": b"ok"}, symlinks={"link": "/etc/passwd"})
    result = extract_archive(source, tmp_path / "out")
    assert not (tmp_path / "out" / "link").exists()
    assert any("symlink member" in warning for warning in result.warnings)


def test_preexisting_symlink_in_destination_blocks_write(tmp_path: Path) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    destination = tmp_path / "out"
    destination.mkdir()
    (destination / "sub").symlink_to(outside)
    source = _tar(tmp_path / "image.tar", {"sub/evil.txt": b"owned"})
    result = extract_archive(source, destination)
    assert not (outside / "evil.txt").exists()
    assert any("symlink in extraction path" in warning for warning in result.warnings)


# ------------------------------------------------------------------ recursion
def _nested_tar(tmp_path: Path, depth: int) -> Path:
    payload = tmp_path / "payload.txt"
    payload.write_bytes(b"deep")
    current = _tar(tmp_path / "level0.tar", {"payload.txt": b"deep"})
    for level in range(1, depth):
        current = _tar(tmp_path / f"level{level}.tar", {f"level{level - 1}.tar": current.read_bytes()})
    return current


@pytest.mark.parametrize("max_depth,expected_depth", [(1, 0), (2, 1), (3, 2)])
def test_nested_archive_recursion_is_depth_limited(
    max_depth: int, expected_depth: int, tmp_path: Path
) -> None:
    source = _nested_tar(tmp_path, depth=3)
    result = extract_archive(
        source, tmp_path / "out", limits=ArchiveLimits(max_depth=max_depth)
    )
    assert result.depth_reached == expected_depth
    # The top-level member is always extracted; deeper payloads only when allowed.
    names = {member.path for member in result.members}
    assert any(name.endswith("level1.tar") for name in names)
    assert any("payload.txt" in name for name in names) is (max_depth >= 3)


# ------------------------------------------------------------------ budgets
def test_file_count_cap_truncates(tmp_path: Path) -> None:
    source = _tar(tmp_path / "many.tar", {f"f{index}.txt": b"x" for index in range(10)})
    result = extract_archive(
        source, tmp_path / "out", limits=ArchiveLimits(max_files=3)
    )
    assert result.truncated is True
    assert len(result.members) <= 3
    assert len([p for p in (tmp_path / "out").iterdir() if p.is_file()]) <= 3


def test_member_byte_cap_skips_oversized_member(tmp_path: Path) -> None:
    source = _tar(tmp_path / "big.tar", {"big.bin": b"z" * 100, "small.bin": b"ok"})
    result = extract_archive(
        source, tmp_path / "out", limits=ArchiveLimits(max_member_bytes=10)
    )
    assert result.truncated is True
    assert not (tmp_path / "out" / "big.bin").exists()
    assert (tmp_path / "out" / "small.bin").exists()


def test_total_byte_cap_truncates(tmp_path: Path) -> None:
    source = _tar(tmp_path / "two.tar", {"a.bin": b"a" * 60, "b.bin": b"b" * 60})
    result = extract_archive(
        source, tmp_path / "out", limits=ArchiveLimits(max_total_bytes=100)
    )
    assert result.truncated is True
    assert result.bytes_written <= 100


def test_compression_ratio_cap_truncates(tmp_path: Path) -> None:
    source = tmp_path / "bomb.gz"
    source.write_bytes(gzip.compress(b"\x00" * 200_000))
    result = extract_archive(
        source,
        tmp_path / "out",
        limits=ArchiveLimits(
            max_compression_ratio=1.0, min_ratio_output_bytes=0, max_total_bytes=10**9
        ),
    )
    assert result.truncated is True
    assert any("decompression bomb" in warning for warning in result.warnings)


def test_expected_sha256_avoids_rehashing_and_is_used(tmp_path: Path) -> None:
    source = _tar(tmp_path / "image.tar", {"a.txt": b"a"})
    expected = "f" * 64
    result = extract_archive(source, tmp_path / "out", expected_sha256=expected)
    assert result.source_sha256 == expected
    assert all(member.source_sha256 == expected for member in result.members)
