"""Firmware artifact import: content hashes, provenance and a private store.

An imported artifact is only ever *read*: it is hashed, its container type is
sniffed from magic bytes, and best-effort vendor/model/version hints are taken
from the filename.  Nothing is extracted and nothing is executed here.

Stored copies live under a ``0700`` workspace directory with ``0600`` files,
because firmware images routinely contain credentials, private keys and other
vendor-confidential material.  The original SHA-256/SHA-512 and the operator
supplied source stay attached to every record as provenance.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from ._paths import copy_private, is_within, read_head, secure_dir, secure_write_text
from .elf_inventory import ELF_MACHINE_NAMES, ELF_MAGIC

#: Default workspace for artifacts, extractions and analyses.
DEFAULT_WORKSPACE = Path(".kamkatz-firmware")
#: Default cap for one firmware artifact (512 MiB); oversized files are rejected.
DEFAULT_MAX_ARTIFACT_SIZE = 512 * 1024 * 1024
#: Subdirectory of the workspace holding stored artifacts.
ARTIFACTS_SUBDIR = "artifacts"
#: Metadata document written next to each stored artifact.
METADATA_NAME = "artifact.json"

_HASH_CHUNK = 1024 * 1024
_ARTIFACT_ID_RE = re.compile(r"^fw-[0-9a-f]{16}$")
_SAFE_NAME_RE = re.compile(r"[^A-Za-z0-9._-]+")
_HEAD_BYTES = 4096

#: Vendor keywords recognised in filenames, longest first so ``hikvision``
#: wins over a shorter substring it contains.
_VENDOR_KEYWORDS: tuple[tuple[str, str], ...] = tuple(
    sorted(
        (
            ("hikvision", "hikvision"),
            ("dahua", "dahua"),
            ("hanwha", "hanwha"),
            ("samsung", "samsung"),
            ("reolink", "reolink"),
            ("uniview", "uniview"),
            ("xiongmai", "xiongmai"),
            ("vivotek", "vivotek"),
            ("mobotix", "mobotix"),
            ("panasonic", "panasonic"),
            ("tiandy", "tiandy"),
            ("amcrest", "amcrest"),
            ("ezviz", "ezviz"),
            ("lorex", "lorex"),
            ("swann", "swann"),
            ("annke", "annke"),
            ("bosch", "bosch"),
            ("axis", "axis"),
            ("sony", "sony"),
            ("tvt", "tvt"),
            ("openwrt", "openwrt"),
        ),
        key=lambda item: len(item[0]),
        reverse=True,
    )
)

#: Filename tokens that look model-like: at least one digit and one letter.
_MODEL_TOKEN_RE = re.compile(r"^(?=.*\d)(?=.*[A-Za-z])[A-Za-z0-9][A-Za-z0-9-]{2,31}$")
#: Tokens that are versions or architecture names, never models.
_VERSION_TOKEN_RE = re.compile(r"^[vV]\d")
_ARCH_TOKENS = frozenset(
    {"arm", "arm64", "armel", "mips", "mipsel", "mips64", "aarch64", "x86", "x86_64", "ppc", "ppc64"}
)
_MODEL_IGNORED = frozenset({"firmware", "update", "upgrade", "image", "rootfs", "ubi", "squashfs"})
_VERSION_HINT_RE = re.compile(r"(?i)(?<![A-Za-z0-9])v?(\d{1,4}\.\d{1,4}(?:\.\d{1,7}){0,2})(?![0-9])")


class FirmwareArtifactError(ValueError):
    """The firmware artifact is unusable (too large, not a regular file, ...)."""


def utc_now() -> str:
    """Current UTC time as an ISO-8601 string (seconds resolution)."""
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


@dataclass(frozen=True, slots=True)
class FirmwareArtifact:
    """Hashed metadata for one firmware image, with provenance and hints.

    ``vendor_hint``/``model_hint``/``version_hint`` are guesses from the
    filename and are labelled as hints: they never become a finding on their
    own.  ``permissions_mode`` is the octal mode of the stored copy (``""`` when
    the artifact was inspected but not stored).
    """

    artifact_id: str = ""
    source_path: str = ""
    source: str = ""
    sha256: str = ""
    sha512: str = ""
    size: int = 0
    file_type: str = ""
    architecture: str = ""
    vendor_hint: str = ""
    model_hint: str = ""
    version_hint: str = ""
    imported_at: str = ""
    permissions_mode: str = ""
    original_filename: str = ""
    operator: str = ""
    claimed_vendor: str = ""
    claimed_model: str = ""
    claimed_version: str = ""
    acquired_at: str = ""
    license_notes: str = ""
    scope_ref: str = ""
    read_only: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "artifact_id": self.artifact_id,
            "source_path": self.source_path,
            "source": self.source,
            "sha256": self.sha256,
            "sha512": self.sha512,
            "size": self.size,
            "file_type": self.file_type,
            "architecture": self.architecture,
            "vendor_hint": self.vendor_hint,
            "model_hint": self.model_hint,
            "version_hint": self.version_hint,
            "imported_at": self.imported_at,
            "permissions_mode": self.permissions_mode,
            "original_filename": self.original_filename,
            "operator": self.operator,
            "claimed_vendor": self.claimed_vendor,
            "claimed_model": self.claimed_model,
            "claimed_version": self.claimed_version,
            "acquired_at": self.acquired_at,
            "license_notes": self.license_notes,
            "scope_ref": self.scope_ref,
            "read_only": self.read_only,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> FirmwareArtifact:
        if not isinstance(data, dict):
            raise TypeError("firmware artifact metadata must be a mapping")
        known = {field for field in cls.__dataclass_fields__}
        return cls(**{key: data[key] for key in known if key in data})


# ------------------------------------------------------------------ inspection
def inspect_artifact(
    path: str | Path,
    source: str | None = None,
    *,
    max_size_bytes: int = DEFAULT_MAX_ARTIFACT_SIZE,
    operator: str = "",
    claimed_vendor: str = "",
    claimed_model: str = "",
    claimed_version: str = "",
    acquired_at: str = "",
    license_notes: str = "",
    scope_ref: str = "",
) -> FirmwareArtifact:
    """Hash and describe one firmware file without storing or extracting it.

    Provenance supplied by the operator (``operator``, claimed identity,
    acquisition time, licence notes, engagement reference) is carried on the
    record verbatim.  The input file is only ever read.
    """
    path = Path(path)
    _reject_escaping_symlink(path)
    if not path.exists():
        raise FileNotFoundError(f"firmware artifact not found: {path}")
    if not path.is_file():
        raise FirmwareArtifactError(f"not a regular file: {path}")
    size = path.stat().st_size
    if size > max_size_bytes:
        raise FirmwareArtifactError(
            f"firmware artifact is {size} bytes, above the {max_size_bytes}-byte limit "
            "(raise it explicitly if the file is trusted enough to hash)"
        )
    sha256, sha512 = _hash_file(path)
    head = read_head(path, _HEAD_BYTES)
    return FirmwareArtifact(
        artifact_id=artifact_id_for(sha256),
        source_path=str(path),
        source=source or "",
        sha256=sha256,
        sha512=sha512,
        size=size,
        file_type=sniff_file_type(head),
        architecture=_elf_architecture(head),
        vendor_hint=vendor_hint(path.name),
        model_hint=model_hint(path.name),
        version_hint=version_hint(path.name),
        imported_at=utc_now(),
        original_filename=path.name,
        operator=operator,
        claimed_vendor=claimed_vendor,
        claimed_model=claimed_model,
        claimed_version=claimed_version,
        acquired_at=acquired_at,
        license_notes=license_notes,
        scope_ref=scope_ref,
        read_only=True,
    )


def artifact_id_for(sha256: str) -> str:
    """Stable artifact id derived from the content hash."""
    return f"fw-{sha256[:16]}"


# ------------------------------------------------------------------ storage
def import_artifact(
    path: str | Path,
    source: str | None = None,
    *,
    store_dir: str | Path = DEFAULT_WORKSPACE,
    max_size_bytes: int = DEFAULT_MAX_ARTIFACT_SIZE,
    operator: str = "",
    claimed_vendor: str = "",
    claimed_model: str = "",
    claimed_version: str = "",
    acquired_at: str = "",
    license_notes: str = "",
    scope_ref: str = "",
) -> FirmwareArtifact:
    """Inspect ``path`` and keep a private, read-only copy plus metadata.

    The copy is written ``0400`` inside a ``0700`` directory so the retained
    original (and its hash) cannot be altered afterwards.  No extraction or
    execution happens, and re-importing the same content is idempotent.
    """
    path = Path(path)
    artifact = inspect_artifact(
        path,
        source=source,
        max_size_bytes=max_size_bytes,
        operator=operator,
        claimed_vendor=claimed_vendor,
        claimed_model=claimed_model,
        claimed_version=claimed_version,
        acquired_at=acquired_at,
        license_notes=license_notes,
        scope_ref=scope_ref,
    )
    artifact_dir = secure_dir(Path(store_dir) / ARTIFACTS_SUBDIR / artifact.artifact_id)
    stored_name = _safe_filename(path.name)
    _store_read_only(path, artifact_dir / stored_name, sha256=artifact.sha256)
    artifact = replace(artifact, permissions_mode="0400", read_only=True)
    secure_write_text(
        artifact_dir / METADATA_NAME,
        json.dumps(artifact.to_dict(), indent=2) + "\n",
    )
    return artifact


def load_artifact(store_dir: str | Path, artifact_id: str) -> FirmwareArtifact | None:
    """Load one stored artifact record, or ``None`` when it is absent/corrupt."""
    component = check_store_component(artifact_id)
    path = Path(store_dir) / ARTIFACTS_SUBDIR / component / METADATA_NAME
    if not path.is_file():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return FirmwareArtifact.from_dict(data)
    except (OSError, ValueError, TypeError):
        return None


def list_artifacts(store_dir: str | Path = DEFAULT_WORKSPACE) -> list[FirmwareArtifact]:
    """List stored artifact records, sorted by artifact id; corrupt ones are skipped."""
    root = Path(store_dir) / ARTIFACTS_SUBDIR
    if not root.is_dir():
        return []
    artifacts: list[FirmwareArtifact] = []
    for directory in sorted(root.iterdir()):
        if not directory.is_dir() or directory.is_symlink():
            continue
        metadata = directory / METADATA_NAME
        if not metadata.is_file():
            continue
        try:
            artifacts.append(FirmwareArtifact.from_dict(json.loads(metadata.read_text(encoding="utf-8"))))
        except (OSError, ValueError, TypeError):
            continue
    return artifacts


def check_store_component(value: str) -> str:
    """Validate one id used as a path component (artifact id, analysis id).

    Rejects separators and ``..`` so a caller-supplied id can never address a
    path outside the store.
    """
    if not value or value in (".", "..") or re.fullmatch(r"[A-Za-z0-9_.-]+", value) is None:
        raise ValueError(f"invalid store id: {value!r}")
    return value


# ------------------------------------------------------------------ detection
def sniff_file_type(data: bytes) -> str:
    """Best-effort container type from magic bytes (never from the extension)."""
    if data.startswith(ELF_MAGIC):
        return "ELF binary"
    if data.startswith(b"\x1f\x8b"):
        return "gzip compressed data"
    if data.startswith(b"PK\x03\x04") or data.startswith(b"PK\x05\x06"):
        return "Zip archive"
    if data.startswith(b"BZh"):
        return "bzip2 compressed data"
    if data.startswith(b"\xfd7zXZ\x00"):
        return "XZ compressed data"
    if data.startswith(b"\x28\xb5\x2f\xfd"):
        return "Zstandard compressed data"
    if data.startswith(b"\x04\x22\x4d\x18"):
        return "LZ4 compressed data"
    if data.startswith(b"\x89LZO"):
        return "LZO compressed data"
    if data.startswith(b"hsqs"):
        return "SquashFS filesystem"
    if data.startswith(b"\x45\x3d\xcd\x28"):
        return "CramFS filesystem"
    if data.startswith(b"UBI#"):
        return "UBI image"
    if data.startswith(b"\x27\x05\x19\x56"):
        return "U-Boot uImage"
    if data.startswith((b"070701", b"070702")):
        return "ASCII cpio archive"
    if data.startswith(b"-rom1fs-"):
        return "ROMFS filesystem"
    if data.startswith(b"\x19\x85"):
        return "JFFS2 filesystem"
    if data.startswith(b"7z\xbc\xaf\x27\x1c"):
        return "7-Zip archive"
    if data.startswith(b"MZ"):
        return "DOS/PE executable"
    if data.startswith(b"%PDF"):
        return "PDF document"
    if data.startswith(b"\x89PNG"):
        return "PNG image"
    if data.startswith(b"\xff\xd8\xff"):
        return "JPEG image"
    if len(data) > 262 and data[257:262] == b"ustar":
        return "POSIX tar archive"
    if len(data) > 1082 and data[1080:1082] == b"\x53\xef":
        return "ext2/3/4 filesystem"
    if data and all(byte in (9, 10, 13) or 32 <= byte < 127 for byte in data[:512]):
        return "text"
    return "data"


def vendor_hint(name: str) -> str:
    """Recognise a known vendor keyword in a filename (hint only)."""
    lowered = name.lower()
    for keyword, vendor in _VENDOR_KEYWORDS:
        if keyword in lowered:
            return vendor
    return ""


def model_hint(name: str) -> str:
    """Pick the first model-looking token out of a filename (hint only)."""
    stem = Path(name).name
    for suffix in (".bin", ".img", ".tar", ".gz", ".zip", ".upg", ".pkg"):
        if stem.lower().endswith(suffix):
            stem = stem[: -len(suffix)]
    for token in re.split(r"[ _]+", stem):
        token = token.strip("-.")
        if not token or len(token) < 4:
            continue
        if _VERSION_TOKEN_RE.match(token) or token.lower() in _ARCH_TOKENS:
            continue
        if token.lower() in _MODEL_IGNORED:
            continue
        if _MODEL_TOKEN_RE.match(token):
            return token
    return ""


def version_hint(name: str) -> str:
    """First version-looking token in a filename (hint only)."""
    match = _VERSION_HINT_RE.search(Path(name).name)
    return match.group(1) if match else ""


# ------------------------------------------------------------------ internals
def _hash_file(path: Path) -> tuple[str, str]:
    sha256 = hashlib.sha256()
    sha512 = hashlib.sha512()
    with open(path, "rb") as handle:
        while chunk := handle.read(_HASH_CHUNK):
            sha256.update(chunk)
            sha512.update(chunk)
    return sha256.hexdigest(), sha512.hexdigest()


def _store_read_only(source: Path, destination: Path, *, sha256: str) -> Path:
    """Copy ``source`` to ``destination`` once and leave it ``0400``.

    Re-imports of identical content reuse the existing copy instead of
    rewriting it, so the retained read-only original is never modified.
    """
    destination = Path(destination)
    secure_dir(destination.parent)
    if destination.is_symlink():
        destination.unlink()
    elif destination.exists():
        if not destination.is_file():
            raise FirmwareArtifactError(f"stored artifact path is not a file: {destination}")
        if _hash_file(destination)[0] == sha256:
            _make_read_only(destination)
            return destination
        os.chmod(destination, 0o600)
    copy_private(source.resolve(), destination)
    _make_read_only(destination)
    return destination


def _make_read_only(path: Path) -> None:
    if os.name == "posix":
        os.chmod(path, 0o400)


def _elf_architecture(head: bytes) -> str:
    if len(head) < 20 or not head.startswith(ELF_MAGIC):
        return ""
    order = "little" if head[5] == 1 else "big"
    machine = int.from_bytes(head[18:20], order)
    return ELF_MACHINE_NAMES.get(machine, f"machine-{machine}")


def _reject_escaping_symlink(path: Path) -> None:
    """Refuse a symlink whose target leaves the directory that holds the link."""
    if not path.is_symlink():
        return
    if not is_within(path.parent, path):
        raise FirmwareArtifactError(
            f"symlink escapes its directory: {path} -> {os.readlink(path)}"
        )


def _safe_filename(name: str) -> str:
    cleaned = _SAFE_NAME_RE.sub("_", name).strip("._")
    return (cleaned or "artifact.bin")[:128]


__all__ = [
    "ARTIFACTS_SUBDIR",
    "DEFAULT_MAX_ARTIFACT_SIZE",
    "DEFAULT_WORKSPACE",
    "FirmwareArtifact",
    "FirmwareArtifactError",
    "artifact_id_for",
    "check_store_component",
    "import_artifact",
    "inspect_artifact",
    "list_artifacts",
    "load_artifact",
    "model_hint",
    "sniff_file_type",
    "utc_now",
    "vendor_hint",
    "version_hint",
]
