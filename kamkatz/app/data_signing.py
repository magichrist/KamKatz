"""Symmetric integrity signatures for offline data packs.

A signature here is HMAC-SHA256 over a canonical description of the pack: the
manifest hash plus the hash of every data file.  That proves *integrity* - the
pack was produced by someone holding the shared key and has not changed since -
and nothing more.  It is deliberately **not** vendor PKI and makes no claim
about who the publisher is; a shared secret can be held by anyone it is given
to.

Only the standard library is used (``hashlib``, ``hmac``, ``json``, ``os``) and
nothing here touches the network.  The signature is stored inside the pack as
``signature.json``; that file is excluded from the signed file list so a pack
can be signed again without changing its own payload.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from ..storage.io import write_private_json

__all__ = [
    "DEFAULT_HMAC_ENV",
    "MANIFEST_NAME",
    "SIGNATURE_DOMAIN",
    "SIGNATURE_NAME",
    "SIGNATURE_SCHEMA_VERSION",
    "SUPPORTED_SIGNATURE_SCHEMA_VERSIONS",
    "DataPackSignatureError",
    "PackSignature",
    "load_hmac_key",
    "read_signature",
    "sign_pack",
    "verify_pack",
]

#: Version of the signature document written by this module.
SIGNATURE_SCHEMA_VERSION = 1
#: Signature schema versions this build accepts.
SUPPORTED_SIGNATURE_SCHEMA_VERSIONS: frozenset[int] = frozenset({SIGNATURE_SCHEMA_VERSION})

#: Manifest file every data pack contains (kept in sync with data_packs).
MANIFEST_NAME = "manifest.yaml"
#: Signature file written into a signed pack (excluded from the signed payload).
SIGNATURE_NAME = "signature.json"
#: Domain separator so this HMAC can never be confused with another use of the key.
SIGNATURE_DOMAIN = "kamkatz-data-pack-signature-v1"
#: Environment variable read by the CLI when no key file is given.
DEFAULT_HMAC_ENV = "KAMKATZ_DATA_HMAC_KEY"

_HEX_DIGITS = frozenset("0123456789abcdef")


class DataPackSignatureError(ValueError):
    """A data pack signature is missing, malformed or cannot be computed."""


def _utc_now() -> str:
    return datetime.now(tz=timezone.utc).isoformat(timespec="seconds")


def _is_hex_digest(value: str) -> bool:
    return len(value) == 64 and all(char in _HEX_DIGITS for char in value)


def _key_bytes(hmac_key: str | bytes) -> bytes:
    key = hmac_key if isinstance(hmac_key, bytes) else str(hmac_key or "").encode("utf-8")
    if not key:
        raise DataPackSignatureError("the HMAC key must not be empty")
    return key


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _manifest_identity(text: str) -> tuple[str, str]:
    """Read ``pack_id`` and ``version`` from a flat manifest without PyYAML.

    Signing is stdlib-only, so this deliberately understands only the flat
    ``key: scalar`` shape the data pack manifest uses.
    """
    values: dict[str, str] = {}
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or ":" not in stripped:
            continue
        key, _, raw = stripped.partition(":")
        key = key.strip()
        if key in ("pack_id", "version") and key not in values:
            values[key] = raw.strip().strip("'\"")
    missing = [key for key in ("pack_id", "version") if not values.get(key)]
    if missing:
        raise DataPackSignatureError(f"manifest is missing {', '.join(missing)}")
    return values["pack_id"], values["version"]


def _pack_payload(root: Path) -> tuple[str, str, str, bytes]:
    """Return ``(pack_id, version, manifest_sha256, canonical_payload)``."""
    root = Path(root)
    manifest_path = root / MANIFEST_NAME
    if manifest_path.is_symlink():
        raise DataPackSignatureError(f"{manifest_path}: the manifest must not be a symlink")
    if not manifest_path.is_file():
        raise DataPackSignatureError(f"{manifest_path}: manifest is missing")
    manifest_bytes = manifest_path.read_bytes()
    manifest_sha256 = hashlib.sha256(manifest_bytes).hexdigest()
    pack_id, version = _manifest_identity(manifest_bytes.decode("utf-8", "replace"))

    lines = [
        SIGNATURE_DOMAIN,
        f"pack_id={pack_id}",
        f"version={version}",
        f"manifest_sha256={manifest_sha256}",
    ]
    for path in sorted(root.rglob("*")):
        relative = path.relative_to(root).as_posix()
        if relative in (MANIFEST_NAME, SIGNATURE_NAME) or path.is_dir():
            continue
        if path.is_symlink():
            raise DataPackSignatureError(f"{relative}: symbolic links are not allowed in a data pack")
        if not path.is_file():
            continue
        lines.append(f"file={relative}:{_sha256_file(path)}")
    return pack_id, version, manifest_sha256, "\n".join(lines).encode("utf-8")


# -------------------------------------------------------------------- signature
@dataclass(frozen=True)
class PackSignature:
    """One signed data pack: identity, what was signed, and the HMAC itself."""

    pack_id: str
    version: str
    manifest_sha256: str
    signature: str
    key_id: str
    signed_at: str
    schema_version: int = SIGNATURE_SCHEMA_VERSION

    def __post_init__(self) -> None:
        for name in ("pack_id", "version", "key_id", "signed_at"):
            if not str(getattr(self, name) or "").strip():
                raise DataPackSignatureError(f"signature field {name} must not be empty")
        for name in ("manifest_sha256", "signature"):
            value = str(getattr(self, name) or "").strip().lower()
            if not _is_hex_digest(value):
                raise DataPackSignatureError(
                    f"signature field {name} must be a 64-character hex digest"
                )
            object.__setattr__(self, name, value)
        try:
            version = int(self.schema_version)
        except (TypeError, ValueError) as exc:
            raise DataPackSignatureError(
                f"invalid signature schema_version {self.schema_version!r}"
            ) from exc
        if version not in SUPPORTED_SIGNATURE_SCHEMA_VERSIONS:
            supported = ", ".join(str(item) for item in sorted(SUPPORTED_SIGNATURE_SCHEMA_VERSIONS))
            raise DataPackSignatureError(
                f"unsupported signature schema_version {version} (supported: {supported})"
            )
        object.__setattr__(self, "schema_version", version)
        object.__setattr__(self, "pack_id", str(self.pack_id).strip())
        object.__setattr__(self, "version", str(self.version).strip())
        object.__setattr__(self, "key_id", str(self.key_id).strip())
        object.__setattr__(self, "signed_at", str(self.signed_at).strip())

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "pack_id": self.pack_id,
            "version": self.version,
            "manifest_sha256": self.manifest_sha256,
            "signature": self.signature,
            "key_id": self.key_id,
            "signed_at": self.signed_at,
        }

    @classmethod
    def from_dict(cls, data: Any) -> PackSignature:
        if not isinstance(data, Mapping):
            raise DataPackSignatureError(
                f"signature document must be a mapping, got {type(data).__name__}"
            )
        return cls(
            pack_id=str(data.get("pack_id") or ""),
            version=str(data.get("version") or ""),
            manifest_sha256=str(data.get("manifest_sha256") or ""),
            signature=str(data.get("signature") or ""),
            key_id=str(data.get("key_id") or ""),
            signed_at=str(data.get("signed_at") or ""),
            schema_version=data.get("schema_version", SIGNATURE_SCHEMA_VERSION),
        )


def read_signature(path: str | Path) -> PackSignature | None:
    """Load the signature stored in a pack, or ``None`` when absent/invalid."""
    file = Path(path) / SIGNATURE_NAME
    try:
        data = json.loads(file.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    try:
        return PackSignature.from_dict(data)
    except (DataPackSignatureError, TypeError, ValueError):
        return None


# -------------------------------------------------------------------- sign/verify
def sign_pack(path: str | Path, key_id: str, hmac_key: str | bytes) -> PackSignature:
    """Sign one pack directory and write ``signature.json`` inside it.

    ``key_id`` names the key for operators; it is not a secret.  The key itself
    is never written anywhere.
    """
    root = Path(path)
    key_id = str(key_id or "").strip()
    if not key_id:
        raise DataPackSignatureError("key_id must not be empty")
    pack_id, version, manifest_sha256, payload = _pack_payload(root)
    signature = hmac.new(_key_bytes(hmac_key), payload, hashlib.sha256).hexdigest()
    record = PackSignature(
        pack_id=pack_id,
        version=version,
        manifest_sha256=manifest_sha256,
        signature=signature,
        key_id=key_id,
        signed_at=_utc_now(),
    )
    write_private_json(root / SIGNATURE_NAME, record.to_dict())
    return record


def verify_pack(
    path: str | Path,
    signature: PackSignature | Mapping[str, Any] | str | None = None,
    hmac_key: str | bytes | None = None,
) -> bool:
    """Verify one pack against its HMAC signature.

    ``signature`` may be a :class:`PackSignature`, a signature document, or the
    hex digest itself; ``None`` reads the pack's ``signature.json``.  Returns
    ``False`` for a missing key, a missing or malformed signature, or any
    mismatch - verification never raises for untrusted input.
    """
    if hmac_key is None:
        return False
    try:
        key = _key_bytes(hmac_key)
        pack_id, version, manifest_sha256, payload = _pack_payload(Path(path))
    except (OSError, DataPackSignatureError):
        return False

    if signature is None:
        record = read_signature(path)
        if record is None:
            return False
    elif isinstance(signature, PackSignature):
        record = signature
    elif isinstance(signature, Mapping):
        try:
            record = PackSignature.from_dict(signature)
        except (DataPackSignatureError, TypeError, ValueError):
            return False
    elif isinstance(signature, str):
        record = None
        provided = signature.strip().lower()
    else:
        return False

    if record is not None:
        if (
            record.pack_id != pack_id
            or record.version != version
            or record.manifest_sha256 != manifest_sha256
        ):
            return False
        provided = record.signature
    expected = hmac.new(key, payload, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, provided)


# ---------------------------------------------------------------------- key IO
def load_hmac_key(
    *,
    key_file: str | Path | None = None,
    env_var: str = DEFAULT_HMAC_ENV,
    environ: Mapping[str, str] | None = None,
) -> str:
    """Read the shared key from a file or the environment, never from argv.

    The key is returned as-is apart from surrounding whitespace; callers must
    never print it.
    """
    if key_file is not None:
        try:
            text = Path(key_file).read_text(encoding="utf-8").strip()
        except OSError as exc:
            raise DataPackSignatureError(f"{key_file}: cannot read HMAC key file: {exc}") from exc
        if not text:
            raise DataPackSignatureError(f"{key_file}: HMAC key file is empty")
        return text
    source = os.environ if environ is None else environ
    value = str(source.get(env_var) or "").strip()
    if not value:
        raise DataPackSignatureError(
            f"no HMAC key supplied: set {env_var} or pass a key file"
        )
    return value
