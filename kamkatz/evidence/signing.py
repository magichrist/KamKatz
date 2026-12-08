"""HMAC-SHA256 signatures for engagement evidence exports.

What a signature here proves, precisely:

* **Integrity** - the signed document has not changed since it was signed.
* **Key possession** - whoever produced it held the shared secret.

What it does *not* prove:

* **Authorship or identity.** ``key_id`` is an operator-supplied label, not a
  verified certificate or a public-key identity.  Anyone who is given the
  shared key can produce an identical signature.
* **Tamper-proofness against the local attacker.** A journal/manifest hash
  chain only detects accidental or partial modification; an attacker with full
  filesystem control can rewrite the data *and* its hashes.  A signature raises
  the bar only when the verifier holds a key the attacker does not, or when the
  signed export is kept off-host.

HMAC is symmetric, so a verifier necessarily knows the signing key and could
also forge.  Deployments that need the verifier to be unable to sign should
wrap this module with an asymmetric scheme.

Only the standard library is used (``hashlib``, ``hmac``, ``json``, ``os``) and
nothing here touches the network.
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

__all__ = [
    "DEFAULT_SIGNING_ENV",
    "SIGNATURE_ALGORITHM",
    "SIGNATURE_DOMAIN",
    "SIGNATURE_SCHEMA_VERSION",
    "EvidenceSignature",
    "EvidenceSignatureError",
    "canonical_payload",
    "load_signing_key",
    "sign_document",
    "verify_document",
]

#: Version of the signature document written by this module.
SIGNATURE_SCHEMA_VERSION = 1
#: Algorithm identifier recorded next to every signature.
SIGNATURE_ALGORITHM = "hmac-sha256"
#: Domain separator so this HMAC can never be confused with another use of a key.
SIGNATURE_DOMAIN = "kamkatz-evidence-export-signature-v1"
#: Environment variable read when no key file is supplied.
DEFAULT_SIGNING_ENV = "KAMKATZ_EVIDENCE_HMAC_KEY"
#: The signature field is excluded from the payload it signs.
SIGNATURE_FIELD = "signature"


class EvidenceSignatureError(ValueError):
    """A signature is missing, malformed, uses an unknown key or does not verify."""


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def _key_bytes(hmac_key: str | bytes) -> bytes:
    key = hmac_key if isinstance(hmac_key, bytes) else str(hmac_key or "").encode("utf-8")
    if not key:
        raise EvidenceSignatureError("the signing key must not be empty")
    return key


def canonical_payload(document: Mapping[str, Any]) -> bytes:
    """Canonical bytes of a document, excluding its signature field.

    ``sort_keys`` plus compact separators makes the payload independent of
    dict insertion order and whitespace, so signer and verifier agree.
    """
    if not isinstance(document, Mapping):
        raise EvidenceSignatureError("only mappings can be signed")
    payload = {key: value for key, value in document.items() if key != SIGNATURE_FIELD}
    text = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return f"{SIGNATURE_DOMAIN}\n{text}".encode()


@dataclass(frozen=True)
class EvidenceSignature:
    """One HMAC signature: which key claimed it, over what, and the digest."""

    key_id: str
    manifest_sha256: str
    signature: str
    signed_at: str
    algorithm: str = SIGNATURE_ALGORITHM
    schema_version: int = SIGNATURE_SCHEMA_VERSION

    def __post_init__(self) -> None:
        if self.algorithm != SIGNATURE_ALGORITHM:
            raise EvidenceSignatureError(
                f"unsupported signature algorithm {self.algorithm!r}; "
                f"this build implements {SIGNATURE_ALGORITHM!r}"
            )
        if int(self.schema_version) != SIGNATURE_SCHEMA_VERSION:
            raise EvidenceSignatureError(f"unsupported signature schema_version {self.schema_version!r}")
        for name in ("key_id", "signed_at"):
            if not str(getattr(self, name) or "").strip():
                raise EvidenceSignatureError(f"signature field {name} must not be empty")
        for name in ("manifest_sha256", "signature"):
            value = str(getattr(self, name) or "").strip().lower()
            if len(value) != 64 or any(char not in "0123456789abcdef" for char in value):
                raise EvidenceSignatureError(f"signature field {name} must be a 64-character hex digest")
            object.__setattr__(self, name, value)
        object.__setattr__(self, "key_id", str(self.key_id).strip())
        object.__setattr__(self, "signed_at", str(self.signed_at).strip())
        object.__setattr__(self, "schema_version", int(self.schema_version))

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "algorithm": self.algorithm,
            "key_id": self.key_id,
            "manifest_sha256": self.manifest_sha256,
            "signature": self.signature,
            "signed_at": self.signed_at,
        }

    @classmethod
    def from_dict(cls, data: Any) -> EvidenceSignature:
        if not isinstance(data, Mapping):
            raise EvidenceSignatureError("signature document must be a mapping")
        return cls(
            key_id=str(data.get("key_id") or ""),
            manifest_sha256=str(data.get("manifest_sha256") or ""),
            signature=str(data.get("signature") or ""),
            signed_at=str(data.get("signed_at") or ""),
            algorithm=str(data.get("algorithm") or SIGNATURE_ALGORITHM),
            schema_version=data.get("schema_version", SIGNATURE_SCHEMA_VERSION),
        )


def sign_document(
    document: Mapping[str, Any],
    *,
    key_id: str,
    hmac_key: str | bytes,
    signed_at: str | None = None,
) -> dict[str, Any]:
    """Return a copy of ``document`` with a ``signature`` block attached.

    ``key_id`` is the explicit identity of the signing key.  It is recorded in
    the export and checked on import, so an operator can tell which key was
    used; it is not a secret and not a verified identity.
    """
    label = str(key_id or "").strip()
    if not label:
        raise EvidenceSignatureError("key_id must not be empty: the signing key identity is required")
    if SIGNATURE_FIELD in document:
        raise EvidenceSignatureError("document is already signed; verify or re-create it first")
    manifest_sha256 = str(document.get("manifest_sha256") or "")
    if len(manifest_sha256) != 64:
        raise EvidenceSignatureError("document must carry a 64-character manifest_sha256")
    digest = hmac.new(_key_bytes(hmac_key), canonical_payload(document), hashlib.sha256).hexdigest()
    signature = EvidenceSignature(
        key_id=label,
        manifest_sha256=manifest_sha256,
        signature=digest,
        signed_at=signed_at or _utc_now(),
    )
    return {**document, SIGNATURE_FIELD: signature.to_dict()}


def verify_document(
    document: Mapping[str, Any],
    *,
    hmac_key: str | bytes | None,
    expected_key_id: str | None = None,
) -> EvidenceSignature:
    """Verify a signed document; raise :class:`EvidenceSignatureError` on failure.

    A missing key, a missing/malformed signature, an unexpected ``key_id`` or
    any content change is rejected.  Never returns a partially trusted result.
    """
    if hmac_key is None:
        raise EvidenceSignatureError("a signing key is required to verify an export")
    if not isinstance(document, Mapping):
        raise EvidenceSignatureError("signed document must be a mapping")
    raw = document.get(SIGNATURE_FIELD)
    if raw is None:
        raise EvidenceSignatureError("document is not signed")
    signature = EvidenceSignature.from_dict(raw)
    if expected_key_id is not None and signature.key_id != str(expected_key_id).strip():
        raise EvidenceSignatureError(
            f"export was signed by key {signature.key_id!r}, expected {str(expected_key_id).strip()!r}"
        )
    manifest_sha256 = str(document.get("manifest_sha256") or "")
    if manifest_sha256 != signature.manifest_sha256:
        raise EvidenceSignatureError("signature does not cover this manifest: manifest_sha256 was modified")
    expected = hmac.new(_key_bytes(hmac_key), canonical_payload(document), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, signature.signature):
        raise EvidenceSignatureError("signature verification failed: wrong key or the export was modified")
    return signature


def load_signing_key(
    *,
    key_file: str | Path | None = None,
    env_var: str = DEFAULT_SIGNING_ENV,
    environ: Mapping[str, str] | None = None,
) -> str:
    """Read the signing key from a file or the environment, never from argv.

    The value is returned as-is apart from surrounding whitespace; callers
    must never print it.
    """
    if key_file is not None:
        try:
            text = Path(key_file).read_text(encoding="utf-8").strip()
        except OSError as exc:
            raise EvidenceSignatureError(f"{key_file}: cannot read signing key file: {exc}") from exc
        if not text:
            raise EvidenceSignatureError(f"{key_file}: signing key file is empty")
        return text
    source = os.environ if environ is None else environ
    value = str(source.get(env_var) or "").strip()
    if not value:
        raise EvidenceSignatureError(f"no signing key supplied: set {env_var} or pass a key file")
    return value
