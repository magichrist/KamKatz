"""Explicit, confirmed reveal and export of stored evidence.

Reading evidence back out is a disclosure action: it can expose customer
identifiers or whatever the redactor did not recognise.  Both operations
therefore require an explicit ``confirm=True`` (or a confirmation callback
that returns true), and they append an audit event when an audit log is
supplied.
"""

from __future__ import annotations

import os
from collections.abc import Callable
from pathlib import Path
from typing import Any

from .models import EvidenceError, EvidenceValidationError
from .redaction import Redactor
from .storage import EvidenceStore

__all__ = [
    "EvidenceConfirmationRequired",
    "export_evidence",
    "reveal_evidence",
]


class EvidenceConfirmationRequired(EvidenceError):
    """A reveal/export was attempted without explicit confirmation."""


def _confirmed(confirm: bool | Callable[[str], bool], action: str) -> bool:
    if callable(confirm):
        return bool(confirm(action))
    return bool(confirm)


def reveal_evidence(
    store: EvidenceStore,
    evidence_id: str,
    *,
    confirm: bool | Callable[[str], bool] = False,
    redactor: Redactor | None = None,
    audit_log: Any | None = None,
) -> bytes:
    """Return the stored bytes of ``evidence_id`` after explicit confirmation.

    ``redactor``, when supplied, is applied to the text form of the content
    before it is returned; binary content that is not valid UTF-8 is returned
    unchanged so it is never mangled.
    """
    if not _confirmed(confirm, f"reveal {evidence_id}"):
        raise EvidenceConfirmationRequired(
            f"revealing evidence {evidence_id!r} requires explicit confirmation"
        )
    data = store.read(evidence_id)
    if data is None:
        raise EvidenceValidationError(
            f"evidence {evidence_id!r} has no stored content (unknown, withheld or deleted)"
        )
    if redactor is not None:
        try:
            data = redactor.redact_text(data.decode("utf-8")).encode("utf-8")
        except UnicodeDecodeError:
            pass
        except Exception as exc:
            raise EvidenceValidationError(redactor.redact_exception(exc)) from None
    if audit_log is not None:
        record = getattr(audit_log, "record_reveal", None)
        if record is not None:
            record(evidence_id=evidence_id)
    return data


def export_evidence(
    store: EvidenceStore,
    evidence_id: str,
    destination: str | Path,
    *,
    confirm: bool | Callable[[str], bool] = False,
    redactor: Redactor | None = None,
    audit_log: Any | None = None,
) -> Path:
    """Write one revealed artifact to ``destination``; requires confirmation."""
    data = reveal_evidence(
        store,
        evidence_id,
        confirm=confirm,
        redactor=redactor,
        audit_log=audit_log,
    )
    target = Path(destination)
    target.parent.mkdir(parents=True, exist_ok=True)
    descriptor = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(data)
    finally:
        if os.name == "posix":
            os.chmod(target, 0o600)
    return target
