"""Append-only audit entries for evidence lifecycle events.

This is a thin helper over :class:`kamkatz.app.audit.AuditLog` (reused, not
modified): every collection, reveal, export, import and deletion becomes an
immutable event with a sequence number and a hash-chained JSONL export.  The
underlying log redacts metadata, so a secret registered as a canary can never
reach an exported record even if it slipped into a caller's field.

Like any local log, the chain detects accidental or partial modification; it
is not tamper-proof against an attacker who controls the whole filesystem.
Sign or archive the exported JSONL off-host when that matters.
"""

from __future__ import annotations

from typing import Any

from kamkatz.app.audit import AuditDecision, AuditEvent, AuditLog
from kamkatz.evidence.redaction import Redactor
from kamkatz.scope.models import ActionClass

__all__ = ["EvidenceAuditLog"]

#: Default run id used when a caller does not have a real assessment run.
DEFAULT_RUN_ID = "evidence"


class EvidenceAuditLog:
    """Records evidence lifecycle events in an append-only :class:`AuditLog`."""

    def __init__(
        self,
        log: AuditLog | None = None,
        *,
        redactor: Redactor | None = None,
        operator: str = "",
        run_id: str = DEFAULT_RUN_ID,
        scope_id: str = "",
    ) -> None:
        self._log = log if log is not None else AuditLog(redactor)
        self._operator = operator
        self._run_id = run_id or DEFAULT_RUN_ID
        self._scope_id = scope_id

    @property
    def log(self) -> AuditLog:
        return self._log

    @property
    def entries(self) -> tuple[AuditEvent, ...]:
        return self._log.events

    def add_secret(self, value: str) -> None:
        """Register a canary that must never appear in exported entries."""
        self._log.add_secret(value)

    def _record(
        self,
        *,
        action_class: ActionClass,
        target: str,
        reason: str,
        metadata: dict[str, Any] | None = None,
    ) -> AuditEvent:
        return self._log.record(
            run_id=self._run_id,
            operator=self._operator,
            scope_id=self._scope_id,
            action_class=action_class,
            target=target,
            decision=AuditDecision.ALLOW,
            reason=reason,
            metadata=metadata or {},
        )

    def record_collection(
        self,
        *,
        evidence_id: str,
        sha256: str = "",
        run_id: str = "",
        path: str = "",
    ) -> AuditEvent:
        return self._record(
            action_class=ActionClass.CAPTURE,
            target=evidence_id,
            reason="evidence collected",
            metadata={
                "event": "evidence_collected",
                "evidence_id": evidence_id,
                "sha256": sha256,
                "run_id": run_id,
                "path": path,
            },
        )

    def record_reveal(self, *, evidence_id: str, reason: str = "") -> AuditEvent:
        return self._record(
            action_class=ActionClass.SAFE_READ_ONLY,
            target=evidence_id,
            reason=reason or "evidence revealed",
            metadata={"event": "evidence_revealed", "evidence_id": evidence_id},
        )

    def record_export(
        self,
        *,
        path: str,
        key_id: str = "",
        evidence_count: int = 0,
        manifest_sha256: str = "",
    ) -> AuditEvent:
        return self._record(
            action_class=ActionClass.OFFLINE_ANALYSIS,
            target=path,
            reason="evidence exported",
            metadata={
                "event": "evidence_exported",
                "path": path,
                "key_id": key_id,
                "evidence_count": evidence_count,
                "manifest_sha256": manifest_sha256,
            },
        )

    def record_import(
        self,
        *,
        path: str,
        key_id: str = "",
        imported: int = 0,
        skipped: int = 0,
        versioned: int = 0,
    ) -> AuditEvent:
        return self._record(
            action_class=ActionClass.OFFLINE_ANALYSIS,
            target=path,
            reason="evidence imported",
            metadata={
                "event": "evidence_imported",
                "path": path,
                "key_id": key_id,
                "imported": imported,
                "skipped": skipped,
                "versioned": versioned,
            },
        )

    def record_deletion(self, *, evidence_id: str, reason: str = "", operator: str = "") -> AuditEvent:
        return self._record(
            action_class=ActionClass.PASSIVE_LOCAL,
            target=evidence_id,
            reason=reason or "evidence deleted",
            metadata={
                "event": "evidence_deleted",
                "evidence_id": evidence_id,
                "operator": operator,
            },
        )
