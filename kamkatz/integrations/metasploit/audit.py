"""Append-only audit log for every Metasploit check and approved run.

Each record captures exactly what the run gate promised: which module (path,
hash and framework version), which single target, who approved it, whether the
action was a non-executing ``check`` or an approved ``run``, the resulting
check code and outcome, and - for runs - the serialized
:class:`~kamkatz.integrations.metasploit.rpc.ExecutionApproval`.

The log is JSONL and append-only: records are opened with ``O_APPEND`` (and
``O_NOFOLLOW`` where available) and the file is kept at ``0600``.  Nothing in
this module ever rewrites or truncates an existing line.
"""

from __future__ import annotations

import json
import os
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from types import MappingProxyType
from typing import Any

from ...evidence.redaction import Redactor

__all__ = [
    "ACTIONS",
    "DEFAULT_AUDIT_PATH",
    "MsfAuditError",
    "MsfAuditLog",
    "MsfAuditRecord",
]

DEFAULT_AUDIT_PATH = Path(".kamkatz-msf") / "audit.jsonl"

#: ``check`` never executes a module; ``run`` executed one after approval.
ACTIONS = frozenset({"check", "run"})


class MsfAuditError(ValueError):
    """The audit record or log file is invalid or was tampered with."""


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")


def _require_text(value: Any, label: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise MsfAuditError(f"{label} must be a non-empty string")
    return value.strip()


@dataclass(frozen=True, slots=True)
class MsfAuditRecord:
    """One immutable audit entry for a Metasploit check or run."""

    run_id: str
    module_path: str
    module_hash: str
    module_version: str
    target: str
    operator: str
    action: str
    check_code: str = ""
    approval: Mapping[str, Any] | None = None
    timestamp: str = field(default_factory=_utc_now)
    outcome: str = ""

    def __post_init__(self) -> None:
        _require_text(self.run_id, "run_id")
        _require_text(self.module_path, "module_path")
        _require_text(self.module_hash, "module_hash")
        _require_text(self.module_version, "module_version")
        _require_text(self.target, "target")
        _require_text(self.timestamp, "timestamp")
        if not isinstance(self.operator, str):
            raise MsfAuditError("operator must be a string")
        action = str(self.action).strip().lower()
        if action not in ACTIONS:
            raise MsfAuditError(f"action must be one of {sorted(ACTIONS)}, got {self.action!r}")
        if action == "run" and not self.operator.strip():
            raise MsfAuditError("operator is required for a run record")
        if not isinstance(self.check_code, str):
            raise MsfAuditError("check_code must be a string")
        if not isinstance(self.outcome, str):
            raise MsfAuditError("outcome must be a string")
        if self.approval is not None:
            if not isinstance(self.approval, Mapping):
                raise MsfAuditError("approval must be a mapping")
            sanitized = Redactor().redact_mapping(dict(self.approval))
            object.__setattr__(self, "approval", MappingProxyType(sanitized))
        object.__setattr__(self, "action", action)

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-ready copy; approval metadata is already redacted."""
        return {
            "run_id": self.run_id,
            "module_path": self.module_path,
            "module_hash": self.module_hash,
            "module_version": self.module_version,
            "target": self.target,
            "operator": self.operator,
            "action": self.action,
            "check_code": self.check_code,
            "approval": dict(self.approval) if self.approval is not None else None,
            "timestamp": self.timestamp,
            "outcome": self.outcome,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> MsfAuditRecord:
        """Rebuild a record from one parsed JSONL line."""
        if not isinstance(data, Mapping):
            raise MsfAuditError("audit record must be a mapping")
        try:
            return cls(
                run_id=data["run_id"],
                module_path=data["module_path"],
                module_hash=data["module_hash"],
                module_version=data["module_version"],
                target=data["target"],
                operator=data.get("operator", ""),
                action=data["action"],
                check_code=data.get("check_code", ""),
                approval=data.get("approval"),
                timestamp=data.get("timestamp") or _utc_now(),
                outcome=data.get("outcome", ""),
            )
        except KeyError as exc:
            raise MsfAuditError(f"audit record is missing field {exc.args[0]!r}") from exc


class MsfAuditLog:
    """A JSONL audit log fixed at ``0600`` on an append-only file descriptor."""

    def __init__(self, path: str | Path = DEFAULT_AUDIT_PATH) -> None:
        self.path = Path(path)

    def record(self, entry: MsfAuditRecord | Mapping[str, Any]) -> MsfAuditRecord:
        """Append one record and return it.

        The write is a single ``O_APPEND`` write of one line, so concurrent
        writers cannot interleave inside a record and no existing line can be
        overwritten.
        """
        record = entry if isinstance(entry, MsfAuditRecord) else MsfAuditRecord.from_dict(entry)
        self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        line = json.dumps(
            record.to_dict(), sort_keys=True, separators=(",", ":"), ensure_ascii=True
        ) + "\n"
        flags = os.O_APPEND | os.O_CREAT | os.O_WRONLY
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        try:
            descriptor = os.open(self.path, flags, 0o600)
        except OSError as exc:
            raise MsfAuditError(f"cannot open audit log {self.path}: {exc}") from exc
        try:
            os.write(descriptor, line.encode("utf-8"))
            os.fsync(descriptor)
        finally:
            os.close(descriptor)
        if os.name == "posix":
            os.chmod(self.path, 0o600)
        return record

    def entries(self, run_id: str | None = None) -> list[MsfAuditRecord]:
        """Read the log back, optionally filtered to one ``run_id``.

        A malformed line is an integrity error and raises rather than being
        skipped: an audit log must not silently lose records.
        """
        if not self.path.exists():
            return []
        records: list[MsfAuditRecord] = []
        for number, line in enumerate(
            self.path.read_text(encoding="utf-8").splitlines(), start=1
        ):
            if not line.strip():
                continue
            try:
                data = json.loads(line)
            except json.JSONDecodeError as exc:
                raise MsfAuditError(f"{self.path}: line {number} is not valid JSON") from exc
            try:
                record = MsfAuditRecord.from_dict(data)
            except MsfAuditError as exc:
                raise MsfAuditError(f"{self.path}: line {number}: {exc}") from exc
            if run_id is None or record.run_id == run_id:
                records.append(record)
        return records
