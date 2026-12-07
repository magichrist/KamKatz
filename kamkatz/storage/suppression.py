"""Accepted-risk suppression registry with reason, expiry and operator identity.

Suppressing a finding never deletes it: the registry only decides how a
finding is *labelled* in a report.  Every suppression records who accepted the
risk, why, and when it stops applying, so a later reviewer can replay the
decision.  Expired entries are kept for the audit trail but are never applied.
"""

from __future__ import annotations

import copy
import hashlib
import time
from collections.abc import Iterator
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .io import read_json_document, write_private_json

SCHEMA_VERSION = 2
#: Version 1 registries predate scope ids and the accepted-risk flag.
SUPPORTED_SCHEMA_VERSIONS: frozenset[int] = frozenset({1, 2})
DEFAULT_SUPPRESSION_PATH = Path(".kamkatz-suppressions.json")


class SuppressionError(ValueError):
    """A suppression is invalid (missing reason/operator, duplicate id, ...)."""


def _iso(timestamp: float | None) -> str | None:
    if timestamp is None:
        return None
    return datetime.fromtimestamp(float(timestamp), tz=timezone.utc).isoformat(timespec="seconds")


def finding_key_for(finding: Any) -> str:
    """Canonical ``host/port/cve/source`` key for a finding, dict or string.

    Accepts a :class:`kamkatz.core.models.Finding`, its ``to_dict()`` form,
    a bare mapping with those fields, or an already composed key.
    """
    if isinstance(finding, str):
        return finding.strip()
    if isinstance(finding, dict):
        host = finding.get("host") or finding.get("asset") or ""
        port = finding.get("port")
        cve = finding.get("cve") or finding.get("cves") or []
        source = finding.get("source") or ""
    else:
        host = getattr(finding, "host", "") or ""
        port = getattr(finding, "port", None)
        cve = getattr(finding, "cve", []) or []
        source = getattr(finding, "source", "") or ""
    cves = cve if isinstance(cve, (list, tuple, set)) else [cve]
    normalized_cves = sorted({str(item).strip().upper() for item in cves if str(item).strip()})
    port_text = "-" if port in (None, "") else str(port)
    return "/".join(
        (
            str(host).strip().lower() or "-",
            port_text,
            ",".join(normalized_cves) or "-",
            str(source).strip().lower() or "-",
        )
    )


@dataclass(slots=True)
class Suppression:
    """One accepted-risk decision for one finding key."""

    suppression_id: str = ""
    finding_key: str = ""
    reason: str = ""
    operator: str = ""
    created_at: float = field(default_factory=time.time)
    expires_at: float | None = None
    accepted_risk: bool = True
    scope_id: str = ""

    def __post_init__(self) -> None:
        self.finding_key = str(self.finding_key).strip()
        self.reason = str(self.reason).strip()
        self.operator = str(self.operator).strip()
        self.scope_id = str(self.scope_id).strip()
        self.created_at = float(self.created_at)
        if self.expires_at is not None:
            self.expires_at = float(self.expires_at)
        if not self.suppression_id:
            seed = f"{self.finding_key}|{self.scope_id}|{self.created_at:.6f}|{self.operator}"
            self.suppression_id = "sup-" + hashlib.sha256(seed.encode()).hexdigest()[:12]

    @property
    def created_at_iso(self) -> str:
        return _iso(self.created_at) or ""

    @property
    def expires_at_iso(self) -> str | None:
        return _iso(self.expires_at)

    def is_expired(self, now: float | None = None) -> bool:
        """True when the suppression has an expiry that has already passed."""
        if self.expires_at is None:
            return False
        return self.expires_at <= (time.time() if now is None else float(now))

    def matches(self, finding: Any) -> bool:
        return finding_key_for(finding) == self.finding_key

    def to_dict(self) -> dict[str, Any]:
        return {
            "suppression_id": self.suppression_id,
            "finding_key": self.finding_key,
            "reason": self.reason,
            "operator": self.operator,
            "created_at": self.created_at,
            "expires_at": self.expires_at,
            "accepted_risk": self.accepted_risk,
            "scope_id": self.scope_id,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Suppression:
        if not isinstance(data, dict):
            raise TypeError("suppression must be a mapping")
        known = set(cls.__dataclass_fields__)
        return cls(**{key: value for key, value in data.items() if key in known})


def _annotate(finding: dict[str, Any], suppression: Suppression) -> None:
    finding["status"] = "accepted-risk" if suppression.accepted_risk else "suppressed"
    finding["accepted_risk"] = suppression.accepted_risk
    finding["suppression"] = {
        "id": suppression.suppression_id,
        "reason": suppression.reason,
        "operator": suppression.operator,
        "scope_id": suppression.scope_id,
        "expires_at": suppression.expires_at,
    }


def annotate_finding(finding: Any, suppression: Suppression) -> Any:
    """Mark one finding (mapping or object) as suppressed, without deleting it."""
    if isinstance(finding, dict):
        _annotate(finding, suppression)
        return finding
    extra = getattr(finding, "extra", None)
    if isinstance(extra, dict):
        extra["accepted_risk"] = suppression.accepted_risk
        extra["suppression"] = {
            "id": suppression.suppression_id,
            "reason": suppression.reason,
            "operator": suppression.operator,
            "scope_id": suppression.scope_id,
            "expires_at": suppression.expires_at,
        }
    tags = getattr(finding, "tags", None)
    if isinstance(tags, list):
        label = "accepted-risk" if suppression.accepted_risk else "suppressed"
        if label not in tags:
            tags.append(label)
    return finding


def _iter_finding_dicts(value: Any) -> Iterator[dict[str, Any]]:
    if isinstance(value, dict):
        is_finding = "title" in value and any(
            key in value for key in ("host", "port", "cve", "source")
        )
        if is_finding:
            yield value
            return
        for nested in value.values():
            yield from _iter_finding_dicts(nested)
    elif isinstance(value, list):
        for item in value:
            yield from _iter_finding_dicts(item)


def apply_suppressions(
    document: dict[str, Any],
    registry: SuppressionRegistry,
    *,
    now: float | None = None,
) -> dict[str, Any]:
    """Return a deep copy of a report where suppressed findings are annotated.

    Findings are never removed: each one gains ``status`` (``accepted-risk`` or
    ``suppressed``), ``accepted_risk`` and a ``suppression`` block.  Expired
    suppressions are ignored.
    """
    annotated = copy.deepcopy(document)
    by_key: dict[str, Suppression] = {}
    for suppression in sorted(registry.active(now), key=lambda item: (item.created_at, item.suppression_id)):
        by_key[suppression.finding_key] = suppression
    if not by_key:
        return annotated
    for finding in _iter_finding_dicts(annotated):
        suppression = by_key.get(finding_key_for(finding))
        if suppression is not None:
            _annotate(finding, suppression)
    return annotated


class SuppressionRegistry:
    """JSON-backed set of suppressions, one document per engagement.

    ``path=None`` keeps the registry in memory only.  Loading a corrupt or
    unsupported document fails loudly rather than silently un-suppressing
    accepted risks.
    """

    def __init__(self, path: str | Path | None = DEFAULT_SUPPRESSION_PATH) -> None:
        self.path: Path | None = Path(path) if path is not None else None
        self._suppressions: list[Suppression] = []
        if self.path is not None and self.path.is_file():
            self.load()

    def __len__(self) -> int:
        return len(self._suppressions)

    # ------------------------------------------------------------------ writes
    def add(self, suppression: Suppression) -> Suppression:
        """Validate and persist one suppression; duplicate ids are rejected."""
        if not isinstance(suppression, Suppression):
            raise TypeError("suppression must be a Suppression")
        if not suppression.finding_key:
            raise SuppressionError("finding_key is required")
        if not suppression.reason:
            raise SuppressionError("a suppression needs a reason")
        if not suppression.operator:
            raise SuppressionError("a suppression needs an operator identity")
        if any(item.suppression_id == suppression.suppression_id for item in self._suppressions):
            raise SuppressionError(f"suppression already exists: {suppression.suppression_id}")
        self._suppressions.append(suppression)
        self.save()
        return suppression

    def remove(self, suppression_id: str) -> bool:
        wanted = str(suppression_id).strip()
        remaining = [item for item in self._suppressions if item.suppression_id != wanted]
        if len(remaining) == len(self._suppressions):
            return False
        self._suppressions = remaining
        self.save()
        return True

    def clear(self) -> None:
        self._suppressions.clear()
        self.save()

    # ------------------------------------------------------------------ reads
    def all(self) -> list[Suppression]:
        return sorted(
            self._suppressions,
            key=lambda item: (item.finding_key, item.created_at, item.suppression_id),
        )

    def get(self, suppression_id: str) -> Suppression | None:
        wanted = str(suppression_id).strip()
        return next((item for item in self.all() if item.suppression_id == wanted), None)

    def active(self, now: float | None = None) -> list[Suppression]:
        return [item for item in self.all() if not item.is_expired(now)]

    def expired(self, now: float | None = None) -> list[Suppression]:
        return [item for item in self.all() if item.is_expired(now)]

    def is_suppressed(self, finding: Any, now: float | None = None) -> Suppression | None:
        """The most recent active suppression matching ``finding``, or None."""
        key = finding_key_for(finding)
        matches = [item for item in self.active(now) if item.finding_key == key]
        if not matches:
            return None
        matches.sort(key=lambda item: (item.created_at, item.suppression_id))
        return matches[-1]

    # ------------------------------------------------------------------ persistence
    def to_document(self) -> dict[str, Any]:
        return {
            "kind": "suppression_registry",
            "schema_version": SCHEMA_VERSION,
            "suppressions": [item.to_dict() for item in self.all()],
        }

    def load(self, path: str | Path | None = None) -> None:
        target = Path(path) if path is not None else self.path
        if target is None:
            raise ValueError("no suppression registry path configured")
        document = read_json_document(target)
        if not isinstance(document, dict):
            raise ValueError(f"{target}: suppression registry must be a JSON object")
        version = document.get("schema_version", SCHEMA_VERSION)
        try:
            version_number = int(version)
        except (TypeError, ValueError) as exc:
            raise ValueError(f"{target}: invalid schema_version {version!r}") from exc
        if version_number not in SUPPORTED_SCHEMA_VERSIONS:
            supported = ", ".join(str(item) for item in sorted(SUPPORTED_SCHEMA_VERSIONS))
            raise ValueError(
                f"{target}: unsupported suppression schema_version {version_number} "
                f"(supported: {supported})"
            )
        entries = document.get("suppressions") or []
        if not isinstance(entries, list):
            raise ValueError(f"{target}: suppressions must be a list")
        loaded: list[Suppression] = []
        for index, entry in enumerate(entries):
            if version_number < SCHEMA_VERSION and isinstance(entry, dict):
                entry = {"scope_id": "", "accepted_risk": True, "expires_at": None, **entry}
            try:
                loaded.append(Suppression.from_dict(entry))
            except (TypeError, ValueError) as exc:
                raise ValueError(f"{target}: invalid suppression at index {index}: {exc}") from exc
        self._suppressions = loaded
        self.path = target

    def save(self, path: str | Path | None = None) -> Path | None:
        target = Path(path) if path is not None else self.path
        if target is None:
            return None
        write_private_json(target, self.to_document())
        self.path = target
        return target
