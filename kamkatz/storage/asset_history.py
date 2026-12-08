"""Asset history: what each asset looked like on every run, and what changed.

The history is the memory behind repeat testing.  A snapshot records one
asset's identity, services, capabilities and risk posture at one point in
time; :meth:`AssetHistory.changes` turns consecutive snapshots into a
lifecycle log (new/known/changed/moved/retired/unknown) and
:meth:`AssetHistory.duplicate_groups` spots the same physical device recorded
under several asset ids.

Hardware identifiers (MAC, serial, IP) are pseudonymized with a stable one-way
digest *before* a snapshot is stored, so history can correlate devices across
runs without keeping raw customer identifiers on disk.
"""

from __future__ import annotations

import hashlib
import time
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any

from .io import read_json_document, write_private_json

SCHEMA_VERSION = 1
DEFAULT_HISTORY_PATH = Path(".kamkatz-history") / "asset_history.json"

#: Identity fields compared between snapshots.
IDENTITY_FIELDS: tuple[str, ...] = ("vendor", "brand", "oem", "model", "firmware", "soc", "stack")
#: Identifiers that are hashed before they are kept or written.
PRIVATE_IDENTIFIERS: tuple[str, ...] = ("mac", "serial", "ip")
#: Allowed :attr:`AssetChange.change_type` values.
CHANGE_TYPES: tuple[str, ...] = ("appeared", "disappeared", "firmware", "services", "identity", "risk")
#: Allowed lifecycle states.
LIFECYCLES: tuple[str, ...] = ("new", "known", "changed", "moved", "retired", "unknown")
#: Identifiers strong enough to prove two asset ids are the same device.
STRONG_IDENTIFIERS: tuple[str, ...] = ("mac", "serial")
#: Identifiers that are only hints: matching them never proves continuity.
WEAK_IDENTIFIERS: tuple[str, ...] = ("vendor", "model", "ip", "firmware", "soc", "stack")

_RETIRED_STATES = frozenset({"retired", "gone", "offline", "decommissioned"})
_WEB_PORTS = frozenset({80, 443, 8000, 8080, 8443, 8888})
_RTSP_PORTS = frozenset({554, 8554, 10554})
_ONVIF_PORTS = frozenset({3702, 3703})
_VENDOR_API_PORTS = frozenset({37777, 34567, 8899})


def pseudonymize(kind: str, value: str) -> str:
    """Return a stable one-way pseudonym such as ``mac:1a2b3c4d5e6f7a8b``.

    The digest is stable across runs, so the same device is still recognized,
    but the raw MAC/serial/IP never reaches the history file.  Values that are
    already pseudonymized round-trip unchanged.
    """
    text = str(value).strip().lower()
    if not text:
        return ""
    prefix = f"{kind}:"
    if text.startswith(prefix) and len(text) == len(prefix) + 16:
        suffix = text[len(prefix):]
        if all(char in "0123456789abcdef" for char in suffix):
            return text
    digest = hashlib.sha256(f"{kind}:{text}".encode()).hexdigest()[:16]
    return f"{prefix}{digest}"


def _service_pair(service: Any) -> tuple[int, str] | None:
    """Normalize one service (mapping, pair or object) to ``(port, protocol)``."""
    if isinstance(service, dict):
        port = service.get("port")
        protocol = service.get("protocol") or service.get("proto") or "tcp"
    elif isinstance(service, (tuple, list)) and service:
        port = service[0]
        protocol = service[1] if len(service) > 1 else "tcp"
    else:
        port = getattr(service, "port", None)
        protocol = getattr(service, "proto", None) or getattr(service, "protocol", None) or "tcp"
    if port is None:
        return None
    try:
        port_number = int(port)
    except (TypeError, ValueError):
        return None
    return port_number, str(protocol or "tcp").strip().lower()


def _service_name(service: Any) -> str:
    if isinstance(service, dict):
        return str(service.get("name") or "").strip().lower()
    return str(getattr(service, "name", "") or "").strip().lower()


def normalize_services(services: Any) -> list[dict[str, Any]]:
    """Return the unique ``port``/``protocol`` pairs sorted deterministically."""
    pairs = {pair for raw in services or [] if (pair := _service_pair(raw)) is not None}
    return [{"port": port, "protocol": protocol} for port, protocol in sorted(pairs)]


def capabilities_for_services(services: Any) -> list[str]:
    """Derive executable capabilities from observed services (never escalates)."""
    capabilities = {"tcp-connect"}
    for raw in services or []:
        pair = _service_pair(raw)
        if pair is None:
            continue
        port, _protocol = pair
        name = _service_name(raw)
        if name in ("http", "https") or port in _WEB_PORTS:
            capabilities.add("http-get")
        if name == "rtsp" or port in _RTSP_PORTS:
            capabilities.update(("rtsp-options", "rtsp-describe"))
        if port in _ONVIF_PORTS or name in ("ws-discovery", "onvif"):
            capabilities.add("onvif-probe")
        if name in ("dvrip", "dahua-dvrip") or port in _VENDOR_API_PORTS:
            capabilities.add("vendor-api")
    return sorted(capabilities)


def _severity_name(finding: Any) -> str:
    severity = finding.get("severity") if isinstance(finding, dict) else getattr(finding, "severity", "")
    return str(getattr(severity, "value", severity) or "info").strip().lower()


@dataclass(slots=True)
class AssetSnapshot:
    """One asset, as observed by one run, at one point in time."""

    asset_id: str
    run_id: str
    timestamp: float = field(default_factory=time.time)
    identity: dict[str, Any] = field(default_factory=dict)
    services: list[dict[str, Any]] = field(default_factory=list)
    capabilities: list[str] = field(default_factory=list)
    risk_posture: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        self.asset_id = str(self.asset_id).strip()
        self.run_id = str(self.run_id).strip()
        if not self.asset_id:
            raise ValueError("asset_id is required")
        if not self.run_id:
            raise ValueError("run_id is required")
        self.timestamp = float(self.timestamp)
        normalized: dict[str, Any] = {}
        for key, value in (self.identity or {}).items():
            name = str(key).strip().lower()
            if value is None or str(value).strip() == "":
                continue
            text = str(value).strip()
            normalized[name] = pseudonymize(name, text) if name in PRIVATE_IDENTIFIERS else text
        self.identity = normalized
        self.services = normalize_services(self.services)
        self.capabilities = sorted({str(item) for item in self.capabilities if str(item)})
        self.risk_posture = dict(self.risk_posture or {})

    @property
    def service_set(self) -> tuple[tuple[int, str], ...]:
        return tuple((int(item["port"]), str(item["protocol"])) for item in self.services)

    @property
    def is_retired(self) -> bool:
        return str(self.identity.get("state") or "").strip().lower() in _RETIRED_STATES

    @property
    def is_unknown(self) -> bool:
        """True when nothing identifying the physical device was observed."""
        markers = (self.identity.get(name) for name in ("vendor", "model", "serial", "mac", "ip"))
        return not any(markers)

    @classmethod
    def from_device(
        cls,
        device: dict[str, Any],
        *,
        run_id: str,
        timestamp: float | None = None,
        asset_id: str | None = None,
    ) -> AssetSnapshot:
        """Build a snapshot from a serialized device (``Device.to_dict()``-shaped)."""
        if not isinstance(device, dict):
            raise TypeError("device must be a mapping")
        raw_services = device.get("services") or []
        identity: dict[str, Any] = {}
        for name in ("vendor", "brand", "oem", "model", "firmware", "soc", "stack"):
            value = device.get(name)
            if value:
                identity[name] = value
        extra = device.get("extra") if isinstance(device.get("extra"), dict) else {}
        intel = device.get("intel") if isinstance(device.get("intel"), dict) else {}
        for name in PRIVATE_IDENTIFIERS:
            value = device.get(name) or extra.get(name) or intel.get(name)
            if value:
                identity[name] = value
        for name in ("brand", "oem", "soc", "stack"):
            value = extra.get(name)
            if value and name not in identity:
                identity[name] = value

        findings = [item for item in device.get("findings") or [] if isinstance(item, dict)]
        by_severity: dict[str, int] = {}
        for finding in findings:
            severity = _severity_name(finding)
            by_severity[severity] = by_severity.get(severity, 0) + 1
        risk_posture = {
            "max_severity": str(device.get("max_severity") or _worst_severity(by_severity)),
            "finding_count": len(findings),
            "by_severity": dict(sorted(by_severity.items())),
        }
        resolved_id = asset_id or str(device.get("asset_id") or device.get("host") or "").strip()
        return cls(
            asset_id=resolved_id,
            run_id=run_id,
            timestamp=time.time() if timestamp is None else float(timestamp),
            identity=identity,
            services=normalize_services(raw_services),
            capabilities=capabilities_for_services(raw_services),
            risk_posture=risk_posture,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "asset_id": self.asset_id,
            "run_id": self.run_id,
            "timestamp": self.timestamp,
            "identity": dict(self.identity),
            "services": [dict(item) for item in self.services],
            "capabilities": list(self.capabilities),
            "risk_posture": dict(self.risk_posture),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> AssetSnapshot:
        if not isinstance(data, dict):
            raise TypeError("asset snapshot must be a mapping")
        known = set(cls.__dataclass_fields__)
        return cls(**{key: value for key, value in data.items() if key in known})


def _worst_severity(by_severity: dict[str, int]) -> str:
    rank = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
    worst = "info"
    for name in by_severity:
        if rank.get(name, 0) > rank.get(worst, 0):
            worst = name
    return worst


@dataclass(frozen=True, slots=True)
class AssetChange:
    """One meaningful difference between two snapshots of the same asset."""

    asset_id: str
    field: str
    old_value: Any
    new_value: Any
    run_a: str
    run_b: str
    change_type: str
    lifecycle: str = "changed"

    def to_dict(self) -> dict[str, Any]:
        return {
            "asset_id": self.asset_id,
            "field": self.field,
            "old_value": self.old_value,
            "new_value": self.new_value,
            "run_a": self.run_a,
            "run_b": self.run_b,
            "change_type": self.change_type,
            "lifecycle": self.lifecycle,
        }


@dataclass(frozen=True, slots=True)
class DuplicateMatch:
    """Two or more asset ids sharing a pseudonymized hardware fingerprint."""

    kind: str
    fingerprint: str
    asset_ids: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {"kind": self.kind, "fingerprint": self.fingerprint, "asset_ids": list(self.asset_ids)}


class IdentityVerdict(str, Enum):
    """Whether two observations describe the same physical device.

    ``SAME`` requires a strong hardware identifier (MAC or serial) to agree;
    ``AMBIGUOUS`` means only weak hints (vendor/model/address) agree and the
    assets must *not* be merged automatically; ``DISTINCT`` means the evidence
    conflicts or is absent.
    """

    SAME = "same"
    AMBIGUOUS = "ambiguous"
    DISTINCT = "distinct"


def identity_verdict(left: AssetSnapshot, right: AssetSnapshot) -> IdentityVerdict:
    """Classify two snapshots using strong identifiers before weak hints.

    An address change alone can never split an asset whose MAC/serial is
    unchanged, and a shared address can never merge two devices with different
    hardware identifiers.
    """
    if not isinstance(left, AssetSnapshot) or not isinstance(right, AssetSnapshot):
        raise TypeError("identity_verdict expects two AssetSnapshot objects")
    if left.asset_id == right.asset_id:
        return IdentityVerdict.SAME
    left_id = {key: str(value) for key, value in left.identity.items() if str(value)}
    right_id = {key: str(value) for key, value in right.identity.items() if str(value)}

    for name in STRONG_IDENTIFIERS:
        before, after = left_id.get(name), right_id.get(name)
        if before and after and before != after:
            return IdentityVerdict.DISTINCT
    if any(
        left_id.get(name) and left_id.get(name) == right_id.get(name)
        for name in STRONG_IDENTIFIERS
    ):
        return IdentityVerdict.SAME
    if any(
        left_id.get(name) and left_id.get(name) == right_id.get(name)
        for name in WEAK_IDENTIFIERS
    ):
        return IdentityVerdict.AMBIGUOUS
    return IdentityVerdict.DISTINCT



def _snapshot_content(snapshot: AssetSnapshot) -> dict[str, Any]:
    content = snapshot.to_dict()
    content.pop("timestamp", None)
    return content


class AssetHistory:
    """Append-only, schema-versioned history of asset snapshots.

    ``path=None`` keeps the history in memory only (useful for tests and for
    one-shot comparisons); otherwise every :meth:`record` persists the whole
    document privately.
    """

    def __init__(self, path: str | Path | None = DEFAULT_HISTORY_PATH) -> None:
        self.path: Path | None = Path(path) if path is not None else None
        self._snapshots: list[AssetSnapshot] = []
        if self.path is not None and self.path.is_file():
            self.load()

    def __len__(self) -> int:
        return len(self._snapshots)

    # ------------------------------------------------------------------ writes
    def record(self, snapshot: AssetSnapshot) -> bool:
        """Record ``snapshot``; return True when the stored state changed.

        Snapshots are unique by ``(asset_id, run_id)``: re-recording identical
        content is a no-op, re-recording changed content replaces the entry.
        """
        if not isinstance(snapshot, AssetSnapshot):
            raise TypeError("snapshot must be an AssetSnapshot")
        for index, existing in enumerate(self._snapshots):
            if (existing.asset_id, existing.run_id) != (snapshot.asset_id, snapshot.run_id):
                continue
            if _snapshot_content(existing) == _snapshot_content(snapshot):
                return False
            self._snapshots[index] = snapshot
            self.save()
            return True
        self._snapshots.append(snapshot)
        self.save()
        return True

    def record_many(self, snapshots: Any) -> int:
        """Record every snapshot; return how many changed the stored state."""
        return sum(1 for snapshot in snapshots if self.record(snapshot))

    def retire(self, asset_id: str, run_id: str, *, timestamp: float | None = None) -> AssetSnapshot:
        """Record a tombstone so the asset's lifecycle can end in ``retired``."""
        snapshot = AssetSnapshot(
            asset_id=asset_id,
            run_id=run_id,
            timestamp=time.time() if timestamp is None else timestamp,
            identity={"state": "retired"},
        )
        self.record(snapshot)
        return snapshot

    def clear(self) -> None:
        self._snapshots.clear()
        self.save()

    # ------------------------------------------------------------------ reads
    def timeline(self, asset_id: str) -> list[AssetSnapshot]:
        """Every snapshot of ``asset_id``, oldest first (timestamp, then run id)."""
        wanted = str(asset_id).strip()
        return sorted(
            (snapshot for snapshot in self._snapshots if snapshot.asset_id == wanted),
            key=lambda snapshot: (snapshot.timestamp, snapshot.run_id),
        )

    def assets(self) -> list[str]:
        return sorted({snapshot.asset_id for snapshot in self._snapshots})

    def runs(self) -> list[str]:
        return sorted({snapshot.run_id for snapshot in self._snapshots})

    def changes(self, asset_id: str) -> list[AssetChange]:
        """Lifecycle log for ``asset_id`` derived from consecutive snapshots."""
        changes: list[AssetChange] = []
        previous: AssetSnapshot | None = None
        for snapshot in self.timeline(asset_id):
            if previous is None:
                if not snapshot.is_retired:
                    changes.append(
                        AssetChange(
                            asset_id=asset_id,
                            field="asset",
                            old_value=None,
                            new_value="present",
                            run_a="",
                            run_b=snapshot.run_id,
                            change_type="appeared",
                            lifecycle="unknown" if snapshot.is_unknown else "new",
                        )
                    )
                previous = snapshot
                continue
            if snapshot.is_retired and not previous.is_retired:
                changes.append(
                    AssetChange(
                        asset_id=asset_id,
                        field="asset",
                        old_value="present",
                        new_value="retired",
                        run_a=previous.run_id,
                        run_b=snapshot.run_id,
                        change_type="disappeared",
                        lifecycle="retired",
                    )
                )
            elif previous.is_retired and not snapshot.is_retired:
                changes.append(
                    AssetChange(
                        asset_id=asset_id,
                        field="asset",
                        old_value="retired",
                        new_value="present",
                        run_a=previous.run_id,
                        run_b=snapshot.run_id,
                        change_type="appeared",
                        lifecycle="unknown" if snapshot.is_unknown else "new",
                    )
                )
            elif not snapshot.is_retired:
                changes.extend(self._field_changes(previous, snapshot))
            previous = snapshot
        return changes

    def lifecycle(self, asset_id: str) -> str:
        """Current lifecycle state: new/known/changed/moved/retired/unknown."""
        snapshots = self.timeline(asset_id)
        if not snapshots:
            return "unknown"
        last = snapshots[-1]
        if last.is_retired:
            return "retired"
        if last.is_unknown:
            return "unknown"
        aliases = self.aliases(asset_id)
        if aliases:
            newest_alias = max(
                (
                    snapshot.timestamp
                    for alias in aliases
                    for snapshot in self.timeline(alias)
                    if not snapshot.is_retired
                ),
                default=None,
            )
            if newest_alias is not None and newest_alias > last.timestamp:
                return "moved"
        previous = next(
            (snapshot for snapshot in reversed(snapshots[:-1]) if not snapshot.is_retired), None
        )
        if previous is None:
            return "new"
        if self._field_changes(previous, last):
            return "changed"
        return "known"

    def duplicate_groups(self, asset_id: str | None = None) -> list[DuplicateMatch]:
        """Pseudonymized fingerprints shared by two or more asset ids."""
        groups: dict[tuple[str, str], set[str]] = {}
        for snapshot in self._snapshots:
            if snapshot.is_retired:
                continue
            for kind, fingerprint in _fingerprints(snapshot):
                groups.setdefault((kind, fingerprint), set()).add(snapshot.asset_id)
        matches = [
            DuplicateMatch(kind, fingerprint, tuple(sorted(ids)))
            for (kind, fingerprint), ids in groups.items()
            if len(ids) > 1 and (asset_id is None or asset_id in ids)
        ]
        return sorted(matches, key=lambda match: (match.kind, match.fingerprint, match.asset_ids))

    def aliases(self, asset_id: str) -> list[str]:
        """Other asset ids that share a hardware fingerprint with ``asset_id``."""
        aliases: set[str] = set()
        for match in self.duplicate_groups(asset_id):
            aliases.update(match.asset_ids)
        aliases.discard(asset_id)
        return sorted(aliases)

    def latest(self, asset_id: str) -> AssetSnapshot | None:
        """Most recent non-retired snapshot of ``asset_id``, or ``None``."""
        snapshots = [snapshot for snapshot in self.timeline(asset_id) if not snapshot.is_retired]
        return snapshots[-1] if snapshots else None

    def identity_verdict(self, asset_a: str, asset_b: str) -> IdentityVerdict:
        """Classify two recorded asset ids as same/ambiguous/distinct."""
        left, right = self.latest(asset_a), self.latest(asset_b)
        if left is None or right is None:
            return IdentityVerdict.DISTINCT
        return identity_verdict(left, right)

    def canonical_id(self, asset_id: str) -> str:
        """Resolve ``asset_id`` to one canonical id when identity is unambiguous.

        Only ``SAME`` verdicts (a matching MAC or serial) are merged, and the
        result is the lexicographically smallest id in the connected component
        so it is deterministic.  An ``AMBIGUOUS`` identity is returned unchanged:
        weak hints never silently merge two assets.
        """
        wanted = str(asset_id).strip()
        if wanted not in self.assets():
            return wanted
        component = {wanted}
        frontier = [wanted]
        while frontier:
            current = frontier.pop()
            for other in self.assets():
                if other in component:
                    continue
                if self.identity_verdict(current, other) is IdentityVerdict.SAME:
                    component.add(other)
                    frontier.append(other)
        return min(component)


    # ------------------------------------------------------------------ persistence
    def to_document(self) -> dict[str, Any]:
        ordered = sorted(
            self._snapshots,
            key=lambda snapshot: (snapshot.timestamp, snapshot.asset_id, snapshot.run_id),
        )
        return {
            "kind": "asset_history",
            "schema_version": SCHEMA_VERSION,
            "snapshots": [snapshot.to_dict() for snapshot in ordered],
        }

    def load(self, path: str | Path | None = None) -> None:
        target = Path(path) if path is not None else self.path
        if target is None:
            raise ValueError("no history path configured")
        document = read_json_document(target)
        if not isinstance(document, dict):
            raise ValueError(f"{target}: asset history must be a JSON object")
        version = document.get("schema_version", SCHEMA_VERSION)
        try:
            version_number = int(version)
        except (TypeError, ValueError) as exc:
            raise ValueError(f"{target}: invalid schema_version {version!r}") from exc
        if version_number != SCHEMA_VERSION:
            raise ValueError(
                f"{target}: unsupported asset history schema_version {version_number} "
                f"(supported: {SCHEMA_VERSION})"
            )
        entries = document.get("snapshots") or []
        if not isinstance(entries, list):
            raise ValueError(f"{target}: snapshots must be a list")
        loaded: list[AssetSnapshot] = []
        for index, entry in enumerate(entries):
            try:
                loaded.append(AssetSnapshot.from_dict(entry))
            except (TypeError, ValueError) as exc:
                raise ValueError(f"{target}: invalid snapshot at index {index}: {exc}") from exc
        self._snapshots = loaded
        self.path = target

    def save(self, path: str | Path | None = None) -> Path | None:
        target = Path(path) if path is not None else self.path
        if target is None:
            return None
        write_private_json(target, self.to_document())
        self.path = target
        return target

    # ------------------------------------------------------------------ internals
    def _field_changes(self, old: AssetSnapshot, new: AssetSnapshot) -> list[AssetChange]:
        changes: list[AssetChange] = []
        for name in IDENTITY_FIELDS:
            before = str(old.identity.get(name) or "")
            after = str(new.identity.get(name) or "")
            if before == after:
                continue
            changes.append(
                AssetChange(
                    asset_id=old.asset_id,
                    field=name,
                    old_value=before,
                    new_value=after,
                    run_a=old.run_id,
                    run_b=new.run_id,
                    change_type="firmware" if name == "firmware" else "identity",
                    lifecycle="changed",
                )
            )
        if old.service_set != new.service_set:
            changes.append(
                AssetChange(
                    asset_id=old.asset_id,
                    field="services",
                    old_value=[list(pair) for pair in old.service_set],
                    new_value=[list(pair) for pair in new.service_set],
                    run_a=old.run_id,
                    run_b=new.run_id,
                    change_type="services",
                    lifecycle="changed",
                )
            )
        if old.capabilities != new.capabilities:
            changes.append(
                AssetChange(
                    asset_id=old.asset_id,
                    field="capabilities",
                    old_value=list(old.capabilities),
                    new_value=list(new.capabilities),
                    run_a=old.run_id,
                    run_b=new.run_id,
                    change_type="services",
                    lifecycle="changed",
                )
            )
        if old.risk_posture != new.risk_posture:
            changes.append(
                AssetChange(
                    asset_id=old.asset_id,
                    field="risk_posture",
                    old_value=dict(old.risk_posture),
                    new_value=dict(new.risk_posture),
                    run_a=old.run_id,
                    run_b=new.run_id,
                    change_type="risk",
                    lifecycle="changed",
                )
            )
        return changes


def _fingerprints(snapshot: AssetSnapshot) -> list[tuple[str, str]]:
    """Pseudonymized fingerprints used for duplicate detection (never raw values)."""
    fingerprints: list[tuple[str, str]] = []
    for kind in PRIVATE_IDENTIFIERS:
        value = str(snapshot.identity.get(kind) or "")
        if value:
            fingerprints.append((kind, value))
    vendor = str(snapshot.identity.get("vendor") or "")
    model = str(snapshot.identity.get("model") or "")
    if model:
        fingerprints.append(("model", pseudonymize("model", f"{vendor}|{model}")))
    return fingerprints
