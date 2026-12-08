"""Offline analyzer replay: re-run the analysis pipeline, never the wire.

This module reads a PCAP/PCAPNG, applies an optional time-range, conversation
or protocol selection, and re-runs exactly the same :class:`TrafficAnalyzer`
pipeline used for normal analysis.  ``speed`` only changes the *scheduling*
of the analysis (how fast the packets would be fed), never the evidence
timestamps or the packet/frame numbers stored in the report.

It deliberately has no access to the raw transmit service: there is no socket,
no subprocess and no import of :mod:`kamkatz.network.replay.network` here,
which the test suite enforces structurally.
"""

from __future__ import annotations

import json
import math
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from kamkatz.app.audit import AuditLog
from kamkatz.network.analysis.analyzer import TrafficAnalyzer, TrafficSelection
from kamkatz.network.analysis.models import stable_id
from kamkatz.network.capture.pcapng import PcapReader
from kamkatz.network.flows.models import Endpoint
from kamkatz.storage.io import read_json_document, write_private_json

from .jobs import audit_replay_operation
from .models import ReplayMode, ReplayValidationError

__all__ = [
    "OfflineComparison",
    "OfflineReplay",
    "OfflineReplayResult",
    "OfflineResultStore",
    "OfflineSelection",
    "ScheduledPacket",
    "parse_speed",
]


def parse_speed(text: str | float) -> float:
    """Parse ``"0.5x"``, ``"2"`` or ``1.5`` into a positive speed factor."""
    if isinstance(text, bool):
        raise ReplayValidationError("speed must be a positive number")
    if isinstance(text, (int, float)):
        value = float(text)
    else:
        token = str(text).strip().lower()
        if token.endswith("x"):
            token = token[:-1]
        try:
            value = float(token)
        except ValueError as exc:
            raise ReplayValidationError(f"invalid speed: {text!r}") from exc
    if not math.isfinite(value) or value <= 0:
        raise ReplayValidationError("speed must be a finite positive number")
    return value


@dataclass(frozen=True, slots=True)
class OfflineSelection:
    """Restrict analysis without touching the underlying evidence.

    The time range also restricts the pacing schedule; conversation and
    protocol filters restrict only which flows/parsers the analyzer reports.
    """

    from_timestamp: float | None = None
    to_timestamp: float | None = None
    protocols: frozenset[str] = frozenset()
    conversation: tuple[Endpoint, ...] = ()

    def __post_init__(self) -> None:
        for label in ("from_timestamp", "to_timestamp"):
            value = getattr(self, label)
            if value is None:
                continue
            if isinstance(value, bool) or not isinstance(value, (int, float)):
                raise ReplayValidationError(f"{label} must be a number")
            if not math.isfinite(float(value)):
                raise ReplayValidationError(f"{label} must be finite")
        if (
            self.from_timestamp is not None
            and self.to_timestamp is not None
            and self.from_timestamp > self.to_timestamp
        ):
            raise ReplayValidationError("from_timestamp must not be after to_timestamp")
        object.__setattr__(self, "protocols", frozenset(self.protocols or ()))
        object.__setattr__(self, "conversation", tuple(self.conversation or ()))

    def includes_timestamp(self, timestamp: float) -> bool:
        """Whether a capture timestamp falls inside the time range."""
        if self.from_timestamp is not None and timestamp < self.from_timestamp:
            return False
        return not (self.to_timestamp is not None and timestamp > self.to_timestamp)

    def to_traffic_selection(self) -> TrafficSelection:
        """Adapt to the analyzer's own selection type."""
        return TrafficSelection(
            from_timestamp=self.from_timestamp,
            to_timestamp=self.to_timestamp,
            protocols=self.protocols,
            conversation=self.conversation,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "from_timestamp": self.from_timestamp,
            "to_timestamp": self.to_timestamp,
            "protocols": sorted(self.protocols),
            "conversation": [endpoint.to_dict() for endpoint in self.conversation],
        }


@dataclass(frozen=True, slots=True)
class ScheduledPacket:
    """One selected packet and its replay delay at the requested speed."""

    index: int
    timestamp: float
    delay_seconds: float
    captured_len: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "index": self.index,
            "timestamp": self.timestamp,
            "delay_seconds": self.delay_seconds,
            "captured_len": self.captured_len,
        }


@dataclass(frozen=True, slots=True)
class OfflineReplayResult:
    """Deterministic result of one offline replay."""

    replay_id: str
    capture_sha256: str
    capture_format: str
    speed: float
    selection: OfflineSelection
    packet_count: int
    selected_packets: int
    first_timestamp: float | None
    last_timestamp: float | None
    observation_ids: tuple[str, ...]
    stream_ids: tuple[str, ...]
    finding_ids: tuple[str, ...]
    parser_versions: tuple[tuple[str, str], ...]
    schedule_seconds: float
    limitations: tuple[str, ...]
    report: Mapping[str, Any] = field(default_factory=dict)

    def all_result_ids(self) -> tuple[str, ...]:
        """Every evidence id, in stable order."""
        return tuple(
            sorted((*self.observation_ids, *self.stream_ids, *self.finding_ids))
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "replay_id": self.replay_id,
            "capture_sha256": self.capture_sha256,
            "capture_format": self.capture_format,
            "speed": self.speed,
            "selection": self.selection.to_dict(),
            "packet_count": self.packet_count,
            "selected_packets": self.selected_packets,
            "first_timestamp": self.first_timestamp,
            "last_timestamp": self.last_timestamp,
            "observations": list(self.observation_ids),
            "streams": list(self.stream_ids),
            "findings": list(self.finding_ids),
            "parser_versions": dict(self.parser_versions),
            "schedule_seconds": self.schedule_seconds,
            "limitations": list(self.limitations),
            "report": dict(self.report),
        }


@dataclass(frozen=True, slots=True)
class OfflineComparison:
    """Diff between two offline analyses of (possibly) the same capture."""

    prior_replay_id: str
    current_replay_id: str
    matched: tuple[str, ...]
    added: tuple[str, ...]
    removed: tuple[str, ...]
    changed_parser_versions: tuple[str, ...]

    @property
    def explainable(self) -> bool:
        """A diff is explainable when it is empty or parser versions changed."""
        return not (self.added or self.removed) or bool(self.changed_parser_versions)

    def to_dict(self) -> dict[str, Any]:
        return {
            "prior_replay_id": self.prior_replay_id,
            "current_replay_id": self.current_replay_id,
            "matched": list(self.matched),
            "added": list(self.added),
            "removed": list(self.removed),
            "changed_parser_versions": list(self.changed_parser_versions),
            "explainable": self.explainable,
        }


class OfflineReplay:
    """Re-runs the analysis pipeline over one capture; never transmits.

    When an :class:`~kamkatz.app.audit.AuditLog` is supplied every analysis run
    appends one audit record carrying the capture hash, selection, speed,
    parser/data-pack versions and replay id.  Auditing never touches the
    network; it only appends an in-memory record.
    """

    def __init__(
        self,
        *,
        analyzer: TrafficAnalyzer | None = None,
        audit: AuditLog | None = None,
        operator: str = "",
    ) -> None:
        self._analyzer = analyzer or TrafficAnalyzer()
        self._audit = audit
        self._operator = operator

    def run(
        self,
        capture_path: str | Path,
        *,
        selection: OfflineSelection | None = None,
        speed: float = 1.0,
    ) -> OfflineReplayResult:
        """Analyze ``capture_path`` and return a deterministic result."""
        effective = selection or OfflineSelection()
        pace = parse_speed(speed)
        report = self._analyzer.analyze(
            capture_path, selection=effective.to_traffic_selection()
        )
        schedule = self.schedule(capture_path, selection=effective, speed=pace)
        parser_versions = tuple(sorted(report.parser_versions.items()))
        replay_id = stable_id(
            "replay",
            report.capture_sha256,
            effective.to_dict(),
            parser_versions,
        )
        result = OfflineReplayResult(
            replay_id=replay_id,
            capture_sha256=report.capture_sha256,
            capture_format=report.capture_format,
            speed=pace,
            selection=effective,
            packet_count=report.packets,
            selected_packets=len(schedule),
            first_timestamp=report.first_timestamp,
            last_timestamp=report.last_timestamp,
            observation_ids=tuple(item.observation_id for item in report.observations),
            stream_ids=tuple(item.stream_id for item in report.streams),
            finding_ids=tuple(item.finding_id for item in report.findings),
            parser_versions=parser_versions,
            schedule_seconds=schedule[-1].delay_seconds if schedule else 0.0,
            limitations=tuple(report.limitations),
            report=report.to_dict(),
        )
        audit_replay_operation(
            self._audit,
            mode=ReplayMode.OFFLINE,
            action="offline-analysis",
            outcome=(
                f"analyzed {result.packet_count} packets "
                f"({result.selected_packets} selected at {result.speed:g}x)"
            ),
            source_capture_hash=result.capture_sha256,
            operator=self._operator,
            target=str(capture_path),
            parameters={
                "replay_id": result.replay_id,
                "selection": result.selection.to_dict(),
                "speed": result.speed,
                "parser_versions": dict(result.parser_versions),
                "packets": result.packet_count,
                "selected_packets": result.selected_packets,
            },
        )
        return result

    def schedule(
        self,
        capture_path: str | Path,
        *,
        selection: OfflineSelection | None = None,
        speed: float = 1.0,
    ) -> tuple[ScheduledPacket, ...]:
        """Pacing plan for the selected packets; evidence timestamps unchanged.

        ``delay_seconds`` is the offset from the first selected packet divided
        by ``speed``.  No sleeping happens here - the caller decides whether to
        honor the delays.
        """
        effective = selection or OfflineSelection()
        pace = parse_speed(speed)
        reader = PcapReader(capture_path)
        scheduled: list[ScheduledPacket] = []
        first_timestamp: float | None = None
        for record in reader:
            if not effective.includes_timestamp(record.timestamp):
                continue
            if first_timestamp is None:
                first_timestamp = record.timestamp
            scheduled.append(
                ScheduledPacket(
                    index=record.index,
                    timestamp=record.timestamp,
                    delay_seconds=(record.timestamp - first_timestamp) / pace,
                    captured_len=record.captured_len,
                )
            )
        return tuple(scheduled)

    def compare(
        self,
        capture_path: str | Path,
        prior: OfflineReplayResult | Mapping[str, Any],
        *,
        selection: OfflineSelection | None = None,
        speed: float = 1.0,
    ) -> OfflineComparison:
        """Diff a fresh analysis against a prior result document."""
        current = self.run(capture_path, selection=selection, speed=speed)
        if isinstance(prior, OfflineReplayResult):
            prior_id = prior.replay_id
            prior_versions = dict(prior.parser_versions)
            prior_ids = set(prior.all_result_ids())
        else:
            prior_id = str(prior.get("replay_id", ""))
            raw_versions = prior.get("parser_versions", {})
            prior_versions = (
                {str(key): str(value) for key, value in raw_versions.items()}
                if isinstance(raw_versions, Mapping)
                else {}
            )
            prior_ids = {
                str(item)
                for key in ("observations", "streams", "findings")
                for item in prior.get(key, ())
            }
        current_ids = set(current.all_result_ids())
        current_versions = dict(current.parser_versions)
        changed = tuple(
            sorted(
                f"{key}: {prior_versions.get(key, '<absent>')} -> {current_versions[key]}"
                for key in current_versions
                if prior_versions.get(key) != current_versions[key]
            )
        )
        return OfflineComparison(
            prior_replay_id=prior_id,
            current_replay_id=current.replay_id,
            matched=tuple(sorted(prior_ids & current_ids)),
            added=tuple(sorted(current_ids - prior_ids)),
            removed=tuple(sorted(prior_ids - current_ids)),
            changed_parser_versions=changed,
        )


class OfflineResultStore:
    """Private JSON store for offline results so a later run can be compared."""

    def __init__(self, root: str | Path) -> None:
        self.root = Path(root)
        self._results_dir = self.root / "offline"

    @property
    def results_dir(self) -> Path:
        """Directory holding one document per offline replay id."""
        return self._results_dir

    def save(self, result: OfflineReplayResult) -> Path:
        """Persist one result as ``0600`` JSON and return its path."""
        if not isinstance(result, OfflineReplayResult):
            raise ReplayValidationError("only OfflineReplayResult values can be saved")
        return write_private_json(self._results_dir / f"{result.replay_id}.json", result.to_dict())

    def load(self, replay_id: str) -> Mapping[str, Any]:
        """Load a prior result document by id."""
        if not replay_id or any(char in replay_id for char in "/\\") or ".." in replay_id:
            raise ReplayValidationError(f"invalid replay id: {replay_id!r}")
        path = self._results_dir / f"{replay_id}.json"
        if not path.is_file():
            raise ReplayValidationError(f"unknown offline replay result: {replay_id!r}")
        document = read_json_document(path)
        if not isinstance(document, Mapping):
            raise ReplayValidationError(f"offline result {path} is not a JSON object")
        return document

    def list_ids(self) -> list[str]:
        """Every stored replay id, sorted."""
        if not self._results_dir.is_dir():
            return []
        ids: list[str] = []
        for path in sorted(self._results_dir.glob("*.json")):
            try:
                document = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                continue
            if isinstance(document, Mapping) and document.get("replay_id"):
                ids.append(str(document["replay_id"]))
        return ids
