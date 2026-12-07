"""Correlation service: capture manifest/report -> asset-linked traffic record.

The service is the only place that ties identity resolution, record building
and the history journal together:

* :meth:`CorrelationService.correlate_manifest` links one capture manifest
  (and, when supplied, its traffic report) to asset identities.  Manifest
  asset ids come first, then stream-level ids from the report, then endpoint
  observations resolved through :class:`IdentityResolver`.
* :meth:`CorrelationService.correlate_capture` hashes the capture file first
  and refuses to link it when the hash does not match the report that claims
  to describe it.
* :meth:`CorrelationService.history` / :meth:`CorrelationService.diff` read the
  per-asset timeline back and compare two captures semantically.

A capture whose hash is unknown or unverifiable is never linked: the record
model itself requires a SHA-256 and the service raises
:class:`CorrelationIntegrityError` before touching the store.
"""

from __future__ import annotations

import ipaddress
from collections.abc import Iterable, Mapping
from datetime import datetime, timezone
from pathlib import Path
from typing import TYPE_CHECKING, Any

from ..analysis.models import TrafficReport
from ..capture.manifest import CaptureManifest, hash_capture_file
from .diff import diff_records
from .history import TrafficHistoryStore
from .identity import AssetMatch, IdentityEvidence, IdentityResolver
from .models import (
    CorrelationIdentityError,
    CorrelationIntegrityError,
    CorrelationLookupError,
    MatchConfidence,
    MediaStreamSummary,
    TrafficDiff,
    TrafficEndpoint,
    TrafficRecord,
    traffic_record_id,
)

if TYPE_CHECKING:
    from ...camera.hardware.models import StateSnapshot
    from ..reconstruction.models import ReconstructionReport

__all__ = ["CorrelationService"]


def _is_external(address: str) -> bool:
    """Whether ``address`` is a globally routable destination.

    Non-IP labels count as external: without resolution there is no local
    address to attach them to, and they are never treated as asset candidates.
    """
    try:
        parsed = ipaddress.ip_address(str(address).strip())
    except ValueError:
        return True
    return parsed.is_global


def _is_candidate(address: str) -> bool:
    """Whether an unmatched address is worth keeping as an ``unattributed:`` id.

    Multicast, broadcast/reserved and unspecified addresses are group or
    placeholder destinations, not identities: they are recorded as endpoints
    but never become asset candidates.
    """
    try:
        parsed = ipaddress.ip_address(str(address).strip())
    except ValueError:
        return False
    return not (
        parsed.is_global or parsed.is_multicast or parsed.is_reserved or parsed.is_unspecified
    )


def _attr(obj: Any, name: str, default: Any = "") -> Any:
    if isinstance(obj, Mapping):
        return obj.get(name, default)
    return getattr(obj, name, default)


def _report_endpoints(report: TrafficReport) -> tuple[TrafficEndpoint, ...]:
    """Every endpoint the report mentions, with its transport/protocol label."""
    found: dict[tuple[str, int, str], TrafficEndpoint] = {}

    def add(address: str, port: int, transport: str) -> None:
        item = TrafficEndpoint(address=address, port=port, transport=transport)
        found.setdefault((item.address, item.port, item.transport), item)

    for flow in report.flows:
        transport = flow.key.protocol_name
        add(flow.key.endpoint_a.address, flow.key.endpoint_a.port, transport)
        add(flow.key.endpoint_b.address, flow.key.endpoint_b.port, transport)
    for observation in report.observations:
        transport = observation.protocol
        add(observation.flow.endpoint_a.address, observation.flow.endpoint_a.port, transport)
        add(observation.flow.endpoint_b.address, observation.flow.endpoint_b.port, transport)
    for stream in report.streams:
        transport = stream.transport.value
        add(stream.source.address, stream.source.port, transport)
        add(stream.destination.address, stream.destination.port, transport)
    return tuple(sorted(found.values(), key=lambda item: item.sort_key))


def _one_endpoint_per_address(
    endpoints: tuple[TrafficEndpoint, ...],
) -> tuple[TrafficEndpoint, ...]:
    chosen: dict[str, TrafficEndpoint] = {}
    for endpoint in endpoints:
        chosen.setdefault(endpoint.address, endpoint)
    return tuple(sorted(chosen.values(), key=lambda item: item.sort_key))


def _server_endpoint(observation: Any) -> Any:
    key = observation.flow
    if getattr(observation.direction, "value", observation.direction) == "forward":
        return key.endpoint_b
    return key.endpoint_a


def _dns_observations(report: TrafficReport) -> tuple[str, ...]:
    facts: set[str] = set()
    for observation in report.observations:
        if observation.protocol != "dns":
            continue
        questions = observation.details.get("questions")
        if isinstance(questions, list):
            for question in questions:
                if not isinstance(question, Mapping):
                    continue
                name = str(question.get("name") or "").strip()
                if name:
                    kind = question.get("type_name") or question.get("type") or "?"
                    facts.add(f"query:{name}:{kind}")
        answers = observation.details.get("answers")
        if isinstance(answers, list):
            for answer in answers:
                if not isinstance(answer, Mapping):
                    continue
                name = str(answer.get("name") or "").strip()
                value = str(answer.get("value") or "").strip()
                if name:
                    kind = answer.get("type_name") or answer.get("type") or "?"
                    facts.add(f"answer:{name}:{kind}:{value}")
    return tuple(sorted(facts))


def _ntp_observations(report: TrafficReport) -> tuple[str, ...]:
    facts: set[str] = set()
    for observation in report.observations:
        if observation.protocol != "ntp":
            continue
        details = observation.details
        server = _server_endpoint(observation)
        facts.add(
            "peer:{address}:v{version}:{mode}:stratum={stratum}".format(
                address=getattr(server, "address", "?"),
                version=details.get("version", "?"),
                mode=details.get("mode", "?"),
                stratum=details.get("stratum", "?"),
            )
        )
    return tuple(sorted(facts))


def _finding_bucket(finding: Any) -> str:
    """Severity bucket of one finding.

    :class:`~kamkatz.network.analysis.models.TrafficFinding` has no severity
    field, so its category is used verbatim as the bucket.  A finding that does
    carry a severity (the core assessment model, or a mapping) is bucketed by
    that severity instead.  Nothing is mapped or invented.
    """
    if isinstance(finding, Mapping):
        label = finding.get("severity") or finding.get("category") or "unknown"
    else:
        label = getattr(finding, "severity", None) or getattr(finding, "category", None) or "unknown"
    text = str(getattr(label, "value", label)).strip().lower()
    return text or "unknown"


def _finding_counts(findings: Iterable[Any]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for finding in findings:
        bucket = _finding_bucket(finding)
        counts[bucket] = counts.get(bucket, 0) + 1
    return dict(sorted(counts.items()))


def _artifact_hashes(reconstruction: ReconstructionReport | None) -> tuple[str, ...]:
    if reconstruction is None:
        return ()
    hashes: set[str] = set()
    artifacts = _attr(reconstruction, "artifacts", ()) or ()
    for artifact in artifacts:
        sha = str(_attr(artifact, "sha256", "") or "").strip().lower()
        if sha:
            hashes.add(sha)
    aggregate = str(_attr(reconstruction, "artifact_sha256", "") or "").strip().lower()
    if aggregate:
        hashes.add(aggregate)
    return tuple(sorted(hashes))


def _hardware_refs(snapshots: Iterable[StateSnapshot]) -> tuple[str, ...]:
    refs: set[str] = set()
    for snapshot in snapshots:
        asset = str(_attr(snapshot, "asset_id", "") or "").strip()
        created = str(_attr(snapshot, "created_at", "") or "").strip()
        provider = str(_attr(snapshot, "provider", "") or "").strip()
        reference = f"{asset}@{created}" if created else asset
        if provider:
            reference = f"{reference}[{provider}]"
        if reference:
            refs.add(reference)
    return tuple(sorted(refs))


def _manifest_observation_point(manifest: CaptureManifest) -> str:
    source = manifest.source
    detail = source.interface_name_at_capture or source.interface_id
    point = source.type.value + (f":{detail}" if detail else "")
    if source.visibility_note:
        point = f"{point} ({source.visibility_note})"
    return point


def _report_observed_at(report: TrafficReport | None) -> str:
    if report is None or report.first_timestamp is None:
        return ""
    try:
        moment = datetime.fromtimestamp(float(report.first_timestamp), tz=timezone.utc)
    except (OverflowError, OSError, ValueError):
        return ""
    return moment.isoformat(timespec="seconds").replace("+00:00", "Z")


def _capture_id(report: TrafficReport | None, capture_sha256: str) -> str:
    if report is not None:
        for stream in report.streams:
            if stream.capture_id:
                return stream.capture_id
    return f"capture-{capture_sha256[:12]}"


class CorrelationService:
    """Correlate captures with assets and keep the per-asset traffic history."""

    def __init__(
        self,
        store: TrafficHistoryStore,
        resolver: IdentityResolver | Any | None = None,
    ) -> None:
        if not isinstance(store, TrafficHistoryStore):
            raise TypeError("store must be a TrafficHistoryStore")
        self.store = store
        self.resolver = resolver if isinstance(resolver, IdentityResolver) else IdentityResolver(resolver)

    # ------------------------------------------------------------------ correlating
    def correlate_manifest(
        self,
        manifest: CaptureManifest,
        report: TrafficReport | None = None,
        *,
        reconstruction: ReconstructionReport | None = None,
        hardware_snapshots: Iterable[StateSnapshot] = (),
    ) -> list[TrafficRecord]:
        """Link one manifest (and optional report) to asset identities.

        Returns a single-element list: one record per capture that carries every
        identity it was linked to.  The list shape allows a future split into one
        record per asset without changing callers.
        """
        if not isinstance(manifest, CaptureManifest):
            raise TypeError("manifest must be a CaptureManifest")
        if report is not None and not isinstance(report, TrafficReport):
            raise TypeError("report must be a TrafficReport")
        sha256 = str(manifest.integrity.sha256 or "").strip().lower()
        if not sha256:
            raise CorrelationIntegrityError(
                "capture manifest has no recorded sha256; refusing to link an unverified capture"
            )
        if report is not None:
            claimed = str(report.capture_sha256 or "").strip().lower()
            if claimed and claimed != sha256:
                raise CorrelationIntegrityError(
                    f"manifest hash {sha256[:12]} does not match the report's {claimed[:12]}; "
                    "refusing to link"
                )
        asset_ids, confidence = self._assets(manifest.asset_ids, report)
        record = self._build_record(
            capture_id=manifest.capture_id,
            capture_sha256=sha256,
            observed_at=manifest.timing.started_at,
            observation_point=_manifest_observation_point(manifest),
            asset_ids=asset_ids,
            asset_confidence=confidence,
            report=report,
            reconstruction=reconstruction,
            hardware_snapshots=hardware_snapshots,
        )
        self.store.link(record)
        return [record]

    def correlate_capture(
        self,
        path: str | Path,
        asset_ids: Iterable[str] = (),
        report: TrafficReport | None = None,
        *,
        reconstruction: ReconstructionReport | None = None,
        hardware_snapshots: Iterable[StateSnapshot] = (),
    ) -> TrafficRecord:
        """Hash ``path`` first, then link it (refusing any hash mismatch)."""
        if report is not None and not isinstance(report, TrafficReport):
            raise TypeError("report must be a TrafficReport")
        target = Path(path)
        try:
            sha256, _size = hash_capture_file(target)
        except OSError as exc:
            raise CorrelationIntegrityError(f"cannot read capture {target}: {exc}") from exc
        if report is not None:
            claimed = str(report.capture_sha256 or "").strip().lower()
            if claimed and claimed != sha256:
                raise CorrelationIntegrityError(
                    f"capture hash {sha256[:12]} does not match the report's {claimed[:12]}; "
                    "refusing to link"
                )
        assets, confidence = self._assets(asset_ids, report)
        record = self._build_record(
            capture_id=_capture_id(report, sha256),
            capture_sha256=sha256,
            observed_at=_report_observed_at(report),
            observation_point=f"import:{target.name}",
            asset_ids=assets,
            asset_confidence=confidence,
            report=report,
            reconstruction=reconstruction,
            hardware_snapshots=hardware_snapshots,
        )
        self.store.link(record)
        return record

    # ------------------------------------------------------------------ queries
    def history(self, asset_id: str, *, limit: int | None = None) -> list[TrafficRecord]:
        """Chronological traffic history for one asset id."""
        return self.store.records(asset_id, limit=limit)

    def diff(self, asset_id: str, from_capture: str, to_capture: str) -> TrafficDiff:
        """Semantic diff of two captures already recorded for ``asset_id``."""
        by_capture: dict[str, TrafficRecord] = {
            record.capture_id: record for record in self.store.records(asset_id)
        }
        before = by_capture.get(str(from_capture))
        if before is None:
            raise CorrelationLookupError(
                f"no traffic record for asset {asset_id!r} and capture {from_capture!r}"
            )
        after = by_capture.get(str(to_capture))
        if after is None:
            raise CorrelationLookupError(
                f"no traffic record for asset {asset_id!r} and capture {to_capture!r}"
            )
        return diff_records(before, after, asset_id=asset_id)

    # ------------------------------------------------------------------ rendering
    def render_summary(self, record: TrafficRecord) -> str:
        """Compact human-readable summary of one record (no terminal styling)."""
        if not isinstance(record, TrafficRecord):
            raise TypeError("record must be a TrafficRecord")
        assets = ", ".join(
            f"{asset} ({record.confidence(asset).value})" for asset in record.asset_ids
        )
        lines = [
            f"traffic {record.record_id}  capture {record.capture_id or '-'}  "
            f"sha256 {record.capture_short}",
            f"  observed: {record.observed_at or 'unknown'}  "
            f"from {record.observation_point or 'unknown'}",
            f"  assets: {assets or 'none'}",
            f"  endpoints: {len(record.endpoints)}  "
            f"protocols: {', '.join(record.protocols) or '-'}",
            f"  media streams: {len(record.media_streams)}  "
            f"external destinations: {len(record.external_destinations)}",
        ]
        if record.finding_counts:
            findings = ", ".join(f"{name}={count}" for name, count in record.finding_counts.items())
            lines.append(f"  findings: {findings}")
        if record.dns_observations:
            lines.append(f"  dns: {len(record.dns_observations)} observation(s)")
        if record.ntp_observations:
            lines.append(f"  ntp: {len(record.ntp_observations)} observation(s)")
        if record.reconstruction_artifacts:
            lines.append(f"  reconstruction artifacts: {len(record.reconstruction_artifacts)}")
        if record.hardware_snapshots:
            lines.append(f"  hardware snapshots: {len(record.hardware_snapshots)}")
        return "\n".join(lines)

    # ------------------------------------------------------------------ internals
    def _assets(
        self,
        seed_ids: Iterable[str],
        report: TrafficReport | None,
    ) -> tuple[tuple[str, ...], dict[str, str]]:
        ordered: dict[str, None] = {}
        confidence: dict[str, MatchConfidence] = {}

        def add(asset_id: str, level: MatchConfidence) -> None:
            asset = str(asset_id or "").strip()
            if not asset:
                return
            ordered.setdefault(asset, None)
            current = confidence.get(asset)
            if current is None or level.rank > current.rank:
                confidence[asset] = level

        for asset in seed_ids:
            add(asset, MatchConfidence.OPERATOR)
        if report is not None:
            for stream in report.streams:
                add(stream.asset_id, MatchConfidence.MEDIUM)
            for endpoint in _one_endpoint_per_address(_report_endpoints(report)):
                match: AssetMatch = self.resolver.resolve(
                    IdentityEvidence(
                        ip=endpoint.address,
                        port=endpoint.port,
                        protocol=endpoint.transport,
                    )
                )
                if match.attributed or _is_candidate(endpoint.address):
                    add(match.asset_id, match.confidence)
        return tuple(ordered), {asset: level.value for asset, level in sorted(confidence.items())}

    def _build_record(
        self,
        *,
        capture_id: str,
        capture_sha256: str,
        observed_at: str,
        observation_point: str,
        asset_ids: tuple[str, ...],
        asset_confidence: dict[str, str],
        report: TrafficReport | None,
        reconstruction: ReconstructionReport | None,
        hardware_snapshots: Iterable[StateSnapshot],
    ) -> TrafficRecord:
        if not asset_ids:
            raise CorrelationIdentityError(
                "capture has no asset identity to correlate; supply asset ids or a resolver"
            )
        endpoints = _report_endpoints(report) if report is not None else ()
        return TrafficRecord(
            record_id=traffic_record_id(capture_sha256, asset_ids),
            asset_ids=asset_ids,
            asset_confidence=asset_confidence,
            capture_id=capture_id,
            capture_sha256=capture_sha256,
            observed_at=observed_at,
            observation_point=observation_point,
            endpoints=endpoints,
            protocols=tuple(sorted({item.protocol for item in report.observations}))
            if report is not None
            else (),
            media_streams=tuple(MediaStreamSummary.from_record(item) for item in report.streams)
            if report is not None
            else (),
            external_destinations=tuple(
                sorted({item.address for item in endpoints if _is_external(item.address)})
            ),
            dns_observations=_dns_observations(report) if report is not None else (),
            ntp_observations=_ntp_observations(report) if report is not None else (),
            finding_counts=_finding_counts(report.findings) if report is not None else {},
            reconstruction_artifacts=_artifact_hashes(reconstruction),
            hardware_snapshots=_hardware_refs(hardware_snapshots),
        )
