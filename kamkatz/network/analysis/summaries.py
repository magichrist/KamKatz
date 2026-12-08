"""Deterministic analysis outputs derived from a :class:`TrafficReport`.

The report is the evidence-preserving record; this module projects it into the
camera-relevant views blueprint 05 section 6 asks for: conversations and
endpoint pairs, protocol distribution, time series and periodicity, outbound
destinations, DNS/NTP dependencies, RTSP sessions and methods, media streams,
TCP health, camera-to-NVR relationships, cleartext credential exposure and
capture completeness.

Every projection is a pure function of the report plus explicit options.  No
clock is read, every collection is sorted and no identifier depends on
iteration order, so the same report always yields byte-identical JSON.

Credential exposure is never inferred: it is emitted only when an authorization
header is actually visible in cleartext *and* the caller states the engagement
authorizes reporting it.
"""

from __future__ import annotations

import ipaddress
import itertools
from dataclasses import dataclass, field
from typing import Any

from ..flows.models import Endpoint, Flow, FlowKey
from .models import MediaStreamRecord, ProtocolObservation, TrafficReport

__all__ = [
    "CaptureCompleteness",
    "ConversationSummary",
    "CredentialExposure",
    "DnsDependency",
    "EndpointPairSummary",
    "MediaStreamSummary",
    "NtpDependency",
    "OutboundDestination",
    "PeriodicityHint",
    "ProtocolCount",
    "RecorderRelationship",
    "TcpHealthSummary",
    "TimeBucket",
    "TimeSeriesSummary",
    "TimelineEvent",
    "TrafficSummaries",
    "summarize",
]

#: Constant, honest statement about what a switched network hides.
VISIBILITY_NOTE = (
    "On switched Ethernet, unicast camera-to-NVR traffic is only visible at a "
    "mirror/SPAN port, TAP or another legitimate observation point; promiscuous "
    "mode does not bypass switching."
)


def _is_private(address: str) -> bool:
    try:
        parsed = ipaddress.ip_address(address)
    except ValueError:
        return False
    return parsed.is_private or parsed.is_loopback or parsed.is_link_local or parsed.is_unspecified


def _is_external(address: str) -> bool:
    try:
        parsed = ipaddress.ip_address(address)
    except ValueError:
        return False
    return not (
        parsed.is_private
        or parsed.is_loopback
        or parsed.is_link_local
        or parsed.is_multicast
        or parsed.is_reserved
        or parsed.is_unspecified
    )


def _flow_sort_key(flow: Flow) -> tuple[object, ...]:
    return (
        flow.key.endpoint_a.sort_key,
        flow.key.endpoint_b.sort_key,
        flow.key.transport,
        -1 if flow.key.vlan is None else flow.key.vlan,
    )


def _observation_sort_key(item: ProtocolObservation) -> tuple[object, ...]:
    first = item.packet_refs[0].index if item.packet_refs else -1
    return (first, item.stream_offset, item.parser_id, item.observation_id)


_DNS_PORTS = frozenset({53, 5353})
_NTP_PORTS = frozenset({123, 1123})
_RTSP_PORTS = frozenset({554, 8554, 10554})
_HTTP_PORTS = frozenset({80, 88, 443, 8000, 8001, 8080, 8081, 8443, 8888})


def _client_and_server(
    observation: ProtocolObservation, service_ports: frozenset[int]
) -> tuple[Endpoint, Endpoint]:
    """Identify client/server by well-known port, falling back to direction."""
    first, second = observation.flow.endpoint_a, observation.flow.endpoint_b
    if first.port in service_ports and second.port not in service_ports:
        return second, first
    if second.port in service_ports and first.port not in service_ports:
        return first, second
    if observation.direction.value == "forward":
        return first, second
    return second, first


def _normalized_addresses(values: frozenset[str]) -> frozenset[str]:
    """Normalize caller-supplied address sets the same way endpoints are."""
    normalized: set[str] = set()
    for value in values:
        try:
            normalized.add(str(ipaddress.ip_address(str(value).strip())))
        except ValueError:
            normalized.add(str(value))
    return frozenset(normalized)


# --------------------------------------------------------------------- models


@dataclass(frozen=True, slots=True)
class ConversationSummary:
    """One bidirectional conversation with reassembly and TCP counters."""

    endpoint_a: Endpoint
    endpoint_b: Endpoint
    transport: int
    protocol: str
    vlan: int | None
    packets: int
    bytes: int
    duration: float
    forward_packets: int
    reverse_packets: int
    retransmissions: int
    out_of_order: int
    gaps: int
    resets: int
    first_timestamp: float
    last_timestamp: float

    def to_dict(self) -> dict[str, Any]:
        return {
            "endpoint_a": self.endpoint_a.to_dict(),
            "endpoint_b": self.endpoint_b.to_dict(),
            "transport": self.transport,
            "protocol": self.protocol,
            "vlan": self.vlan,
            "packets": self.packets,
            "bytes": self.bytes,
            "duration": round(self.duration, 6),
            "forward_packets": self.forward_packets,
            "reverse_packets": self.reverse_packets,
            "retransmissions": self.retransmissions,
            "out_of_order": self.out_of_order,
            "gaps": self.gaps,
            "resets": self.resets,
            "first_timestamp": self.first_timestamp,
            "last_timestamp": self.last_timestamp,
        }


@dataclass(frozen=True, slots=True)
class EndpointPairSummary:
    """Unique address pair with the protocols and volume exchanged."""

    address_a: str
    address_b: str
    protocols: tuple[str, ...]
    conversations: int
    packets: int
    bytes: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "address_a": self.address_a,
            "address_b": self.address_b,
            "protocols": list(self.protocols),
            "conversations": self.conversations,
            "packets": self.packets,
            "bytes": self.bytes,
        }


@dataclass(frozen=True, slots=True)
class ProtocolCount:
    """Protocol distribution entry."""

    protocol: str
    observations: int
    packets: int
    parsers: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "protocol": self.protocol,
            "observations": self.observations,
            "packets": self.packets,
            "parsers": list(self.parsers),
        }


@dataclass(frozen=True, slots=True)
class TimeBucket:
    """One fixed-width time bucket of protocol observations."""

    index: int
    start: float
    end: float
    observations: int
    packets: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "index": self.index,
            "start": self.start,
            "end": self.end,
            "observations": self.observations,
            "packets": self.packets,
        }


@dataclass(frozen=True, slots=True)
class PeriodicityHint:
    """A repeated inter-arrival interval for one protocol (heuristic)."""

    protocol: str
    interval_seconds: float
    occurrences: int
    confidence: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "protocol": self.protocol,
            "interval_seconds": self.interval_seconds,
            "occurrences": self.occurrences,
            "confidence": self.confidence,
        }


@dataclass(frozen=True, slots=True)
class TimeSeriesSummary:
    """Bucketed observation counts plus periodicity hints."""

    bucket_seconds: float
    basis: str
    start: float | None
    end: float | None
    buckets: tuple[TimeBucket, ...]
    periodicity: tuple[PeriodicityHint, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "bucket_seconds": self.bucket_seconds,
            "basis": self.basis,
            "start": self.start,
            "end": self.end,
            "buckets": [bucket.to_dict() for bucket in self.buckets],
            "periodicity": [hint.to_dict() for hint in self.periodicity],
        }


@dataclass(frozen=True, slots=True)
class TimelineEvent:
    """One timestamped protocol event for a capture timeline."""

    timestamp: float
    packet_index: int
    protocol: str
    parser: str
    summary: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "timestamp": self.timestamp,
            "packet_index": self.packet_index,
            "protocol": self.protocol,
            "parser": self.parser,
            "summary": self.summary,
        }


@dataclass(frozen=True, slots=True)
class OutboundDestination:
    """An external address a local device talked to."""

    address: str
    conversations: int
    packets: int
    bytes: int
    protocols: tuple[str, ...]
    ports: tuple[int, ...]
    first_timestamp: float
    last_timestamp: float
    in_baseline: bool | None
    unexpected: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "address": self.address,
            "conversations": self.conversations,
            "packets": self.packets,
            "bytes": self.bytes,
            "protocols": list(self.protocols),
            "ports": list(self.ports),
            "first_timestamp": self.first_timestamp,
            "last_timestamp": self.last_timestamp,
            "in_baseline": self.in_baseline,
            "unexpected": self.unexpected,
        }


@dataclass(frozen=True, slots=True)
class DnsDependency:
    """One resolved name, its addresses and the clients that asked."""

    name: str
    addresses: tuple[str, ...]
    queries: int
    responses: int
    clients: tuple[str, ...]
    first_timestamp: float
    last_timestamp: float

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "addresses": list(self.addresses),
            "queries": self.queries,
            "responses": self.responses,
            "clients": list(self.clients),
            "first_timestamp": self.first_timestamp,
            "last_timestamp": self.last_timestamp,
        }


@dataclass(frozen=True, slots=True)
class NtpDependency:
    """NTP server and the clients that synchronized with it."""

    server: str
    clients: tuple[str, ...]
    messages: int
    strata: tuple[int, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "server": self.server,
            "clients": list(self.clients),
            "messages": self.messages,
            "strata": list(self.strata),
        }


@dataclass(frozen=True, slots=True)
class RtspSessionSummary:
    """One RTSP conversation/session with its methods and transports."""

    session: str
    client: Endpoint
    server: Endpoint
    methods: tuple[str, ...]
    status_codes: tuple[int, ...]
    transports: tuple[str, ...]
    observations: int
    first_timestamp: float
    last_timestamp: float

    def to_dict(self) -> dict[str, Any]:
        return {
            "session": self.session,
            "client": self.client.to_dict(),
            "server": self.server.to_dict(),
            "methods": list(self.methods),
            "status_codes": list(self.status_codes),
            "transports": list(self.transports),
            "observations": self.observations,
            "first_timestamp": self.first_timestamp,
            "last_timestamp": self.last_timestamp,
        }


@dataclass(frozen=True, slots=True)
class MediaStreamSummary:
    """Compact projection of one :class:`MediaStreamRecord`."""

    stream_id: str
    source: Endpoint
    destination: Endpoint
    ssrc: int | None
    payload_type: int | None
    codec: str
    packets: int
    sequence_gaps: int
    reordered: int
    duplicates: int
    reconstruction: str
    rtsp_session: str

    @classmethod
    def from_record(cls, record: MediaStreamRecord) -> MediaStreamSummary:
        return cls(
            stream_id=record.stream_id,
            source=record.source,
            destination=record.destination,
            ssrc=record.ssrc,
            payload_type=record.payload_type,
            codec=record.codec,
            packets=record.packets,
            sequence_gaps=record.sequence_gaps,
            reordered=record.reordered,
            duplicates=record.duplicates,
            reconstruction=record.reconstruction.value,
            rtsp_session=record.rtsp_session,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "stream_id": self.stream_id,
            "source": self.source.to_dict(),
            "destination": self.destination.to_dict(),
            "ssrc": self.ssrc,
            "payload_type": self.payload_type,
            "codec": self.codec,
            "packets": self.packets,
            "sequence_gaps": self.sequence_gaps,
            "reordered": self.reordered,
            "duplicates": self.duplicates,
            "reconstruction": self.reconstruction,
            "rtsp_session": self.rtsp_session,
        }


@dataclass(frozen=True, slots=True)
class TcpHealthSummary:
    """TCP-specific timing and reliability counters for one conversation."""

    endpoint_a: Endpoint
    endpoint_b: Endpoint
    packets: int
    retransmissions: int
    out_of_order: int
    gaps: int
    resets: int
    duration: float

    def to_dict(self) -> dict[str, Any]:
        return {
            "endpoint_a": self.endpoint_a.to_dict(),
            "endpoint_b": self.endpoint_b.to_dict(),
            "packets": self.packets,
            "retransmissions": self.retransmissions,
            "out_of_order": self.out_of_order,
            "gaps": self.gaps,
            "resets": self.resets,
            "duration": round(self.duration, 6),
        }


@dataclass(frozen=True, slots=True)
class RecorderRelationship:
    """Observed camera-to-recorder/VMS relationship."""

    endpoint_a: str
    endpoint_b: str
    camera: str
    recorder: str
    protocols: tuple[str, ...]
    ports: tuple[int, ...]
    conversations: int
    basis: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "endpoint_a": self.endpoint_a,
            "endpoint_b": self.endpoint_b,
            "camera": self.camera,
            "recorder": self.recorder,
            "protocols": list(self.protocols),
            "ports": list(self.ports),
            "conversations": self.conversations,
            "basis": self.basis,
        }


@dataclass(frozen=True, slots=True)
class CredentialExposure:
    """A visible cleartext authorization header (value always redacted)."""

    protocol: str
    client: Endpoint
    server: Endpoint
    header: str
    observations: int
    packet_indexes: tuple[int, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "protocol": self.protocol,
            "client": self.client.to_dict(),
            "server": self.server.to_dict(),
            "header": self.header,
            "value": "[REDACTED]",
            "observations": self.observations,
            "packet_indexes": list(self.packet_indexes),
        }


@dataclass(frozen=True, slots=True)
class CaptureCompleteness:
    """Whether the capture can support conclusions and where it is blind."""

    status: str
    packets: int
    bytes: int
    interfaces: int
    truncated: bool
    blind_spots: tuple[str, ...]
    visibility_note: str = VISIBILITY_NOTE

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "packets": self.packets,
            "bytes": self.bytes,
            "interfaces": self.interfaces,
            "truncated": self.truncated,
            "blind_spots": list(self.blind_spots),
            "visibility_note": self.visibility_note,
        }


@dataclass(slots=True)
class TrafficSummaries:
    """All analysis outputs for one report, deterministically ordered."""

    capture_sha256: str
    conversations: tuple[ConversationSummary, ...] = ()
    endpoint_pairs: tuple[EndpointPairSummary, ...] = ()
    protocol_distribution: tuple[ProtocolCount, ...] = ()
    time_series: TimeSeriesSummary | None = None
    timeline: tuple[TimelineEvent, ...] = ()
    outbound_destinations: tuple[OutboundDestination, ...] = ()
    dns_dependencies: tuple[DnsDependency, ...] = ()
    ntp_dependencies: tuple[NtpDependency, ...] = ()
    rtsp_sessions: tuple[RtspSessionSummary, ...] = ()
    rtsp_methods: tuple[tuple[str, int], ...] = ()
    media_streams: tuple[MediaStreamSummary, ...] = ()
    tcp_health: tuple[TcpHealthSummary, ...] = ()
    recorder_relationships: tuple[RecorderRelationship, ...] = ()
    credential_exposures: tuple[CredentialExposure, ...] = ()
    completeness: CaptureCompleteness | None = None
    notes: tuple[str, ...] = field(default_factory=tuple)

    def to_dict(self) -> dict[str, Any]:
        return {
            "capture_sha256": self.capture_sha256,
            "conversations": [item.to_dict() for item in self.conversations],
            "endpoint_pairs": [item.to_dict() for item in self.endpoint_pairs],
            "protocol_distribution": [item.to_dict() for item in self.protocol_distribution],
            "time_series": None if self.time_series is None else self.time_series.to_dict(),
            "timeline": [item.to_dict() for item in self.timeline],
            "outbound_destinations": [item.to_dict() for item in self.outbound_destinations],
            "dns_dependencies": [item.to_dict() for item in self.dns_dependencies],
            "ntp_dependencies": [item.to_dict() for item in self.ntp_dependencies],
            "rtsp_sessions": [item.to_dict() for item in self.rtsp_sessions],
            "rtsp_methods": [{"method": name, "count": count} for name, count in self.rtsp_methods],
            "media_streams": [item.to_dict() for item in self.media_streams],
            "tcp_health": [item.to_dict() for item in self.tcp_health],
            "recorder_relationships": [item.to_dict() for item in self.recorder_relationships],
            "credential_exposures": [item.to_dict() for item in self.credential_exposures],
            "completeness": None if self.completeness is None else self.completeness.to_dict(),
            "notes": list(self.notes),
        }


# ------------------------------------------------------------------- builders


def _conversation(flow: Flow) -> ConversationSummary:
    reassembly = flow.reassembly or {}
    directions = reassembly.get("directions") if isinstance(reassembly, dict) else None
    retransmissions = out_of_order = gaps = 0
    if isinstance(directions, dict):
        for state in directions.values():
            if not isinstance(state, dict):
                continue
            retransmissions += int(state.get("retransmissions", 0) or 0)
            out_of_order += int(state.get("out_of_order", 0) or 0)
            gaps += len(state.get("gaps", []) or [])
    resets = int(reassembly.get("tcp_resets", 0) or 0) if isinstance(reassembly, dict) else 0
    return ConversationSummary(
        endpoint_a=flow.key.endpoint_a,
        endpoint_b=flow.key.endpoint_b,
        transport=flow.key.transport,
        protocol=flow.key.protocol_name,
        vlan=flow.key.vlan,
        packets=flow.packet_count,
        bytes=flow.byte_count,
        duration=flow.duration,
        forward_packets=flow.forward_packets,
        reverse_packets=flow.reverse_packets,
        retransmissions=retransmissions,
        out_of_order=out_of_order,
        gaps=gaps,
        resets=resets,
        first_timestamp=flow.first_timestamp,
        last_timestamp=flow.last_timestamp,
    )


def _endpoint_pairs(flows: list[Flow]) -> tuple[EndpointPairSummary, ...]:
    grouped: dict[tuple[str, str], list[Flow]] = {}
    for flow in flows:
        first = flow.key.endpoint_a.address
        second = flow.key.endpoint_b.address
        pair = (first, second) if first <= second else (second, first)
        grouped.setdefault(pair, []).append(flow)
    result: list[EndpointPairSummary] = []
    for pair in sorted(grouped):
        items = grouped[pair]
        result.append(
            EndpointPairSummary(
                address_a=pair[0],
                address_b=pair[1],
                protocols=tuple(sorted({flow.key.protocol_name for flow in items})),
                conversations=len(items),
                packets=sum(flow.packet_count for flow in items),
                bytes=sum(flow.byte_count for flow in items),
            )
        )
    return tuple(result)


def _protocol_distribution(
    observations: list[ProtocolObservation],
) -> tuple[ProtocolCount, ...]:
    grouped: dict[str, list[ProtocolObservation]] = {}
    for item in observations:
        grouped.setdefault(item.protocol, []).append(item)
    result: list[ProtocolCount] = []
    for protocol in sorted(grouped):
        items = grouped[protocol]
        packet_indexes: set[int] = set()
        for item in items:
            packet_indexes.update(ref.index for ref in item.packet_refs)
        result.append(
            ProtocolCount(
                protocol=protocol,
                observations=len(items),
                packets=len(packet_indexes),
                parsers=tuple(sorted({item.parser_id for item in items})),
            )
        )
    return tuple(result)


def _time_series(
    observations: list[ProtocolObservation], bucket_seconds: float
) -> TimeSeriesSummary:
    points: list[tuple[int, float, str]] = []
    for item in observations:
        for ref in item.packet_refs:
            points.append((ref.index, ref.timestamp, item.protocol))
    if not points:
        return TimeSeriesSummary(
            bucket_seconds=bucket_seconds,
            basis="protocol_observations",
            start=None,
            end=None,
            buckets=(),
            periodicity=(),
        )
    start = min(timestamp for _, timestamp, _ in points)
    end = max(timestamp for _, timestamp, _ in points)
    width = max(bucket_seconds, 0.001)
    counts: dict[int, list[tuple[int, str]]] = {}
    for index, timestamp, protocol in points:
        bucket = int((timestamp - start) // width)
        counts.setdefault(bucket, []).append((index, protocol))
    buckets: list[TimeBucket] = []
    for bucket in sorted(counts):
        entries = counts[bucket]
        buckets.append(
            TimeBucket(
                index=bucket,
                start=start + bucket * width,
                end=start + (bucket + 1) * width,
                observations=len(entries),
                packets=len({index for index, _ in entries}),
            )
        )
    return TimeSeriesSummary(
        bucket_seconds=width,
        basis="protocol_observations",
        start=start,
        end=end,
        buckets=tuple(buckets),
        periodicity=_periodicity(observations),
    )


def _timeline(observations: list[ProtocolObservation]) -> tuple[TimelineEvent, ...]:
    events: list[TimelineEvent] = []
    for item in observations:
        if not item.packet_refs:
            continue
        ref = item.packet_refs[0]
        events.append(
            TimelineEvent(
                timestamp=ref.timestamp,
                packet_index=ref.index,
                protocol=item.protocol,
                parser=item.parser_id,
                summary=item.summary,
            )
        )
    events.sort(key=lambda event: (event.timestamp, event.packet_index, event.protocol, event.summary))
    return tuple(events)


def _periodicity(observations: list[ProtocolObservation]) -> tuple[PeriodicityHint, ...]:
    by_protocol: dict[str, list[float]] = {}
    for item in observations:
        for ref in item.packet_refs:
            by_protocol.setdefault(item.protocol, []).append(ref.timestamp)
    hints: list[PeriodicityHint] = []
    for protocol in sorted(by_protocol):
        timestamps = sorted(set(by_protocol[protocol]))
        if len(timestamps) < 3:
            continue
        deltas = [round(second - first, 3) for first, second in itertools.pairwise(timestamps)]
        positive = [delta for delta in deltas if delta >= 0.05]
        if not positive:
            continue
        frequency: dict[float, int] = {}
        for delta in positive:
            frequency[delta] = frequency.get(delta, 0) + 1
        interval, occurrences = max(sorted(frequency.items()), key=lambda item: item[1])
        if occurrences < 2:
            continue
        close = [delta for delta in positive if abs(delta - interval) <= max(0.05, interval * 0.02)]
        mean = sum(close) / len(close)
        spread = (sum((delta - mean) ** 2 for delta in close) / len(close)) ** 0.5
        variation = spread / mean if mean else 1.0
        if variation > 0.25:
            continue
        if occurrences >= 4 and variation <= 0.1:
            confidence = "high"
        elif occurrences >= 3:
            confidence = "medium"
        else:
            confidence = "low"
        hints.append(
            PeriodicityHint(
                protocol=protocol,
                interval_seconds=interval,
                occurrences=occurrences,
                confidence=confidence,
            )
        )
    hints.sort(key=lambda item: (item.protocol, item.interval_seconds))
    return tuple(hints)


def _outbound_destinations(
    flows: list[Flow], baseline: frozenset[str]
) -> tuple[OutboundDestination, ...]:
    grouped: dict[str, list[tuple[Flow, Endpoint]]] = {}
    for flow in flows:
        for local, remote in (
            (flow.key.endpoint_a, flow.key.endpoint_b),
            (flow.key.endpoint_b, flow.key.endpoint_a),
        ):
            if _is_private(local.address) and _is_external(remote.address):
                grouped.setdefault(remote.address, []).append((flow, remote))
    result: list[OutboundDestination] = []
    for address in sorted(grouped):
        items = grouped[address]
        unique_flows = list({flow.key: flow for flow, _ in items}.values())
        in_baseline: bool | None = None if not baseline else address in baseline
        result.append(
            OutboundDestination(
                address=address,
                conversations=len(unique_flows),
                packets=sum(flow.packet_count for flow in unique_flows),
                bytes=sum(flow.byte_count for flow in unique_flows),
                protocols=tuple(sorted({flow.key.protocol_name for flow in unique_flows})),
                ports=tuple(sorted({endpoint.port for _, endpoint in items if endpoint.port})),
                first_timestamp=min(flow.first_timestamp for flow in unique_flows),
                last_timestamp=max(flow.last_timestamp for flow in unique_flows),
                in_baseline=in_baseline,
                unexpected=in_baseline is False,
            )
        )
    return tuple(result)


def _dns_dependencies(observations: list[ProtocolObservation]) -> tuple[DnsDependency, ...]:
    grouped: dict[str, dict[str, Any]] = {}
    for item in observations:
        if item.protocol != "dns":
            continue
        questions = item.details.get("questions")
        names: list[str] = []
        if isinstance(questions, list):
            for question in questions:
                if isinstance(question, dict) and question.get("name"):
                    names.append(str(question["name"]))
        answers = item.details.get("answers")
        addresses: set[str] = set()
        if isinstance(answers, list):
            for answer in answers:
                if not isinstance(answer, dict):
                    continue
                value = str(answer.get("value", ""))
                try:
                    ipaddress.ip_address(value)
                except ValueError:
                    continue
                addresses.add(value)
        client = _client_and_server(item, _DNS_PORTS)[0].address
        response = bool(item.details.get("response"))
        for name in names:
            entry = grouped.setdefault(
                name,
                {
                    "addresses": set(),
                    "queries": 0,
                    "responses": 0,
                    "clients": set(),
                    "first": None,
                    "last": None,
                },
            )
            entry["addresses"].update(addresses)
            entry["clients"].add(client)
            entry["responses" if response else "queries"] += 1
            timestamps = [ref.timestamp for ref in item.packet_refs]
            if timestamps:
                low, high = min(timestamps), max(timestamps)
                entry["first"] = low if entry["first"] is None else min(entry["first"], low)
                entry["last"] = high if entry["last"] is None else max(entry["last"], high)
    result: list[DnsDependency] = []
    for name in sorted(grouped):
        entry = grouped[name]
        result.append(
            DnsDependency(
                name=name,
                addresses=tuple(sorted(entry["addresses"])),
                queries=int(entry["queries"]),
                responses=int(entry["responses"]),
                clients=tuple(sorted(entry["clients"])),
                first_timestamp=float(entry["first"] or 0.0),
                last_timestamp=float(entry["last"] or 0.0),
            )
        )
    return tuple(result)


def _ntp_dependencies(observations: list[ProtocolObservation]) -> tuple[NtpDependency, ...]:
    grouped: dict[str, dict[str, Any]] = {}
    for item in observations:
        if item.protocol != "ntp":
            continue
        client, server_endpoint = _client_and_server(item, _NTP_PORTS)
        server = server_endpoint.address
        entry = grouped.setdefault(server, {"clients": set(), "messages": 0, "strata": set()})
        entry["clients"].add(client.address)
        entry["messages"] += 1
        stratum = item.details.get("stratum")
        if isinstance(stratum, int):
            entry["strata"].add(stratum)
    return tuple(
        NtpDependency(
            server=server,
            clients=tuple(sorted(grouped[server]["clients"])),
            messages=int(grouped[server]["messages"]),
            strata=tuple(sorted(grouped[server]["strata"])),
        )
        for server in sorted(grouped)
    )


def _rtsp_sessions(
    observations: list[ProtocolObservation],
) -> tuple[tuple[RtspSessionSummary, ...], tuple[tuple[str, int], ...]]:
    grouped: dict[tuple[FlowKey, str], list[ProtocolObservation]] = {}
    for item in observations:
        if item.protocol != "rtsp":
            continue
        headers = item.details.get("headers")
        session = ""
        if isinstance(headers, dict):
            session = str(headers.get("session", "") or "")
        grouped.setdefault((item.flow, session), []).append(item)
    sessions: list[RtspSessionSummary] = []
    methods: dict[str, int] = {}
    for (_flow, session), items in grouped.items():
        ordered = sorted(items, key=_observation_sort_key)
        first = ordered[0]
        client, server = _client_and_server(first, _RTSP_PORTS)
        method_values: set[str] = set()
        status_values: set[int] = set()
        transports: set[str] = set()
        for item in ordered:
            method = item.details.get("method")
            if isinstance(method, str) and method:
                method_values.add(method)
                methods[method] = methods.get(method, 0) + 1
            status = item.details.get("status")
            if isinstance(status, int):
                status_values.add(status)
            transport = item.details.get("transport")
            if isinstance(transport, dict):
                label = str(transport.get("protocol", "") or "")
                if label:
                    transports.add(label)
        timestamps = [
            ref.timestamp for item in ordered for ref in item.packet_refs
        ] or [0.0]
        sessions.append(
            RtspSessionSummary(
                session=session,
                client=client,
                server=server,
                methods=tuple(sorted(method_values)),
                status_codes=tuple(sorted(status_values)),
                transports=tuple(sorted(transports)),
                observations=len(ordered),
                first_timestamp=min(timestamps),
                last_timestamp=max(timestamps),
            )
        )
    sessions.sort(
        key=lambda item: (
            item.first_timestamp,
            item.server.sort_key,
            item.client.sort_key,
            item.session,
        )
    )
    return tuple(sessions), tuple(sorted(methods.items()))


def _tcp_health(conversations: tuple[ConversationSummary, ...]) -> tuple[TcpHealthSummary, ...]:
    return tuple(
        TcpHealthSummary(
            endpoint_a=item.endpoint_a,
            endpoint_b=item.endpoint_b,
            packets=item.packets,
            retransmissions=item.retransmissions,
            out_of_order=item.out_of_order,
            gaps=item.gaps,
            resets=item.resets,
            duration=item.duration,
        )
        for item in conversations
        if item.transport == 6
    )


def _recorder_relationships(
    flows: list[Flow], nvr_addresses: frozenset[str]
) -> tuple[RecorderRelationship, ...]:
    pair_ports: dict[tuple[str, str], set[int]] = {}
    pair_protocols: dict[tuple[str, str], set[str]] = {}
    pair_flows: dict[tuple[str, str], int] = {}
    for flow in flows:
        first, second = flow.key.endpoint_a.address, flow.key.endpoint_b.address
        pair = (first, second) if first <= second else (second, first)
        pair_ports.setdefault(pair, set()).update(
            {flow.key.endpoint_a.port, flow.key.endpoint_b.port}
        )
        pair_protocols.setdefault(pair, set()).add(flow.key.protocol_name)
        pair_flows[pair] = pair_flows.get(pair, 0) + 1
    result: list[RecorderRelationship] = []
    for pair in sorted(pair_ports):
        known = sorted(set(pair) & nvr_addresses)
        multi_service = len(pair_ports[pair]) >= 2 and pair_flows[pair] >= 2
        if not known and not multi_service:
            continue
        recorder = known[0] if known else ""
        camera = ""
        if recorder:
            camera = pair[1] if pair[0] == recorder else pair[0]
        result.append(
            RecorderRelationship(
                endpoint_a=pair[0],
                endpoint_b=pair[1],
                camera=camera,
                recorder=recorder,
                protocols=tuple(sorted(pair_protocols[pair])),
                ports=tuple(sorted(pair_ports[pair])),
                conversations=pair_flows[pair],
                basis="configured_nvr" if recorder else "multi_service",
            )
        )
    return tuple(result)


def _credential_exposures(
    observations: list[ProtocolObservation], *, authorized: bool
) -> tuple[CredentialExposure, ...]:
    if not authorized:
        return ()
    grouped: dict[tuple[str, Endpoint, Endpoint], list[ProtocolObservation]] = {}
    for item in observations:
        if item.protocol not in ("http", "rtsp"):
            continue
        headers = item.details.get("headers")
        if not isinstance(headers, dict) or not headers.get("authorization"):
            continue
        service_ports = _RTSP_PORTS if item.protocol == "rtsp" else _HTTP_PORTS
        client, server = _client_and_server(item, service_ports)
        grouped.setdefault((item.protocol, client, server), []).append(item)
    result: list[CredentialExposure] = []
    for key in sorted(grouped, key=lambda item: (item[0], item[1].sort_key, item[2].sort_key)):
        items = grouped[key]
        indexes: set[int] = set()
        for item in items:
            indexes.update(ref.index for ref in item.packet_refs)
        result.append(
            CredentialExposure(
                protocol=key[0],
                client=key[1],
                server=key[2],
                header="authorization",
                observations=len(items),
                packet_indexes=tuple(sorted(indexes)),
            )
        )
    return tuple(result)


def _completeness(report: TrafficReport) -> CaptureCompleteness:
    blind_spots: set[str] = set()
    for limitation in report.limitations:
        blind_spots.add(limitation)
    if report.truncated:
        blind_spots.add("capture file is truncated; trailing packets are missing")
    if any(item.protocol == "tls" for item in report.observations):
        blind_spots.add("TLS payloads are encrypted; only handshake/record metadata is visible")
    if any(stream.reconstruction.value not in ("eligible",) for stream in report.streams):
        blind_spots.add("some RTP media streams were not reconstructable from this capture")
    if report.flows and not report.observations:
        blind_spots.add("conversations were seen but no application payload could be parsed")
    if report.packets and not report.flows:
        blind_spots.add("packets were captured but none decoded into an IP conversation")
    has_tcp_gaps = any(
        gap
        for flow in report.flows
        for state in ((flow.reassembly or {}).get("directions") or {}).values()
        for gap in (state.get("gaps", []) if isinstance(state, dict) else [])
    )
    incomplete_streams = any(
        stream.reconstruction.value in ("insufficient_capture", "failed")
        for stream in report.streams
    )
    status = "partial" if (report.truncated or has_tcp_gaps or incomplete_streams) else "complete"
    return CaptureCompleteness(
        status=status,
        packets=report.packets,
        bytes=report.bytes,
        interfaces=len(report.interfaces),
        truncated=report.truncated,
        blind_spots=tuple(sorted(blind_spots)),
    )


# ---------------------------------------------------------------------- public


def summarize(
    report: TrafficReport,
    *,
    baseline_addresses: frozenset[str] = frozenset(),
    nvr_addresses: frozenset[str] = frozenset(),
    authorized_credentials: bool = False,
    bucket_seconds: float = 1.0,
) -> TrafficSummaries:
    """Project one report into every section-6 analysis output, deterministically.

    ``authorized_credentials`` must be explicitly true before a visible
    authorization header is reported; nothing is inferred from encrypted
    traffic.
    """
    if bucket_seconds <= 0:
        raise ValueError("bucket_seconds must be positive")
    baseline = _normalized_addresses(baseline_addresses)
    nvr = _normalized_addresses(nvr_addresses)
    flows = sorted(report.flows, key=_flow_sort_key)
    observations = sorted(report.observations, key=_observation_sort_key)
    conversations = tuple(_conversation(flow) for flow in flows)
    sessions, methods = _rtsp_sessions(observations)
    return TrafficSummaries(
        capture_sha256=report.capture_sha256,
        conversations=conversations,
        endpoint_pairs=_endpoint_pairs(flows),
        protocol_distribution=_protocol_distribution(observations),
        time_series=_time_series(observations, bucket_seconds),
        timeline=_timeline(observations),
        outbound_destinations=_outbound_destinations(flows, baseline),
        dns_dependencies=_dns_dependencies(observations),
        ntp_dependencies=_ntp_dependencies(observations),
        rtsp_sessions=sessions,
        rtsp_methods=methods,
        media_streams=tuple(
            MediaStreamSummary.from_record(record)
            for record in sorted(report.streams, key=lambda item: item.stream_id)
        ),
        tcp_health=_tcp_health(conversations),
        recorder_relationships=_recorder_relationships(flows, nvr),
        credential_exposures=_credential_exposures(
            observations, authorized=authorized_credentials
        ),
        completeness=_completeness(report),
        notes=(
            "Time series is computed from protocol-observation packet references, not every captured frame.",
            "Periodicity hints are heuristics from inter-arrival times and carry a confidence label.",
            "TLS and SRTP payloads are never decrypted; only visible metadata is summarized.",
            (
                "Dropped-packet counters and live interface state are unavailable from an "
                "imported capture; completeness is judged from the file contents."
            ),
        ),
    )
