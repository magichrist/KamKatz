"""Camera-aware traffic analyzer.

Reads a PCAP/PCAPNG through the bounded :class:`PcapReader`, decodes each frame,
tracks conversations, reassembles TCP, groups UDP, dispatches the protocol
parsers and correlates RTSP/SDP negotiation with RTP/RTCP media into stream
records and camera findings.  Output is deterministic: stable sorting plus
content-derived identifiers means the same capture always produces identical
JSON.

The analyzer can be restricted by time range, conversation endpoints or parser
id so replay tooling can reuse exactly the same pipeline on a subset.
"""

from __future__ import annotations

import itertools
from dataclasses import dataclass, field
from pathlib import Path

from kamkatz.evidence.hashing import hash_file
from kamkatz.network.capture.pcapng import PcapReader
from kamkatz.recon.rtp_rtcp import RTP_PAYLOAD_TYPES

from ..flows.decoder import DecodedFrame, decode_frame
from ..flows.models import Endpoint, Flow, FlowDirection, FlowKey, PacketRef, TcpStream
from ..flows.tcp import (
    DEFAULT_MAX_SEGMENTS,
    DEFAULT_MAX_STREAM_BYTES,
    TcpReassembler,
)
from ..flows.udp import DEFAULT_IDLE_WINDOW, UdpDatagram, UdpGrouper
from ..protocols import default_registry
from ..protocols.registry import ParseContext, ParserRegistry
from .findings import FindingContext, derive_findings
from .models import (
    Confidence,
    MediaStreamRecord,
    MediaTransport,
    ProtocolObservation,
    ReconstructionState,
    TrafficReport,
    stable_id,
)

__all__ = ["AnalyzerOptions", "TrafficAnalyzer", "TrafficSelection"]

_SEQUENCE_MASK = 0xFFFF
_TIMESTAMP_MASK = 0xFFFFFFFF
_MAX_EVIDENCE_REFS = 16
_INTERLEAVED_MAGIC = 0x24
_MAX_INTERLEAVED_FRAMES = 512


@dataclass(frozen=True, slots=True)
class TrafficSelection:
    """Restrict which frames/parsers an analysis considers."""

    from_timestamp: float | None = None
    to_timestamp: float | None = None
    protocols: frozenset[str] = frozenset()
    conversation: tuple[Endpoint, ...] = ()

    def includes_timestamp(self, timestamp: float) -> bool:
        if self.from_timestamp is not None and timestamp < self.from_timestamp:
            return False
        return not (self.to_timestamp is not None and timestamp > self.to_timestamp)

    def includes_flow(self, key: FlowKey) -> bool:
        return not self.conversation or key.matches(self.conversation)

    def includes_parser(self, parser_id: str) -> bool:
        return not self.protocols or parser_id in self.protocols


@dataclass(slots=True)
class AnalyzerOptions:
    """Tunable bounds and context for one analyzer instance."""

    capture_id: str = ""
    baseline_addresses: frozenset[str] = frozenset()
    nvr_addresses: frozenset[str] = frozenset()
    max_stream_bytes: int = DEFAULT_MAX_STREAM_BYTES
    max_segments: int = DEFAULT_MAX_SEGMENTS
    udp_idle_window: float = DEFAULT_IDLE_WINDOW
    selection: TrafficSelection = field(default_factory=TrafficSelection)


@dataclass(slots=True)
class _RtpStats:
    first_sequence: int | None = None
    last_sequence: int | None = None
    expected_packets: int | None = None
    sequence_gaps: int = 0
    reordered: int = 0
    duplicates: int = 0
    first_timestamp: int | None = None
    last_timestamp: int | None = None
    timestamp_discontinuities: int = 0


@dataclass(slots=True)
class _RtspSession:
    observation: ProtocolObservation
    server: Endpoint
    client: Endpoint
    client_ports: tuple[int, ...]
    server_ports: tuple[int, ...]
    interleaved: tuple[int, ...]
    session_ref: str
    timestamp: float


def _flow_sort_key(key: FlowKey) -> tuple[object, ...]:
    return (
        key.endpoint_a.sort_key,
        key.endpoint_b.sort_key,
        key.transport,
        -1 if key.vlan is None else key.vlan,
    )


def _observation_sort_key(item: ProtocolObservation) -> tuple[object, ...]:
    first = item.packet_refs[0].index if item.packet_refs else -1
    return (first, item.stream_offset, item.parser_id, item.observation_id)


def _signed_timestamp(value: int, base: int) -> int:
    diff = (value - base) & _TIMESTAMP_MASK
    return diff - 0x100000000 if diff >= 0x80000000 else diff


def _endpoint_pair(
    key: FlowKey, direction: FlowDirection
) -> tuple[Endpoint, Endpoint]:
    if direction is FlowDirection.REVERSE:
        return key.endpoint_b, key.endpoint_a
    return key.endpoint_a, key.endpoint_b


def _is_private(address: str) -> bool:
    import ipaddress

    try:
        parsed = ipaddress.ip_address(address)
    except ValueError:
        return False
    return parsed.is_private or parsed.is_loopback or parsed.is_link_local


class TrafficAnalyzer:
    """Layered packet -> flow -> protocol -> camera model pipeline."""

    def __init__(
        self,
        *,
        registry: ParserRegistry | None = None,
        options: AnalyzerOptions | None = None,
    ) -> None:
        self.registry = registry or default_registry()
        self.options = options or AnalyzerOptions()

    # ------------------------------------------------------------------ public
    def analyze(self, path: str | Path, *, selection: TrafficSelection | None = None) -> TrafficReport:
        """Analyze one capture file and return a deterministic report."""
        capture_path = Path(path)
        sha256 = hash_file(capture_path)
        effective = selection or self.options.selection
        reader = PcapReader(capture_path)
        reassembler = TcpReassembler(
            max_stream_bytes=self.options.max_stream_bytes,
            max_segments=self.options.max_segments,
        )
        grouper = UdpGrouper(idle_window=self.options.udp_idle_window)
        flows: dict[FlowKey, Flow] = {}
        tcp_resets: dict[FlowKey, int] = {}
        datagrams: list[UdpDatagram] = []
        packets = 0
        byte_count = 0
        first_timestamp: float | None = None
        last_timestamp: float | None = None
        for record in reader:
            packets += 1
            byte_count += record.captured_len
            if not effective.includes_timestamp(record.timestamp):
                continue
            frame = decode_frame(record)
            if frame.source is not None and frame.destination is not None and frame.transport is not None:
                key = FlowKey(frame.source, frame.destination, frame.transport, frame.vlan)
                if not effective.includes_flow(key):
                    continue
            self._track_flow(frame, flows)
            if (
                frame.tcp is not None
                and "RST" in frame.tcp.flag_names
                and frame.source is not None
                and frame.destination is not None
            ):
                reset_key = FlowKey(frame.source, frame.destination, 6, frame.vlan)
                tcp_resets[reset_key] = tcp_resets.get(reset_key, 0) + 1
            reassembler.feed(frame)
            datagrams.extend(grouper.feed(frame))
            if first_timestamp is None:
                first_timestamp = record.timestamp
            last_timestamp = record.timestamp

        streams = reassembler.streams()
        for key, stream in streams.items():
            if key in flows:
                summary = _reassembly_summary(stream)
                summary["tcp_resets"] = tcp_resets.get(key, 0)
                flows[key].reassembly = summary
        observations: list[ProtocolObservation] = []
        for key in sorted(streams, key=_flow_sort_key):
            stream = streams[key]
            for direction in sorted(stream.directions, key=lambda item: item.value):
                state = stream.directions[direction]
                source, destination = _endpoint_pair(key, direction)
                for segment in state.segments:
                    for message_offset, message in _split_application_messages(segment.data):
                        observations.extend(
                            self._dispatch(
                                key,
                                direction,
                                message,
                                segment.packet_refs,
                                transport=6,
                                source_port=source.port,
                                destination_port=destination.port,
                                stream_offset=segment.offset + message_offset,
                                selection=effective,
                            )
                        )
        for datagram in sorted(datagrams, key=lambda item: item.packet.index):
            observations.extend(
                self._dispatch(
                    datagram.flow,
                    datagram.direction,
                    datagram.payload,
                    (datagram.packet,),
                    transport=17,
                    source_port=datagram.source.port,
                    destination_port=datagram.destination.port,
                    stream_offset=0,
                    selection=effective,
                )
            )
        observations.extend(self._interleaved_observations(streams, effective))
        observations.sort(key=_observation_sort_key)

        capture_id = self.options.capture_id or f"cap-{sha256[:12]}"
        media = self._build_media_streams(observations, capture_id)
        flow_list = [flows[key] for key in sorted(flows, key=_flow_sort_key)]
        findings = derive_findings(
            FindingContext(
                observations=observations,
                streams=media,
                flows=flow_list,
                baseline_addresses=self.options.baseline_addresses,
                nvr_addresses=self.options.nvr_addresses,
                capture_complete=not reader.truncated,
            )
        )
        return TrafficReport(
            capture_path=str(capture_path),
            capture_sha256=sha256,
            capture_format=reader.format,
            interfaces=[
                {
                    "interface_id": item.interface_id,
                    "link_type": item.link_type,
                    "snaplen": item.snaplen,
                    "section": item.section,
                    "timestamp_resolution": item.timestamp_resolution,
                }
                for item in reader.interfaces
            ],
            first_timestamp=first_timestamp,
            last_timestamp=last_timestamp,
            packets=packets,
            bytes=byte_count,
            truncated=reader.truncated,
            flows=flow_list,
            observations=observations,
            streams=media,
            findings=findings,
            parser_versions={parser.id: parser.versions[-1] for parser in self.registry.parsers()},
            limitations=self._limitations(reader.truncated, streams),
        )

    # ------------------------------------------------------------------ pipeline
    @staticmethod
    def _track_flow(frame: DecodedFrame, flows: dict[FlowKey, Flow]) -> None:
        source, destination = frame.source, frame.destination
        if source is None or destination is None or frame.transport is None:
            return
        key = FlowKey(source, destination, frame.transport, frame.vlan)
        flow = flows.get(key)
        if flow is None:
            flow = Flow(key=key, first_packet=frame.packet, last_packet=frame.packet)
            flows[key] = flow
        flow.last_packet = frame.packet
        if key.direction_of(source) is FlowDirection.REVERSE:
            flow.reverse_packets += 1
            flow.reverse_bytes += len(frame.payload)
        else:
            flow.forward_packets += 1
            flow.forward_bytes += len(frame.payload)

    def _dispatch(
        self,
        flow: FlowKey,
        direction: FlowDirection,
        payload: bytes,
        refs: tuple[PacketRef, ...],
        *,
        transport: int,
        source_port: int,
        destination_port: int,
        stream_offset: int,
        selection: TrafficSelection,
    ) -> list[ProtocolObservation]:
        if not payload:
            return []
        context = ParseContext(
            flow=flow,
            direction=direction,
            payload=payload,
            packet_refs=tuple(refs),
            source_port=source_port,
            destination_port=destination_port,
            transport=transport,
            stream_offset=stream_offset,
        )
        return self.registry.parse(context, parser_ids=selection.protocols)

    def _interleaved_observations(
        self, streams: dict[FlowKey, TcpStream], selection: TrafficSelection
    ) -> list[ProtocolObservation]:
        observations: list[ProtocolObservation] = []
        frames = 0
        for key in sorted(streams, key=_flow_sort_key):
            stream = streams[key]
            for direction in sorted(stream.directions, key=lambda item: item.value):
                state = stream.directions[direction]
                for segment in state.segments:
                    for channel, payload, offset in _interleaved_frames(segment.data):
                        if frames >= _MAX_INTERLEAVED_FRAMES:
                            return observations
                        frames += 1
                        parsed = self._dispatch(
                            key,
                            direction,
                            payload,
                            segment.packet_refs,
                            transport=6,
                            source_port=0,
                            destination_port=0,
                            stream_offset=segment.offset + offset,
                            selection=selection,
                        )
                        for observation in parsed:
                            if observation.protocol in ("rtp", "rtcp"):
                                observation.details["interleaved"] = True
                                observation.details["interleaved_channel"] = channel
                                observations.append(observation)
        return observations

    @staticmethod
    def _limitations(truncated: bool, streams: dict[FlowKey, TcpStream]) -> list[str]:
        limitations = [
            "IPv4/IPv6 fragments are not reassembled; only first-fragment payloads are parsed.",
            (
                "IPv6 extension-header walking is basic (hop-by-hop, routing, fragment, "
                "destination options, AH)."
            ),
            "TLS and SRTP payloads are never decrypted; only visible metadata is reported.",
            (
                "Media reconstruction stops at eligibility: RTP depacketization and muxing are "
                "not implemented in this phase."
            ),
        ]
        if truncated:
            limitations.append("The capture file reported truncation; trailing packets may be missing.")
        has_gaps = any(
            gap for stream in streams.values() for state in stream.directions.values() for gap in state.gaps
        )
        if has_gaps:
            limitations.append("Some TCP streams contain sequence gaps; parsers never read across them.")
        return limitations

    # ------------------------------------------------------------------ media model
    def _build_media_streams(
        self, observations: list[ProtocolObservation], capture_id: str
    ) -> list[MediaStreamRecord]:
        rtp = [item for item in observations if item.protocol == "rtp"]
        if not rtp:
            return []
        rtcp = [item for item in observations if item.protocol == "rtcp"]
        sessions = self._rtsp_sessions(observations)
        sdp_by_flow: dict[FlowKey, list[ProtocolObservation]] = {}
        for item in observations:
            if item.protocol == "sdp":
                sdp_by_flow.setdefault(item.flow, []).append(item)
        grouped: dict[tuple[object, ...], list[ProtocolObservation]] = {}
        for item in rtp:
            ssrc = item.details.get("ssrc_int")
            payload_type = item.details.get("payload_type")
            transport = "interleaved" if item.details.get("interleaved") else "udp"
            grouped.setdefault((item.flow, ssrc, payload_type, transport), []).append(item)
        records: list[MediaStreamRecord] = []
        for group_key in sorted(
            grouped,
            key=lambda key: (
                _flow_sort_key(key[0]),  # type: ignore[arg-type]
                -1 if key[1] is None else int(key[1]),  # type: ignore[arg-type]
                -1 if key[2] is None else int(key[2]),  # type: ignore[arg-type]
                str(key[3]),
            ),
        ):
            items = sorted(
                grouped[group_key], key=lambda item: item.packet_refs[0].index if item.packet_refs else -1
            )
            records.append(self._media_record(items, rtcp, sessions, sdp_by_flow, capture_id))
        return records

    def _media_record(
        self,
        items: list[ProtocolObservation],
        rtcp: list[ProtocolObservation],
        sessions: list[_RtspSession],
        sdp_by_flow: dict[FlowKey, list[ProtocolObservation]],
        capture_id: str,
    ) -> MediaStreamRecord:
        first = items[0]
        flow = first.flow
        ssrc = first.details.get("ssrc_int")
        payload_type = first.details.get("payload_type")
        interleaved = bool(first.details.get("interleaved"))
        source, destination = _endpoint_pair(flow, first.direction)
        session = self._match_session(sessions, destination, source, first)
        sdp_section = ""
        codec = ""
        clock_rate = 0
        codec_params: dict[str, str] = {}
        encrypted = False
        if session is not None and payload_type is not None:
            for sdp in sdp_by_flow.get(session.observation.flow, []):
                match, section = _sdp_match(sdp, int(payload_type))
                if match is not None:
                    sdp_section = section
                    codec = str(match.get("encoding", ""))
                    clock_rate = int(match.get("clock_rate", 0) or 0)
                    fmtp = str(match.get("fmtp", ""))
                    if fmtp:
                        codec_params["fmtp"] = fmtp
                    encrypted = bool(match.get("crypto"))
                    break
        if not codec:
            hint = str(first.details.get("codec_hint", ""))
            if hint and hint not in ("unassigned", "dynamic"):
                codec = hint
                clock_rate = int(first.details.get("clock_rate_hint", 0) or 0)
            elif payload_type is not None:
                static = RTP_PAYLOAD_TYPES.get(int(payload_type))
                if static and static[0] not in ("unassigned",):
                    codec, clock_rate = static
        if not clock_rate and payload_type is not None:
            static = RTP_PAYLOAD_TYPES.get(int(payload_type))
            if static:
                clock_rate = static[1]
        stats = _rtp_stats(items)
        rtcp_stats = _rtcp_stats(rtcp, flow, source, destination)
        reconstruction, reason = _reconstruction(
            codec=codec,
            payload_type=None if payload_type is None else int(payload_type),
            encrypted=encrypted,
            sdp_seen=bool(sdp_section),
            gaps=stats.sequence_gaps,
            interleaved=interleaved,
        )
        asset = self._asset_for(first, session)
        transport = MediaTransport.RTSP_INTERLEAVED if interleaved else MediaTransport.UDP_RTP
        return MediaStreamRecord(
            stream_id=stable_id(
                "stream",
                flow.to_dict(),
                ssrc,
                payload_type,
                transport.value,
            ),
            capture_id=capture_id,
            asset_id=asset,
            source=source,
            destination=destination,
            transport=transport,
            rtsp_session=session.session_ref if session is not None else "",
            sdp_section=sdp_section,
            ssrc=None if ssrc is None else int(ssrc),
            payload_type=None if payload_type is None else int(payload_type),
            clock_rate=clock_rate,
            codec=codec,
            codec_params=codec_params,
            first_sequence=stats.first_sequence,
            last_sequence=stats.last_sequence,
            packets=len(items),
            expected_packets=stats.expected_packets,
            sequence_gaps=stats.sequence_gaps,
            reordered=stats.reordered,
            duplicates=stats.duplicates,
            first_timestamp=stats.first_timestamp,
            last_timestamp=stats.last_timestamp,
            timestamp_discontinuities=stats.timestamp_discontinuities,
            rtcp_packets=rtcp_stats["packets"],
            rtcp_sender_reports=rtcp_stats["sender_reports"],
            rtcp_receiver_reports=rtcp_stats["receiver_reports"],
            rtcp_fraction_lost=rtcp_stats["fraction_lost"],
            rtcp_jitter=rtcp_stats["jitter"],
            reconstruction=reconstruction,
            reconstruction_reason=reason,
            confidence=Confidence.HIGH if session is not None else Confidence.MEDIUM,
            packet_refs=tuple(
                item.packet_refs[0] for item in items[:_MAX_EVIDENCE_REFS] if item.packet_refs
            ),
        )

    @staticmethod
    def _asset_for(observation: ProtocolObservation, session: _RtspSession | None) -> str:
        if session is not None:
            return session.server.address
        source, destination = _endpoint_pair(observation.flow, observation.direction)
        if _is_private(source.address) and not _is_private(destination.address):
            return source.address
        if _is_private(destination.address) and not _is_private(source.address):
            return destination.address
        return source.address

    @staticmethod
    def _rtsp_sessions(observations: list[ProtocolObservation]) -> list[_RtspSession]:
        sessions: list[_RtspSession] = []
        current_session: dict[FlowKey, str] = {}
        for item in observations:
            if item.protocol != "rtsp":
                continue
            headers = item.details.get("headers")
            if isinstance(headers, dict) and headers.get("session"):
                current_session[item.flow] = str(headers["session"])
            transport = item.details.get("transport")
            if not isinstance(headers, dict) or not isinstance(transport, dict):
                continue
            client_ports = tuple(int(value) for value in transport.get("client_port", []) or [])
            server_ports = tuple(int(value) for value in transport.get("server_port", []) or [])
            interleaved = tuple(int(value) for value in transport.get("interleaved", []) or [])
            if not (client_ports or server_ports or interleaved):
                continue
            server, client = _endpoint_pair(item.flow, item.direction)
            sessions.append(
                _RtspSession(
                    observation=item,
                    server=server,
                    client=client,
                    client_ports=client_ports,
                    server_ports=server_ports,
                    interleaved=interleaved,
                    session_ref=str(headers.get("session") or current_session.get(item.flow, "")),
                    timestamp=item.packet_refs[0].timestamp if item.packet_refs else 0.0,
                )
            )
        sessions.sort(key=lambda item: (item.timestamp, item.observation.observation_id))
        return sessions

    @staticmethod
    def _match_session(
        sessions: list[_RtspSession],
        destination: Endpoint,
        source: Endpoint,
        observation: ProtocolObservation,
    ) -> _RtspSession | None:
        timestamp = observation.packet_refs[0].timestamp if observation.packet_refs else 0.0
        addresses = {source.address, destination.address}
        candidates = [
            item
            for item in sessions
            if {item.server.address, item.client.address} == addresses
            and (
                destination.port in item.client_ports
                or source.port in item.server_ports
                or (observation.details.get("interleaved") and item.interleaved)
            )
        ]
        if not candidates:
            return None
        return min(
            candidates,
            key=lambda item: (abs(item.timestamp - timestamp), -item.timestamp, item.session_ref),
        )


# ---------------------------------------------------------------------- helpers


_APPLICATION_METHODS = frozenset(
    {
        b"ANNOUNCE",
        b"CONNECT",
        b"DELETE",
        b"DESCRIBE",
        b"GET",
        b"GET_PARAMETER",
        b"HEAD",
        b"OPTIONS",
        b"PATCH",
        b"PAUSE",
        b"PLAY",
        b"POST",
        b"PUT",
        b"RECORD",
        b"REDIRECT",
        b"SETUP",
        b"SET_PARAMETER",
        b"TEARDOWN",
        b"TRACE",
    }
)


def _looks_like_application_message(data: bytes) -> bool:
    head = data[:32]
    if head.startswith((b"HTTP/", b"RTSP/")):
        return True
    first = head.split(b" ", 1)[0]
    return first in _APPLICATION_METHODS and b" " in head


def _split_application_messages(data: bytes) -> list[tuple[int, bytes]]:
    """Split HTTP/RTSP-style messages so each request/response is parsed.

    A TCP segment may contain several pipelined messages; parsing only the
    first would silently hide SETUP/PLAY transactions after DESCRIBE.  Bodies
    are framed by Content-Length when present.  Non-HTTP data is returned as
    one message unchanged.
    """
    if not _looks_like_application_message(data):
        return [(0, data)]
    messages: list[tuple[int, bytes]] = []
    offset = 0
    while offset < len(data) and len(messages) < 64:
        rest = data[offset:]
        head_end = rest.find(b"\r\n\r\n")
        separator = 4
        if head_end < 0:
            head_end = rest.find(b"\n\n")
            separator = 2
        if head_end < 0:
            messages.append((offset, rest))
            break
        header = rest[:head_end]
        content_length = 0
        for line in header.replace(b"\r\n", b"\n").split(b"\n")[1:]:
            name, _, value = line.partition(b":")
            if name.strip().lower() == b"content-length":
                try:
                    content_length = max(0, int(value.strip()))
                except ValueError:
                    content_length = 0
                break
        end = head_end + separator + content_length
        if end > len(rest):
            messages.append((offset, rest))
            break
        messages.append((offset, rest[:end]))
        offset += end
    return messages


def _reassembly_summary(stream: TcpStream) -> dict[str, object]:
    directions: dict[str, object] = {}
    for direction, state in sorted(stream.directions.items(), key=lambda pair: pair[0].value):
        directions[direction.value] = {
            "segments": len(state.segments),
            "gaps": [gap.to_dict() for gap in state.gaps],
            "retransmissions": state.retransmissions,
            "out_of_order": state.out_of_order,
            "midstream_start": state.midstream_start,
            "truncated": state.truncated,
        }
    return {
        "midstream_start": stream.midstream_start,
        "truncated": stream.truncated,
        "directions": directions,
    }


def _interleaved_frames(data: bytes):
    """Yield (channel, payload, offset) for RTSP ``$`` interleaved frames."""
    offset = 0
    while offset + 4 <= len(data):
        if data[offset] != _INTERLEAVED_MAGIC:
            offset += 1
            continue
        channel = data[offset + 1]
        length = int.from_bytes(data[offset + 2 : offset + 4], "big")
        if length == 0 or offset + 4 + length > len(data):
            offset += 1
            continue
        yield channel, data[offset + 4 : offset + 4 + length], offset
        offset += 4 + length


def _rtp_stats(items: list[ProtocolObservation]) -> _RtpStats:
    stats = _RtpStats()
    sequences: list[int] = []
    timestamps: list[int] = []
    for item in items:
        sequence = item.details.get("sequence")
        timestamp = item.details.get("timestamp")
        if isinstance(sequence, int):
            sequences.append(sequence)
        if isinstance(timestamp, int):
            timestamps.append(timestamp)
    if not sequences:
        return stats
    stats.first_sequence = sequences[0]
    stats.last_sequence = sequences[-1]
    seen: set[int] = set()
    highest = 0
    for sequence in sequences:
        if sequence in seen:
            stats.duplicates += 1
            continue
        offset = (sequence - sequences[0]) & _SEQUENCE_MASK
        if offset < highest:
            stats.reordered += 1
        highest = max(highest, offset)
        seen.add(sequence)
    stats.expected_packets = highest + 1
    stats.sequence_gaps = max(0, stats.expected_packets - len(seen))
    if timestamps:
        stats.first_timestamp = timestamps[0]
        stats.last_timestamp = timestamps[-1]
        ordered = [timestamp for _, timestamp in sorted(zip(sequences, timestamps, strict=False))]
        for previous, current in itertools.pairwise(ordered):
            if _signed_timestamp(current, previous) <= 0:
                stats.timestamp_discontinuities += 1
    return stats


def _rtcp_stats(
    rtcp: list[ProtocolObservation], flow: FlowKey, source: Endpoint, destination: Endpoint
) -> dict[str, int | None]:
    result: dict[str, int | None] = {
        "packets": 0,
        "sender_reports": 0,
        "receiver_reports": 0,
        "fraction_lost": None,
        "jitter": None,
    }
    addresses = {source.address, destination.address}
    ports = {source.port, destination.port}
    for item in rtcp:
        key = item.flow
        if {key.endpoint_a.address, key.endpoint_b.address} != addresses:
            continue
        item_ports = {key.endpoint_a.port, key.endpoint_b.port}
        if not (item_ports & ports or any(abs(port - other) == 1 for port in item_ports for other in ports)):
            continue
        result["packets"] = int(result["packets"] or 0) + 1
        packet_type = item.details.get("packet_type")
        if packet_type == "sender_report":
            result["sender_reports"] = int(result["sender_reports"] or 0) + 1
        elif packet_type == "receiver_report":
            result["receiver_reports"] = int(result["receiver_reports"] or 0) + 1
        reports = item.details.get("reports")
        if isinstance(reports, list) and reports and isinstance(reports[-1], dict):
            fraction_lost = reports[-1].get("fraction_lost")
            jitter = reports[-1].get("jitter")
            if isinstance(fraction_lost, int):
                result["fraction_lost"] = fraction_lost
            if isinstance(jitter, int):
                result["jitter"] = jitter
    return result


def _sdp_match(observation: ProtocolObservation, payload_type: int) -> tuple[dict[str, object] | None, str]:
    media = observation.details.get("media")
    if not isinstance(media, list):
        return None, ""
    for section in media:
        if not isinstance(section, dict):
            continue
        formats = section.get("formats")
        if not isinstance(formats, list) or payload_type not in formats:
            continue
        payload_types = section.get("payload_types")
        match: dict[str, object] | None = None
        if isinstance(payload_types, list):
            for entry in payload_types:
                if isinstance(entry, dict) and entry.get("payload_type") == payload_type:
                    match = dict(entry)
                    break
        if match is None:
            match = {"payload_type": payload_type, "encoding": "", "clock_rate": 0, "fmtp": ""}
        match["crypto"] = bool(section.get("crypto"))
        section_label = f"m={section.get('type', '?')} pt={payload_type}"
        return match, section_label
    return None, ""


def _reconstruction(
    *,
    codec: str,
    payload_type: int | None,
    encrypted: bool,
    sdp_seen: bool,
    gaps: int,
    interleaved: bool,
) -> tuple[ReconstructionState, str]:
    if encrypted:
        return ReconstructionState.ENCRYPTED, "SDP advertises SRTP (a=crypto); media is protected"
    supported = {"H264", "H265", "HEVC", "JPEG", "MJPEG", "MP4V-ES", "H261", "H263"}
    if codec.upper() in supported:
        reason = f"codec {codec} identified"
        if not sdp_seen:
            reason += " from static payload type; SDP negotiation not observed"
        if gaps:
            reason += f"; {gaps} RTP sequence gap(s) observed"
        if interleaved:
            reason += "; RTP interleaved over RTSP/TCP"
        return ReconstructionState.ELIGIBLE, reason
    if payload_type is not None and payload_type >= 96 and not sdp_seen:
        return (
            ReconstructionState.INSUFFICIENT_CAPTURE,
            f"dynamic payload type {payload_type} was not negotiated in this capture",
        )
    if codec:
        return ReconstructionState.UNSUPPORTED_CODEC, f"codec {codec} has no depacketizer"
    return ReconstructionState.UNSUPPORTED_CODEC, "payload type has no known codec mapping"
