"""Camera-specific traffic findings.

These are observations, not automatic vulnerabilities: each finding declares
whether behaviour is expected, anomalous, an exposure or a confirmed weakness,
and carries packet evidence, a confidence, an impact rationale and remediation
advice.  Every detector is deterministic and aggregates repeats so one chatty
device cannot flood a report.
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field

from ..flows.models import Endpoint, Flow, FlowKey, PacketRef
from .models import (
    Confidence,
    FindingCategory,
    MediaStreamRecord,
    ProtocolObservation,
    ReconstructionState,
    TrafficFinding,
    stable_id,
)

__all__ = ["FindingContext", "derive_findings"]

#: Ports where each protocol is normally seen; anything else is an anomaly hint.
_EXPECTED_PORTS: dict[str, frozenset[int]] = {
    "dhcp": frozenset({67, 68}),
    "dns": frozenset({53, 5353}),
    "http": frozenset({80, 88, 8000, 8001, 8080, 8081, 8888}),
    "ntp": frozenset({123, 1123}),
    "onvif-soap": frozenset({80, 443, 8000, 8080, 8081}),
    "onvif-ws-discovery": frozenset({3702}),
    "rtsp": frozenset({554, 8554, 10554}),
    "snmp": frozenset({161, 162}),
    "tls": frozenset({443, 8443, 322, 563}),
}
_MEDIA_PROTOCOLS = frozenset({"rtp", "rtcp"})
_DNS_PROTOCOL = "dns"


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


@dataclass(slots=True)
class FindingContext:
    """Everything a finding detector may look at."""

    observations: list[ProtocolObservation] = field(default_factory=list)
    streams: list[MediaStreamRecord] = field(default_factory=list)
    flows: list[Flow] = field(default_factory=list)
    baseline_addresses: frozenset[str] = frozenset()
    nvr_addresses: frozenset[str] = frozenset()
    capture_complete: bool = True
    #: Reporting a visible credential header requires explicit authorization.
    authorized_credentials: bool = False


def _server_endpoint(observation: ProtocolObservation) -> Endpoint:
    key = observation.flow
    if observation.direction.value == "forward":
        return key.endpoint_b
    return key.endpoint_a


def _local_endpoint(flow: FlowKey) -> Endpoint:
    if _is_private(flow.endpoint_a.address):
        return flow.endpoint_a
    if _is_private(flow.endpoint_b.address):
        return flow.endpoint_b
    return flow.endpoint_a


def _finding(
    *,
    category: FindingCategory,
    title: str,
    description: str,
    confidence: Confidence,
    evidence: list[PacketRef],
    impact: str,
    remediation: str,
    asset: str,
    protocols: tuple[str, ...] = (),
) -> TrafficFinding:
    ordered = sorted(evidence, key=lambda ref: ref.index)
    unique: list[PacketRef] = []
    seen: set[int] = set()
    for ref in ordered:
        if ref.index not in seen:
            seen.add(ref.index)
            unique.append(ref)
    unique = unique[:32]
    timestamps = [ref.timestamp for ref in unique]
    return TrafficFinding(
        finding_id=stable_id("finding", category.value, title, asset, [ref.index for ref in unique]),
        category=category,
        title=title,
        description=description,
        confidence=confidence,
        evidence=tuple(unique),
        impact=impact,
        remediation=remediation,
        first_timestamp=min(timestamps) if timestamps else None,
        last_timestamp=max(timestamps) if timestamps else None,
        asset=asset,
        protocols=protocols,
    )


def derive_findings(context: FindingContext) -> list[TrafficFinding]:
    """Run every detector and return deterministically ordered findings."""
    findings: list[TrafficFinding] = []
    findings.extend(_recurring_external_dns(context))
    findings.extend(_outbound_not_in_baseline(context))
    findings.extend(_cleartext_control(context))
    findings.extend(_cleartext_credentials(context))
    findings.extend(_unexpected_service(context))
    findings.extend(_nvr_relationship(context))
    findings.extend(_insufficient_capture(context))
    findings.sort(key=lambda item: (item.category.value, item.title, item.finding_id))
    return findings


def _recurring_external_dns(context: FindingContext) -> list[TrafficFinding]:
    counts: dict[str, int] = {}
    evidence: dict[str, list[PacketRef]] = {}
    assets: dict[str, str] = {}
    external: set[str] = set()
    for observation in context.observations:
        if observation.protocol != _DNS_PROTOCOL:
            continue
        questions = observation.details.get("questions")
        answers = observation.details.get("answers")
        if not isinstance(questions, list) or not questions:
            continue
        name = str(questions[0].get("name", "")) if isinstance(questions[0], dict) else ""
        if not name:
            continue
        counts[name] = counts.get(name, 0) + 1
        evidence.setdefault(name, []).extend(observation.packet_refs)
        assets.setdefault(name, _local_endpoint(observation.flow).address)
        if isinstance(answers, list):
            for answer in answers:
                if isinstance(answer, dict) and _is_external(str(answer.get("value", ""))):
                    external.add(name)
    findings: list[TrafficFinding] = []
    for name in sorted(counts):
        if counts[name] < 2 or name not in external:
            continue
        findings.append(
            _finding(
                category=FindingCategory.ANOMALOUS,
                title=f"Camera repeatedly resolves external domain {name}",
                description=(
                    f"{counts[name]} DNS messages resolved {name} to an external address. "
                    "Recurrence suggests a configured cloud, P2P, telemetry or update service."
                ),
                confidence=Confidence.MEDIUM,
                evidence=evidence[name],
                impact=(
                    "The device depends on an external service; this can be legitimate but also "
                    "exposes device identifiers or enables remote reachability."
                ),
                remediation=(
                    "Identify the domain owner, allow it only if required, and block it at the "
                    "egress firewall otherwise."
                ),
                asset=assets[name],
                protocols=("dns",),
            )
        )
    return findings


def _outbound_not_in_baseline(context: FindingContext) -> list[TrafficFinding]:
    if not context.baseline_addresses:
        return []
    grouped: dict[str, list[Flow]] = {}
    for flow in context.flows:
        for local, remote in (
            (flow.key.endpoint_a, flow.key.endpoint_b),
            (flow.key.endpoint_b, flow.key.endpoint_a),
        ):
            if (
                _is_private(local.address)
                and _is_external(remote.address)
                and remote.address not in context.baseline_addresses
            ):
                grouped.setdefault(remote.address, []).append(flow)
    findings: list[TrafficFinding] = []
    for address in sorted(grouped):
        flows = grouped[address]
        evidence = [flow.first_packet for flow in flows]
        findings.append(
            _finding(
                category=FindingCategory.ANOMALOUS,
                title=f"Outbound connection not in baseline: {address}",
                description=(
                    f"{len(flows)} conversation(s) reached {address}, which was not present in "
                    "the supplied baseline capture."
                ),
                confidence=Confidence.MEDIUM,
                evidence=evidence,
                impact=(
                    "New egress destinations may indicate configuration drift, update traffic "
                    "or exfiltration."
                ),
                remediation=(
                    "Compare with the expected camera services and restrict egress to the "
                    "required endpoints."
                ),
                asset=flows[0].key.endpoint_a.address,
            )
        )
    return findings


def _cleartext_control(context: FindingContext) -> list[TrafficFinding]:
    findings: list[TrafficFinding] = []
    rtsp = [item for item in context.observations if item.protocol == "rtsp"]
    onvif = [item for item in context.observations if item.protocol == "onvif-soap"]
    if rtsp:
        findings.append(
            _finding(
                category=FindingCategory.EXPOSURE,
                title="RTSP control observed without transport encryption",
                description="RTSP requests/responses were visible in cleartext on the capture.",
                confidence=Confidence.HIGH,
                evidence=[ref for item in rtsp for ref in item.packet_refs],
                impact="Session metadata and stream URIs are readable by anyone on the path.",
                remediation="Prefer RTSPS or isolate camera management traffic on a trusted VLAN.",
                asset=_server_endpoint(rtsp[0]).address,
                protocols=("rtsp",),
            )
        )
    if onvif:
        findings.append(
            _finding(
                category=FindingCategory.EXPOSURE,
                title="ONVIF management traffic visible over cleartext HTTP",
                description="ONVIF SOAP requests/responses were captured without TLS.",
                confidence=Confidence.HIGH,
                evidence=[ref for item in onvif for ref in item.packet_refs],
                impact="Device management metadata (profiles, stream URIs) is exposed on the path.",
                remediation="Enable HTTPS for ONVIF where supported and restrict management access.",
                asset=_server_endpoint(onvif[0]).address,
                protocols=("onvif-soap",),
            )
        )
    return findings


def _cleartext_credentials(context: FindingContext) -> list[TrafficFinding]:
    """Report a visible Authorization header only when reporting is authorized.

    The parser only ever stores a redacted value, and TLS payloads are never
    parsed as HTTP/RTSP, so presence of the header here means it was actually
    visible in cleartext on the capture.
    """
    if not context.authorized_credentials:
        return []
    grouped: dict[tuple[str, str], list[ProtocolObservation]] = {}
    for observation in context.observations:
        if observation.protocol not in ("http", "rtsp"):
            continue
        headers = observation.details.get("headers")
        if not isinstance(headers, dict) or not headers.get("authorization"):
            continue
        grouped.setdefault((observation.protocol, _server_endpoint(observation).address), []).append(
            observation
        )
    findings: list[TrafficFinding] = []
    for protocol, asset in sorted(grouped):
        items = grouped[(protocol, asset)]
        findings.append(
            _finding(
                category=FindingCategory.EXPOSURE,
                title=f"Cleartext {protocol.upper()} authorization header visible",
                description=(
                    f"{len(items)} {protocol.upper()} message(s) carried an Authorization header "
                    "in cleartext. The credential value is redacted in this report."
                ),
                confidence=Confidence.HIGH,
                evidence=[ref for item in items for ref in item.packet_refs],
                impact=(
                    "Anyone able to observe the path can reuse the credential to reach the "
                    "device or its management interface."
                ),
                remediation=(
                    "Move management and media control to TLS, rotate the exposed credential and "
                    "isolate the camera VLAN."
                ),
                asset=asset,
                protocols=(protocol,),
            )
        )
    return findings


def _unexpected_service(context: FindingContext) -> list[TrafficFinding]:
    grouped: dict[tuple[str, int], list[ProtocolObservation]] = {}
    for observation in context.observations:
        protocol = observation.protocol
        if protocol in _MEDIA_PROTOCOLS or protocol not in _EXPECTED_PORTS:
            continue
        port = _server_endpoint(observation).port
        if port in _EXPECTED_PORTS[protocol]:
            continue
        grouped.setdefault((protocol, port), []).append(observation)
    findings: list[TrafficFinding] = []
    for protocol, port in sorted(grouped):
        items = grouped[(protocol, port)]
        findings.append(
            _finding(
                category=FindingCategory.ANOMALOUS,
                title=f"Unexpected service: {protocol} on port {port}",
                description=(
                    f"{protocol} was observed on port {port}, outside its usual assignments. "
                    "Port numbers are hints; the protocol was identified from packet content."
                ),
                confidence=Confidence.LOW,
                evidence=[ref for item in items for ref in item.packet_refs],
                impact=(
                    "Non-standard services widen the attack surface and may be vendor back doors "
                    "or proxies."
                ),
                remediation="Confirm the service is expected and firewall it from untrusted networks.",
                asset=_server_endpoint(items[0]).address,
                protocols=(protocol,),
            )
        )
    return findings


def _nvr_relationship(context: FindingContext) -> list[TrafficFinding]:
    pair_ports: dict[tuple[str, str], set[int]] = {}
    pair_flows: dict[tuple[str, str], list[Flow]] = {}
    for flow in context.flows:
        first, second = flow.key.endpoint_a.address, flow.key.endpoint_b.address
        pair = (first, second) if first <= second else (second, first)
        pair_ports.setdefault(pair, set()).update(
            {flow.key.endpoint_a.port, flow.key.endpoint_b.port}
        )
        pair_flows.setdefault(pair, []).append(flow)
    findings: list[TrafficFinding] = []
    for pair in sorted(pair_ports):
        known_nvr = bool(set(pair) & context.nvr_addresses)
        multi_service = len(pair_ports[pair]) >= 2 and len(pair_flows[pair]) >= 2
        if not (known_nvr or multi_service):
            continue
        flows = pair_flows[pair]
        findings.append(
            _finding(
                category=FindingCategory.EXPECTED,
                title=f"Stable recorder/VMS relationship: {pair[0]} <-> {pair[1]}",
                description=(
                    f"{len(flows)} conversation(s) across {len(pair_ports[pair])} port(s) suggest "
                    "the camera is managed by an NVR/VMS rather than a one-off client."
                ),
                confidence=Confidence.MEDIUM if multi_service else Confidence.LOW,
                evidence=[flow.first_packet for flow in flows],
                impact="Expected in recorder deployments; it defines who legitimately consumes the media.",
                remediation="Verify the recorder is authorized and keep the camera-to-NVR path isolated.",
                asset=flows[0].key.endpoint_a.address,
            )
        )
    return findings


def _insufficient_capture(context: FindingContext) -> list[TrafficFinding]:
    insufficient = [
        stream
        for stream in context.streams
        if stream.reconstruction is ReconstructionState.INSUFFICIENT_CAPTURE
    ]
    rtp = [item for item in context.observations if item.protocol == "rtp"]
    if not insufficient and not (rtp and not context.streams):
        return []
    evidence = [ref for stream in insufficient for ref in stream.packet_refs]
    if not evidence:
        evidence = [ref for item in rtp for ref in item.packet_refs]
    if not evidence:
        return []
    reason = (
        insufficient[0].reconstruction_reason
        if insufficient
        else "RTP was seen without negotiated codec details."
    )
    asset = insufficient[0].source.address if insufficient else _server_endpoint(rtp[0]).address
    return [
        _finding(
            category=FindingCategory.ANOMALOUS,
            title="Capture is insufficient to identify all media streams",
            description=f"Media reconstruction is not possible from this capture: {reason}",
            confidence=Confidence.HIGH,
            evidence=evidence,
            impact="Media content cannot be reviewed or replayed from this capture alone.",
            remediation=(
                "Capture the RTSP/SDP negotiation together with the RTP flow, or start the capture "
                "before the session is established."
            ),
            asset=asset,
            protocols=("rtp", "rtsp", "sdp"),
        )
    ]
