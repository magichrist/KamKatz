"""Code-only tests for camera-specific finding detectors."""

from __future__ import annotations

from kamkatz.network.analysis.findings import FindingContext, derive_findings
from kamkatz.network.analysis.models import (
    Confidence,
    FindingCategory,
    MediaStreamRecord,
    MediaTransport,
    ProtocolObservation,
    ReconstructionState,
)
from kamkatz.network.flows.models import Endpoint, Flow, FlowDirection, FlowKey, PacketRef

CAMERA = "192.168.1.10"
CLIENT = "192.168.1.50"
EXTERNAL = "93.184.216.34"


def _flow(
    source: str,
    source_port: int,
    destination: str,
    destination_port: int,
    *,
    index: int = 0,
    transport: int = 6,
) -> Flow:
    key = FlowKey(Endpoint(source, source_port), Endpoint(destination, destination_port), transport)
    return Flow(
        key=key,
        first_packet=PacketRef(index, 1.0),
        last_packet=PacketRef(index + 1, 2.0),
        forward_packets=1,
        forward_bytes=100,
    )


def _observation(
    protocol: str,
    flow: FlowKey,
    *,
    details: dict | None = None,
    index: int = 0,
    direction: FlowDirection = FlowDirection.FORWARD,
    parser_id: str | None = None,
) -> ProtocolObservation:
    return ProtocolObservation(
        observation_id=f"obs-{protocol}-{index}",
        flow=flow,
        direction=direction,
        parser_id=parser_id or protocol,
        parser_version="1",
        protocol=protocol,
        confidence=Confidence.HIGH,
        packet_refs=(PacketRef(index, float(index + 1)),),
        summary=f"{protocol} observation",
        details=details or {},
    )


def _stream(
    *, reconstruction: ReconstructionState = ReconstructionState.ELIGIBLE, reason: str = ""
) -> MediaStreamRecord:
    return MediaStreamRecord(
        stream_id="stream-1",
        capture_id="cap-1",
        asset_id=CAMERA,
        source=Endpoint(CAMERA, 50000),
        destination=Endpoint(CLIENT, 40000),
        transport=MediaTransport.UDP_RTP,
        reconstruction=reconstruction,
        reconstruction_reason=reason,
        packet_refs=(PacketRef(5, 6.0),),
    )


def test_recurring_external_dns():
    flow = FlowKey(Endpoint(CAMERA, 40000), Endpoint("192.168.1.1", 53), 17)
    observations = [
        _observation(
            "dns",
            flow,
            index=index,
            details={
                "questions": [{"name": "cloud.example.net"}],
                "answers": [{"value": EXTERNAL}],
            },
        )
        for index in (0, 1)
    ]
    findings = derive_findings(FindingContext(observations=observations))
    matching = [item for item in findings if "cloud.example.net" in item.title]
    assert len(matching) == 1
    assert matching[0].category is FindingCategory.ANOMALOUS
    assert len(matching[0].evidence) == 2


def test_private_dns_answer_is_not_external():
    flow = FlowKey(Endpoint(CAMERA, 40000), Endpoint("192.168.1.1", 53), 17)
    observations = [
        _observation(
            "dns",
            flow,
            index=index,
            details={"questions": [{"name": "cam.local"}], "answers": [{"value": "192.168.1.10"}]},
        )
        for index in (0, 1)
    ]
    assert not [
        item
        for item in derive_findings(FindingContext(observations=observations))
        if "cam.local" in item.title
    ]


def test_outbound_not_in_baseline():
    flow = _flow(CAMERA, 50000, EXTERNAL, 443)
    without_baseline = derive_findings(FindingContext(flows=[flow]))
    assert not [item for item in without_baseline if "Outbound connection" in item.title]
    with_baseline = derive_findings(
        FindingContext(flows=[flow], baseline_addresses=frozenset({"192.168.1.1"}))
    )
    matching = [item for item in with_baseline if "Outbound connection" in item.title]
    assert len(matching) == 1
    assert EXTERNAL in matching[0].title
    known = derive_findings(FindingContext(flows=[flow], baseline_addresses=frozenset({EXTERNAL})))
    assert not [item for item in known if "Outbound connection" in item.title]


def test_cleartext_control_findings():
    rtsp_flow = FlowKey(Endpoint(CAMERA, 554), Endpoint(CLIENT, 50000), 6)
    onvif_flow = FlowKey(Endpoint(CAMERA, 80), Endpoint(CLIENT, 50001), 6)
    findings = derive_findings(
        FindingContext(
            observations=[
                _observation("rtsp", rtsp_flow, direction=FlowDirection.REVERSE),
                _observation("onvif-soap", onvif_flow, direction=FlowDirection.REVERSE),
            ]
        )
    )
    categories = {item.category for item in findings}
    assert FindingCategory.EXPOSURE in categories
    assert len([item for item in findings if item.category is FindingCategory.EXPOSURE]) == 2


def test_unexpected_service_port():
    flow = FlowKey(Endpoint(CAMERA, 12345), Endpoint(CLIENT, 50000), 6)
    findings = derive_findings(
        FindingContext(observations=[_observation("rtsp", flow, direction=FlowDirection.REVERSE)])
    )
    matching = [item for item in findings if item.title.startswith("Unexpected service")]
    assert len(matching) == 1
    assert "12345" in matching[0].title
    normal = FlowKey(Endpoint(CAMERA, 554), Endpoint(CLIENT, 50000), 6)
    assert not [
        item
        for item in derive_findings(
            FindingContext(observations=[_observation("rtsp", normal, direction=FlowDirection.REVERSE)])
        )
        if item.title.startswith("Unexpected service")
    ]


def test_nvr_relationship_from_multiple_services():
    flows = [
        _flow(CAMERA, 554, "192.168.1.2", 40000, index=0),
        _flow(CAMERA, 80, "192.168.1.2", 40001, index=1),
    ]
    findings = derive_findings(FindingContext(flows=flows))
    matching = [item for item in findings if "recorder/VMS relationship" in item.title]
    assert len(matching) == 1
    assert matching[0].category is FindingCategory.EXPECTED


def test_nvr_relationship_from_declared_recorder():
    flows = [_flow(CAMERA, 554, "192.168.1.2", 40000)]
    findings = derive_findings(FindingContext(flows=flows, nvr_addresses=frozenset({"192.168.1.2"})))
    assert [item for item in findings if "recorder/VMS relationship" in item.title]


def test_insufficient_capture_stream():
    stream = _stream(
        reconstruction=ReconstructionState.INSUFFICIENT_CAPTURE,
        reason="dynamic payload type 98 was not negotiated in this capture",
    )
    findings = derive_findings(FindingContext(streams=[stream]))
    matching = [item for item in findings if item.title.startswith("Capture is insufficient")]
    assert len(matching) == 1
    assert "not negotiated" in matching[0].description
    assert matching[0].evidence


def test_no_findings_for_quiet_capture():
    assert derive_findings(FindingContext()) == []


def test_findings_are_deterministic_and_sorted():
    flows = [
        _flow(CAMERA, 554, "192.168.1.2", 40000, index=1),
        _flow(CAMERA, 80, "192.168.1.2", 40001, index=2),
    ]
    first = [item.to_dict() for item in derive_findings(FindingContext(flows=flows))]
    second = [item.to_dict() for item in derive_findings(FindingContext(flows=flows))]
    assert first == second
    categories = [item["category"] for item in first]
    assert categories == sorted(categories)


def test_finding_metadata_is_complete():
    stream = _stream(reconstruction=ReconstructionState.INSUFFICIENT_CAPTURE, reason="missing negotiation")
    finding = derive_findings(FindingContext(streams=[stream]))[0]
    assert finding.finding_id.startswith("finding-")
    assert finding.impact
    assert finding.remediation
    assert finding.asset
    assert finding.first_timestamp == 6.0
    assert finding.last_timestamp == 6.0


def _credential_observation() -> ProtocolObservation:
    flow = FlowKey(Endpoint(CLIENT, 50000), Endpoint(CAMERA, 80), 6)
    return _observation(
        "http",
        flow,
        details={"headers": {"authorization": "[REDACTED]"}},
    )


def test_cleartext_credential_finding_requires_authorization():
    observation = _credential_observation()
    unauthorized = derive_findings(FindingContext(observations=[observation]))
    assert not [item for item in unauthorized if "authorization header" in item.title]
    authorized = derive_findings(
        FindingContext(observations=[observation], authorized_credentials=True)
    )
    matching = [item for item in authorized if "authorization header" in item.title]
    assert len(matching) == 1
    assert matching[0].category is FindingCategory.EXPOSURE
    assert matching[0].evidence


def test_no_credential_finding_without_visible_header():
    flow = FlowKey(Endpoint(CLIENT, 50000), Endpoint(CAMERA, 80), 6)
    observation = _observation("http", flow, details={"headers": {"host": "camera"}})
    findings = derive_findings(
        FindingContext(observations=[observation], authorized_credentials=True)
    )
    assert not [item for item in findings if "authorization header" in item.title]
