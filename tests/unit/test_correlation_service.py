"""Code-only tests for the correlation service (manifest/report -> history)."""

from __future__ import annotations

import hashlib
from pathlib import Path

import pytest

from kamkatz.camera.hardware.models import StateSnapshot
from kamkatz.network.analysis.models import (
    Confidence,
    FindingCategory,
    MediaStreamRecord,
    MediaTransport,
    ProtocolObservation,
    ReconstructionState,
    TrafficFinding,
    TrafficReport,
)
from kamkatz.network.capture.manifest import (
    CaptureManifest,
    CaptureManifestIntegrity,
    CaptureManifestSource,
    CaptureManifestTiming,
    ManifestStatus,
)
from kamkatz.network.capture.models import CaptureSourceType
from kamkatz.network.correlation import (
    CorrelationIntegrityError,
    CorrelationLookupError,
    CorrelationService,
    IdentityResolver,
    MatchConfidence,
    TrafficHistoryStore,
)
from kamkatz.network.flows.models import Endpoint, Flow, FlowDirection, FlowKey, PacketRef
from kamkatz.network.reconstruction.models import (
    Codec,
    MediaArtifact,
    ReconstructionReport,
)

CAMERA = "10.0.0.5"
NVR = "10.0.0.2"
EXTERNAL = "93.184.216.34"
SHA_A = "a" * 64
SHA_B = "b" * 64


# ------------------------------------------------------------------ builders
def _manifest(
    *,
    capture_id: str = "cap-1",
    sha256: str = SHA_A,
    asset_ids: tuple[str, ...] = ("cam-1",),
    started_at: str = "2026-01-01T00:00:00Z",
) -> CaptureManifest:
    return CaptureManifest(
        capture_id=capture_id,
        asset_ids=asset_ids,
        source=CaptureManifestSource(
            type=CaptureSourceType.INTERFACE,
            interface_id="mac-aabbccddeeff",
            interface_name_at_capture="en0",
            visibility_note="host-local capture",
        ),
        timing=CaptureManifestTiming(started_at=started_at),
        integrity=CaptureManifestIntegrity(sha256=sha256, size_bytes=1),
        status=ManifestStatus.COMPLETE,
    )


def _flow(
    source: str,
    source_port: int,
    destination: str,
    destination_port: int,
    *,
    transport: int = 6,
    index: int = 0,
) -> Flow:
    key = FlowKey(
        Endpoint(source, source_port), Endpoint(destination, destination_port), transport
    )
    return Flow(
        key=key,
        first_packet=PacketRef(index, float(index)),
        last_packet=PacketRef(index + 1, float(index) + 1.0),
        forward_packets=1,
        forward_bytes=100,
    )


def _observation(
    protocol: str,
    flow: FlowKey,
    *,
    details: dict | None = None,
    direction: FlowDirection = FlowDirection.FORWARD,
    index: int = 0,
) -> ProtocolObservation:
    return ProtocolObservation(
        observation_id=f"obs-{protocol}-{index}",
        flow=flow,
        direction=direction,
        parser_id=protocol,
        parser_version="1",
        protocol=protocol,
        confidence=Confidence.HIGH,
        packet_refs=(PacketRef(index, float(index)),),
        summary=f"{protocol} observation",
        details=details or {},
    )


def _stream(**overrides) -> MediaStreamRecord:
    values = {
        "stream_id": "stream-1",
        "capture_id": "cap-1",
        "asset_id": CAMERA,
        "source": Endpoint(CAMERA, 50000),
        "destination": Endpoint(NVR, 40000),
        "transport": MediaTransport.UDP_RTP,
        "codec": "h264",
        "payload_type": 96,
        "ssrc": 1,
        "packets": 5,
        "reconstruction": ReconstructionState.RECONSTRUCTED_COMPLETE,
    }
    values.update(overrides)
    return MediaStreamRecord(**values)


def _finding(category: FindingCategory) -> TrafficFinding:
    return TrafficFinding(
        finding_id=f"finding-{category.value}",
        category=category,
        title=f"{category.value} finding",
        description="observed",
        confidence=Confidence.HIGH,
        evidence=(),
        impact="",
        remediation="",
        first_timestamp=None,
        last_timestamp=None,
        asset=CAMERA,
    )


def _report(**overrides) -> TrafficReport:
    values = {
        "capture_path": "capture.pcapng",
        "capture_sha256": SHA_A,
        "capture_format": "pcapng",
    }
    values.update(overrides)
    return TrafficReport(**values)


def _store(tmp_path: Path) -> TrafficHistoryStore:
    return TrafficHistoryStore(tmp_path / "traffic")


def _service(tmp_path: Path, resolver=None) -> CorrelationService:
    return CorrelationService(_store(tmp_path), resolver)


# ------------------------------------------------------------------ manifest correlation
def test_manifest_asset_ids_come_first_then_resolved_endpoints(tmp_path: Path) -> None:
    resolver = IdentityResolver(
        [
            {"asset_id": "cam-1", "host": CAMERA},
            {"asset_id": "nvr-1", "host": NVR},
        ]
    )
    service = _service(tmp_path, resolver)
    report = _report(
        flows=[_flow(CAMERA, 50000, NVR, 554), _flow(CAMERA, 50001, EXTERNAL, 443)]
    )
    records = service.correlate_manifest(_manifest(asset_ids=("cam-1",)), report)
    assert len(records) == 1
    record = records[0]
    assert record.asset_ids == ("cam-1", "nvr-1")
    assert record.asset_confidence == {"cam-1": "operator", "nvr-1": "medium"}
    assert record.capture_sha256 == SHA_A
    assert record.observation_point == "interface:en0 (host-local capture)"
    assert EXTERNAL in record.external_destinations
    assert service.store.records("nvr-1") == [record]


def test_manifest_without_hash_is_refused(tmp_path: Path) -> None:
    service = _service(tmp_path)
    manifest = _manifest()
    unsigned = CaptureManifest(
        capture_id=manifest.capture_id,
        asset_ids=manifest.asset_ids,
        source=manifest.source,
        timing=manifest.timing,
        status=manifest.status,
    )
    with pytest.raises(CorrelationIntegrityError):
        service.correlate_manifest(unsigned)
    assert service.store.list_assets() == []


def test_manifest_and_report_hash_must_agree(tmp_path: Path) -> None:
    service = _service(tmp_path)
    with pytest.raises(CorrelationIntegrityError):
        service.correlate_manifest(_manifest(sha256=SHA_A), _report(capture_sha256=SHA_B))
    assert service.store.list_assets() == []


# ------------------------------------------------------------------ capture correlation
def test_correlate_capture_verifies_the_hash_before_linking(tmp_path: Path) -> None:
    path = tmp_path / "capture.pcapng"
    path.write_bytes(b"capture bytes")
    digest = hashlib.sha256(b"capture bytes").hexdigest()
    service = _service(tmp_path)
    with pytest.raises(CorrelationIntegrityError):
        service.correlate_capture(path, ("cam-1",), _report(capture_sha256=SHA_B))
    assert service.store.list_assets() == []

    record = service.correlate_capture(path, ("cam-1",), _report(capture_sha256=digest))
    assert record.capture_sha256 == digest
    assert service.store.records("cam-1") == [record]


def test_correlate_capture_without_report_hashes_the_file(tmp_path: Path) -> None:
    path = tmp_path / "capture.pcapng"
    path.write_bytes(b"other bytes")
    digest = hashlib.sha256(b"other bytes").hexdigest()
    service = _service(tmp_path)
    record = service.correlate_capture(path, ("cam-1", "nvr-1"))
    assert record.capture_sha256 == digest
    assert record.capture_id == f"capture-{digest[:12]}"
    assert record.observed_at == ""
    assert service.store.records("nvr-1") == [record]


def test_correlate_capture_missing_file_is_refused(tmp_path: Path) -> None:
    service = _service(tmp_path)
    with pytest.raises(CorrelationIntegrityError):
        service.correlate_capture(tmp_path / "missing.pcapng", ("cam-1",))


# ------------------------------------------------------------------ identity candidates
def test_local_unknowns_stay_unattributed_candidates(tmp_path: Path) -> None:
    service = _service(tmp_path)
    report = _report(flows=[_flow("10.0.0.9", 1234, "10.0.0.10", 80)])
    record = service.correlate_manifest(_manifest(asset_ids=()), report)[0]
    assert "unattributed:10.0.0.9" in record.asset_ids
    assert "unattributed:10.0.0.10" in record.asset_ids
    assert record.confidence("unattributed:10.0.0.9") is MatchConfidence.UNATTRIBUTED
    assert service.store.records("unattributed:10.0.0.9") == [record]


def test_external_addresses_are_destinations_not_candidates(tmp_path: Path) -> None:
    service = _service(tmp_path)
    report = _report(
        flows=[
            _flow(CAMERA, 40000, EXTERNAL, 443),
            _flow(CAMERA, 5353, "224.0.0.251", 5353, transport=17),
        ]
    )
    record = service.correlate_manifest(_manifest(asset_ids=("cam-1",)), report)[0]
    assert EXTERNAL in record.external_destinations
    assert f"unattributed:{EXTERNAL}" not in record.asset_ids
    assert "unattributed:224.0.0.251" not in record.asset_ids  # multicast is not an identity


# ------------------------------------------------------------------ report summaries
def test_report_is_summarized_into_the_record(tmp_path: Path) -> None:
    dns_flow = FlowKey(Endpoint(CAMERA, 40000), Endpoint("10.0.0.1", 53), 17)
    ntp_flow = FlowKey(Endpoint("10.0.0.1", 123), Endpoint(CAMERA, 40001), 17)
    report = _report(
        observations=[
            _observation(
                "dns",
                dns_flow,
                details={
                    "questions": [{"name": "cam.local", "type_name": "A"}],
                    "answers": [{"name": "cam.local", "type_name": "A", "value": CAMERA}],
                },
            ),
            _observation(
                "ntp",
                ntp_flow,
                direction=FlowDirection.REVERSE,
                details={"version": 4, "mode": "server", "stratum": 2},
            ),
        ],
        streams=[_stream()],
        findings=[_finding(FindingCategory.ANOMALOUS), _finding(FindingCategory.EXPOSURE)],
    )
    record = _service(tmp_path).correlate_manifest(_manifest(), report)[0]
    assert record.protocols == ("dns", "ntp")
    assert [stream.stream_id for stream in record.media_streams] == ["stream-1"]
    assert record.dns_observations == ("answer:cam.local:A:10.0.0.5", "query:cam.local:A")
    assert record.ntp_observations == ("peer:10.0.0.1:v4:server:stratum=2",)
    assert record.finding_counts == {"anomalous": 1, "exposure": 1}


def test_reconstruction_artifacts_and_hardware_refs_are_kept(tmp_path: Path) -> None:
    artifact = MediaArtifact(
        path="stream-1.h264",
        sha256="c" * 64,
        size=10,
        codec=Codec.H264,
        container="annexb",
        source_capture_sha256=SHA_A,
    )
    reconstruction = ReconstructionReport(
        stream_id="stream-1",
        capture_id="cap-1",
        capture_sha256=SHA_A,
        source_capture="capture.pcapng",
        artifacts=(artifact,),
        artifact_sha256="d" * 64,
    )
    snapshot = StateSnapshot(
        asset_id="cam-1", created_at="2026-01-01T00:00:00Z", provider="onvif"
    )
    record = _service(tmp_path).correlate_manifest(
        _manifest(), reconstruction=reconstruction, hardware_snapshots=[snapshot]
    )[0]
    assert record.reconstruction_artifacts == ("c" * 64, "d" * 64)
    assert record.hardware_snapshots == ("cam-1@2026-01-01T00:00:00Z[onvif]",)


# ------------------------------------------------------------------ history and diff
def test_history_and_diff_across_two_captures(tmp_path: Path) -> None:
    service = _service(tmp_path)
    first = service.correlate_manifest(
        _manifest(capture_id="cap-1", sha256=SHA_A),
        _report(
            capture_sha256=SHA_A,
            observations=[_observation("dns", FlowKey(Endpoint(CAMERA, 1), Endpoint("10.0.0.1", 53), 17))],
        ),
    )[0]
    second = service.correlate_manifest(
        _manifest(capture_id="cap-2", sha256=SHA_B, started_at="2026-02-01T00:00:00Z"),
        _report(
            capture_sha256=SHA_B,
            observations=[_observation("rtsp", FlowKey(Endpoint(CAMERA, 2), Endpoint(CAMERA, 554), 6))],
        ),
    )[0]
    assert service.history("cam-1") == [first, second]
    diff = service.diff("cam-1", "cap-1", "cap-2")
    assert diff.from_capture == "cap-1"
    assert diff.to_capture == "cap-2"
    assert ("added", "protocol") in [(change.kind.value, change.field) for change in diff.changes]
    assert ("removed", "protocol") in [
        (change.kind.value, change.field) for change in diff.changes
    ]


def test_diff_unknown_capture_is_a_lookup_error(tmp_path: Path) -> None:
    service = _service(tmp_path)
    service.correlate_manifest(_manifest())
    with pytest.raises(CorrelationLookupError):
        service.diff("cam-1", "cap-1", "cap-missing")


def test_render_summary_is_plain_and_informative(tmp_path: Path) -> None:
    record = _service(tmp_path).correlate_manifest(_manifest())[0]
    summary = CorrelationService(_store(tmp_path)).render_summary(record)
    assert record.record_id in summary
    assert "cap-1" in summary
    assert "cam-1 (operator)" in summary
    assert "\x1b[" not in summary
