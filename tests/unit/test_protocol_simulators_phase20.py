"""Phase 20 simulator tests: ONVIF/RTSP/RTP/NVR/PTZ determinism and behaviour.

Every simulator is exercised together with the real parser or value object it
feeds.  No socket, capture file or device is involved.
"""

from __future__ import annotations

import pytest

from kamkatz.camera.ptz.models import PtzBounds, PtzDirection, PtzMove
from kamkatz.network.reconstruction.rtp import order_rtp_packets
from kamkatz.recon.models import RelationshipType
from kamkatz.recon.onvif_discovery import parse_probe_matches
from kamkatz.recon.rtp_rtcp import classify_stream, parse_rtp_packet
from tests.protocol_simulators.onvif_sim import DEVICE_NS, MEDIA_NS, ONVIFSimulator
from tests.protocol_simulators.ptz_sim import PTZSimulator
from tests.protocol_simulators.recorder_sim import RecorderSimulator
from tests.protocol_simulators.rtp_sim import RTPStreamSimulator
from tests.protocol_simulators.rtsp_sim import RTSPSimulator

SOAP_ENVELOPE = "http://www.w3.org/2003/05/soap-envelope"


def _soap_request(namespace: str, action: str) -> str:
    return (
        f'<s:Envelope xmlns:s="{SOAP_ENVELOPE}">'
        f'<s:Body><{action} xmlns="{namespace}"/></s:Body>'
        "</s:Envelope>"
    )


# --------------------------------------------------------------------------- ONVIF
def test_onvif_serves_discovery_device_and_media() -> None:
    sim = ONVIFSimulator(media_profiles_flat=True)

    matches = parse_probe_matches(sim.probe_match_xml())
    assert len(matches) == 1
    assert matches[0].xaddrs == [sim.services["device"]]

    device_status, device_body = sim.handle_soap(
        _soap_request(DEVICE_NS, "GetDeviceInformation")
    )
    assert device_status == 200
    assert "GetDeviceInformationResponse" in device_body
    assert sim.model in device_body

    media_status, media_body = sim.handle_soap(_soap_request(MEDIA_NS, "GetProfiles"))
    assert media_status == 200
    assert "GetProfilesResponse" in media_body
    assert 'token="profile_1"' in media_body


def test_onvif_is_deterministic() -> None:
    first = ONVIFSimulator()
    second = ONVIFSimulator()
    assert first.probe_match_xml() == second.probe_match_xml()
    assert first.discovery_datagrams(delayed=2, malformed_first=True) == (
        second.discovery_datagrams(delayed=2, malformed_first=True)
    )
    request = _soap_request(DEVICE_NS, "GetServices")
    assert first.handle_soap(request) == second.handle_soap(request)


def test_onvif_unknown_action_is_a_fault_not_a_crash() -> None:
    sim = ONVIFSimulator()
    status, body = sim.handle_soap(_soap_request(DEVICE_NS, "DoSomethingWeird"))
    assert status == 500
    assert "Fault" in body


# --------------------------------------------------------------------------- RTSP
def test_rtsp_serves_varied_responses() -> None:
    sim = RTSPSimulator()
    variants = [
        sim.options_response(),
        sim.digest_challenge(),
        RTSPSimulator(auth_scheme="basic").basic_challenge(),
        sim.forbidden_response(),
        sim.not_found_response(),
        sim.describe_response("/live"),
    ]
    assert len(set(variants)) == len(variants)
    assert variants[0].startswith("RTSP/1.0 200 OK")
    assert "Digest" in variants[1] and variants[1].startswith("RTSP/1.0 401")
    assert "Basic" in variants[2]
    assert variants[3].startswith("RTSP/1.0 403")
    assert variants[4].startswith("RTSP/1.0 404")
    assert "m=video" in variants[5]


def test_rtsp_request_routing_is_deterministic() -> None:
    request = "DESCRIBE rtsp://127.0.0.1:554/live RTSP/1.0\r\nCSeq: 7\r\n\r\n"
    first = RTSPSimulator()
    second = RTSPSimulator()
    assert first.respond_to_request(request) == second.respond_to_request(request)
    assert "CSeq: 7" in first.respond_to_request(request)
    assert "405" in first.respond_to_request("SETUP rtsp://x/y RTSP/1.0\r\nCSeq: 1\r\n\r\n")


# --------------------------------------------------------------------------- RTP
def test_rtp_loss_reordering_and_duplicates() -> None:
    sim = RTPStreamSimulator(count=10, lost=(2,), reordered=(4,), duplicated=(6,))

    assert sim.arrivals() == sim.arrivals()  # deterministic
    ordered = order_rtp_packets(sim.reconstruction_packets())

    assert len(ordered.packets) == sim.expected_unique() == 9
    assert len(ordered.duplicates) == sim.expected_duplicates() == 1
    assert ordered.reordered == 1
    assert ordered.missing_packets == sim.expected_missing() == 1
    assert 0.0 < ordered.coverage < 1.0
    assert ordered.gaps[0].missing == 1


def test_rtp_datagrams_parse_and_ssrc_switch_is_detected() -> None:
    sim = RTPStreamSimulator(count=6)
    assert all(parse_rtp_packet(datagram) is not None for datagram in sim.datagrams())
    assert classify_stream(sim.parsed_packets()).ssrc_stable is True

    switched = RTPStreamSimulator(count=6, ssrc_switch_at=3)
    assert classify_stream(switched.parsed_packets()).ssrc_stable is False


def test_rtp_clean_stream_has_full_coverage() -> None:
    ordered = order_rtp_packets(RTPStreamSimulator(count=8).reconstruction_packets())
    assert ordered.duplicates == ()
    assert ordered.gaps == ()
    assert ordered.coverage == 1.0


# --------------------------------------------------------------------------- NVR
def test_nvr_channel_relationships() -> None:
    recorder = RecorderSimulator()
    assert recorder.channel_map() == {
        channel.channel_id: channel.camera_id for channel in recorder.channels
    }
    assert recorder.track_map() == {
        channel.track_id: channel.channel_id for channel in recorder.channels
    }
    relationships = recorder.relationships()
    assert len(relationships) == len(recorder.channels)
    for relationship, channel in zip(relationships, recorder.channels, strict=True):
        assert relationship.relationship_type is RelationshipType.CAMERA_TO_NVR
        assert relationship.source_asset_id == channel.camera_id
        assert relationship.target_asset_id == recorder.recorder_id
        assert 0.0 < relationship.confidence <= 1.0


def test_nvr_inventory_and_replay_are_deterministic() -> None:
    first = RecorderSimulator()
    second = RecorderSimulator()
    assert first.camera_inventory() == second.camera_inventory()
    assert first.replay_metadata() == second.replay_metadata()
    assert first.input_channels_xml() == second.input_channels_xml()


# --------------------------------------------------------------------------- PTZ
def test_ptz_move_is_clamped_to_bounds() -> None:
    bounds = PtzBounds(pan_min=-0.5, pan_max=0.5, tilt_min=-0.25, tilt_max=0.25, max_speed=0.5)
    sim = PTZSimulator(bounds=bounds)
    assert sim.move(PtzMove(PtzDirection.RIGHT, speed=1.0, duration_seconds=30.0))
    assert sim.pan == bounds.pan_max
    assert sim.within_bounds()
    assert sim.status().moving is True
    # speed is clamped too
    assert PtzMove(PtzDirection.RIGHT, speed=1.0).components(bounds)["pan"] == bounds.max_speed


def test_ptz_stop_and_inertia_stay_inside_bounds() -> None:
    bounds = PtzBounds(pan_min=-0.5, pan_max=0.5)
    sim = PTZSimulator(bounds=bounds, inertia_ticks=100)
    assert sim.move(PtzMove(PtzDirection.LEFT, speed=1.0, duration_seconds=30.0))
    assert sim.pan == bounds.pan_min
    sim.stop()
    assert sim.stop_count == 1
    assert sim.status().moving is False
    assert sim.within_bounds()
    assert sim.pan == bounds.pan_min


def test_ptz_refuses_motion_without_a_stop_path() -> None:
    sim = PTZSimulator(stop_supported=False)
    assert sim.move(PtzMove(PtzDirection.LEFT, speed=0.5, duration_seconds=1.0)) is False
    assert sim.refused_moves == 1
    assert sim.pan == 0.0
    with pytest.raises(ValueError):
        PTZSimulator().move(PtzMove(PtzDirection.STOP, speed=0.5, duration_seconds=1.0))


def test_ptz_emergency_stop_latches() -> None:
    sim = PTZSimulator()
    sim.emergency_stop()
    assert sim.latched is True
    assert sim.move(PtzMove(PtzDirection.UP, speed=0.5, duration_seconds=1.0)) is False
    assert sim.tilt == 0.0
