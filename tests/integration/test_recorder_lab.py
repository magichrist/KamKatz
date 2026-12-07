"""Recorder lab: channel inventory, camera mapping, replay metadata and roles.

Uses the recorder simulator with the real ISAPI channel parsers and the real
device-role classifier.  No device is contacted.
"""

from __future__ import annotations

from kamkatz.recon.adapters.hikvision_isapi import (
    parse_input_proxy_channels,
    parse_streaming_channels,
)
from kamkatz.recon.models import DeviceRole
from kamkatz.recon.role_classifier import DeviceRoleClassifier
from tests.protocol_simulators.recorder_sim import MAX_CHANNELS, RecorderChannel, RecorderSimulator


def test_channel_inventory_xml_matches_channel_map() -> None:
    recorder = RecorderSimulator()
    parsed = parse_input_proxy_channels(recorder.input_channels_xml())
    assert [int(channel.channel_id) for channel in parsed] == list(recorder.channel_map())
    assert {int(channel.channel_id): channel.ip_address for channel in parsed} == {
        channel.channel_id: channel.ip for channel in recorder.channels
    }


def test_streaming_channels_metadata() -> None:
    recorder = RecorderSimulator()
    parsed = parse_streaming_channels(recorder.streaming_channels_xml())
    assert len(parsed) == len(recorder.channels)
    assert {channel.codec for channel in parsed} == {channel.codec for channel in recorder.channels}
    assert all(channel.width == 1920 for channel in parsed)


def test_camera_to_recorder_relationships() -> None:
    recorder = RecorderSimulator()
    relationships = recorder.relationships()
    assert len(relationships) == len(recorder.channels)
    assert all(rel.relationship_type is not None for rel in relationships)
    for rel in relationships:
        assert rel.target_asset_id == recorder.recorder_id
        assert rel.source_asset_id in {channel.camera_id for channel in recorder.channels}
        assert rel.confidence <= 1.0


def test_replay_metadata_track_mapping() -> None:
    recorder = RecorderSimulator()
    metadata = recorder.replay_metadata()
    assert metadata["track_count"] == len(recorder.channels)
    tracks = metadata["tracks"]
    assert isinstance(tracks, list)
    for track in tracks:
        assert recorder.channel_for_track(track["track_id"]) == track["channel_id"]
    assert recorder.channel_for_track(999) is None


def test_online_channel_filter() -> None:
    recorder = RecorderSimulator()
    online = recorder.online_channels()
    assert len(online) == len([c for c in recorder.channels if c.online])
    assert all(channel.online for channel in online)


def test_role_classifier_separates_recorder_from_camera() -> None:
    recorder = RecorderSimulator()
    classifier = DeviceRoleClassifier()

    recorder_result = classifier.classify(recorder.services(), recorder.capabilities(), [])
    assert recorder_result.role in (DeviceRole.DVR, DeviceRole.NVR)
    assert recorder_result.evidence

    camera_result = classifier.classify(recorder.camera_services(), [], [])
    assert camera_result.role is DeviceRole.CAMERA
    assert camera_result.confidence > 0


def test_channel_inventory_is_bounded() -> None:
    channels = [
        RecorderChannel(index, f"cam-{index}", f"Cam {index}", f"192.0.2.{index}")
        for index in range(1, MAX_CHANNELS + 10)
    ]
    recorder = RecorderSimulator(channels=channels)
    assert len(recorder.camera_inventory()) == MAX_CHANNELS
