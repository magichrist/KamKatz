"""Deterministic recorder/NVR simulator.

Models a multi-channel recorder: channel inventory (ISAPI-style XML and plain
mappings), camera-to-recorder relationships, streaming metadata and replay
track metadata.  Used to verify channel mapping, relationship direction and
role classification without a device.

No socket is opened and every list is bounded by ``MAX_CHANNELS``.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from kamkatz.recon.models import (
    Capability,
    CapabilityState,
    CapabilityType,
    Relationship,
    RelationshipType,
    Service,
    ServiceState,
)

MAX_CHANNELS = 64
ISAPI_NS = "http://www.hikvision.com/ver20/XMLSchema"


@dataclass(frozen=True, slots=True)
class RecorderChannel:
    """One camera input on a recorder."""

    channel_id: int
    camera_id: str
    name: str
    ip: str
    port: int = 80
    online: bool = True
    protocol: str = "ONVIF"
    stream_path: str = "/Streaming/Channels/101"
    track_id: int = 1
    codec: str = "H.264"
    width: int = 1920
    height: int = 1080


def _default_channels() -> list[RecorderChannel]:
    return [
        RecorderChannel(1, "cam-front", "Front Door", "192.0.2.11", track_id=1),
        RecorderChannel(2, "cam-yard", "Back Yard", "192.0.2.12", track_id=2, codec="H.265"),
        RecorderChannel(3, "cam-garage", "Garage", "192.0.2.13", online=False, track_id=3),
        RecorderChannel(4, "cam-gate", "Gate", "192.0.2.14", port=8080, track_id=4, codec="MJPEG"),
    ]


@dataclass
class RecorderSimulator:
    """One simulated NVR with camera channels."""

    recorder_id: str = "nvr-lab-1"
    host: str = "192.0.2.10"
    model: str = "DS-7616NI-K2"
    firmware: str = "V4.22.000 build 200101"
    control_port: int = 37777
    rtsp_port: int = 554
    http_port: int = 80
    channels: list[RecorderChannel] = field(default_factory=_default_channels)

    def __post_init__(self) -> None:
        self.channels = self.channels[:MAX_CHANNELS]

    # ------------------------------------------------------------------ inventory
    def camera_inventory(self) -> list[dict[str, object]]:
        return [
            {
                "channel_id": channel.channel_id,
                "camera_id": channel.camera_id,
                "name": channel.name,
                "ip": channel.ip,
                "port": channel.port,
                "online": channel.online,
                "protocol": channel.protocol,
                "stream_path": channel.stream_path,
            }
            for channel in self.channels
        ]

    def channel_map(self) -> dict[int, str]:
        return {channel.channel_id: channel.camera_id for channel in self.channels}

    def track_map(self) -> dict[int, int]:
        return {channel.track_id: channel.channel_id for channel in self.channels}

    def online_channels(self) -> list[RecorderChannel]:
        return [channel for channel in self.channels if channel.online]

    # ------------------------------------------------------------------ ISAPI XML
    def input_channels_xml(self) -> str:
        entries = "".join(
            "<InputProxyChannel>"
            f"<id>{channel.channel_id}</id>"
            f"<name>{channel.name}</name>"
            f"<online>{str(channel.online).lower()}</online>"
            f"<streaming>{str(channel.online).lower()}</streaming>"
            "<sourceInputPortDescriptor>"
            f"<proxyProtocol>{channel.protocol}</proxyProtocol>"
            f"<ipAddress>{channel.ip}</ipAddress>"
            f"<managePortNo>{channel.port}</managePortNo>"
            "</sourceInputPortDescriptor>"
            "</InputProxyChannel>"
            for channel in self.channels
        )
        return (
            f'<InputProxyChannelList xmlns="{ISAPI_NS}">{entries}</InputProxyChannelList>'
        )

    def streaming_channels_xml(self) -> str:
        entries = "".join(
            "<StreamingChannel>"
            f"<id>{channel.channel_id}01</id>"
            f"<channelName>{channel.name} Main</channelName>"
            "<enabled>true</enabled>"
            "<Video>"
            f"<videoCodecType>{channel.codec}</videoCodecType>"
            f"<videoResolutionWidth>{channel.width}</videoResolutionWidth>"
            f"<videoResolutionHeight>{channel.height}</videoResolutionHeight>"
            "<maxFrameRate>25</maxFrameRate>"
            "</Video>"
            "</StreamingChannel>"
            for channel in self.channels
        )
        return f'<StreamingChannelList xmlns="{ISAPI_NS}">{entries}</StreamingChannelList>'

    # ------------------------------------------------------------------ relationships
    def relationships(self) -> list[Relationship]:
        """Camera -> recorder links (one per channel, bounded)."""
        return [
            Relationship(
                relationship_id=f"{self.recorder_id}-ch{channel.channel_id}",
                source_asset_id=channel.camera_id,
                target_asset_id=self.recorder_id,
                relationship_type=RelationshipType.CAMERA_TO_NVR,
                evidence=f"InputProxy channel {channel.channel_id} lists {channel.ip}:{channel.port}",
                confidence=0.9 if channel.online else 0.6,
            )
            for channel in self.channels
        ]

    # ------------------------------------------------------------------ replay
    def replay_metadata(self) -> dict[str, object]:
        """Replay tracks with channel/camera mapping (bounded, no media)."""
        tracks = [
            {
                "track_id": channel.track_id,
                "channel_id": channel.channel_id,
                "camera_id": channel.camera_id,
                "codec": channel.codec,
                "start": "2025-01-01T00:00:00Z",
                "end": "2025-01-01T00:05:00Z",
            }
            for channel in self.channels
        ]
        return {
            "recorder_id": self.recorder_id,
            "tracks": tracks,
            "playback_uri": f"rtsp://{self.host}:{self.rtsp_port}/Streaming/tracks/101",
            "track_count": len(tracks),
        }

    def channel_for_track(self, track_id: int) -> int | None:
        return self.track_map().get(track_id)

    # ------------------------------------------------------------------ services
    def services(self) -> list[Service]:
        """Observed services of an NVR: RTSP, recorder control and web UI."""
        return [
            Service(
                service_id=f"{self.recorder_id}-rtsp",
                host=self.host,
                port=self.rtsp_port,
                transport="tcp",
                state=ServiceState.OPEN,
                service_name="rtsp",
                product="Recorder streaming",
                confidence=0.8,
            ),
            Service(
                service_id=f"{self.recorder_id}-control",
                host=self.host,
                port=self.control_port,
                transport="tcp",
                state=ServiceState.OPEN,
                service_name="dahua",
                product="Recorder control",
                confidence=0.7,
            ),
            Service(
                service_id=f"{self.recorder_id}-http",
                host=self.host,
                port=self.http_port,
                transport="tcp",
                state=ServiceState.OPEN,
                service_name="http",
                product="Recorder web UI",
                confidence=0.7,
            ),
        ]

    def camera_services(self) -> list[Service]:
        """Observed services of a plain camera (no recorder control port)."""
        return [
            Service(
                service_id="cam-front-rtsp",
                host="192.0.2.11",
                port=554,
                transport="tcp",
                state=ServiceState.OPEN,
                service_name="rtsp",
                confidence=0.8,
            ),
            Service(
                service_id="cam-front-http",
                host="192.0.2.11",
                port=80,
                transport="tcp",
                state=ServiceState.OPEN,
                service_name="http",
                confidence=0.6,
            ),
        ]

    def capabilities(self) -> list[Capability]:
        return [
            Capability(
                capability_id=f"{self.recorder_id}-record",
                asset_id=self.recorder_id,
                capability_type=CapabilityType.RECORDING,
                state=CapabilityState.OBSERVED,
                evidence="replay tracks returned for four channels",
                confidence=0.9,
            ),
            Capability(
                capability_id=f"{self.recorder_id}-storage",
                asset_id=self.recorder_id,
                capability_type=CapabilityType.STORAGE,
                state=CapabilityState.OBSERVED,
                evidence="recorder exposes stored replay metadata",
                confidence=0.8,
            ),
        ]
