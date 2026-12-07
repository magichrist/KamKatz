"""Code-only tests for stream profile discovery with injected fakes."""

from __future__ import annotations

import pytest

from kamkatz.camera.media import (
    DiscoveryContext,
    ProfileConfidence,
    ProfileDiscovery,
    ResolvedCredential,
    SecretRef,
    StreamDescriptor,
    StreamProfile,
    VendorStream,
)
from kamkatz.camera.media.streams import _dedupe  # type: ignore[attr-defined]
from kamkatz.recon.onvif_media import (
    GetProfilesResult,
    MediaProfile,
    StreamUriResult,
    VideoEncoderConfiguration,
)

SDP_TEXT = "\r\n".join(
    [
        "RTSP/1.0 200 OK",
        "Content-Type: application/sdp",
        "",
        "v=0",
        "o=- 0 0 IN IP4 192.0.2.10",
        "s=Media",
        "m=video 0 RTP/AVP 96",
        "a=rtpmap:96 H264/90000",
    ]
)


class FakeOnvif:
    def __init__(
        self,
        profiles: list[MediaProfile],
        *,
        media2: bool = False,
        snapshot: bool = True,
    ) -> None:
        self._profiles = profiles
        self._media2 = media2
        self._snapshot = snapshot
        self.credential_calls: list[tuple[str, str] | None] = []
        self.stream_calls: list[str] = []

    @property
    def media2(self) -> bool:
        return self._media2

    async def get_profiles(self, credentials: tuple[str, str] | None = None) -> GetProfilesResult:
        self.credential_calls.append(credentials)
        return GetProfilesResult(profiles=list(self._profiles))

    async def get_stream_uri(
        self,
        profile_token: str,
        stream: str = "RTP-Unicast",
        protocol: str = "RTSP",
        credentials: tuple[str, str] | None = None,
    ) -> StreamUriResult:
        self.stream_calls.append(profile_token)
        return StreamUriResult(uri=f"rtsp://192.0.2.10:554/{profile_token}")

    async def get_snapshot_uri(
        self, profile_token: str, credentials: tuple[str, str] | None = None
    ) -> StreamUriResult:
        return StreamUriResult(uri=f"http://192.0.2.10/{profile_token}.jpg" if self._snapshot else "")


class FakeVendor:
    name = "hikvision"

    def __init__(self, streams: list[VendorStream]) -> None:
        self._streams = streams

    def streams(self, host: str) -> list[VendorStream]:
        return list(self._streams)


def _profile(token: str, resolution: str, *, name: str = "") -> MediaProfile:
    return MediaProfile(
        token=token,
        name=name or token,
        video_encoder=VideoEncoderConfiguration(encoding="H264", resolution=resolution, bitrate=2048),
    )


async def test_onvif_profiles_are_reused_with_metadata() -> None:
    source = FakeOnvif([_profile("main", "1920x1080"), _profile("sub", "640x480")])
    discovery = ProfileDiscovery(DiscoveryContext(host="192.0.2.10", onvif=[source]))
    streams = await discovery.discover()

    by_id = {stream.profile.profile_id: stream for stream in streams}
    main = by_id["main"]
    assert main.profile.codec == "H264"
    assert main.profile.width == 1920
    assert main.profile.height == 1080
    assert main.profile.bitrate == 2048
    assert main.profile.confidence is ProfileConfidence.HIGH
    assert main.profile.uri_source == "onvif-media1"
    assert main.profile.is_main_stream
    assert not by_id["sub"].profile.is_main_stream
    assert by_id["main-snapshot"].profile.codec == "JPEG"


async def test_onvif_media2_source_is_recorded() -> None:
    source = FakeOnvif([_profile("Profile_1", "1280x720")], media2=True, snapshot=False)
    discovery = ProfileDiscovery(DiscoveryContext(host="192.0.2.10", onvif=[source]))
    streams = await discovery.discover()
    assert [stream.profile.uri_source for stream in streams] == ["onvif-media2"]


async def test_onvif_credentials_resolved_from_secret_reference() -> None:
    source = FakeOnvif([_profile("main", "1920x1080")], snapshot=False)
    context = DiscoveryContext(
        host="192.0.2.10",
        onvif=[source],
        secret_ref=SecretRef("cam-01", username="admin"),
        resolve_secret=lambda _ref: ResolvedCredential("admin", "pw"),
    )
    await ProfileDiscovery(context).discover()
    assert source.credential_calls == [("admin", "pw")]


async def test_guessed_rtsp_paths_are_low_confidence() -> None:
    context = DiscoveryContext(host="192.0.2.10", rtsp_candidate_paths=["/live", "/stream"])
    streams = await ProfileDiscovery(context).discover()
    assert len(streams) == 2
    assert all(stream.profile.confidence is ProfileConfidence.LOW for stream in streams)
    assert all(stream.profile.uri_source == "rtsp-guess" for stream in streams)
    assert all(not stream.profile.is_main_stream for stream in streams)
    assert streams[0].uri.startswith("rtsp://192.0.2.10:554/")


async def test_described_rtsp_path_is_medium_confidence() -> None:
    async def describe(uri: str) -> tuple[int, str]:
        assert uri == "rtsp://192.0.2.10:554/live"
        return 200, SDP_TEXT

    context = DiscoveryContext(host="192.0.2.10", rtsp_candidate_paths=["/live"], rtsp_describe=describe)
    streams = await ProfileDiscovery(context).discover()
    assert len(streams) == 1
    assert streams[0].profile.confidence is ProfileConfidence.MEDIUM
    assert streams[0].profile.codec == "H264"
    assert streams[0].profile.uri_source == "rtsp-describe"


async def test_failed_describe_is_dropped() -> None:
    async def describe(_uri: str) -> tuple[int, str]:
        return 401, "RTSP/1.0 401 Unauthorized"

    context = DiscoveryContext(host="192.0.2.10", rtsp_candidate_paths=["/live"], rtsp_describe=describe)
    assert await ProfileDiscovery(context).discover() == []


async def test_vendor_adapter_source_is_recorded() -> None:
    vendor = FakeVendor(
        [
            VendorStream(
                profile=StreamProfile(
                    profile_id="vendor-main",
                    codec="H265",
                    transport="rtsp",
                    confidence=ProfileConfidence.MEDIUM,
                ),
                uri="rtsp://192.0.2.10:554/Streaming/Channels/101",
            )
        ]
    )
    context = DiscoveryContext(host="192.0.2.10", vendor_providers=[vendor])
    streams = await ProfileDiscovery(context).discover()
    assert [stream.profile.uri_source for stream in streams] == ["adapter:hikvision"]


async def test_snapshot_endpoints_are_recorded() -> None:
    context = DiscoveryContext(host="192.0.2.10", snapshot_endpoints=["http://192.0.2.10/snap.jpg"])
    streams = await ProfileDiscovery(context).discover()
    assert len(streams) == 1
    assert streams[0].profile.codec == "JPEG"
    assert streams[0].profile.confidence is ProfileConfidence.MEDIUM
    assert streams[0].profile.uri_source == "http-snapshot"


async def test_duplicate_uri_keeps_the_best_confidence() -> None:
    source = FakeOnvif([_profile("main", "1920x1080")], snapshot=False)
    vendor = FakeVendor(
        [
            VendorStream(
                profile=StreamProfile(profile_id="vendor-main", confidence=ProfileConfidence.MEDIUM),
                uri="rtsp://192.0.2.10:554/main",
            )
        ]
    )
    streams = await ProfileDiscovery(
        DiscoveryContext(host="192.0.2.10", onvif=[source], vendor_providers=[vendor])
    ).discover()
    matches = [s for s in streams if s.uri == "rtsp://192.0.2.10:554/main"]
    assert len(matches) == 1
    assert matches[0].profile.confidence is ProfileConfidence.HIGH


def test_dedupe_prefers_main_stream_on_equal_confidence() -> None:
    uri = "rtsp://192.0.2.10/live"
    plain = StreamProfile(profile_id="a", confidence=ProfileConfidence.HIGH)
    main = StreamProfile(profile_id="b", confidence=ProfileConfidence.HIGH, is_main_stream=True)

    best = _dedupe(
        [
            StreamDescriptor(profile=plain, uri=uri),
            StreamDescriptor(profile=main, uri=uri),
        ]
    )
    assert len(best) == 1
    assert best[0].profile.is_main_stream


def test_discovery_context_validates_host_and_port() -> None:
    with pytest.raises(ValueError):
        DiscoveryContext(host="  ")
    with pytest.raises(ValueError):
        DiscoveryContext(host="192.0.2.10", rtsp_port=0)
