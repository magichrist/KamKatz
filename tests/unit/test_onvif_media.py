"""Unit tests for kamkatz.recon.onvif_media.

All SOAP exchanges are served by canned ``send`` callables; no sockets are
opened and no stream content is captured.
"""

from __future__ import annotations

import asyncio

from kamkatz.recon.onvif_media import (
    GetProfilesResult,
    MediaClient,
    MediaProfile,
    StreamUriResult,
)

GET_PROFILES_XML = """<?xml version="1.0" encoding="UTF-8"?>
<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"
            xmlns:trt="http://www.onvif.org/ver10/media/wsdl"
            xmlns:tt="http://www.onvif.org/ver10/schema">
  <s:Body>
    <trt:GetProfilesResponse xmlns:trt="http://www.onvif.org/ver10/media/wsdl">
      <trt:Profiles>
        <trt:Profile token="Profile1" name="Main">
          <trt:VideoSourceConfiguration token="VSC1" name="VideoSource">
            <tt:Source token="VideoSourceToken"/>
          </trt:VideoSourceConfiguration>
          <trt:VideoEncoderConfiguration token="VEC1" name="H264">
            <tt:Encoding>H264</tt:Encoding>
            <tt:Resolution><tt:Width>1920</tt:Width><tt:Height>1080</tt:Height></tt:Resolution>
            <tt:Bitrate>4096</tt:Bitrate>
          </trt:VideoEncoderConfiguration>
          <trt:AudioSourceConfiguration token="ASC1" name="AudioSource">
            <tt:Source token="AudioSourceToken"/>
          </trt:AudioSourceConfiguration>
          <trt:AudioEncoderConfiguration token="AEC1" name="AAC">
            <tt:Encoding>AAC</tt:Encoding>
            <tt:Bitrate>128</tt:Bitrate>
          </trt:AudioEncoderConfiguration>
          <trt:PTZConfiguration token="PTC1" name="PTZ">
            <tt:PTZNode token="PTZNodeToken"/>
          </trt:PTZConfiguration>
        </trt:Profile>
      </trt:Profiles>
    </trt:GetProfilesResponse>
  </s:Body>
</s:Envelope>"""

GET_STREAM_URI_XML = """<?xml version="1.0" encoding="UTF-8"?>
<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"
            xmlns:trt="http://www.onvif.org/ver10/media/wsdl"
            xmlns:tt="http://www.onvif.org/ver10/schema">
  <s:Body>
    <trt:GetStreamUriResponse xmlns:trt="http://www.onvif.org/ver10/media/wsdl">
      <trt:MediaUri>
        <tt:Uri>rtsp://10.0.0.10:554/onvif1</tt:Uri>
      </trt:MediaUri>
    </trt:GetStreamUriResponse>
  </s:Body>
</s:Envelope>"""

GET_SNAPSHOT_URI_XML = """<?xml version="1.0" encoding="UTF-8"?>
<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"
            xmlns:trt="http://www.onvif.org/ver10/media/wsdl"
            xmlns:tt="http://www.onvif.org/ver10/schema">
  <s:Body>
    <trt:GetSnapshotUriResponse xmlns:trt="http://www.onvif.org/ver10/media/wsdl">
      <trt:MediaUri>
        <tt:Uri>http://10.0.0.10:80/onvif-http/snapshot</tt:Uri>
      </trt:MediaUri>
    </trt:GetSnapshotUriResponse>
  </s:Body>
</s:Envelope>"""


def _client(reply: str) -> MediaClient:
    async def send(xml: str, headers: dict[str, str]):
        return 200, reply

    return MediaClient("http://10.0.0.10:80/onvif/media", send)


async def _no_response(*_args, **_kwargs):
    return 0, ""


def test_get_profiles_parses_video_audio_ptz() -> None:
    client = _client(GET_PROFILES_XML)
    result = asyncio.run(client.get_profiles())
    assert isinstance(result, GetProfilesResult)
    assert result.fault is None
    assert len(result.profiles) == 1
    profile = result.profiles[0]
    assert isinstance(profile, MediaProfile)
    assert profile.token == "Profile1"
    assert profile.name == "Main"
    assert profile.video_source.token == "VSC1"
    assert profile.video_source.source_token == "VideoSourceToken"
    assert profile.audio_source.token == "ASC1"
    assert profile.audio_source.source_token == "AudioSourceToken"
    assert profile.video_encoder.token == "VEC1"
    assert profile.video_encoder.encoding == "H264"
    assert profile.video_encoder.resolution == "1920x1080"
    assert profile.video_encoder.bitrate == 4096
    assert profile.audio_encoder.encoding == "AAC"
    assert profile.audio_encoder.bitrate == 128
    assert profile.ptz.token == "PTC1"
    assert profile.ptz.ptz_node_token == "PTZNodeToken"


def test_get_stream_uri_returns_uri() -> None:
    client = _client(GET_STREAM_URI_XML)
    result = asyncio.run(client.get_stream_uri("Profile1"))
    assert isinstance(result, StreamUriResult)
    assert result.uri == "rtsp://10.0.0.10:554/onvif1"
    assert result.fault is None


def test_get_snapshot_uri_returns_uri() -> None:
    client = _client(GET_SNAPSHOT_URI_XML)
    result = asyncio.run(client.get_snapshot_uri("Profile1"))
    assert result.uri == "http://10.0.0.10:80/onvif-http/snapshot"
    assert result.fault is None


def test_network_failure_returns_empty_result() -> None:
    client = MediaClient("http://10.0.0.10:80/onvif/media", _no_response)
    result = asyncio.run(client.get_profiles())
    assert result.profiles == []
    assert result.fault is None


def test_media2_client_uses_media2_namespace() -> None:
    client = MediaClient("http://10.0.0.10:80/onvif/media2", _no_response, media2=True)
    assert client.ns == "http://www.onvif.org/ver20/media/wsdl"
    assert client.media2 is True
    media1 = MediaClient("http://10.0.0.10:80/onvif/media", _no_response)
    assert media1.ns == "http://www.onvif.org/ver10/media/wsdl"


def test_stream_uri_result_defaults() -> None:
    result = StreamUriResult()
    assert result.uri == ""
    assert result.fault is None
