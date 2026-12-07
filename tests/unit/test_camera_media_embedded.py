"""Code-only tests for the embedded backend: honest unavailable path."""

from __future__ import annotations

import pytest

from kamkatz.camera.media import (
    BackendKind,
    ProfileConfidence,
    SessionNotFoundError,
    StreamDescriptor,
    StreamOpenError,
    StreamProfile,
)
from kamkatz.camera.media.backends import embedded as embedded_module
from kamkatz.camera.media.backends.embedded import EmbeddedBackend


def _descriptor() -> StreamDescriptor:
    return StreamDescriptor(
        profile=StreamProfile(
            profile_id="main",
            codec="H264",
            transport="rtsp",
            uri_source="onvif-media1",
            confidence=ProfileConfidence.HIGH,
            is_main_stream=True,
        ),
        uri="rtsp://192.0.2.10:554/live",
    )


async def test_probe_without_gstreamer_is_explicitly_unavailable(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(embedded_module, "_load_gst", lambda: None)
    backend = EmbeddedBackend()
    capabilities = await backend.probe()
    assert backend.kind is BackendKind.EMBEDDED
    assert not capabilities.available
    assert "GStreamer" in capabilities.reason
    assert "install" in capabilities.reason.lower()
    assert capabilities.codecs == ()
    assert not capabilities.supports_credentials


async def test_open_without_gstreamer_never_pretends_to_play(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(embedded_module, "_load_gst", lambda: None)
    backend = EmbeddedBackend()
    with pytest.raises(StreamOpenError, match="GStreamer"):
        await backend.open(_descriptor())


async def test_status_of_unknown_session_is_explicit(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(embedded_module, "_load_gst", lambda: None)
    backend = EmbeddedBackend()
    with pytest.raises(SessionNotFoundError, match="unknown embedded session"):
        await backend.status("embedded-missing")
