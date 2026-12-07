"""Code-only tests for camera media models: URI redaction, sessions and errors."""

from __future__ import annotations

import pytest

from kamkatz.camera.media import (
    BackendCapabilities,
    BackendKind,
    MediaSession,
    PlaybackState,
    PlaybackStatus,
    ProfileConfidence,
    ResolvedCredential,
    SecretRef,
    StreamDescriptor,
    StreamProfile,
    mask_uri,
    transport_for_uri,
    uri_has_userinfo,
)

CANARY = "canary-MEDIA-SECRET-42"
URI = f"rtsp://admin:{CANARY}@192.0.2.10:554/Streaming/Channels/101?password={CANARY}"


def _profile(**overrides: object) -> StreamProfile:
    values: dict[str, object] = {
        "profile_id": "main",
        "name": "Main",
        "codec": "H264",
        "width": 1920,
        "height": 1080,
        "transport": "rtsp",
        "uri_source": "onvif-media1",
        "confidence": ProfileConfidence.HIGH,
        "is_main_stream": True,
    }
    values.update(overrides)
    return StreamProfile(**values)  # type: ignore[arg-type]


def test_descriptor_display_uri_masks_userinfo_and_query_secrets() -> None:
    descriptor = StreamDescriptor(profile=_profile(), uri=URI)
    display = descriptor.display_uri
    assert CANARY not in display
    assert "admin" not in display
    assert "[REDACTED]" in display
    assert "192.0.2.10" in display


def test_descriptor_repr_and_to_dict_never_leak() -> None:
    descriptor = StreamDescriptor(
        profile=_profile(), uri=URI, secret_ref=SecretRef("cam-01", username="admin")
    )
    assert CANARY not in repr(descriptor)
    assert CANARY not in str(descriptor.to_dict())
    assert descriptor.to_dict()["secret_ref"] == "cam-01"


def test_descriptor_requires_credentials_for_reference_or_inline_userinfo() -> None:
    anonymous = StreamDescriptor(profile=_profile(), uri="rtsp://192.0.2.10/stream")
    assert not anonymous.requires_credentials
    assert StreamDescriptor(profile=_profile(), uri=URI).requires_credentials
    assert StreamDescriptor(
        profile=_profile(), uri="rtsp://192.0.2.10/stream", secret_ref=SecretRef("cam-01")
    ).requires_credentials


def test_mask_uri_also_masks_registered_secret_values() -> None:
    masked = mask_uri(f"rtsp://192.0.2.10/live?token={CANARY}", secrets=[CANARY])
    assert CANARY not in masked


def test_uri_helpers() -> None:
    assert uri_has_userinfo("rtsp://user:pass@host/live")
    assert not uri_has_userinfo("rtsp://host/live")
    assert transport_for_uri("rtsps://host/live") == "rtsp"
    assert transport_for_uri("https://host/snap.jpg") == "https"
    assert transport_for_uri("file:///tmp/clip.mp4") == "file"


def test_secret_ref_cannot_hold_a_secret() -> None:
    reference = SecretRef("cam-01", username="admin")
    assert reference.display == "secret-ref:cam-01"
    assert not hasattr(reference, "password")
    with pytest.raises(ValueError):
        SecretRef("   ")


def test_resolved_credential_repr_hides_password() -> None:
    credential = ResolvedCredential("admin", CANARY)
    assert CANARY not in repr(credential)
    with pytest.raises(ValueError):
        ResolvedCredential("admin", CANARY, scheme="bearer")


def test_unavailable_backend_must_explain_why() -> None:
    with pytest.raises(ValueError):
        BackendCapabilities(available=False)
    capabilities = BackendCapabilities(available=False, reason="VLC is not installed")
    assert not capabilities.available


def test_profile_resolution_and_validation() -> None:
    profile = _profile()
    assert profile.resolution == "1920x1080"
    assert _profile(width=None, height=None).resolution == ""
    with pytest.raises(ValueError):
        _profile(profile_id="")
    with pytest.raises(ValueError):
        _profile(width=-1)


def test_playback_status_and_session_round_trip() -> None:
    status = PlaybackStatus(
        session_id="vlc-1",
        backend=BackendKind.VLC,
        state=PlaybackState.RUNNING,
        detail="playing",
        pid=123,
    )
    assert status.active
    assert status.to_dict()["backend"] == "vlc"
    session = MediaSession(
        session_id=status.session_id,
        asset="asset-1",
        descriptor=StreamDescriptor(profile=_profile(), uri=URI),
        backend=BackendKind.VLC,
    )
    session.apply(status)
    assert session.state is PlaybackState.RUNNING
    serialized = session.to_dict()
    assert CANARY not in str(serialized)
    assert serialized["uri"] == session.descriptor.display_uri
