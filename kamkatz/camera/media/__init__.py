"""Camera media: stream discovery, playback backends and session management.

Public API for the camera live-media subsystem.  Importing this package has
no side effects and performs no I/O; VLC and GStreamer are probed only when a
backend's ``probe`` method is awaited.

Backends:

* :class:`~.backends.vlc.VLCBackend` - supervised headless VLC child process (anonymous URIs only)
* :class:`~.backends.embedded.EmbeddedBackend` - in-process GStreamer pipeline when installed
* :class:`~.backends.snapshot.SnapshotBackend` - authenticated HTTP JPEG snapshots

Orchestration:

* :class:`~.manager.CameraStreamManager` - discover, negotiate, open, stop, audit
* :class:`~.streams.ProfileDiscovery` - ONVIF/Media2, RTSP, vendor adapter and snapshot discovery
"""

from __future__ import annotations

from .backends import EmbeddedBackend, MediaBackend, SnapshotBackend, VLCBackend
from .manager import (
    CameraStreamManager,
    PlaybackController,
    StreamEvidenceRecorder,
    StreamNegotiator,
    default_backends,
)
from .models import (
    BackendCapabilities,
    BackendKind,
    BackendUnavailableError,
    CredentialHandlingError,
    MediaBackendError,
    MediaError,
    MediaSession,
    PlaybackState,
    PlaybackStatus,
    ProfileConfidence,
    ResolvedCredential,
    SecretRef,
    SecretResolver,
    SessionNotFoundError,
    SnapshotError,
    StreamDescriptor,
    StreamDiscoveryError,
    StreamOpenError,
    StreamProfile,
    mask_uri,
    transport_for_uri,
    uri_has_userinfo,
    utc_now,
)
from .streams import (
    DiscoveryContext,
    ProfileDiscovery,
    VendorStream,
    VendorStreamProvider,
)

__all__ = [
    "BackendCapabilities",
    "BackendKind",
    "BackendUnavailableError",
    "CameraStreamManager",
    "CredentialHandlingError",
    "DiscoveryContext",
    "EmbeddedBackend",
    "MediaBackend",
    "MediaBackendError",
    "MediaError",
    "MediaSession",
    "PlaybackController",
    "PlaybackState",
    "PlaybackStatus",
    "ProfileConfidence",
    "ProfileDiscovery",
    "ResolvedCredential",
    "SecretRef",
    "SecretResolver",
    "SessionNotFoundError",
    "SnapshotBackend",
    "SnapshotError",
    "StreamDescriptor",
    "StreamDiscoveryError",
    "StreamEvidenceRecorder",
    "StreamNegotiator",
    "StreamOpenError",
    "StreamProfile",
    "VLCBackend",
    "VendorStream",
    "VendorStreamProvider",
    "default_backends",
    "mask_uri",
    "transport_for_uri",
    "uri_has_userinfo",
    "utc_now",
]
