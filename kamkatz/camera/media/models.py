"""Shared camera-media models: backends, stream profiles, sessions and errors.

Every URI-bearing model renders through :func:`mask_uri`, so a credential a
device embedded in a stream URL can never reach a log, report or terminal.
Secret *values* have no field in any model here: a :class:`SecretRef` is only a
pointer that a resolver turns into an in-memory credential at the last moment.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from urllib.parse import urlsplit

from kamkatz.evidence.redaction import Redactor

__all__ = [
    "BackendCapabilities",
    "BackendKind",
    "CredentialHandlingError",
    "MediaBackendError",
    "MediaError",
    "MediaSession",
    "PlaybackState",
    "PlaybackStatus",
    "ProfileConfidence",
    "ResolvedCredential",
    "ScopeDeniedError",
    "SecretRef",
    "SecretResolver",
    "SessionNotFoundError",
    "SnapshotError",
    "StreamDescriptor",
    "StreamDiscoveryError",
    "StreamOpenError",
    "StreamProfile",
    "mask_uri",
    "new_session_id",
    "transport_for_uri",
    "uri_has_userinfo",
    "utc_now",
]

_RESOLUTION_RE = re.compile(r"^\s*(\d+)\s*[xX]\s*(\d+)\s*$")
_TRANSPORTS = {
    "rtsp": "rtsp",
    "rtsps": "rtsp",
    "http": "http",
    "https": "https",
    "rtmp": "rtmp",
    "rtmps": "rtmp",
    "hls": "hls",
    "file": "file",
}


def utc_now() -> str:
    """Current UTC time as an ISO-8601 string (``Z`` suffix, second precision)."""
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def new_session_id(prefix: str) -> str:
    """Return a short, filesystem-safe session id for one backend."""
    from uuid import uuid4

    return f"{prefix}-{uuid4().hex[:12]}"


def mask_uri(uri: str, secrets: Iterable[str] = ()) -> str:
    """Mask URL userinfo, sensitive query values and any supplied secret.

    The shared evidence redactor does the work, so camera media masks exactly
    what reports and audit records mask.
    """
    return Redactor(secrets).redact_text(uri)


def uri_has_userinfo(uri: str) -> bool:
    """Whether a URI carries an inline username or password."""
    try:
        parts = urlsplit(uri)
    except ValueError:
        return False
    return parts.username is not None or parts.password is not None


def transport_for_uri(uri: str) -> str:
    """Best-effort transport name for a URI (``rtsp``, ``http``, ``file``...)."""
    scheme = urlsplit(uri).scheme.lower()
    return _TRANSPORTS.get(scheme, scheme)


def split_resolution(value: str) -> tuple[int | None, int | None]:
    """Parse an ONVIF ``1920x1080`` resolution string."""
    match = _RESOLUTION_RE.match(value or "")
    if match is None:
        return None, None
    return int(match.group(1)), int(match.group(2))


class BackendKind(str, Enum):
    """Playback backends, plus the automatic-selection sentinel."""

    VLC = "vlc"
    EMBEDDED = "embedded"
    SNAPSHOT = "snapshot"
    AUTO = "auto"

    @classmethod
    def explicit(cls) -> tuple[BackendKind, ...]:
        """Every real backend, in auto-selection preference order."""
        return (cls.VLC, cls.EMBEDDED, cls.SNAPSHOT)


class ProfileConfidence(str, Enum):
    """How much a discovered stream profile can be trusted."""

    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"

    @property
    def rank(self) -> int:
        return {"high": 3, "medium": 2, "low": 1}[self.value]


class PlaybackState(str, Enum):
    """Lifecycle of one playback session."""

    IDLE = "idle"
    STARTING = "starting"
    RUNNING = "running"
    STOPPED = "stopped"
    FAILED = "failed"


class MediaError(Exception):
    """Base error for camera media operations."""


class MediaBackendError(MediaError):
    """A playback backend could not do what was asked."""


class BackendUnavailableError(MediaBackendError):
    """A backend is not installed, not configured or not usable here."""


class CredentialHandlingError(MediaBackendError):
    """A backend cannot carry credentials without exposing them."""


class StreamOpenError(MediaBackendError):
    """A stream could not be opened."""


class ScopeDeniedError(MediaError):
    """The central scope policy refused the media action."""


class SnapshotError(MediaBackendError):
    """A snapshot could not be fetched or written."""


class SessionNotFoundError(MediaError):
    """No session exists under the supplied id."""


class StreamDiscoveryError(MediaError):
    """Stream profile discovery failed."""


@dataclass(frozen=True, slots=True)
class SecretRef:
    """A pointer to a secret held elsewhere; never the secret value.

    ``reference_id`` names an entry in the operator's secret store and
    ``username`` is the non-secret account name.  There is deliberately no
    password/token field, so a reference cannot leak a secret by construction.
    """

    reference_id: str
    username: str | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.reference_id, str) or not self.reference_id.strip():
            raise ValueError("reference_id must be a non-empty string")
        if self.username is not None and not isinstance(self.username, str):
            raise ValueError("username must be a string or None")

    @property
    def display(self) -> str:
        """Redacted rendering safe for logs and reports."""
        return f"secret-ref:{self.reference_id}"


@dataclass(frozen=True, slots=True)
class ResolvedCredential:
    """An in-memory username/password pair, never logged or stored.

    ``scheme`` is ``basic`` or ``digest``; backends use it to pick an
    authentication handler that keeps the secret out of the URL.
    """

    username: str
    password: str = field(repr=False)
    scheme: str = "basic"

    def __post_init__(self) -> None:
        if self.scheme not in ("basic", "digest"):
            raise ValueError(f"unsupported credential scheme: {self.scheme!r}")


SecretResolver = Callable[[SecretRef], ResolvedCredential | None]


@dataclass(frozen=True, slots=True)
class StreamProfile:
    """Metadata about one stream variant exposed by a device."""

    profile_id: str
    name: str = ""
    codec: str = ""
    width: int | None = None
    height: int | None = None
    fps: float | None = None
    bitrate: int | None = None
    transport: str = ""
    uri_source: str = ""
    confidence: ProfileConfidence = ProfileConfidence.LOW
    is_main_stream: bool = False

    def __post_init__(self) -> None:
        if not isinstance(self.profile_id, str) or not self.profile_id.strip():
            raise ValueError("profile_id must be a non-empty string")
        for label in ("width", "height", "bitrate"):
            value = getattr(self, label)
            if value is not None and (isinstance(value, bool) or not isinstance(value, int) or value < 0):
                raise ValueError(f"{label} must be a non-negative integer or None")
        if self.fps is not None and (not isinstance(self.fps, (int, float)) or self.fps < 0):
            raise ValueError("fps must be a non-negative number or None")
        if not isinstance(self.confidence, ProfileConfidence):
            object.__setattr__(self, "confidence", ProfileConfidence(self.confidence))

    @property
    def resolution(self) -> str:
        """``1920x1080`` when both dimensions are known, else an empty string."""
        if self.width is None or self.height is None:
            return ""
        return f"{self.width}x{self.height}"

    def to_dict(self) -> dict[str, object]:
        return {
            "profile_id": self.profile_id,
            "name": self.name,
            "codec": self.codec,
            "width": self.width,
            "height": self.height,
            "fps": self.fps,
            "bitrate": self.bitrate,
            "transport": self.transport,
            "uri_source": self.uri_source,
            "confidence": self.confidence.value,
            "is_main_stream": self.is_main_stream,
        }


@dataclass(frozen=True, slots=True)
class StreamDescriptor:
    """A concrete stream URI plus the profile it realises.

    ``secret_ref`` points at credentials held outside this model.  The URI is
    kept for the backend that must open it, but every rendering - ``repr``,
    ``display_uri``, ``to_dict`` - goes through the redactor.
    """

    profile: StreamProfile
    uri: str
    secret_ref: SecretRef | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.uri, str) or not self.uri.strip():
            raise ValueError("uri must be a non-empty string")
        if self.secret_ref is not None and not isinstance(self.secret_ref, SecretRef):
            raise ValueError("secret_ref must be a SecretRef or None")

    @property
    def display_uri(self) -> str:
        """Credential-free URI rendering for logs, reports and the TUI."""
        return mask_uri(self.uri)

    @property
    def requires_credentials(self) -> bool:
        """Whether opening this stream needs a secret (inline or referenced)."""
        return self.secret_ref is not None or uri_has_userinfo(self.uri)

    def __repr__(self) -> str:
        reference = self.secret_ref.reference_id if self.secret_ref is not None else None
        return (
            f"StreamDescriptor(profile={self.profile.profile_id!r}, "
            f"uri={self.display_uri!r}, secret_ref={reference!r})"
        )

    def to_dict(self) -> dict[str, object]:
        return {
            "profile": self.profile.to_dict(),
            "uri": self.display_uri,
            "secret_ref": self.secret_ref.reference_id if self.secret_ref is not None else None,
        }


@dataclass(frozen=True, slots=True)
class BackendCapabilities:
    """What one backend can do on this machine, and why not when it cannot."""

    available: bool
    reason: str = ""
    codecs: tuple[str, ...] = ()
    transports: tuple[str, ...] = ()
    supports_credentials: bool = False
    version: str = ""

    def __post_init__(self) -> None:
        if not self.available and not self.reason.strip():
            raise ValueError("an unavailable backend must explain why")
        if not isinstance(self.codecs, tuple) or not isinstance(self.transports, tuple):
            raise ValueError("codecs and transports must be tuples")


@dataclass(frozen=True, slots=True)
class PlaybackStatus:
    """Point-in-time state of one playback session."""

    session_id: str
    backend: BackendKind
    state: PlaybackState
    detail: str = ""
    pid: int | None = None
    updated_at: str = field(default_factory=utc_now)

    def __post_init__(self) -> None:
        if not isinstance(self.session_id, str) or not self.session_id.strip():
            raise ValueError("session_id must be a non-empty string")
        if not isinstance(self.state, PlaybackState):
            object.__setattr__(self, "state", PlaybackState(self.state))
        if not isinstance(self.backend, BackendKind):
            object.__setattr__(self, "backend", BackendKind(self.backend))

    @property
    def active(self) -> bool:
        """Whether the session is starting or running."""
        return self.state in (PlaybackState.STARTING, PlaybackState.RUNNING)

    def to_dict(self) -> dict[str, object]:
        return {
            "session_id": self.session_id,
            "backend": self.backend.value,
            "state": self.state.value,
            "detail": self.detail,
            "pid": self.pid,
            "updated_at": self.updated_at,
        }


@dataclass(slots=True)
class MediaSession:
    """Manager-side record of one playback session.

    It stores only the redacted descriptor rendering; the raw URI stays with
    the backend that opened it.
    """

    session_id: str
    asset: str
    descriptor: StreamDescriptor
    backend: BackendKind
    state: PlaybackState = PlaybackState.STARTING
    detail: str = ""
    created_at: str = field(default_factory=utc_now)
    updated_at: str = field(default_factory=utc_now)

    def apply(self, status: PlaybackStatus) -> None:
        """Fold a backend status into this record."""
        self.state = status.state
        self.detail = status.detail
        self.updated_at = status.updated_at

    def to_dict(self) -> dict[str, object]:
        return {
            "session_id": self.session_id,
            "asset": self.asset,
            "backend": self.backend.value,
            "state": self.state.value,
            "detail": self.detail,
            "uri": self.descriptor.display_uri,
            "profile_id": self.descriptor.profile.profile_id,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        }
