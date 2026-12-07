"""Profile discovery across ONVIF Media/Media2, RTSP, vendor adapters and snapshots.

Discovery is metadata-only: it reads ONVIF profiles and stream URIs, optionally
DESCRIBEs RTSP paths, asks registered vendor providers for documented stream
shapes and records HTTP snapshot endpoints.  It never opens a stream.

Every profile records where its URI came from and how much it can be trusted:

* ``high``   - the device itself returned the URI (ONVIF Media/Media2, ONVIF snapshot)
* ``medium`` - a vendor adapter's documented shape, an operator-supplied endpoint
  or a guessed path that answered DESCRIBE with real SDP media
* ``low``    - a pure guessed RTSP path that was never verified; never primary
"""

from __future__ import annotations

import logging
from collections.abc import Awaitable, Callable, Iterable, Sequence
from dataclasses import dataclass, replace
from typing import Protocol

from kamkatz.recon.onvif_media import GetProfilesResult, StreamUriResult
from kamkatz.recon.rtsp import parse_sdp

from .models import (
    ProfileConfidence,
    SecretRef,
    SecretResolver,
    StreamDescriptor,
    StreamProfile,
    split_resolution,
    transport_for_uri,
)

__all__ = [
    "DescribeFn",
    "DiscoveryContext",
    "OnvifMediaSource",
    "ProfileDiscovery",
    "VendorStream",
    "VendorStreamProvider",
]

_log = logging.getLogger(__name__)

#: ``describe(uri) -> (status, raw_response)``; 0 means the connection failed.
DescribeFn = Callable[[str], Awaitable[tuple[int, str]]]


class OnvifMediaSource(Protocol):
    """The subset of :class:`kamkatz.recon.onvif_media.MediaClient` used here."""

    @property
    def media2(self) -> bool:
        """Whether this client speaks Media2 instead of Media1."""
        ...

    async def get_profiles(self, credentials: tuple[str, str] | None = None) -> GetProfilesResult: ...

    async def get_stream_uri(
        self,
        profile_token: str,
        stream: str = "RTP-Unicast",
        protocol: str = "RTSP",
        credentials: tuple[str, str] | None = None,
    ) -> StreamUriResult: ...

    async def get_snapshot_uri(
        self, profile_token: str, credentials: tuple[str, str] | None = None
    ) -> StreamUriResult: ...


@dataclass(frozen=True, slots=True)
class VendorStream:
    """One stream a vendor adapter declares for a host."""

    profile: StreamProfile
    uri: str


class VendorStreamProvider(Protocol):
    """A registered vendor adapter that can name streams for one host."""

    @property
    def name(self) -> str:
        """Stable adapter name recorded in ``uri_source``."""
        ...

    def streams(self, host: str) -> Sequence[VendorStream]:
        """Documented stream shapes for ``host`` (no network I/O)."""
        ...


@dataclass(slots=True)
class DiscoveryContext:
    """Everything discovery may consult for one asset.

    ``secret_ref`` is a pointer, resolved only for the ONVIF call and never
    stored.  Tests inject fakes for every source, so no live network is needed.
    """

    host: str
    onvif: Sequence[OnvifMediaSource] = ()
    secret_ref: SecretRef | None = None
    resolve_secret: SecretResolver | None = None
    rtsp_describe: DescribeFn | None = None
    rtsp_port: int = 554
    rtsp_candidate_paths: Sequence[str] = ()
    vendor_providers: Sequence[VendorStreamProvider] = ()
    snapshot_endpoints: Sequence[str] = ()

    def __post_init__(self) -> None:
        if not isinstance(self.host, str) or not self.host.strip():
            raise ValueError("host must be a non-empty string")
        if not 1 <= self.rtsp_port <= 65535:
            raise ValueError("rtsp_port must be between 1 and 65535")


class ProfileDiscovery:
    """Discover stream descriptors for one :class:`DiscoveryContext`."""

    def __init__(self, context: DiscoveryContext) -> None:
        self.context = context

    async def discover(self) -> list[StreamDescriptor]:
        """Collect profiles from every configured source, best evidence first."""
        found: list[StreamDescriptor] = []
        found.extend(await self._from_onvif())
        found.extend(await self._from_rtsp())
        found.extend(self._from_vendors())
        found.extend(self._from_snapshots())
        return _rank(_dedupe(found))

    # ------------------------------------------------------------------ ONVIF
    async def _from_onvif(self) -> list[StreamDescriptor]:
        found: list[StreamDescriptor] = []
        credentials = self._onvif_credentials()
        for source in self.context.onvif:
            media_source = "onvif-media2" if source.media2 else "onvif-media1"
            try:
                result = await source.get_profiles(credentials)
            except Exception as exc:  # one hostile device must not abort discovery
                _log.warning("ONVIF profile discovery failed on %s: %s", self.context.host, exc)
                continue
            if result.fault:
                _log.warning("ONVIF profile discovery fault on %s: %s", self.context.host, result.fault)
                continue
            for index, profile in enumerate(result.profiles):
                token = profile.token or f"onvif-{index}"
                stream = await source.get_stream_uri(token, credentials=credentials)
                if stream.uri:
                    width, height = split_resolution(profile.video_encoder.resolution)
                    found.append(
                        StreamDescriptor(
                            profile=StreamProfile(
                                profile_id=token,
                                name=profile.name,
                                codec=profile.video_encoder.encoding,
                                width=width,
                                height=height,
                                bitrate=profile.video_encoder.bitrate,
                                transport=transport_for_uri(stream.uri),
                                uri_source=media_source,
                                confidence=ProfileConfidence.HIGH,
                            ),
                            uri=stream.uri,
                        )
                    )
                snapshot = await source.get_snapshot_uri(token, credentials=credentials)
                if snapshot.uri:
                    found.append(
                        StreamDescriptor(
                            profile=StreamProfile(
                                profile_id=f"{token}-snapshot",
                                name=f"{profile.name or token} snapshot",
                                codec="JPEG",
                                transport=transport_for_uri(snapshot.uri),
                                uri_source="onvif-snapshot",
                                confidence=ProfileConfidence.HIGH,
                            ),
                            uri=snapshot.uri,
                        )
                    )
        return _mark_main_stream(found)

    def _onvif_credentials(self) -> tuple[str, str] | None:
        reference = self.context.secret_ref
        if reference is None or self.context.resolve_secret is None:
            return None
        resolved = self.context.resolve_secret(reference)
        if resolved is None:
            return None
        return resolved.username, resolved.password

    # ------------------------------------------------------------------- RTSP
    async def _from_rtsp(self) -> list[StreamDescriptor]:
        found: list[StreamDescriptor] = []
        for index, path in enumerate(self.context.rtsp_candidate_paths):
            uri = (
                path
                if "://" in path
                else (f"rtsp://{self.context.host}:{self.context.rtsp_port}/{path.lstrip('/')}")
            )
            if self.context.rtsp_describe is None:
                # Pure guess: recorded, but LOW confidence and never primary.
                found.append(
                    StreamDescriptor(
                        profile=StreamProfile(
                            profile_id=f"rtsp-guess-{index}",
                            name=path,
                            transport="rtsp",
                            uri_source="rtsp-guess",
                            confidence=ProfileConfidence.LOW,
                        ),
                        uri=uri,
                    )
                )
                continue
            try:
                status, raw = await self.context.rtsp_describe(uri)
            except Exception as exc:
                _log.warning("RTSP DESCRIBE failed for %s: %s", uri, exc)
                continue
            if status != 200:
                continue
            sdp = parse_sdp(raw)
            if not sdp.has_media:
                continue
            found.append(
                StreamDescriptor(
                    profile=StreamProfile(
                        profile_id=f"rtsp-described-{index}",
                        name=path,
                        codec=sdp.camera_codec or "",
                        transport="rtsp",
                        uri_source="rtsp-describe",
                        confidence=ProfileConfidence.MEDIUM,
                    ),
                    uri=uri,
                )
            )
        return found

    # ----------------------------------------------------------------- vendors
    def _from_vendors(self) -> list[StreamDescriptor]:
        found: list[StreamDescriptor] = []
        for provider in self.context.vendor_providers:
            try:
                streams = provider.streams(self.context.host)
            except Exception as exc:
                _log.warning("vendor provider %s failed: %s", provider.name, exc)
                continue
            for item in streams:
                profile = replace(item.profile, uri_source=f"adapter:{provider.name}")
                found.append(StreamDescriptor(profile=profile, uri=item.uri))
        return found

    # --------------------------------------------------------------- snapshots
    def _from_snapshots(self) -> list[StreamDescriptor]:
        return [
            StreamDescriptor(
                profile=StreamProfile(
                    profile_id=f"http-snapshot-{index}",
                    name=endpoint,
                    codec="JPEG",
                    transport=transport_for_uri(endpoint),
                    uri_source="http-snapshot",
                    confidence=ProfileConfidence.MEDIUM,
                ),
                uri=endpoint,
            )
            for index, endpoint in enumerate(self.context.snapshot_endpoints)
        ]


def _mark_main_stream(streams: list[StreamDescriptor]) -> list[StreamDescriptor]:
    """Flag the highest-resolution non-snapshot ONVIF profile as the main stream."""
    candidates = [
        (index, stream) for index, stream in enumerate(streams) if stream.profile.codec.upper() != "JPEG"
    ]
    if not candidates:
        return streams
    best_index, _best = max(
        candidates,
        key=lambda item: (item[1].profile.width or 0) * (item[1].profile.height or 0),
    )
    marked = list(streams)
    marked[best_index] = replace(
        marked[best_index], profile=replace(marked[best_index].profile, is_main_stream=True)
    )
    return marked


def _dedupe(streams: Iterable[StreamDescriptor]) -> list[StreamDescriptor]:
    """Keep the most trustworthy descriptor for each URI."""
    best: dict[str, StreamDescriptor] = {}
    for stream in streams:
        existing = best.get(stream.uri)
        if existing is None or _quality(stream) > _quality(existing):
            best[stream.uri] = stream
    return list(best.values())


def _quality(stream: StreamDescriptor) -> tuple[int, bool]:
    return stream.profile.confidence.rank, stream.profile.is_main_stream


def _rank(streams: Iterable[StreamDescriptor]) -> list[StreamDescriptor]:
    return sorted(
        streams,
        key=lambda stream: (
            -stream.profile.confidence.rank,
            not stream.profile.is_main_stream,
            stream.profile.profile_id,
        ),
    )
