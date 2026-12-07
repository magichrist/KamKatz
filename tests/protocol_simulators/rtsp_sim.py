"""Deterministic in-memory RTSP simulator.

Renders RTSP/1.0 responses (OPTIONS, DESCRIBE, 401 Basic/Digest challenges,
403/404, SDP bodies) and provides an in-memory ``asyncio.open_connection``
replacement so the real :class:`kamkatz.recon.rtsp.RtspSession` /
``RTSPClient`` code runs unchanged.

All responses are deterministic and bounded by ``MAX_SDP_BYTES``; slow,
partial, chunked, reset and timeout reads are modelled explicitly so edge
cases never need a real socket or a real clock.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import re
from dataclasses import dataclass
from urllib.parse import urlsplit

MAX_SDP_BYTES = 64 * 1024
MAX_TRACKS = 512

#: paths the default simulator knows about
KNOWN_PATHS: tuple[str, ...] = ("/", "/live", "/stream", "/Streaming/Channels/101")
FORBIDDEN_PATHS: tuple[str, ...] = ("/protected",)


def _md5(value: str) -> str:
    return hashlib.md5(value.encode()).hexdigest()


def _kv(header: str, key: str) -> str:
    match = re.search(rf'{key}="?([^",]+)"?', header, re.I)
    return match.group(1) if match else ""


@dataclass
class RTSPSimulator:
    """One simulated RTSP server."""

    host: str = "127.0.0.1"
    port: int = 554
    server: str = "H264DVR RTSP Server"
    realm: str = "IP Camera"
    nonce: str = "dcd98b7102dd2f0e8b11d0f600bfb0c093"
    username: str = "admin"
    password: str = "admin"
    auth_scheme: str = "digest"
    require_auth: bool = False
    known_paths: tuple[str, ...] = KNOWN_PATHS
    max_sdp_bytes: int = MAX_SDP_BYTES
    #: rotate the digest nonce after each challenge (models a stale/moving nonce)
    rotate_nonce_on_challenge: bool = False
    #: when set, every successful DESCRIBE serves this SDP instead of the H.264 one
    sdp_override: str | None = None
    #: when set, DESCRIBE advertises this (bogus) Content-Length
    describe_content_length: int | None = None

    # ------------------------------------------------------------------ SDP bodies
    def _cap(self, text: str) -> str:
        return text[: self.max_sdp_bytes]

    def sdp_h264(self) -> str:
        return self._cap(
            "v=0\r\n"
            f"o=- 123456 1 IN IP4 {self.host}\r\n"
            "s=H.264 stream\r\n"
            f"c=IN IP4 {self.host}\r\n"
            "t=0 0\r\n"
            "m=video 0 RTP/AVP 96\r\n"
            "a=rtpmap:96 H264/90000\r\n"
            "a=fmtp:96 packetization-mode=1;profile-level-id=42001e\r\n"
            "a=control:trackID=0\r\n"
        )

    def sdp_h265(self) -> str:
        return self._cap(
            "v=0\r\n"
            f"o=- 123456 1 IN IP4 {self.host}\r\n"
            "s=H.265 stream\r\n"
            "t=0 0\r\n"
            "m=video 0 RTP/AVP 97\r\n"
            "a=rtpmap:97 H265/90000\r\n"
            "a=control:trackID=0\r\n"
        )

    def sdp_mjpeg(self) -> str:
        return self._cap(
            "v=0\r\n"
            f"o=- 123456 1 IN IP4 {self.host}\r\n"
            "s=MJPEG stream\r\n"
            "t=0 0\r\n"
            "m=video 0 RTP/AVP 26\r\n"
            "a=rtpmap:26 JPEG/90000\r\n"
            "a=control:trackID=0\r\n"
        )

    def sdp_multi_track(self) -> str:
        """Three video tracks (H.264, H.265, MJPEG) plus audio."""
        return self._cap(
            "v=0\r\n"
            f"o=- 123456 1 IN IP4 {self.host}\r\n"
            "s=multi-track\r\n"
            "t=0 0\r\n"
            "m=video 0 RTP/AVP 96\r\n"
            "a=rtpmap:96 H264/90000\r\n"
            "a=control:trackID=0\r\n"
            "m=video 0 RTP/AVP 97\r\n"
            "a=rtpmap:97 H265/90000\r\n"
            "a=control:trackID=1\r\n"
            "m=video 0 RTP/AVP 26\r\n"
            "a=rtpmap:26 JPEG/90000\r\n"
            "a=control:trackID=2\r\n"
            "m=audio 0 RTP/AVP 8\r\n"
            "a=rtpmap:8 PCMA/8000\r\n"
            "a=control:trackID=3\r\n"
        )

    def sdp_tcp_interleaved(self) -> str:
        """TCP-interleaved transport hint (``a=interleaved``)."""
        return self._cap(
            "v=0\r\n"
            "s=interleaved\r\n"
            "t=0 0\r\n"
            "m=video 0 RTP/AVP 96\r\n"
            "a=rtpmap:96 H264/90000\r\n"
            "a=interleaved=0-1\r\n"
            "a=control:trackID=0\r\n"
        )

    def sdp_udp_rtp_metadata(self) -> str:
        """UDP/RTP metadata hint: port 0, rtpmap, fmtp and rtcpport."""
        return self._cap(
            "v=0\r\n"
            "s=udp-rtp\r\n"
            "t=0 0\r\n"
            "m=video 0 RTP/AVP 96\r\n"
            "a=rtpmap:96 H264/90000\r\n"
            "a=fmtp:96 packetization-mode=1\r\n"
            "a=rtcpport:6001\r\n"
            "a=control:trackID=0\r\n"
        )

    def sdp_multicast(self) -> str:
        """Multicast connection hint; never joined by the test suite."""
        return self._cap(
            "v=0\r\n"
            "s=multicast\r\n"
            "c=IN IP4 239.255.42.42/32\r\n"
            "t=0 0\r\n"
            "m=video 5004 RTP/AVP 96\r\n"
            "a=rtpmap:96 H264/90000\r\n"
            "a=recvonly\r\n"
            "a=control:trackID=0\r\n"
        )

    def sdp_malformed(self, variant: str = "no-media") -> str:
        """Malformed SDP variants that must parse to an empty/honest result."""
        variants = {
            "no-media": "v=0\r\ns=no media lines here\r\n",
            "truncated-m": "v=0\r\nm=video 554 RTP/AV\r\n",
            "junk": "\x00\x01\x02 not sdp at all \xff",
            "bad-rtpmap": (
                "v=0\r\nm=video 0 RTP/AVP 96\r\na=rtpmap:96\r\na=control:\r\n"
            ),
            "empty": "",
        }
        return self._cap(variants.get(variant, variants["no-media"]))

    def sdp_large(self, tracks: int = 64) -> str:
        """A large but bounded SDP with ``tracks`` video sections."""
        count = max(1, min(tracks, MAX_TRACKS))
        lines = ["v=0", "s=large", "t=0 0"]
        for index in range(count):
            lines.extend(
                [
                    f"m=video 0 RTP/AVP {96 + index % 30}",
                    f"a=rtpmap:{96 + index % 30} H264/90000",
                    f"a=control:trackID={index}",
                ]
            )
        return self._cap("\r\n".join(lines) + "\r\n")

    # ------------------------------------------------------------------ responses
    @staticmethod
    def _render(
        status: int,
        reason: str,
        *,
        cseq: int = 1,
        headers: list[tuple[str, str]] | None = None,
        body: str = "",
        content_length: int | None = None,
    ) -> str:
        lines = [f"RTSP/1.0 {status} {reason}", f"CSeq: {cseq}"]
        for name, value in headers or []:
            lines.append(f"{name}: {value}")
        if content_length is not None:
            lines.append(f"Content-Length: {content_length}")
        elif body:
            lines.append(f"Content-Length: {len(body.encode())}")
        return "\r\n".join(lines) + "\r\n\r\n" + body

    def options_response(self, *, cseq: int = 1) -> str:
        return self._render(
            200,
            "OK",
            cseq=cseq,
            headers=[
                ("Server", self.server),
                ("Public", "OPTIONS, DESCRIBE, SETUP, PLAY, TEARDOWN"),
            ],
        )

    def basic_challenge(self, *, cseq: int = 1) -> str:
        return self._render(
            401,
            "Unauthorized",
            cseq=cseq,
            headers=[
                ("Server", self.server),
                ("WWW-Authenticate", f'Basic realm="{self.realm}"'),
            ],
        )

    def digest_challenge(
        self, *, cseq: int = 1, nonce: str | None = None, stale: bool = False
    ) -> str:
        active = nonce or self.nonce
        challenge = (
            f'Digest realm="{self.realm}", nonce="{active}", '
            "algorithm=MD5"
        )
        if stale:
            challenge += ", stale=TRUE"
        if self.rotate_nonce_on_challenge:
            self.nonce = f"{active}-rotated"
        return self._render(
            401,
            "Unauthorized",
            cseq=cseq,
            headers=[("Server", self.server), ("WWW-Authenticate", challenge)],
        )

    def forbidden_response(self, *, cseq: int = 1) -> str:
        return self._render(
            403, "Forbidden", cseq=cseq, headers=[("Server", self.server)], body="forbidden\r\n"
        )

    def not_found_response(self, *, cseq: int = 1) -> str:
        return self._render(
            404, "Not Found", cseq=cseq, headers=[("Server", self.server)], body="not found\r\n"
        )

    def describe_response(
        self,
        path: str = "/live",
        *,
        sdp: str | None = None,
        auth_header: str = "",
        cseq: int = 1,
        content_length: int | None = None,
        uri: str | None = None,
    ) -> str:
        if self.require_auth and not self.verify_auth(
            auth_header, "DESCRIBE", uri or path
        ):
            if self.auth_scheme == "basic":
                return self.basic_challenge(cseq=cseq)
            return self.digest_challenge(cseq=cseq)
        if path in FORBIDDEN_PATHS:
            return self.forbidden_response(cseq=cseq)
        if path not in self.known_paths:
            return self.not_found_response(cseq=cseq)
        if sdp is None:
            sdp = self.sdp_override if self.sdp_override is not None else self.sdp_h264()
        return self._render(
            200,
            "OK",
            cseq=cseq,
            headers=[
                ("Server", self.server),
                ("Content-Type", "application/sdp"),
                ("Content-Base", f"rtsp://{self.host}:{self.port}{path}/"),
            ],
            body=sdp,
            content_length=(
                content_length if content_length is not None else self.describe_content_length
            ),
        )

    def verify_auth(self, auth_header: str, method: str, uri: str) -> bool:
        """Validate a Basic or Digest ``Authorization`` header value."""
        header = (auth_header or "").strip()
        if not header:
            return False
        if header.lower().startswith("basic "):
            try:
                decoded = base64.b64decode(header.split(None, 1)[1]).decode()
            except (ValueError, UnicodeDecodeError):
                return False
            return decoded == f"{self.username}:{self.password}"
        if header.lower().startswith("digest "):
            if _kv(header, "username") != self.username:
                return False
            if _kv(header, "nonce") != self.nonce:
                return False
            if _kv(header, "uri") != uri:
                return False
            expected = _md5(
                f"{_md5(f'{self.username}:{self.realm}:{self.password}')}:"
                f"{self.nonce}:{_md5(f'{method}:{uri}')}"
            )
            return _kv(header, "response") == expected
        return False

    def respond_to_request(self, request_text: str) -> str:
        """Compute the response for one raw RTSP request."""
        lines = request_text.split("\r\n")
        if not lines or not lines[0]:
            return self.not_found_response()
        try:
            method, uri, _version = lines[0].split(" ", 2)
        except ValueError:
            return self.not_found_response()
        path = urlsplit(uri).path or "/"
        cseq = 1
        auth_header = ""
        for line in lines[1:]:
            name, _, value = line.partition(":")
            if name.strip().lower() == "cseq":
                try:
                    cseq = int(value.strip())
                except ValueError:
                    cseq = 1
            elif name.strip().lower() == "authorization":
                auth_header = value.strip()
        if method == "OPTIONS":
            return self.options_response(cseq=cseq)
        if method == "DESCRIBE":
            return self.describe_response(path, auth_header=auth_header, cseq=cseq, uri=uri)
        return self._render(405, "Method Not Allowed", cseq=cseq, headers=[("Server", self.server)])

    # ------------------------------------------------------------------ fake stream
    def fake_open_connection(self, *, mode: str = "full", partial_bytes: int = 64):
        """An ``asyncio.open_connection`` replacement.

        ``mode`` is one of ``full``, ``partial`` (first ``partial_bytes`` bytes
        only), ``chunked`` (header without SDP body), ``slow`` (yields before
        replying), ``timeout`` (raises ``asyncio.TimeoutError``) or ``reset``
        (raises ``ConnectionResetError``).
        """

        async def _open(_host: str, _port: int) -> tuple[FakeRTSPReader, FakeRTSPWriter]:
            writer = FakeRTSPWriter()
            reader = FakeRTSPReader(self, writer, mode=mode, partial_bytes=partial_bytes)
            return reader, writer

        return _open


class FakeRTSPWriter:
    """In-memory writer capturing the request text."""

    def __init__(self) -> None:
        self.request = ""
        self.closed = False
        self.drained = 0

    def write(self, data: bytes) -> None:
        self.request += bytes(data).decode("utf-8", "replace")

    async def drain(self) -> None:
        self.drained += 1

    def close(self) -> None:
        self.closed = True

    async def wait_closed(self) -> None:
        return None


class FakeRTSPReader:
    """In-memory reader that answers the request written by its writer."""

    def __init__(
        self,
        simulator: RTSPSimulator,
        writer: FakeRTSPWriter,
        *,
        mode: str = "full",
        partial_bytes: int = 64,
    ) -> None:
        self._simulator = simulator
        self._writer = writer
        self._mode = mode
        self._partial_bytes = max(1, partial_bytes)

    async def read(self, size: int = 8192) -> bytes:
        if self._mode == "timeout":
            raise asyncio.TimeoutError("simulated RTSP read timeout")
        if self._mode == "reset":
            raise ConnectionResetError("simulated RTSP connection reset")
        if self._mode == "slow":
            for _ in range(2):
                await asyncio.sleep(0)
        text = self._simulator.respond_to_request(self._writer.request)
        data = text.encode()
        if self._mode == "partial":
            data = data[: self._partial_bytes]
        elif self._mode == "chunked":
            head, _sep, _body = data.partition(b"\r\n\r\n")
            data = head + b"\r\n\r\n"
        return data[:size]
