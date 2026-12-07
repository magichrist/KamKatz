"""Code-only tests for the snapshot backend using ``httpx.MockTransport``."""

from __future__ import annotations

import stat
from pathlib import Path

import httpx
import pytest

from kamkatz.camera.media import (
    CredentialHandlingError,
    ProfileConfidence,
    ResolvedCredential,
    SecretRef,
    SnapshotError,
    StreamDescriptor,
    StreamProfile,
)
from kamkatz.camera.media.backends.snapshot import SnapshotBackend

JPEG = b"\xff\xd8\xff" + b"jpeg-payload" * 8
PASSWORD = "canary-SNAPSHOT-SECRET-3"


def _descriptor(uri: str = "http://192.0.2.10/snapshot.jpg") -> StreamDescriptor:
    return StreamDescriptor(
        profile=StreamProfile(
            profile_id="snap",
            codec="JPEG",
            transport="http",
            uri_source="onvif-snapshot",
            confidence=ProfileConfidence.HIGH,
        ),
        uri=uri,
        secret_ref=SecretRef("cam-01", username="admin"),
    )


def _resolve(_reference: SecretRef) -> ResolvedCredential:
    return ResolvedCredential("admin", PASSWORD)


def _backend(handler, **kwargs: object) -> SnapshotBackend:
    return SnapshotBackend(
        _resolve,
        transport=httpx.MockTransport(handler),
        **kwargs,  # type: ignore[arg-type]
    )


async def test_capture_writes_private_jpeg_and_uses_header_auth(tmp_path: Path) -> None:
    requests: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        return httpx.Response(200, content=JPEG)

    output = tmp_path / "nested" / "camera.jpg"
    path = await _backend(handler).capture(_descriptor(), SecretRef("cam-01"), output)

    assert path == output
    assert path.read_bytes() == JPEG
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert stat.S_IMODE(path.parent.stat().st_mode) == 0o700

    request = requests[0]
    assert request.url.host == "192.0.2.10"
    assert "admin" not in str(request.url)
    assert PASSWORD not in str(request.url)
    assert request.headers["authorization"].startswith("Basic ")


async def test_inline_uri_credentials_never_reach_the_request_url(tmp_path: Path) -> None:
    requests: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        return httpx.Response(200, content=JPEG)

    descriptor = _descriptor(f"http://admin:{PASSWORD}@192.0.2.10/snapshot.jpg")
    await _backend(handler).capture(descriptor, SecretRef("cam-01"), tmp_path / "snap.jpg")

    for request in requests:
        assert PASSWORD not in str(request.url)
        assert "admin" not in str(request.url)


async def test_inline_credentials_without_secret_ref_are_refused(tmp_path: Path) -> None:
    def handler(_request: httpx.Request) -> httpx.Response:  # pragma: no cover - never sent
        raise AssertionError("request must not be sent")

    descriptor = StreamDescriptor(
        profile=_descriptor().profile,
        uri=f"http://admin:{PASSWORD}@192.0.2.10/snapshot.jpg",
    )
    with pytest.raises(CredentialHandlingError, match="SecretRef"):
        await _backend(handler).capture(descriptor, None, tmp_path / "snap.jpg")


async def test_http_failure_is_reported(tmp_path: Path) -> None:
    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(404)

    with pytest.raises(SnapshotError, match="HTTP 404"):
        await _backend(handler).capture(_descriptor(), SecretRef("cam-01"), tmp_path / "x.jpg")


async def test_size_cap_is_enforced(tmp_path: Path) -> None:
    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=JPEG)

    backend = _backend(handler, max_bytes=8)
    with pytest.raises(SnapshotError, match="size cap"):
        await backend.capture(_descriptor(), SecretRef("cam-01"), tmp_path / "x.jpg")


async def test_non_jpeg_body_is_refused(tmp_path: Path) -> None:
    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=b"<html>login</html>")

    with pytest.raises(SnapshotError, match="JPEG"):
        await _backend(handler).capture(_descriptor(), SecretRef("cam-01"), tmp_path / "x.jpg")


async def test_digest_challenge_retries_in_memory(tmp_path: Path) -> None:
    seen: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        authorization = request.headers.get("authorization", "")
        seen.append(authorization.split(" ", 1)[0] if authorization else "none")
        if authorization.startswith("Digest "):
            return httpx.Response(200, content=JPEG)
        return httpx.Response(
            401,
            headers={"WWW-Authenticate": 'Digest realm="cam", nonce="abc123", qop="auth"'},
        )

    path = await _backend(handler).capture(_descriptor(), SecretRef("cam-01"), tmp_path / "d.jpg")
    assert path.read_bytes() == JPEG
    assert "Digest" in seen


async def test_open_captures_into_private_temp_dir(tmp_path: Path) -> None:
    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=JPEG)

    backend = _backend(handler)
    session_id = await backend.open(_descriptor())
    status = await backend.status(session_id)
    assert status.state.value == "stopped"
    assert "snapshot stored at" in status.detail
    await backend.stop(session_id)
    assert (await backend.status(session_id)).detail == "snapshot session closed"
