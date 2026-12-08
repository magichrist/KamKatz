"""Optional ffmpeg packaging for reconstructed media.

ffmpeg is a *maintained external tool*, never a Python dependency: this module
locates it, invokes it with an explicit argv list (never a shell), bounds the run
with a timeout and degrades gracefully to a reason string when it is missing,
times out or fails.  The caller keeps the Annex B elementary stream either way.

The input is an Annex B byte stream, written to a private temporary file; the
container is muxed with ``-c copy`` so no re-encoding (and no quality loss)
happens.  Nothing here accepts a shell fragment or an unvalidated argument from
outside.
"""

from __future__ import annotations

import hashlib
import os
import re
import shutil
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path

from .models import Codec

__all__ = [
    "DEFAULT_TIMEOUT",
    "FfmpegResult",
    "build_ffmpeg_command",
    "find_ffmpeg",
    "mux_with_ffmpeg",
]

#: Upper bound for one ffmpeg run; a stuck child is killed, not waited on forever.
DEFAULT_TIMEOUT = 30.0

_INPUT_FORMAT = {Codec.H264: "h264", Codec.H265: "hevc"}
_INPUT_SUFFIX = {Codec.H264: ".h264", Codec.H265: ".h265"}
_MUXER_FORMAT = {"mpegts": "mpegts", "mp4": "mp4"}
_CONTAINER_SUFFIX = {"mpegts": ".ts", "mp4": ".mp4"}
_MAX_REASON = 300


@dataclass(frozen=True, slots=True)
class FfmpegResult:
    """Packaged container bytes, or the honest reason they are absent."""

    data: bytes = b""
    container: str = ""
    reason: str = ""
    executable: str = ""

    @property
    def muxed(self) -> bool:
        return bool(self.data)

    @property
    def sha256(self) -> str:
        return hashlib.sha256(self.data).hexdigest() if self.data else ""


def find_ffmpeg(explicit: str | os.PathLike[str] | None = None) -> str | None:
    """Resolve the ffmpeg executable, honouring an explicit path when given."""
    if explicit is not None:
        candidate = Path(explicit)
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return str(candidate)
        return None
    return shutil.which("ffmpeg")


def build_ffmpeg_command(
    executable: str,
    input_path: Path,
    output_path: Path,
    *,
    codec: Codec,
    container: str,
) -> list[str]:
    """The exact argv used to package ``input_path`` into ``output_path``.

    Exposed so tests can assert the invocation is argv-only and contains no
    shell metacharacters or re-encoding options.
    """
    input_format = _INPUT_FORMAT[codec]
    muxer = _MUXER_FORMAT[container]
    return [
        executable,
        "-hide_banner",
        "-loglevel",
        "error",
        "-nostdin",
        "-y",
        "-fflags",
        "+bitexact",
        "-f",
        input_format,
        "-i",
        str(input_path),
        "-c",
        "copy",
        "-flags",
        "+bitexact",
        "-f",
        muxer,
        str(output_path),
    ]


def _summarize_stderr(stderr: bytes, *, replacements: tuple[tuple[str, str], ...] = ()) -> str:
    text = stderr.decode("utf-8", "replace").strip()
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    detail = lines[-1] if lines else "no diagnostic output"
    # Temporary paths are random per run; scrub them so the reason (and any
    # report carrying it) stays deterministic for identical input.
    for needle, label in replacements:
        detail = detail.replace(needle, label)
    # ffmpeg prints heap addresses in its diagnostics; they differ every run.
    detail = re.sub(r"0x[0-9a-fA-F]+", "0x…", detail)
    if len(detail) > _MAX_REASON:
        detail = detail[: _MAX_REASON - 1] + "…"
    return f"ffmpeg failed: {detail}"


def _write_private(path: Path, data: bytes) -> None:
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    descriptor = os.open(path, flags, 0o600)
    try:
        view = memoryview(data)
        while view:
            written = os.write(descriptor, view)
            view = view[written:]
    finally:
        os.close(descriptor)
    if os.name == "posix":
        os.chmod(path, 0o600)


def mux_with_ffmpeg(
    annexb_data: bytes,
    *,
    codec: Codec,
    container: str = "mpegts",
    output: str | os.PathLike[str] | None = None,
    executable: str | os.PathLike[str] | None = None,
    timeout: float = DEFAULT_TIMEOUT,
) -> FfmpegResult:
    """Package Annex B bytes into ``container`` with ffmpeg, or explain why not.

    Never raises for a missing tool, a timeout or a failed run - those all come
    back as ``FfmpegResult(reason=...)``.  On success the container bytes are
    returned and, when ``output`` is given, written there as a ``0600`` file.
    """
    if codec not in _INPUT_FORMAT:
        return FfmpegResult(reason=f"codec {codec.value} has no ffmpeg input format")
    if container not in _MUXER_FORMAT:
        return FfmpegResult(reason=f"container {container!r} is not supported")
    if not annexb_data:
        return FfmpegResult(reason="no Annex B data to package")
    resolved = find_ffmpeg(executable)
    if resolved is None:
        return FfmpegResult(reason="ffmpeg executable not found")
    if timeout <= 0:
        return FfmpegResult(reason="ffmpeg timeout must be positive", executable=resolved)

    with tempfile.TemporaryDirectory(prefix="kamkatz-ffmpeg-") as tmp:
        work = Path(tmp)
        input_path = work / f"input{_INPUT_SUFFIX[codec]}"
        output_path = work / f"output{_CONTAINER_SUFFIX[container]}"
        input_path.write_bytes(annexb_data)
        command = build_ffmpeg_command(
            resolved, input_path, output_path, codec=codec, container=container
        )
        try:
            completed = subprocess.run(
                command,
                capture_output=True,
                timeout=timeout,
                check=False,
            )
        except subprocess.TimeoutExpired:
            return FfmpegResult(
                reason=f"ffmpeg exceeded the {timeout:g}s timeout", executable=resolved
            )
        except FileNotFoundError:
            return FfmpegResult(reason="ffmpeg executable not found")
        except OSError as exc:
            return FfmpegResult(reason=f"could not run ffmpeg: {exc}", executable=resolved)
        if completed.returncode != 0:
            return FfmpegResult(
                reason=_summarize_stderr(
                    completed.stderr,
                    replacements=(
                        (str(work), "<tmp>"),
                        (str(input_path), "<input>"),
                        (str(output_path), "<output>"),
                    ),
                ),
                executable=resolved,
            )
        data = output_path.read_bytes() if output_path.is_file() else b""
        if not data:
            return FfmpegResult(reason="ffmpeg produced no output", executable=resolved)
        if output is not None:
            target = Path(output)
            target.parent.mkdir(parents=True, exist_ok=True)
            _write_private(target, data)
        return FfmpegResult(data=data, container=container, executable=resolved)
