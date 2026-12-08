"""RTP media reconstruction: RTP ordering, H.264/H.265 depacketization, muxing.

The pipeline turns the RTP streams of a capture into derivative media artifacts
(Annex B, MPEG-TS) with an honest reconstruction report per stream.  Reuse
comes from the traffic-analysis layer (:class:`MediaStreamRecord`), the bounded
capture reader and the RTP header parser; everything payload-specific lives
here.

The heavy pipeline and the argparse integration are imported lazily so the
models and depacketizers stay cheap to import.
"""

from __future__ import annotations

import importlib

from .annexb import (
    ANNEX_B_START_CODE,
    AnnexBResult,
    collect_parameter_sets,
    required_parameter_set_types,
    to_annex_b,
)
from .container import MpegTsInfo, MuxingError, MuxResult, mux_mpegts, parse_mpegts
from .depacketize.h264 import depacketize as depacketize_h264
from .depacketize.h265 import depacketize as depacketize_h265
from .ffmpeg import FfmpegResult, find_ffmpeg, mux_with_ffmpeg
from .models import (
    QUALITY_STATUSES,
    AccessUnit,
    Codec,
    DepacketizationIssue,
    DepacketizedStream,
    MediaArtifact,
    NalUnit,
    PrivacyClass,
    QualityReport,
    ReconstructionError,
    ReconstructionReport,
    ReconstructionState,
    RtpPacket,
    SequenceGap,
    StreamSelectionError,
    TimestampDiscontinuity,
    content_artifact,
    quality_status,
)
from .rtp import (
    OrderedRtpStream,
    codec_from_media,
    extract_rtp_packets,
    group_rtp_packets,
    order_rtp_packets,
    parse_rtp_datagram,
    select_stream,
    stream_matches_packet,
)

__all__ = [
    "ANNEX_B_START_CODE",
    "QUALITY_STATUSES",
    "AccessUnit",
    "AnnexBResult",
    "Codec",
    "DepacketizationIssue",
    "DepacketizedStream",
    "FfmpegResult",
    "MediaArtifact",
    "MpegTsInfo",
    "MuxResult",
    "MuxingError",
    "NalUnit",
    "OrderedRtpStream",
    "PipelineOptions",
    "PrivacyClass",
    "QualityReport",
    "ReconstructionError",
    "ReconstructionPipeline",
    "ReconstructionReport",
    "ReconstructionState",
    "RtpPacket",
    "SequenceGap",
    "StreamSelectionError",
    "TimestampDiscontinuity",
    "add_media_command",
    "cmd_capture_media",
    "codec_from_media",
    "collect_parameter_sets",
    "content_artifact",
    "depacketize_h264",
    "depacketize_h265",
    "extract_rtp_packets",
    "find_ffmpeg",
    "group_rtp_packets",
    "mux_mpegts",
    "mux_with_ffmpeg",
    "order_rtp_packets",
    "parse_mpegts",
    "parse_rtp_datagram",
    "quality_status",
    "required_parameter_set_types",
    "select_stream",
    "stream_matches_packet",
    "to_annex_b",
]

_LAZY = {
    "PipelineOptions": (".pipeline", "PipelineOptions"),
    "ReconstructionPipeline": (".pipeline", "ReconstructionPipeline"),
    "add_media_command": (".cli", "add_media_command"),
    "cmd_capture_media": (".cli", "cmd_capture_media"),
}


def __getattr__(name: str):
    target = _LAZY.get(name)
    if target is None:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    module = importlib.import_module(target[0], __name__)
    value = getattr(module, target[1])
    globals()[name] = value
    return value
