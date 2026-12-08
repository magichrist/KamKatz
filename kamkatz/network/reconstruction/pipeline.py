"""End-to-end RTP media reconstruction pipeline.

For one capture (and one stream id, or every media stream) the pipeline:

1. runs the camera traffic analyzer, which correlates RTSP/SDP negotiation with
   RTP media and yields :class:`MediaStreamRecord` entries (codec, clock rate,
   SSRC, payload type, session),
2. extracts the matching RTP packets from the capture,
3. orders them by unwrapped sequence number and depacketizes H.264/H.265 into
   access units,
4. writes derivative artifacts (Annex B elementary stream, and MPEG-TS when the
   timing/codec data is sufficient) as ``0600`` files inside ``0700``
   directories,
5. registers each derivative with an :class:`~kamkatz.evidence.EvidenceStore`
   when one is supplied, keeping the parent capture SHA-256 in the evidence
   metadata so the derivative chain stays verifiable,
6. returns a :class:`ReconstructionReport` whose state never overstates what
   the capture actually contained.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any

from kamkatz.evidence import EvidenceArtifact, EvidenceError, EvidenceStore
from kamkatz.evidence.models import RedactionState
from kamkatz.network.analysis.analyzer import TrafficAnalyzer
from kamkatz.network.analysis.models import (
    MediaStreamRecord,
    ReconstructionState,
    TrafficReport,
)

from .annexb import AnnexBResult, to_annex_b
from .container import MuxResult, mux_mpegts
from .depacketize import SUPPORTED_CODECS
from .depacketize.h264 import depacketize as depacketize_h264
from .depacketize.h265 import depacketize as depacketize_h265
from .ffmpeg import mux_with_ffmpeg
from .models import (
    Codec,
    DepacketizedStream,
    MediaArtifact,
    QualityReport,
    ReconstructionError,
    ReconstructionReport,
    content_artifact,
    quality_status,
)
from .rtp import (
    OrderedRtpStream,
    codec_from_media,
    extract_rtp_packets,
    group_rtp_packets,
    order_rtp_packets,
    select_stream,
)

__all__ = ["PipelineOptions", "ReconstructionPipeline"]

#: Minimum fraction of the observed sequence range before a stream is trusted.
MINIMUM_COVERAGE = 0.5

_MIME_TYPES = {
    "mpegts": "video/mp2t",
    "annexb-h264": "video/h264",
    "annexb-h265": "video/h265",
}

#: Codec names (lowercase, as they appear in SDP rtpmap) that carry audio.
_AUDIO_CODECS = frozenset(
    {
        "aac",
        "amr",
        "amr-wb",
        "comfort-noise",
        "g722",
        "g726",
        "g726-16",
        "g726-24",
        "g726-32",
        "g726-40",
        "gsm",
        "ilbc",
        "l16",
        "l24",
        "mp4a-latm",
        "mpeg4-generic",
        "opus",
        "pcma",
        "pcmu",
        "speex",
    }
)


def _is_audio_codec(name: str) -> bool:
    return (name or "").strip().lower() in _AUDIO_CODECS


def _audio_available(streams: list[MediaStreamRecord]) -> bool:
    return any(_is_audio_codec(item.codec) for item in streams)


def _codec_evidence(stream: MediaStreamRecord) -> tuple[str, ...]:
    """The negotiation facts that justify the codec/payload mapping."""
    evidence: list[str] = []
    if stream.sdp_section:
        evidence.append(f"SDP media section: {stream.sdp_section}")
    if stream.codec:
        evidence.append(f"rtpmap codec {stream.codec}")
    if stream.payload_type is not None:
        evidence.append(f"payload type {stream.payload_type}")
    if stream.clock_rate:
        evidence.append(f"clock rate {stream.clock_rate}")
    if stream.ssrc is not None:
        evidence.append(f"SSRC 0x{stream.ssrc:08x}")
    if stream.rtsp_session:
        evidence.append(f"RTSP session {stream.rtsp_session}")
    if stream.codec_params:
        params = ",".join(f"{key}={value}" for key, value in sorted(stream.codec_params.items()))
        evidence.append(f"codec parameters {params}")
    if not evidence:
        evidence.append("no SDP/rtpmap context; codec inferred from payload only")
    return tuple(evidence)


def _time_interval(refs: tuple[Any, ...]) -> dict[str, float] | None:
    if not refs:
        return None
    stamps = [ref.timestamp for ref in refs]
    start, end = min(stamps), max(stamps)
    return {"start": round(start, 6), "end": round(end, 6), "duration": round(end - start, 6)}


def _has_keyframe(nals: tuple[Any, ...], codec: Codec) -> bool:
    if codec is Codec.H264:
        return any(nal.nal_type == 5 for nal in nals)
    if codec is Codec.H265:
        return any(16 <= nal.nal_type <= 21 for nal in nals)
    return False


def _timestamp_quality(ordered: OrderedRtpStream | None, clock_rate: int) -> str:
    if ordered is None or not ordered.packets:
        return "unknown"
    if clock_rate <= 0:
        return "unknown clock rate"
    jumps = len(ordered.timestamp_discontinuities)
    if jumps:
        return f"discontinuous ({jumps} backward jump(s))"
    return "monotonic"


@dataclass(slots=True)
class PipelineOptions:
    """Where derivatives go and how they are registered.

    ``external_muxer`` lets the pipeline hand final packaging to ffmpeg when it
    is installed; the built-in MPEG-TS muxer remains the structural validator
    and fallback so an absent tool never fails a reconstruction.
    """

    output_dir: Path = field(default_factory=lambda: Path(".kamkatz-media"))
    evidence: EvidenceStore | None = None
    run_id: str = ""
    asset_id: str = ""
    max_streams: int = 64
    external_muxer: bool = True
    ffmpeg: str | None = None
    ffmpeg_timeout: float = 30.0


def _ensure_private_dir(path: Path) -> Path:
    """Create ``path`` as ``0700`` if missing; never chmod an existing directory."""
    path = Path(path)
    if path.is_dir():
        return path
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    if os.name == "posix":
        os.chmod(path, 0o700)
    return path


def _write_private(path: Path, data: bytes) -> None:
    """Write ``data`` to ``path`` as a ``0600`` file, refusing symlinks."""
    _ensure_private_dir(path.parent)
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


class ReconstructionPipeline:
    """Capture -> RTP -> NAL/access units -> derivative artifacts -> report."""

    def __init__(
        self,
        options: PipelineOptions | None = None,
        *,
        analyzer: TrafficAnalyzer | None = None,
    ) -> None:
        chosen = options or PipelineOptions()
        self.options = replace(chosen, output_dir=Path(chosen.output_dir))
        self._analyzer = analyzer or TrafficAnalyzer()

    # ------------------------------------------------------------------ public
    def reconstruct(
        self,
        capture: str | Path,
        *,
        stream_id: str | None = None,
        output: str | Path | None = None,
    ) -> list[ReconstructionReport]:
        """Reconstruct one stream (by id) or every media stream in ``capture``.

        Raises :class:`StreamSelectionError` for an unknown stream id and
        :class:`~kamkatz.network.capture.models.CaptureError`/:class:`OSError`
        for an unreadable capture.  Per-stream failures become FAILED reports.
        """
        capture_path = Path(capture)
        traffic = self._analyzer.analyze(capture_path)
        if stream_id is not None:
            selected = [select_stream(traffic.streams, stream_id)]
        else:
            selected = traffic.streams[: max(1, self.options.max_streams)]
        output_path = Path(output) if output is not None else None
        if output_path is not None and len(selected) != 1:
            raise ReconstructionError(
                "an explicit output path requires exactly one selected stream; pass --stream"
            )
        reports: list[ReconstructionReport] = []
        for stream in selected:
            reports.append(
                self.reconstruct_stream(capture_path, traffic, stream, output=output_path)
            )
        return reports

    def reconstruct_stream(
        self,
        capture: str | Path,
        traffic: TrafficReport,
        stream: MediaStreamRecord,
        *,
        output: str | Path | None = None,
    ) -> ReconstructionReport:
        """Reconstruct one media stream of an already analyzed capture."""
        capture_path = Path(capture)
        codec = codec_from_media(stream)
        limitations: list[str] = [
            "No H.264/H.265 decoder is available; validation is structural "
            "(RTP framing, NAL assembly, container syntax).",
            "Reconstructed media is sensitive personal data: artifacts are written 0600 "
            "inside 0700 directories and should follow a retention policy.",
        ]

        def report(
            state: ReconstructionState,
            reasons: list[str],
            *,
            ordered: OrderedRtpStream | None = None,
            depacketized: DepacketizedStream | None = None,
            artifact_sha256: str = "",
            **extra: object,
        ) -> ReconstructionReport:
            return ReconstructionReport(
                stream_id=stream.stream_id,
                capture_id=stream.capture_id,
                capture_sha256=traffic.capture_sha256,
                source_capture=str(capture_path),
                codec=codec,
                state=state,
                payload_type=stream.payload_type,
                clock_rate=stream.clock_rate,
                reasons=tuple(reasons),
                limitations=tuple(limitations),
                artifact_sha256=artifact_sha256,
                quality=self._quality(
                    stream=stream,
                    traffic=traffic,
                    codec=codec,
                    state=state,
                    ordered=ordered,
                    depacketized=depacketized,
                    artifact_sha256=artifact_sha256,
                ),
                **extra,  # type: ignore[arg-type]
            )

        if stream.reconstruction is ReconstructionState.ENCRYPTED:
            reasons = [
                "SRTP/TLS-protected media is never decoded without legitimate key material"
            ]
            if stream.reconstruction_reason:
                reasons.append(stream.reconstruction_reason)
            return report(ReconstructionState.ENCRYPTED, reasons)
        if codec is not Codec.UNKNOWN and codec not in SUPPORTED_CODECS:
            return report(
                ReconstructionState.UNSUPPORTED_CODEC,
                [
                    f"{codec.value.upper()} payloads are recognized but no depacketizer "
                    "is implemented"
                ],
            )
        if codec is Codec.UNKNOWN:
            if (
                not stream.codec
                and stream.payload_type is not None
                and stream.payload_type >= 96
                and not stream.sdp_section
            ):
                return report(
                    ReconstructionState.INSUFFICIENT_CAPTURE,
                    [
                        f"dynamic payload type {stream.payload_type} was not negotiated in this capture"
                    ],
                )
            return report(
                ReconstructionState.UNSUPPORTED_CODEC,
                [f"codec {stream.codec or 'unknown'} has no RTP depacketizer"],
            )

        try:
            packets = extract_rtp_packets(capture_path, stream)
        except (OSError, ValueError) as exc:
            return report(ReconstructionState.FAILED, [f"could not read RTP packets: {exc}"])
        if not packets:
            return report(
                ReconstructionState.INSUFFICIENT_CAPTURE,
                ["no RTP packets matching this stream were found in the capture"],
            )

        # Group by SSRC and payload type before ordering: when the stream record
        # pins neither, a shared endpoint pair can multiplex several sources and
        # their sequence spaces must not be interleaved.
        if stream.ssrc is None and stream.payload_type is None:
            groups = group_rtp_packets(packets)
            if len(groups) > 1:
                key = max(groups, key=lambda item: (len(groups[item]), item))
                limitations.append(
                    "multiple SSRC/payload-type groups observed; reconstructing "
                    f"SSRC 0x{key[0]:08x} payload type {key[1]} ({len(groups[key])} packets)"
                )
                packets = list(groups[key])

        ordered = order_rtp_packets(packets)
        if not ordered.packets:
            return report(
                ReconstructionState.INSUFFICIENT_CAPTURE,
                ["every RTP packet of this stream was a duplicate"],
                ordered=ordered,
            )
        depacketized = (
            depacketize_h264(ordered.packets)
            if codec is Codec.H264
            else depacketize_h265(ordered.packets)
        )
        annexb = to_annex_b(depacketized.access_units, codec=codec)
        clock_rate = stream.clock_rate or 90000
        mux = mux_mpegts(depacketized.access_units, codec=codec, clock_rate=clock_rate)
        state, reasons = self._classify(ordered, depacketized, annexb)
        # ffmpeg is an optional maintained packager: only invoked once the
        # built-in muxer has proven the stream is structurally muxable, and
        # never allowed to fail the reconstruction.
        if mux.muxed and self.options.external_muxer:
            external = mux_with_ffmpeg(
                annexb.data,
                codec=codec,
                container="mpegts",
                executable=self.options.ffmpeg,
                timeout=self.options.ffmpeg_timeout,
            )
            if external.muxed:
                # ffmpeg owns the timestamps of the container it wrote.
                mux = MuxResult(
                    data=external.data,
                    container="mpegts",
                    access_units=mux.access_units,
                )
            elif external.reason:
                limitations.append(
                    f"ffmpeg packaging unavailable: {external.reason}; "
                    "kept the built-in MPEG-TS muxer"
                )
        if mux.reason:
            limitations.append(
                f"container muxing skipped: {mux.reason}; the Annex B output was kept"
            )

        artifacts: list[MediaArtifact] = []
        if annexb.data and state in (
            ReconstructionState.RECONSTRUCTED_COMPLETE,
            ReconstructionState.RECONSTRUCTED_WITH_GAPS,
            ReconstructionState.PARTIAL,
        ):
            artifacts = self._persist_artifacts(
                stream,
                codec,
                annexb=annexb,
                mux=mux,
                capture_sha256=traffic.capture_sha256,
                output=Path(output) if output is not None else None,
                limitations=limitations,
            )
        primary = artifacts[-1] if artifacts else None
        return report(
            state,
            reasons,
            ordered=ordered,
            depacketized=depacketized,
            artifact_sha256=primary.sha256 if primary is not None else "",
            packets_observed=len(packets),
            packets_expected=ordered.expected_packets,
            packets_used=len(ordered.packets),
            coverage=ordered.coverage,
            gaps=ordered.gaps,
            duplicates=len(ordered.duplicates),
            reordered=ordered.reordered,
            sequence_restarts=ordered.sequence_restarts,
            timestamp_discontinuities=ordered.timestamp_discontinuities,
            access_units=len(depacketized.access_units),
            complete_access_units=depacketized.complete_access_units,
            artifacts=tuple(artifacts),
        )

    # ------------------------------------------------------------------ helpers
    def _quality(
        self,
        *,
        stream: MediaStreamRecord,
        traffic: TrafficReport,
        codec: Codec,
        state: ReconstructionState,
        ordered: OrderedRtpStream | None = None,
        depacketized: DepacketizedStream | None = None,
        artifact_sha256: str = "",
    ) -> QualityReport:
        """Build the compact blueprint 05 section 7 quality/coverage verdict."""
        packets = ordered.packets if ordered is not None else ()
        refs = tuple(packet.packet for packet in packets)
        coverage: dict[str, Any] = {}
        if ordered is not None:
            coverage = {
                "observed": len(ordered.packets) + len(ordered.duplicates),
                "expected": ordered.expected_packets,
                "used": len(ordered.packets),
                "missing": ordered.missing_packets,
                "fraction": round(ordered.coverage, 6),
                "first_sequence": ordered.first_sequence,
                "last_sequence": ordered.last_sequence,
            }
        nals = depacketized.nal_units if depacketized is not None else ()
        # Each sequence gap can damage at least one picture; assembled incomplete
        # access units are direct evidence.  The larger of the two is a
        # conservative, measurable lower bound, and None when no picture was
        # assembled at all (nothing to estimate from).
        estimated_frames: int | None = None
        if depacketized is not None and depacketized.access_units:
            gap_count = len(ordered.gaps) if ordered is not None else 0
            estimated_frames = max(depacketized.incomplete_access_units, gap_count)
        return QualityReport(
            source_capture_sha256=traffic.capture_sha256,
            association_confidence=stream.confidence.value,
            codec_evidence=_codec_evidence(stream),
            time_interval=_time_interval(refs),
            packet_coverage=coverage,
            missing_packets=ordered.missing_packets if ordered is not None else 0,
            estimated_affected_frames=estimated_frames,
            keyframe_availability=_has_keyframe(nals, codec),
            audio_availability=_audio_available(traffic.streams),
            timestamp_quality=_timestamp_quality(ordered, stream.clock_rate),
            reconstructed_output_sha256=artifact_sha256,
            status=quality_status(state),
        )

    @staticmethod
    def _classify(
        ordered: OrderedRtpStream,
        depacketized: DepacketizedStream,
        annexb: AnnexBResult,
    ) -> tuple[ReconstructionState, list[str]]:
        reasons: list[str] = []
        if ordered.gaps:
            missing = sum(gap.missing for gap in ordered.gaps)
            reasons.append(f"{missing} RTP packet(s) missing across {len(ordered.gaps)} gap(s)")
        if ordered.duplicates:
            reasons.append(f"{len(ordered.duplicates)} duplicate RTP packet(s) removed")
        if ordered.reordered:
            reasons.append(f"{ordered.reordered} reordered RTP packet(s) restored to sequence order")
        if ordered.sequence_restarts:
            reasons.append(f"RTP sequence restarted {ordered.sequence_restarts} time(s)")
        if ordered.timestamp_discontinuities:
            reasons.append(
                f"{len(ordered.timestamp_discontinuities)} RTP timestamp discontinuity(ies)"
            )
        if ordered.expected_packets and ordered.coverage < MINIMUM_COVERAGE:
            reasons.append(
                f"only {ordered.coverage:.0%} of the observed sequence range was captured"
            )
            return ReconstructionState.INSUFFICIENT_CAPTURE, reasons
        if not depacketized.access_units or not annexb.nal_units:
            reasons.append("no complete media payload could be depacketized")
            return ReconstructionState.INSUFFICIENT_CAPTURE, reasons
        if depacketized.complete_access_units == 0:
            reasons.append("only fragments of access units could be assembled")
            return ReconstructionState.PARTIAL, reasons
        if ordered.gaps:
            reasons.append(
                f"{depacketized.complete_access_units} complete access unit(s) recovered"
            )
            return ReconstructionState.RECONSTRUCTED_WITH_GAPS, reasons
        if depacketized.incomplete_access_units or depacketized.issues:
            reasons.append(
                f"{depacketized.incomplete_access_units} incomplete access unit(s) "
                f"and {len(depacketized.issues)} payload issue(s)"
            )
            return ReconstructionState.PARTIAL, reasons
        if not reasons:
            reasons.append("no missing media packets in the observed sequence range")
        return ReconstructionState.RECONSTRUCTED_COMPLETE, reasons

    def _persist_artifacts(
        self,
        stream: MediaStreamRecord,
        codec: Codec,
        *,
        annexb: AnnexBResult,
        mux: MuxResult,
        capture_sha256: str,
        output: Path | None,
        limitations: list[str],
    ) -> list[MediaArtifact]:
        suffix = codec.annexb_suffix
        if output is not None:
            container_path = output
            annexb_path = output.parent / f"{output.stem}.annexb.{suffix}"
        else:
            container_path = self.options.output_dir / f"{stream.stream_id}.ts"
            annexb_path = self.options.output_dir / f"{stream.stream_id}.annexb.{suffix}"
        artifacts: list[MediaArtifact] = []
        if mux.muxed:
            artifacts.append(
                self._persist(
                    annexb_path,
                    annexb.data,
                    stream,
                    codec,
                    container="annexb",
                    capture_sha256=capture_sha256,
                    limitations=limitations,
                )
            )
            artifacts.append(
                self._persist(
                    container_path,
                    mux.data,
                    stream,
                    codec,
                    container="mpegts",
                    capture_sha256=capture_sha256,
                    limitations=limitations,
                )
            )
        else:
            target = output if output is not None else annexb_path
            artifacts.append(
                self._persist(
                    target,
                    annexb.data,
                    stream,
                    codec,
                    container="annexb",
                    capture_sha256=capture_sha256,
                    limitations=limitations,
                )
            )
        return artifacts

    def _persist(
        self,
        path: Path,
        data: bytes,
        stream: MediaStreamRecord,
        codec: Codec,
        *,
        container: str,
        capture_sha256: str,
        limitations: list[str],
    ) -> MediaArtifact:
        _write_private(path, data)
        artifact = content_artifact(
            path=str(path),
            data=data,
            codec=codec,
            container=container,
            source_capture_sha256=capture_sha256,
        )
        store = self.options.evidence
        if store is None:
            return artifact
        evidence_id = f"{stream.stream_id}-{capture_sha256[:12]}-{container}"
        existing = store.get(evidence_id)
        if existing is not None:
            return replace(artifact, evidence_id=evidence_id)
        mime_key = f"annexb-{codec.value}" if container == "annexb" else container
        record = EvidenceArtifact(
            evidence_id=evidence_id,
            run_id=self.options.run_id or f"media-{capture_sha256[:12]}",
            asset_id=self.options.asset_id or stream.asset_id,
            check_id="media-reconstruction",
            check_version="1",
            target_id=stream.stream_id,
            source_protocol="rtp",
            mime_type=_MIME_TYPES.get(mime_key, "application/octet-stream"),
            redaction_state=RedactionState.REDACTED.value,
            retention_metadata={
                "source_capture_sha256": capture_sha256,
                "source_capture_id": stream.capture_id,
                "stream_id": stream.stream_id,
                "codec": codec.value,
                "container": container,
                "media_sha256": artifact.sha256,
            },
        )
        try:
            stored = store.add(record, data)
        except EvidenceError as exc:
            limitations.append(f"evidence registration failed: {exc}")
            return artifact
        if stored.sha256 != artifact.sha256:
            limitations.append(
                "evidence redaction changed the stored media bytes; the derivative on disk "
                "and the evidence copy have different hashes"
            )
        return replace(artifact, evidence_id=stored.evidence_id)
