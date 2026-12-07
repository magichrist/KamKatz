"""Bounded camera-traffic capture engine.

Layers (see the KAMKATZ 2.0 capture blueprint):

* :mod:`~kamkatz.network.capture.interfaces` - read-only interface inventory
  with stable identifiers;
* :mod:`~kamkatz.network.capture.visibility` - what each vantage point can
  and cannot see (promiscuous mode is not a SPAN port);
* :mod:`~kamkatz.network.capture.filters` - BPF capture-filter compilation,
  distinct from later display filters;
* :mod:`~kamkatz.network.capture.pcapng` - bounded PCAP/PCAPNG reading and
  writing for untrusted input;
* :mod:`~kamkatz.network.capture.manifest` - provenance manifests and
  streaming integrity verification;
* :mod:`~kamkatz.network.capture.jobs` - persisted nine-state job machine
  with crash recovery;
* :mod:`~kamkatz.network.capture.backends` - dumpcap, imported file and
  libpcap adapters behind one protocol;
* :mod:`~kamkatz.network.capture.service` - scope-checked, audited
  orchestration plus the evidence hook;
* :mod:`~kamkatz.network.capture.cli` - argparse contract for the main CLI.

Importing this package performs no I/O and opens no capture handle.
"""

from __future__ import annotations

from .backends import (
    BackendProbe,
    BackendStartResult,
    BackendStatus,
    BackendStopResult,
    CaptureBackend,
    DumpcapBackend,
    ImportedCapture,
    ImportedFileBackend,
    LibpcapBackend,
    parse_rotation_segments,
)
from .filters import (
    BROAD_CAPTURE_EXPRESSION,
    CAPTURE_VS_DISPLAY_NOTE,
    CaptureFilterError,
    compile_filter,
    validate_filter,
)
from .interfaces import InterfaceInfo, inventory, platform_name, resolve_interface
from .jobs import (
    ACTIVE_STATUSES,
    TERMINAL_STATUSES,
    TRANSITIONS,
    CaptureJob,
    CaptureJobManager,
    JobTransition,
    can_transition,
)
from .manifest import (
    CAPTURE_MANIFEST_SCHEMA_VERSION,
    CaptureManifest,
    CaptureManifestCounters,
    CaptureManifestIntegrity,
    CaptureManifestSource,
    CaptureManifestTiming,
    CaptureManifestTool,
    CaptureSegmentIntegrity,
    ManifestStatus,
    aggregate_segment_hash,
    hash_capture_file,
    integrity_for_files,
    load_manifest,
    verify_capture,
    write_manifest,
)
from .models import (
    DEFAULT_MIN_FREE_BYTES,
    MAX_SNAPLEN,
    CaptureBackendError,
    CaptureCounters,
    CaptureError,
    CaptureFilter,
    CaptureIntegrityError,
    CaptureInterfaceError,
    CaptureJobError,
    CaptureLimitError,
    CaptureLimits,
    CaptureManifestError,
    CaptureRequest,
    CaptureScopeError,
    CaptureSource,
    CaptureSourceType,
    CaptureStatus,
    CaptureValidationError,
    FilterKind,
    link_type_name,
    utc_now,
)
from .pcapng import (
    DEFAULT_MAX_FILE_BYTES,
    MAX_PACKET_BYTES,
    InterfaceMetadata,
    PcapFormatError,
    PcapLimitError,
    PcapReader,
    PcapRecord,
    detect_format,
    write_pcap,
    write_pcapng,
)
from .service import (
    SENSITIVE_TRAFFIC_WARNING,
    CaptureInspection,
    CaptureService,
    PreflightReport,
)
from .visibility import VisibilityAdvice, advise

__all__ = [
    "ACTIVE_STATUSES",
    "BROAD_CAPTURE_EXPRESSION",
    "CAPTURE_MANIFEST_SCHEMA_VERSION",
    "CAPTURE_VS_DISPLAY_NOTE",
    "DEFAULT_MAX_FILE_BYTES",
    "DEFAULT_MIN_FREE_BYTES",
    "MAX_PACKET_BYTES",
    "MAX_SNAPLEN",
    "SENSITIVE_TRAFFIC_WARNING",
    "TERMINAL_STATUSES",
    "TRANSITIONS",
    "BackendProbe",
    "BackendStartResult",
    "BackendStatus",
    "BackendStopResult",
    "CaptureBackend",
    "CaptureBackendError",
    "CaptureCounters",
    "CaptureError",
    "CaptureFilter",
    "CaptureFilterError",
    "CaptureInspection",
    "CaptureIntegrityError",
    "CaptureInterfaceError",
    "CaptureJob",
    "CaptureJobError",
    "CaptureJobManager",
    "CaptureLimitError",
    "CaptureLimits",
    "CaptureManifest",
    "CaptureManifestCounters",
    "CaptureManifestError",
    "CaptureManifestIntegrity",
    "CaptureManifestSource",
    "CaptureManifestTiming",
    "CaptureManifestTool",
    "CaptureRequest",
    "CaptureScopeError",
    "CaptureSegmentIntegrity",
    "CaptureService",
    "CaptureSource",
    "CaptureSourceType",
    "CaptureStatus",
    "CaptureValidationError",
    "DumpcapBackend",
    "FilterKind",
    "ImportedCapture",
    "ImportedFileBackend",
    "InterfaceInfo",
    "InterfaceMetadata",
    "JobTransition",
    "LibpcapBackend",
    "ManifestStatus",
    "PcapFormatError",
    "PcapLimitError",
    "PcapReader",
    "PcapRecord",
    "PreflightReport",
    "VisibilityAdvice",
    "advise",
    "aggregate_segment_hash",
    "can_transition",
    "compile_filter",
    "detect_format",
    "hash_capture_file",
    "integrity_for_files",
    "inventory",
    "link_type_name",
    "load_manifest",
    "parse_rotation_segments",
    "platform_name",
    "resolve_interface",
    "utc_now",
    "validate_filter",
    "verify_capture",
    "write_manifest",
    "write_pcap",
    "write_pcapng",
]
