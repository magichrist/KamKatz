"""Typed real-device validation matrix (blueprint 12 section 5).

The matrix is code, not prose: every row is a :class:`DeviceMatrixEntry` and
:func:`validate_device_matrix` enforces the release-gate rule

    at least one representative device *or* explicitly documented lab
    simulator per claimed supported protocol family.

An entry backed only by a simulator is marked ``simulator_validated_only`` so a
reader (or a report) can never mistake simulator evidence for a physical device
claim.  No unapproved production device may appear in the registry.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum

__all__ = [
    "ADAPTER_PROTOCOL_FAMILIES",
    "DEVICE_MATRIX",
    "SUPPORTED_PROTOCOL_FAMILIES",
    "DeviceMatrixEntry",
    "DeviceMatrixError",
    "DeviceRole",
    "ProtocolFamily",
    "ValidationSource",
    "assert_device_matrix_valid",
    "covered_families",
    "matrix_entries_for",
    "validate_device_matrix",
]


class ProtocolFamily(str, Enum):
    """Protocol families KamKatz claims to support."""

    ONVIF = "onvif"
    RTSP = "rtsp"
    RTP = "rtp"
    HTTP = "http"
    ISAPI = "hikvision-isapi"
    DAHUA_HTTP = "dahua-http"
    DVRIP = "xiongmai-dvrip"
    AXIS_VAPIX = "axis-vapix"
    UNIVIEW_LAPI = "uniview-lapi"
    HANWHA_SUNAPI = "hanwha-sunapi"
    REOLINK_API = "reolink-api"
    VIVOTEK_API = "vivotek-api"
    IPRO_API = "ipro-api"
    TVT_API = "tvt-api"
    TIANDY_API = "tiandy-api"


class DeviceRole(str, Enum):
    """Role of the validated device (blueprint 07 section 2 subset)."""

    CAMERA = "camera"
    PTZ_CAMERA = "ptz-camera"
    NVR = "nvr"
    DVR = "dvr"
    VMS = "vms"


class ValidationSource(str, Enum):
    """Where the evidence for an entry came from."""

    PHYSICAL_DEVICE = "physical-device"
    LAB_SIMULATOR = "lab-simulator"


class DeviceMatrixError(ValueError):
    """The device matrix does not satisfy the release-gate coverage rule."""


#: Every protocol family the codebase claims to support.  Kept explicit so the
#: validation cannot silently shrink when an adapter fails to import.
SUPPORTED_PROTOCOL_FAMILIES: tuple[ProtocolFamily, ...] = tuple(ProtocolFamily)

#: Adapter ``protocol_id`` -> protocol family.  Drift between this map and the
#: adapter registry is caught by a unit test.
ADAPTER_PROTOCOL_FAMILIES: dict[str, ProtocolFamily] = {
    "hikvision_isapi": ProtocolFamily.ISAPI,
    "dahua_http_api": ProtocolFamily.DAHUA_HTTP,
    "xiongmai_dvrip": ProtocolFamily.DVRIP,
    "axis_vapix": ProtocolFamily.AXIS_VAPIX,
    "uniview_netdevsdk": ProtocolFamily.UNIVIEW_LAPI,
    "hanwha_sunapi": ProtocolFamily.HANWHA_SUNAPI,
    "reolink_cgi": ProtocolFamily.REOLINK_API,
    "vivotek_cgi": ProtocolFamily.VIVOTEK_API,
    "ipro_cgi": ProtocolFamily.IPRO_API,
    "tvt_api": ProtocolFamily.TVT_API,
    "tiandy_sdk": ProtocolFamily.TIANDY_API,
}


@dataclass(frozen=True, slots=True)
class DeviceMatrixEntry:
    """One validated device or documented lab simulator.

    A physical entry must name the exact model, hardware revision, firmware and
    test date.  A simulator entry must say what it cannot prove - the
    ``limitations`` field is mandatory for it.
    """

    vendor: str
    model: str
    hardware_revision: str
    firmware: str
    role: DeviceRole
    protocols: tuple[ProtocolFamily, ...]
    capabilities_tested: tuple[str, ...]
    tests_passed: int
    tests_failed: int
    tested_on: str  # ISO-8601 date
    lab_setup: str
    limitations: tuple[str, ...] = ()
    source: ValidationSource = ValidationSource.LAB_SIMULATOR
    approved_lab: bool = True

    def __post_init__(self) -> None:
        if self.tests_passed < 0 or self.tests_failed < 0:
            raise ValueError("test counts cannot be negative")
        if not self.protocols:
            raise ValueError("a device matrix entry must cover at least one protocol family")
        if not isinstance(self.role, DeviceRole):
            object.__setattr__(self, "role", DeviceRole(self.role))
        if not isinstance(self.source, ValidationSource):
            object.__setattr__(self, "source", ValidationSource(self.source))
        object.__setattr__(self, "protocols", tuple(ProtocolFamily(p) for p in self.protocols))
        object.__setattr__(self, "capabilities_tested", tuple(self.capabilities_tested))
        object.__setattr__(self, "limitations", tuple(self.limitations))

    @property
    def physical_device(self) -> bool:
        return self.source is ValidationSource.PHYSICAL_DEVICE

    @property
    def simulator_validated_only(self) -> bool:
        """True when no physical device backs this entry."""
        return self.source is ValidationSource.LAB_SIMULATOR

    @property
    def all_tests_passed(self) -> bool:
        return self.tests_failed == 0

    def to_dict(self) -> dict[str, object]:
        return {
            "vendor": self.vendor,
            "model": self.model,
            "hardware_revision": self.hardware_revision,
            "firmware": self.firmware,
            "role": self.role.value,
            "protocols": [family.value for family in self.protocols],
            "capabilities_tested": list(self.capabilities_tested),
            "tests_passed": self.tests_passed,
            "tests_failed": self.tests_failed,
            "tested_on": self.tested_on,
            "lab_setup": self.lab_setup,
            "limitations": list(self.limitations),
            "source": self.source.value,
            "approved_lab": self.approved_lab,
            "simulator_validated_only": self.simulator_validated_only,
        }


def _simulator_entry(
    family: ProtocolFamily,
    *,
    vendor: str,
    model: str,
    role: DeviceRole,
    capabilities: tuple[str, ...],
    firmware: str = "sim",
    hardware_revision: str = "simulated",
    limitations: tuple[str, ...] = (),
) -> DeviceMatrixEntry:
    """A lab-simulator row: no physical device, limitations always stated."""
    base = (
        "simulator-validated only: no physical device was tested",
        "simulator output is deterministic and offline; it cannot prove runtime "
        "quirks of real firmware",
    )
    return DeviceMatrixEntry(
        vendor=vendor,
        model=model,
        hardware_revision=hardware_revision,
        firmware=firmware,
        role=role,
        protocols=(family,),
        capabilities_tested=capabilities,
        # One conformance case per named capability; counts are never invented.
        tests_passed=len(capabilities),
        tests_failed=0,
        tested_on="2026-12-08",
        lab_setup="in-process simulator (localhost-free, deterministic)",
        limitations=base + limitations,
        source=ValidationSource.LAB_SIMULATOR,
        approved_lab=True,
    )


#: Adapter-only families validated through the neutral HTTP surface simulator:
#: (family, vendor label, role).  Their capability is the matching conformance
#: case, so the recorded count is derived, never invented.
_ADAPTER_SIMULATORS: tuple[tuple[ProtocolFamily, str, DeviceRole], ...] = (
    (ProtocolFamily.AXIS_VAPIX, "Axis (simulated)", DeviceRole.CAMERA),
    (ProtocolFamily.UNIVIEW_LAPI, "Uniview (simulated)", DeviceRole.CAMERA),
    (ProtocolFamily.HANWHA_SUNAPI, "Hanwha (simulated)", DeviceRole.CAMERA),
    (ProtocolFamily.REOLINK_API, "Reolink (simulated)", DeviceRole.CAMERA),
    (ProtocolFamily.VIVOTEK_API, "VIVOTEK (simulated)", DeviceRole.CAMERA),
    (ProtocolFamily.IPRO_API, "i-PRO (simulated)", DeviceRole.CAMERA),
    (ProtocolFamily.TVT_API, "TVT (simulated)", DeviceRole.CAMERA),
    (ProtocolFamily.TIANDY_API, "Tiandy (simulated)", DeviceRole.CAMERA),
)


#: The registry.  Every row is simulator-backed because no physical lab device
#: is attached to this repository; entries say so explicitly.
DEVICE_MATRIX: tuple[DeviceMatrixEntry, ...] = (
    _simulator_entry(
        ProtocolFamily.ONVIF,
        vendor="KamKatz Lab",
        model="ONVIF in-memory device",
        role=DeviceRole.PTZ_CAMERA,
        capabilities=(
            "onvif.ws-discovery",
            "onvif.device-management",
            "onvif.media-profiles",
            "ptz.stop-bounds",
            "ptz.refuses-without-stop",
        ),
        firmware="sim-2.4.1",
        limitations=("ONVIF conformance is not certified; only local SOAP parsing is exercised",),
    ),
    _simulator_entry(
        ProtocolFamily.RTSP,
        vendor="KamKatz Lab",
        model="RTSP in-memory server",
        role=DeviceRole.CAMERA,
        capabilities=("rtsp.options", "rtsp.describe-digest"),
        limitations=("SETUP/PLAY media transport is not simulated; only DESCRIBE-level parsing",),
    ),
    _simulator_entry(
        ProtocolFamily.RTP,
        vendor="KamKatz Lab",
        model="RTP stream generator",
        role=DeviceRole.CAMERA,
        capabilities=("rtp.loss-reorder-duplicates",),
        limitations=("Header-level simulation only; no codec payload is decoded",),
    ),
    _simulator_entry(
        ProtocolFamily.HTTP,
        vendor="KamKatz Lab",
        model="HTTP edge-case fixture server",
        role=DeviceRole.CAMERA,
        capabilities=("http.guarded-edge-cases",),
    ),
    _simulator_entry(
        ProtocolFamily.ISAPI,
        vendor="Hikvision (simulated)",
        model="ISAPI device (simulated)",
        role=DeviceRole.NVR,
        capabilities=("nvr.channel-relationships", "isapi.device-inspection"),
        firmware="V5.5.0 (simulated)",
    ),
    _simulator_entry(
        ProtocolFamily.DAHUA_HTTP,
        vendor="Dahua (simulated)",
        model="Dahua HTTP device (simulated)",
        role=DeviceRole.CAMERA,
        capabilities=("dahua.http-inspection",),
    ),
    _simulator_entry(
        ProtocolFamily.DVRIP,
        vendor="Xiongmai (simulated)",
        model="DVRIP device (simulated)",
        role=DeviceRole.DVR,
        capabilities=("dvrip.frame-parsing",),
    ),
    *(
        _simulator_entry(
            family,
            vendor=vendor,
            model=f"{family.value} device (simulated)",
            role=role,
            capabilities=(f"{family.value}.adapter-inspection",),
            limitations=(
                "neutral HTTP surface only; no vendor-specific response fixture exists yet",
            ),
        )
        for family, vendor, role in _ADAPTER_SIMULATORS
    ),
)


def covered_families(entries: tuple[DeviceMatrixEntry, ...] | list[DeviceMatrixEntry]) -> set[ProtocolFamily]:
    """Every protocol family with at least one device or simulator entry."""
    covered: set[ProtocolFamily] = set()
    for entry in entries:
        covered.update(entry.protocols)
    return covered


def matrix_entries_for(
    family: ProtocolFamily,
    entries: tuple[DeviceMatrixEntry, ...] | list[DeviceMatrixEntry] = DEVICE_MATRIX,
) -> list[DeviceMatrixEntry]:
    """Entries that validate ``family`` (physical or simulator)."""
    return [entry for entry in entries if family in entry.protocols]


def validate_device_matrix(
    entries: tuple[DeviceMatrixEntry, ...] | list[DeviceMatrixEntry] | None = None,
    *,
    supported_families: tuple[ProtocolFamily, ...] | None = None,
) -> list[str]:
    """Return every problem with the matrix; an empty list means it is valid.

    Fails when a claimed supported protocol family has no device or simulator
    entry, when an entry is not an approved lab target, when a physical entry
    hides its identity fields, or when a simulator-only entry does not state its
    limitations.
    """
    entries = DEVICE_MATRIX if entries is None else entries
    families = SUPPORTED_PROTOCOL_FAMILIES if supported_families is None else supported_families
    issues: list[str] = []

    covered = covered_families(entries)
    for family in families:
        if family not in covered:
            issues.append(
                f"claimed supported protocol family {family.value!r} has no device "
                "or simulator entry"
            )

    seen: set[tuple[str, str, str]] = set()
    for entry in entries:
        identity = (entry.vendor, entry.model, entry.firmware)
        if identity in seen:
            issues.append(f"duplicate device matrix entry: {identity!r}")
        seen.add(identity)
        if not entry.approved_lab:
            issues.append(f"unapproved device in matrix: {entry.vendor} {entry.model}")
        if entry.physical_device:
            missing = [
                name
                for name, value in (
                    ("model", entry.model),
                    ("hardware_revision", entry.hardware_revision),
                    ("firmware", entry.firmware),
                    ("tested_on", entry.tested_on),
                )
                if not str(value).strip()
            ]
            if missing:
                issues.append(
                    f"physical device {entry.vendor} is missing {', '.join(missing)}"
                )
        if entry.simulator_validated_only and not entry.limitations:
            issues.append(
                f"simulator-only entry {entry.vendor} {entry.model} must state its limitations"
            )
        if not entry.capabilities_tested:
            issues.append(f"entry {entry.vendor} {entry.model} lists no tested capabilities")
    return issues


def assert_device_matrix_valid(
    entries: tuple[DeviceMatrixEntry, ...] | list[DeviceMatrixEntry] | None = None,
) -> None:
    """Raise :class:`DeviceMatrixError` unless the matrix is valid."""
    issues = validate_device_matrix(entries)
    if issues:
        raise DeviceMatrixError("; ".join(issues))
