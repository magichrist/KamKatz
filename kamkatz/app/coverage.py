"""Measured coverage matrix across vendor profiles, simulators and fixtures.

One row answers: was a vendor profile created, which protocol simulator can
exercise it, is there a device fixture, what models/firmware were actually
measured, when was it last verified and what remains unverified?

Rows without measurements keep empty model/firmware lists and an explicit
``unmeasured``/``simulated`` status.  The matrix never claims complete
coverage, and the physical-device lab is reported as blocked rather than
faked.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from kamkatz.fingerprint.vendor import VendorProfile, bundled_registry
from kamkatz.firmware.coverage import generate_coverage_report

__all__ = [
    "PHYSICAL_LAB",
    "PROTOCOL_SIMULATORS",
    "STATUS_MEASURED",
    "STATUS_SIMULATED",
    "STATUS_UNMEASURED",
    "CoverageMatrix",
    "build_coverage_matrix",
    "coverage_summary",
    "render_coverage_matrix",
]

STATUS_MEASURED = "measured"
STATUS_SIMULATED = "simulated"
STATUS_UNMEASURED = "unmeasured"

#: The physical-device lab is not available.  This is data, not a pretend pass.
PHYSICAL_LAB: dict[str, str] = {
    "status": "blocked",
    "reason": "requires operator-owned cameras and an isolated lab",
}

#: Protocol candidate -> simulator module that can exercise it.
PROTOCOL_SIMULATORS: dict[str, str] = {
    "onvif": "onvif_sim",
    "rtsp": "rtsp_sim",
    "dvrip": "dvrip_sim",
    "isapi": "isapi_sim",
    "hikvision_sdk": "isapi_sim",
    "dahua": "dahua_sim",
    "cgi": "dahua_sim",
    "http": "http_edge_cases",
    "https": "http_edge_cases",
}

#: Column width cap in the rendered table.
_CELL_CAP = 34


@dataclass(frozen=True, slots=True)
class CoverageMatrix:
    """Coverage evidence for one vendor.

    Empty ``tested_models``/``tested_firmware`` mean "not measured", never
    "complete".
    """

    vendor_id: str
    profile_created: bool
    protocol_fixture: str | None = None
    device_fixture: str | None = None
    tested_models: tuple[str, ...] = ()
    tested_firmware: tuple[str, ...] = ()
    known_limitations: tuple[str, ...] = ()
    last_verified: str | None = None
    status: str = STATUS_UNMEASURED

    def to_dict(self) -> dict[str, Any]:
        """JSON-friendly view (tuples become lists)."""
        return {
            "vendor_id": self.vendor_id,
            "profile_created": self.profile_created,
            "protocol_fixture": self.protocol_fixture,
            "device_fixture": self.device_fixture,
            "tested_models": list(self.tested_models),
            "tested_firmware": list(self.tested_firmware),
            "known_limitations": list(self.known_limitations),
            "last_verified": self.last_verified,
            "status": self.status,
        }


def _fixture_root() -> Path:
    """``tests/fixtures/lab`` when running from a source checkout."""
    return Path(__file__).resolve().parents[2] / "tests" / "fixtures" / "lab"


def _device_fixture(vendor_id: str) -> str | None:
    path = _fixture_root() / "firmware" / vendor_id
    return vendor_id if path.is_dir() else None


def _profiles_by_id(registry: Any) -> dict[str, VendorProfile]:
    if registry is None:
        registry = bundled_registry()
    if hasattr(registry, "all_profiles"):
        return {profile.profile_id: profile for profile in registry.all_profiles()}
    if isinstance(registry, Mapping):
        profiles: dict[str, VendorProfile] = {}
        for value in registry.values():
            if isinstance(value, VendorProfile):
                profiles[value.profile_id] = value
            elif getattr(value, "profile_id", None):
                profiles[str(value.profile_id)] = value
        return profiles
    profiles_attr = getattr(registry, "profiles", None)
    if profiles_attr is not None:
        return _profiles_by_id(profiles_attr)
    if isinstance(registry, Iterable) and not isinstance(registry, (str, bytes)):
        return {
            profile.profile_id: profile
            for profile in registry
            if getattr(profile, "profile_id", None)
        }
    return {}


def _protocol_fixture(profile: VendorProfile | None) -> str | None:
    if profile is None:
        return None
    candidates: Iterable[str] = tuple(profile.protocol_candidates) + tuple(profile.vendor_adapters)
    simulators = sorted({PROTOCOL_SIMULATORS[name] for name in candidates if name in PROTOCOL_SIMULATORS})
    return ",".join(simulators) or None


def _status(
    tested_models: tuple[str, ...],
    tested_firmware: tuple[str, ...],
    protocol_fixture: str | None,
    device_fixture: str | None,
) -> str:
    if tested_models or tested_firmware:
        return STATUS_MEASURED
    if protocol_fixture or device_fixture:
        return STATUS_SIMULATED
    return STATUS_UNMEASURED


def build_coverage_matrix(registry: Any = None) -> list[CoverageMatrix]:
    """Aggregate vendor profiles, simulators and fixtures into sorted rows.

    ``registry`` accepts the same shapes as
    :func:`kamkatz.firmware.coverage.generate_coverage_report`.
    """
    profiles = _profiles_by_id(registry)
    rows: list[CoverageMatrix] = []
    for report in generate_coverage_report(registry):
        protocol_fixture = _protocol_fixture(profiles.get(report.profile_id))
        device_fixture = _device_fixture(report.profile_id)
        rows.append(
            CoverageMatrix(
                vendor_id=report.profile_id,
                profile_created=True,
                protocol_fixture=protocol_fixture,
                device_fixture=device_fixture,
                tested_models=tuple(report.tested_models),
                tested_firmware=tuple(report.tested_firmware),
                known_limitations=tuple(report.known_limitations),
                last_verified=report.last_verified,
                status=_status(
                    tuple(report.tested_models),
                    tuple(report.tested_firmware),
                    protocol_fixture,
                    device_fixture,
                ),
            )
        )
    return sorted(rows, key=lambda row: row.vendor_id)


def _cell(value: Any) -> str:
    text = str(value) if value not in (None, "") else "-"
    return text if len(text) <= _CELL_CAP else text[: _CELL_CAP - 3] + "..."


def render_coverage_matrix(rows: Iterable[CoverageMatrix]) -> str:
    """Render rows as a plain aligned text table."""
    headers = (
        "vendor",
        "profile",
        "protocol fixture",
        "device fixture",
        "models",
        "firmware",
        "last verified",
        "status",
    )
    body = [
        (
            row.vendor_id,
            "yes" if row.profile_created else "-",
            row.protocol_fixture,
            row.device_fixture,
            ", ".join(row.tested_models),
            ", ".join(row.tested_firmware),
            row.last_verified,
            row.status,
        )
        for row in rows
    ]
    if not body:
        return "no vendor profiles"
    widths = [
        max(len(headers[index]), *(len(_cell(line[index])) for line in body))
        for index in range(len(headers))
    ]

    def line(values: tuple[Any, ...]) -> str:
        return "  ".join(_cell(value).ljust(widths[index]) for index, value in enumerate(values))

    output = [line(headers), "  ".join("-" * width for width in widths)]
    output.extend(line(values) for values in body)
    return "\n".join(output)


def coverage_summary(rows: Iterable[CoverageMatrix]) -> dict[str, Any]:
    """Count rows by status without ever implying complete coverage."""
    rows = list(rows)
    by_status = {STATUS_MEASURED: 0, STATUS_SIMULATED: 0, STATUS_UNMEASURED: 0}
    for row in rows:
        by_status[row.status] = by_status.get(row.status, 0) + 1
    return {
        "total": len(rows),
        "measured": by_status[STATUS_MEASURED],
        "simulated": by_status[STATUS_SIMULATED],
        "unmeasured": by_status[STATUS_UNMEASURED],
        "with_protocol_fixture": sum(1 for row in rows if row.protocol_fixture),
        "with_device_fixture": sum(1 for row in rows if row.device_fixture),
        "physical_lab": dict(PHYSICAL_LAB),
        "coverage_claim": (
            "partial: counts describe measured combinations only; "
            "they never imply complete coverage"
        ),
    }
