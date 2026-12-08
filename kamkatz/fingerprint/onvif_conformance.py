"""ONVIF conformance credibility model.

There is a large difference between four claims that are routinely conflated:

* the device **implements some ONVIF-compatible behaviour** (for example it
  answered a WS-Discovery probe or a SOAP request);
* the device **passed a local protocol test** that we ran ourselves;
* the device is **listed as ONVIF conformant** for an exact model/firmware;
* we simply **do not know**.

Only the third is official conformance.  Answering WS-Discovery proves the
first at most, so this module refuses to promote behaviour to a conformance
claim.  Every state is stored with the source and the firmware/software
version it was observed against.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class ConformanceState(str, Enum):
    """How strongly a device's ONVIF conformance is actually established."""

    UNKNOWN = "unknown"
    COMPATIBLE_BEHAVIOR = "compatible-behavior-observed"
    LOCAL_TEST_PASSED = "local-protocol-test-passed"
    LISTED_CONFORMANT = "listed-conformant"

    @property
    def rank(self) -> int:
        return _STATE_RANK[self]


_STATE_RANK: dict[ConformanceState, int] = {
    ConformanceState.UNKNOWN: 0,
    ConformanceState.COMPATIBLE_BEHAVIOR: 1,
    ConformanceState.LOCAL_TEST_PASSED: 2,
    ConformanceState.LISTED_CONFORMANT: 3,
}


@dataclass(frozen=True, slots=True)
class ConformanceListing:
    """One entry from an ONVIF conformance product listing.

    ``firmware`` and ``source`` are mandatory: a listing without the exact
    firmware version it covers cannot be applied to a device honestly.
    """

    manufacturer: str
    model: str
    firmware: str
    source: str
    profiles: tuple[str, ...] = ()
    listed_at: str | None = None

    def __post_init__(self) -> None:
        if not self.manufacturer.strip() or not self.model.strip():
            raise ValueError("a conformance listing requires manufacturer and model")
        if not self.firmware.strip():
            raise ValueError("a conformance listing requires the firmware version it covers")
        if not self.source.strip():
            raise ValueError("a conformance listing requires a source reference")


@dataclass(slots=True)
class ONVIFConformance:
    """Conformance state for one device, with provenance."""

    state: ConformanceState = ConformanceState.UNKNOWN
    manufacturer: str = ""
    model: str = ""
    firmware: str = ""
    software_version: str = ""
    profiles: tuple[str, ...] = ()
    source: str = ""
    evidence: list[str] = field(default_factory=list)
    tested_at: str | None = None

    @property
    def is_officially_conformant(self) -> bool:
        """True only for a listing-backed claim, never for observed behaviour."""
        return self.state is ConformanceState.LISTED_CONFORMANT

    def _raise_to(self, state: ConformanceState, note: str, source: str = "") -> None:
        """Move to ``state`` only if it is stronger; record the evidence either way."""
        self.evidence.append(note)
        if state.rank > self.state.rank:
            self.state = state
        if source and not self.source:
            self.source = source

    def to_dict(self) -> dict[str, Any]:
        return {
            "state": self.state.value,
            "officially_conformant": self.is_officially_conformant,
            "manufacturer": self.manufacturer,
            "model": self.model,
            "firmware": self.firmware,
            "software_version": self.software_version,
            "profiles": list(self.profiles),
            "source": self.source,
            "evidence": list(self.evidence),
            "tested_at": self.tested_at,
        }


# --------------------------------------------------------------------------- constructors


def from_ws_discovery(
    responded: bool,
    *,
    xaddr: str = "",
    types: tuple[str, ...] = (),
) -> ONVIFConformance:
    """Conformance implied by a WS-Discovery response - at most behaviour.

    A responding device is *never* reported as conformant.
    """
    conformance = ONVIFConformance()
    if responded:
        detail = f"WS-Discovery ProbeMatch from {xaddr or 'device'}"
        if types:
            detail += f" types={','.join(types)}"
        conformance._raise_to(
            ConformanceState.COMPATIBLE_BEHAVIOR,
            detail + " (compatible behaviour only, not conformance)",
        )
        conformance.source = xaddr or "ws-discovery"
    else:
        conformance.evidence.append("no WS-Discovery response")
    return conformance


def from_local_test(
    passed: bool,
    *,
    model: str = "",
    firmware: str = "",
    detail: str = "",
    tested_at: str | None = None,
) -> ONVIFConformance:
    """Conformance implied by a local protocol test we ran ourselves."""
    conformance = ONVIFConformance(model=model, firmware=firmware, tested_at=tested_at)
    if passed:
        conformance._raise_to(
            ConformanceState.LOCAL_TEST_PASSED,
            detail or "local ONVIF protocol test passed (not an official conformance claim)",
            source="local-protocol-test",
        )
    else:
        conformance.evidence.append(detail or "local ONVIF protocol test failed")
    return conformance


def from_listing(
    listing: ConformanceListing,
    *,
    device_model: str,
    device_firmware: str,
    device_manufacturer: str = "",
) -> ONVIFConformance:
    """Conformance implied by an official listing, only on an exact match.

    Model and firmware must match exactly (case-insensitive).  A listing for a
    different firmware version says nothing about this device, so a mismatch
    returns ``unknown`` with the reason recorded.
    """
    conformance = ONVIFConformance(
        manufacturer=device_manufacturer,
        model=device_model,
        firmware=device_firmware,
    )
    model_ok = listing.model.strip().casefold() == device_model.strip().casefold()
    firmware_ok = listing.firmware.strip().casefold() == device_firmware.strip().casefold()
    manufacturer_ok = (
        not device_manufacturer
        or listing.manufacturer.strip().casefold() == device_manufacturer.strip().casefold()
    )
    if model_ok and firmware_ok and manufacturer_ok:
        conformance.profiles = listing.profiles
        conformance._raise_to(
            ConformanceState.LISTED_CONFORMANT,
            f"official listing matches model {listing.model} firmware {listing.firmware}",
            source=listing.source,
        )
    else:
        conformance.evidence.append(
            "listing does not match this device "
            f"(listing {listing.manufacturer}/{listing.model}/{listing.firmware}; "
            f"device {device_manufacturer}/{device_model}/{device_firmware})"
        )
    return conformance


def resolve(
    *,
    discovery_responded: bool = False,
    discovery_xaddr: str = "",
    local_test_passed: bool | None = None,
    listing: ConformanceListing | None = None,
    device_manufacturer: str = "",
    device_model: str = "",
    device_firmware: str = "",
    software_version: str = "",
    tested_at: str | None = None,
) -> ONVIFConformance:
    """Combine every available signal into one honest conformance record.

    Signals only ever raise the state; a WS-Discovery response can never
    produce ``listed-conformant``.
    """
    conformance = ONVIFConformance(
        manufacturer=device_manufacturer,
        model=device_model,
        firmware=device_firmware,
        software_version=software_version,
        tested_at=tested_at,
    )
    if discovery_responded:
        discovered = from_ws_discovery(True, xaddr=discovery_xaddr)
        conformance._raise_to(
            discovered.state,
            discovered.evidence[0] if discovered.evidence else "WS-Discovery responded",
            source=discovered.source,
        )
    if local_test_passed is not None:
        tested = from_local_test(
            local_test_passed,
            model=device_model,
            firmware=device_firmware,
            tested_at=tested_at,
        )
        conformance._raise_to(
            tested.state,
            tested.evidence[0] if tested.evidence else "local test",
            source=tested.source,
        )
    if listing is not None:
        listed = from_listing(
            listing,
            device_model=device_model,
            device_firmware=device_firmware,
            device_manufacturer=device_manufacturer,
        )
        conformance.evidence.extend(listed.evidence)
        if listed.state.rank > conformance.state.rank:
            conformance.state = listed.state
            conformance.profiles = listed.profiles
            conformance.source = listed.source
    return conformance
