"""What each capture vantage point can and cannot see.

No amount of promiscuous mode turns a switched host port into a mirror: the
single most important message this module repeats is that **promiscuous mode
is not a SPAN port**, and host-local capture is never "all camera traffic".
Advice is plain data so it can be stored in manifests and reports verbatim.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from .models import CaptureSourceType

__all__ = ["PROMISCUOUS_MODE_NOTE", "VisibilityAdvice", "advise"]

#: The single most important visibility fact, reused verbatim in manifests and
#: reports.  Promiscuous mode makes a NIC accept frames it would otherwise
#: discard; it cannot make a switch deliver frames the switch never sends to
#: that port.
PROMISCUOUS_MODE_NOTE = (
    "Promiscuous mode is not a SPAN port: on a switched network a host NIC only "
    "receives its own unicast, broadcast and multicast traffic (plus flooded "
    "unknown-unicast). Capturing on the host is not the same as capturing all "
    "camera traffic."
)


@dataclass(frozen=True, slots=True)
class VisibilityAdvice:
    """Operator-facing statement of what a vantage point observes."""

    source_type: CaptureSourceType
    sees: tuple[str, ...]
    does_not_see: tuple[str, ...]
    note: str
    requires_mirror_or_tap: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "source_type": self.source_type.value,
            "sees": list(self.sees),
            "does_not_see": list(self.does_not_see),
            "note": self.note,
            "requires_mirror_or_tap": self.requires_mirror_or_tap,
        }


_ADVICE: dict[CaptureSourceType, VisibilityAdvice] = {
    CaptureSourceType.INTERFACE: VisibilityAdvice(
        source_type=CaptureSourceType.INTERFACE,
        sees=(
            "traffic addressed to this host NIC (unicast, broadcast, multicast)",
            "other hosts' traffic only on a shared hub segment or when the switch port is mirrored",
        ),
        does_not_see=(
            "unicast traffic between other cameras, NVRs and clients on a switched network",
            "other VLANs or ports that are not mirrored to this host",
            "payload contents of encrypted streams (TLS, SRTP) even when packets are visible",
        ),
        note=(
            f"{PROMISCUOUS_MODE_NOTE} Use a SPAN/mirror port or a network TAP to observe "
            "camera-to-NVR traffic that does not involve this host."
        ),
        requires_mirror_or_tap=True,
    ),
    CaptureSourceType.SPAN: VisibilityAdvice(
        source_type=CaptureSourceType.SPAN,
        sees=(
            "traffic configured on the mirrored source ports/VLANs",
            "one or both directions, depending on how the mirror is configured",
        ),
        does_not_see=(
            "traffic from ports or VLANs that are not mirrored",
            "packets the switch drops before mirroring (oversubscription, errors)",
            "links outside the mirrored segment",
        ),
        note=(
            "A SPAN port sees what the switch is configured to copy - verify the mirror "
            "covers every camera/NVR direction you care about, and expect drops under load."
        ),
        requires_mirror_or_tap=False,
    ),
    CaptureSourceType.TAP: VisibilityAdvice(
        source_type=CaptureSourceType.TAP,
        sees=(
            "every frame crossing the tapped link, in both directions",
            "the complete conversation between the devices on that cable",
        ),
        does_not_see=(
            "traffic on other links or VLANs that bypass the tap",
            "plaintext inside encrypted sessions",
        ),
        note=(
            "A TAP is the most faithful vantage point for one link; it still cannot "
            "see traffic that never crosses that cable."
        ),
        requires_mirror_or_tap=False,
    ),
    CaptureSourceType.LAB_BRIDGE: VisibilityAdvice(
        source_type=CaptureSourceType.LAB_BRIDGE,
        sees=(
            "all frames on the bridge/virtual switch segment",
            "broadcast, multicast and every unicast between bridged ports",
        ),
        does_not_see=(
            "traffic outside the lab bridge, including production VLANs",
            "frames filtered by bridge rules",
        ),
        note=(
            "A lab bridge is a controlled vantage point: everything on it is visible, "
            "which is exactly why it must stay isolated from production networks."
        ),
        requires_mirror_or_tap=False,
    ),
    CaptureSourceType.IMPORT: VisibilityAdvice(
        source_type=CaptureSourceType.IMPORT,
        sees=(
            "exactly the packets stored in the file",
            "whatever metadata the original capture recorded (timestamps may be unreliable)",
        ),
        does_not_see=(
            "packets that were never captured (drops, filter misses, wrong vantage point)",
            "traffic outside the original capture's scope",
        ),
        note=(
            "An imported file is a frozen vantage point: analysis cannot recover what the "
            "original capture did not record."
        ),
        requires_mirror_or_tap=False,
    ),
}


def advise(source_type: CaptureSourceType | str) -> VisibilityAdvice:
    """Return the visibility advice for one capture source type."""
    try:
        normalized = CaptureSourceType(source_type)
    except ValueError as exc:
        raise ValueError(f"unknown capture source type: {source_type!r}") from exc
    return _ADVICE[normalized]
