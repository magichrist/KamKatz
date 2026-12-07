"""Xiongmai control provider.

Xiongmai devices speak DVRIP - a binary protocol - over TCP/34567; the older
HTTP web surface is undocumented and firmware specific.  No hardware control is
claimed: control groups are registered as ``UNKNOWN`` with the reason attached,
and every write is rejected explicitly.
"""

from __future__ import annotations

from ..capabilities import CapabilityCategory
from .base import ProviderMetadata, RestrictedDiagnostics
from .generic_read_only import GenericReadOnlyProvider, unknown_capability

__all__ = ["XiongmaiProvider"]


class XiongmaiProvider(GenericReadOnlyProvider):
    """Read-only Xiongmai surface; DVRIP control is not implemented."""

    METADATA = ProviderMetadata(
        provider_id="xiongmai-dvrip",
        vendor="Xiongmai",
        protocol="dvrip",
        protocol_version="DVRIP (binary, version dependent)",
        categories=(
            CapabilityCategory.PTZ,
            CapabilityCategory.IR_ILLUMINATOR,
            CapabilityCategory.DAY_NIGHT,
            CapabilityCategory.RECORDING_STORAGE,
        ),
        writable=False,
        notes=(
            "DVRIP is a binary protocol; no control client is implemented.",
            "The legacy HTTP surface is undocumented and not assumed.",
            "All control writes are rejected explicitly.",
        ),
    )

    def __init__(self, *, diagnostics: RestrictedDiagnostics | None = None) -> None:
        reason = "xiongmai-dvrip:binary-protocol-not-implemented"
        super().__init__(
            capabilities=tuple(
                unknown_capability(
                    capability_id,
                    name,
                    category,
                    provider=self.provider_id,
                    reason=reason,
                    protocol_version=self.METADATA.protocol_version,
                )
                for capability_id, name, category in (
                    ("ptz", "PTZ", CapabilityCategory.PTZ),
                    ("ir-illuminator", "IR illuminator", CapabilityCategory.IR_ILLUMINATOR),
                    ("day-night-mode", "Day/night mode", CapabilityCategory.DAY_NIGHT),
                    ("recording-status", "Recording status", CapabilityCategory.RECORDING_STORAGE),
                )
            ),
            diagnostics=diagnostics,
        )
