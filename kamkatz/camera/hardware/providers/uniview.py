"""Uniview / UNV control provider.

Uniview's NetDEVSDK is a private SDK protocol and the LAPI HTTP surface is only
partially documented.  KAMKATZ therefore claims no hardware control for
Uniview devices: known control groups are registered as ``UNKNOWN`` with the
reason attached, and every write is rejected explicitly.  This is deliberate -
a device family being recognized is not evidence that its controls work.
"""

from __future__ import annotations

from ..capabilities import CapabilityCategory
from .base import ProviderMetadata, RestrictedDiagnostics
from .generic_read_only import GenericReadOnlyProvider, unknown_capability

__all__ = ["UniviewProvider"]


class UniviewProvider(GenericReadOnlyProvider):
    """Read-only Uniview surface; hardware control is not claimed."""

    METADATA = ProviderMetadata(
        provider_id="uniview-lapi",
        vendor="Uniview",
        protocol="lapi",
        protocol_version="LAPI 1.0 (firmware dependent)",
        categories=(
            CapabilityCategory.PTZ,
            CapabilityCategory.IR_ILLUMINATOR,
            CapabilityCategory.DAY_NIGHT,
            CapabilityCategory.RECORDING_STORAGE,
        ),
        writable=False,
        notes=(
            "NetDEVSDK wire protocol is private; LAPI control paths are not publicly documented.",
            "Only the documented LAPI device-info surface is touched by recon.",
            "All control writes are rejected explicitly.",
        ),
    )

    def __init__(self, *, diagnostics: RestrictedDiagnostics | None = None) -> None:
        reason = "uniview-lapi:no-documented-control-endpoint"
        super().__init__(
            capabilities=(
                unknown_capability(
                    "ptz",
                    "PTZ",
                    CapabilityCategory.PTZ,
                    provider=self.provider_id,
                    reason=reason,
                    protocol_version=self.METADATA.protocol_version,
                ),
                unknown_capability(
                    "ir-illuminator",
                    "IR illuminator",
                    CapabilityCategory.IR_ILLUMINATOR,
                    provider=self.provider_id,
                    reason=reason,
                    protocol_version=self.METADATA.protocol_version,
                ),
                unknown_capability(
                    "day-night-mode",
                    "Day/night mode",
                    CapabilityCategory.DAY_NIGHT,
                    provider=self.provider_id,
                    reason=reason,
                    protocol_version=self.METADATA.protocol_version,
                ),
                unknown_capability(
                    "recording-status",
                    "Recording status",
                    CapabilityCategory.RECORDING_STORAGE,
                    provider=self.provider_id,
                    reason=reason,
                    protocol_version=self.METADATA.protocol_version,
                ),
            ),
            diagnostics=diagnostics,
        )
