"""Tiandy control provider.

Tiandy's SDK/API families differ between product generations and no HTTP
control surface is publicly documented.  No hardware control is claimed:
control groups are registered as ``UNKNOWN`` with the reason attached, and
every write is rejected explicitly.
"""

from __future__ import annotations

from ..capabilities import CapabilityCategory
from .base import ProviderMetadata, RestrictedDiagnostics
from .generic_read_only import GenericReadOnlyProvider, unknown_capability

__all__ = ["TiandyProvider"]


class TiandyProvider(GenericReadOnlyProvider):
    """Read-only Tiandy surface; SDK control is not implemented."""

    METADATA = ProviderMetadata(
        provider_id="tiandy-sdk",
        vendor="Tiandy",
        protocol="tiandy-sdk",
        protocol_version="SDK (generation dependent)",
        categories=(
            CapabilityCategory.PTZ,
            CapabilityCategory.IR_ILLUMINATOR,
            CapabilityCategory.DAY_NIGHT,
        ),
        writable=False,
        notes=(
            "Tiandy HTTP control paths are not publicly documented.",
            "SDK/API generations differ per product family; none is assumed.",
            "All control writes are rejected explicitly.",
        ),
    )

    def __init__(self, *, diagnostics: RestrictedDiagnostics | None = None) -> None:
        reason = "tiandy-sdk:no-documented-control-endpoint"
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
                )
            ),
            diagnostics=diagnostics,
        )
