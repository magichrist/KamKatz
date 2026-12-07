"""Vendor protocol adapters.

Phase 6a owns the shared contract framework (``base.py``) and the Hikvision,
Dahua and Xiongmai adapters; the Phase 6b adapters (Uniview, TVT, Tiandy,
Hanwha SUNAPI, Axis VAPIX, Reolink, Vivotek, i-PRO) build on
:mod:`kamkatz.recon.adapters.registry`.
"""

from .registry import (
    Endpoint,
    FingerprintEvidence,
    FingerprintMarker,
    HttpVendorAdapter,
    adapter_for_protocol,
    adapters_for_vendor,
    all_adapters,
    register_adapter,
)

__all__ = [
    "Endpoint",
    "FingerprintEvidence",
    "FingerprintMarker",
    "HttpVendorAdapter",
    "adapter_for_protocol",
    "adapters_for_vendor",
    "all_adapters",
    "register_adapter",
]
