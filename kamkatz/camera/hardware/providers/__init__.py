"""Normalized hardware-control providers.

Every provider implements the same async contract from :mod:`.base`; ONVIF and
vendor providers differ only in how they talk to the device, never in what they
report to the operation layer.
"""

from __future__ import annotations

from .base import (
    BaseControlProvider,
    CameraControlProvider,
    ControlSpec,
    HttpVendorProvider,
    ProviderMetadata,
    RawExchange,
    RestrictedDiagnostics,
    VendorHttpTransport,
)
from .dahua import DahuaProvider
from .generic_read_only import GenericReadOnlyProvider, unknown_capability
from .hikvision import HikvisionProvider
from .onvif_deviceio import ONVIFDeviceIOProvider
from .onvif_imaging import ONVIFImagingProvider
from .onvif_ptz import ONVIFPTZProvider
from .tiandy import TiandyProvider
from .uniview import UniviewProvider
from .xiongmai import XiongmaiProvider

__all__ = [
    "BaseControlProvider",
    "CameraControlProvider",
    "ControlSpec",
    "DahuaProvider",
    "GenericReadOnlyProvider",
    "HikvisionProvider",
    "HttpVendorProvider",
    "ONVIFDeviceIOProvider",
    "ONVIFImagingProvider",
    "ONVIFPTZProvider",
    "ProviderMetadata",
    "RawExchange",
    "RestrictedDiagnostics",
    "TiandyProvider",
    "UniviewProvider",
    "VendorHttpTransport",
    "XiongmaiProvider",
    "unknown_capability",
]
