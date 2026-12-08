"""CCTV topology: asset roles, relationship graph and recorder/VMS inventory.

Public API:

* :class:`~.roles.AssetRoleClassifier` - CCTV role per asset, including thermal,
  storage and the explicit ``unknown-camera-class`` outcome.
* :class:`~.graph.TopologyGraph` - evidence/confidence/timestamp-backed
  relationships stored in :class:`~kamkatz.recon.service_graph.ServiceGraph`.
* :class:`~.products.ProductProfileRegistry` - exact product/version profiles;
  unvalidated products are refused explicitly.
* :class:`~.inspector.RecorderInspector` - read-only recorder inspection and
  policy-gated state changes.

Importing this package has no side effects and performs no I/O.
"""

from __future__ import annotations

from .errors import (
    PolicyRequiredError,
    ReadOnlyViolationError,
    ScopeDeniedError,
    TopologyError,
    UnsupportedProductError,
)
from .graph import TopologyGraph
from .inspector import RecorderInspector
from .inventory import (
    AuthPosture,
    CameraFlow,
    Channel,
    ExposedService,
    ExternalDestination,
    ManagementEndpoint,
    ProductInfo,
    RecorderInventory,
    StateChangeResult,
    StorageConfig,
    TlsPosture,
    UpdateLifecycle,
    utc_now,
)
from .products import (
    KNOWN_PRODUCTS,
    KnownProduct,
    ProductKind,
    ProductProfile,
    ProductProfileRegistry,
)
from .provider import RecorderProvider, StaticRecorderProvider, build_static_provider
from .roles import AssetRole, AssetRoleClassifier, RoleClassification

__all__ = [
    "KNOWN_PRODUCTS",
    "AssetRole",
    "AssetRoleClassifier",
    "AuthPosture",
    "CameraFlow",
    "Channel",
    "ExposedService",
    "ExternalDestination",
    "KnownProduct",
    "ManagementEndpoint",
    "PolicyRequiredError",
    "ProductInfo",
    "ProductKind",
    "ProductProfile",
    "ProductProfileRegistry",
    "ReadOnlyViolationError",
    "RecorderInspector",
    "RecorderInventory",
    "RecorderProvider",
    "RoleClassification",
    "ScopeDeniedError",
    "StateChangeResult",
    "StaticRecorderProvider",
    "StorageConfig",
    "TlsPosture",
    "TopologyError",
    "TopologyGraph",
    "UnsupportedProductError",
    "UpdateLifecycle",
    "build_static_provider",
    "utc_now",
]
