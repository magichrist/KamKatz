"""Versioned product profiles for recorders, VMS and video infrastructure.

The v3 plan is explicit (07 section 7): *do not claim support for a VMS until a
versioned test profile exists*.  A :class:`ProductProfile` therefore records an
**exact** product and version together with the validation record that proves
it was tested.  Profiles without ``validated=True`` are known but unsupported,
and :meth:`ProductProfileRegistry.require` refuses them explicitly instead of
silently degrading.

:data:`KNOWN_PRODUCTS` is only a recognition catalogue - it says a product
family exists, never that KamKatz supports it.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Any, Iterable

from .errors import UnsupportedProductError

__all__ = [
    "KNOWN_PRODUCTS",
    "KnownProduct",
    "ProductKind",
    "ProductProfile",
    "ProductProfileRegistry",
]

#: Version strings that are not exact and therefore cannot back a support claim.
_NON_EXACT_VERSIONS = frozenset({"", "*", "any", "latest", "unknown", "n/a", "none"})


class ProductKind(str, Enum):
    """Which part of a CCTV system a product is."""

    NVR = "nvr"
    DVR = "dvr"
    VMS = "vms"
    STORAGE_APPLIANCE = "storage-appliance"
    VIDEO_GATEWAY = "video-gateway"


@dataclass(frozen=True, slots=True)
class KnownProduct:
    """A product family the inventory can recognize (not a support claim)."""

    vendor: str
    product: str
    kind: ProductKind
    family: str = ""
    management_hint: str = ""

    def __post_init__(self) -> None:
        for name, value in (("vendor", self.vendor), ("product", self.product)):
            if not isinstance(value, str) or not value.strip():
                raise ValueError(f"{name} must be a non-empty string")

    @property
    def key(self) -> str:
        return f"{self.vendor.casefold()}/{self.product.casefold()}"

    def to_dict(self) -> dict[str, Any]:
        return {
            "vendor": self.vendor,
            "product": self.product,
            "kind": self.kind.value,
            "family": self.family,
            "management_hint": self.management_hint,
        }


#: Recognition catalogue from plan 07 section 7 (and the recorder families in
#: section 7's first bullet).  Presence here means "known family", never
#: "supported".
KNOWN_PRODUCTS: tuple[KnownProduct, ...] = (
    KnownProduct("Hikvision", "NVR/DVR recorder family", ProductKind.NVR, "Hikvision", "ISAPI/HTTP"),
    KnownProduct("Dahua", "NVR/DVR recorder family", ProductKind.NVR, "Dahua", "HTTP/CGI"),
    KnownProduct("Uniview", "NVR recorder family", ProductKind.NVR, "Uniview", "HTTP"),
    KnownProduct("TVT", "NVR/DVR recorder family", ProductKind.NVR, "TVT", "HTTP"),
    KnownProduct("Tiandy", "NVR/DVR recorder family", ProductKind.NVR, "Tiandy", "HTTP"),
    KnownProduct("Axis", "Camera Station", ProductKind.VMS, "Axis", "HTTPS"),
    KnownProduct("Milestone", "XProtect", ProductKind.VMS, "Milestone", "HTTPS"),
    KnownProduct("Genetec", "Security Center", ProductKind.VMS, "Genetec", "HTTPS"),
    KnownProduct("Network Optix", "Nx Witness", ProductKind.VMS, "Nx", "HTTPS"),
    KnownProduct("Exacq", "ExacqVision", ProductKind.VMS, "Exacq", "HTTPS"),
    KnownProduct("Blue Iris", "Blue Iris", ProductKind.VMS, "Blue Iris", "HTTP/HTTPS"),
    KnownProduct("Frigate", "Frigate", ProductKind.VMS, "Frigate", "HTTP"),
)


@dataclass(frozen=True, slots=True)
class ProductProfile:
    """An exact product/version profile backing (or withholding) support.

    ``validated`` may only be true when ``validation_record`` names the test
    fixture or lab record that exercised this exact version.  A wildcard or
    missing version is rejected at construction time.
    """

    product_id: str
    vendor: str
    product: str
    version: str
    kind: ProductKind
    validated: bool = False
    validation_record: str = ""
    supported_features: frozenset[str] = frozenset()
    management_endpoints: tuple[str, ...] = ()
    notes: str = ""

    def __post_init__(self) -> None:
        for name, value in (
            ("product_id", self.product_id),
            ("vendor", self.vendor),
            ("product", self.product),
        ):
            if not isinstance(value, str) or not value.strip():
                raise ValueError(f"{name} must be a non-empty string")
        if not isinstance(self.version, str) or self.version.strip().casefold() in _NON_EXACT_VERSIONS:
            raise ValueError(
                "version must be an exact product version; wildcards and "
                f"placeholders are rejected (got {self.version!r})"
            )
        if "*" in self.version or any(
            token.strip().casefold() in {"x", "*"}
            for token in self.version.replace("-", ".").split(".")
        ):
            raise ValueError(f"version must be exact, got wildcard {self.version!r}")
        if not isinstance(self.kind, ProductKind):
            object.__setattr__(self, "kind", ProductKind(self.kind))
        if not isinstance(self.validated, bool):
            raise ValueError("validated must be a boolean")
        if self.validated and not self.validation_record.strip():
            raise ValueError(
                "a validated profile must reference a validation record "
                "(test/lab evidence) for this exact product and version"
            )
        object.__setattr__(
            self, "supported_features", frozenset(str(f) for f in self.supported_features)
        )
        object.__setattr__(
            self, "management_endpoints", tuple(str(e) for e in self.management_endpoints)
        )

    def supports(self, feature: str) -> bool:
        """Feature support requires a validated profile."""
        return self.validated and feature in self.supported_features

    def require_validated(self) -> ProductProfile:
        """Return self when validated, otherwise raise explicitly."""
        if not self.validated:
            raise UnsupportedProductError(
                f"unsupported product {self.product!r} version {self.version!r}: "
                "no validated versioned test profile exists"
            )
        return self

    def to_dict(self) -> dict[str, Any]:
        return {
            "product_id": self.product_id,
            "vendor": self.vendor,
            "product": self.product,
            "version": self.version,
            "kind": self.kind.value,
            "validated": self.validated,
            "validation_record": self.validation_record,
            "supported_features": sorted(self.supported_features),
            "management_endpoints": list(self.management_endpoints),
            "notes": self.notes,
        }


class ProductProfileRegistry:
    """Exact product/version lookup over registered profiles.

    Lookups never fall back to a "close enough" version.  An unknown product or
    version is unsupported; a known but unvalidated profile raises
    :class:`UnsupportedProductError` from :meth:`require`.
    """

    def __init__(self, profiles: Iterable[ProductProfile] = ()) -> None:
        self._profiles: dict[tuple[str, str], ProductProfile] = {}
        for profile in profiles:
            self.register(profile)

    @staticmethod
    def _key(product: str, version: str) -> tuple[str, str]:
        return (str(product).strip().casefold(), str(version).strip().casefold())

    def register(self, profile: ProductProfile) -> ProductProfile:
        if not isinstance(profile, ProductProfile):
            raise TypeError("profile must be a ProductProfile")
        key = self._key(profile.product, profile.version)
        if key in self._profiles:
            raise ValueError(
                f"duplicate product profile for {profile.product!r} {profile.version!r}"
            )
        self._profiles[key] = profile
        return profile

    def find(self, product: str, version: str) -> ProductProfile | None:
        return self._profiles.get(self._key(product, version))

    def require(self, product: str, version: str) -> ProductProfile:
        """Return a validated profile or raise :class:`UnsupportedProductError`."""
        profile = self.find(product, version)
        if profile is None:
            raise UnsupportedProductError(
                f"unsupported product {product!r} version {version!r}: "
                "no versioned test profile exists"
            )
        return profile.require_validated()

    def validated(self) -> tuple[ProductProfile, ...]:
        return tuple(p for p in self._profiles.values() if p.validated)

    def all(self) -> tuple[ProductProfile, ...]:
        return tuple(self._profiles.values())

    def __len__(self) -> int:
        return len(self._profiles)
