"""Code-only tests for versioned product profiles."""

from __future__ import annotations

import pytest

from kamkatz.camera.topology.errors import UnsupportedProductError
from kamkatz.camera.topology.products import (
    KNOWN_PRODUCTS,
    ProductKind,
    ProductProfile,
    ProductProfileRegistry,
)


def _profile(
    *,
    product: str = "Test VMS",
    version: str = "1.2.3",
    validated: bool = True,
    validation_record: str = "tests/unit/test_camera_topology_products.py",
) -> ProductProfile:
    return ProductProfile(
        product_id=f"{product}-{version}",
        vendor="Test",
        product=product,
        version=version,
        kind=ProductKind.VMS,
        validated=validated,
        validation_record=validation_record if validated else "",
        supported_features=frozenset({"inventory", "channels"}),
    )


def test_exact_version_is_required() -> None:
    with pytest.raises(ValueError, match="exact"):
        _profile(version="*")
    with pytest.raises(ValueError, match="exact"):
        _profile(version="latest")
    with pytest.raises(ValueError, match="exact"):
        _profile(version="1.2.x")


def test_validated_profile_requires_a_validation_record() -> None:
    with pytest.raises(ValueError, match="validation record"):
        ProductProfile(
            product_id="p",
            vendor="Test",
            product="Test VMS",
            version="1.0.0",
            kind=ProductKind.VMS,
            validated=True,
        )


def test_unknown_product_is_unsupported() -> None:
    registry = ProductProfileRegistry()
    with pytest.raises(UnsupportedProductError, match="no versioned test profile"):
        registry.require("Milestone XProtect", "2023 R3")


def test_unvalidated_product_is_marked_unsupported() -> None:
    registry = ProductProfileRegistry([_profile(validated=False)])
    with pytest.raises(UnsupportedProductError, match="no validated versioned test profile"):
        registry.require("Test VMS", "1.2.3")


def test_validated_profile_is_returned() -> None:
    registry = ProductProfileRegistry([_profile()])
    profile = registry.require("Test VMS", "1.2.3")
    assert profile.validated
    assert profile.supports("channels")
    assert not profile.supports("firmware-update")
    assert registry.validated() == (profile,)


def test_versions_do_not_fuzzy_match() -> None:
    registry = ProductProfileRegistry([_profile(version="1.2.3")])
    assert registry.find("Test VMS", "1.2.3") is not None
    assert registry.find("Test VMS", "1.2.4") is None
    with pytest.raises(UnsupportedProductError):
        registry.require("Test VMS", "1.2")


def test_duplicate_profiles_are_rejected() -> None:
    registry = ProductProfileRegistry([_profile()])
    with pytest.raises(ValueError, match="duplicate"):
        registry.register(_profile())


def test_known_product_catalogue_is_recognition_not_support() -> None:
    names = {entry.product for entry in KNOWN_PRODUCTS}
    assert "NVR/DVR recorder family" in names
    assert "XProtect" in names
    assert "Frigate" in names
    # Recognition never implies a validated profile.
    registry = ProductProfileRegistry()
    assert all(registry.find(entry.product, "1.0.0") is None for entry in KNOWN_PRODUCTS)
