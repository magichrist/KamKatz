"""Deterministic OEM / white-label ambiguity fixtures.

Provides the evidence shapes that must stay ambiguous: a login page shared by
many brands, banners that map to several manufacturers, and alias-only
scenarios where a lookup alias must never confirm an OEM identity.

Profile documents are plain YAML strings written by the tests into a temp
directory and loaded through the real
:class:`kamkatz.fingerprint.vendor.VendorProfileRegistry`.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml

#: marker embedded in the shared OEM login page
SHARED_PAGE_MARKER = "OEM-COMMON-LOGIN-2024"

#: same page served by several unrelated retail brands
SHARED_LOGIN_PAGE = (
    "<html><head><title>Device Login</title></head><body>"
    "<form action='/login' method='post'>"
    "<input name='username'/>"
    "<input name='password' type='password'/>"
    f"<!-- {SHARED_PAGE_MARKER} -->"
    "</form></body></html>"
)

#: banners that do not identify one vendor
AMBIGUOUS_BANNERS: dict[str, tuple[str, ...]] = {
    "App-webs/": ("Hikvision", "HiLook", "EZVIZ", "rebadged OEM"),
    "webs": ("Dahua", "Amcrest", "Lorex", "rebadged OEM"),
    "Boa/0.94.14rc21": ("generic embedded stack",),
    "GoAhead-Webs": ("generic embedded stack",),
}


def shared_login_page() -> str:
    return SHARED_LOGIN_PAGE


def ambiguous_banners() -> dict[str, tuple[str, ...]]:
    return dict(AMBIGUOUS_BANNERS)


def white_label_alias_scenario() -> dict[str, Any]:
    """Alias lookup succeeds, but carries no OEM claim."""
    return {
        "alias": "ANRAN",
        "profile_id": "xiongmai_whitelabel",
        "oem_claim": None,
        "relationship_hint": "Xiongmai",
        "caveat": "alias lookup is a convenience; it is never an OEM confirmation",
    }


# --------------------------------------------------------------------------- observations
def observations_shared_page() -> list[dict[str, str]]:
    """Observations that match nothing but the shared page fingerprint."""
    return [{"observation_type": "http_body", "value": SHARED_PAGE_MARKER}]


def observations_alias_only(alias: str = "ANRAN") -> list[dict[str, str]]:
    """An observation containing only a brand alias as text."""
    return [{"observation_type": "http_title", "value": alias}]


def observations_oem_fingerprint() -> list[dict[str, str]]:
    """An observation that only a real OEM-platform fingerprint matches."""
    return [{"observation_type": "http_server", "value": "Sofia/1.0"}]


def observations_ambiguous_banner(banner: str = "App-webs/") -> list[dict[str, str]]:
    return [{"observation_type": "http_server", "value": banner}]


# --------------------------------------------------------------------------- profile docs
def profile_document(
    profile_id: str,
    canonical: str,
    *,
    kind: str = "manufacturer",
    aliases: tuple[str, ...] = (),
    fingerprints: list[dict[str, Any]] | None = None,
    protocols: tuple[str, ...] = ("http",),
) -> str:
    """A valid vendor profile YAML document with the given fingerprints."""
    document: dict[str, Any] = {
        "schema_version": 1,
        "profile_id": profile_id,
        "kind": kind,
        "names": {"canonical": canonical, "aliases": list(aliases)},
        "relationships": {
            "parent_or_related_brands": [],
            "possible_oem_relationships": [],
            "caveats": ["synthetic lab profile; not a real vendor claim"],
        },
        "products": {"device_roles": ["camera"], "model_patterns": []},
        "protocols": {"supported_candidates": list(protocols), "vendor_adapters": []},
        "fingerprints": list(fingerprints or []),
        "firmware": {"patterns": []},
        "soc_hints": [],
        "checks": [],
        "fixtures": [],
        "status": "research",
        "coverage": {
            "tested_models": [],
            "tested_firmware": [],
            "known_limitations": ["synthetic lab profile"],
            "last_verified": None,
            "precision": None,
            "recall": None,
        },
    }
    return yaml.safe_dump(document, sort_keys=False)


def _fingerprint(
    observation_type: str, pattern: str, *, weight: float = 0.8, confidence: str = "medium"
) -> dict[str, Any]:
    return {
        "observation_type": observation_type,
        "pattern": pattern,
        "weight": weight,
        "confidence": confidence,
        "source": "tests/protocol_simulators/oem_variants.py",
        "last_verified": None,
    }


def write_shared_page_scenario(directory: str | Path) -> dict[str, Path]:
    """Write brand-A, brand-B and OEM-platform profiles sharing evidence.

    ``brand_a`` and ``brand_b`` both match the shared login page; only
    ``oem_platform`` declares an OEM fingerprint.
    """
    root = Path(directory)
    root.mkdir(parents=True, exist_ok=True)
    documents = {
        "brand_a": profile_document(
            "lab-brand-a",
            "Lab Brand A",
            aliases=("A-One",),
            fingerprints=[_fingerprint("http_body", SHARED_PAGE_MARKER)],
        ),
        "brand_b": profile_document(
            "lab-brand-b",
            "Lab Brand B",
            aliases=("B-One",),
            fingerprints=[_fingerprint("http_body", SHARED_PAGE_MARKER)],
        ),
        "oem_platform": profile_document(
            "lab-oem",
            "Lab OEM Platform",
            kind="oem_platform",
            fingerprints=[_fingerprint("http_server", "Sofia/1.0", weight=0.9)],
        ),
    }
    paths: dict[str, Path] = {}
    for name, text in documents.items():
        path = root / f"{name}.yaml"
        path.write_text(text, encoding="utf-8")
        paths[name] = path
    return paths
