"""OEM ambiguity lab: shared pages, ambiguous banners and alias-only claims.

Uses the real vendor-profile registry.  Synthetic lab profiles are written to
``tmp_path`` by the OEM-variant simulator and loaded through the same
validation path as bundled profiles.

Rule under test: an alias is a lookup convenience, never an OEM confirmation,
and a fingerprint shared by several brands stays ambiguous.
"""

from __future__ import annotations

from kamkatz.fingerprint.vendor import VendorProfileRegistry, bundled_registry
from tests.protocol_simulators import oem_variants


def test_alias_lookup_is_a_convenience_only() -> None:
    registry = bundled_registry()
    profile = registry.get("ANRAN")
    assert profile is not None
    # ANRAN is claimed by two Xiongmai OEM profiles; lookup resolves to one of
    # them purely as a convenience, and it proves nothing about a device.
    assert profile.profile_id in {"xiongmai_sofia", "xiongmai_whitelabel"}
    assert profile.is_oem_platform

    hypotheses = registry.match_fingerprints(oem_variants.observations_alias_only())
    assert all(h.oem is None for h in hypotheses)
    assert not any(h.vendor_id == "xiongmai_whitelabel" for h in hypotheses)


def test_shared_page_stays_ambiguous(tmp_path) -> None:
    oem_variants.write_shared_page_scenario(tmp_path)
    registry = VendorProfileRegistry()
    registry.load_directory(tmp_path)

    hypotheses = registry.match_fingerprints(oem_variants.observations_shared_page())
    assert len(hypotheses) == 2
    first, second = hypotheses
    assert first.vendor_id != second.vendor_id
    assert first.score == second.score
    assert all(h.oem is None for h in hypotheses)


def test_shared_page_never_names_an_oem(tmp_path) -> None:
    oem_variants.write_shared_page_scenario(tmp_path)
    registry = VendorProfileRegistry()
    registry.load_directory(tmp_path)
    hypotheses = registry.match_fingerprints(oem_variants.observations_shared_page())
    assert all(h.oem is None for h in hypotheses)


def test_oem_identity_requires_an_oem_fingerprint(tmp_path) -> None:
    oem_variants.write_shared_page_scenario(tmp_path)
    registry = VendorProfileRegistry()
    registry.load_directory(tmp_path)

    hypotheses = registry.match_fingerprints(oem_variants.observations_oem_fingerprint())
    assert len(hypotheses) == 1
    assert hypotheses[0].vendor_id == "lab-oem"
    assert hypotheses[0].oem == "Lab OEM Platform"


def test_ambiguous_banner_never_picks_one_vendor() -> None:
    banners = oem_variants.ambiguous_banners()
    assert len(banners["App-webs/"]) > 1
    registry = bundled_registry()
    hypotheses = registry.match_fingerprints(oem_variants.observations_ambiguous_banner())
    assert all(h.oem is None for h in hypotheses)


def test_shared_page_contains_no_brand_name() -> None:
    page = oem_variants.shared_login_page().lower()
    for brand in ("hikvision", "dahua", "axis", "anran", "xiongmai"):
        assert brand not in page
