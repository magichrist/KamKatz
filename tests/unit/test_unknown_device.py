"""Unit tests for the unknown-device safe research mode.

No sockets are opened and no brand guessing is performed.
"""

from __future__ import annotations

from kamkatz.recon.planner import Observation
from kamkatz.recon.unknown_device import (
    DeviceRole,
    UnknownDeviceResearcher,
)


def _obs(source: str, port: int = 80, **data: object) -> Observation:
    return Observation(
        id=f"obs:{source}:{port}",
        source=source,
        target=f"10.0.0.1:{port}",
        port=port,
        protocol="http",
        data=data,
    )


def test_research_preserves_raw_observations() -> None:
    researcher = UnknownDeviceResearcher()
    observations = [_obs("http", server="mystery-web/1.0", body="unknown device")]
    report = researcher.research({"host": "10.0.0.1", "id": "cam-x"}, observations)
    assert report.raw_observations == [{"server": "mystery-web/1.0", "body": "unknown device"}]
    assert report.asset_id == "cam-x"


def test_role_classification_is_not_a_brand() -> None:
    researcher = UnknownDeviceResearcher()
    # RTSP port suggests a camera role without naming any vendor.
    report = researcher.research(
        {"host": "10.0.0.2", "ports": [554, 80]}, [_obs("rtsp", port=554)]
    )
    assert report.role is DeviceRole.CAMERA
    assert "brand" not in report.role_reason.lower()
    assert report.role_reason


def test_unknown_is_a_valid_outcome() -> None:
    researcher = UnknownDeviceResearcher()
    report = researcher.research({"host": "10.0.0.3"}, [_obs("banner", port=9999)])
    assert report.role is DeviceRole.UNKNOWN
    assert report.unknown_confirmed is True
    assert report.confidence in ("low", "medium", "high")


def test_never_auto_selects_high_impact_tests() -> None:
    researcher = UnknownDeviceResearcher()
    report = researcher.research(
        {"host": "10.0.0.4", "ports": [80, 554]}, [_obs("http"), _obs("rtsp", port=554)]
    )
    workflow = researcher.expert_fixture_workflow(report)
    assert workflow["high_impact_auto_selected"] is False
    assert workflow["step"] == "create-expert-fixture"
    assert "kamkatz inspect" in workflow["command"]


def test_bounded_generic_protocol_detection() -> None:
    researcher = UnknownDeviceResearcher()
    observations = [_obs("http"), _obs("rtsp", port=554), _obs("vendor-api")]
    report = researcher.research({"host": "10.0.0.5"}, observations)
    families = {h.family.value for h in report.protocol_hypotheses}
    assert "http" in families
    assert "rtsp" in families
    # bounded: never more than a handful of families
    assert len(report.protocol_hypotheses) <= 6


def test_protocol_hypotheses_carry_evidence_and_uncertainty() -> None:
    researcher = UnknownDeviceResearcher()
    observations = [_obs("http"), _obs("http"), _obs("rtsp", port=554)]
    report = researcher.research({"host": "10.0.0.6"}, observations)
    http = next(h for h in report.protocol_hypotheses if h.family.value == "http")
    assert http.evidence  # observation IDs that support the hypothesis
    assert 0.0 <= http.uncertainty <= 1.0
    assert http.confidence in ("low", "medium", "high")
    # more supporting evidence lowers uncertainty
    rtsp = next(h for h in report.protocol_hypotheses if h.family.value == "rtsp")
    assert http.uncertainty <= rtsp.uncertainty


def test_diagnostic_bundle_is_generated_locally(tmp_path) -> None:
    researcher = UnknownDeviceResearcher(bundle_dir=tmp_path)
    observations = [_obs("http", server="x")]
    report = researcher.research({"host": "10.0.0.7"}, observations)
    assert report.diagnostic_bundle is not None
    assert report.diagnostic_bundle.bundle_id
    assert report.diagnostic_bundle.directory
    assert any(f["kind"] == "observations" for f in report.diagnostic_bundle.files)
    assert (tmp_path / report.diagnostic_bundle.bundle_id / "observations.json").is_file()


def test_recommendations_are_read_only() -> None:
    researcher = UnknownDeviceResearcher()
    report = researcher.research({"host": "10.0.0.8"}, [_obs("http")])
    joined = " ".join(report.recommended_next_steps)
    assert "exploit" not in joined.lower()
    assert "do not guess a brand" in joined
    assert "never escalate to intrusive tests solely" in joined
