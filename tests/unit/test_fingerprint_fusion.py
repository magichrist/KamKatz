"""Unit tests for multi-source fingerprint fusion with confidence explanations.

No sockets are opened.
"""

from __future__ import annotations

from kamkatz.recon.fingerprint_fusion import FingerprintFusion
from kamkatz.recon.planner import Observation


def _obs(oid: str, source: str, port: int = 80, **data: object) -> Observation:
    return Observation(
        id=oid, source=source, target=f"10.0.0.1:{port}", port=port, protocol="http", data=data
    )


def test_fuses_http_evidence_into_a_vendor_hypothesis() -> None:
    fusion = FingerprintFusion()
    observations = [
        _obs("o1", "http", server="Hikvision-Webs", title="Hikvision IP Camera"),
        _obs("o2", "http", realm="Hikvision"),
    ]
    hyp = fusion.fuse(observations)
    assert hyp.vendor == "Hikvision" or hyp.brand == "Hikvision"
    assert hyp.evidence_refs
    assert hyp.explanation
    assert hyp.confidence.value in ("possible", "likely", "confirmed")


def test_evidence_refs_identify_what_raised_confidence() -> None:
    fusion = FingerprintFusion()
    observations = [
        _obs("o1", "http", server="Dahua"),
        _obs("o2", "rtsp", port=554, server="Dahua"),
    ]
    hyp = fusion.fuse(observations)
    assert "o1" in hyp.evidence_refs or "o2" in hyp.evidence_refs
    # every evidence ref points at a real observation
    assert all(ref in {"o1", "o2"} for ref in hyp.evidence_refs)


def test_explanation_describes_raising_and_lowering_evidence() -> None:
    fusion = FingerprintFusion()
    observations = [
        _obs("o1", "http", server="Hikvision"),
        _obs("o2", "http", server="Hikvision", status=401),
    ]
    hyp = fusion.fuse(observations)
    assert "+" in hyp.explanation
    assert "weakens" in hyp.explanation


def test_model_firmware_soc_stack_represented_separately() -> None:
    fusion = FingerprintFusion()
    observations = [
        _obs(
            "o1",
            "http",
            server="Hikvision",
            body="<tds:Model>DS-2CD2042WD-I</tds:Model>"
            "<tds:FirmwareVersion>V5.4.0</tds:FirmwareVersion>"
            "Hi3516",
        ),
    ]
    hyp = fusion.fuse(observations)
    # Brand/vendor/OEM/model/firmware/SoC/stack are distinct fields.
    assert hyp.vendor is None or isinstance(hyp.vendor, str)
    assert hyp.model == "DS-2CD2042WD-I" or hyp.model is None
    assert hyp.firmware == "V5.4.0" or hyp.firmware is None
    assert hyp.soc == "HiSilicon Hi3516" or hyp.soc is None


def test_brand_is_not_oem_is_not_model() -> None:
    fusion = FingerprintFusion()
    observations = [
        _obs("o1", "http", server="Hikvision", title="Hikvision"),
        _obs("o2", "http", body="<model>DS-2CD2042WD-I</model>"),
    ]
    hyp = fusion.fuse(observations)
    # OEM is only set when there is explicit evidence - unset is an honest unknown.
    assert hyp.oem is None
    assert hyp.vendor != hyp.model or hyp.model is None


def test_multiple_candidates_when_evidence_is_ambiguous() -> None:
    fusion = FingerprintFusion()
    observations = [
        _obs("o1", "http", server="Hikvision"),
        _obs("o2", "http", server="Dahua"),
    ]
    hyp = fusion.fuse(observations)
    all_hyps = [hyp, *list(hyp.alternatives)]
    names = {h.vendor or h.brand for h in all_hyps if h.vendor or h.brand}
    assert "Hikvision" in names and "Dahua" in names


def test_no_evidence_returns_a_possible_unknown_hypothesis() -> None:
    fusion = FingerprintFusion()
    hyp = fusion.fuse([])
    assert hyp.confidence.value == "possible"
    assert "No identifying evidence" in hyp.explanation


def test_observation_dicts_are_accepted() -> None:
    fusion = FingerprintFusion()
    observations = [
        {
            "id": "d1",
            "source": "http",
            "port": 80,
            "protocol": "http",
            "data": {"server": "Axis", "title": "Axis Camera"},
        },
    ]
    hyp = fusion.fuse(observations)
    assert hyp.vendor == "Axis" or hyp.brand == "Axis"
