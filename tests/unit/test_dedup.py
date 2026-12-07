"""Unit tests for cross-source finding de-duplication."""

from __future__ import annotations

from kamkatz.checks.dedup import dedup_key, deduplicate_findings
from kamkatz.core.models import Confidence, Finding, Severity


def _finding(**overrides: object) -> Finding:
    data: dict = {
        "host": "10.0.0.5",
        "port": 80,
        "title": "issue",
        "severity": Severity.MEDIUM,
        "confidence": Confidence.LIKELY,
        "source": "check-a",
        "evidence": "evidence",
    }
    data.update(overrides)
    return Finding(**data)


def test_same_cve_is_merged_across_sources() -> None:
    check = _finding(source="hikvision-auth-bypass", cve=["CVE-2017-7921"],
                     confidence=Confidence.CONFIRMED, severity=Severity.CRITICAL,
                     evidence="unauthenticated user database read")
    template = _finding(source="template", cve=["cve-2017-7921"],
                        confidence=Confidence.LIKELY, severity=Severity.HIGH,
                        extra={"template_id": "CVE-2017-7921"})
    out = deduplicate_findings([check, template])
    assert len(out) == 1
    assert out[0].source == "hikvision-auth-bypass"
    assert out[0].extra["corroborated_by"] == ["CVE-2017-7921"]


def test_same_source_is_merged_without_a_cve() -> None:
    a = _finding(source="posture_auth", title="one", evidence="short")
    b = _finding(source="posture_auth", title="two", evidence="a much longer evidence string")
    out = deduplicate_findings([a, b])
    assert len(out) == 1
    assert out[0].evidence == "a much longer evidence string"


def test_confirmed_wins_over_more_severe_unconfirmed() -> None:
    unconfirmed = _finding(confidence=Confidence.POSSIBLE, severity=Severity.CRITICAL, cve=["CVE-1"])
    confirmed = _finding(confidence=Confidence.CONFIRMED, severity=Severity.LOW, cve=["CVE-1"],
                         evidence="proven", source="other")
    out = deduplicate_findings([unconfirmed, confirmed])
    assert len(out) == 1
    assert out[0].confidence is Confidence.CONFIRMED
    assert out[0].extra["corroborated_by"] == ["check-a"]


def test_higher_severity_wins_when_confidence_is_equal() -> None:
    low = _finding(severity=Severity.LOW, cve=["CVE-2"], evidence="x" * 50)
    high = _finding(severity=Severity.HIGH, cve=["CVE-2"], evidence="short")
    out = deduplicate_findings([low, high])
    assert out[0].severity is Severity.HIGH


def test_richer_evidence_wins_when_everything_else_is_equal() -> None:
    thin = _finding(evidence="thin")
    rich = _finding(evidence="rich " * 20)
    out = deduplicate_findings([thin, rich])
    assert out[0].evidence == "rich " * 20


def test_template_without_cve_passes_through() -> None:
    template = _finding(source="template", cve=[])
    out = deduplicate_findings([template])
    assert out == [template]


def test_different_hosts_or_ports_do_not_merge() -> None:
    a = _finding(host="10.0.0.5", cve=["CVE-3"])
    b = _finding(host="10.0.0.6", cve=["CVE-3"])
    c = _finding(port=8080, cve=["CVE-3"])
    out = deduplicate_findings([a, b, c])
    assert len(out) == 3


def test_corroboration_is_transitive() -> None:
    first = _finding(source="check-a", cve=["CVE-4"], confidence=Confidence.CONFIRMED)
    second = _finding(source="check-b", cve=["CVE-4"], confidence=Confidence.LIKELY)
    third = _finding(source="check-c", cve=["CVE-4"], confidence=Confidence.POSSIBLE)
    out = deduplicate_findings([first, second, third])
    assert len(out) == 1
    assert out[0].extra["corroborated_by"] == ["check-b", "check-c"]


def test_references_tags_and_second_match_location_are_preserved() -> None:
    a = _finding(cve=["CVE-5"], references=["https://a"], tags=["t1"], matched_at="/a")
    b = _finding(cve=["CVE-5"], references=["https://b"], tags=["t2"], matched_at="/b")
    out = deduplicate_findings([a, b])
    assert out[0].references == ["https://a", "https://b"]
    assert {"t1", "t2"} <= set(out[0].tags)
    assert out[0].extra["also_matched_at"] == "/b"


def test_inputs_are_not_mutated() -> None:
    a = _finding(cve=["CVE-6"], extra={})
    b = _finding(cve=["CVE-6"], source="other")
    original_extra = dict(a.extra)
    deduplicate_findings([a, b])
    assert a.extra == original_extra
    assert "corroborated_by" not in a.extra


def test_output_is_sorted_by_severity_then_confirmed() -> None:
    low = _finding(title="low", severity=Severity.LOW, source="check-low")
    high_possible = _finding(title="high-possible", severity=Severity.HIGH,
                            confidence=Confidence.POSSIBLE, source="check-hp")
    high_confirmed = _finding(title="high-confirmed", severity=Severity.HIGH,
                              confidence=Confidence.CONFIRMED, source="check-hc")
    out = deduplicate_findings([low, high_possible, high_confirmed])
    assert [f.title for f in out] == ["high-confirmed", "high-possible", "low"]


def test_dedup_key_normalizes_cve_case_and_order() -> None:
    a = _finding(cve=["cve-2017-7921", "CVE-2021-1"])
    b = _finding(cve=["CVE-2021-1", "CVE-2017-7921"])
    assert dedup_key(a) == dedup_key(b)


def test_dedup_key_is_none_for_template_without_cve() -> None:
    assert dedup_key(_finding(source="template")) is None
