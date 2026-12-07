"""Unit tests for kamkatz.storage.suppression.

Code behavior only: no documentation files are read and no network is used.
"""

from __future__ import annotations

import json
import os
import stat
from pathlib import Path
from types import SimpleNamespace

import pytest

from kamkatz.core.models import Finding
from kamkatz.storage.suppression import (
    Suppression,
    SuppressionError,
    SuppressionRegistry,
    annotate_finding,
    apply_suppressions,
    finding_key_for,
)

NOW = 1_700_000_000.0


def _suppression(**overrides) -> Suppression:
    data = {
        "finding_key": "10.0.0.1/80/CVE-2021-36260/check-cve",
        "reason": "device is isolated behind a maintenance VPN",
        "operator": "alice",
        "created_at": NOW,
        "expires_at": NOW + 86_400,
        "accepted_risk": True,
        "scope_id": "scope-1",
    }
    data.update(overrides)
    return Suppression(**data)


def _finding(**overrides) -> dict:
    data = {
        "host": "10.0.0.1",
        "port": 80,
        "cve": ["CVE-2021-36260"],
        "source": "check-cve",
        "title": "Command injection",
        "severity": "critical",
    }
    data.update(overrides)
    return data


# ------------------------------------------------------------------ keys
def test_finding_key_from_mapping_object_and_string() -> None:
    expected = "10.0.0.1/80/CVE-2021-36260/check-cve"
    assert finding_key_for(_finding()) == expected
    finding = Finding(
        host="10.0.0.1", port=80, cve=["CVE-2021-36260"], source="check-cve", title="x"
    )
    assert finding_key_for(finding) == expected
    assert finding_key_for(expected) == expected


def test_finding_key_normalizes_host_source_and_cves() -> None:
    key = finding_key_for(
        {"host": "CAM.Local ", "port": None, "cve": ["cve-2", "cve-1"], "source": "Check"}
    )
    assert key == "cam.local/-/CVE-1,CVE-2/check"


def test_finding_key_handles_missing_fields() -> None:
    assert finding_key_for({}) == "-/-/-/-"


# ------------------------------------------------------------------ registry
def test_add_validates_reason_operator_and_key() -> None:
    registry = SuppressionRegistry(path=None)
    with pytest.raises(SuppressionError, match="finding_key"):
        registry.add(_suppression(finding_key=""))
    with pytest.raises(SuppressionError, match="reason"):
        registry.add(_suppression(reason=" "))
    with pytest.raises(SuppressionError, match="operator"):
        registry.add(_suppression(operator=""))
    registry.add(_suppression())
    with pytest.raises(SuppressionError, match="already exists"):
        registry.add(_suppression())


def test_active_excludes_expired() -> None:
    registry = SuppressionRegistry(path=None)
    active = _suppression(finding_key="a/1/-/x", expires_at=NOW + 10)
    expired = _suppression(finding_key="b/2/-/y", expires_at=NOW - 10)
    permanent = _suppression(finding_key="c/3/-/z", expires_at=None)
    for item in (active, expired, permanent):
        registry.add(item)
    assert [item.finding_key for item in registry.active(NOW)] == ["a/1/-/x", "c/3/-/z"]
    assert [item.finding_key for item in registry.expired(NOW)] == ["b/2/-/y"]


def test_is_suppressed_only_matches_active_entries() -> None:
    registry = SuppressionRegistry(path=None)
    suppression = _suppression(expires_at=NOW + 10)
    registry.add(suppression)
    assert registry.is_suppressed(_finding(), NOW) is suppression
    assert registry.is_suppressed(_finding(), NOW + 100) is None
    assert registry.is_suppressed(_finding(port=443), NOW) is None
    assert registry.is_suppressed("unknown/-/-/-", NOW) is None


def test_is_suppressed_prefers_the_most_recent_decision() -> None:
    registry = SuppressionRegistry(path=None)
    older = _suppression(created_at=NOW - 100, expires_at=None)
    newer = _suppression(created_at=NOW, expires_at=None, reason="re-reviewed")
    registry.add(older)
    registry.add(newer)
    assert registry.is_suppressed(_finding(), NOW) is newer


def test_remove_and_clear() -> None:
    registry = SuppressionRegistry(path=None)
    suppression = registry.add(_suppression())
    assert registry.remove("sup-missing") is False
    assert registry.remove(suppression.suppression_id) is True
    assert registry.all() == []
    registry.add(_suppression())
    registry.clear()
    assert len(registry) == 0


# ------------------------------------------------------------------ report marking
def test_apply_suppressions_marks_without_deleting() -> None:
    registry = SuppressionRegistry(path=None)
    registry.add(_suppression(expires_at=NOW + 10))
    document = {"devices": [{"host": "10.0.0.1", "findings": [_finding()]}]}
    annotated = apply_suppressions(document, registry, now=NOW)
    findings = annotated["devices"][0]["findings"]
    assert len(findings) == 1
    assert findings[0]["status"] == "accepted-risk"
    assert findings[0]["accepted_risk"] is True
    assert findings[0]["suppression"]["id"].startswith("sup-")
    assert findings[0]["suppression"]["reason"].startswith("device is isolated")
    # the input document is never mutated
    assert "status" not in document["devices"][0]["findings"][0]


def test_apply_suppressions_ignores_expired_entries() -> None:
    registry = SuppressionRegistry(path=None)
    registry.add(_suppression(expires_at=NOW - 1))
    document = {"devices": [{"host": "10.0.0.1", "findings": [_finding()]}]}
    annotated = apply_suppressions(document, registry, now=NOW)
    assert "status" not in annotated["devices"][0]["findings"][0]


def test_false_positive_suppression_is_labelled_suppressed() -> None:
    registry = SuppressionRegistry(path=None)
    registry.add(_suppression(accepted_risk=False, expires_at=None))
    document = {"findings": [_finding()]}
    annotated = apply_suppressions(document, registry, now=NOW)
    finding = annotated["findings"][0]
    assert finding["status"] == "suppressed"
    assert finding["accepted_risk"] is False


def test_annotate_finding_object_uses_extra_and_tags() -> None:
    finding = Finding(host="10.0.0.1", title="x")
    suppression = _suppression()
    annotate_finding(finding, suppression)
    assert finding.extra["accepted_risk"] is True
    assert finding.extra["suppression"]["operator"] == "alice"
    assert "accepted-risk" in finding.tags


def test_suppression_iso_fields_and_expiry() -> None:
    suppression = _suppression(created_at=0.0, expires_at=0.0)
    assert suppression.created_at_iso.startswith("1970-01-01")
    assert suppression.is_expired(now=1.0) is True
    assert _suppression(expires_at=None).is_expired(now=NOW * 2) is False


# ------------------------------------------------------------------ persistence
def test_registry_round_trip_and_permissions(tmp_path: Path) -> None:
    path = tmp_path / "private" / "suppressions.json"
    registry = SuppressionRegistry(path)
    registry.add(_suppression())
    registry.add(_suppression(finding_key="10.0.0.2/443/-/tls", expires_at=None))

    reloaded = SuppressionRegistry(path)
    assert len(reloaded) == 2
    assert reloaded.is_suppressed(_finding(), NOW) is not None
    document = json.loads(path.read_text(encoding="utf-8"))
    assert document["schema_version"] == 2
    assert document["kind"] == "suppression_registry"
    if os.name == "posix":
        assert stat.S_IMODE(path.stat().st_mode) == 0o600


def test_v1_registry_is_upgraded_on_load(tmp_path: Path) -> None:
    path = tmp_path / "suppressions.json"
    path.write_text(
        json.dumps(
            {
                "schema_version": 1,
                "suppressions": [
                    {
                        "suppression_id": "sup-legacy",
                        "finding_key": "10.0.0.1/80/-/x",
                        "reason": "legacy",
                        "operator": "bob",
                        "created_at": NOW,
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    registry = SuppressionRegistry(path)
    loaded = registry.all()[0]
    assert loaded.scope_id == ""
    assert loaded.accepted_risk is True
    assert loaded.expires_at is None


def test_unsupported_registry_version_is_rejected(tmp_path: Path) -> None:
    path = tmp_path / "suppressions.json"
    path.write_text(json.dumps({"schema_version": 99, "suppressions": []}), encoding="utf-8")
    with pytest.raises(ValueError, match="unsupported"):
        SuppressionRegistry(path)


def test_corrupt_registry_is_rejected(tmp_path: Path) -> None:
    path = tmp_path / "suppressions.json"
    path.write_text("{not json", encoding="utf-8")
    with pytest.raises(ValueError, match="invalid JSON"):
        SuppressionRegistry(path)


def test_suppression_from_dict_ignores_unknown_fields() -> None:
    suppression = Suppression.from_dict(
        {"finding_key": "a/1/-/x", "reason": "r", "operator": "o", "schema_version": 2}
    )
    assert suppression.finding_key == "a/1/-/x"
    assert suppression.suppression_id.startswith("sup-")


def test_simple_namespace_finding_is_supported() -> None:
    finding = SimpleNamespace(host="10.0.0.1", port=80, cve=["CVE-1"], source="s")
    assert finding_key_for(finding) == "10.0.0.1/80/CVE-1/s"
