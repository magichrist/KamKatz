"""Structured policy decisions: outcomes, rules, fail-closed defaults and limits.

Code behavior only: no sockets, DNS or subprocesses.  These tests pin the
decision contract introduced for central policy enforcement.
"""

from __future__ import annotations

import dataclasses
from datetime import datetime, timedelta, timezone

import pytest

from kamkatz.scope import (
    CONFIRMATION_REQUIRED_CLASSES,
    ActionClass,
    Decision,
    PolicyOutcome,
    ScopePolicy,
    TimeWindow,
    parse_scope,
)


def _stamp(**offsets: float) -> str:
    return (datetime.now(timezone.utc) + timedelta(**offsets)).isoformat()


def scope_data(**overrides: object) -> dict[str, object]:
    data: dict[str, object] = {
        "schema_version": 1,
        "scope_id": "lab-01",
        "operator": "alice",
        "engagement": "Owned camera lab",
        "authorized": ["192.168.1.0/29"],
        "exclusions": [],
        "allowed_interfaces": ["en0"],
        "discovery_methods": ["passive", "tcp-connect"],
        "allowed_action_classes": [
            "passive",
            "safe-read-only",
            "authenticated-read-only",
            "intrusive-state-change",
            "external-network",
            "state-changing",
            "lab-replay",
        ],
        "allowed_ports": [80, 443, 554],
        "allowed_protocols": ["tcp", "http", "rtsp"],
        "credentials": [],
        "external_services": [],
        "expires_at": _stamp(days=30),
        "max_hosts": 64,
        "max_requests": 5,
        "rate_limit": 2.0,
        "concurrency": 2,
        "max_response_bytes": 262144,
        "max_duration_seconds": 120.0,
        "approvals": [
            {
                "approver": "bob",
                "decision": "approved",
                "approved_action_classes": ["state-changing", "lab-replay"],
            }
        ],
    }
    data.update(overrides)
    return data


def _policy(**overrides: object) -> ScopePolicy:
    return ScopePolicy(parse_scope(scope_data(**overrides)))


# --- structured allow / deny ------------------------------------------------


def test_allow_decision_is_fully_populated() -> None:
    decision = _policy().authorize("192.168.1.1", "safe-read-only", port=80)
    assert isinstance(decision, Decision)
    assert decision.allowed is True
    assert decision.outcome is PolicyOutcome.ALLOW
    assert decision.reason == "allowed"
    assert decision.rule == "allow"
    assert decision.target == "192.168.1.1"
    assert decision.action_class == "safe-read-only"
    assert decision.budget_remaining == 5
    assert decision.policy_version == "1"
    assert decision.requires_confirmation is False
    assert decision.requires_additional_approval is False


def test_deny_decision_names_the_matching_rule() -> None:
    decision = _policy().authorize("10.0.0.1", "safe-read-only", port=80)
    assert decision.allowed is False
    assert decision.outcome is PolicyOutcome.DENY
    assert decision.rule == "target.out_of_scope"
    assert decision.target == "10.0.0.1"
    assert "out of scope" in decision.reason


def test_decision_to_dict_is_json_ready() -> None:
    payload = _policy().authorize("192.168.1.1", "passive").to_dict()
    assert payload["outcome"] == "allow"
    assert payload["allowed"] is True
    assert payload["policy_version"] == "1"
    assert set(payload) == {
        "allowed",
        "outcome",
        "reason",
        "rule",
        "target",
        "action_class",
        "budget_remaining",
        "policy_version",
    }


# --- fail closed ------------------------------------------------------------


@pytest.mark.parametrize("bad_target", ["not a host!!", "http://user:pw@192.168.1.1/", ""])
def test_unknown_or_invalid_target_fails_closed(bad_target: str) -> None:
    decision = _policy().authorize(bad_target, "safe-read-only")
    assert decision.allowed is False
    assert decision.outcome is PolicyOutcome.DENY
    assert decision.rule in {"target.invalid", "target.out_of_scope"}


def test_unknown_action_class_fails_closed() -> None:
    decision = _policy().authorize("192.168.1.1", "no-such-class")
    assert decision.allowed is False
    assert decision.outcome is PolicyOutcome.DENY
    assert decision.rule == "action_class.unknown"
    assert "unknown action class" in decision.reason


def test_action_class_outside_scope_is_denied() -> None:
    decision = _policy(allowed_action_classes=["passive"]).authorize(
        "192.168.1.1", "safe-read-only"
    )
    assert decision.allowed is False
    assert decision.rule == "action_class.not_allowed"


def test_unparseable_target_never_raises() -> None:
    # An unhashable/odd target must produce a denial, not an exception.
    decision = _policy().authorize(123, "passive")  # type: ignore[arg-type]
    assert decision.allowed is False
    assert decision.outcome is PolicyOutcome.DENY


# --- approval / confirmation outcomes ---------------------------------------


def test_missing_approval_returns_require_additional_approval() -> None:
    policy = _policy(
        approvals=[{"approver": "bob", "approved_action_classes": ["safe-read-only"]}]
    )
    decision = policy.authorize("192.168.1.1", "state-changing", port=80)
    assert decision.allowed is False
    assert decision.outcome is PolicyOutcome.REQUIRE_ADDITIONAL_APPROVAL
    assert decision.requires_additional_approval is True
    assert decision.rule == "action_class.approval_required"


def test_confirmation_required_class_needs_confirmation() -> None:
    assert ActionClass.STATE_CHANGING in CONFIRMATION_REQUIRED_CLASSES
    decision = _policy().authorize("192.168.1.1", "state-changing", port=80)
    assert decision.allowed is False
    assert decision.outcome is PolicyOutcome.REQUIRE_CONFIRMATION
    assert decision.requires_confirmation is True

    confirmed = _policy().authorize(
        "192.168.1.1", "state-changing", port=80, confirmed=True
    )
    assert confirmed.allowed is True
    assert confirmed.outcome is PolicyOutcome.ALLOW


# --- budgets and time windows -----------------------------------------------


def test_budget_is_enforced_and_reported() -> None:
    policy = _policy(max_requests=2)
    assert policy.authorize("192.168.1.1", "safe-read-only", port=80).budget_remaining == 2
    assert policy.consume(2) is True
    decision = policy.authorize("192.168.1.1", "safe-read-only", port=80)
    assert decision.allowed is False
    assert decision.rule == "budget.exhausted"
    assert decision.budget_remaining == 0


def test_expired_time_window_is_enforced() -> None:
    scope = parse_scope(scope_data())
    expired = dataclasses.replace(
        scope,
        time_window=TimeWindow(not_after=datetime(2020, 1, 1, tzinfo=timezone.utc)),
    )
    decision = ScopePolicy(expired).authorize("192.168.1.1", "safe-read-only")
    assert decision.allowed is False
    assert decision.rule == "time_window.expired"
    assert "expired" in decision.reason


def test_not_yet_valid_time_window_is_enforced() -> None:
    scope = parse_scope(scope_data())
    future = dataclasses.replace(
        scope,
        time_window=TimeWindow(not_before=datetime(2999, 1, 1, tzinfo=timezone.utc)),
    )
    decision = ScopePolicy(future).authorize("192.168.1.1", "safe-read-only")
    assert decision.allowed is False
    assert decision.rule == "time_window.not_yet_valid"


# --- invariants -------------------------------------------------------------


def test_legacy_two_field_construction_still_works() -> None:
    decision = Decision(True, "allowed")
    assert decision.allowed is True
    assert decision.outcome is PolicyOutcome.ALLOW
    denied = Decision(False, "nope")
    assert denied.outcome is PolicyOutcome.DENY


def test_restrictive_outcome_can_never_claim_allowed() -> None:
    decision = Decision(True, "needs approval", PolicyOutcome.REQUIRE_ADDITIONAL_APPROVAL)
    assert decision.allowed is False
    assert decision.requires_additional_approval is True


def test_v3_action_class_taxonomy_is_complete() -> None:
    expected = {
        "passive-local",
        "discovery",
        "read-only-network",
        "authentication-test",
        "state-changing",
        "capture",
        "offline-analysis",
        "media-reconstruction",
        "lab-replay",
        "firmware-local",
        "emulation",
    }
    values = {member.value for member in ActionClass}
    assert expected <= values
    # Legacy vocabulary remains valid so existing scopes keep parsing.
    assert {"passive", "safe-read-only", "authenticated-read-only"} <= values
