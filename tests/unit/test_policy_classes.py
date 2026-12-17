"""Tests for the network policy class presets and the central request validator.

No sockets are opened, no DNS is queried and no subprocesses are started.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from kamkatz.network import (
    NetworkPolicy,
    PolicyClasses,
    validate_request,
)
from kamkatz.scope import ActionClass, ScopePolicy, parse_scope


def _scope(**overrides: object):
    data = {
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
        ],
        "allowed_ports": [80, 443, 8080],
        "allowed_protocols": ["tcp", "http", "https"],
        "credentials": [{"name": "cam-01", "source": "env"}],
        "external_services": [],
        "expires_at": (datetime.now(timezone.utc) + timedelta(days=1)).isoformat(),
        "max_hosts": 64,
        "max_requests": 50,
        "rate_limit": 1000.0,
        "concurrency": 8,
        "max_response_bytes": 4096,
        "max_duration_seconds": 120.0,
        "approvals": [
            {"approver": "bob", "decision": "approved", "approved_action_classes": ["intrusive-state-change"]}
        ],
    }
    data.update(overrides)
    return parse_scope(data)


def _policy(**kwargs: object) -> NetworkPolicy:
    kwargs.setdefault("rate", 1_000_000.0)
    return NetworkPolicy(ScopePolicy(_scope()), **kwargs)  # type: ignore[arg-type]


# --- policy class presets -----------------------------------------------------


def test_policy_class_names_are_complete() -> None:
    assert PolicyClasses.names() == (
        "PASSIVE",
        "SAFE_READ_ONLY",
        "AUTHENTICATED_READ_ONLY",
        "INTRUSIVE_STATE_CHANGE",
        "EXTERNAL_NETWORK",
    )


def test_passive_permits_only_passive() -> None:
    assert PolicyClasses.allowed("PASSIVE") == frozenset({ActionClass.PASSIVE})


def test_safe_read_only_permits_read_only_without_credentials() -> None:
    allowed = PolicyClasses.allowed("SAFE_READ_ONLY")
    assert ActionClass.PASSIVE in allowed
    assert ActionClass.SAFE_READ_ONLY in allowed
    assert ActionClass.AUTHENTICATED_READ_ONLY not in allowed
    assert ActionClass.INTRUSIVE_STATE_CHANGE not in allowed
    assert ActionClass.EXTERNAL_NETWORK not in allowed


def test_authenticated_read_only_permits_operator_credentials() -> None:
    allowed = PolicyClasses.allowed("AUTHENTICATED_READ_ONLY")
    assert ActionClass.PASSIVE in allowed
    assert ActionClass.SAFE_READ_ONLY in allowed
    assert ActionClass.AUTHENTICATED_READ_ONLY in allowed
    assert ActionClass.INTRUSIVE_STATE_CHANGE not in allowed


def test_intrusive_and_external_permit_every_class() -> None:
    for name in ("INTRUSIVE_STATE_CHANGE", "EXTERNAL_NETWORK"):
        assert PolicyClasses.allowed(name) == frozenset(ActionClass)


def test_unknown_policy_class_is_rejected() -> None:
    assert PolicyClasses.allowed("no-such-class") is None
    assert PolicyClasses.preset("no-such-class") is None


def test_preset_descriptions_are_present() -> None:
    for name in PolicyClasses.names():
        preset = PolicyClasses.preset(name)
        assert preset is not None
        assert isinstance(preset.description, str) and preset.description


# --- validate_request ----------------------------------------------------------


def test_validate_request_allows_safe_read_only_in_scope() -> None:
    ok, reason = validate_request(
        "SAFE_READ_ONLY",
        "192.168.1.1",
        80,
        protocol="http",
        action_class=ActionClass.SAFE_READ_ONLY,
        policy=_policy(),
    )
    assert ok is True
    assert reason == "allowed"


def test_validate_request_blocks_action_outside_policy_class() -> None:
    ok, reason = validate_request(
        "SAFE_READ_ONLY",
        "192.168.1.1",
        80,
        protocol="http",
        action_class=ActionClass.INTRUSIVE_STATE_CHANGE,
        policy=_policy(),
    )
    assert ok is False
    assert "not permitted by policy class" in reason


def test_validate_request_blocks_passive_when_scope_forbids_it() -> None:
    scope = _scope(allowed_action_classes=["safe-read-only"])
    ok, _reason = validate_request(
        "PASSIVE",
        "192.168.1.1",
        80,
        protocol="http",
        action_class=ActionClass.PASSIVE,
        policy=NetworkPolicy(ScopePolicy(scope)),
    )
    assert ok is False


def test_validate_request_blocks_out_of_scope_host() -> None:
    ok, reason = validate_request(
        "SAFE_READ_ONLY",
        "10.0.0.1",
        80,
        protocol="http",
        action_class=ActionClass.SAFE_READ_ONLY,
        policy=_policy(),
    )
    assert ok is False
    assert "out of scope" in reason


def test_validate_request_denies_without_a_policy() -> None:
    ok, reason = validate_request(
        "SAFE_READ_ONLY",
        "192.168.1.1",
        80,
        protocol="http",
        action_class=ActionClass.SAFE_READ_ONLY,
    )
    assert ok is False
    assert "no scope policy" in reason


def test_validate_request_rejects_unknown_policy_class() -> None:
    ok, reason = validate_request(
        "not-a-class",
        "192.168.1.1",
        80,
        protocol="http",
        action_class=ActionClass.SAFE_READ_ONLY,
        policy=_policy(),
    )
    assert ok is False
    assert "unknown policy class" in reason


def test_validate_request_rejects_unknown_action_class() -> None:
    ok, reason = validate_request(
        "SAFE_READ_ONLY",
        "192.168.1.1",
        80,
        protocol="http",
        action_class="no-such-action",
        policy=_policy(),
    )
    assert ok is False
    assert "unknown action class" in reason


def test_validate_request_normalizes_string_action_class() -> None:
    ok, reason = validate_request(
        "SAFE_READ_ONLY",
        "192.168.1.1",
        80,
        protocol="http",
        action_class="safe-read-only",
        policy=_policy(),
    )
    assert ok is True
    assert reason == "allowed"
