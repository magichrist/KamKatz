"""Unit tests for the standalone scope/safety package.

These exercise code behavior only: no documentation files are read, no sockets
are opened and no subprocesses are started.
"""

from __future__ import annotations

from dataclasses import fields
from datetime import datetime, timedelta, timezone

import pytest
import yaml
from rich.console import Console

from kamkatz.cli import build_parser, cmd_scan
from kamkatz.core.models import ScanResult
from kamkatz.scope import (
    ActionClass,
    CredentialRef,
    Decision,
    ScopeError,
    ScopeExpiredError,
    ScopePolicy,
    ScopeValidationError,
    expand_targets,
    is_excluded,
    load_scope,
    parse_scope,
    save_scope,
)


def _stamp(**offsets: float) -> str:
    return (datetime.now(timezone.utc) + timedelta(**offsets)).isoformat()


def scope_data(**overrides: object) -> dict[str, object]:
    """A complete, valid scope document that tests can selectively override."""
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
        ],
        "allowed_ports": [80, 443, 554],
        "allowed_protocols": ["tcp", "http", "rtsp"],
        "credentials": [{"name": "cam-01", "source": "env"}],
        "external_services": ["https://nvd.nist.gov/"],
        "expires_at": _stamp(days=30),
        "max_hosts": 64,
        "max_requests": 5,
        "rate_limit": 2.0,
        "concurrency": 2,
        "max_response_bytes": 262144,
        "max_duration_seconds": 120.0,
        "approvals": [{"approver": "bob", "decision": "approved"}],
    }
    data.update(overrides)
    return data


# --- parsing and validation -------------------------------------------------


def test_valid_scope_parses_typed_model() -> None:
    scope = parse_scope(scope_data())
    assert scope.schema_version == 1
    assert scope.scope_id == "lab-01"
    assert scope.operator == "alice"
    assert scope.engagement == "Owned camera lab"
    assert ActionClass.SAFE_READ_ONLY in scope.allowed_action_classes
    assert scope.allowed_ports == frozenset({80, 443, 554})
    assert scope.allowed_protocols == frozenset({"tcp", "http", "rtsp"})
    assert scope.max_hosts == 64
    assert scope.credentials == (CredentialRef(name="cam-01", source="env"),)
    assert scope.time_window is not None and scope.time_window.not_after is not None


def test_load_scope_from_yaml(tmp_path) -> None:
    path = tmp_path / "scope.yaml"
    path.write_text(yaml.safe_dump(scope_data()), encoding="utf-8")
    assert load_scope(path).scope_id == "lab-01"


def test_load_scope_rejects_malformed_yaml(tmp_path) -> None:
    path = tmp_path / "bad.yaml"
    path.write_text("scope_id: [unclosed\n", encoding="utf-8")
    with pytest.raises(ScopeValidationError):
        load_scope(path)


def test_duplicate_yaml_key_rejected(tmp_path) -> None:
    path = tmp_path / "duplicate.yaml"
    path.write_text("schema_version: 1\nscope_id: a\nscope_id: b\n", encoding="utf-8")
    with pytest.raises(ScopeValidationError):
        load_scope(path)


def test_missing_scope_file_rejected(tmp_path) -> None:
    with pytest.raises(ScopeValidationError):
        load_scope(tmp_path / "missing.yaml")


@pytest.mark.parametrize(
    "key",
    [
        "schema_version",
        "scope_id",
        "operator",
        "engagement",
        "authorized",
        "allowed_action_classes",
        "max_hosts",
        "max_requests",
        "rate_limit",
        "concurrency",
        "max_response_bytes",
        "max_duration_seconds",
        "approvals",
    ],
)
def test_missing_required_field_rejected(key: str) -> None:
    data = scope_data()
    del data[key]
    with pytest.raises(ScopeValidationError):
        parse_scope(data)


def test_unknown_top_level_key_rejected() -> None:
    data = scope_data()
    data["targets"] = ["10.0.0.0/8"]
    with pytest.raises(ScopeValidationError):
        parse_scope(data)


def test_unsupported_schema_version_rejected() -> None:
    with pytest.raises(ScopeValidationError):
        parse_scope(scope_data(schema_version=2))


@pytest.mark.parametrize(
    "key,value",
    [
        ("max_hosts", 0),
        ("max_requests", -1),
        ("rate_limit", 0),
        ("rate_limit", float("nan")),
        ("concurrency", 0),
        ("max_response_bytes", True),
        ("max_duration_seconds", -1),
    ],
)
def test_invalid_limits_rejected(key: str, value: object) -> None:
    with pytest.raises(ScopeValidationError):
        parse_scope(scope_data(**{key: value}))


def test_expired_scope_rejected() -> None:
    with pytest.raises(ScopeExpiredError):
        parse_scope(scope_data(expires_at=_stamp(days=-1)))


def test_not_yet_valid_scope_rejected() -> None:
    data = scope_data()
    del data["expires_at"]
    data["time_window"] = {"not_before": _stamp(days=1)}
    with pytest.raises(ScopeError):
        parse_scope(data)


def test_expiry_can_be_evaluated_at_injected_time() -> None:
    now = datetime(2030, 1, 1, tzinfo=timezone.utc)
    scope = parse_scope(scope_data(expires_at="2030-06-01T00:00:00Z"), now=now)
    assert scope.time_window is not None
    with pytest.raises(ScopeExpiredError):
        parse_scope(
            scope_data(expires_at="2030-06-01T00:00:00Z"),
            now=datetime(2031, 1, 1, tzinfo=timezone.utc),
        )


def test_ambiguous_time_fields_rejected() -> None:
    data = scope_data()
    data["time_window"] = {"not_after": _stamp(days=1)}
    with pytest.raises(ScopeValidationError):
        parse_scope(data)


def test_inverted_time_window_rejected() -> None:
    data = scope_data()
    del data["expires_at"]
    data["time_window"] = {"not_before": _stamp(days=2), "not_after": _stamp(days=1)}
    with pytest.raises(ScopeValidationError):
        parse_scope(data)


@pytest.mark.parametrize(
    "entry",
    ["192.168.1.0/33", "192.168.1.5/24", "not-a-cidr/24", "10.0.0.1/8"],
)
def test_invalid_cidr_rejected(entry: str) -> None:
    with pytest.raises(ScopeValidationError):
        parse_scope(scope_data(authorized=[entry]))


@pytest.mark.parametrize(
    "entry",
    ["10.0.0.20-10.0.0.5", "999.0.0.1-999.0.0.2", "10.0.0.1-", "2001:db8::20 - 2001:db8::1"],
)
def test_invalid_range_rejected(entry: str) -> None:
    with pytest.raises(ScopeValidationError):
        parse_scope(scope_data(authorized=[entry]))


def test_unknown_action_class_in_scope_rejected() -> None:
    with pytest.raises(ScopeValidationError):
        parse_scope(scope_data(allowed_action_classes=["everything"]))


def test_approvals_required_and_must_grant() -> None:
    with pytest.raises(ScopeValidationError):
        parse_scope(scope_data(approvals=[]))
    with pytest.raises(ScopeValidationError):
        parse_scope(scope_data(approvals=[{"approver": "bob", "decision": "denied"}]))


# --- deterministic expansion -----------------------------------------------


def test_ipv4_cidr_expansion_skips_network_and_broadcast() -> None:
    scope = parse_scope(scope_data(authorized=["192.168.1.0/29"]))
    assert expand_targets(scope) == (
        "192.168.1.1",
        "192.168.1.2",
        "192.168.1.3",
        "192.168.1.4",
        "192.168.1.5",
        "192.168.1.6",
    )


def test_ipv4_dash_range_expansion() -> None:
    scope = parse_scope(scope_data(authorized=["192.168.1.10-12"]))
    assert expand_targets(scope) == ("192.168.1.10", "192.168.1.11", "192.168.1.12")


def test_ipv6_cidr_and_range_expansion() -> None:
    scope = parse_scope(
        scope_data(authorized=["2001:db8::/126", "2001:db8::10 - 2001:db8::12"])
    )
    assert expand_targets(scope) == (
        "2001:db8::1",
        "2001:db8::2",
        "2001:db8::3",
        "2001:db8::10",
        "2001:db8::11",
        "2001:db8::12",
    )


def test_expansion_is_sorted_and_deduplicated() -> None:
    scope = parse_scope(scope_data(authorized=["192.168.1.2", "cam.example.local", "192.168.1.1"]))
    assert expand_targets(scope) == ("192.168.1.1", "192.168.1.2", "cam.example.local")


def test_exclusions_applied_to_expansion_and_policy() -> None:
    scope = parse_scope(
        scope_data(
            authorized=["192.168.1.0/29"],
            exclusions=["192.168.1.3", "192.168.1.5-192.168.1.6"],
        )
    )
    assert expand_targets(scope) == ("192.168.1.1", "192.168.1.2", "192.168.1.4")
    policy = ScopePolicy(scope)
    assert not policy.authorize("192.168.1.3", "safe-read-only").allowed
    assert not policy.authorize("192.168.1.5", "safe-read-only").allowed


def test_domain_exclusion_covers_subdomains() -> None:
    scope = parse_scope(
        scope_data(
            authorized=["192.168.1.1", "cam.other.net"],
            exclusions=["example.com"],
        )
    )
    assert expand_targets(scope) == ("192.168.1.1", "cam.other.net")
    assert is_excluded("cam.example.com", scope) is True
    assert is_excluded("cam.other.net", scope) is False
    denied = ScopePolicy(scope).authorize("cam.example.com", "passive")
    assert denied.allowed is False
    assert "excluded" in denied.reason


@pytest.mark.parametrize(
    "authorized,excluded",
    [
        (["192.168.1.5"], ["192.168.1.5"]),
        (["cam.example.com"], ["example.com"]),
    ],
)
def test_contradictory_entries_rejected(authorized: list[str], excluded: list[str]) -> None:
    with pytest.raises(ScopeValidationError):
        parse_scope(scope_data(authorized=authorized, exclusions=excluded))


def test_duplicate_entries_rejected() -> None:
    with pytest.raises(ScopeValidationError):
        parse_scope(scope_data(authorized=["192.168.1.0/29", "192.168.1.0/29"]))


def test_expansion_cap_rejected_at_parse_time() -> None:
    with pytest.raises(ScopeError):
        parse_scope(scope_data(authorized=["10.0.0.0/24"], max_hosts=32))


def test_combined_entries_over_cap_rejected() -> None:
    with pytest.raises(ScopeError):
        parse_scope(
            scope_data(
                authorized=["10.0.0.1-10.0.0.20", "10.0.1.1-10.0.1.20"],
                max_hosts=30,
            )
        )


def test_fully_excluded_scope_rejected() -> None:
    with pytest.raises(ScopeValidationError):
        parse_scope(scope_data(authorized=["192.168.1.0/29"], exclusions=["192.168.1.0/29"]))


def test_special_use_ranges_require_explicit_opt_in() -> None:
    with pytest.raises(ScopeError, match="special-use"):
        parse_scope(scope_data(authorized=["224.0.0.0/30"]))
    scope = parse_scope(scope_data(authorized=["224.0.0.0/30"], allow_special_use=True))
    assert expand_targets(scope) == ("224.0.0.1", "224.0.0.2")


# --- hostname syntax, no resolution ----------------------------------------


def test_hostname_validated_without_any_network_access(monkeypatch) -> None:
    def forbidden(*args: object, **kwargs: object) -> None:
        raise AssertionError("scope parsing must not touch the network")

    monkeypatch.setattr("socket.getaddrinfo", forbidden)
    monkeypatch.setattr("socket.socket", forbidden)
    scope = parse_scope(scope_data(authorized=["cam.example.local"]))
    assert expand_targets(scope) == ("cam.example.local",)
    assert ScopePolicy(scope).authorize("cam.example.local", "passive").allowed


@pytest.mark.parametrize(
    "entry",
    ["not a host!!", "-bad.example.com", "bad_.example.com", "999.1.1.1", "http://cam.local"],
)
def test_invalid_hostname_rejected_without_resolution(entry: str) -> None:
    with pytest.raises(ScopeValidationError):
        parse_scope(scope_data(authorized=[entry]))


# --- authorization gateway -------------------------------------------------


def test_authorize_returns_decision() -> None:
    policy = ScopePolicy(parse_scope(scope_data()))
    decision = policy.authorize("192.168.1.1", "passive")
    assert isinstance(decision, Decision)
    assert decision.allowed is True
    assert decision.reason == "allowed"


def test_out_of_scope_and_excluded_targets_denied() -> None:
    scope = parse_scope(scope_data(authorized=["192.168.1.0/30"], exclusions=["192.168.1.2"]))
    policy = ScopePolicy(scope)
    assert not policy.authorize("10.0.0.1", "safe-read-only").allowed
    assert not policy.authorize("192.168.1.2", "safe-read-only").allowed
    assert policy.authorize("192.168.1.1", "safe-read-only").allowed


def test_action_class_denials() -> None:
    policy = ScopePolicy(parse_scope(scope_data(allowed_action_classes=["passive", "safe-read-only"])))
    assert policy.authorize("192.168.1.1", "passive").allowed
    assert policy.authorize("192.168.1.1", "safe-read-only").allowed
    assert not policy.authorize("192.168.1.1", "authenticated-read-only").allowed
    assert not policy.authorize("192.168.1.1", "intrusive-state-change").allowed
    assert not policy.authorize("192.168.1.1", "no-such-class").allowed


def test_intrusive_and_external_classes_need_explicit_approval() -> None:
    scope = parse_scope(
        scope_data(approvals=[{"approver": "bob", "approved_action_classes": ["safe-read-only"]}])
    )
    policy = ScopePolicy(scope)
    assert policy.authorize("192.168.1.1", "safe-read-only").allowed
    assert not policy.authorize("192.168.1.1", "intrusive-state-change").allowed
    assert not policy.authorize("192.168.1.1", "external-network").allowed


def test_port_and_protocol_denials() -> None:
    policy = ScopePolicy(parse_scope(scope_data()))
    assert policy.authorize("192.168.1.1", "safe-read-only", port=80).allowed
    assert not policy.authorize("192.168.1.1", "safe-read-only", port=8080).allowed
    assert policy.authorize("192.168.1.1", "safe-read-only", protocol="http", port=80).allowed
    assert not policy.authorize("192.168.1.1", "safe-read-only", protocol="udp").allowed
    assert not policy.authorize("192.168.1.1", "safe-read-only", port=True).allowed


def test_url_target_uses_host_port_and_scheme() -> None:
    policy = ScopePolicy(parse_scope(scope_data()))
    assert policy.authorize("http://192.168.1.1:80/login", "safe-read-only").allowed
    assert not policy.authorize("http://192.168.1.1:8080/login", "safe-read-only").allowed
    assert not policy.authorize("http://user:pw@192.168.1.1/", "safe-read-only").allowed


def test_expired_scope_blocks_authorization_at_operation_time() -> None:
    scope = parse_scope(scope_data(expires_at="2030-06-01T00:00:00Z"))
    policy = ScopePolicy(scope)
    allowed = policy.authorize(
        "192.168.1.1", "safe-read-only", now=datetime(2030, 1, 1, tzinfo=timezone.utc)
    )
    denied = policy.authorize(
        "192.168.1.1", "safe-read-only", now=datetime(2031, 1, 1, tzinfo=timezone.utc)
    )
    assert allowed.allowed is True
    assert denied.allowed is False
    assert "expired" in denied.reason


def test_budget_exhaustion_blocks_authorization() -> None:
    policy = ScopePolicy(parse_scope(scope_data(max_requests=2)))
    assert policy.remaining_requests == 2
    assert policy.consume(2) is True
    assert policy.remaining_requests == 0
    assert policy.consume() is False
    denied = policy.authorize("192.168.1.1", "safe-read-only", port=80)
    assert denied.allowed is False
    assert "budget" in denied.reason


def test_consume_rejects_invalid_count() -> None:
    policy = ScopePolicy(parse_scope(scope_data()))
    with pytest.raises(ValueError):
        policy.consume(0)
    with pytest.raises(ValueError):
        policy.consume(True)


def test_stop_condition_blocks_all_future_decisions() -> None:
    policy = ScopePolicy(parse_scope(scope_data()))
    assert policy.authorize("192.168.1.1", "safe-read-only", port=80).allowed
    policy.stop("lockout suspected")
    assert policy.stopped is True
    assert policy.stop_reason == "lockout suspected"
    policy.stop("a different reason")
    assert policy.stop_reason == "lockout suspected"
    denied = policy.authorize("192.168.1.1", "safe-read-only", port=80)
    assert denied.allowed is False
    assert "lockout suspected" in denied.reason
    assert policy.consume() is False


def test_stop_requires_a_non_empty_reason() -> None:
    policy = ScopePolicy(parse_scope(scope_data()))
    with pytest.raises(ValueError):
        policy.stop("   ")


# --- secrets can never be represented ---------------------------------------


def test_credential_ref_has_no_secret_field() -> None:
    canary = "canary-HUNTER2-NOT-A-REAL-PASSWORD"
    ref = CredentialRef(name="cam-01", source="vault")
    names = {field.name for field in fields(CredentialRef)}
    assert not names.intersection({"password", "token", "secret", "value", "api_key", "cookie"})
    with pytest.raises(TypeError):
        CredentialRef(name="cam-01", password=canary)  # type: ignore[call-arg]
    assert canary not in repr(ref)
    scope = parse_scope(scope_data(credentials=[{"name": "cam-01", "source": "vault"}]))
    assert canary not in repr(scope)
    assert scope.credentials[0].source == "vault"


@pytest.mark.parametrize(
    "key", ["password", "token", "secret", "value", "api_key", "cookie", "private_key"]
)
def test_raw_secret_in_credential_entry_rejected(key: str) -> None:
    data = scope_data()
    data["credentials"] = [{"name": "cam-01", key: "hunter2"}]
    with pytest.raises(ScopeValidationError, match="raw secret"):
        parse_scope(data)


def test_raw_secret_at_top_level_rejected() -> None:
    data = scope_data()
    data["password"] = "hunter2"
    with pytest.raises(ScopeValidationError):
        parse_scope(data)


def test_save_scope_round_trips_through_load_scope(tmp_path) -> None:
    scope = parse_scope(scope_data())
    path = tmp_path / "scope.yaml"
    save_scope(scope, path)
    assert load_scope(path) == scope


# --- CLI scope wiring -------------------------------------------------------


class _FakeAssessmentService:
    """Stand-in for the real engine so CLI tests never touch the network."""

    def __init__(self, net, options, meta, progress=None) -> None:
        self.captured_options = options

    def run(self, hosts):  # type: ignore[no-untyped-def]
        return ScanResult()


def _parse_args(*tokens: str):
    return build_parser().parse_args(list(tokens))


def _install_fake_engine(monkeypatch: pytest.MonkeyPatch) -> None:
    class _FakeAsyncio:
        @staticmethod
        def run(coro):  # type: ignore[no-untyped-def]
            return ScanResult()

    monkeypatch.setattr("kamkatz.cli.asyncio", _FakeAsyncio)
    monkeypatch.setattr("kamkatz.cli.AssessmentService", _FakeAssessmentService)


def test_cli_parser_exposes_scope_and_dry_run() -> None:
    assert _parse_args("192.168.1.1").scope is None
    assert _parse_args("192.168.1.1").dry_run is False
    assert _parse_args("--scope", "scope.yaml", "192.168.1.1").scope == "scope.yaml"
    assert _parse_args("--dry-run", "192.168.1.1").dry_run is True


def test_cmd_scan_expired_scope_is_rejected_before_engine(monkeypatch, tmp_path) -> None:
    _install_fake_engine(monkeypatch)
    path = tmp_path / "scope.yaml"
    path.write_text(yaml.safe_dump(scope_data(expires_at=_stamp(days=-1))), encoding="utf-8")
    console = Console()
    args = _parse_args("192.168.1.1", "--scope", str(path), "--quiet")
    assert cmd_scan(console, args) == 2


def test_cmd_scan_out_of_scope_target_is_rejected_before_engine(monkeypatch, tmp_path) -> None:
    _install_fake_engine(monkeypatch)
    path = tmp_path / "scope.yaml"
    path.write_text(
        yaml.safe_dump(scope_data(authorized=["192.168.1.0/30"])), encoding="utf-8"
    )
    console = Console()
    args = _parse_args(
        "192.168.1.1", "10.0.0.99", "--scope", str(path), "--quiet"
    )
    assert cmd_scan(console, args) == 2


def test_cmd_scan_dry_run_validates_scope_without_network(monkeypatch, tmp_path) -> None:
    _install_fake_engine(monkeypatch)
    path = tmp_path / "scope.yaml"
    path.write_text(yaml.safe_dump(scope_data(authorized=["192.168.1.0/30"])), encoding="utf-8")
    console = Console()
    args = _parse_args("192.168.1.1", "--scope", str(path), "--dry-run", "--quiet")
    assert cmd_scan(console, args) == 0


def test_cmd_scan_dry_run_without_scope_expands_targets_offline(monkeypatch, tmp_path) -> None:
    _install_fake_engine(monkeypatch)
    console = Console()
    args = _parse_args("192.168.1.1", "192.168.1.2", "--dry-run", "--quiet")
    assert cmd_scan(console, args) == 0


def test_cmd_scan_in_scope_passes_policy_to_engine(monkeypatch, tmp_path) -> None:
    _install_fake_engine(monkeypatch)
    captured: dict[str, object] = {}

    class _CapturingAssessment(_FakeAssessmentService):
        def __init__(self, net, options, meta, progress=None) -> None:
            captured["scope_policy"] = options.scope_policy
            super().__init__(net, options, meta, progress)

    monkeypatch.setattr("kamkatz.cli.AssessmentService", _CapturingAssessment)

    path = tmp_path / "scope.yaml"
    path.write_text(yaml.safe_dump(scope_data(authorized=["192.168.1.0/30"])), encoding="utf-8")
    console = Console()
    args = _parse_args(
        "192.168.1.1", "--scope", str(path), "--out", str(tmp_path / "out"), "--quiet"
    )
    assert cmd_scan(console, args) == 0
    assert captured["scope_policy"] is not None
