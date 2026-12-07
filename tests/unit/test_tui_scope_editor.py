"""Headless unit tests for the scope editor's validation path."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from kamkatz.scope.parser import parse_scope
from kamkatz.scope.policy import ScopePolicy
from kamkatz.tui.screens.scope_editor import FIELD_NAMES, ScopeEditorScreen


def stamp(**offsets: float) -> str:
    return (datetime.now(timezone.utc) + timedelta(**offsets)).isoformat()


def scope_document(**overrides: object) -> dict[str, object]:
    """A complete, valid scope document that tests can selectively override."""
    data: dict[str, object] = {
        "schema_version": 1,
        "scope_id": "lab-01",
        "operator": "alice",
        "engagement": "Owned camera lab",
        "authorized": ["192.168.1.0/29"],
        "exclusions": [],
        "allowed_interfaces": ["en0"],
        "discovery_methods": ["passive"],
        "allowed_action_classes": ["safe-read-only"],
        "allowed_ports": [80, 443],
        "allowed_protocols": ["tcp", "http"],
        "credentials": [],
        "external_services": [],
        "expires_at": stamp(days=30),
        "max_hosts": 64,
        "max_requests": 50,
        "rate_limit": 2.0,
        "concurrency": 2,
        "max_response_bytes": 262144,
        "max_duration_seconds": 120.0,
        "approvals": [{"approver": "bob", "decision": "approved"}],
    }
    data.update(overrides)
    return data


def make_editor(**overrides: object) -> ScopeEditorScreen:
    document = scope_document(**overrides)
    policy = ScopePolicy(parse_scope(scope_document()))
    return ScopeEditorScreen(document, policy=policy)


def render(screen: ScopeEditorScreen, width: int = 90, height: int = 24) -> str:
    return "\n".join(screen.render(width, height))


def test_render_lists_fields_and_values() -> None:
    text = render(make_editor())
    assert "authorized targets" in text
    assert "192.168.1.0/29" in text
    assert "max requests" in text
    assert "50" in text


def test_save_valid_document_succeeds() -> None:
    result = make_editor().save()
    assert result.ok
    assert result.scope is not None
    assert result.errors == ()


def test_save_rejects_an_out_of_scope_addition() -> None:
    screen = make_editor()
    screen.set_field("authorized", ["10.9.9.9"])
    result = screen.save()
    assert not result.ok
    assert any("out of scope" in error for error in result.errors)
    # the document itself parsed; the policy is what refused it
    assert result.scope is not None
    assert "10.9.9.9" in result.scope.authorized


def test_save_rejects_a_malformed_entry() -> None:
    screen = make_editor()
    screen.set_field("authorized", ["not a target!!"])
    result = screen.save()
    assert not result.ok
    assert any("scope rejected" in error for error in result.errors)


def test_save_rejects_contradictory_exclusion() -> None:
    document = scope_document(authorized=["192.168.1.5"])
    policy = ScopePolicy(parse_scope(scope_document()))
    screen = ScopeEditorScreen(document, policy=policy)
    screen.set_field("exclusions", ["192.168.1.5"])
    result = screen.save()
    assert not result.ok
    assert any("both authorized and excluded" in error for error in result.errors)


def test_policy_warnings_surface_at_construction() -> None:
    document = scope_document(authorized=["10.1.1.10"])
    policy = ScopePolicy(parse_scope(scope_document()))
    screen = ScopeEditorScreen(document, policy=policy)
    assert any("policy would block" in warning for warning in screen.warnings)


def test_editing_does_not_hijack_printable_keys() -> None:
    screen = make_editor()
    screen.selected = FIELD_NAMES.index("authorized")
    screen.handle_key("\r")
    assert screen.editing == "authorized"
    for char in "jq/?":
        screen.handle_key(char)
    assert "jq/?" in screen.edit_text
    screen.handle_key("\x1b")
    assert screen.editing is None
    assert screen.values["authorized"] == ["192.168.1.0/29"]


def test_edit_commit_updates_the_value() -> None:
    screen = make_editor()
    screen.selected = FIELD_NAMES.index("authorized")
    screen.handle_key("\r")
    screen.edit_text = "192.168.1.0/30"
    screen.handle_key("\r")
    assert screen.editing is None
    assert screen.values["authorized"] == ["192.168.1.0/30"]


def test_invalid_number_keeps_editing_with_an_error() -> None:
    screen = make_editor()
    screen.selected = FIELD_NAMES.index("max_requests")
    screen.handle_key("\r")
    screen.edit_text = "not-a-number"
    screen.handle_key("\r")
    assert screen.editing == "max_requests"
    assert "expected an integer" in screen.status_message


def test_plan_preview_uses_shared_scope_service_offline() -> None:
    screen = make_editor()
    screen.handle_key("p")
    assert screen.preview_lines is not None
    text = "\n".join(screen.preview_lines)
    assert "plan preview (no network I/O)" in text
    assert "targets: 6 host(s)" in text  # 192.168.1.0/29 has six usable hosts
    assert "never contacts them" in text
    screen.handle_key("\x1b")
    assert screen.preview_lines is None


def test_plan_preview_survives_an_unexpandable_entry() -> None:
    screen = make_editor(authorized=["bad target!!"])
    text = "\n".join(screen.plan_lines())
    assert "cannot expand yet" in text


def test_narrow_render_fits_width() -> None:
    lines = make_editor().render(36, 18)
    assert len(lines) <= 18
    assert all(len(line) <= 36 for line in lines)
