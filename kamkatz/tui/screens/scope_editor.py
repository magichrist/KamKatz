"""Scope/profile editor with validation through the shared scope policy.

The editor never widens authorization by itself.  Values are edited locally,
but :meth:`ScopeEditorScreen.save` re-parses the document with
:func:`kamkatz.scope.parser.parse_scope` and then asks a
:class:`~kamkatz.scope.policy.ScopePolicy` about every expanded target.  When
the screen was opened with the engagement's current policy, a target added in
the UI that the policy does not already authorize is rejected - the TUI is not
a way around the scope file.

``p`` shows a plan preview built from :class:`~kamkatz.services.ScopeService`
(the same expansion the CLI uses); it performs no network I/O.  Saving only
validates and returns the :class:`~kamkatz.scope.models.Scope` - persisting it
is the shell's decision, not the screen's.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from copy import deepcopy
from dataclasses import dataclass
from typing import Any

from ...core.runmeta import default_operator
from ...scope.enforcement import expand_targets
from ...scope.models import Scope, ScopeError
from ...scope.parser import parse_scope
from ...scope.policy import ScopePolicy
from ...services import ScopeService
from ._widgets import joined
from .base import Action, Screen

__all__ = ["FIELD_LABELS", "FIELD_NAMES", "SaveResult", "ScopeEditorScreen"]

#: Editable document keys, in display order.
FIELD_NAMES: tuple[str, ...] = (
    "authorized",
    "exclusions",
    "allowed_interfaces",
    "allowed_protocols",
    "allowed_action_classes",
    "allowed_ports",
    "max_hosts",
    "max_requests",
    "rate_limit",
    "concurrency",
    "max_duration_seconds",
)

FIELD_LABELS: Mapping[str, str] = {
    "authorized": "authorized targets",
    "exclusions": "exclusions",
    "allowed_interfaces": "interfaces",
    "allowed_protocols": "protocols",
    "allowed_action_classes": "action classes",
    "allowed_ports": "allowed ports",
    "max_hosts": "max hosts",
    "max_requests": "max requests",
    "rate_limit": "rate limit",
    "concurrency": "concurrency",
    "max_duration_seconds": "max duration (s)",
}

_LIST_FIELDS = frozenset(
    {
        "authorized",
        "exclusions",
        "allowed_interfaces",
        "allowed_protocols",
        "allowed_action_classes",
    }
)
_INT_FIELDS = frozenset({"max_hosts", "max_requests", "concurrency"})
_FLOAT_FIELDS = frozenset({"rate_limit", "max_duration_seconds"})


def _blank_document() -> dict[str, Any]:
    """A complete, parseable skeleton an operator can fill in."""
    operator = default_operator()
    return {
        "schema_version": 1,
        "scope_id": "tui-draft",
        "operator": operator,
        "engagement": "tui draft",
        "authorized": [],
        "exclusions": [],
        "allowed_interfaces": [],
        "discovery_methods": [],
        "allowed_action_classes": ["safe-read-only"],
        "allowed_ports": [],
        "allowed_protocols": [],
        "credentials": [],
        "external_services": [],
        "max_hosts": 1,
        "max_requests": 10,
        "rate_limit": 5.0,
        "concurrency": 1,
        "max_response_bytes": 1_048_576,
        "max_duration_seconds": 600.0,
        "approvals": [{"approver": operator, "decision": "approved"}],
        "allow_special_use": False,
        "notes": "",
    }


def _copy_value(value: Any) -> Any:
    return deepcopy(value) if isinstance(value, (list, dict)) else value


@dataclass(frozen=True, slots=True)
class SaveResult:
    """Outcome of one validation attempt."""

    ok: bool
    scope: Scope | None = None
    errors: tuple[str, ...] = ()
    warnings: tuple[str, ...] = ()


class ScopeEditorScreen(Screen):
    """Field editor for the scope document plus policy-aware validation."""

    title = "Scope editor"

    def __init__(
        self,
        document: Mapping[str, Any] | None = None,
        *,
        policy: ScopePolicy | None = None,
        loader: Callable[[], Mapping[str, Any]] | None = None,
    ) -> None:
        super().__init__()
        if document is None and loader is not None:
            document = loader()
        self.base_document: dict[str, Any] = dict(document) if document is not None else _blank_document()
        skeleton = _blank_document()
        self.values: dict[str, Any] = {
            name: _copy_value(self.base_document.get(name, skeleton[name]))
            for name in FIELD_NAMES
        }
        self._policy = policy
        self.editing: str | None = None
        self.edit_text = ""
        self.preview_lines: list[str] | None = None
        self.preview_scroll = 0
        self.last_save: SaveResult | None = None
        self.warnings: list[str] = []
        self._recompute_warnings()

    # ------------------------------------------------------------------ values
    @property
    def item_count(self) -> int:
        return len(FIELD_NAMES)

    @property
    def selected_field(self) -> str:
        return FIELD_NAMES[self.selected]

    def _value_text(self, field: str) -> str:
        value = self.values.get(field)
        if isinstance(value, (list, tuple, set, frozenset)):
            return ", ".join(str(item) for item in value)
        return "" if value is None else str(value)

    def _parse_value(self, field: str, text: str) -> tuple[bool, Any, str]:
        text = text.strip()
        if field in _LIST_FIELDS:
            items = [part for part in text.replace(",", " ").split() if part]
            return True, items, ""
        if field == "allowed_ports":
            ports: list[int] = []
            for part in text.replace(",", " ").split():
                try:
                    port = int(part)
                except ValueError:
                    return False, None, f"{part!r} is not a port number"
                if not 1 <= port <= 65535:
                    return False, None, f"port out of range: {port}"
                ports.append(port)
            return True, sorted(set(ports)), ""
        if field in _INT_FIELDS:
            try:
                value = int(text)
            except ValueError:
                return False, None, "expected an integer"
            if value < 1:
                return False, None, "must be at least 1"
            return True, value, ""
        if field in _FLOAT_FIELDS:
            try:
                value = float(text)
            except ValueError:
                return False, None, "expected a number"
            if value <= 0:
                return False, None, "must be positive"
            return True, value, ""
        return True, text, ""

    def set_field(self, field: str, value: Any) -> None:
        """Replace one field value and re-check the document."""
        if field not in FIELD_NAMES:
            raise KeyError(field)
        self.values[field] = _copy_value(value)
        self._recompute_warnings()

    def to_document(self) -> dict[str, Any]:
        """The edited scope document as a plain mapping."""
        document: dict[str, Any] = dict(self.base_document)
        for name in FIELD_NAMES:
            document[name] = _copy_value(self.values[name])
        return document

    # ------------------------------------------------------------------ validation
    def _policy_denials(self, scope: Scope, policy: ScopePolicy) -> list[str]:
        classes = sorted(scope.allowed_action_classes, key=lambda member: member.value)
        if not classes:
            return ["scope allows no action classes"]
        action_class = classes[0]
        denials: list[str] = []
        try:
            hosts = expand_targets(scope)
        except ScopeError as exc:
            return [f"scope cannot be expanded: {exc}"]
        for host in hosts:
            decision = policy.authorize(host, action_class)
            if not decision.allowed:
                denials.append(f"{host}: {decision.reason}")
        return denials

    def _recompute_warnings(self) -> None:
        warnings: list[str] = []
        document = self.to_document()
        try:
            scope = parse_scope(document)
        except ScopeError as exc:
            warnings.append(f"invalid scope: {exc}")
            scope = None
        if scope is not None:
            policy = self._policy if self._policy is not None else ScopePolicy(scope)
            denials = self._policy_denials(scope, policy)
            if denials:
                more = f" (+{len(denials) - 1} more)" if len(denials) > 1 else ""
                warnings.append(f"policy would block {denials[0]}{more}")
            if not scope.allowed_interfaces:
                warnings.append("interfaces empty: every interface is permitted")
            window = scope.time_window
            if window is not None and window.not_after is not None:
                warnings.append(f"scope expires at {window.not_after.isoformat()}")
        self.warnings = warnings

    def save(self) -> SaveResult:
        """Validate the document through the parser and the scope policy."""
        document = self.to_document()
        try:
            scope = parse_scope(document)
        except ScopeError as exc:
            result = SaveResult(ok=False, errors=(f"scope rejected: {exc}",))
            self.last_save = result
            self.status_message = result.errors[0]
            self._recompute_warnings()
            return result
        policy = self._policy if self._policy is not None else ScopePolicy(scope)
        denials = self._policy_denials(scope, policy)
        if denials:
            result = SaveResult(
                ok=False,
                scope=scope,
                errors=tuple(f"policy rejected: {denial}" for denial in denials),
                warnings=tuple(self.warnings),
            )
            self.last_save = result
            self.status_message = result.errors[0]
            return result
        result = SaveResult(ok=True, scope=scope, warnings=tuple(self.warnings))
        self.last_save = result
        self.status_message = "scope validated - ready to save"
        return result

    # ------------------------------------------------------------------ plan preview
    def plan_lines(self) -> list[str]:
        """Plain-text plan preview; expands targets like the CLI, offline."""
        authorized = [str(item) for item in self.values.get("authorized", [])]
        lines = ["plan preview (no network I/O)", ""]
        try:
            hosts = ScopeService().expand(authorized)
        except Exception as exc:  # an incomplete entry is reported, not raised
            lines.append(f"targets: cannot expand yet: {exc}")
        else:
            lines.append(f"targets: {len(hosts)} host(s)")
        lines.extend(
            [
                f"authorized entries: {joined(authorized) or '(none)'}",
                f"exclusions: {joined(self.values.get('exclusions')) or '(none)'}",
                f"protocols: {joined(self.values.get('allowed_protocols')) or '(any)'}",
                f"interfaces: {joined(self.values.get('allowed_interfaces')) or '(any)'}",
                f"action classes: {joined(self.values.get('allowed_action_classes'))}",
                f"ports: {joined(self.values.get('allowed_ports')) or '(any)'}",
                f"max hosts: {self.values.get('max_hosts')}",
                f"request budget: {self.values.get('max_requests')}",
                f"rate limit: {self.values.get('rate_limit')}",
                f"concurrency: {self.values.get('concurrency')}",
                f"max duration: {self.values.get('max_duration_seconds')}s",
            ]
        )
        if self.warnings:
            lines.append("")
            lines.append("policy warnings:")
            lines.extend(f"  ! {warning}" for warning in self.warnings)
        lines.append("")
        lines.append("This preview only expands targets - it never contacts them.")
        return lines

    def show_plan(self) -> list[str]:
        self.preview_lines = self.plan_lines()
        self.preview_scroll = 0
        return self.preview_lines

    # ------------------------------------------------------------------ keys
    def activate(self) -> Action:
        if self.editing is None:
            self.editing = self.selected_field
            self.edit_text = self._value_text(self.editing)
        return Action.NONE

    def commit_edit(self) -> bool:
        field = self.editing
        if field is None:
            return False
        ok, value, error = self._parse_value(field, self.edit_text)
        if not ok:
            self.status_message = f"{field}: {error}"
            return False
        self.values[field] = value
        self.editing = None
        self.edit_text = ""
        self.status_message = f"{field} updated (not saved)"
        self._recompute_warnings()
        return True

    def _edit_key(self, key: str) -> Action:
        # A focused text field owns printable keys: j/k/q/? type normally.
        if key in ("\x1b", "Esc"):
            self.editing = None
            self.edit_text = ""
            self.status_message = "edit cancelled"
        elif key in ("\r", "Enter"):
            self.commit_edit()
        elif key in ("\x7f", "Backspace"):
            self.edit_text = self.edit_text[:-1]
        elif key in (" ", "Space") or (len(key) == 1 and key.isprintable()):
            self.edit_text += key
        return Action.NONE

    def handle_key(self, key: str) -> Action | None:
        normalized = self.normalize_key(key)
        if self.editing is not None:
            return self._edit_key(normalized)
        if self.preview_lines is not None:
            if normalized in ("\x1b", "Esc"):
                self.preview_lines = None
                return Action.NONE
            if normalized == "j":
                self.preview_scroll += 1
                return Action.NONE
            if normalized == "k":
                self.preview_scroll = max(0, self.preview_scroll - 1)
                return Action.NONE
            if normalized == "g":
                self.preview_scroll = 0
                return Action.NONE
            if normalized == "G":
                self.preview_scroll = 1_000_000
                return Action.NONE
            return Action.NONE
        if normalized == "p":
            self.show_plan()
            return Action.NONE
        if normalized == "s":
            self.save()
            return Action.NONE
        action = super().handle_key(key)
        if action is Action.REFRESH:
            self._recompute_warnings()
        return action

    # ------------------------------------------------------------------ render
    def render(self, width: int, height: int) -> list[str]:
        width, height = self.begin_render(width, height)
        if self.help_visible:
            return self.render_help(width, height)
        if self.preview_lines is not None:
            return self._render_preview(width, height)

        lines = [self.title_line("Scope editor", width), self.separator(width)]
        warning_rows = 0
        for warning in self.warnings[:2]:
            lines.append(self.truncate(f"! {warning}", width))
            warning_rows += 1
        if len(self.warnings) > 2:
            lines.append(self.truncate(f"! (+{len(self.warnings) - 2} more warnings)", width))
            warning_rows += 1
        if warning_rows:
            lines.append(self.separator(width))

        label_width = 20 if width >= 60 else 12
        visible = max(1, height - len(lines) - 2)
        start, end = self.window(len(FIELD_NAMES), visible)
        for index in range(start, end):
            field = FIELD_NAMES[index]
            marker = "▸ " if index == self.selected else "  "
            label = FIELD_LABELS[field]
            lines.append(
                self.truncate(f"{marker}{label:<{label_width}} {self._value_text(field)}", width)
            )

        if self.editing is not None:
            lines.append(self.truncate(f"{self.editing}> {self.edit_text}_", width))
        lines.append(self.prompt_line() or self.status_line())
        return self.fit(lines, width, height)

    def _render_preview(self, width: int, height: int) -> list[str]:
        body = self.preview_lines or []
        visible = max(1, height - 2)
        max_scroll = max(0, len(body) - visible)
        self.preview_scroll = min(self.preview_scroll, max_scroll)
        lines = [self.title_line("Scope editor / plan preview", width), self.separator(width)]
        lines.extend(body[self.preview_scroll : self.preview_scroll + visible])
        lines.append(self.truncate("j/k scroll   Esc close   ? help", width))
        return self.fit(lines, width, height)

    def status_line(self) -> str:
        base = super().status_line()
        mode = "editing" if self.editing is not None else "s save  p preview  Enter edit"
        return f"{base}  {mode}"
