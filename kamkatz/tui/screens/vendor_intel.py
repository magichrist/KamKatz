"""Vendor/OEM intelligence workspace: vendor profiles and identity evidence.

Read-only.  Rows are the vendor profile data pack (the same
:class:`~kamkatz.fingerprint.vendor.VendorProfileRegistry` the fingerprinting
pipeline loads); ``render`` only formats profiles already in memory.  ``r``
loads the bundled data pack explicitly - a frame never touches the filesystem -
and ``Enter`` opens one profile's relationships, protocols and caveats.

The screen holds no fingerprinting logic: matching stays in the registry, and
this view only displays the stored profile documents.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping
from typing import Any

from ._widgets import joined, kv
from .base import Action, Screen

__all__ = ["VendorIntelScreen"]


def _field(record: Any, name: str, default: Any = "") -> Any:
    if record is None:
        return default
    if isinstance(record, Mapping):
        return record.get(name, default)
    return getattr(record, name, default)


def _text(value: Any) -> str:
    value = getattr(value, "value", value)
    return "" if value is None else str(value)


class VendorIntelScreen(Screen):
    """List/detail view over vendor and OEM platform profiles."""

    title = "Vendor / OEM intelligence"

    def __init__(
        self,
        registry: Any | None = None,
        *,
        profiles: Iterable[Any] | None = None,
        loader: Callable[[], Iterable[Any]] | None = None,
    ) -> None:
        super().__init__()
        self.registry = registry
        self._loader = loader
        self.profiles: list[Any] = list(profiles or [])
        self.detail: Any | None = None
        self.detail_scroll = 0
        self.refresh_count = 0
        if profiles is None and (registry is not None or loader is not None):
            self.reload()

    # ------------------------------------------------------------------ data
    def reload(self) -> None:
        """Read the vendor profiles once; no device is contacted."""
        self.refresh_count += 1
        try:
            if self._loader is not None:
                self.profiles = list(self._loader())
            elif self.registry is not None:
                self.profiles = list(self.registry.all_profiles())
            else:
                self.profiles = self._load_bundled()
        except Exception as exc:  # a broken data pack must not kill the TUI
            self.status_message = f"could not load vendor profiles: {exc}"
            return
        self.profiles.sort(key=lambda profile: str(_field(profile, "profile_id", "")))
        self.selected = min(self.selected, max(0, len(self.profiles) - 1))
        if self.detail is not None:
            current = str(_field(self.detail, "profile_id", ""))
            self.detail = next(
                (p for p in self.profiles if str(_field(p, "profile_id", "")) == current),
                None,
            )
        self.status_message = f"{len(self.profiles)} vendor profile(s) loaded"

    @staticmethod
    def _load_bundled() -> list[Any]:
        from ...fingerprint.vendor import VendorProfileRegistry, bundled_vendor_dir

        registry = VendorProfileRegistry()
        registry.load_directory(bundled_vendor_dir())
        return list(registry.all_profiles())

    @property
    def item_count(self) -> int:
        return 0 if self.detail is not None else len(self.profiles)

    @property
    def selected_profile(self) -> Any | None:
        if 0 <= self.selected < len(self.profiles):
            return self.profiles[self.selected]
        return None

    # ------------------------------------------------------------------ actions
    def activate(self) -> Action:
        profile = self.selected_profile
        if profile is None:
            self.status_message = "no vendor profile selected"
            return Action.NONE
        self.detail = profile
        self.detail_scroll = 0
        return Action.NAVIGATE_FORWARD

    def handle_key(self, key: str) -> Action | None:
        normalized = self.normalize_key(key)
        if self.detail is not None:
            if normalized in ("\x1b", "Esc"):
                self.detail = None
                self.detail_scroll = 0
                return Action.NAVIGATE_BACK
            if normalized == "j":
                self.detail_scroll += 1
                return Action.NONE
            if normalized == "k":
                self.detail_scroll = max(0, self.detail_scroll - 1)
                return Action.NONE
            if normalized == "g":
                self.detail_scroll = 0
                return Action.NONE
            if normalized == "G":
                self.detail_scroll = 1_000_000
                return Action.NONE
            return None
        action = super().handle_key(key)
        if action is Action.REFRESH:
            self.reload()
        return action

    # ------------------------------------------------------------------ render
    def _row_text(self, profile: Any) -> str:
        kind = _text(_field(profile, "kind", ""))
        canonical = _text(_field(profile, "canonical", ""))
        profile_id = _text(_field(profile, "profile_id", "?"))
        status = _text(_field(profile, "status", ""))
        return f"{profile_id:<26} {kind:<10} {canonical:<22} {status}"

    def render(self, width: int, height: int) -> list[str]:
        width, height = self.begin_render(width, height)
        if self.help_visible:
            return self.render_help(width, height)
        if self.detail is not None:
            return self._render_detail(width, height)

        lines = [
            self.title_line(f"Vendor/OEM intelligence ({len(self.profiles)})", width),
            self.separator(width),
            self.truncate(
                "profile_id                 kind       canonical              status", width
            ),
            self.separator(width),
        ]
        if not self.profiles:
            lines.append("  no vendor profiles loaded")
            lines.append("  press r to load the bundled vendor data pack")
        else:
            visible = max(1, height - len(lines) - 1)
            start, end = self.window(len(self.profiles), visible)
            for index in range(start, end):
                marker = "▸ " if index == self.selected else "  "
                lines.append(
                    marker + self.truncate(self._row_text(self.profiles[index]), max(1, width - 2))
                )
        lines.append(self.prompt_line() or self.status_line())
        return self.fit(lines, width, height)

    def _detail_lines(self, profile: Any) -> list[str]:
        lines = [
            kv("profile", _field(profile, "profile_id", "")),
            kv("kind", _text(_field(profile, "kind", ""))),
            kv("canonical", _field(profile, "canonical", "")),
            kv("status", _field(profile, "status", "")),
            kv("aliases", joined(_field(profile, "aliases", ()))),
            kv("related brands", joined(_field(profile, "related_brands", ()))),
            kv("possible OEM", joined(_field(profile, "possible_oem_relationships", ()))),
            kv("device roles", joined(_field(profile, "device_roles", ()))),
            kv("models", joined(_field(profile, "model_patterns", ()))),
            kv("protocols", joined(_field(profile, "protocol_candidates", ()))),
            kv("adapters", joined(_field(profile, "vendor_adapters", ()))),
            kv("soc hints", joined(_field(profile, "soc_hints", ()))),
            kv("checks", joined(_field(profile, "checks", ()))),
            kv("source", _field(profile, "source_path", "")),
        ]
        caveats = list(_field(profile, "caveats", ()) or ())
        if caveats:
            lines.extend(["", "[caveats]"])
            lines.extend(f"  - {caveat}" for caveat in caveats)
        fingerprints = list(_field(profile, "fingerprints", ()) or ())
        lines.extend(["", f"[fingerprints] {len(fingerprints)}"])
        for fingerprint in fingerprints:
            lines.append(
                "  "
                + self.truncate(
                    f"{_text(_field(fingerprint, 'observation_type', ''))}: "
                    f"{_field(fingerprint, 'pattern', '')}  "
                    f"(weight {_field(fingerprint, 'weight', '')})",
                    200,
                )
            )
        return lines

    def _render_detail(self, width: int, height: int) -> list[str]:
        profile = self.detail
        assert profile is not None
        header = [
            self.title_line(f"Vendor / {_field(profile, 'canonical', 'profile')}", width),
            self.separator(width),
        ]
        body = self._detail_lines(profile)
        visible = max(1, height - len(header) - 1)
        max_scroll = max(0, len(body) - visible)
        self.detail_scroll = min(self.detail_scroll, max_scroll)
        lines = header + body[self.detail_scroll : self.detail_scroll + visible]
        lines.append(self.truncate("j/k scroll   Esc back   ? help", width))
        return self.fit(lines, width, height)

    def status_line(self) -> str:
        base = super().status_line()
        return f"{base}  Enter inspect  r reload data pack"
