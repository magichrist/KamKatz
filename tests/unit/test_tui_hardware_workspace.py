"""Headless unit tests for the hardware controls workspace."""

from __future__ import annotations

from kamkatz.camera.hardware.capabilities import (
    Capability,
    CapabilityCategory,
    DiscoveryStatus,
    ValueRange,
)
from kamkatz.camera.hardware.models import ControlState, StateSnapshot
from kamkatz.tui.screens.base import Screen
from kamkatz.tui.screens.hardware import HardwareScreen

PTZ = Capability(
    capability_id="ptz-pan",
    name="Pan",
    category=CapabilityCategory.PTZ,
    provider="onvif-ptz",
    protocol_version="onvif 2.4",
    discovery_status=DiscoveryStatus.VERIFIED,
    readable=True,
    writable=True,
    current_value=0,
    value_range=ValueRange(minimum=-180, maximum=180, step=1, units="deg"),
    confidence=0.9,
)

IR = Capability(
    capability_id="ir-illuminator",
    name="IR illuminator",
    category=CapabilityCategory.IR_ILLUMINATOR,
    provider="onvif-imaging",
    discovery_status=DiscoveryStatus.ADVERTISED,
    readable=True,
    value_range=ValueRange(enum_values=("auto", "off", "on")),
)

STATES = {
    "ptz-pan": ControlState(
        capability_id="ptz-pan",
        value=12,
        readable=True,
        observed_at="2026-01-01T00:00:00Z",
        source="onvif-ptz",
    )
}


class FakeHardwareManager:
    """Small local fake of CameraHardwareManager; counts every call."""

    asset_id = "cam-1"

    def __init__(
        self,
        capabilities: list[Capability] | None = None,
        states: dict[str, ControlState] | None = None,
        *,
        can_snapshot: bool = True,
    ) -> None:
        self._capabilities = list(capabilities if capabilities is not None else [PTZ, IR])
        self._states = dict(states if states is not None else STATES)
        self.snapshot = self._snapshot if can_snapshot else None
        self.calls = 0
        self.snapshot_calls = 0
        self.stop_calls = 0
        self.reads: list[str] = []

    async def discover(self) -> list[Capability]:
        self.calls += 1
        return list(self._capabilities)

    async def read(self, capability_id: str | None = None) -> dict[str, ControlState]:
        self.calls += 1
        if capability_id is not None:
            self.reads.append(capability_id)
            state = self._states.get(capability_id)
            return {capability_id: state} if state is not None else {}
        return dict(self._states)

    async def _snapshot(self) -> StateSnapshot:
        self.calls += 1
        self.snapshot_calls += 1
        return StateSnapshot(asset_id=self.asset_id, values={"ptz-pan": 12})

    async def stop(self, reason: str = "operator emergency stop") -> list[str]:
        self.calls += 1
        self.stop_calls += 1
        return ["onvif-ptz"]


def render(screen: Screen, width: int = 100, height: int = 30) -> str:
    return "\n".join(screen.render(width, height))


def filled_screen(manager: FakeHardwareManager | None = None) -> HardwareScreen:
    screen = HardwareScreen(manager if manager is not None else FakeHardwareManager())
    screen.refresh()
    return screen


# ---------------------------------------------------------------------- rendering


def test_render_shows_capabilities_and_detail() -> None:
    text = render(filled_screen())
    assert "CAPABILITIES" in text
    assert "DETAIL" in text
    assert "ptz-pan" in text
    assert "[verified]" in text
    assert "ptz" in text
    assert "ir-illuminator" in text
    assert "-180..180 step 1 deg" in text


def test_detail_follows_the_selection() -> None:
    screen = filled_screen()
    screen.handle_key("j")
    text = render(screen)
    assert "ir-illuminator" in text
    assert "one of: auto, off, on" in text


def test_narrow_render_fits_and_follows_focus() -> None:
    screen = filled_screen()
    lines = screen.render(60, 20)
    assert len(lines) <= 20
    assert all(len(line) <= 60 for line in lines)
    screen.handle_key("\t")  # focus the detail pane
    assert screen.focused == "detail"
    lines = screen.render(60, 20)
    assert len(lines) <= 20
    assert all(len(line) <= 60 for line in lines)
    assert any("DETAIL" in line for line in lines)


def test_empty_state_is_honest() -> None:
    screen = HardwareScreen()
    screen.refresh()
    text = render(screen)
    assert "no capabilities discovered" in text
    assert "no hardware manager attached" in text


# ---------------------------------------------------------------------- navigation


def test_navigation_moves_selection() -> None:
    screen = filled_screen()
    assert screen.item_count == 2
    screen.handle_key("j")
    assert screen.selected == 1
    screen.handle_key("k")
    assert screen.selected == 0
    screen.handle_key("G")
    assert screen.selected == 1
    screen.handle_key("g")
    assert screen.selected == 0


def test_filter_narrows_capabilities() -> None:
    screen = filled_screen()
    screen.handle_key("/")
    for char in "ir":
        screen.handle_key(char)
    screen.handle_key("\r")
    assert screen.filter_text == "ir"
    assert screen.item_count == 1
    assert screen.selected_capability.capability_id == "ir-illuminator"


# ---------------------------------------------------------------------- actions


def test_enter_reads_the_selected_capability() -> None:
    manager = FakeHardwareManager()
    screen = filled_screen(manager)
    screen.handle_key("\r")
    assert manager.reads == ["ptz-pan"]
    assert screen.focused == "detail"
    assert "ptz-pan" in screen.status_message


def test_snapshot_requires_typed_confirmation() -> None:
    manager = FakeHardwareManager()
    screen = filled_screen(manager)
    screen.handle_key("s")
    assert screen.prompt is not None
    for char in "ok":
        screen.handle_key(char)
    screen.handle_key("\r")
    assert manager.snapshot_calls == 0
    assert screen.prompt is None

    screen.handle_key("s")
    screen.handle_key("y")
    assert manager.snapshot_calls == 1
    assert len(screen.snapshots) == 1


def test_snapshot_is_rejected_when_the_manager_cannot_do_it() -> None:
    manager = FakeHardwareManager(can_snapshot=False)
    screen = filled_screen(manager)
    screen.handle_key("s")
    assert screen.prompt is None
    assert "cannot take a state snapshot" in screen.status_message


def test_emergency_stop_hotkey_is_immediate() -> None:
    manager = FakeHardwareManager()
    screen = filled_screen(manager)
    screen.handle_key("x")
    assert manager.stop_calls == 1
    assert screen.emergency_latched is True
    assert screen.prompt is None


def test_render_never_calls_the_manager() -> None:
    manager = FakeHardwareManager()
    screen = filled_screen(manager)
    before = manager.calls
    for _ in range(3):
        screen.render(100, 30)
        screen.render(60, 20)
        screen.handle_key("?")
        screen.handle_key("?")
    assert manager.calls == before
