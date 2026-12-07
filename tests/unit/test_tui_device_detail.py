"""Headless unit tests for the device detail / capability screen."""

from __future__ import annotations

from datetime import datetime, timezone

from kamkatz.recon.models import (
    Asset,
    AssetStatus,
    Capability,
    CapabilityState,
    CapabilityType,
    DeviceRole,
    Relationship,
    RelationshipType,
    Service,
    ServiceState,
)
from kamkatz.tui.screens import Action
from kamkatz.tui.screens.device_detail import PANES, DeviceDetailScreen

SEEN = datetime(2026, 1, 2, 3, 4, 5, tzinfo=timezone.utc)


def _asset() -> Asset:
    return Asset(
        asset_id="cam-1",
        host="10.0.0.5",
        ip="10.0.0.5",
        role=DeviceRole.CAMERA,
        confidence=0.82,
        first_seen=SEEN,
        last_seen=SEEN,
        status=AssetStatus.KNOWN,
        vendor_hypotheses=["Hikvision", "Dahua"],
        oem_hypotheses=["Hikvision"],
        model="DS-2CD2143",
        firmware="V5.7.0",
        soc_family="Hi3516",
        embedded_stack="Linux 4.9",
        services=[
            Service(
                service_id="svc-554",
                host="10.0.0.5",
                port=554,
                protocol="tcp",
                state=ServiceState.OPEN,
                service_name="rtsp",
                version="1.0",
                confidence=0.9,
            )
        ],
        capabilities=[
            Capability(
                capability_id="cap-media",
                asset_id="cam-1",
                capability_type=CapabilityType.MEDIA,
                state=CapabilityState.OBSERVED,
                evidence="DESCRIBE returned SDP",
                confidence=0.95,
            )
        ],
        relationships=[
            Relationship(
                relationship_id="rel-1",
                source_asset_id="cam-1",
                target_asset_id="nvr-1",
                relationship_type=RelationshipType.CAMERA_TO_NVR,
                evidence="channel 3 on the recorder",
                confidence=0.7,
            )
        ],
    )


# ------------------------------------------------------------------ identity
def test_identity_pane_renders_hypotheses_and_firmware() -> None:
    screen = DeviceDetailScreen(_asset())
    text = "\n".join(screen.pane_lines("identity"))
    assert "role: camera" in text
    assert "confidence: 0.82" in text
    assert "vendor: Hikvision, Dahua" in text
    assert "oem: Hikvision" in text
    assert "model: DS-2CD2143" in text
    assert "firmware: V5.7.0" in text
    assert "soc: Hi3516" in text
    assert "stack: Linux 4.9" in text
    assert "first seen: 2026-01-02T03:04:05+00:00" in text


def test_identity_hypotheses_support_confidences_from_json() -> None:
    screen = DeviceDetailScreen(
        {
            "asset_id": "cam-9",
            "role": "camera",
            "confidence": 0.5,
            "vendor_hypotheses": [{"name": "Hikvision", "confidence": 0.4}, "Dahua"],
        }
    )
    text = "\n".join(screen.pane_lines("identity"))
    assert "Hikvision (0.40)" in text
    assert "Dahua" in text


def test_dict_asset_renders_like_the_model() -> None:
    asset = _asset()
    screen = DeviceDetailScreen(asset.to_dict())
    text = "\n".join(screen.pane_lines("identity"))
    assert "role: camera" in text
    assert "model: DS-2CD2143" in text


# ------------------------------------------------------------------ panes
def test_capability_service_and_relationship_panes() -> None:
    screen = DeviceDetailScreen(_asset())
    capabilities = "\n".join(screen.pane_lines("capabilities"))
    assert "media" in capabilities
    assert "observed" in capabilities
    assert "0.95" in capabilities

    services = "\n".join(screen.pane_lines("services"))
    assert "554/tcp" in services
    assert "rtsp" in services

    relationships = "\n".join(screen.pane_lines("relationships"))
    assert "camera-to-nvr -> nvr-1" in relationships
    assert "0.70" in relationships


def test_empty_asset_panes_show_placeholders() -> None:
    screen = DeviceDetailScreen()
    assert screen.pane_lines("capabilities") == ["(no stored capabilities)"]
    assert screen.pane_lines("services") == ["(no stored services)"]
    assert screen.pane_lines("relationships") == ["(no stored relationships)"]


# ------------------------------------------------------------------ multi-pane focus
def test_h_and_l_move_between_panes() -> None:
    screen = DeviceDetailScreen(_asset())
    assert screen.focused == "identity"
    screen.handle_key("l")
    assert screen.focused == "capabilities"
    screen.handle_key("l")
    assert screen.focused == "services"
    screen.handle_key("h")
    assert screen.focused == "capabilities"


def test_tab_and_shift_tab_cycle_panes() -> None:
    screen = DeviceDetailScreen(_asset())
    for _ in range(len(PANES) - 1):
        screen.handle_key("\t")
    assert screen.focused == "relationships"
    screen.handle_key("\x1b[Z")
    assert screen.focused == "services"


def test_narrow_render_shows_only_the_focused_pane() -> None:
    screen = DeviceDetailScreen(_asset())
    text = "\n".join(screen.render(60, 20))
    assert "pane: identity" in text
    assert "role: camera" in text
    assert "554/tcp" not in text
    screen.handle_key("l")
    screen.handle_key("l")
    text = "\n".join(screen.render(60, 20))
    assert "pane: services" in text
    assert "554/tcp" in text
    assert "role: camera" not in text


def test_wide_render_shows_every_pane_header() -> None:
    screen = DeviceDetailScreen(_asset())
    text = "\n".join(screen.render(130, 40))
    for pane in PANES:
        assert pane.upper() in text


def test_medium_render_stacks_all_panes() -> None:
    screen = DeviceDetailScreen(_asset())
    lines = screen.render(90, 40)
    text = "\n".join(lines)
    for pane in PANES:
        assert pane.upper() in text
    assert all(len(line) <= 90 for line in lines)


def test_resize_wide_to_narrow_keeps_focus() -> None:
    screen = DeviceDetailScreen(_asset())
    screen.handle_key("l")
    screen.render(130, 40)
    lines = screen.render(50, 15)
    assert screen.focused == "capabilities"
    assert all(len(line) <= 50 for line in lines)
    assert len(lines) <= 15
    assert "pane: capabilities" in "\n".join(lines)


def test_escape_and_quit_actions() -> None:
    screen = DeviceDetailScreen(_asset())
    assert screen.handle_key("\x1b") is Action.NAVIGATE_BACK
    assert screen.handle_key("q") is Action.QUIT


def test_help_overlay() -> None:
    screen = DeviceDetailScreen(_asset())
    screen.handle_key("?")
    assert any("next / previous row" in line for line in screen.render(100, 30))
