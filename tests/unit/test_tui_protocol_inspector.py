"""Headless unit tests for the protocol inspector.

The inspector only formats stored observations; these tests prove that no
probe path is ever touched, even on refresh.
"""

from __future__ import annotations

from typing import Any

from kamkatz.recon.models import Observation
from kamkatz.tui.screens import Action
from kamkatz.tui.screens.protocol_inspector import SECTIONS, ProtocolInspectorScreen


def _observation(
    observation_id: str,
    protocol: str,
    source_module: str,
    attributes: dict[str, Any],
    confidence: float = 0.8,
) -> Observation:
    return Observation(
        observation_id=observation_id,
        run_id="run-1",
        asset_id="cam-1",
        protocol=protocol,
        source_module=source_module,
        probe_id=f"probe-{observation_id}",
        attributes=attributes,
        confidence=confidence,
    )


def _observations() -> list[Observation]:
    return [
        _observation(
            "obs-onvif-1",
            "onvif",
            "onvif_device_mgmt",
            {"services": "device,media,ptz", "endpoint": "/onvif/device_service"},
            0.85,
        ),
        _observation(
            "obs-rtsp-1",
            "rtsp",
            "rtsp",
            {"url": "rtsp://10.0.0.5:554/stream1", "codec": "h264"},
            0.9,
        ),
        _observation(
            "obs-vendor-1",
            "dvrip",
            "vendor_api",
            {"api": "/cgi-bin/magicBox.cgi", "vendor": "Dahua"},
        ),
        _observation(
            "obs-recorder-1",
            "http",
            "recorder",
            {"channels": 4, "playback": "true"},
        ),
    ]


class GuardSource:
    """Observation source that fails loudly if anything tries to probe."""

    def __init__(self, observations: list[Any]) -> None:
        self._observations = observations
        self.observation_calls = 0
        self.probe_calls = 0

    def observations(self, asset_id: str) -> list[Any]:
        self.observation_calls += 1
        return list(self._observations)

    def probe(self, asset_id: str) -> list[Any]:
        self.probe_calls += 1
        raise AssertionError("the protocol inspector must never probe")


# ------------------------------------------------------------------ stored data
def test_observations_are_grouped_into_sections() -> None:
    screen = ProtocolInspectorScreen("cam-1", _observations())
    assert "obs-onvif-1" in "\n".join(screen.section_lines("ONVIF services"))
    assert "obs-rtsp-1" in "\n".join(screen.section_lines("RTSP streams"))
    assert "obs-vendor-1" in "\n".join(screen.section_lines("Vendor API"))
    assert "obs-recorder-1" in "\n".join(screen.section_lines("Recorder capabilities"))
    assert screen.section_lines("Other observations") == []


def test_attributes_are_rendered_as_sorted_key_value_pairs() -> None:
    screen = ProtocolInspectorScreen("cam-1", _observations())
    lines = screen.section_lines("ONVIF services")
    assert any("endpoint=/onvif/device_service" in line for line in lines)
    assert any("services=device,media,ptz" in line for line in lines)


def test_mapping_observations_are_supported() -> None:
    screen = ProtocolInspectorScreen(
        "cam-1",
        [
            {
                "observation_id": "obs-rtsp-2",
                "asset_id": "cam-1",
                "protocol": "rtsp",
                "source_module": "rtsp",
                "attributes": {"url": "rtsp://10.0.0.5:554/sub"},
            }
        ],
    )
    assert "obs-rtsp-2" in "\n".join(screen.section_lines("RTSP streams"))


# ------------------------------------------------------------------ render/focus
def test_render_shows_all_section_headers() -> None:
    screen = ProtocolInspectorScreen("cam-1", _observations())
    lines = screen.render(100, 30)
    text = "\n".join(lines)
    for section in SECTIONS:
        assert section in text
    assert all(len(line) <= 100 for line in lines)


def test_focus_moves_between_sections() -> None:
    screen = ProtocolInspectorScreen("cam-1", _observations())
    assert screen.focused == "ONVIF services"
    screen.handle_key("l")
    assert screen.focused == "RTSP streams"
    screen.handle_key("l")
    assert screen.focused == "Vendor API"
    screen.handle_key("h")
    assert screen.focused == "RTSP streams"


def test_narrow_render_shows_only_the_focused_section() -> None:
    screen = ProtocolInspectorScreen("cam-1", _observations())
    lines = screen.render(60, 20)
    text = "\n".join(lines)
    assert "ONVIF services" in text
    assert "RTSP streams (" not in text
    assert all(len(line) <= 60 for line in lines)
    screen.handle_key("l")
    text = "\n".join(screen.render(60, 20))
    assert "RTSP streams" in text
    assert "obs-rtsp-1" in text
    assert "ONVIF services (" not in text


def test_scrolling_within_the_focused_section() -> None:
    many = [
        _observation(f"obs-onvif-{index}", "onvif", "onvif", {"index": index})
        for index in range(10)
    ]
    screen = ProtocolInspectorScreen("cam-1", many)
    assert screen.item_count == 20  # header + attributes per observation
    assert screen.selected == 0
    screen.handle_key("j")
    assert screen.selected == 1
    screen.handle_key("G")
    assert screen.selected == screen.item_count - 1
    screen.handle_key("g")
    assert screen.selected == 0
    screen.handle_key("l")  # no other non-empty section: focus stays put
    assert screen.focused == "ONVIF services"


def test_resize_keeps_rendering_within_bounds() -> None:
    screen = ProtocolInspectorScreen("cam-1", _observations())
    wide = screen.render(120, 40)
    narrow = screen.render(40, 10)
    assert all(len(line) <= 120 for line in wide)
    assert all(len(line) <= 40 for line in narrow)
    assert len(narrow) <= 10


def test_empty_observations_render_placeholder() -> None:
    text = "\n".join(ProtocolInspectorScreen("cam-1").render(100, 20))
    assert "no stored observations" in text


# ------------------------------------------------------------------ never probes
def test_constructor_reads_the_source_without_probing() -> None:
    source = GuardSource(_observations())
    screen = ProtocolInspectorScreen("cam-1", source=source)
    assert source.observation_calls == 1
    assert source.probe_calls == 0
    screen.render(100, 30)
    assert source.probe_calls == 0


def test_refresh_never_reprobes_or_reloads() -> None:
    source = GuardSource(_observations())
    screen = ProtocolInspectorScreen("cam-1", source=source)
    assert screen.handle_key("r") is Action.REFRESH
    screen.render(100, 30)
    assert source.probe_calls == 0
    assert source.observation_calls == 1


def test_load_replaces_observations_from_already_stored_data() -> None:
    source = GuardSource(_observations())
    screen = ProtocolInspectorScreen("cam-1", source=source)
    replacement = [_observation("obs-new", "rtsp", "rtsp", {"url": "rtsp://10.0.0.5/new"})]
    screen.load(source.observations("cam-1"))
    assert source.observation_calls == 2
    assert source.probe_calls == 0
    assert screen.section_lines("RTSP streams")
    screen.load(replacement)
    assert "obs-new" in "\n".join(screen.section_lines("RTSP streams"))


def test_help_overlay() -> None:
    screen = ProtocolInspectorScreen("cam-1", _observations())
    screen.handle_key("?")
    assert any("next / previous row" in line for line in screen.render(100, 30))
