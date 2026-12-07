"""Code-only tests for the read-only interface inventory."""

from __future__ import annotations

import pytest

from kamkatz.network.capture import interfaces as interfaces_module
from kamkatz.network.capture.interfaces import (
    InterfaceInfo,
    _Snapshot,
    inventory,
    platform_name,
    resolve_interface,
)
from kamkatz.network.capture.models import CaptureInterfaceError

IFCONFIG_SAMPLE = """\
en0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500
\tether aa:bb:cc:dd:ee:ff
\tinet6 fe80::1c2d:3e4f%en0 prefixlen 64 secured scopeid 0x4
\tinet 192.0.2.10 netmask 0xffffff00 broadcast 192.0.2.255
\tmedia: autoselect
\tstatus: active
"""

IFCONFIG_WIFI = """\
en1: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500
\tether 11:22:33:44:55:66
\tmedia: IEEE 802.11 autoselect (802.11a)
\tstatus: active
"""


def _fake_snapshot(name: str, platform: str) -> _Snapshot:
    if name == "eth0":
        return _Snapshot(
            mac="AA:BB:CC:DD:EE:FF",
            addresses=("192.0.2.5",),
            is_up=True,
            is_wireless=False,
            link_type_hint=1,
        )
    return _Snapshot(addresses=("127.0.0.1",), is_up=False, is_wireless=None)


def test_inventory_shape_with_mocked_platform(monkeypatch):
    monkeypatch.setattr(interfaces_module.socket, "if_nameindex", lambda: [(2, "lo"), (1, "eth0")])
    monkeypatch.setattr(interfaces_module, "platform_name", lambda: "linux")
    monkeypatch.setattr(interfaces_module, "_snapshot", _fake_snapshot)
    infos = inventory()
    assert [info.name for info in infos] == ["eth0", "lo"]  # sorted by index
    first, second = infos
    assert first.stable_id == "mac-aabbccddeeff"
    assert first.mac == "AA:BB:CC:DD:EE:FF"
    assert first.addresses == ("192.0.2.5",)
    assert first.is_up is True
    assert first.platform == "linux"
    assert second.stable_id == "if-linux-lo"
    assert second.is_wireless is None


def test_inventory_failure_is_a_capture_interface_error(monkeypatch):
    def boom():
        raise OSError("no interfaces")

    monkeypatch.setattr(interfaces_module.socket, "if_nameindex", boom)
    with pytest.raises(CaptureInterfaceError):
        inventory()


def test_resolve_by_stable_id_and_name(monkeypatch):
    monkeypatch.setattr(interfaces_module.socket, "if_nameindex", lambda: [(1, "eth0")])
    monkeypatch.setattr(interfaces_module, "platform_name", lambda: "linux")
    monkeypatch.setattr(interfaces_module, "_snapshot", _fake_snapshot)
    by_id = resolve_interface("mac-aabbccddeeff")
    by_name = resolve_interface("eth0")
    assert by_id == by_name
    assert by_id.name == "eth0"


def test_resolve_unknown_and_empty_selector(monkeypatch):
    infos = (
        InterfaceInfo(
            stable_id="mac-aabbccddeeff", name="eth0", index=1, platform="linux"
        ),
    )
    with pytest.raises(CaptureInterfaceError) as excinfo:
        resolve_interface("wlan9", infos)
    assert "eth0" in str(excinfo.value)
    with pytest.raises(CaptureInterfaceError):
        resolve_interface("   ", infos)


def test_parse_ifconfig_extracts_facts():
    snapshot = interfaces_module._parse_ifconfig(IFCONFIG_SAMPLE)
    assert snapshot.mac == "aa:bb:cc:dd:ee:ff"
    assert "192.0.2.10" in snapshot.addresses
    assert "fe80::1c2d:3e4f" in snapshot.addresses  # scope id stripped
    assert snapshot.is_up is True
    wifi = interfaces_module._parse_ifconfig(IFCONFIG_WIFI)
    assert wifi.is_wireless is True


def test_stable_id_ignores_all_zero_mac():
    assert interfaces_module._stable_id("lo", "00:00:00:00:00:00", "linux") == "if-linux-lo"
    assert interfaces_module._stable_id("en0", "aa-bb-cc-dd-ee-ff", "darwin") == (
        "mac-aabbccddeeff"
    )


@pytest.mark.parametrize(
    ("platform", "expected"),
    [("linux", "linux"), ("darwin", "darwin"), ("win32", "windows"), ("freebsd13", "freebsd13")],
)
def test_platform_name_normalization(monkeypatch, platform, expected):
    monkeypatch.setattr(interfaces_module.sys, "platform", platform)
    assert platform_name() == expected


def test_interface_info_rejects_empty_identity():
    with pytest.raises(CaptureInterfaceError):
        InterfaceInfo(stable_id="", name="eth0", index=1)
    with pytest.raises(CaptureInterfaceError):
        InterfaceInfo(stable_id="mac-x", name="", index=1)
