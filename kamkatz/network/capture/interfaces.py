"""Read-only capture interface inventory.

Only standard-library facilities are used: ``socket.if_nameindex`` for names
and indexes, ``/sys/class/net`` on Linux and argv-array ``ifconfig`` calls with
a bounded timeout on macOS.  This module never opens a capture handle, creates
a socket or changes interface state, and a missing platform tool degrades to
an honest "unknown" instead of an invented value.

Stable identifiers are derived from the hardware address when one is known,
because interface names (``en0``, ``eth0``) are transient across reboots and
USB re-plugs.
"""

from __future__ import annotations

import ipaddress
import socket
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

from .models import CaptureInterfaceError

__all__ = [
    "DEFAULT_LINK_TYPE",
    "InterfaceInfo",
    "inventory",
    "platform_name",
    "resolve_interface",
]

#: DLT_EN10MB - what almost every NIC exposes to a capture handle.
DEFAULT_LINK_TYPE = 1

_SYS_CLASS_NET = Path("/sys/class/net")
_SUBPROCESS_TIMEOUT = 5.0


@dataclass(frozen=True, slots=True)
class InterfaceInfo:
    """One capture-capable interface as discovered on this host.

    ``is_up`` and ``is_wireless`` are ``None`` when the platform does not
    expose that fact: unknown is not the same as "no".
    """

    stable_id: str
    name: str
    index: int
    mac: str = ""
    addresses: tuple[str, ...] = ()
    is_up: bool | None = None
    is_wireless: bool | None = None
    link_type_hint: int = DEFAULT_LINK_TYPE
    platform: str = ""

    def __post_init__(self) -> None:
        if not self.stable_id:
            raise CaptureInterfaceError("interface stable_id must not be empty")
        if not self.name:
            raise CaptureInterfaceError("interface name must not be empty")
        if isinstance(self.index, bool) or not isinstance(self.index, int) or self.index < 0:
            raise CaptureInterfaceError("interface index must be a non-negative integer")
        if not isinstance(self.addresses, tuple):
            object.__setattr__(self, "addresses", tuple(self.addresses))
        if (
            isinstance(self.link_type_hint, bool)
            or not isinstance(self.link_type_hint, int)
            or self.link_type_hint < 0
        ):
            raise CaptureInterfaceError("link_type_hint must be a non-negative integer")

    def to_dict(self) -> dict[str, object]:
        return {
            "stable_id": self.stable_id,
            "name": self.name,
            "index": self.index,
            "mac": self.mac,
            "addresses": list(self.addresses),
            "is_up": self.is_up,
            "is_wireless": self.is_wireless,
            "link_type_hint": self.link_type_hint,
            "platform": self.platform,
        }


@dataclass(frozen=True, slots=True)
class _Snapshot:
    """Platform-specific facts for one interface."""

    mac: str = ""
    addresses: tuple[str, ...] = ()
    is_up: bool | None = None
    is_wireless: bool | None = None
    link_type_hint: int = DEFAULT_LINK_TYPE


def platform_name() -> str:
    """Normalized platform family: ``linux``, ``darwin``, ``windows`` or raw."""
    if sys.platform.startswith("linux"):
        return "linux"
    if sys.platform == "darwin":
        return "darwin"
    if sys.platform in {"win32", "cygwin", "msys"}:
        return "windows"
    return sys.platform


def _read_text(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def _run(argv: list[str], *, timeout: float = _SUBPROCESS_TIMEOUT) -> str:
    """Run a read-only argv command with a timeout; never use a shell."""
    try:
        completed = subprocess.run(
            argv,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return ""
    return completed.stdout or ""


def _parse_ifconfig(output: str) -> _Snapshot:
    mac = ""
    addresses: list[str] = []
    is_up: bool | None = None
    is_wireless: bool | None = None
    for line in output.splitlines():
        stripped = line.strip()
        if stripped.startswith("ether "):
            parts = stripped.split()
            if len(parts) >= 2:
                mac = parts[1].lower()
        elif stripped.startswith("inet "):
            parts = stripped.split()
            if len(parts) >= 2:
                addresses.append(parts[1])
        elif stripped.startswith("inet6 "):
            parts = stripped.split()
            if len(parts) >= 2:
                addresses.append(parts[1].split("%", 1)[0])
        elif stripped.startswith("status: "):
            is_up = stripped.split(":", 1)[1].strip() == "active"
        elif stripped.startswith("media:") and "802.11" in stripped:
            is_wireless = True
    return _Snapshot(
        mac=mac,
        addresses=tuple(addresses),
        is_up=is_up,
        is_wireless=is_wireless,
    )


def _snapshot_linux(name: str) -> _Snapshot:
    base = _SYS_CLASS_NET / name
    mac = _read_text(base / "address").strip().lower()
    operstate = _read_text(base / "operstate").strip().lower()
    if operstate == "up":
        is_up: bool | None = True
    elif operstate in {"down", "lowerlayerdown", "dormant", "notpresent", "testing"}:
        is_up = False
    else:  # e.g. "unknown" on loopback: do not invent a state
        is_up = None
    is_wireless = (base / "wireless").exists() or name.startswith(("wlan", "wl"))
    addresses: list[str] = []
    for line in _read_text(Path("/proc/net/if_inet6")).splitlines():
        parts = line.split()
        if len(parts) >= 6 and parts[5] == name:
            try:
                addresses.append(str(ipaddress.IPv6Address(parts[0])))
            except ValueError:
                continue
    # IPv4 needs an ioctl or a helper on Linux; only use ifconfig when present.
    ifconfig = _run(["ifconfig", name])
    if ifconfig:
        for address in _parse_ifconfig(ifconfig).addresses:
            if ":" not in address and address not in addresses:
                addresses.append(address)
    return _Snapshot(
        mac=mac,
        addresses=tuple(addresses),
        is_up=is_up,
        is_wireless=is_wireless,
        link_type_hint=DEFAULT_LINK_TYPE,
    )


def _snapshot_macos(name: str) -> _Snapshot:
    snapshot = _parse_ifconfig(_run(["ifconfig", name]))
    link_type = 0 if name.startswith("lo") else DEFAULT_LINK_TYPE
    return _Snapshot(
        mac=snapshot.mac,
        addresses=snapshot.addresses,
        is_up=snapshot.is_up,
        is_wireless=snapshot.is_wireless,
        link_type_hint=link_type,
    )


def _snapshot(name: str, platform: str) -> _Snapshot:
    if platform == "linux":
        return _snapshot_linux(name)
    if platform == "darwin":
        return _snapshot_macos(name)
    return _Snapshot()


def _stable_id(name: str, mac: str, platform: str) -> str:
    normalized = mac.strip().lower().replace("-", ":")
    if normalized and normalized != "00:00:00:00:00:00":
        return "mac-" + normalized.replace(":", "")
    return f"if-{platform}-{name}"


def inventory() -> tuple[InterfaceInfo, ...]:
    """Enumerate local interfaces without opening any capture handle."""
    try:
        pairs = socket.if_nameindex()
    except OSError as exc:
        raise CaptureInterfaceError(f"cannot enumerate interfaces: {exc}") from exc
    platform = platform_name()
    result: list[InterfaceInfo] = []
    for index, name in sorted(pairs):
        snapshot = _snapshot(name, platform)
        result.append(
            InterfaceInfo(
                stable_id=_stable_id(name, snapshot.mac, platform),
                name=name,
                index=index,
                mac=snapshot.mac,
                addresses=snapshot.addresses,
                is_up=snapshot.is_up,
                is_wireless=snapshot.is_wireless,
                link_type_hint=snapshot.link_type_hint,
                platform=platform,
            )
        )
    return tuple(result)


def resolve_interface(
    selector: str, interfaces: tuple[InterfaceInfo, ...] | None = None
) -> InterfaceInfo:
    """Resolve ``selector`` by stable id first, then by exact interface name."""
    if not isinstance(selector, str) or not selector.strip():
        raise CaptureInterfaceError("interface selector must be a non-empty string")
    candidates = interfaces if interfaces is not None else inventory()
    for info in candidates:
        if info.stable_id == selector:
            return info
    for info in candidates:
        if info.name == selector:
            return info
    available = ", ".join(f"{info.name} ({info.stable_id})" for info in candidates) or "none"
    raise CaptureInterfaceError(
        f"no capture interface matches {selector!r}; available: {available}"
    )
