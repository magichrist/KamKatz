"""Host environment facts used by the replay preflight.

The preflight never trusts an interface name: it needs the interface's stable
identity, addresses, route table, default gateway, VPN interfaces, Wi-Fi
uplink state and bridge membership.  :class:`SystemEnvironmentProvider` reads
those facts from the operating system with argv-array commands (never a shell)
and bounded timeouts; a fact it cannot read is reported as unknown rather than
invented.  Tests inject a fake provider instead of touching the host.
"""

from __future__ import annotations

import re
import socket
import subprocess
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

from kamkatz.network.capture.interfaces import InterfaceInfo, inventory, platform_name

__all__ = [
    "CommandRunner",
    "LabEnvironment",
    "LabEnvironmentProvider",
    "RouteEntry",
    "SystemEnvironmentProvider",
    "parse_ifconfig_addresses",
    "parse_ifconfig_bridge_members",
    "parse_ip_routes",
    "parse_netstat_routes",
]

#: A command runner takes an argv array and a timeout and returns stdout.
CommandRunner = Callable[[list[str], float], str]

_SUBPROCESS_TIMEOUT = 5.0
_VPN_PREFIXES = ("tun", "tap", "utun", "wg", "ipsec", "ppp", "tailscale", "zt")
_FLAGS_RE = re.compile(r"^[UGSHRCWbcilmsdXe]+$")


@dataclass(frozen=True, slots=True)
class RouteEntry:
    """One route-table row, parsed without interpreting it."""

    destination: str
    gateway: str = ""
    interface: str = ""
    flags: str = ""

    @property
    def is_default(self) -> bool:
        """Whether this entry is the default route."""
        return self.destination in {"default", "0.0.0.0/0", "::/0"}


@dataclass(frozen=True, slots=True)
class LabEnvironment:
    """Facts about one host interface relevant to isolation preflight.

    ``wifi_uplink`` is ``None`` when the platform cannot say: unknown is not
    the same as "no" and the preflight fails closed on it.  ``routes`` holds
    the parsed route rows as text for the report; ``route_table_read`` records
    whether the table was actually available.
    """

    interface_name: str
    interface_stable_id: str
    mac: str = ""
    addresses: tuple[str, ...] = ()
    default_route: bool = False
    default_gateway: str = ""
    routes: tuple[str, ...] = ()
    vpn_interfaces: tuple[str, ...] = ()
    wifi_uplink: bool | None = None
    bridge_membership: tuple[str, ...] = ()
    platform: str = ""
    management_interfaces: tuple[str, ...] = ()
    route_table_read: bool = True

    def __post_init__(self) -> None:
        if not isinstance(self.interface_name, str) or not self.interface_name.strip():
            raise ValueError("interface_name must be a non-empty string")
        if not isinstance(self.interface_stable_id, str) or not self.interface_stable_id.strip():
            raise ValueError("interface_stable_id must be a non-empty string")
        for label in (
            "addresses",
            "routes",
            "vpn_interfaces",
            "bridge_membership",
            "management_interfaces",
        ):
            object.__setattr__(self, label, tuple(getattr(self, label) or ()))

    def to_dict(self) -> dict[str, object]:
        return {
            "interface_name": self.interface_name,
            "interface_stable_id": self.interface_stable_id,
            "mac": self.mac,
            "addresses": list(self.addresses),
            "default_route": self.default_route,
            "default_gateway": self.default_gateway,
            "routes": list(self.routes),
            "vpn_interfaces": list(self.vpn_interfaces),
            "wifi_uplink": self.wifi_uplink,
            "bridge_membership": list(self.bridge_membership),
            "platform": self.platform,
            "management_interfaces": list(self.management_interfaces),
            "route_table_read": self.route_table_read,
        }

    def topology_signature(self) -> tuple[object, ...]:
        """Comparable summary used to detect drift during a replay run."""
        return (
            self.interface_name,
            self.interface_stable_id,
            self.mac,
            self.addresses,
            self.default_route,
            self.default_gateway,
            self.routes,
            self.vpn_interfaces,
            self.wifi_uplink,
            self.bridge_membership,
            self.management_interfaces,
            self.route_table_read,
        )


class LabEnvironmentProvider(Protocol):
    """Source of :class:`LabEnvironment` facts for one interface selector."""

    def facts(self, interface_selector: str) -> LabEnvironment:
        """Return the current facts for ``interface_selector``."""
        ...


# ---------------------------------------------------------------------- parsers


def parse_netstat_routes(text: str) -> tuple[RouteEntry, ...]:
    """Parse macOS/BSD ``netstat -rn`` output into route entries."""
    entries: list[RouteEntry] = []
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith(("Routing tables", "Internet:", "Internet6:")):
            continue
        parts = stripped.split()
        if len(parts) < 3 or parts[0] == "Destination":
            continue
        destination, gateway = parts[0], parts[1]
        flags = ""
        interface = ""
        if len(parts) >= 3 and _FLAGS_RE.fullmatch(parts[2]):
            flags = parts[2]
        for token in reversed(parts[2:]):
            if not _FLAGS_RE.fullmatch(token):
                interface = token
                break
        entries.append(
            RouteEntry(destination=destination, gateway=gateway, interface=interface, flags=flags)
        )
    return tuple(entries)


def parse_ip_routes(text: str) -> tuple[RouteEntry, ...]:
    """Parse Linux ``ip route show`` output into route entries."""
    entries: list[RouteEntry] = []
    for line in text.splitlines():
        parts = line.strip().split()
        if not parts:
            continue
        destination = parts[0]
        gateway = ""
        interface = ""
        if "via" in parts:
            position = parts.index("via")
            if position + 1 < len(parts):
                gateway = parts[position + 1]
        if "dev" in parts:
            position = parts.index("dev")
            if position + 1 < len(parts):
                interface = parts[position + 1]
        entries.append(RouteEntry(destination=destination, gateway=gateway, interface=interface))
    return tuple(entries)


def parse_ifconfig_addresses(text: str) -> tuple[str, ...]:
    """Extract IPv4/IPv6 addresses from one ``ifconfig`` interface block."""
    addresses: list[str] = []
    for line in text.splitlines():
        stripped = line.strip()
        for prefix in ("inet ", "inet6 "):
            if stripped.startswith(prefix):
                parts = stripped.split()
                if len(parts) >= 2:
                    addresses.append(parts[1].split("%", 1)[0])
    return tuple(addresses)


def parse_ifconfig_bridge_members(text: str) -> dict[str, tuple[str, ...]]:
    """Map bridge interface names to their member interfaces from ``ifconfig``."""
    bridges: dict[str, list[str]] = {}
    current = ""
    for line in text.splitlines():
        header = re.match(r"^(bridge\d+):", line)
        if header:
            current = header.group(1)
            bridges.setdefault(current, [])
            continue
        member = re.match(r"^\s+member:\s+(\S+)", line)
        if member and current:
            bridges[current].append(member.group(1))
    return {name: tuple(members) for name, members in bridges.items()}


# ---------------------------------------------------------------------- system provider


def _run(argv: list[str], timeout: float) -> str:
    """Run a read-only argv command; never uses a shell."""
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


class SystemEnvironmentProvider:
    """Reads real host facts through argv-array commands with bounded timeouts."""

    def __init__(
        self,
        *,
        runner: CommandRunner | None = None,
        timeout: float = _SUBPROCESS_TIMEOUT,
        inventory_fn: Callable[[], tuple[InterfaceInfo, ...]] = inventory,
    ) -> None:
        self._runner = runner or _run
        self._timeout = timeout
        self._inventory = inventory_fn

    # ------------------------------------------------------------------ helpers
    def _command(self, argv: list[str]) -> str:
        return self._runner(argv, self._timeout)

    def _route_entries(self, platform: str) -> tuple[RouteEntry, ...]:
        if platform == "linux":
            return parse_ip_routes(self._command(["ip", "route", "show"]))
        if platform == "darwin":
            return parse_netstat_routes(self._command(["netstat", "-rn", "-f", "inet"]))
        return ()

    def _interface_names(self) -> tuple[str, ...]:
        try:
            return tuple(name for _index, name in socket.if_nameindex())
        except OSError:
            return ()

    def _bridge_membership(self, platform: str, interface_name: str) -> tuple[str, ...]:
        if platform == "linux":
            master = Path(f"/sys/class/net/{interface_name}/master")
            try:
                return (master.resolve().name,) if master.exists() else ()
            except OSError:
                return ()
        if platform == "darwin":
            bridges = parse_ifconfig_bridge_members(self._command(["ifconfig"]))
            return tuple(name for name, members in bridges.items() if interface_name in members)
        return ()

    # ------------------------------------------------------------------ protocol
    def facts(self, interface_selector: str) -> LabEnvironment:
        """Inspect the host and return facts for ``interface_selector``.

        Only read-only commands run; no socket is opened for transmission and
        no interface state is changed.
        """
        interfaces = self._inventory()
        resolved: InterfaceInfo | None = None
        for info in interfaces:
            if info.stable_id == interface_selector or info.name == interface_selector:
                resolved = info
                break
        if resolved is None:
            available = ", ".join(f"{item.name} ({item.stable_id})" for item in interfaces)
            raise ValueError(f"no interface matches {interface_selector!r}; available: {available}")
        platform = platform_name()
        entries = self._route_entries(platform)
        default = next(
            (entry for entry in entries if entry.is_default and entry.interface == resolved.name),
            None,
        )
        default_any = default or next((entry for entry in entries if entry.is_default), None)
        default_route = default is not None
        default_gateway = default_any.gateway if default_any is not None else ""
        names = self._interface_names()
        vpn = tuple(name for name in names if name.startswith(_VPN_PREFIXES))
        management = tuple(
            dict.fromkeys(
                [entry.interface for entry in entries if entry.is_default and entry.interface] + list(vpn)
            )
        )
        wifi = (
            None
            if resolved.is_wireless is None
            else bool(resolved.is_wireless and default_route)
        )
        return LabEnvironment(
            interface_name=resolved.name,
            interface_stable_id=resolved.stable_id,
            mac=resolved.mac,
            addresses=resolved.addresses,
            default_route=default_route,
            default_gateway=default_gateway,
            routes=tuple(
                f"{entry.destination} via {entry.gateway} dev {entry.interface}".strip()
                for entry in entries
            ),
            vpn_interfaces=vpn,
            wifi_uplink=wifi,
            bridge_membership=self._bridge_membership(platform, resolved.name),
            platform=platform,
            management_interfaces=management,
            route_table_read=bool(entries),
        )
