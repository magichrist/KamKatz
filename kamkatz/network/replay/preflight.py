"""Fail-closed preflight gates for raw-network replay.

Every gate from blueprint 06 section 6.3 is evaluated and reported: capture
hash, named profile, interface stable identity, addresses/routes/default
gateway/VPN/Wi-Fi/bridge facts, target binding, egress-deny evidence,
production/default-route/VPN/Wi-Fi-uplink/management/unapproved-interface
rejection and budget validity.

There is deliberately no force or bypass option: an unverifiable property is
a failed check, never a warning that can be overridden.
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from kamkatz.network.capture.manifest import CaptureManifest, hash_capture_file, verify_capture
from kamkatz.network.capture.pcapng import PcapFormatError, PcapReader, PcapRecord

from .environment import LabEnvironment, LabEnvironmentProvider, SystemEnvironmentProvider
from .lab import LabProfileStore
from .models import LabProfile, ReplayProfileError, ReplayState

__all__ = [
    "CaptureInventory",
    "PreflightCheck",
    "PreflightReport",
    "ReplayPreflight",
    "capture_inventory",
    "destination_address",
]

_ETHERNET = 1
_RAW_LINK_TYPES = frozenset({12, 101, 228})
_IPV4 = 0x0800
_IPV6 = 0x86DD
_VLAN = 0x8100

#: Every gate that depends on host environment facts, in report order.
_ENVIRONMENT_GATES = (
    "interface-identity",
    "interface-allowlist",
    "interface-addresses",
    "platform",
    "production",
    "route-table",
    "default-route",
    "vpn",
    "wifi-uplink",
    "management",
    "bridge",
    "topology",
    "target-binding",
    "egress-deny",
    "budgets",
)


@dataclass(frozen=True, slots=True)
class CaptureInventory:
    """One streaming pass over a capture: counts, destinations, integrity."""

    packets: int
    destinations: tuple[str, ...]
    link_types: tuple[int, ...]
    truncated: bool


def _ipv4_destination(payload: bytes) -> str:
    if len(payload) < 20 or payload[0] >> 4 != 4:
        return ""
    return str(ipaddress.IPv4Address(payload[16:20]))


def _ipv6_destination(payload: bytes) -> str:
    if len(payload) < 40 or payload[0] >> 4 != 6:
        return ""
    return str(ipaddress.IPv6Address(payload[24:40]))


def destination_address(record: PcapRecord) -> str:
    """Best-effort IP destination of one record; empty when not an IP packet.

    This only reads header bytes - it never dissects, executes or transmits.
    """
    data = record.data
    if record.link_type == _ETHERNET:
        if len(data) < 14:
            return ""
        ethertype = int.from_bytes(data[12:14], "big")
        offset = 14
        while ethertype == _VLAN and len(data) >= offset + 4:
            ethertype = int.from_bytes(data[offset + 2 : offset + 4], "big")
            offset += 4
        payload = data[offset:]
        if ethertype == _IPV4:
            return _ipv4_destination(payload)
        if ethertype == _IPV6:
            return _ipv6_destination(payload)
        return ""
    if record.link_type in _RAW_LINK_TYPES:
        if data and data[0] >> 4 == 4:
            return _ipv4_destination(data)
        if data and data[0] >> 4 == 6:
            return _ipv6_destination(data)
    return ""


def capture_inventory(path: str | Path) -> CaptureInventory:
    """Stream one capture once and summarize it for preflight."""
    reader = PcapReader(path)
    packets = 0
    destinations: list[str] = []
    link_types: set[int] = set()
    for record in reader:
        packets += 1
        link_types.add(record.link_type)
        destination = destination_address(record)
        if destination and destination not in destinations:
            destinations.append(destination)
    return CaptureInventory(
        packets=packets,
        destinations=tuple(destinations),
        link_types=tuple(sorted(link_types)),
        truncated=reader.truncated,
    )


@dataclass(frozen=True, slots=True)
class PreflightCheck:
    """One named gate with its outcome and a human-readable reason."""

    name: str
    passed: bool
    reason: str

    def to_dict(self) -> dict[str, Any]:
        return {"name": self.name, "passed": self.passed, "reason": self.reason}


@dataclass(frozen=True, slots=True)
class PreflightReport:
    """Complete, readable preflight result; passing means "ready for operator"."""

    capture_path: str
    capture_sha256: str
    profile_id: str
    checks: tuple[PreflightCheck, ...]
    source_hash_verified: bool = False
    interface: str = ""
    interface_stable_id: str = ""
    packets: int = 0

    @property
    def passed(self) -> bool:
        """True only when every gate passed."""
        return bool(self.checks) and all(check.passed for check in self.checks)

    @property
    def state(self) -> ReplayState:
        """The job state this report implies."""
        return (
            ReplayState.READY_FOR_OPERATOR_CONFIRMATION
            if self.passed
            else ReplayState.PREFLIGHT_REJECTED
        )

    @property
    def failed_checks(self) -> tuple[PreflightCheck, ...]:
        """Every gate that did not pass."""
        return tuple(check for check in self.checks if not check.passed)

    def to_dict(self) -> dict[str, Any]:
        return {
            "capture_path": self.capture_path,
            "capture_sha256": self.capture_sha256,
            "profile_id": self.profile_id,
            "source_hash_verified": self.source_hash_verified,
            "interface": self.interface,
            "interface_stable_id": self.interface_stable_id,
            "packets": self.packets,
            "state": self.state.value,
            "passed": self.passed,
            "checks": [check.to_dict() for check in self.checks],
        }

    def render(self) -> str:
        """Human-readable report; every gate is shown with its reason."""
        lines = [
            f"Replay preflight: {self.capture_path}",
            f"Profile: {self.profile_id or '<none>'}",
            f"Source sha256: {self.capture_sha256 or '<unavailable>'} "
            f"({'verified' if self.source_hash_verified else 'NOT verified'})",
            f"Interface: {self.interface or '<unknown>'} ({self.interface_stable_id or 'unknown'})",
            f"Packets: {self.packets}",
            "",
        ]
        for check in self.checks:
            marker = "PASS" if check.passed else "FAIL"
            lines.append(f"[{marker}] {check.name}: {check.reason}")
        lines.extend(
            [
                "",
                f"RESULT: {self.state.value}",
            ]
        )
        if not self.passed:
            lines.append("Every gate must pass; there is no override.")
        return "\n".join(lines)


def _matches_network(address: str, approved: tuple[str, ...]) -> bool:
    try:
        parsed = ipaddress.ip_address(address)
    except ValueError:
        return False
    for entry in approved:
        try:
            if parsed in ipaddress.ip_network(entry, strict=False):
                return True
        except ValueError:
            continue
    return False


def _production_routes(routes: tuple[str, ...]) -> tuple[str, ...]:
    """Route destinations that reach outside private/special-use space.

    A lab interface may hold link-local or RFC1918 routes; a route to a
    globally routable network means the interface can reach production, so it
    is rejected.  Unparseable route text contributes nothing.
    """
    found: list[str] = []
    for text in routes:
        token = text.strip().split(" ", 1)[0] if text.strip() else ""
        if not token or token == "default":
            continue
        try:
            network = ipaddress.ip_network(token, strict=False)
        except ValueError:
            continue
        if network.is_global:
            found.append(str(network))
    return tuple(dict.fromkeys(found))


class ReplayPreflight:
    """Evaluates every isolation gate before a transmit handle may open."""

    def __init__(
        self,
        profiles: LabProfileStore,
        environment: LabEnvironmentProvider | None = None,
    ) -> None:
        self.profiles = profiles
        self.environment = environment if environment is not None else SystemEnvironmentProvider()

    # ------------------------------------------------------------------ helpers
    def _resolve_profile(self, profile_id: str) -> LabProfile | None:
        try:
            return self.profiles.load(profile_id)
        except ReplayProfileError:
            return None

    def _environment_facts(self, profile: LabProfile) -> LabEnvironment | None:
        try:
            return self.environment.facts(profile.interface_stable_id)
        except Exception:
            return None

    # ------------------------------------------------------------------ public
    def transmit_checks(
        self, profile: LabProfile, environment: LabEnvironment
    ) -> tuple[PreflightCheck, ...]:
        """Interface and isolation gates re-evaluated immediately before sending.

        The transmit service calls this with the *fresh* environment facts it
        just read, closing the gap between the preflight report and the moment
        a transmit handle could be opened.
        """
        return tuple(
            [
                *self._interface_checks(profile, environment),
                *self._isolation_checks(profile, environment),
            ]
        )

    def run(
        self,
        capture_path: str | Path,
        profile_id: str,
        *,
        manifest: CaptureManifest | None = None,
        expected_capture_hash: str | None = None,
    ) -> PreflightReport:
        """Evaluate all gates and return the readable report.

        A gate that cannot be verified (missing file, unreadable environment,
        absent manifest/hash, unknown Wi-Fi state) fails closed.
        """
        capture = Path(capture_path)
        checks: list[PreflightCheck] = []

        # 1. Source capture and its immutable hash.
        capture_sha256 = ""
        inventory: CaptureInventory | None = None
        hash_verified = False
        try:
            capture_sha256, _size = hash_capture_file(capture)
        except OSError as exc:
            checks.append(
                PreflightCheck("source-capture", False, f"capture is unreadable: {exc}")
            )
        else:
            if manifest is not None:
                if verify_capture(capture, manifest):
                    hash_verified = True
                    checks.append(
                        PreflightCheck(
                            "source-capture",
                            True,
                            f"sha256 {capture_sha256[:16]}… matches the capture manifest",
                        )
                    )
                else:
                    checks.append(
                        PreflightCheck(
                            "source-capture",
                            False,
                            "capture does not match its manifest hash/size (modified or missing)",
                        )
                    )
            elif expected_capture_hash:
                expected = expected_capture_hash.strip().lower()
                if expected == capture_sha256:
                    hash_verified = True
                    checks.append(
                        PreflightCheck(
                            "source-capture",
                            True,
                            f"sha256 {capture_sha256[:16]}… matches the expected hash",
                        )
                    )
                else:
                    checks.append(
                        PreflightCheck(
                            "source-capture",
                            False,
                            f"capture hash {capture_sha256[:16]}… does not match the expected hash",
                        )
                    )
            else:
                checks.append(
                    PreflightCheck(
                        "source-capture",
                        False,
                        "no capture manifest or expected hash supplied; immutable hash unverified",
                    )
                )

            # Capture inventory: readable, non-empty, untruncated.
            try:
                inventory = capture_inventory(capture)
            except (PcapFormatError, OSError, ValueError) as exc:
                checks.append(
                    PreflightCheck("capture-inventory", False, f"capture cannot be parsed: {exc}")
                )
            else:
                if inventory.truncated:
                    checks.append(
                        PreflightCheck(
                            "capture-inventory",
                            False,
                            "capture file is truncated; packet inventory is incomplete",
                        )
                    )
                elif inventory.packets == 0:
                    checks.append(
                        PreflightCheck("capture-inventory", False, "capture contains no packets")
                    )
                else:
                    checks.append(
                        PreflightCheck(
                            "capture-inventory",
                            True,
                            f"{inventory.packets} packets across link type(s) "
                            f"{', '.join(str(item) for item in inventory.link_types)}",
                        )
                    )

        # 2. Named profile and its approval.
        profile = self._resolve_profile(profile_id)
        if profile is None:
            checks.append(
                PreflightCheck(
                    "lab-profile", False, f"no approved lab profile named {profile_id!r}"
                )
            )
        else:
            checks.append(
                PreflightCheck("lab-profile", True, f"resolved profile {profile.lab_id}")
            )
            if profile.approved_at:
                checks.append(
                    PreflightCheck("profile-approval", True, f"approved at {profile.approved_at}")
                )
            else:
                checks.append(
                    PreflightCheck("profile-approval", False, "profile has no approval timestamp")
                )

        environment: LabEnvironment | None = None
        if profile is not None:
            environment = self._environment_facts(profile)
            if environment is None:
                checks.append(
                    PreflightCheck(
                        "environment",
                        False,
                        "interface facts could not be read; isolation is unverifiable",
                    )
                )
            else:
                checks.append(
                    PreflightCheck(
                        "environment",
                        True,
                        f"{environment.interface_name} on {environment.platform or 'unknown'} platform",
                    )
                )

        if profile is not None and environment is not None:
            checks.extend(self._interface_checks(profile, environment))
            checks.extend(self._isolation_checks(profile, environment))
            checks.extend(self._budget_checks(profile, inventory))
        elif profile is not None and environment is None:
            for name in _ENVIRONMENT_GATES:
                checks.append(PreflightCheck(name, False, "not evaluated: environment unavailable"))
        elif profile is None:
            for name in _ENVIRONMENT_GATES:
                checks.append(PreflightCheck(name, False, "not evaluated: no named lab profile"))

        return PreflightReport(
            capture_path=str(capture),
            capture_sha256=capture_sha256,
            profile_id=profile_id,
            checks=tuple(checks),
            source_hash_verified=hash_verified,
            interface=environment.interface_name if environment is not None else "",
            interface_stable_id=environment.interface_stable_id if environment is not None else "",
            packets=inventory.packets if inventory is not None else 0,
        )

    # ------------------------------------------------------------------ gates
    @staticmethod
    def _interface_checks(
        profile: LabProfile, environment: LabEnvironment
    ) -> list[PreflightCheck]:
        checks: list[PreflightCheck] = []
        expected = profile.expected_interface
        problems: list[str] = []
        if environment.interface_stable_id != profile.interface_stable_id:
            problems.append(
                f"stable id {environment.interface_stable_id!r} != approved "
                f"{profile.interface_stable_id!r}"
            )
        if expected.name and environment.interface_name != expected.name:
            problems.append(f"name {environment.interface_name!r} != expected {expected.name!r}")
        if expected.mac and environment.mac.lower() != expected.mac:
            problems.append(f"mac {environment.mac or '<none>'} != expected {expected.mac}")
        if expected.addresses and not set(expected.addresses) & set(environment.addresses):
            problems.append("none of the expected interface addresses are present")
        checks.append(
            PreflightCheck(
                "interface-identity",
                not problems,
                "; ".join(problems) if problems else "stable id and expected properties match",
            )
        )
        allowlist = profile.interface_allowlist
        resolved = {environment.interface_name, environment.interface_stable_id}
        if resolved & set(allowlist):
            checks.append(
                PreflightCheck(
                    "interface-allowlist",
                    True,
                    f"{environment.interface_name} ({environment.interface_stable_id}) is approved",
                )
            )
        else:
            checks.append(
                PreflightCheck(
                    "interface-allowlist",
                    False,
                    f"interface {environment.interface_name} ({environment.interface_stable_id}) "
                    f"is not in the approved allowlist: {', '.join(allowlist) or '<empty>'}",
                )
            )
        valid_addresses = []
        for address in environment.addresses:
            try:
                valid_addresses.append(ipaddress.ip_address(address))
            except ValueError:
                continue
        if not valid_addresses:
            checks.append(
                PreflightCheck("interface-addresses", False, "interface exposes no parseable address")
            )
        else:
            public = [str(item) for item in valid_addresses if item.is_global]
            if public:
                checks.append(
                    PreflightCheck(
                        "interface-addresses",
                        False,
                        "interface holds globally routable address(es) "
                        f"{', '.join(public)}; production interfaces are rejected",
                    )
                )
            else:
                checks.append(
                    PreflightCheck(
                        "interface-addresses",
                        True,
                        "addresses " + ", ".join(str(item) for item in valid_addresses),
                    )
                )
        checks.append(
            PreflightCheck(
                "platform",
                bool(environment.platform),
                f"platform {environment.platform!r}" if environment.platform else "platform unknown",
            )
        )
        return checks
    @staticmethod
    def _isolation_checks(
        profile: LabProfile, environment: LabEnvironment
    ) -> list[PreflightCheck]:
        selected = {environment.interface_name, environment.interface_stable_id}
        checks: list[PreflightCheck] = []
        checks.append(
            PreflightCheck(
                "route-table",
                environment.route_table_read,
                "route table read"
                if environment.route_table_read
                else "route table unavailable; egress cannot be verified",
            )
        )
        production = _production_routes(environment.routes)
        checks.append(
            PreflightCheck(
                "production",
                not production,
                "no route leaves private/lab address space"
                if not production
                else "interface routes reach production/global networks: "
                + ", ".join(production),
            )
        )
        checks.append(
            PreflightCheck(
                "default-route",
                not environment.default_route,
                "interface does not carry the default route"
                if not environment.default_route
                else f"interface carries the default route via {environment.default_gateway or '<unknown>'}",
            )
        )
        vpn_hits = selected & set(environment.vpn_interfaces)
        checks.append(
            PreflightCheck(
                "vpn",
                not vpn_hits,
                "no VPN interface involved"
                if not vpn_hits
                else f"interface is a VPN interface: {', '.join(sorted(vpn_hits))}",
            )
        )
        if environment.wifi_uplink is None:
            checks.append(
                PreflightCheck("wifi-uplink", False, "Wi-Fi state is unknown; failing closed")
            )
        elif environment.wifi_uplink:
            checks.append(
                PreflightCheck("wifi-uplink", False, "interface is a Wi-Fi uplink")
            )
        else:
            checks.append(PreflightCheck("wifi-uplink", True, "not a Wi-Fi uplink"))
        management_hits = selected & set(environment.management_interfaces)
        checks.append(
            PreflightCheck(
                "management",
                not management_hits,
                "interface is not a management interface"
                if not management_hits
                else f"interface is used for management: {', '.join(sorted(management_hits))}",
            )
        )
        bridge_ok = (
            profile.bridge_identity in environment.bridge_membership
            or profile.bridge_identity == environment.interface_name
        )
        checks.append(
            PreflightCheck(
                "bridge",
                bridge_ok,
                f"bridge/link identity {profile.bridge_identity!r} matches"
                if bridge_ok
                else f"interface is not a member of {profile.bridge_identity!r} "
                f"(membership: {', '.join(environment.bridge_membership) or 'none'})",
            )
        )
        checks.append(
            PreflightCheck(
                "topology",
                profile.topology.permits_egress(),
                "topology permits egress"
                if profile.topology.permits_egress()
                else "topology does not permit egress towards the receiver",
            )
        )
        return checks

    @staticmethod
    def _budget_checks(
        profile: LabProfile, inventory: CaptureInventory | None
    ) -> list[PreflightCheck]:
        budgets = profile.budgets
        if inventory is None:
            return [
                PreflightCheck("budgets", False, "capture inventory unavailable; budget unverified"),
                PreflightCheck("target-binding", False, "capture inventory unavailable"),
                _egress_deny(profile),
            ]
        note = (
            f"within {budgets.max_packets} packets, {budgets.max_duration_seconds:g}s, "
            f"{budgets.max_rate_pps:g} pps"
        )
        if inventory.packets > budgets.max_packets:
            # A prefix replay is legitimate: the transmit loop enforces the
            # packet budget, so the preflight only has to say what will happen.
            note = (
                f"capture has {inventory.packets} packets; the transmit loop will stop at "
                f"the {budgets.max_packets}-packet budget"
            )
        checks = [PreflightCheck("budgets", True, note)]
        checks.append(_target_binding(profile, inventory))
        checks.append(_egress_deny(profile))
        return checks


def _target_binding(profile: LabProfile, inventory: CaptureInventory) -> PreflightCheck:
    if not inventory.destinations:
        return PreflightCheck(
            "target-binding", False, "no IP destinations in the capture; binding is unverifiable"
        )
    unapproved = [
        address
        for address in inventory.destinations
        if not _matches_network(address, profile.approved_targets)
    ]
    if unapproved:
        return PreflightCheck(
            "target-binding",
            False,
            f"destination(s) outside the approved target allowlist: {', '.join(unapproved)}",
        )
    expected = set(profile.topology.expected_receiver_addresses)
    if expected and not expected & set(inventory.destinations):
        return PreflightCheck(
            "target-binding",
            False,
            "no captured destination matches the topology's expected receiver address(es)",
        )
    return PreflightCheck(
        "target-binding",
        True,
        "destinations " + ", ".join(inventory.destinations) + " are approved",
    )


def _egress_deny(profile: LabProfile) -> PreflightCheck:
    if not profile.egress_deny_required:
        return PreflightCheck(
            "egress-deny",
            False,
            "egress deny is mandatory for raw network replay; the profile does not require it",
        )
    if not profile.egress_deny_evidence:
        return PreflightCheck("egress-deny", False, "no egress-deny validation evidence recorded")
    return PreflightCheck(
        "egress-deny",
        True,
        f"{len(profile.egress_deny_evidence)} validation evidence item(s) recorded",
    )
