"""Pure, deterministic target parsing, expansion and matching.

Everything here is offline: IP/CIDR/range arithmetic uses :mod:`ipaddress`,
hostnames are checked syntactically, and no DNS lookup, socket or subprocess is
ever performed.
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Iterator
from typing import Any
from urllib.parse import urlsplit

from .models import Scope, ScopeError, ScopeValidationError, TargetRef

_DOMAIN_RE = re.compile(
    r"^(?=.{1,253}\.?$)"
    r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*\.?$"
)
_IPV4_DASH_RE = re.compile(r"^(\d{1,3}(?:\.\d{1,3}){3})\s*-\s*(\d{1,3}(?:\.\d{1,3}){3}|\d{1,3})$")
_IPV6_DASH_RE = re.compile(r"^([0-9A-Fa-f:]+)\s+-\s+([0-9A-Fa-f:]+)$")
_NUMERIC_DOTTED_RE = re.compile(r"^\d+(?:\.\d+){3}$")

#: RFC 5735/4193 special-use ranges that need an explicit opt-in.  RFC1918 lab
#: ranges are intentionally *not* here.
_SPECIAL_NETWORKS = tuple(
    ipaddress.ip_network(value)
    for value in (
        "0.0.0.0/8",
        "100.64.0.0/10",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "192.0.0.0/24",
        "224.0.0.0/4",
        "240.0.0.0/4",
        "::/128",
        "::1/128",
        "fc00::/7",
        "fe80::/10",
        "ff00::/8",
    )
)


def _classify(token: str) -> tuple[str, str]:
    """Return ``("ip" | "domain", canonical_form)`` for a bare host token."""
    if not isinstance(token, str) or not token.strip():
        raise ScopeValidationError("host token must be a non-empty string")
    value = token.strip()
    if "@" in value or "%" in value or any(char.isspace() for char in value):
        raise ScopeValidationError(f"invalid host token: {token!r}")
    if value.startswith("[") and value.endswith("]"):
        value = value[1:-1]
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        pass
    else:
        return "ip", str(address)
    if _NUMERIC_DOTTED_RE.match(value):
        raise ScopeValidationError(f"invalid IP address: {token!r}")
    if not _DOMAIN_RE.match(value):
        raise ScopeValidationError(f"invalid hostname: {token!r}")
    canonical = value.lower().rstrip(".")
    if not canonical:
        raise ScopeValidationError(f"invalid hostname: {token!r}")
    return "domain", canonical


def canonical_host(token: str) -> str:
    """Validate a bare IP or hostname syntactically and canonicalize it."""
    return _classify(token)[1]


def _parse_entry(entry: str) -> tuple[str, Any, str]:
    """Parse one scope entry into ``(kind, value, canonical_string)``.

    ``kind`` is one of ``ip``, ``network``, ``range`` or ``domain``.
    """
    if not isinstance(entry, str) or not entry.strip():
        raise ScopeValidationError("scope entry must be a non-empty string")
    value = entry.strip()
    if "@" in value or "%" in value:
        raise ScopeValidationError(f"invalid scope entry: {entry!r}")

    match = _IPV4_DASH_RE.match(value)
    if match:
        start_text, end_text = match.group(1), match.group(2)
        if "." not in end_text:
            end_text = start_text.rsplit(".", 1)[0] + "." + end_text
        try:
            start = ipaddress.IPv4Address(start_text)
            end = ipaddress.IPv4Address(end_text)
        except ValueError as exc:
            raise ScopeValidationError(f"invalid IPv4 range: {entry!r}") from exc
        if int(end) < int(start):
            raise ScopeValidationError(f"range end precedes start: {entry!r}")
        return "range", (start, end), f"{start}-{end}"

    match = _IPV6_DASH_RE.match(value)
    if match:
        try:
            start = ipaddress.IPv6Address(match.group(1))
            end = ipaddress.IPv6Address(match.group(2))
        except ValueError as exc:
            raise ScopeValidationError(f"invalid IPv6 range: {entry!r}") from exc
        if int(end) < int(start):
            raise ScopeValidationError(f"range end precedes start: {entry!r}")
        return "range", (start, end), f"{start} - {end}"

    if "/" in value:
        try:
            network = ipaddress.ip_network(value, strict=True)
        except ValueError as exc:
            raise ScopeValidationError(f"invalid CIDR (host bits must be zero): {entry!r}") from exc
        return "network", network, str(network)

    kind, canonical = _classify(value)
    if kind == "ip":
        return "ip", ipaddress.ip_address(canonical), canonical
    return "domain", canonical, canonical


def _check_special(kind: str, value: Any, allow_special_use: bool, entry: str) -> None:
    """Reject special-use destinations unless the scope explicitly opts in."""
    if allow_special_use:
        return
    for special in _SPECIAL_NETWORKS:
        if kind == "network":
            if value.version == special.version and value.overlaps(special):
                break
        elif kind == "range":
            start, end = value
            if (
                start.version == special.version
                and start <= special.broadcast_address
                and special.network_address <= end
            ):
                break
        elif kind == "ip" and value.version == special.version and value in special:
            break
    else:
        return
    raise ScopeError(f"special-use range requires allow_special_use: {entry!r}")


def validate_entry(
    entry: str, *, allow_special_use: bool = False, check_special: bool = True
) -> str:
    """Validate an authorized/exclusion entry and return its canonical form.

    ``check_special=False`` is used for exclusions: forbidding a multicast
    *exclusion* would be counterproductive, since it narrows the scope.
    """
    kind, value, canonical = _parse_entry(entry)
    if check_special:
        _check_special(kind, value, allow_special_use, entry)
    return canonical


def _network_host_count(network: ipaddress.IPv4Network | ipaddress.IPv6Network) -> int:
    """Match ``IPv4Network.hosts()`` / ``IPv6Network.hosts()`` exactly.

    IPv4 skips network and broadcast on larger subnets; IPv6 only skips the
    subnet-router anycast address.
    """
    if network.num_addresses <= 2:
        return network.num_addresses
    return network.num_addresses - (2 if network.version == 4 else 1)


def _iter_network_hosts(
    network: ipaddress.IPv4Network | ipaddress.IPv6Network,
) -> Iterator[ipaddress.IPv4Address | ipaddress.IPv6Address]:
    if network.num_addresses > 2:
        return network.hosts()
    return iter(network)


def _expand_ip_entry(entry: str, max_hosts: int, allow_special_use: bool) -> list[str] | None:
    """Expand an IP/CIDR/range entry, or return ``None`` for a domain."""
    kind, value, _ = _parse_entry(entry)
    _check_special(kind, value, allow_special_use, entry)
    if kind == "domain":
        return None
    if kind == "ip":
        return [str(value)]
    if kind == "network":
        count = _network_host_count(value)
        if count > max_hosts:
            raise ScopeError(
                f"CIDR {entry!r} expands to {count} hosts, exceeding max_hosts={max_hosts}"
            )
        return [str(address) for address in _iter_network_hosts(value)]
    start, end = value
    count = int(end) - int(start) + 1
    if count > max_hosts:
        raise ScopeError(
            f"range {entry!r} expands to {count} hosts, exceeding max_hosts={max_hosts}"
        )
    return [str(ipaddress.ip_address(index)) for index in range(int(start), int(end) + 1)]


def is_excluded(host: str, scope: Scope) -> bool:
    """Return whether a canonical host matches any exclusion entry."""
    canonical = canonical_host(host)
    try:
        address: ipaddress.IPv4Address | ipaddress.IPv6Address | None = ipaddress.ip_address(
            canonical
        )
    except ValueError:
        address = None
    for entry in scope.exclusions:
        kind, value, _ = _parse_entry(entry)
        if address is not None and kind == "ip":
            if address == value:
                return True
        elif address is not None and kind == "network":
            if address.version == value.version and address in value:
                return True
        elif address is not None and kind == "range":
            start, end = value
            if address.version == start.version and start <= address <= end:
                return True
        elif kind == "domain" and (
            canonical == value or canonical.endswith("." + value)
        ):
            return True
    return False


def _host_sort_key(host: str) -> tuple[int, int | str]:
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return (2, host)
    return (0 if address.version == 4 else 1, int(address))


def expand_targets(scope: Scope) -> tuple[str, ...]:
    """Deterministically expand authorized entries, applying exclusions.

    IPv4 hosts sort before IPv6 hosts (both numerically), then domains
    alphabetically.  The hard ``max_hosts`` cap is checked both per entry and
    on the final deduplicated set.
    """
    found: set[str] = set()
    for entry in scope.authorized:
        expanded = _expand_ip_entry(entry, scope.max_hosts, scope.allow_special_use)
        if expanded is None:
            expanded = [validate_entry(entry, allow_special_use=scope.allow_special_use)]
        for host in expanded:
            if not is_excluded(host, scope):
                found.add(host)
    if not found:
        raise ScopeValidationError("scope authorizes no hosts after exclusions")
    if len(found) > scope.max_hosts:
        raise ScopeError(
            f"expanded host count {len(found)} exceeds max_hosts={scope.max_hosts}"
        )
    return tuple(sorted(found, key=_host_sort_key))


def is_authorized(host: str, scope: Scope) -> bool:
    """Return whether ``host`` is in the expanded authorized set."""
    return canonical_host(host) in set(expand_targets(scope))


def normalize_target(value: str | TargetRef) -> TargetRef:
    """Parse a bare host/IP or a URL into a :class:`TargetRef` (no DNS)."""
    if isinstance(value, TargetRef):
        return value
    if not isinstance(value, str) or not value.strip():
        raise ScopeValidationError("target must be a non-empty string")
    raw = value.strip()
    if "@" in raw:
        raise ScopeValidationError("target must not contain credentials")
    protocol: str | None = None
    port: int | None = None
    if "://" in raw:
        parts = urlsplit(raw)
        if parts.username is not None or parts.password is not None:
            raise ScopeValidationError("target URL must not contain credentials")
        if not parts.hostname:
            raise ScopeValidationError(f"target URL has no host: {raw!r}")
        try:
            port = parts.port
        except ValueError as exc:
            raise ScopeValidationError(f"invalid target port: {raw!r}") from exc
        protocol = parts.scheme.lower() or None
        host = canonical_host(parts.hostname)
    else:
        candidate = raw[:-1] if raw.endswith("/") else raw
        if not candidate or any(char in candidate for char in "/?#"):
            raise ScopeValidationError(f"target must be a bare host or a URL: {raw!r}")
        host = canonical_host(candidate)
    if port is not None and not 1 <= port <= 65535:
        raise ScopeValidationError(f"port out of range: {port}")
    return TargetRef(host=host, protocol=protocol, port=port)
