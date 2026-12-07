"""Operator-friendly BPF capture filter construction and validation.

Capture filters and display filters are different tools and must not be
confused:

* a **capture filter** is BPF applied by the kernel/backend *while packets are
  being captured* - it decides what is ever written to the file and cannot be
  undone afterwards;
* a **display filter** is applied later when reading a saved file (Wireshark,
  ``tcpdump -r``) and only hides packets that are already stored.

KAMKATZ compiles capture filters here, records both the effective expression
and its normalized form in the manifest, and never passes a display filter to
a backend.

The validator is deliberately conservative: it rejects shell metacharacters
and unknown bare primitives rather than trying to be a full ``pcap-filter``
parser.  The backend's own BPF compiler remains the final authority.
"""

from __future__ import annotations

import ipaddress
import re

from .models import CaptureFilter, CaptureValidationError, FilterKind

__all__ = [
    "BROAD_CAPTURE_EXPRESSION",
    "CAPTURE_VS_DISPLAY_NOTE",
    "MAX_FILTER_LENGTH",
    "CaptureFilterError",
    "compile_filter",
    "validate_filter",
]

#: Explicit expression for "everything we may care about" - never an empty
#: filter, because an empty string hides that broad capture is happening.
BROAD_CAPTURE_EXPRESSION = "(ip or ip6 or arp)"

CAPTURE_VS_DISPLAY_NOTE = (
    "A BPF capture filter decides what is written while capturing; a display "
    "filter only hides packets later when reading a saved file. Only capture "
    "filters are handed to the backend."
)

MAX_FILTER_LENGTH = 1024

_MAC_RE = re.compile(r"^[0-9a-fA-F]{2}([:-][0-9a-fA-F]{2}){5}$")
_TOKEN_RE = re.compile(r"^[A-Za-z0-9_.:/\[\]-]+$")
_SHELL_METACHARACTERS = frozenset(";|&`$><\\\"'\n\r")

#: Bare alphabetic tokens the validator accepts.  Address-like tokens (with
#: digits, dots, colons, slashes or brackets) are treated as literals.
_BPF_KEYWORDS = frozenset(
    {
        "and",
        "arp",
        "broadcast",
        "dst",
        "ether",
        "gateway",
        "greater",
        "host",
        "icmp",
        "icmp6",
        "igmp",
        "igrp",
        "inbound",
        "ip",
        "ip6",
        "less",
        "len",
        "mask",
        "multicast",
        "net",
        "not",
        "or",
        "outbound",
        "pim",
        "port",
        "portrange",
        "proto",
        "protochain",
        "rarp",
        "sctp",
        "src",
        "tcp",
        "udp",
        "vlan",
        "vrrp",
    }
)

#: Protocol family name -> BPF primitive(s).
_PROTOCOL_PRIMITIVES: dict[str, str] = {
    "arp": "arp",
    "ip": "ip",
    "ipv4": "ip",
    "ipv6": "ip6",
    "ip6": "ip6",
    "tcp": "tcp",
    "udp": "udp",
    "icmp": "icmp",
    "dns": "port 53",
    "dhcp": "(port 67 or port 68)",
    "ntp": "port 123",
    "snmp": "(port 161 or port 162)",
    "http": "(tcp port 80 or tcp port 8080 or tcp port 8000 or tcp port 8888)",
    "tls": "(tcp port 443 or tcp port 8443)",
    "onvif": "(tcp port 80 or tcp port 8080 or udp port 3702)",
    "rtsp": "(tcp port 554 or tcp port 8554 or tcp port 10554)",
    "rtp": "udp portrange 5004-5010",
}


class CaptureFilterError(CaptureValidationError):
    """A filter expression is unsafe, unbalanced or uses unknown primitives."""


def _host_terms(asset_ips: tuple[str, ...]) -> list[str]:
    terms: list[str] = []
    for value in asset_ips:
        text = str(value).strip()
        try:
            address = ipaddress.ip_address(text)
        except ValueError as exc:
            raise CaptureFilterError(f"invalid asset IP address: {value!r}") from exc
        terms.append(f"host {address}")
    return terms


def _subnet_terms(subnets: tuple[str, ...]) -> list[str]:
    terms: list[str] = []
    for value in subnets:
        text = str(value).strip()
        try:
            network = ipaddress.ip_network(text, strict=False)
        except ValueError as exc:
            raise CaptureFilterError(f"invalid subnet: {value!r}") from exc
        terms.append(f"net {network.with_prefixlen}")
    return terms


def _mac_terms(macs: tuple[str, ...]) -> list[str]:
    terms: list[str] = []
    for value in macs:
        text = str(value).strip()
        if not _MAC_RE.match(text):
            raise CaptureFilterError(f"invalid MAC address: {value!r}")
        normalized = text.lower().replace("-", ":")
        terms.append(f"ether host {normalized}")
    return terms


def _protocol_terms(protocols: tuple[str, ...]) -> list[str]:
    terms: list[str] = []
    for value in protocols:
        name = str(value).strip().lower()
        primitive = _PROTOCOL_PRIMITIVES.get(name)
        if primitive is None:
            known = ", ".join(sorted(_PROTOCOL_PRIMITIVES))
            raise CaptureFilterError(f"unknown protocol family {value!r}; known: {known}")
        terms.append(primitive)
    return terms


def _port_terms(ports: tuple[int, ...]) -> list[str]:
    terms: list[str] = []
    for value in ports:
        if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= 65535:
            raise CaptureFilterError(f"invalid port: {value!r}")
        terms.append(f"port {value}")
    return terms


def _group(terms: list[str]) -> str:
    unique = list(dict.fromkeys(terms))
    if not unique:
        return ""
    if len(unique) == 1:
        return unique[0]
    return "(" + " or ".join(unique) + ")"


def compile_filter(
    asset_ips: tuple[str, ...] | list[str] = (),
    macs: tuple[str, ...] | list[str] = (),
    subnets: tuple[str, ...] | list[str] = (),
    protocols: tuple[str, ...] | list[str] = (),
    ports: tuple[int, ...] | list[int] = (),
) -> CaptureFilter:
    """Build a BPF capture filter from asset-oriented selectors.

    Groups are ANDed: ``(asset addresses) and (protocols) and (ports)``.
    With no selectors at all the explicit broad expression is returned so the
    caller can warn about unbounded capture instead of silently accepting it.
    """
    address_group = _group(
        _host_terms(tuple(asset_ips)) + _mac_terms(tuple(macs)) + _subnet_terms(tuple(subnets))
    )
    protocol_group = _group(_protocol_terms(tuple(protocols)))
    port_group = _group(_port_terms(tuple(ports)))
    parts = [part for part in (address_group, protocol_group, port_group) if part]
    expression = " and ".join(parts) if parts else BROAD_CAPTURE_EXPRESSION
    normalized = validate_filter(expression)
    return CaptureFilter(expression=expression, normalized=normalized, kind=FilterKind.CAPTURE)


def validate_filter(expression: str) -> str:
    """Validate a BPF capture filter and return its normalized form.

    Checks length, control/shell metacharacters, balanced parentheses, token
    character set and known bare primitives.  Raises :class:`CaptureFilterError`.
    """
    if not isinstance(expression, str):
        raise CaptureFilterError("filter expression must be a string")
    text = expression.strip()
    if not text:
        raise CaptureFilterError("filter expression must not be empty")
    if len(text) > MAX_FILTER_LENGTH:
        raise CaptureFilterError(f"filter expression exceeds {MAX_FILTER_LENGTH} characters")
    for char in text:
        if char in _SHELL_METACHARACTERS or ord(char) < 0x20 or ord(char) == 0x7F:
            raise CaptureFilterError(f"filter contains a forbidden character: {char!r}")

    depth = 0
    for char in text:
        if char == "(":
            depth += 1
        elif char == ")":
            depth -= 1
            if depth < 0:
                raise CaptureFilterError("filter has unbalanced parentheses")
    if depth != 0:
        raise CaptureFilterError("filter has unbalanced parentheses")

    for token in re.split(r"[\s()]+", text):
        if not token:
            continue
        if not _TOKEN_RE.match(token):
            raise CaptureFilterError(f"filter token contains unsupported characters: {token!r}")
        bare = token.lower()
        if bare.isalpha() and bare not in _BPF_KEYWORDS:
            raise CaptureFilterError(f"unknown BPF primitive: {token!r}")
    tokens = [token.lower() for token in re.split(r"[\s()]+", text) if token]
    if tokens and tokens[0] in {"and", "or"}:
        raise CaptureFilterError("filter must not start with a binary operator")
    if tokens and tokens[-1] in {"and", "or"}:
        raise CaptureFilterError("filter must not end with a binary operator")
    return " ".join(text.split())
