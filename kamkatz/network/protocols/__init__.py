"""Camera-aware protocol parsers.

Every parser is bounds-checked and never raises for hostile input: it returns
``None`` and records a reason on the parse context instead.  The registry is
deterministic (parsers iterate in id order) and each parser declares its
supported versions and whether automatic parsing over untrusted traffic is
safe.
"""

from __future__ import annotations

from .dhcp import DhcpParser
from .dns import DnsParser
from .http import HttpParser
from .ntp import NtpParser
from .onvif import OnvifParser
from .registry import ParseContext, ParserRegistry, ProtocolParser
from .rtcp import RtcpParser
from .rtp import RtpParser
from .rtsp import RtspParser
from .sdp import SdpParser
from .snmp import SnmpParser
from .tls import TlsParser
from .vendor import VendorParserRegistry

__all__ = [
    "DhcpParser",
    "DnsParser",
    "HttpParser",
    "NtpParser",
    "OnvifParser",
    "ParseContext",
    "ParserRegistry",
    "ProtocolParser",
    "RtcpParser",
    "RtpParser",
    "RtspParser",
    "SdpParser",
    "SnmpParser",
    "TlsParser",
    "VendorParserRegistry",
    "default_registry",
]


def default_registry() -> ParserRegistry:
    """Registry with every built-in parser registered once."""
    registry = ParserRegistry()
    for parser in (
        DhcpParser(),
        DnsParser(),
        HttpParser(),
        NtpParser(),
        OnvifParser(),
        RtcpParser(),
        RtpParser(),
        RtspParser(),
        SdpParser(),
        SnmpParser(),
        TlsParser(),
    ):
        registry.register(parser)
    return registry
