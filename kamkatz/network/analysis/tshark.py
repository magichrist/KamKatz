"""Optional TShark dissection adapter.

TShark is treated as an *optional capability*: when the executable is absent the
adapter reports that clearly and returns no events instead of failing an
analysis.  Every invocation is an argv array (never a shell string), runs with a
timeout and bounded output, and the raw dissection text is retained as evidence
while the normalized field values become domain models.

The adapter deliberately does not reimplement Wireshark's dissectors.  It only
selects fields, parses TShark's own field output and maps the values onto
KamKatz models.  Profiles exist only for protocols KamKatz can name with
confidence; vendor-specific extraction stays with the native parsers because a
TShark field name alone is not parser evidence.

Encrypted traffic is metadata-only: TLS profiles request handshake and record
metadata, never application data, and every TLS event is explicitly marked
``decrypted=False``.  Credential material is never requested from TShark;
``http.authorization``/``http.authbasic`` and SNMP community fields are omitted
on purpose.
"""

from __future__ import annotations

import hashlib
import shutil
import subprocess
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from kamkatz.evidence.redaction import Redactor

from ..flows.models import Endpoint, FlowDirection, FlowKey, PacketRef
from .models import Confidence, ProtocolObservation, stable_id

__all__ = [
    "DEFAULT_MAX_OUTPUT_BYTES",
    "DEFAULT_MAX_PACKETS",
    "DEFAULT_TIMEOUT_SECONDS",
    "PROFILES",
    "TsharkAdapter",
    "TsharkCapability",
    "TsharkEvent",
    "TsharkExtraction",
    "TsharkProfile",
]

#: Wall-clock ceiling for one TShark invocation.
DEFAULT_TIMEOUT_SECONDS = 60.0
#: Ceiling on the bytes kept from TShark stdout.
DEFAULT_MAX_OUTPUT_BYTES = 8 * 1024 * 1024
#: Ceiling on dissected packets per invocation (passed as ``-c``).
DEFAULT_MAX_PACKETS = 200_000
#: Ceiling on rows parsed into events.
MAX_EVENTS = 200_000

_REDACTOR = Redactor()

#: Field values that must never be stored verbatim on a domain model.  The raw
#: TShark row stays available as evidence, but normalized events stay redacted.
_SENSITIVE_FIELDS = frozenset({"rtsp.session"})

#: Fields requested for every profile so a record can be tied to a frame/flow.
_COMMON_FIELDS: tuple[str, ...] = (
    "frame.number",
    "frame.time_epoch",
    "eth.src",
    "eth.dst",
    "vlan.id",
    "ip.src",
    "ip.dst",
    "ipv6.src",
    "ipv6.dst",
    "tcp.srcport",
    "tcp.dstport",
    "udp.srcport",
    "udp.dstport",
)


def _first(value: str) -> str:
    return value.split(",", 1)[0].strip()


def _int(value: str) -> int | None:
    token = _first(value)
    try:
        return int(token)
    except (TypeError, ValueError):
        return None


def _float(value: str) -> float | None:
    token = _first(value)
    try:
        return float(token)
    except (TypeError, ValueError):
        return None


def _values(value: str) -> list[str]:
    return [item for item in (part.strip() for part in value.split(",")) if item]


def _resolve_profile(profile: TsharkProfile | str) -> TsharkProfile:
    if isinstance(profile, TsharkProfile):
        return profile
    try:
        return PROFILES[profile]
    except KeyError as exc:
        raise ValueError(
            f"unknown TShark profile {profile!r}; choose from {', '.join(sorted(PROFILES))}"
        ) from exc


def _session_ref(token: str) -> str:
    """Correlatable session reference that never exposes the RTSP token."""
    digest = hashlib.sha256(token.encode("utf-8", "replace")).hexdigest()[:8]
    return f"session-{digest}"


@dataclass(frozen=True, slots=True)
class TsharkCapability:
    """Result of probing for the TShark executable."""

    available: bool
    executable: str | None = None
    version: str = ""
    reason: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "available": self.available,
            "executable": self.executable,
            "version": self.version,
            "reason": self.reason,
        }


@dataclass(frozen=True, slots=True)
class TsharkProfile:
    """A named field selection plus display filter for one protocol family."""

    name: str
    protocol: str
    display_filter: str
    fields: tuple[str, ...]
    description: str = ""

    def all_fields(self) -> tuple[str, ...]:
        ordered: list[str] = []
        for name in (*_COMMON_FIELDS, *self.fields):
            if name not in ordered:
                ordered.append(name)
        return tuple(ordered)


@dataclass(slots=True)
class TsharkEvent:
    """One normalized TShark row.

    ``raw`` keeps the exact undecoded row for evidence pipelines; :meth:`to_dict`
    intentionally omits it so report output cannot leak field values that were
    normalized away (for example an RTSP session token).
    """

    profile: str
    protocol: str
    frame_number: int | None
    timestamp: float | None
    flow: FlowKey | None
    direction: FlowDirection
    fields: dict[str, str]
    normalized: dict[str, Any] = field(default_factory=dict)
    raw: str = ""

    @property
    def packet_ref(self) -> PacketRef | None:
        if self.frame_number is None or self.timestamp is None:
            return None
        # TShark frame numbers are 1-based; KamKatz packet indexes are 0-based.
        return PacketRef(index=max(0, self.frame_number - 1), timestamp=self.timestamp)

    def to_dict(self) -> dict[str, Any]:
        return {
            "profile": self.profile,
            "protocol": self.protocol,
            "frame": self.frame_number,
            "timestamp": self.timestamp,
            "flow": None if self.flow is None else self.flow.to_dict(),
            "direction": self.direction.value,
            "fields": dict(sorted(self.fields.items())),
            "normalized": self.normalized,
        }

    def to_observation(self, parser_version: str) -> ProtocolObservation | None:
        """Normalize this event into the shared protocol-observation model."""
        ref = self.packet_ref
        if self.flow is None or ref is None:
            return None
        summary = str(self.normalized.get("summary") or f"{self.protocol} frame {self.frame_number}")
        details: dict[str, Any] = {"source": "tshark", **self.normalized}
        if self.protocol == "tls":
            details["decrypted"] = False
        return ProtocolObservation(
            observation_id=stable_id(
                f"tshark:{self.profile}",
                self.flow.to_dict(),
                self.direction.value,
                ref.index,
                summary,
            ),
            flow=self.flow,
            direction=self.direction,
            parser_id=f"tshark:{self.profile}",
            parser_version=parser_version,
            protocol=self.protocol,
            confidence=Confidence.MEDIUM,
            packet_refs=(ref,),
            summary=summary,
            details=details,
        )


@dataclass(slots=True)
class TsharkExtraction:
    """Bounded TShark output normalized into events, with raw evidence kept.

    ``raw_output`` is evidence, not report content: :meth:`to_dict` exposes only
    its digest and size so a rendered report cannot leak dissected text.
    """

    profile: str
    capability: TsharkCapability
    events: list[TsharkEvent] = field(default_factory=list)
    raw_output: str = ""
    truncated: bool = False
    exit_code: int | None = None
    error: str = ""

    @property
    def available(self) -> bool:
        return self.capability.available

    @property
    def raw_sha256(self) -> str:
        return hashlib.sha256(self.raw_output.encode("utf-8", "replace")).hexdigest()

    def observables(self) -> list[ProtocolObservation]:
        """Every event that can be represented as a protocol observation."""
        version = self.capability.version or "unknown"
        result = [event.to_observation(version) for event in self.events]
        return [item for item in result if item is not None]

    def to_dict(self) -> dict[str, Any]:
        return {
            "profile": self.profile,
            "capability": self.capability.to_dict(),
            "events": [event.to_dict() for event in self.events],
            "raw_output": {
                "sha256": self.raw_sha256,
                "bytes": len(self.raw_output.encode("utf-8", "replace")),
                "retained_as_evidence": True,
            },
            "truncated": self.truncated,
            "exit_code": self.exit_code,
            "error": self.error,
        }


# --------------------------------------------------------------------- profiles


def _normalize_common(fields: dict[str, str]) -> dict[str, Any]:
    source = _first(fields.get("ip.src", "")) or _first(fields.get("ipv6.src", ""))
    destination = _first(fields.get("ip.dst", "")) or _first(fields.get("ipv6.dst", ""))
    source_port = _int(fields.get("tcp.srcport", "")) or _int(fields.get("udp.srcport", "")) or 0
    destination_port = (
        _int(fields.get("tcp.dstport", "")) or _int(fields.get("udp.dstport", "")) or 0
    )
    if _int(fields.get("tcp.srcport", "")) is not None or _int(fields.get("tcp.dstport", "")) is not None:
        transport = 6
    elif _int(fields.get("udp.srcport", "")) is not None or _int(fields.get("udp.dstport", "")) is not None:
        transport = 17
    else:
        transport = 0
    normalized: dict[str, Any] = {
        "source": source,
        "destination": destination,
        "source_port": source_port,
        "destination_port": destination_port,
        "transport": transport,
        "ethernet": {
            "source": _first(fields.get("eth.src", "")),
            "destination": _first(fields.get("eth.dst", "")),
        },
        "vlan": _int(fields.get("vlan.id", "")),
    }
    return normalized


def _ssdp_header(fields: dict[str, str], name: str) -> str:
    """Pull one SSDP header out of Wireshark's generic HTTP header fields."""
    for header in _values(fields.get("http.unknown_header", "")):
        key, _, value = header.partition(":")
        if key.strip().upper() == name:
            return value.replace("\\r\\n", "").replace("\\n", "").strip()
    return ""


def _normalize_ssdp(fields: dict[str, str]) -> dict[str, Any]:
    nts = _ssdp_header(fields, "NTS")
    return {
        "method": _first(fields.get("http.request.method", "")),
        "nt": _ssdp_header(fields, "NT"),
        "nts": nts,
        "st": _ssdp_header(fields, "ST"),
        "usn": _ssdp_header(fields, "USN"),
        "location": _first(fields.get("http.location", "")),
        "server": _first(fields.get("http.server", "")),
        "summary": "SSDP " + (nts or _first(fields.get("http.request.method", "")) or "message"),
    }


def _normalize_mdns(fields: dict[str, str]) -> dict[str, Any]:
    questions = _values(fields.get("dns.qry.name", ""))
    return {
        "questions": questions,
        "a": _values(fields.get("dns.a", "")),
        "aaaa": _values(fields.get("dns.aaaa", "")),
        "srv": _values(fields.get("dns.srv.name", "")),
        "txt": _values(fields.get("dns.txt", "")),
        "summary": "mDNS " + (questions[0] if questions else "response"),
    }


def _normalize_mqtt(fields: dict[str, str]) -> dict[str, Any]:
    return {
        "message_type": _first(fields.get("mqtt.msgtype", "")),
        "topic": _first(fields.get("mqtt.topic", "")),
        "client_id": _first(fields.get("mqtt.clientid", "")),
        "qos": _int(fields.get("mqtt.qos", "")),
        "retain": _first(fields.get("mqtt.retain", "")),
        "summary": "MQTT " + (_first(fields.get("mqtt.msgtype", "")) or "message"),
    }


def _normalize_arp(fields: dict[str, str]) -> dict[str, Any]:
    return {
        "opcode": _int(fields.get("arp.opcode", "")),
        "sender_mac": _first(fields.get("arp.src.hw_mac", "")),
        "sender_ip": _first(fields.get("arp.src.proto_ipv4", "")),
        "target_ip": _first(fields.get("arp.dst.proto_ipv4", "")),
        "summary": "ARP "
        + {1: "request", 2: "reply"}.get(_int(fields.get("arp.opcode", "")) or 0, "message"),
    }


def _normalize_ndp(fields: dict[str, str]) -> dict[str, Any]:
    message_type = _int(fields.get("icmpv6.type", ""))
    target = _first(fields.get("icmpv6.nd.ns.target_address", "")) or _first(
        fields.get("icmpv6.nd.na.target_address", "")
    )
    return {
        "icmpv6_type": message_type,
        "target": target,
        "summary": "NDP " + {135: "neighbor solicitation", 136: "neighbor advertisement"}.get(
            message_type or 0, "message"
        ),
    }


def _normalize_dns(fields: dict[str, str]) -> dict[str, Any]:
    questions = _values(fields.get("dns.qry.name", ""))
    return {
        "questions": questions,
        "rcode": _int(fields.get("dns.flags.rcode", "")),
        "a": _values(fields.get("dns.a", "")),
        "aaaa": _values(fields.get("dns.aaaa", "")),
        "summary": "DNS " + (questions[0] if questions else "message"),
    }


def _normalize_dhcp(fields: dict[str, str]) -> dict[str, Any]:
    return {
        "message_type": _int(fields.get("dhcp.option.dhcp", "")),
        "client_mac": _first(fields.get("dhcp.hw.mac_addr", "")),
        "hostname": _first(fields.get("dhcp.option.hostname", "")),
        "your_ip": _first(fields.get("dhcp.ip.your", "")),
        "requested_ip": _first(fields.get("dhcp.option.requested_ip_address", "")),
        "summary": "DHCP message",
    }


def _normalize_ntp(fields: dict[str, str]) -> dict[str, Any]:
    return {
        "stratum": _int(fields.get("ntp.stratum", "")),
        "poll": _int(fields.get("ntp.ppoll", "")),
        "leap": _int(fields.get("ntp.flags.li", "")),
        "reference_id": _first(fields.get("ntp.refid", "")),
        "summary": "NTP stratum=" + str(_int(fields.get("ntp.stratum", "")) or "?"),
    }


def _normalize_onvif_discovery(fields: dict[str, str]) -> dict[str, Any]:
    tags = _values(fields.get("xml.tag", ""))
    local_names = {
        tag.split()[0].strip("<>").split(":")[-1]
        for tag in tags
        if tag.startswith("<") and not tag.startswith("</")
    }
    kinds = sorted(
        local_names
        & {"ProbeMatches", "ProbeMatch", "Probe", "Hello", "Bye", "Resolve", "ResolveMatches"}
    )
    return {
        "xml_tags": tags[:64],
        "message_kinds": kinds,
        "summary": "ONVIF discovery " + (kinds[0] if kinds else "XML"),
    }


def _normalize_http(fields: dict[str, str]) -> dict[str, Any]:
    method = _first(fields.get("http.request.method", ""))
    status = _int(fields.get("http.response.code", ""))
    target = _REDACTOR.redact_url(_first(fields.get("http.request.uri", "")))
    return {
        "method": method,
        "status": status,
        "target": target,
        "host": _first(fields.get("http.host", "")),
        "user_agent": _first(fields.get("http.user_agent", "")),
        "content_type": _first(fields.get("http.content_type", "")),
        "summary": f"HTTP {method} {target}".strip() if method else f"HTTP response {status}",
    }


def _normalize_tls(fields: dict[str, str]) -> dict[str, Any]:
    handshake_types = [int(item) for item in _values(fields.get("tls.handshake.type", "")) if item.isdigit()]
    return {
        "handshake_types": handshake_types,
        "server_name": _first(fields.get("tls.handshake.extensions_server_name", "")),
        "record_version": _first(fields.get("tls.record.version", "")),
        "handshake_version": _first(fields.get("tls.handshake.version", "")),
        "alert": _first(fields.get("tls.alert_message.desc", "")),
        "decrypted": False,
        "summary": "TLS metadata (not decrypted)",
    }


def _normalize_rtsp(fields: dict[str, str]) -> dict[str, Any]:
    session = _first(fields.get("rtsp.session", ""))
    return {
        "method": _first(fields.get("rtsp.method", "")),
        "status": _int(fields.get("rtsp.status", "")),
        "session": _session_ref(session) if session else "",
        "transport": _first(fields.get("rtsp.transport", "")),
        "url": _REDACTOR.redact_url(_first(fields.get("rtsp.url", ""))),
        "summary": "RTSP "
        + (_first(fields.get("rtsp.method", "")) or str(_int(fields.get("rtsp.status", "")) or "message")),
    }


def _normalize_sdp(fields: dict[str, str]) -> dict[str, Any]:
    return {
        "media": _values(fields.get("sdp.media", "")),
        "formats": _values(fields.get("sdp.media.format", "")),
        "proto": _values(fields.get("sdp.media.proto", "")),
        "sample_rate": _values(fields.get("sdp.sample_rate", "")),
        "summary": "SDP media description",
    }


def _normalize_rtp(fields: dict[str, str]) -> dict[str, Any]:
    return {
        "sequence": _int(fields.get("rtp.seq", "")),
        "timestamp": _int(fields.get("rtp.timestamp", "")),
        "ssrc": _int(fields.get("rtp.ssrc", "")),
        "payload_type": _int(fields.get("rtp.p_type", "")),
        "marker": _first(fields.get("rtp.marker", "")) == "1",
        "summary": "RTP seq=" + str(_int(fields.get("rtp.seq", "")) or "?"),
    }


def _normalize_rtcp(fields: dict[str, str]) -> dict[str, Any]:
    return {
        "packet_type": _first(fields.get("rtcp.pt", "")),
        "ssrc": _int(fields.get("rtcp.ssrc.identifier", "")),
        "fraction_lost": _int(fields.get("rtcp.ssrc.fraction", "")),
        "jitter": _int(fields.get("rtcp.ssrc.jitter", "")),
        "summary": "RTCP " + (_first(fields.get("rtcp.pt", "")) or "report"),
    }


def _normalize_snmp(fields: dict[str, str]) -> dict[str, Any]:
    return {
        "version": _first(fields.get("snmp.version", "")),
        "operation": _first(fields.get("snmp.operation", "")),
        "community": "<not extracted>",
        "summary": "SNMP " + (_first(fields.get("snmp.operation", "")) or "message"),
    }


_NORMALIZERS: dict[str, Callable[[dict[str, str]], dict[str, Any]]] = {
    "arp": _normalize_arp,
    "dhcp": _normalize_dhcp,
    "dns": _normalize_dns,
    "http": _normalize_http,
    "mdns": _normalize_mdns,
    "mqtt": _normalize_mqtt,
    "ndp": _normalize_ndp,
    "ntp": _normalize_ntp,
    "onvif-discovery": _normalize_onvif_discovery,
    "rtcp": _normalize_rtcp,
    "rtp": _normalize_rtp,
    "rtsp": _normalize_rtsp,
    "sdp": _normalize_sdp,
    "snmp": _normalize_snmp,
    "ssdp": _normalize_ssdp,
    "tls": _normalize_tls,
}

#: TShark profiles for the CCTV protocol set.  Each filter is a static string
#: (never interpolated with user input) and each field list is explicit.
PROFILES: dict[str, TsharkProfile] = {
    profile.name: profile
    for profile in (
        TsharkProfile(
            "arp",
            "arp",
            "arp",
            ("arp.opcode", "arp.src.hw_mac", "arp.src.proto_ipv4", "arp.dst.proto_ipv4"),
            "ARP address resolution",
        ),
        TsharkProfile(
            "ndp",
            "ndp",
            "icmpv6.type == 135 or icmpv6.type == 136",
            (
                "icmpv6.type",
                "icmpv6.nd.ns.target_address",
                "icmpv6.nd.na.target_address",
            ),
            "IPv6 neighbor discovery",
        ),
        TsharkProfile(
            "dns",
            "dns",
            "dns and not udp.port == 5353",
            ("dns.qry.name", "dns.qry.type", "dns.flags.rcode", "dns.a", "dns.aaaa"),
            "DNS queries and responses",
        ),
        TsharkProfile(
            "mdns",
            "mdns",
            "udp.port == 5353",
            ("dns.qry.name", "dns.a", "dns.aaaa", "dns.srv.name", "dns.srv.port", "dns.txt"),
            "Multicast DNS / Bonjour",
        ),
        TsharkProfile(
            "dhcp",
            "dhcp",
            "dhcp",
            (
                "dhcp.option.dhcp",
                "dhcp.hw.mac_addr",
                "dhcp.option.hostname",
                "dhcp.ip.your",
                "dhcp.option.requested_ip_address",
            ),
            "DHCP",
        ),
        TsharkProfile(
            "ntp",
            "ntp",
            "ntp",
            ("ntp.stratum", "ntp.ppoll", "ntp.flags.li", "ntp.refid"),
            "NTP timing",
        ),
        TsharkProfile(
            "http",
            "http",
            "http.request or http.response",
            (
                "http.request.method",
                "http.request.uri",
                "http.response.code",
                "http.host",
                "http.user_agent",
                "http.content_type",
            ),
            "HTTP metadata",
        ),
        TsharkProfile(
            "tls",
            "tls",
            "tls.handshake or tls.alert_message",
            (
                "tls.handshake.type",
                "tls.handshake.extensions_server_name",
                "tls.record.version",
                "tls.handshake.version",
                "tls.alert_message.desc",
            ),
            "TLS handshake/record metadata only",
        ),
        TsharkProfile(
            "rtsp",
            "rtsp",
            "rtsp",
            (
                "rtsp.method",
                "rtsp.status",
                "rtsp.session",
                "rtsp.transport",
                "rtsp.url",
            ),
            "RTSP methods, status and session metadata",
        ),
        TsharkProfile(
            "sdp",
            "sdp",
            "sdp",
            ("sdp.media", "sdp.media.format", "sdp.media.proto", "sdp.sample_rate"),
            "SDP media descriptions",
        ),
        TsharkProfile(
            "rtp",
            "rtp",
            "rtp",
            ("rtp.seq", "rtp.timestamp", "rtp.ssrc", "rtp.p_type", "rtp.marker"),
            "RTP headers",
        ),
        TsharkProfile(
            "rtcp",
            "rtcp",
            "rtcp",
            ("rtcp.pt", "rtcp.ssrc.identifier", "rtcp.ssrc.fraction", "rtcp.ssrc.jitter"),
            "RTCP report metadata",
        ),
        TsharkProfile(
            "ssdp",
            "ssdp",
            "ssdp",
            (
                "http.request.method",
                "http.host",
                "http.notification",
                "http.location",
                "http.server",
                "http.unknown_header",
            ),
            "SSDP/UPnP discovery",
        ),
        TsharkProfile(
            "snmp",
            "snmp",
            "snmp",
            ("snmp.version", "snmp.operation"),
            "SNMP metadata (community strings are never requested)",
        ),
        TsharkProfile(
            "mqtt",
            "mqtt",
            "mqtt",
            ("mqtt.msgtype", "mqtt.topic", "mqtt.clientid", "mqtt.qos", "mqtt.retain"),
            "MQTT metadata (payload is never requested)",
        ),
        TsharkProfile(
            "onvif-soap",
            "onvif-soap",
            "http.content_type contains \"xml\"",
            ("http.request.method", "http.response.code", "http.content_type", "http.host"),
            "ONVIF/SOAP over HTTP where TShark can decode it (metadata only)",
        ),
        TsharkProfile(
            "onvif-discovery",
            "onvif-ws-discovery",
            "udp.port == 3702",
            ("xml.tag", "xml.attribute"),
            "ONVIF WS-Discovery XML where TShark can decode it",
        ),
    )
}


# ---------------------------------------------------------------------- adapter


class TsharkAdapter:
    """Bounded, argv-only wrapper around the optional TShark executable."""

    def __init__(
        self,
        executable: str | None = None,
        *,
        timeout: float = DEFAULT_TIMEOUT_SECONDS,
        max_output_bytes: int = DEFAULT_MAX_OUTPUT_BYTES,
        max_packets: int = DEFAULT_MAX_PACKETS,
    ) -> None:
        if timeout <= 0 or max_output_bytes < 1 or max_packets < 1:
            raise ValueError("timeout, max_output_bytes and max_packets must be positive")
        self._executable = executable
        self._timeout = timeout
        self._max_output_bytes = max_output_bytes
        self._max_packets = max_packets
        self._capability: TsharkCapability | None = None

    # ------------------------------------------------------------------ probe
    def executable(self) -> str | None:
        if self._executable:
            return self._executable
        return shutil.which("tshark")

    def detect(self, *, refresh: bool = False) -> TsharkCapability:
        """Probe for TShark once; absence is a capability state, not an error."""
        if self._capability is not None and not refresh:
            return self._capability
        executable = self.executable()
        if executable is None:
            self._capability = TsharkCapability(
                available=False, reason="tshark executable not found on PATH"
            )
            return self._capability
        try:
            completed = subprocess.run(
                [executable, "--version"],
                capture_output=True,
                text=False,
                timeout=self._timeout,
                check=False,
                shell=False,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            self._capability = TsharkCapability(
                available=False,
                executable=executable,
                reason=f"cannot execute tshark: {type(exc).__name__}",
            )
            return self._capability
        output = (completed.stdout or completed.stderr or b"")[:65536]
        first_line = output.decode("utf-8", "replace").splitlines()[0] if output else ""
        if completed.returncode != 0:
            self._capability = TsharkCapability(
                available=False,
                executable=executable,
                version=first_line,
                reason=f"tshark --version exited with {completed.returncode}",
            )
            return self._capability
        self._capability = TsharkCapability(
            available=True,
            executable=executable,
            version=first_line,
            reason="tshark is available",
        )
        return self._capability

    # ------------------------------------------------------------------ argv
    def build_argv(
        self,
        path: str | Path,
        profile: TsharkProfile | str,
        *,
        limit: int | None = None,
    ) -> list[str]:
        """Exact argv for one extraction; every element is a separate argument."""
        selected = _resolve_profile(profile)
        executable = self.executable()
        if executable is None:
            raise FileNotFoundError("tshark executable not found on PATH")
        argv = [
            executable,
            "-r",
            str(path),
            "-n",
            "-T",
            "fields",
            "-E",
            "separator=\t",
            "-E",
            "quote=d",
            "-E",
            "occurrence=a",
        ]
        if selected.display_filter:
            argv += ["-Y", selected.display_filter]
        effective_limit = self._max_packets if limit is None else min(max(1, limit), self._max_packets)
        argv += ["-c", str(effective_limit)]
        for name in selected.all_fields():
            argv += ["-e", name]
        return argv

    # ------------------------------------------------------------------ run
    def extract(
        self,
        path: str | Path,
        profile: TsharkProfile | str,
        *,
        limit: int | None = None,
    ) -> TsharkExtraction:
        """Run one profile and normalize its rows, retaining raw output as evidence."""
        selected = _resolve_profile(profile)
        capability = self.detect()
        if not capability.available:
            return TsharkExtraction(
                profile=selected.name,
                capability=capability,
                error=capability.reason or "tshark is unavailable",
            )
        capture = Path(path)
        if not capture.is_file():
            return TsharkExtraction(
                profile=selected.name,
                capability=capability,
                error=f"capture file not found: {capture}",
            )
        argv = self.build_argv(capture, selected, limit=limit)
        try:
            completed = subprocess.run(
                argv,
                capture_output=True,
                text=False,
                timeout=self._timeout,
                check=False,
                shell=False,
            )
        except subprocess.TimeoutExpired as exc:
            raw = _bounded_bytes(exc.stdout or b"", self._max_output_bytes)
            return TsharkExtraction(
                profile=selected.name,
                capability=capability,
                raw_output=raw.decode("utf-8", "replace"),
                truncated=True,
                error=f"tshark timed out after {self._timeout:g}s",
            )
        except OSError as exc:
            return TsharkExtraction(
                profile=selected.name,
                capability=capability,
                error=f"cannot execute tshark: {type(exc).__name__}",
            )
        stdout, stdout_truncated = _bounded_bytes_with_flag(
            completed.stdout or b"", self._max_output_bytes
        )
        stderr = (completed.stderr or b"")[:4096].decode("utf-8", "replace").strip()
        raw_output = stdout.decode("utf-8", "replace")
        events = self._parse_rows(selected, raw_output) if not stdout_truncated else self._parse_rows(
            selected, _complete_lines(raw_output)
        )
        error = ""
        if completed.returncode != 0:
            error = f"tshark exited with {completed.returncode}" + (f": {stderr}" if stderr else "")
        if stdout_truncated:
            error = (error + "; " if error else "") + (
                f"tshark output exceeded {self._max_output_bytes} bytes and was truncated"
            )
        return TsharkExtraction(
            profile=selected.name,
            capability=capability,
            events=events,
            raw_output=raw_output,
            truncated=stdout_truncated,
            exit_code=completed.returncode,
            error=error,
        )

    def extract_all(
        self,
        path: str | Path,
        *,
        profiles: tuple[str, ...] | None = None,
        limit: int | None = None,
    ) -> dict[str, TsharkExtraction]:
        """Run every selected CCTV profile, keyed by profile name in sorted order."""
        names = sorted(PROFILES if profiles is None else set(profiles))
        return {name: self.extract(path, name, limit=limit) for name in names}

    # ------------------------------------------------------------------ parse
    def _parse_rows(self, profile: TsharkProfile, output: str) -> list[TsharkEvent]:
        names = profile.all_fields()
        normalize = _NORMALIZERS.get(profile.name)
        events: list[TsharkEvent] = []
        for line in output.splitlines():
            if len(events) >= MAX_EVENTS:
                break
            if not line.strip():
                continue
            values = _split_row(line)
            fields: dict[str, str] = {}
            for index, name in enumerate(names):
                fields[name] = values[index] if index < len(values) else ""
            common = _normalize_common(fields)
            source = common.pop("source")
            destination = common.pop("destination")
            source_port = common.pop("source_port")
            destination_port = common.pop("destination_port")
            transport = common.pop("transport")
            vlan = common.get("vlan")
            if not source:
                source = _first(fields.get("arp.src.proto_ipv4", ""))
            if not destination:
                destination = _first(fields.get("arp.dst.proto_ipv4", ""))
            flow: FlowKey | None = None
            direction = FlowDirection.UNKNOWN
            if source and destination:
                source_endpoint = Endpoint(source, source_port)
                flow = FlowKey(
                    source_endpoint,
                    Endpoint(destination, destination_port),
                    transport,
                    vlan if isinstance(vlan, int) else None,
                )
                direction = flow.direction_of(source_endpoint)
            normalized: dict[str, Any] = dict(common)
            if normalize is not None:
                normalized.update(normalize(fields))
            stored_fields = {
                name: ("<redacted>" if name in _SENSITIVE_FIELDS and value else value)
                for name, value in fields.items()
            }
            frame_number = _int(fields.get("frame.number", ""))
            timestamp = _float(fields.get("frame.time_epoch", ""))
            events.append(
                TsharkEvent(
                    profile=profile.name,
                    protocol=profile.protocol,
                    frame_number=frame_number,
                    timestamp=timestamp,
                    flow=flow,
                    direction=direction,
                    fields=stored_fields,
                    normalized=normalized,
                    raw=line,
                )
            )
        events.sort(
            key=lambda event: (
                -1 if event.frame_number is None else event.frame_number,
                event.profile,
                event.raw,
            )
        )
        return events


# ---------------------------------------------------------------------- helpers


def _bounded_bytes_with_flag(raw: bytes, limit: int) -> tuple[bytes, bool]:
    if len(raw) <= limit:
        return raw, False
    return raw[:limit], True


def _bounded_bytes(raw: bytes, limit: int) -> bytes:
    return raw[:limit]


def _complete_lines(text: str) -> str:
    """Drop a trailing partial line produced by output truncation."""
    if not text:
        return text
    head, separator, _ = text.rpartition("\n")
    return head + separator if separator else ""


def _split_row(line: str) -> list[str]:
    """Split one TShark ``-T fields`` row.

    Fields are tab-separated.  With ``quote=d`` each value is wrapped in double
    quotes and an embedded quote is doubled, so the splitter honours quoting
    instead of naively splitting on tabs inside a value.
    """
    values: list[str] = []
    current: list[str] = []
    quoted = False
    index = 0
    while index < len(line):
        character = line[index]
        if quoted:
            if character == "\\" and index + 1 < len(line) and line[index + 1] in ('"', "\\"):
                current.append(line[index + 1])
                index += 2
                continue
            if character == '"':
                if index + 1 < len(line) and line[index + 1] == '"':
                    current.append('"')
                    index += 2
                    continue
                quoted = False
                index += 1
                continue
            current.append(character)
            index += 1
            continue
        if character == '"':
            quoted = True
            index += 1
            continue
        if character == "\t":
            values.append("".join(current))
            current = []
            index += 1
            continue
        current.append(character)
        index += 1
    values.append("".join(current))
    return values
