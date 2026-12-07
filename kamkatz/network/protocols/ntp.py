"""NTP timing metadata parser.

Only the fixed 48-byte header is interpreted: version, mode, stratum, poll,
precision, reference id and the transmit timestamp converted to Unix time.
The payload is never trusted to be a valid clock reading.
"""

from __future__ import annotations

import ipaddress

from ..analysis.models import Confidence
from ._common import make_observation
from .registry import ParseContext

__all__ = ["NtpParser"]

_MODES = {
    0: "reserved",
    1: "symmetric-active",
    2: "symmetric-passive",
    3: "client",
    4: "server",
    5: "broadcast",
    6: "control",
    7: "private",
}
_NTP_EPOCH_OFFSET = 2_208_988_800


class NtpParser:
    """Parse the NTP header from a UDP payload."""

    id = "ntp"
    versions = ("1", "2", "3", "4")
    safe_for_auto_parse = True

    def parse(self, context: ParseContext):
        payload = context.payload
        if len(payload) < 48:
            context.reject("ntp: shorter than the 48-byte header")
            return None
        first = payload[0]
        leap = (first >> 6) & 0x03
        version = (first >> 3) & 0x07
        mode = first & 0x07
        if version == 0 or mode not in _MODES:
            context.reject("ntp: invalid version/mode")
            return None
        port_match = bool({context.source_port, context.destination_port} & {123, 1123})
        stratum = payload[1]
        if not port_match and (stratum > 16 or version < 3 or mode not in (1, 2, 3, 4, 5)):
            context.reject("ntp: implausible header outside a known NTP port")
            return None
        poll = payload[2]
        precision = payload[3]
        root_delay = int.from_bytes(payload[4:8], "big", signed=True) / 65536.0
        root_dispersion = int.from_bytes(payload[8:12], "big") / 65536.0
        reference_id = payload[12:16]
        transmit_seconds = int.from_bytes(payload[40:44], "big")
        transmit_fraction = int.from_bytes(payload[44:48], "big")
        ref_text = reference_id.hex()
        if stratum <= 1:
            ref_text = str(ipaddress.IPv4Address(reference_id))
        unix_time = None
        if transmit_seconds:
            unix_time = transmit_seconds - _NTP_EPOCH_OFFSET + transmit_fraction / 2**32
        details: dict[str, object] = {
            "leap": leap,
            "version": version,
            "mode": _MODES[mode],
            "stratum": stratum,
            "poll": poll,
            "precision": precision,
            "root_delay": round(root_delay, 6),
            "root_dispersion": round(root_dispersion, 6),
            "reference_id": ref_text,
            "transmit_unix_time": None if unix_time is None else round(unix_time, 6),
        }
        summary = f"NTP v{version} mode={_MODES[mode]} stratum={stratum}"
        confidence = Confidence.HIGH if port_match else Confidence.MEDIUM
        return make_observation(
            context,
            parser_id=self.id,
            parser_version=self.versions[-1],
            protocol="ntp",
            confidence=confidence,
            summary=summary,
            details=details,
        )
