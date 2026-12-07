"""Firmware version parsing and affected-range checks.

Parsers are total (unparseable input returns ``None``) because firmware
strings come from untrusted device banners.
"""

from .version_parser import (
    FirmwareRange,
    Version,
    parse_dahua_firmware,
    parse_generic_firmware,
    parse_hikvision_firmware,
)

__all__ = [
    "FirmwareRange",
    "Version",
    "parse_dahua_firmware",
    "parse_generic_firmware",
    "parse_hikvision_firmware",
]
