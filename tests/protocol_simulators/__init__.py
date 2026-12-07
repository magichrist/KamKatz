"""Reusable, deterministic protocol simulators for integration tests.

Each simulator renders protocol-accurate responses (ONVIF SOAP, RTSP, DVRIP,
ISAPI, Dahua HTTP, recorder inventory, OEM ambiguity scenarios and HTTP edge
cases) without opening a socket.  Everything is offline, deterministic and
size/time capped so a simulator can never turn a test into a network call.
"""

from __future__ import annotations

__all__: list[str] = []
