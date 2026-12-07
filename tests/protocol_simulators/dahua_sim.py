"""Deterministic in-memory Dahua-like HTTP simulator.

Serves ``magicBox.cgi`` system information, device type, config sections and
an ``/RPC2`` Digest challenge through the KAMKATZ Dahua adapter's
``HttpFetcher`` protocol.  Includes several model/firmware branches and
independent Digest verification (the simulator does not reuse the adapter's
digest implementation to check it).

No socket is opened; every body is bounded by ``MAX_BODY_BYTES``.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from kamkatz.recon.adapters.base import AdapterCredentials, AdapterHttpResponse, AuthScheme

MAX_BODY_BYTES = 64 * 1024

SYSTEM_INFO_PATH = "/cgi-bin/magicBox.cgi?action=getSystemInfo"
DEVICE_TYPE_PATH = "/cgi-bin/magicBox.cgi?action=getDeviceType"
RPC2_PATH = "/RPC2"

#: known model/firmware branches
BRANCHES: dict[str, dict[str, str]] = {
    "ipc_v2_800": {"model": "IPC-HDW2831T-AS-S2", "firmware": "2.800.0000000.0.R"},
    "ipc_v2_400": {"model": "IPC-HFW1320S", "firmware": "2.400.0000.0.R"},
    "nvr_v4": {"model": "NVR5216-16P-4KS2", "firmware": "4.000.0000000.0.R"},
    "unknown": {"model": "", "firmware": ""},
}

_PARAM_RE = re.compile(r'([A-Za-z0-9_-]+)\s*=\s*(?:"([^"]*)"|([^,\s]+))')


def _md5(value: str) -> str:
    return hashlib.md5(value.encode("utf-8")).hexdigest()


def _params(header: str) -> dict[str, str]:
    body = header.split(None, 1)[1] if " " in header else header
    return {
        match.group(1).lower(): match.group(2) if match.group(2) is not None else match.group(3)
        for match in _PARAM_RE.finditer(body)
    }


@dataclass
class DahuaSimulator:
    """One simulated Dahua HTTP device."""

    host: str = "127.0.0.1"
    port: int = 80
    branch: str = "ipc_v2_800"
    model: str | None = None
    firmware: str | None = None
    serial: str = "5J036A3PAJ00001"
    hardware_version: str = "1.00"
    processor: str = "S3LM"
    device_type: str = "IPC"
    require_auth: bool = True
    realm: str | None = None
    nonce: str = "8f3c2a1b7e6d5c4b3a291807f6e5d4c3"
    qop: str = ""
    username: str = "admin"
    password: str = "admin"
    max_body_bytes: int = MAX_BODY_BYTES
    configs: dict[str, str] = field(default_factory=dict)

    def __post_init__(self) -> None:
        branch = BRANCHES.get(self.branch, BRANCHES["unknown"])
        if self.model is None:
            self.model = branch["model"]
        if self.firmware is None:
            self.firmware = branch["firmware"]
        if self.realm is None:
            self.realm = f"Login to {self.model or 'Dahua device'}"

    # ------------------------------------------------------------------ bodies
    def _cap(self, text: str) -> str:
        return text[: self.max_body_bytes]

    def system_info_text(
        self,
        *,
        model: str | None = None,
        firmware: str | None = None,
        serial: str | None = None,
    ) -> str:
        chosen_model = self.model if model is None else model
        chosen_firmware = self.firmware if firmware is None else firmware
        chosen_serial = self.serial if serial is None else serial
        return self._cap(
            "appAutoStart=true\n"
            f"deviceType={chosen_model}\n"
            f"hardwareVersion={self.hardware_version}\n"
            f"processor={self.processor}\n"
            f"serialNumber={chosen_serial}\n"
            f"updateSerial={chosen_model}\n"
            f"updateSerialCloudUpgrade={chosen_model}:01:02:03:04:05:06:0A0B0C\n"
            f"version={chosen_firmware}\n"
        )

    def device_type_text(self, *, model: str | None = None) -> str:
        return f"type={self.model if model is None else model}\n"

    def config_text(self, name: str) -> str:
        if name in self.configs:
            return self._cap(self.configs[name])
        defaults = {
            "General": "table.General.LocalNo=1\ntable.General.MachineName=FrontDoor\n",
            "Machine": "table.Machine.DeviceType=IPC\ntable.Machine.SerialNo=5J036A3PAJ00001\n",
            "AVServer": "table.AVServer.MaxConn=120\ntable.AVServer.Password=should-not-leak\n",
        }
        return self._cap(defaults.get(name, ""))

    def malformed_system_info(self, variant: str = "truncated") -> str:
        valid = self.system_info_text()
        if variant == "junk":
            return "not a key value document \x00\x01"
        if variant == "oversized":
            kept = valid
            while len(kept) < min(self.max_body_bytes, len(valid) + 4096):
                kept += valid
            return self._cap(kept)
        return valid[: len(valid) // 2]

    # ------------------------------------------------------------------ digest
    def challenge_header(self) -> str:
        qop = f', qop="{self.qop}"' if self.qop else ""
        return (
            f'Digest realm="{self.realm}", nonce="{self.nonce}", '
            f"algorithm=MD5{qop}"
        )

    def unauthorized(self) -> tuple[int, dict[str, str], str]:
        return (
            401,
            {"WWW-Authenticate": self.challenge_header(), "Server": "webs"},
            "<html><body>401 Unauthorized</body></html>",
        )

    def verify_digest(self, auth_header: str, method: str, uri: str) -> bool:
        """Independently validate a Digest ``Authorization`` header."""
        if not auth_header or not auth_header.lower().startswith("digest "):
            return False
        params = _params(auth_header)
        if params.get("username") != self.username or params.get("nonce") != self.nonce:
            return False
        if params.get("uri") != uri:
            return False
        ha1 = _md5(f"{self.username}:{self.realm}:{self.password}")
        ha2 = _md5(f"{method.upper()}:{uri}")
        if params.get("qop"):
            expected = _md5(
                f"{ha1}:{self.nonce}:{params.get('nc', '')}:"
                f"{params.get('cnonce', '')}:{params['qop']}:{ha2}"
            )
        else:
            expected = _md5(f"{ha1}:{self.nonce}:{ha2}")
        return params.get("response") == expected

    # ------------------------------------------------------------------ routing
    def handle(
        self,
        path: str,
        *,
        method: str = "GET",
        auth_header: str = "",
    ) -> tuple[int, dict[str, str], str]:
        """Return ``(status, headers, body)`` for one request."""
        uri = path if "://" not in path else urlsplit(path).path + (
            f"?{urlsplit(path).query}" if urlsplit(path).query else ""
        )
        headers = {"Server": "webs"}
        if self.require_auth and not self.verify_digest(auth_header, method, uri):
            return self.unauthorized()
        if uri.startswith(SYSTEM_INFO_PATH):
            return 200, headers, self.system_info_text()
        if uri.startswith(DEVICE_TYPE_PATH):
            return 200, headers, self.device_type_text()
        if uri.startswith("/cgi-bin/configManager.cgi"):
            name = "General"
            if "name=" in uri:
                name = uri.split("name=", 1)[1].split("&", 1)[0]
            return 200, headers, self.config_text(name)
        if uri.startswith(RPC2_PATH):
            return 200, headers, "<html><body>RPC2</body></html>"
        return 404, headers, ""

    async def fetch(
        self,
        url: str,
        *,
        credentials: AdapterCredentials | None = None,
        auth: AuthScheme = AuthScheme.NONE,
        headers: dict[str, str] | None = None,
    ) -> AdapterHttpResponse:
        """``HttpFetcher`` implementation used by the real Dahua adapter."""
        method = "GET"
        uri = url if "://" not in url else urlsplit(url).path + (
            f"?{urlsplit(url).query}" if urlsplit(url).query else ""
        )
        auth_header = ""
        if credentials is not None and auth is AuthScheme.DIGEST:
            challenge = f'Digest realm="{self.realm}", nonce="{self.nonce}"'
            if self.qop:
                challenge += f', qop="{self.qop}"'
            # Build the header the way a client would, without importing the
            # adapter's own digest helper: the simulator must stay independent.
            ha1 = _md5(f"{credentials.username}:{self.realm}:{credentials.password}")
            ha2 = _md5(f"{method}:{uri}")
            if self.qop:
                cnonce = "0a1b2c3d"
                response = _md5(f"{ha1}:{self.nonce}:00000001:{cnonce}:auth:{ha2}")
                auth_header = (
                    f'Digest username="{credentials.username}", realm="{self.realm}", '
                    f'nonce="{self.nonce}", uri="{uri}", response="{response}", '
                    f'qop=auth, nc=00000001, cnonce="{cnonce}"'
                )
            else:
                response = _md5(f"{ha1}:{self.nonce}:{ha2}")
                auth_header = (
                    f'Digest username="{credentials.username}", realm="{self.realm}", '
                    f'nonce="{self.nonce}", uri="{uri}", response="{response}"'
                )
        status, response_headers, body = self.handle(
            url, method=method, auth_header=auth_header
        )
        return AdapterHttpResponse(
            status_code=status, headers=dict(response_headers), body=body, url=url
        )
