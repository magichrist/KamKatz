"""Generic in-memory HTTP surface for any :class:`HttpVendorAdapter`.

Vendor-specific simulators exist where the wire format is known (ISAPI, Dahua,
DVRIP).  For the remaining adapters this simulator serves each *declared*
documented endpoint with a neutral, vendor-free body and an optional Digest
challenge, so the real adapter's request loop, budget and "never overclaim"
behaviour can be exercised without inventing vendor responses.

It never opens a socket and never emits a vendor fingerprint token: a neutral
surface must score zero on the adapter's fingerprint markers.
"""

from __future__ import annotations

from dataclasses import dataclass
from urllib.parse import urlsplit

from kamkatz.recon.adapters.base import AdapterCredentials, AdapterHttpResponse, AuthScheme
from kamkatz.recon.adapters.registry import Endpoint, HttpVendorAdapter

__all__ = ["VendorHttpSimulator"]

#: Neutral body shared by every endpoint.  Contains no vendor name or marker.
NEUTRAL_BODY = "deviceName=LabDevice\nmodel=LAB-GENERIC\nfirmwareVersion=0.0-lab\n"


@dataclass
class VendorHttpSimulator:
    """One neutral HTTP device whose paths come from an adapter's declaration."""

    adapter_cls: type[HttpVendorAdapter]
    host: str = "127.0.0.1"
    port: int = 80
    require_auth: bool = False
    realm: str = "IP Camera"
    server: str = "lab-http"
    nonce: str = "0123456789abcdef"

    def endpoints(self) -> tuple[Endpoint, ...]:
        return tuple(endpoint for endpoint in self.adapter_cls.endpoints if endpoint.documented)

    def _endpoint_for(self, path: str) -> Endpoint | None:
        for endpoint in self.endpoints():
            if endpoint.path == path:
                return endpoint
        return None

    def response(
        self, url: str, *, credentials: AdapterCredentials | None = None
    ) -> AdapterHttpResponse:
        path = urlsplit(url).path
        endpoint = self._endpoint_for(path)
        if endpoint is None:
            return AdapterHttpResponse(404, {"Server": self.server}, "", url)
        if self.require_auth and credentials is None:
            return AdapterHttpResponse(
                401,
                {
                    "Server": self.server,
                    "WWW-Authenticate": (
                        f'Digest realm="{self.realm}", nonce="{self.nonce}", algorithm=MD5'
                    ),
                },
                "",
                url,
            )
        return AdapterHttpResponse(
            200,
            {"Server": self.server, "Content-Type": "text/plain"},
            NEUTRAL_BODY,
            url,
        )

    async def fetch(
        self,
        url: str,
        *,
        credentials: AdapterCredentials | None = None,
        auth: AuthScheme = AuthScheme.NONE,
        headers: dict[str, str] | None = None,
    ) -> AdapterHttpResponse:
        """``HttpFetcher`` implementation used by the real adapter."""
        return self.response(
            url, credentials=credentials if auth is not AuthScheme.NONE else None
        )
