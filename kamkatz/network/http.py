"""Guarded HTTP client with a manual, fully re-authorized redirect loop.

Every hop goes through :meth:`NetworkPolicy.guard`: destination, action class,
protocol, port, budget, rate and concurrency are checked before any request is
sent.  ``httpx``'s own redirect following is disabled; each ``Location`` target
is re-validated before it is followed, including its host, scheme and port.

The client never builds a request from raw credentials.  Credentialed use
requires an explicit non-default action class, a :class:`CredentialRef` that the
scope actually lists, and a caller-supplied header provider.  Header values are
transient, are never logged, and are scrubbed from every returned field.
"""

from __future__ import annotations

import asyncio
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any
from urllib.parse import urljoin, urlsplit, urlunsplit

import httpx

from kamkatz.scope import (
    APPROVAL_REQUIRED_CLASSES,
    ActionClass,
    CredentialRef,
)

from .policy import (
    NetworkPolicy,
    NetworkPolicyError,
    PolicyDenied,
    RedirectLimit,
    coerce_action_class,
)

SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
WRITE_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})
REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})
DEFAULT_PORTS = {"http": 80, "https": 443}
SENSITIVE_HEADERS = frozenset(
    {
        "authorization",
        "proxy-authorization",
        "cookie",
        "set-cookie",
        "www-authenticate",
        "proxy-authenticate",
        "x-api-key",
        "x-auth-token",
        "x-csrf-token",
    }
)
REDACTED = "[REDACTED]"


@dataclass(frozen=True, slots=True)
class SafeResponse:
    """A response with redacted metadata and a byte-capped body."""

    url: str
    status_code: int
    headers: dict[str, str]
    body: bytes
    redirects: tuple[str, ...]
    truncated: bool

    @property
    def text(self) -> str:
        return self.body.decode("utf-8", errors="replace")


def _redact_url(value: str | httpx.URL) -> str:
    """Strip userinfo, query and fragment from a URL before exposing it."""
    try:
        parts = urlsplit(str(value))
        host = parts.hostname or ""
        if ":" in host and not host.startswith("["):
            host = f"[{host}]"
        netloc = host
        try:
            port = parts.port
        except ValueError:
            port = None
        if port is not None:
            netloc += f":{port}"
        return urlunsplit((parts.scheme.lower(), netloc, parts.path or "/", "", ""))
    except Exception:
        return "<redacted>"


def _endpoint(value: str | httpx.URL) -> tuple[str, str, int]:
    """Validate a URL into ``(text, scheme, port)`` without any network I/O."""
    try:
        text = str(value)
        parts = urlsplit(text)
        scheme = parts.scheme.lower()
        if scheme not in DEFAULT_PORTS:
            raise PolicyDenied(f"scheme not allowed: {scheme}")
        if parts.username is not None or parts.password is not None:
            raise PolicyDenied("credentials in URL are not allowed")
        if not parts.hostname:
            raise PolicyDenied("URL has no host")
        port = parts.port
    except PolicyDenied:
        raise
    except Exception:
        raise PolicyDenied("invalid URL") from None
    if port is None:
        port = DEFAULT_PORTS[scheme]
    if not 1 <= port <= 65535:
        raise PolicyDenied(f"invalid URL port: {port}")
    return text, scheme, port


def _scrub(value: str, secrets: tuple[str, ...]) -> str:
    for secret in secrets:
        if secret:
            value = value.replace(secret, REDACTED)
    return value


def _positive_int(value: Any, name: str) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value > 0


class GuardedClient:
    """An ``httpx.AsyncClient`` whose every request passes the policy gateway."""

    def __init__(
        self,
        policy: NetworkPolicy,
        *,
        transport: httpx.AsyncBaseTransport | None = None,
        client: httpx.AsyncClient | None = None,
        user_agent: str = "KAMKATZ/0.1 (authorized-assessment)",
    ) -> None:
        if not isinstance(policy, NetworkPolicy):
            raise TypeError("GuardedClient requires a NetworkPolicy")
        if client is not None and transport is not None:
            raise ValueError("pass either a client or a transport, not both")
        self._policy = policy
        self._owns_client = client is None
        if client is not None:
            if not isinstance(client, httpx.AsyncClient):
                raise TypeError("client must be an httpx.AsyncClient")
            if getattr(client, "follow_redirects", False):
                raise ValueError("client must not follow redirects automatically")
            self._client = client
        else:
            self._client = httpx.AsyncClient(
                transport=transport,
                follow_redirects=False,
                trust_env=False,
                timeout=httpx.Timeout(policy.timeout, connect=policy.connect_timeout),
                headers={"User-Agent": user_agent},
            )

    @property
    def policy(self) -> NetworkPolicy:
        return self._policy

    @property
    def follow_redirects(self) -> bool:
        return False

    async def __aenter__(self) -> GuardedClient:
        return self

    async def __aexit__(self, *_exc: object) -> None:
        await self.aclose()

    async def aclose(self) -> None:
        if self._owns_client:
            await self._client.aclose()

    # -- public request surface ----------------------------------------------

    async def get(self, url: str | httpx.URL, **kwargs: Any) -> SafeResponse:
        return await self.request("GET", url, **kwargs)

    async def head(self, url: str | httpx.URL, **kwargs: Any) -> SafeResponse:
        return await self.request("HEAD", url, **kwargs)

    async def request(
        self,
        method: str,
        url: str | httpx.URL,
        *,
        action_class: str | ActionClass = ActionClass.SAFE_READ_ONLY,
        credential: CredentialRef | None = None,
        credential_header: Callable[[CredentialRef], tuple[str, str]] | None = None,
        headers: Mapping[str, str] | None = None,
        max_redirects: int | None = None,
        max_response_bytes: int | None = None,
    ) -> SafeResponse:
        """Send one bounded request, following only policy-approved redirects."""
        try:
            return await self._request(
                method,
                url,
                action_class=action_class,
                credential=credential,
                credential_header=credential_header,
                headers=headers,
                max_redirects=max_redirects,
                max_response_bytes=max_response_bytes,
            )
        except (NetworkPolicyError, asyncio.CancelledError):
            raise
        except Exception:
            # Do not chain arbitrary transport errors: their messages can echo
            # request URLs or headers and leak secrets into logs.
            raise NetworkPolicyError("guarded request failed") from None

    # -- implementation -------------------------------------------------------

    def _prepare_headers(
        self,
        headers: Mapping[str, str] | None,
        credential: CredentialRef | None,
        credential_header: Callable[[CredentialRef], tuple[str, str]] | None,
        klass: ActionClass,
        secrets: list[str],
    ) -> dict[str, str]:
        prepared: dict[str, str] = {}
        for name, value in (headers or {}).items():
            if str(name).lower() in SENSITIVE_HEADERS:
                continue  # caller-supplied raw secrets are never sent
            prepared[str(name)] = str(value)
        if credential is None:
            return prepared

        if credential_header is None:
            raise PolicyDenied("credential use requires a header provider")
        if klass not in {
            ActionClass.AUTHENTICATED_READ_ONLY,
            ActionClass.INTRUSIVE_STATE_CHANGE,
            ActionClass.EXTERNAL_NETWORK,
        }:
            raise PolicyDenied("credential use requires an explicit authenticated action class")
        if not self._credential_allowed(credential):
            raise PolicyDenied("credential reference is not approved by the scope")
        try:
            name, value = credential_header(credential)
        except Exception:
            raise PolicyDenied("credential resolution failed") from None
        if not isinstance(name, str) or not name.strip() or not isinstance(value, str):
            raise PolicyDenied("invalid credential header")
        prepared[name] = value
        if value:
            secrets.append(value)
        return prepared

    def _credential_allowed(self, credential: CredentialRef) -> bool:
        if not isinstance(credential, CredentialRef):
            return False
        scope_policy = getattr(self._policy, "scope_policy", None)
        scope = getattr(scope_policy, "scope", None)
        if scope is None:
            return False
        try:
            return any(ref.name == credential.name for ref in scope.credentials)
        except Exception:
            return False

    @staticmethod
    async def _read_capped(
        response: httpx.Response, cap: int, secrets: tuple[str, ...]
    ) -> tuple[bytes, bool]:
        chunks: list[bytes] = []
        total = 0
        truncated = False
        async for chunk in response.aiter_bytes():
            remaining = cap - total
            if remaining <= 0:
                truncated = True
                break
            if len(chunk) > remaining:
                chunks.append(chunk[:remaining])
                total = cap
                truncated = True
                break
            chunks.append(chunk)
            total += len(chunk)
        body = b"".join(chunks)
        for secret in secrets:
            if secret:
                body = body.replace(secret.encode("utf-8", errors="ignore"), REDACTED.encode())
        return body, truncated

    async def _request(
        self,
        method: str,
        url: str | httpx.URL,
        *,
        action_class: str | ActionClass,
        credential: CredentialRef | None,
        credential_header: Callable[[CredentialRef], tuple[str, str]] | None,
        headers: Mapping[str, str] | None,
        max_redirects: int | None,
        max_response_bytes: int | None,
    ) -> SafeResponse:
        method_text = str(method).strip().upper()
        klass = coerce_action_class(action_class)
        if klass is None:
            raise PolicyDenied("unknown action class")
        if method_text not in SAFE_METHODS | WRITE_METHODS:
            raise PolicyDenied(f"method not allowed: {method_text}")
        if method_text in WRITE_METHODS and klass not in APPROVAL_REQUIRED_CLASSES:
            raise PolicyDenied("state-changing method requires an explicitly approved class")

        redirect_limit = self._policy.max_redirects if max_redirects is None else max_redirects
        byte_cap = (
            self._policy.max_response_bytes if max_response_bytes is None else max_response_bytes
        )
        if not _positive_int(redirect_limit, "max_redirects") and redirect_limit != 0:
            raise PolicyDenied("max_redirects must be a non-negative integer")
        if not _positive_int(byte_cap, "max_response_bytes"):
            raise PolicyDenied("max_response_bytes must be a positive integer")
        redirect_limit = int(redirect_limit)
        byte_cap = int(byte_cap)

        secrets: list[str] = []
        request_headers = self._prepare_headers(
            headers, credential, credential_header, klass, secrets
        )
        secret_tuple = tuple(secrets)
        current: str | httpx.URL = url
        redirects: tuple[str, ...] = ()

        for hop in range(redirect_limit + 1):
            text, scheme, port = _endpoint(current)
            decision = self._policy.authorize(text, klass, protocol=scheme, port=port)
            if not decision.allowed:
                raise PolicyDenied(f"request denied: {decision.reason}", decision)

            async with self._policy.guard(text, klass, protocol=scheme, port=port):
                request = self._client.build_request(method_text, text, headers=request_headers)
                response = await self._client.send(
                    request, follow_redirects=False, stream=True
                )
                try:
                    location = response.headers.get("location")
                    if response.status_code in REDIRECT_STATUSES and location:
                        if hop >= redirect_limit:
                            raise RedirectLimit(f"redirect limit exceeded ({redirect_limit})")
                        next_url = urljoin(text, location)
                        next_text, next_scheme, next_port = _endpoint(next_url)
                        next_decision = self._policy.authorize(
                            next_text, klass, protocol=next_scheme, port=next_port
                        )
                        if not next_decision.allowed:
                            raise PolicyDenied(
                                f"redirect denied: {next_decision.reason}", next_decision
                            )
                        redirects += (_redact_url(next_text),)
                        current = next_text
                        continue

                    body, truncated = await self._read_capped(response, byte_cap, secret_tuple)
                    response_headers = {
                        name: _scrub(value, secret_tuple)
                        for name, value in response.headers.items()
                        if name.lower() not in SENSITIVE_HEADERS
                    }
                    return SafeResponse(
                        url=_redact_url(text),
                        status_code=response.status_code,
                        headers=response_headers,
                        body=body,
                        redirects=redirects,
                        truncated=truncated,
                    )
                finally:
                    await response.aclose()

        raise RedirectLimit(f"redirect limit exceeded ({redirect_limit})")
