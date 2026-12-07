"""Governed Metasploit RPC client.

The client speaks the documented JSON-RPC 2.0 interface (``/api/v1/json-rpc``)
and can use MessagePack framing when the optional ``msgpack`` package is
installed.  It exposes only what a camera assessment needs:

* ``login`` / ``version`` / health and compatibility checks,
* ``module_info``,
* ``module_check`` - the safe, non-executing check path,
* ``module_execute`` - which exists but refuses to do anything unless it is
  handed a complete :class:`ExecutionApproval`.

Safety properties enforced here, not just documented:

* the RPC token is resolved from a ``0600`` secret file or a
  :class:`~kamkatz.credentials.references.CredentialReference` backed by a
  secret vault - never from plain configuration, argv or logs;
* non-loopback endpoints are refused unless the operator explicitly opts in
  *and* the connection uses TLS;
* request/response logs are sanitized through the evidence redactor, and the
  token is registered as a secret before any logged call;
* ``module_execute`` requires a single explicit target, an exact module path
  and hash, an impact-preview acknowledgement and a second confirmation, all
  bound to a fresh approval record.

Nothing in this module is imported by the scan/assess pipeline.
"""

from __future__ import annotations

import ipaddress
import os
import re
import time
from collections import deque
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from enum import Enum
from pathlib import Path
from typing import Any, Protocol

import httpx

from ...credentials.references import CredentialReference, SecretVault
from ...evidence.redaction import Redactor

__all__ = [
    "MAX_APPROVAL_AGE_MINUTES",
    "CheckCode",
    "CompatibilityReport",
    "ExecutionApproval",
    "ExecutionNotApproved",
    "ExecutionResult",
    "HttpTransport",
    "InsecureSecretFileError",
    "MetasploitRPC",
    "MetasploitRPCError",
    "OptionNotAllowed",
    "RPCConfigurationError",
    "RPCResponseError",
    "RPCTimeout",
    "RPCTransport",
    "TargetNotAllowed",
    "UnsafeRPCEndpoint",
    "prepare_target_options",
    "token_from_secret_file",
    "validate_single_target",
]

DEFAULT_RPC_PATH = "/api/v1/json-rpc"
DEFAULT_RPC_PORT = 55553
#: An approval is bound to one run and expires quickly by design.
MAX_APPROVAL_AGE_MINUTES = 30
#: Module types the RPC surface accepts at all.
_MODULE_TYPES = frozenset({"auxiliary", "exploit"})
#: Options that would hand payload, session, evasion or post-exploitation
#: control to the module.  They are rejected before anything is sent.
_FORBIDDEN_OPTIONS = frozenset(
    {
        "payload",
        "lhost",
        "lport",
        "srvhost",
        "srvport",
        "handler",
        "disablepayloadhandler",
        "autorunscript",
        "initialautorunscript",
        "postmodule",
        "session",
        "sessions",
        "exitfunc",
        "encoder",
        "nop",
        "evasion",
    }
)


class MetasploitRPCError(RuntimeError):
    """Base error for every Metasploit RPC failure."""


class RPCConfigurationError(MetasploitRPCError):
    """The client is misconfigured (missing token, bad endpoint, bad module)."""


class UnsafeRPCEndpoint(RPCConfigurationError):
    """A non-loopback endpoint was requested without TLS and explicit opt-in."""


class InsecureSecretFileError(RPCConfigurationError):
    """The secret file is readable by group/other."""


class RPCResponseError(MetasploitRPCError):
    """The RPC server returned an error or a malformed response."""


class RPCTimeout(MetasploitRPCError):
    """A module job did not complete within the poll budget."""


class TargetNotAllowed(MetasploitRPCError):
    """A wildcard, range or multi-host target was supplied."""


class OptionNotAllowed(MetasploitRPCError):
    """A payload/session/evasion option was supplied."""


class ExecutionNotApproved(MetasploitRPCError):
    """Module execution was requested without a complete, fresh approval."""


class CheckCode(str, Enum):
    """Normalized Metasploit ``check`` outcome.

    Values follow ``Msf::Exploit::CheckCode``; unknown server strings map to
    :attr:`UNKNOWN` rather than being guessed at.
    """

    SAFE = "safe"
    DETECTED = "detected"
    VULNERABLE = "vulnerable"
    APPEARS_VULNERABLE = "appears-vulnerable"
    UNKNOWN = "unknown"
    UNSAFE = "unsafe"
    ERROR = "error"
    NOT_SUPPORTED = "not-supported"

    @classmethod
    def from_msf(cls, value: str) -> CheckCode:
        """Map a raw Metasploit code string onto this enum."""
        normalized = (value or "").strip().lower().replace("_", "-")
        aliases = {
            "safe": cls.SAFE,
            "detected": cls.DETECTED,
            "vulnerable": cls.VULNERABLE,
            "appears": cls.APPEARS_VULNERABLE,
            "appears-vulnerable": cls.APPEARS_VULNERABLE,
            "unknown": cls.UNKNOWN,
            "unsafe": cls.UNSAFE,
            "error": cls.ERROR,
            "not-supported": cls.NOT_SUPPORTED,
            "unsupported": cls.NOT_SUPPORTED,
            "no-target": cls.NOT_SUPPORTED,
        }
        return aliases.get(normalized, cls.UNKNOWN)


@dataclass(frozen=True, slots=True)
class CompatibilityReport:
    """Result of comparing the endpoint with the supported framework line."""

    compatible: bool
    framework_version: str = ""
    api_version: str = ""
    notes: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class ExecutionApproval:
    """Everything an operator must have acknowledged before a module runs.

    There is deliberately no token, password or free-form secret field: the
    approval is metadata, safe to serialize into the audit log.
    """

    module_path: str
    module_hash: str
    target: str
    operator: str
    approved_at: datetime
    impact_preview_ack: bool = False
    second_confirmation: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "module_path": self.module_path,
            "module_hash": self.module_hash,
            "target": self.target,
            "operator": self.operator,
            "approved_at": _to_utc(self.approved_at).isoformat(),
            "impact_preview_ack": self.impact_preview_ack,
            "second_confirmation": self.second_confirmation,
        }


@dataclass(frozen=True, slots=True)
class ExecutionResult:
    """Outcome of an approved ``module.execute`` call."""

    job_id: str
    outcome: str
    code: str = ""
    message: str = ""
    raw: Mapping[str, Any] = field(default_factory=dict, repr=False)

    def to_dict(self) -> dict[str, Any]:
        return {
            "job_id": self.job_id,
            "outcome": self.outcome,
            "code": self.code,
            "message": self.message,
        }


# ------------------------------------------------------------------ transport
class RPCTransport(Protocol):
    """Minimal transport seam so tests can drive the client without a socket."""

    def set_token(self, token: str) -> None:
        """Attach the bearer token to subsequent requests."""

    def post(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Send one JSON-RPC envelope and return the decoded response."""


def _msgpack() -> Any:
    try:
        import msgpack  # type: ignore[import-not-found]
    except ImportError:
        raise RPCConfigurationError(
            "MessagePack RPC mode requires the optional 'msgpack' package"
        ) from None
    return msgpack


class HttpTransport:
    """JSON-RPC over HTTP(S), with optional MessagePack framing.

    The bearer token is only ever placed in the ``Authorization`` header; it
    is never part of the URL, the payload or any log line.
    """

    def __init__(
        self,
        url: str,
        *,
        timeout: float = 10.0,
        serialization: str = "json",
        client: httpx.Client | None = None,
    ) -> None:
        if serialization not in {"json", "msgpack"}:
            raise RPCConfigurationError(f"unsupported RPC serialization: {serialization!r}")
        self.url = url
        self.timeout = timeout
        self.serialization = serialization
        self._client = client
        self._token: str | None = None

    def set_token(self, token: str) -> None:
        self._token = token

    def post(self, payload: dict[str, Any]) -> dict[str, Any]:
        headers: dict[str, str] = {}
        if self._token:
            headers["Authorization"] = f"Bearer {self._token}"
        client = self._client if self._client is not None else httpx.Client()
        try:
            if self.serialization == "msgpack":
                headers["Content-Type"] = "application/msgpack"
                response = client.post(
                    self.url,
                    content=_msgpack().packb(payload),
                    headers=headers,
                    timeout=self.timeout,
                )
            else:
                headers["Content-Type"] = "application/json"
                response = client.post(
                    self.url, json=payload, headers=headers, timeout=self.timeout
                )
            response.raise_for_status()
            if self.serialization == "msgpack":
                data = _msgpack().unpackb(response.content, raw=False)
            else:
                data = response.json()
        finally:
            if self._client is None:
                client.close()
        if not isinstance(data, Mapping):
            raise RPCResponseError("RPC response must be an object")
        return dict(data)


# --------------------------------------------------------------------- secrets
def token_from_secret_file(path: str | Path) -> str:
    """Read an RPC token from a secret file that must not be group/other readable.

    The file has to be a regular file with mode ``0600`` (``0400`` is accepted
    because it is strictly more restrictive).  Anything looser is refused
    rather than silently used.
    """
    secret_path = Path(path)
    if not secret_path.is_file():
        raise RPCConfigurationError(f"secret file not found: {secret_path}")
    if os.name == "posix":
        mode = secret_path.stat().st_mode & 0o777
        if mode & 0o077:
            raise InsecureSecretFileError(
                f"secret file {secret_path} must be 0600 (found {mode:04o})"
            )
    token = secret_path.read_text(encoding="utf-8").strip()
    if not token:
        raise RPCConfigurationError(f"secret file {secret_path} is empty")
    return token


# --------------------------------------------------------------------- targets
_RANGE_RES = (
    re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}-\d{1,3}$"),
    re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}-\d{1,3}(?:\.\d{1,3}){3}$"),
)


def _split_host_port(value: str) -> tuple[str, int | None]:
    if value.startswith("["):
        match = re.match(r"^\[([^\]]+)\](?::(\d+))?$", value)
        if match is None:
            return "", None
        return match.group(1), int(match.group(2)) if match.group(2) else None
    if value.count(":") == 1:
        host, _, port = value.partition(":")
        if port.isdigit():
            return host, int(port)
    return value, None


def validate_single_target(target: str) -> str:
    """Return ``target`` if it is one explicit host, else raise.

    Wildcards, CIDR blocks, ranges and comma-separated lists are exactly what
    the intrusive path must never accept.
    """
    if not isinstance(target, str):
        raise TargetNotAllowed("target must be a string")
    value = target.strip()
    if not value:
        raise TargetNotAllowed("target must not be empty")
    lowered = value.lower()
    if lowered in {"all", "any", "*", "0.0.0.0/0", "::/0"}:
        raise TargetNotAllowed(f"wildcard target is not allowed: {value!r}")
    if any(char in value for char in ",*?[]") or any(char.isspace() for char in value):
        raise TargetNotAllowed(f"target must be a single explicit host: {value!r}")
    if "/" in value:
        raise TargetNotAllowed(f"CIDR ranges are not allowed; select one target: {value!r}")
    host, port = _split_host_port(value)
    if not host:
        raise TargetNotAllowed(f"target must be a single explicit host: {value!r}")
    if any(pattern.match(host) for pattern in _RANGE_RES):
        raise TargetNotAllowed(f"target ranges are not allowed; select one target: {value!r}")
    if port is not None and not 1 <= port <= 65535:
        raise TargetNotAllowed(f"target port out of range: {port}")
    return value


def _is_loopback(host: str) -> bool:
    value = (host or "").strip().strip("[]")
    if value.lower() == "localhost":
        return True
    try:
        return ipaddress.ip_address(value).is_loopback
    except ValueError:
        return False


def prepare_target_options(
    options: Mapping[str, Any] | None, target: str
) -> dict[str, Any]:
    """Merge operator options with the one explicit target, rejecting abuse.

    ``RHOST``/``RHOSTS`` may only restate ``target`` exactly; wildcard lists,
    ranges and a different host are refused.  Payload/session/evasion options
    are refused outright.
    """
    merged = {str(key): value for key, value in dict(options or {}).items()}
    for key in list(merged):
        if key.strip().lower() in _FORBIDDEN_OPTIONS:
            raise OptionNotAllowed(
                f"option {key!r} is not permitted: payload, session, evasion and "
                "post-exploitation control are out of scope"
            )
    for key in ("RHOSTS", "rhosts", "RHOST", "rhost"):
        if key in merged:
            declared = str(merged.pop(key)).strip()
            if declared and declared != target:
                raise TargetNotAllowed(
                    f"module option {key}={declared!r} does not match the single "
                    f"approved target {target!r}"
                )
    merged["RHOST"] = target
    return merged


def _to_utc(value: datetime) -> datetime:
    if not isinstance(value, datetime):
        raise ExecutionNotApproved("approved_at must be a datetime")
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def _major_version(value: str) -> int | None:
    match = re.match(r"^\s*(\d+)", value or "")
    return int(match.group(1)) if match else None


# ---------------------------------------------------------------------- client
class MetasploitRPC:
    """A narrow, guarded client for a configured Metasploit RPC endpoint.

    Parameters
    ----------
    host, port, tls:
        Endpoint.  Loopback is the default; a remote endpoint additionally
        requires ``allow_remote=True`` and ``tls=True``.
    secret_file / credential + vault:
        The only two ways the bearer token can enter the client.
    transport:
        Test seam.  When omitted, an :class:`HttpTransport` is built.
    poll_interval, poll_attempts:
        Bounded wait for asynchronous ``module.check``/``module.execute`` jobs.
    """

    def __init__(
        self,
        host: str = "127.0.0.1",
        port: int = DEFAULT_RPC_PORT,
        *,
        tls: bool = False,
        allow_remote: bool = False,
        secret_file: str | Path | None = None,
        credential: CredentialReference | None = None,
        vault: SecretVault | None = None,
        transport: RPCTransport | None = None,
        timeout: float = 10.0,
        poll_interval: float = 0.5,
        poll_attempts: int = 20,
        path: str = DEFAULT_RPC_PATH,
        serialization: str = "json",
    ) -> None:
        if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
            raise RPCConfigurationError(f"invalid RPC port: {port!r}")
        if not _is_loopback(host):
            if not allow_remote:
                raise UnsafeRPCEndpoint(
                    f"RPC endpoint {host!r} is not loopback; pass allow_remote=True "
                    "to permit it"
                )
            if not tls:
                raise UnsafeRPCEndpoint(
                    f"remote RPC endpoint {host!r} requires authenticated TLS"
                )
        if credential is not None and not isinstance(credential, CredentialReference):
            raise TypeError("credential must be a CredentialReference")
        if poll_attempts < 1:
            raise RPCConfigurationError("poll_attempts must be >= 1")

        self.host = host
        self.port = port
        self.tls = tls
        self.secret_file = Path(secret_file) if secret_file is not None else None
        self.credential = credential
        self.vault = vault
        self.poll_interval = poll_interval
        self.poll_attempts = poll_attempts
        self._transport: RPCTransport = (
            transport
            if transport is not None
            else HttpTransport(
                f"{'https' if tls else 'http'}://{host}:{port}{path}",
                timeout=timeout,
                serialization=serialization,
            )
        )
        self._token: str | None = None
        self._logged_in = False
        self._framework_version = ""
        self._compatibility: CompatibilityReport | None = None
        self._health_reason = "not checked"
        self._last_check_message = ""
        self._redactor = Redactor()
        self._log: deque[str] = deque(maxlen=500)
        self._next_id = 1

    # -- identity ---------------------------------------------------------
    def __repr__(self) -> str:
        """Render the endpoint only: never a token, secret path or credential."""
        return f"{type(self).__name__}(host={self.host!r}, port={self.port!r}, tls={self.tls!r})"

    @property
    def framework_version(self) -> str:
        """Version reported by the endpoint after a successful login."""
        return self._framework_version

    @property
    def compatibility(self) -> CompatibilityReport | None:
        """The compatibility report produced by the last login."""
        return self._compatibility

    @property
    def last_check_message(self) -> str:
        """Sanitized message returned by the most recent ``module_check``."""
        return self._last_check_message

    @property
    def health_reason(self) -> str:
        """Human explanation of the last health probe."""
        return self._health_reason

    def request_log(self) -> tuple[str, ...]:
        """Sanitized request/response log; never contains the token."""
        return tuple(self._log)

    # -- authentication ---------------------------------------------------
    def _resolve_token(self) -> str:
        if self.secret_file is not None:
            return token_from_secret_file(self.secret_file)
        if self.credential is not None:
            if self.vault is None:
                raise RPCConfigurationError(
                    "a credential reference requires a secret vault to resolve it"
                )
            token = self.vault.get(self.credential.reference_id)
            if not token:
                raise RPCConfigurationError(
                    f"credential {self.credential.reference_id!r} is not available in the vault"
                )
            return token
        raise RPCConfigurationError(
            "no RPC token configured: provide a 0600 secret file or a credential reference"
        )

    def login(self) -> str:
        """Resolve the token, authenticate the transport and verify the endpoint."""
        token = self._resolve_token()
        self._token = token
        self._redactor.add_secret(token)
        self._transport.set_token(token)
        info = self.version()
        self._framework_version = str(info.get("version", "") or "")
        report = self.compatibility_report(info)
        self._compatibility = report
        if not report.compatible:
            detail = "; ".join(report.notes) or "unsupported Metasploit version"
            raise RPCConfigurationError(f"incompatible Metasploit RPC endpoint: {detail}")
        self._logged_in = True
        return self._framework_version

    def _ensure_authenticated(self) -> None:
        if not self._logged_in:
            self.login()

    # -- low-level calls --------------------------------------------------
    def _call(self, method: str, params: list[Any]) -> Any:
        request_id = self._next_id
        self._next_id += 1
        payload = {"jsonrpc": "2.0", "method": method, "id": request_id, "params": params}
        self._log.append(f"-> {method} {self._redactor.redact_value(params)}")
        response = self._transport.post(payload)
        if not isinstance(response, Mapping):
            raise RPCResponseError(f"{method}: malformed RPC response")
        error = response.get("error")
        if error:
            message = error.get("message") if isinstance(error, Mapping) else str(error)
            self._log.append(
                f"<- {method} error: {self._redactor.redact_text(str(message))}"
            )
            raise RPCResponseError(f"{method} failed: {message}")
        if "result" not in response:
            raise RPCResponseError(f"{method}: response has no result")
        result = response["result"]
        self._log.append(f"<- {method} {self._redactor.redact_value(result)}")
        return result

    # -- health / version -------------------------------------------------
    def version(self) -> dict[str, Any]:
        """Return the ``core.version`` record."""
        result = self._call("core.version", [])
        if not isinstance(result, Mapping):
            raise RPCResponseError("core.version returned a malformed result")
        return dict(result)

    def compatibility_report(self, info: Mapping[str, Any] | None = None) -> CompatibilityReport:
        """Compare the endpoint version with the supported Metasploit 6.x line."""
        data = dict(self.version()) if info is None else dict(info)
        framework = str(data.get("version", "") or "")
        api = str(data.get("api", "") or "")
        notes: list[str] = []
        major = _major_version(framework)
        compatible = major is not None and major >= 6
        if major is None:
            notes.append(f"framework version is unknown: {framework!r}")
        elif major < 6:
            notes.append(f"framework {framework} predates the supported 6.x line")
        api_major = _major_version(api)
        if api and api_major is not None and api_major < 1:
            compatible = False
            notes.append(f"RPC API {api} is not supported")
        return CompatibilityReport(
            compatible=compatible,
            framework_version=framework,
            api_version=api,
            notes=tuple(notes),
        )

    def health(self) -> bool:
        """Probe the endpoint and cache a human-readable reason."""
        try:
            info = self.version()
        except MetasploitRPCError as exc:
            self._health_reason = str(exc)
            return False
        self._health_reason = f"framework {info.get('version', 'unknown')}"
        return True

    # -- modules ----------------------------------------------------------
    @staticmethod
    def _validate_module(module_type: str, name: str) -> tuple[str, str]:
        normalized_type = (module_type or "").strip().lower()
        if normalized_type not in _MODULE_TYPES:
            raise RPCConfigurationError(
                f"module type {module_type!r} is not supported "
                "(only auxiliary/ and exploit/ modules)"
            )
        normalized_name = (name or "").strip().strip("/")
        if not normalized_name:
            raise RPCConfigurationError("module name must not be empty")
        if normalized_name.split("/", 1)[0] != normalized_type:
            raise RPCConfigurationError(
                f"module {normalized_name!r} does not start with {normalized_type!r}"
            )
        return normalized_type, normalized_name

    def _prepare_options(
        self, options: Mapping[str, Any] | None, target: str
    ) -> dict[str, Any]:
        return prepare_target_options(options, target)

    def module_info(self, module_type: str, name: str) -> dict[str, Any]:
        """Return the documented ``module.info`` record for one module."""
        module_type, name = self._validate_module(module_type, name)
        self._ensure_authenticated()
        result = self._call("module.info", [module_type, name])
        if not isinstance(result, Mapping):
            raise RPCResponseError("module.info returned a malformed result")
        return dict(result)

    def module_check(
        self,
        module_type: str,
        name: str,
        target: str,
        options: Mapping[str, Any] | None = None,
    ) -> CheckCode:
        """Run ``module.check`` (never ``module.execute``) and return its code."""
        module_type, name = self._validate_module(module_type, name)
        target = validate_single_target(target)
        prepared = prepare_target_options(options, target)
        self._ensure_authenticated()
        result = self._call("module.check", [module_type, name, prepared])
        payload = self._await_module_result(result, "module.check")
        code = CheckCode.from_msf(str(payload.get("code", "")))
        self._last_check_message = self._redactor.redact_text(
            str(payload.get("message", "") or "")
        )
        return code

    def module_execute(
        self,
        module_type: str,
        name: str,
        target: str,
        options: Mapping[str, Any] | None = None,
        *,
        approval: ExecutionApproval | None,
        expected_module_hash: str | None = None,
    ) -> ExecutionResult:
        """Run ``module.execute`` - only with a complete, fresh approval.

        Exploit modules are refused outright: running one would deliver a
        payload and could open a session, which KAMKATZ deliberately does not
        support.  Intrusive *auxiliary* tests remain possible with approval.
        """
        module_type, name = self._validate_module(module_type, name)
        target = validate_single_target(target)
        self._validate_approval(
            approval, module_path=name, target=target, expected_hash=expected_module_hash
        )
        if module_type == "exploit":
            raise ExecutionNotApproved(
                "exploit execution is disabled: payload and session handling are out "
                "of scope; use module_check instead"
            )
        self._ensure_authenticated()
        prepared = self._prepare_options(options, target)
        result = self._call("module.execute", [module_type, name, prepared])
        payload = self._await_module_result(result, "module.execute")
        job_id = str(payload.get("job_id", "") or payload.get("uuid", "") or "")
        return ExecutionResult(
            job_id=job_id,
            outcome=str(payload.get("status", "") or "completed"),
            code=str(payload.get("code", "") or ""),
            message=self._redactor.redact_text(str(payload.get("message", "") or "")),
            raw=payload,
        )

    # -- approval and job handling ---------------------------------------
    def _validate_approval(
        self,
        approval: ExecutionApproval | None,
        *,
        module_path: str,
        target: str,
        expected_hash: str | None,
    ) -> None:
        if approval is None:
            raise ExecutionNotApproved("module execution requires an ExecutionApproval")
        if not isinstance(approval, ExecutionApproval):
            raise ExecutionNotApproved("approval must be an ExecutionApproval record")
        missing = [
            label
            for label, value in (
                ("module_path", approval.module_path),
                ("module_hash", approval.module_hash),
                ("target", approval.target),
                ("operator", approval.operator),
            )
            if not str(value or "").strip()
        ]
        if missing:
            raise ExecutionNotApproved("approval is incomplete: missing " + ", ".join(missing))
        if not approval.impact_preview_ack:
            raise ExecutionNotApproved("impact preview was not acknowledged")
        if not approval.second_confirmation:
            raise ExecutionNotApproved("second confirmation is missing")
        if approval.module_path.strip().strip("/") != module_path:
            raise ExecutionNotApproved(
                f"approval is for {approval.module_path!r}, not {module_path!r}"
            )
        if approval.target.strip().lower() != target.strip().lower():
            raise ExecutionNotApproved(
                f"approval is for target {approval.target!r}, not {target!r}"
            )
        module_hash = approval.module_hash.strip()
        if module_hash.lower() in {"unknown", "none", "n/a"}:
            raise ExecutionNotApproved("approval must carry the exact module hash")
        if expected_hash is not None and module_hash != expected_hash:
            raise ExecutionNotApproved(
                "approval module hash does not match the indexed module hash"
            )
        approved_at = _to_utc(approval.approved_at)
        now = datetime.now(timezone.utc)
        if approved_at > now + timedelta(minutes=5):
            raise ExecutionNotApproved("approval timestamp is in the future")
        if now - approved_at > timedelta(minutes=MAX_APPROVAL_AGE_MINUTES):
            raise ExecutionNotApproved(
                f"approval is older than {MAX_APPROVAL_AGE_MINUTES} minutes"
            )

    def _await_module_result(self, result: Any, operation: str) -> dict[str, Any]:
        if not isinstance(result, Mapping):
            raise RPCResponseError(f"{operation}: malformed result")
        if "code" in result:
            return dict(result)
        identifier = result.get("uuid")
        if identifier is None:
            identifier = result.get("job_id")
        if identifier is None:
            raise RPCResponseError(f"{operation}: response has no job identifier")
        for attempt in range(self.poll_attempts):
            status = self._call("module.results", [identifier])
            if not isinstance(status, Mapping):
                raise RPCResponseError(f"{operation}: malformed module.results")
            state = str(status.get("status", "")).lower()
            if state == "completed":
                payload = status.get("result")
                return dict(payload) if isinstance(payload, Mapping) else dict(status)
            if state == "errored":
                raise RPCResponseError(
                    f"{operation} errored: {status.get('error', 'unknown error')}"
                )
            if attempt + 1 < self.poll_attempts and self.poll_interval > 0:
                time.sleep(self.poll_interval)
        raise RPCTimeout(
            f"{operation} did not complete after {self.poll_attempts} poll(s)"
        )
