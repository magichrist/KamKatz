"""Strict, offline YAML scope parsing and validation.

Only PyYAML is used.  Duplicate mapping keys, unknown fields and ambiguous or
contradictory entries are rejected; a failed parse never leaves a partially
built :class:`~kamkatz.scope.models.Scope` behind.
"""

from __future__ import annotations

import math
import re
from collections.abc import Mapping
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import yaml
from yaml.constructor import ConstructorError
from yaml.resolver import BaseResolver

from .enforcement import _parse_entry, canonical_host, expand_targets, validate_entry
from .models import (
    ActionClass,
    Approval,
    CredentialRef,
    Scope,
    ScopeError,
    ScopeExpiredError,
    ScopeValidationError,
    TimeWindow,
)

_SCHEMA_VERSION = 1
_KNOWN_KEYS = frozenset(
    {
        "schema_version",
        "scope_id",
        "operator",
        "engagement",
        "authorized",
        "exclusions",
        "allowed_interfaces",
        "discovery_methods",
        "allowed_action_classes",
        "allowed_ports",
        "allowed_protocols",
        "credentials",
        "external_services",
        "time_window",
        "expires_at",
        "max_hosts",
        "max_requests",
        "rate_limit",
        "concurrency",
        "max_response_bytes",
        "max_duration_seconds",
        "approvals",
        "allow_special_use",
        "notes",
    }
)
_APPROVAL_KEYS = frozenset(
    {"approver", "decision", "approved_at", "reference", "notes", "approved_action_classes"}
)
_CREDENTIAL_KEYS = frozenset({"name", "source", "username"})
_CREDENTIAL_SOURCES = frozenset(
    {"env", "keychain", "vault", "prompt", "stdin", "operator", "file"}
)
_APPROVAL_DECISIONS = frozenset({"approved", "conditional"})
_INTERFACE_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
_TOKEN_RE = re.compile(r"^[a-z][a-z0-9+._-]{0,63}$")
_PROTOCOL_RE = re.compile(r"^[a-z][a-z0-9+.-]{0,31}$")


class _StrictLoader(yaml.SafeLoader):
    """SafeLoader variant that refuses duplicate mapping keys."""


def _strict_mapping(loader: _StrictLoader, node: yaml.MappingNode, deep: bool = False) -> dict:
    mapping: dict[Any, Any] = {}
    for key_node, value_node in node.value:
        key = loader.construct_object(key_node, deep=deep)
        try:
            hash(key)
        except TypeError as exc:
            raise ConstructorError(
                "while constructing a mapping", node.start_mark, "unhashable key", key_node.start_mark
            ) from exc
        if key in mapping:
            raise ConstructorError(
                "while constructing a mapping",
                node.start_mark,
                f"duplicate key {key!r}",
                key_node.start_mark,
            )
        mapping[key] = loader.construct_object(value_node, deep=deep)
    return mapping


_StrictLoader.add_constructor(BaseResolver.DEFAULT_MAPPING_TAG, _strict_mapping)


def _as_utc(value: datetime) -> datetime:
    if not isinstance(value, datetime):
        raise ScopeValidationError("now must be a datetime")
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def _text(value: Any, field: str, *, max_len: int = 200) -> str:
    if not isinstance(value, str):
        raise ScopeValidationError(f"{field} must be a string")
    result = value.strip()
    if not result or len(result) > max_len or any(char in result for char in "\r\n\x00"):
        raise ScopeValidationError(f"{field} must be a non-empty single-line string")
    return result


def _notes(value: Any, field: str) -> str:
    if value is None:
        return ""
    if not isinstance(value, str) or len(value) > 4000 or "\x00" in value:
        raise ScopeValidationError(f"{field} must be a string of at most 4000 characters")
    return value


def _integer(value: Any, field: str, *, minimum: int = 1) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < minimum:
        raise ScopeValidationError(f"{field} must be an integer >= {minimum}")
    return value


def _positive_number(value: Any, field: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ScopeValidationError(f"{field} must be a positive finite number")
    result = float(value)
    if not math.isfinite(result) or result <= 0:
        raise ScopeValidationError(f"{field} must be a positive finite number")
    return result


def _boolean(value: Any, field: str) -> bool:
    if not isinstance(value, bool):
        raise ScopeValidationError(f"{field} must be a boolean")
    return value


def _list(value: Any, field: str) -> list:
    if not isinstance(value, (list, tuple)):
        raise ScopeValidationError(f"{field} must be a list")
    return list(value)


def _tokens(
    value: Any,
    field: str,
    pattern: re.Pattern[str],
    *,
    allow_empty: bool = False,
    lower: bool = True,
) -> tuple[str, ...]:
    items = _list(value, field)
    if not items and not allow_empty:
        raise ScopeValidationError(f"{field} must not be empty")
    result: list[str] = []
    seen: set[str] = set()
    for item in items:
        if not isinstance(item, str) or not pattern.match(item.strip()):
            raise ScopeValidationError(f"invalid {field} entry: {item!r}")
        token = item.strip().lower() if lower else item.strip()
        if token in seen:
            raise ScopeValidationError(f"duplicate {field} entry: {token!r}")
        seen.add(token)
        result.append(token)
    return tuple(result)


def _canonical_entries(value: Any, field: str, *, allow_special_use: bool) -> tuple[str, ...]:
    items = _list(value, field)
    result: list[str] = []
    seen: set[str] = set()
    for item in items:
        canonical = validate_entry(
            item, allow_special_use=allow_special_use, check_special=(field == "authorized")
        )
        if canonical in seen:
            raise ScopeValidationError(f"duplicate {field} entry: {canonical!r}")
        seen.add(canonical)
        result.append(canonical)
    return tuple(result)


def _action_classes(value: Any, field: str, *, allow_empty: bool = False) -> frozenset[ActionClass]:
    items = _list(value, field)
    if not items and not allow_empty:
        raise ScopeValidationError(f"{field} must not be empty")
    result: set[ActionClass] = set()
    for item in items:
        if not isinstance(item, str):
            raise ScopeValidationError(f"{field} entries must be strings")
        try:
            result.add(ActionClass(item.strip().lower()))
        except ValueError as exc:
            raise ScopeValidationError(f"unknown action class: {item!r}") from exc
    return frozenset(result)


def _ports(value: Any, field: str) -> frozenset[int]:
    items = _list(value, field)
    result: set[int] = set()
    for item in items:
        if isinstance(item, bool) or not isinstance(item, int) or not 1 <= item <= 65535:
            raise ScopeValidationError(f"{field} entries must be ports in 1..65535")
        result.add(item)
    return frozenset(result)


def _timestamp(value: Any, field: str) -> datetime:
    text = _text(value, field, max_len=64)
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        result = datetime.fromisoformat(text)
    except ValueError as exc:
        raise ScopeValidationError(f"{field} must be an ISO-8601 timestamp") from exc
    if result.tzinfo is None:
        result = result.replace(tzinfo=timezone.utc)
    return result.astimezone(timezone.utc)


def _time_window(data: Mapping[str, Any]) -> TimeWindow | None:
    has_window = data.get("time_window") is not None
    has_expiry = data.get("expires_at") is not None
    if has_window and has_expiry:
        raise ScopeValidationError("time_window and expires_at are mutually exclusive")
    if has_expiry:
        return TimeWindow(not_after=_timestamp(data["expires_at"], "expires_at"))
    if not has_window:
        return None
    window = data["time_window"]
    if not isinstance(window, Mapping):
        raise ScopeValidationError("time_window must be a mapping")
    unknown = set(window) - {"not_before", "not_after"}
    if unknown:
        raise ScopeValidationError(f"time_window has unknown keys: {sorted(map(str, unknown))}")
    if not window:
        raise ScopeValidationError("time_window must define not_before or not_after")
    not_before = None
    not_after = None
    if "not_before" in window:
        not_before = _timestamp(window["not_before"], "time_window.not_before")
    if "not_after" in window:
        not_after = _timestamp(window["not_after"], "time_window.not_after")
    if not_before is not None and not_after is not None and not_before >= not_after:
        raise ScopeValidationError("time_window.not_before must precede not_after")
    return TimeWindow(not_before=not_before, not_after=not_after)


def _credentials(value: Any) -> tuple[CredentialRef, ...]:
    items = _list(value, "credentials")
    result: list[CredentialRef] = []
    seen: set[str] = set()
    for index, item in enumerate(items):
        field = f"credentials[{index}]"
        if not isinstance(item, Mapping):
            raise ScopeValidationError(f"{field} must be a mapping")
        unknown = set(item) - _CREDENTIAL_KEYS
        if unknown:
            raise ScopeValidationError(
                f"{field} may only reference secrets by name/source/username; "
                f"raw secret fields are not allowed: {sorted(map(str, unknown))}"
            )
        name = _text(item.get("name"), f"{field}.name")
        source = _text(item.get("source", "env"), f"{field}.source").lower()
        if source not in _CREDENTIAL_SOURCES:
            raise ScopeValidationError(f"unknown credential source: {source!r}")
        username = item.get("username")
        if username is not None:
            username = _text(username, f"{field}.username")
        if name in seen:
            raise ScopeValidationError(f"duplicate credential reference: {name!r}")
        seen.add(name)
        result.append(CredentialRef(name=name, source=source, username=username))
    return tuple(result)


def _approvals(value: Any) -> tuple[Approval, ...]:
    items = _list(value, "approvals")
    if not items:
        raise ScopeValidationError("approvals must contain at least one approval")
    result: list[Approval] = []
    for index, item in enumerate(items):
        field = f"approvals[{index}]"
        if not isinstance(item, Mapping):
            raise ScopeValidationError(f"{field} must be a mapping")
        unknown = set(item) - _APPROVAL_KEYS
        if unknown:
            raise ScopeValidationError(f"{field} has unknown keys: {sorted(map(str, unknown))}")
        approver = _text(item.get("approver"), f"{field}.approver")
        decision = _text(item.get("decision", "approved"), f"{field}.decision").lower()
        if decision not in _APPROVAL_DECISIONS:
            raise ScopeValidationError(f"unsupported approval decision: {decision!r}")
        approved_at = None
        if item.get("approved_at") is not None:
            approved_at = _timestamp(item["approved_at"], f"{field}.approved_at")
        classes = _action_classes(
            item.get("approved_action_classes", []), f"{field}.approved_action_classes", allow_empty=True
        )
        result.append(
            Approval(
                approver=approver,
                decision=decision,
                approved_at=approved_at,
                reference=_notes(item.get("reference"), f"{field}.reference"),
                notes=_notes(item.get("notes"), f"{field}.notes"),
                approved_action_classes=tuple(sorted(classes, key=lambda member: member.value)),
            )
        )
    if not any(approval.decision in _APPROVAL_DECISIONS for approval in result):
        raise ScopeValidationError("no approval grants this engagement")
    return tuple(result)


def _external_services(value: Any) -> tuple[str, ...]:
    items = _list(value, "external_services")
    result: list[str] = []
    seen: set[str] = set()
    for item in items:
        text = _text(item, "external_services entry", max_len=300)
        if "@" in text or any(char.isspace() for char in text):
            raise ScopeValidationError(f"invalid external service: {text!r}")
        if "://" in text:
            parts = urlsplit(text)
            if parts.username is not None or parts.password is not None:
                raise ScopeValidationError("external services must not embed credentials")
            if not parts.hostname:
                raise ScopeValidationError(f"external service has no host: {text!r}")
            canonical_host(parts.hostname)
        else:
            canonical_host(text)
        if text.lower() in seen:
            raise ScopeValidationError(f"duplicate external service: {text!r}")
        seen.add(text.lower())
        result.append(text)
    return tuple(result)


def _check_contradictions(authorized: tuple[str, ...], exclusions: tuple[str, ...]) -> None:
    """Reject entries that authorize and prohibit the same destination."""
    auth_ips: set[str] = set()
    auth_domains: set[str] = set()
    excl_ips: set[str] = set()
    excl_domains: set[str] = set()
    for entry in authorized:
        kind, _, canonical = _parse_entry(entry)
        if kind == "ip":
            auth_ips.add(canonical)
        elif kind == "domain":
            auth_domains.add(canonical)
    for entry in exclusions:
        kind, _, canonical = _parse_entry(entry)
        if kind == "ip":
            excl_ips.add(canonical)
        elif kind == "domain":
            excl_domains.add(canonical)
    overlap = sorted((auth_ips & excl_ips) | (auth_domains & excl_domains))
    if overlap:
        raise ScopeValidationError(f"entries are both authorized and excluded: {overlap}")
    for domain in sorted(auth_domains):
        for excluded in excl_domains:
            if domain.endswith("." + excluded):
                raise ScopeValidationError(
                    f"authorized domain {domain!r} is covered by exclusion {excluded!r}"
                )


def parse_scope(mapping: Any, *, now: datetime | None = None) -> Scope:
    """Validate a scope mapping and return an immutable :class:`Scope`.

    ``now`` is injectable for deterministic expiry tests; it defaults to the
    current UTC time.  No DNS resolution or other network activity occurs.
    """
    if not isinstance(mapping, Mapping):
        raise ScopeValidationError("scope document must be a mapping")
    unknown = set(mapping) - _KNOWN_KEYS
    if unknown:
        raise ScopeValidationError(f"scope document has unknown keys: {sorted(map(str, unknown))}")

    version = mapping.get("schema_version")
    if isinstance(version, bool) or not isinstance(version, int) or version != _SCHEMA_VERSION:
        raise ScopeValidationError(f"unsupported schema_version: {version!r}")

    scope_id = _text(mapping.get("scope_id"), "scope_id")
    operator = _text(mapping.get("operator"), "operator")
    engagement = _text(mapping.get("engagement"), "engagement")
    allow_special_use = _boolean(mapping.get("allow_special_use", False), "allow_special_use")
    notes = _notes(mapping.get("notes"), "notes")

    authorized = _canonical_entries(
        mapping.get("authorized"), "authorized", allow_special_use=allow_special_use
    )
    if not authorized:
        raise ScopeValidationError("authorized must contain at least one entry")
    exclusions = _canonical_entries(
        mapping.get("exclusions", []), "exclusions", allow_special_use=allow_special_use
    )
    _check_contradictions(authorized, exclusions)

    interfaces = _tokens(
        mapping.get("allowed_interfaces", []),
        "allowed_interfaces",
        _INTERFACE_RE,
        allow_empty=True,
        lower=False,
    )
    methods = _tokens(
        mapping.get("discovery_methods", []), "discovery_methods", _TOKEN_RE, allow_empty=True
    )
    protocols = frozenset(
        _tokens(
            mapping.get("allowed_protocols", []), "allowed_protocols", _PROTOCOL_RE, allow_empty=True
        )
    )
    action_classes = _action_classes(
        mapping.get("allowed_action_classes"), "allowed_action_classes"
    )
    ports = _ports(mapping.get("allowed_ports", []), "allowed_ports")
    credentials = _credentials(mapping.get("credentials", []))
    external_services = _external_services(mapping.get("external_services", []))
    approvals = _approvals(mapping.get("approvals"))
    window = _time_window(mapping)

    max_hosts = _integer(mapping.get("max_hosts"), "max_hosts")
    max_requests = _integer(mapping.get("max_requests"), "max_requests")
    rate_limit = _positive_number(mapping.get("rate_limit"), "rate_limit")
    concurrency = _integer(mapping.get("concurrency"), "concurrency")
    max_response_bytes = _integer(mapping.get("max_response_bytes"), "max_response_bytes")
    max_duration_seconds = _positive_number(
        mapping.get("max_duration_seconds"), "max_duration_seconds"
    )

    moment = _as_utc(datetime.now(timezone.utc) if now is None else now)
    if window is not None:
        if window.not_after is not None and moment > window.not_after:
            raise ScopeExpiredError("scope has expired")
        if window.not_before is not None and moment < window.not_before:
            raise ScopeError("scope is not yet valid")

    scope = Scope(
        schema_version=_SCHEMA_VERSION,
        scope_id=scope_id,
        operator=operator,
        engagement=engagement,
        authorized=authorized,
        exclusions=exclusions,
        allowed_interfaces=interfaces,
        discovery_methods=methods,
        allowed_action_classes=action_classes,
        allowed_ports=ports,
        allowed_protocols=protocols,
        credentials=credentials,
        external_services=external_services,
        time_window=window,
        max_hosts=max_hosts,
        max_requests=max_requests,
        rate_limit=rate_limit,
        concurrency=concurrency,
        max_response_bytes=max_response_bytes,
        max_duration_seconds=max_duration_seconds,
        approvals=approvals,
        allow_special_use=allow_special_use,
        notes=notes,
    )
    # Expands once here so an oversized or fully-excluded scope is rejected at
    # parse time rather than at the first active request.
    expand_targets(scope)
    return scope


def load_scope(path: str | Path, *, now: datetime | None = None) -> Scope:
    """Read and validate a YAML scope document from ``path``."""
    scope_path = Path(path)
    if not scope_path.is_file():
        raise ScopeValidationError(f"scope file not found: {scope_path}")
    try:
        text = scope_path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ScopeValidationError(f"cannot read scope file: {scope_path}") from exc
    try:
        document = yaml.load(text, Loader=_StrictLoader)
    except yaml.YAMLError as exc:
        raise ScopeValidationError(f"invalid scope YAML: {exc}") from exc
    return parse_scope(document, now=now)


def _isoformat(value: datetime) -> str:
    """Format a datetime as an ISO-8601 UTC timestamp the parser accepts.

    Microseconds are preserved so :func:`load_scope` round-trips exactly.
    """
    return value.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _scope_to_document(scope: Scope) -> dict[str, Any]:
    """Serialize a validated :class:`Scope` back to a plain mapping for YAML.

    The result round-trips through :func:`parse_scope` for any scope that
    :func:`load_scope` could have produced.
    """
    document: dict[str, Any] = {
        "schema_version": scope.schema_version,
        "scope_id": scope.scope_id,
        "operator": scope.operator,
        "engagement": scope.engagement,
        "authorized": list(scope.authorized),
        "exclusions": list(scope.exclusions),
        "allowed_interfaces": list(scope.allowed_interfaces),
        "discovery_methods": list(scope.discovery_methods),
        "allowed_action_classes": [
            member.value for member in sorted(scope.allowed_action_classes, key=lambda item: item.value)
        ],
        "allowed_ports": sorted(scope.allowed_ports),
        "allowed_protocols": sorted(scope.allowed_protocols),
        "credentials": [
            {
                "name": credential.name,
                "source": credential.source,
                "username": credential.username,
            }
            for credential in scope.credentials
        ],
        "external_services": list(scope.external_services),
        "max_hosts": scope.max_hosts,
        "max_requests": scope.max_requests,
        "rate_limit": scope.rate_limit,
        "concurrency": scope.concurrency,
        "max_response_bytes": scope.max_response_bytes,
        "max_duration_seconds": scope.max_duration_seconds,
        "approvals": [
            {
                "approver": approval.approver,
                "decision": approval.decision,
                "approved_at": _isoformat(approval.approved_at)
                if approval.approved_at is not None
                else None,
                "reference": approval.reference,
                "notes": approval.notes,
                "approved_action_classes": [
                    member.value
                    for member in sorted(approval.approved_action_classes, key=lambda item: item.value)
                ],
            }
            for approval in scope.approvals
        ],
        "allow_special_use": scope.allow_special_use,
        "notes": scope.notes,
    }
    if scope.time_window is not None:
        window = scope.time_window
        if window.not_before is not None and window.not_after is not None:
            document["time_window"] = {
                "not_before": _isoformat(window.not_before),
                "not_after": _isoformat(window.not_after),
            }
        elif window.not_after is not None:
            document["expires_at"] = _isoformat(window.not_after)
        elif window.not_before is not None:
            document["time_window"] = {"not_before": _isoformat(window.not_before)}
    return document


def save_scope(scope: Scope, path: str | Path) -> None:
    """Write ``scope`` to ``path`` as YAML, the reverse of :func:`load_scope`."""
    document = _scope_to_document(scope)
    scope_path = Path(path)
    try:
        text = yaml.safe_dump(document, sort_keys=False)
    except yaml.YAMLError as exc:
        raise ScopeValidationError(f"cannot serialize scope: {exc}") from exc
    try:
        scope_path.write_text(text, encoding="utf-8")
    except OSError as exc:
        raise ScopeValidationError(f"cannot write scope file: {scope_path}") from exc
