"""Capability-matrix validation for vendor adapters.

An adapter's *declaration* (the operation lists, auth modes, capability map and
unsupported set) is only trustworthy if it matches what the implementation can
actually do.  This module builds a per-adapter matrix and cross-checks:

* internal consistency - an operation is never both supported and unsupported,
  never both read-only and state-changing, and never duplicated within a
  category;
* runtime posture - every safe operation is callable, every authenticated
  operation requires the authenticated posture, every state-changing operation
  is refused unless intrusive work is explicitly allowed, and every explicitly
  unsupported operation is refused even then;
* HTTP surfaces - the declared safe/authenticated/capability operations are
  exactly the ones derivable from the adapter's documented endpoints, so an
  endpoint change that is not reflected in the declaration is reported;
* declaration completeness - auth modes, capability map, evidence keys and
  fixtures are present and well-formed.

No socket is opened and no device is contacted: this is a pure declaration
check over classes.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from .base import (
    AUTH_MODE_VOCAB,
    AdapterUnsupportedOperation,
    VendorAdapter,
)

#: Categories an operation can be declared under.
CATEGORIES: tuple[str, ...] = (
    "discovery",
    "fingerprint",
    "capability",
    "safe",
    "authenticated",
    "intrusive",
    "unsupported",
)


@dataclass(frozen=True, slots=True)
class OperationRecord:
    """One operation and how the adapter treats it."""

    name: str
    categories: tuple[str, ...]
    state_changing: bool
    enabled_default: bool
    enabled_authenticated: bool
    enabled_intrusive: bool
    unsupported: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "categories": list(self.categories),
            "state_changing": self.state_changing,
            "enabled_default": self.enabled_default,
            "enabled_authenticated": self.enabled_authenticated,
            "enabled_intrusive": self.enabled_intrusive,
            "unsupported": self.unsupported,
        }


@dataclass(slots=True)
class CapabilityMatrixReport:
    """The built matrix for one adapter plus every mismatch it revealed."""

    protocol_id: str
    entries: list[OperationRecord] = field(default_factory=list)
    mismatches: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return not self.mismatches

    def to_dict(self) -> dict[str, Any]:
        return {
            "protocol_id": self.protocol_id,
            "ok": self.ok,
            "entries": [entry.to_dict() for entry in self.entries],
            "mismatches": list(self.mismatches),
        }


def _category_operations(adapter_cls: type[VendorAdapter]) -> dict[str, list[str]]:
    return {
        "discovery": list(adapter_cls.discovery_operations()),
        "fingerprint": list(adapter_cls.fingerprint_operations()),
        "capability": list(adapter_cls.capability_extraction()),
        "safe": list(adapter_cls.safe_read_only_operations()),
        "authenticated": list(adapter_cls.authenticated_operations()),
        "intrusive": list(adapter_cls.intrusive_operations()),
        "unsupported": list(adapter_cls.unsupported_operations()),
    }


def _accepts(
    adapter_cls: type[VendorAdapter],
    operation: str,
    *,
    authenticated: bool = False,
    allow_intrusive: bool = False,
) -> bool:
    """True when the adapter's runtime guard permits ``operation``."""
    try:
        adapter_cls.require_supported_operation(
            operation, authenticated=authenticated, allow_intrusive=allow_intrusive
        )
    except AdapterUnsupportedOperation:
        return False
    return True


def _http_mismatches(adapter_cls: type[VendorAdapter]) -> list[str]:
    """Cross-check HTTP adapter operations against its documented endpoints."""
    from .registry import HttpVendorAdapter, _operation_slug

    if not issubclass(adapter_cls, HttpVendorAdapter):
        return []
    mismatches: list[str] = []
    documented = [endpoint for endpoint in adapter_cls.endpoints if endpoint.documented]

    derived_safe: list[str] = []
    for endpoint in documented:
        operation = _operation_slug(
            "fingerprint-http" if endpoint.purpose == "fingerprint" else f"get-{endpoint.purpose}"
        )
        if operation not in derived_safe:
            derived_safe.append(operation)
    if set(derived_safe) != set(adapter_cls.safe_read_only_operations()):
        mismatches.append(
            "safe operations do not match documented endpoints: "
            f"declared={sorted(adapter_cls.safe_read_only_operations())} "
            f"derived={sorted(derived_safe)}"
        )

    derived_authenticated = [
        _operation_slug(f"get-{endpoint.purpose}-authenticated")
        for endpoint in documented
        if endpoint.auth not in ("none", "unknown")
    ]
    if set(derived_authenticated) != set(adapter_cls.authenticated_operations()):
        mismatches.append(
            "authenticated operations do not match documented endpoints: "
            f"declared={sorted(adapter_cls.authenticated_operations())} "
            f"derived={sorted(derived_authenticated)}"
        )

    derived_capability = [
        _operation_slug(f"extract-{endpoint.purpose}")
        for endpoint in documented
        if endpoint.purpose != "fingerprint"
    ]
    if set(derived_capability) != set(adapter_cls.capability_extraction()):
        mismatches.append(
            "capability extraction does not match documented endpoints: "
            f"declared={sorted(adapter_cls.capability_extraction())} "
            f"derived={sorted(derived_capability)}"
        )

    declared_intrusive = set(adapter_cls.intrusive_operations())
    if declared_intrusive != set(adapter_cls.DECLARED_INTRUSIVE_OPERATIONS):
        mismatches.append(
            "intrusive operations drift from DECLARED_INTRUSIVE_OPERATIONS: "
            f"{sorted(declared_intrusive)} vs {sorted(adapter_cls.DECLARED_INTRUSIVE_OPERATIONS)}"
        )
    return mismatches


def build_capability_matrix(adapter_cls: type[VendorAdapter]) -> CapabilityMatrixReport:
    """Build and validate one adapter's capability matrix."""
    report = CapabilityMatrixReport(protocol_id=adapter_cls.protocol_id)
    by_category = _category_operations(adapter_cls)

    # Duplicates within a category are a declaration bug.
    for category, operations in by_category.items():
        seen: set[str] = set()
        for operation in operations:
            if operation in seen:
                report.mismatches.append(f"{category}: duplicate operation {operation!r}")
            seen.add(operation)

    names: list[str] = []
    for operations in by_category.values():
        for operation in operations:
            if operation not in names:
                names.append(operation)

    supported = (
        set(by_category["safe"])
        | set(by_category["authenticated"])
        | set(by_category["intrusive"])
        | set(by_category["discovery"])
        | set(by_category["fingerprint"])
        | set(by_category["capability"])
    )
    unsupported = set(by_category["unsupported"])
    overlap = sorted(supported & unsupported)
    if overlap:
        report.mismatches.append(f"operations both supported and unsupported: {overlap}")

    read_only = set(by_category["safe"]) | set(by_category["authenticated"])
    state_changing = set(by_category["intrusive"])
    changing_overlap = sorted(read_only & state_changing)
    if changing_overlap:
        report.mismatches.append(f"operations both read-only and state-changing: {changing_overlap}")

    for operation in names:
        categories = tuple(category for category in CATEGORIES if operation in by_category[category])
        record = OperationRecord(
            name=operation,
            categories=categories,
            state_changing=operation in state_changing,
            enabled_default=_accepts(adapter_cls, operation),
            enabled_authenticated=_accepts(adapter_cls, operation, authenticated=True),
            enabled_intrusive=_accepts(adapter_cls, operation, allow_intrusive=True),
            unsupported=operation in unsupported,
        )
        report.entries.append(record)

        if record.state_changing and record.enabled_default:
            report.mismatches.append(
                f"state-changing operation {operation!r} is enabled by default"
            )
        if operation in by_category["safe"] and not record.enabled_default:
            report.mismatches.append(
                f"safe operation {operation!r} is refused in the default posture"
            )
        if operation in by_category["authenticated"]:
            if record.enabled_default:
                report.mismatches.append(
                    f"authenticated operation {operation!r} runs without the authenticated posture"
                )
            if not record.enabled_authenticated:
                report.mismatches.append(
                    f"authenticated operation {operation!r} is refused even when authenticated"
                )
        if operation in state_changing:
            if record.enabled_default:
                report.mismatches.append(
                    f"intrusive operation {operation!r} runs without allow_intrusive"
                )
            if not record.enabled_intrusive:
                report.mismatches.append(
                    f"intrusive operation {operation!r} is unreachable even with allow_intrusive"
                )
        if operation in unsupported and record.enabled_intrusive:
            report.mismatches.append(
                f"unsupported operation {operation!r} is accepted with allow_intrusive"
            )
        if not operation.strip():
            report.mismatches.append("empty operation name declared")

    report.mismatches.extend(_http_mismatches(adapter_cls))

    auth_modes = list(adapter_cls.auth_modes())
    if not auth_modes:
        report.mismatches.append("auth_modes is empty")
    unknown_auth = sorted(set(auth_modes) - AUTH_MODE_VOCAB)
    if unknown_auth:
        report.mismatches.append(f"unknown auth modes: {unknown_auth}")

    capability_map = adapter_cls.capability_map()
    if not capability_map:
        report.mismatches.append("capability_map is empty")
    else:
        for key, value in capability_map.items():
            if not key:
                report.mismatches.append("capability_map has an empty key")
            if value is None:
                report.mismatches.append(f"capability_map[{key!r}] is None")

    if not adapter_cls.evidence_emitted():
        report.mismatches.append("evidence_emitted is empty")
    if not adapter_cls.fixtures():
        report.mismatches.append("fixtures is empty")

    return report


def validate_capability_matrix(adapter_cls: type[VendorAdapter]) -> list[str]:
    """Mismatches for one adapter (empty list means the matrix is consistent)."""
    return list(build_capability_matrix(adapter_cls).mismatches)


def all_capability_matrices() -> dict[str, CapabilityMatrixReport]:
    """Build the matrix for every registered adapter, keyed by protocol id."""
    from .registry import all_adapters

    return {
        protocol_id: build_capability_matrix(adapter_cls)
        for protocol_id, adapter_cls in all_adapters().items()
    }


def validate_all_capability_matrices() -> dict[str, list[str]]:
    """Mismatches for every registered adapter, omitting the consistent ones."""
    return {
        protocol_id: report.mismatches
        for protocol_id, report in all_capability_matrices().items()
        if report.mismatches
    }
