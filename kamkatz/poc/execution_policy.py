"""Declared execution policy for imported artifacts.

This module answers one question - *may* a fully reviewed artifact be executed
under an approved sandbox policy - and nothing else. It contains no runner:
``EXECUTION_IMPLEMENTED`` is ``False`` and :func:`execution_preview` only renders
what a future executor would do.

Eligibility is deliberately narrow (spec/05 §4.3):

* the artifact must be statically analysed, lab tested and reviewed;
* the sandbox policy must require isolation, a read-only filesystem, no default
  internet egress, resource limits, and an allowlist of destinations;
* an explicit operator approval must name this artifact.

Unknown or unreviewed artifacts are never eligible. The default
:class:`ExecutionPolicy` approves nothing.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, fields
from typing import Any

#: Execution is not implemented in this phase; only the policy is declared.
EXECUTION_IMPLEMENTED = False

#: Trust states that may *eventually* be eligible. Everything else is a hard no.
#: ``declarative-safe-candidate`` is the best state the artifact schema defines;
#: it is a candidate, not an approval - the review/lab/approval checks below
#: still have to pass.
_ELIGIBLE_TRUST_STATUSES = frozenset(
    {
        "declarative-safe-candidate",
        "reviewed",
        "approved",
        "lab-tested",
        "lab_tested",
        "verified",
    }
)

#: Values of ``trust.static_analysis`` that count as a completed analysis.
_PASSED_STATIC_ANALYSIS = frozenset({"passed", "clean", "complete", "completed"})

#: Values of ``trust.lab_test`` that count as a successful lab test.
_PASSED_LAB_TEST = frozenset({"passed", "clean", "complete", "completed"})

_TRUE_STRINGS = frozenset({"true", "yes", "1", "on", "passed", "approved", "done"})


def _coerce(value: Any, cast: Any) -> Any:
    try:
        return cast(value)
    except (TypeError, ValueError):
        return value


@dataclass(frozen=True, slots=True)
class ExecutionPolicy:
    """Sandbox and authorization requirements for executing an artifact.

    The defaults are the restrictive ones: nothing is allowed until every
    field is filled in deliberately.
    """

    sandbox_required: bool = True
    allowed_runtimes: tuple[str, ...] = ()
    no_default_internet_egress: bool = True
    read_only_filesystem: bool = True
    allowed_destinations: tuple[str, ...] = ()
    cpu_seconds: int = 0
    memory_mb: int = 0
    max_pids: int = 0
    timeout_seconds: float = 0.0
    explicit_operator_approval: bool = False
    per_artifact_authorization: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "sandbox_required": self.sandbox_required,
            "allowed_runtimes": list(self.allowed_runtimes),
            "no_default_internet_egress": self.no_default_internet_egress,
            "read_only_filesystem": self.read_only_filesystem,
            "allowed_destinations": list(self.allowed_destinations),
            "cpu_seconds": self.cpu_seconds,
            "memory_mb": self.memory_mb,
            "max_pids": self.max_pids,
            "timeout_seconds": self.timeout_seconds,
            "explicit_operator_approval": self.explicit_operator_approval,
            "per_artifact_authorization": self.per_artifact_authorization,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ExecutionPolicy:
        names = {field.name for field in fields(cls)}
        kwargs = {key: value for key, value in data.items() if key in names}
        for key in ("allowed_runtimes", "allowed_destinations"):
            value = kwargs.get(key)
            if isinstance(value, list):
                kwargs[key] = tuple(str(item) for item in value)
        for key in ("cpu_seconds", "memory_mb", "max_pids"):
            if key in kwargs:
                kwargs[key] = _coerce(kwargs[key], int)
        if "timeout_seconds" in kwargs:
            kwargs["timeout_seconds"] = _coerce(kwargs["timeout_seconds"], float)
        return cls(**kwargs)

    @classmethod
    def strict(
        cls,
        allowed_runtimes: tuple[str, ...] = ("python3",),
        allowed_destinations: tuple[str, ...] = (),
    ) -> ExecutionPolicy:
        """A complete policy with conservative but usable limits."""
        return cls(
            sandbox_required=True,
            allowed_runtimes=allowed_runtimes,
            no_default_internet_egress=True,
            read_only_filesystem=True,
            allowed_destinations=allowed_destinations,
            cpu_seconds=60,
            memory_mb=512,
            max_pids=64,
            timeout_seconds=120.0,
            explicit_operator_approval=True,
            per_artifact_authorization=True,
        )


@dataclass(frozen=True, slots=True)
class Approval:
    """One operator's explicit authorization for exactly one artifact."""

    artifact_id: str
    operator: str
    approved: bool = False
    artifact_hash: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "artifact_id": self.artifact_id,
            "operator": self.operator,
            "approved": self.approved,
            "artifact_hash": self.artifact_hash,
        }


# --------------------------------------------------------------------- helpers
def _dig(obj: Any, path: str, default: Any = None) -> Any:
    """Read ``a.b.c`` from a mapping/object graph without assuming a type."""
    current = obj
    for part in path.split("."):
        if current is None:
            return default
        if isinstance(current, Mapping):
            if part not in current:
                return default
            current = current[part]
        else:
            current = getattr(current, part, default)
            if current is default:
                return default
    return current


def _text(value: Any) -> str:
    if value is None:
        return ""
    # Enum members (for example TrustStatus.APPROVED) expose their canonical value.
    return str(getattr(value, "value", value)).strip()


def _truthy(value: Any) -> bool:
    if isinstance(value, str):
        return value.strip().lower() in _TRUE_STRINGS
    return bool(value)


def _destinations(artifact: Any) -> list[str]:
    raw = _dig(artifact, "execution.destinations", None)
    if raw is None:
        raw = _dig(artifact, "destinations", [])
    if isinstance(raw, str):
        raw = [raw]
    if not isinstance(raw, (list, tuple, set)):
        return []
    return [str(item).strip() for item in raw if str(item).strip()]


def _destination_allowed(destination: str, allowed: tuple[str, ...]) -> bool:
    dest = destination.strip().lower()
    for entry in allowed:
        candidate = str(entry).strip().lower()
        if not candidate:
            continue
        if candidate == dest:
            return True
        if candidate.endswith("*") and dest.startswith(candidate[:-1]):
            return True
    return False


def _limits_complete(policy: ExecutionPolicy) -> bool:
    return (
        policy.cpu_seconds > 0
        and policy.memory_mb > 0
        and policy.max_pids > 0
        and policy.timeout_seconds > 0
    )


def _artifact_id(artifact: Any) -> str:
    return _text(_dig(artifact, "artifact_id", "")) or _text(_dig(artifact, "id", ""))


def _artifact_hash(artifact: Any) -> str:
    return _text(_dig(artifact, "source.sha256", "")) or _text(_dig(artifact, "source_hash", "")) \
        or _text(_dig(artifact, "sha256", ""))


# ---------------------------------------------------------------- policy check
def is_execution_allowed(
    artifact: Any,
    policy: ExecutionPolicy,
    approval: Any = None,
) -> tuple[bool, str]:
    """Decide whether one artifact may be executed under a policy.

    Returns ``(allowed, reason)``. This is a policy verdict only: no process is
    started, and execution itself is not implemented in this phase.

    ``artifact`` and ``approval`` are duck-typed: mappings or objects with the
    documented fields (see :class:`kamkatz.poc.metadata.PoCArtifact`).
    """
    if not isinstance(policy, ExecutionPolicy):
        return False, "an ExecutionPolicy is required"
    if not policy.sandbox_required:
        return False, "sandbox isolation is mandatory; the policy cannot disable it"
    if not policy.read_only_filesystem:
        return False, "a read-only filesystem is mandatory"
    if not policy.no_default_internet_egress:
        return False, "default internet egress must stay disabled"
    if not policy.explicit_operator_approval:
        return False, "the policy does not require explicit operator approval"
    if not policy.per_artifact_authorization:
        return False, "the policy does not require per-artifact authorization"
    if not _limits_complete(policy):
        return False, "sandbox limits are incomplete (cpu/memory/pids/time must all be set)"

    artifact_id = _artifact_id(artifact)
    if not artifact_id:
        return False, "artifact has no id, so per-artifact authorization is impossible"

    status = _text(_dig(artifact, "trust.status", "")).lower().replace("_", "-")
    if status not in _ELIGIBLE_TRUST_STATUSES:
        return False, f"artifact trust status '{status or 'unknown'}' is not eligible"

    if not _text(_dig(artifact, "trust.reviewed_by", "")):
        return False, "artifact has no named reviewer"
    if not _text(_dig(artifact, "trust.reviewed_at", "")):
        return False, "artifact has no review timestamp"

    static_analysis = _text(_dig(artifact, "trust.static_analysis", "")).lower()
    if static_analysis not in _PASSED_STATIC_ANALYSIS:
        return False, f"static analysis is '{static_analysis or 'missing'}', not passed"

    lab_test = _text(_dig(artifact, "trust.lab_test", "")).lower()
    if lab_test not in _PASSED_LAB_TEST:
        return False, f"lab test is '{lab_test or 'missing'}', not passed"

    if not _truthy(_dig(artifact, "trust.sandbox_required", False)):
        return False, "artifact metadata does not require a sandbox"

    runtime = _text(_dig(artifact, "execution.language", "")) or _text(_dig(artifact, "runtime", ""))
    if not runtime:
        return False, "artifact declares no runtime"
    allowed_runtimes = {item.strip().lower() for item in policy.allowed_runtimes if item.strip()}
    if runtime.lower() not in allowed_runtimes:
        return False, f"runtime '{runtime}' is not in the policy's allowed runtimes"

    destinations = _destinations(artifact)
    requires_network = _truthy(_dig(artifact, "execution.requires_network", bool(destinations)))
    if requires_network and not destinations:
        return False, "artifact needs network access but declares no destinations"
    if destinations:
        if not policy.allowed_destinations:
            return False, "artifact declares destinations but the policy allowlist is empty"
        for destination in destinations:
            if not _destination_allowed(destination, policy.allowed_destinations):
                return False, f"destination '{destination}' is not in the policy allowlist"

    if not _truthy(_dig(approval, "approved", False)):
        return False, "no operator approval for this artifact"
    approval_id = _text(_dig(approval, "artifact_id", ""))
    if approval_id != artifact_id:
        return False, "the approval does not name this artifact"
    operator = _text(_dig(approval, "operator", ""))
    if not operator:
        return False, "the approval has no operator identity"
    approval_hash = _text(_dig(approval, "artifact_hash", "")) or _text(_dig(approval, "sha256", ""))
    artifact_hash = _artifact_hash(artifact)
    if approval_hash and artifact_hash and approval_hash != artifact_hash:
        return False, "the approval hash does not match the artifact"

    return True, f"policy allows sandboxed execution approved by {operator}"


# -------------------------------------------------------------------- preview
def execution_preview(artifact: Any, policy: ExecutionPolicy) -> str:
    """Render the command a future executor would use. Nothing is executed."""
    artifact_id = _artifact_id(artifact) or "<unknown>"
    kind = _text(_dig(artifact, "kind", "")) or "unknown"
    runtime = _text(_dig(artifact, "execution.language", "")) or _text(_dig(artifact, "runtime", ""))
    entrypoint = (
        _text(_dig(artifact, "execution.entrypoint", ""))
        or _text(_dig(artifact, "entrypoint", ""))
        or _text(_dig(artifact, "command", ""))
        or "<entrypoint>"
    )
    destinations = ", ".join(_destinations(artifact)) or "none"
    allowed = ", ".join(policy.allowed_destinations) or "none"
    approval = (
        "operator confirmation + per-artifact authorization"
        if policy.explicit_operator_approval and policy.per_artifact_authorization
        else "NOT CONFIGURED"
    )
    lines = [
        "# EXECUTION PREVIEW -- nothing is executed",
        f"artifact: {artifact_id} ({kind})",
        f"sha256: {_artifact_hash(artifact) or '<missing>'}",
        f"runtime: {runtime or '<unknown>'}",
        f"command: {runtime or '<runtime>'} {entrypoint}",
        f"sandbox: {'required' if policy.sandbox_required else 'NOT REQUIRED (invalid)'}",
        f"filesystem: {'read-only' if policy.read_only_filesystem else 'writable (invalid)'}",
        (
            "network: "
            + ("no default egress" if policy.no_default_internet_egress else "default egress (invalid)")
            + f"; policy destinations: {allowed}"
        ),
        f"artifact destinations: {destinations}",
        (
            f"limits: cpu={policy.cpu_seconds}s memory={policy.memory_mb}MB "
            f"pids={policy.max_pids} time={policy.timeout_seconds}s"
        ),
        f"approval: {approval}",
        "",
        "# execution is not implemented in this phase; this is a policy preview only",
    ]
    return "\n".join(lines)


__all__ = [
    "EXECUTION_IMPLEMENTED",
    "Approval",
    "ExecutionPolicy",
    "execution_preview",
    "is_execution_allowed",
]
