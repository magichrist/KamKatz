"""Trust classification, quarantine and the execution gate.

Import is not trust. Every artifact starts suspect and only ever moves toward
execution through explicit, recorded review. This module encodes that ladder:

* ``declarative-safe-candidate`` - data-only YAML template, still only a candidate
* ``review-required`` - not executable, or something needs a human look
* ``untrusted-executable`` - executable code, quarantined by default
* ``blocked`` - indicators of destructive or credential-stealing behaviour
* ``deprecated`` - kept for the record, never used

:func:`eligible_for_execution` is the gate: it is ``False`` unless the artifact
was reviewed, statically analysed, lab-tested and paired with a valid sandbox
policy that allowlists every destination it declares.
"""

from __future__ import annotations

from .metadata import PoCArtifact, TrustStatus
from .sandbox_policy import (
    SandboxPolicy,
    policy_permits_artifact,
    validate_policy,
)
from .static_inspection import EXECUTABLE_LANGUAGES, InspectionReport

#: kinds that are declarative data when they contain no executable blocks
DECLARATIVE_KINDS = frozenset({"kamkatz_template", "nuclei_template"})

#: trust states a human set that automatic classification must never downgrade
_STICKY_STATUSES = frozenset({TrustStatus.BLOCKED, TrustStatus.DEPRECATED})


def classify_trust(artifact: PoCArtifact, inspection: InspectionReport) -> TrustStatus:
    """Assign the trust state justified by static evidence.

    The default for executable content is ``untrusted-executable``; a data-only
    YAML template is the *only* thing that can reach
    ``declarative-safe-candidate``, and even that is a candidate, not an approval.
    """
    current = artifact.trust.status
    if current in _STICKY_STATUSES:
        return current

    language = (artifact.execution.language or inspection.language or "unknown").lower()
    kind = artifact.kind.value

    if kind in DECLARATIVE_KINDS and language in {"yaml", "yml", ""}:
        if _is_data_only_template(inspection):
            return TrustStatus.DECLARATIVE_SAFE_CANDIDATE
        return TrustStatus.REVIEW_REQUIRED

    if _is_executable(language, kind):
        if _is_blocked(inspection):
            return TrustStatus.BLOCKED
        return TrustStatus.UNTRUSTED_EXECUTABLE

    # Non-executable data that is not a declarative template: useful knowledge,
    # but only after a human decides what to reuse from it.
    return TrustStatus.REVIEW_REQUIRED


def _is_executable(language: str, kind: str) -> bool:
    if kind in {"metasploit_module", "nmap_nse"}:
        return True
    return language in EXECUTABLE_LANGUAGES


def _is_data_only_template(inspection: InspectionReport) -> bool:
    return not (
        inspection.dangerous_calls
        or inspection.has_code_indicators
        or inspection.eval_calls
    )


def _is_blocked(inspection: InspectionReport) -> bool:
    """Evidence of destructive behaviour combined with persistence or theft."""
    if inspection.risk_score >= 90:
        return True
    return bool(
        inspection.destructive_operations
        and (inspection.persistence_hints or inspection.credentials_touched)
    )


def quarantine(artifact: PoCArtifact) -> PoCArtifact:
    """Mark an artifact as isolated and unapproved. Mutates and returns it.

    Quarantine means "metadata only, never executed": the artifact stays on disk
    as an inert file, its trust status becomes untrusted (unless a human already
    blocked or deprecated it) and the sandbox requirement stays on.
    """
    if artifact.trust.status not in _STICKY_STATUSES:
        artifact.trust.status = TrustStatus.UNTRUSTED_EXECUTABLE
    artifact.trust.sandbox_required = True
    return artifact


def is_quarantined(artifact: PoCArtifact) -> bool:
    """Whether the artifact is held in the untrusted, non-executable set."""
    return artifact.trust.status in {
        TrustStatus.UNTRUSTED_EXECUTABLE,
        TrustStatus.BLOCKED,
    }


def eligible_for_execution(
    artifact: PoCArtifact, policy: SandboxPolicy | None = None
) -> bool:
    """The execution gate. ``False`` unless every review condition is met.

    Required: a named reviewer and review timestamp, passed static analysis,
    a passed lab test, and a valid sandbox policy that allowlists the artifact's
    declared destinations. Without a policy the answer is always ``False``.
    """
    trust = artifact.trust
    if trust.status is not TrustStatus.DECLARATIVE_SAFE_CANDIDATE:
        return False
    if not trust.reviewed_by or not trust.reviewed_at:
        return False
    if trust.static_analysis != "passed" or trust.lab_test != "passed":
        return False
    if policy is None:
        return False
    if validate_policy(policy):
        return False
    permitted, _reasons = policy_permits_artifact(policy, artifact)
    return permitted
