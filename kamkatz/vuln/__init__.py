"""Vulnerability intelligence: versioned entries, correlation, enrichment, validation.

Submodules:

* :mod:`kamkatz.vuln.models` - versioned entry schema and confidence enum
* :mod:`kamkatz.vuln.knowledge_base` - YAML catalog loading with provenance
* :mod:`kamkatz.vuln.correlation` - asset/observation to vulnerability matches
* :mod:`kamkatz.vuln.cve_sources` - optional NVD / CISA KEV enrichment
* :mod:`kamkatz.vuln.validation` - structural validation and catalog summary
* :mod:`kamkatz.vuln.records` - normalized provider-neutral reference records
* :mod:`kamkatz.vuln.providers` - provider protocol, registry and health report
* :mod:`kamkatz.vuln.cache` - offline cache with source timestamps and hashes
* :mod:`kamkatz.vuln.sync_providers` - NVD and CISA KEV as sync providers
* :mod:`kamkatz.vuln.artifacts` - inert import of Metasploit/Nuclei/NSE/PoC files
* :mod:`kamkatz.vuln.cpe` - CPE 2.3 parsing and matching
* :mod:`kamkatz.vuln.version_match` - version/range semantics with unknown handling
* :mod:`kamkatz.vuln.matching` - the seven-stage correlation pipeline
* :mod:`kamkatz.vuln.findings` - finding states and the full finding record
* :mod:`kamkatz.vuln.prioritization` - multi-signal, explained prioritization
"""

from .findings import Finding, FindingState, build_finding
from .matching import (
    AdvisorySpec,
    AssetSpec,
    MatchStage,
    StagedMatchResult,
    StageOutcome,
    run_staged_match,
)
from .models import (
    SCHEMA_VERSION,
    AffectedProduct,
    CVSSScore,
    FindingConfidence,
    Reference,
    VulnerabilityEntry,
)
from .prioritization import (
    PrioritizationInput,
    PrioritizedItem,
    PriorityBand,
    prioritize,
)

__all__ = [
    "SCHEMA_VERSION",
    "AdvisorySpec",
    "AffectedProduct",
    "AssetSpec",
    "CVSSScore",
    "Finding",
    "FindingConfidence",
    "FindingState",
    "MatchStage",
    "PrioritizationInput",
    "PrioritizedItem",
    "PriorityBand",
    "Reference",
    "StageOutcome",
    "StagedMatchResult",
    "VulnerabilityEntry",
    "build_finding",
    "prioritize",
    "run_staged_match",
]
