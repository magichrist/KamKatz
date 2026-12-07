"""Vulnerability intelligence: versioned entries, correlation, enrichment, validation.

Submodules:

* :mod:`kamkatz.vuln.models` - versioned entry schema and confidence enum
* :mod:`kamkatz.vuln.knowledge_base` - YAML catalog loading with provenance
* :mod:`kamkatz.vuln.correlation` - asset/observation to vulnerability matches
* :mod:`kamkatz.vuln.cve_sources` - optional NVD / CISA KEV enrichment
* :mod:`kamkatz.vuln.validation` - structural validation and catalog summary
"""

from .models import (
    SCHEMA_VERSION,
    AffectedProduct,
    CVSSScore,
    FindingConfidence,
    Reference,
    VulnerabilityEntry,
)

__all__ = [
    "SCHEMA_VERSION",
    "AffectedProduct",
    "CVSSScore",
    "FindingConfidence",
    "Reference",
    "VulnerabilityEntry",
]
