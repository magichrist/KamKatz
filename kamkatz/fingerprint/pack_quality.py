"""Quality auditing for vendor/OEM data packs.

A vendor pack is data that can update independently of the application, so its
quality has to be checked by code rather than trusted by convention.  This
module validates schema, unique ids, provenance, confidence rationale, review
status, version history, and - most importantly - that every high-confidence
rule has both a positive and a negative fixture.

Fixtures are checked against the *real* matcher
(:func:`kamkatz.fingerprint.vendor.fingerprint_matches`), so a fixture cannot
silently drift from the semantics it claims to pin:

* a positive fixture must match its rule;
* a negative fixture must not match it.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from .vendor import (
    HIGH_CONFIDENCE_WEIGHT,
    PROFILE_REVIEW_STATUSES,
    Fingerprint,
    VendorObservation,
    fingerprint_matches,
    validate_profile_data,
)

SEVERITIES: tuple[str, ...] = ("error", "warning")


@dataclass(frozen=True, slots=True)
class QualityIssue:
    """One finding from a pack audit."""

    severity: str
    code: str
    message: str

    def __post_init__(self) -> None:
        if self.severity not in SEVERITIES:
            raise ValueError(f"unknown severity: {self.severity!r}")

    def to_dict(self) -> dict[str, str]:
        return {"severity": self.severity, "code": self.code, "message": self.message}


@dataclass(slots=True)
class ProfileQuality:
    """Quality findings for one vendor profile document."""

    profile_id: str
    source_path: str = ""
    issues: list[QualityIssue] = field(default_factory=list)

    @property
    def errors(self) -> list[QualityIssue]:
        return [issue for issue in self.issues if issue.severity == "error"]

    @property
    def warnings(self) -> list[QualityIssue]:
        return [issue for issue in self.issues if issue.severity == "warning"]

    def to_dict(self) -> dict[str, Any]:
        return {
            "profile_id": self.profile_id,
            "source_path": self.source_path,
            "issues": [issue.to_dict() for issue in self.issues],
        }


@dataclass(slots=True)
class VendorAudit:
    """Quality findings for a whole vendor directory."""

    profiles: list[ProfileQuality] = field(default_factory=list)
    #: profile id -> the files that declare it (more than one is an error).
    duplicate_ids: dict[str, list[str]] = field(default_factory=dict)

    @property
    def errors(self) -> list[QualityIssue]:
        issues = [issue for profile in self.profiles for issue in profile.errors]
        for profile_id, paths in sorted(self.duplicate_ids.items()):
            issues.append(
                QualityIssue(
                    "error",
                    "duplicate-profile-id",
                    f"{profile_id!r} is declared by {', '.join(sorted(paths))}",
                )
            )
        return issues

    @property
    def warnings(self) -> list[QualityIssue]:
        return [issue for profile in self.profiles for issue in profile.warnings]

    @property
    def ok(self) -> bool:
        return not self.errors

    def summary(self) -> dict[str, Any]:
        return {
            "profiles": len(self.profiles),
            "errors": len(self.errors),
            "warnings": len(self.warnings),
            "duplicate_ids": {key: sorted(value) for key, value in self.duplicate_ids.items()},
        }


# --------------------------------------------------------------------------- helpers


def _is_high_confidence(fingerprint: Mapping[str, Any]) -> bool:
    if fingerprint.get("confidence") == "high":
        return True
    weight = fingerprint.get("weight")
    return isinstance(weight, (int, float)) and not isinstance(weight, bool) and (
        float(weight) >= HIGH_CONFIDENCE_WEIGHT
    )


def _as_fingerprint(entry: Mapping[str, Any]) -> Fingerprint:
    return Fingerprint(
        observation_type=str(entry["observation_type"]),
        pattern=str(entry["pattern"]),
        weight=float(entry.get("weight", 0.5)),
        confidence=str(entry.get("confidence", "medium")),
    )


def _fixture_index(data: Mapping[str, Any]) -> dict[tuple[str, str], Mapping[str, Any]]:
    index: dict[tuple[str, str], Mapping[str, Any]] = {}
    for entry in data.get("rule_fixtures") or []:
        if isinstance(entry, Mapping):
            key = (str(entry.get("observation_type")), str(entry.get("pattern")))
            index.setdefault(key, entry)
    return index


# --------------------------------------------------------------------------- per profile


def profile_quality(data: Any) -> ProfileQuality:
    """Audit one parsed profile document."""
    if not isinstance(data, Mapping):
        report = ProfileQuality(profile_id="")
        report.issues.append(QualityIssue("error", "schema", "profile must be a mapping"))
        return report
    profile_id = str(data.get("profile_id", ""))
    report = ProfileQuality(profile_id=profile_id)

    for error in validate_profile_data(data):
        report.issues.append(QualityIssue("error", "schema", error))

    fingerprints = [entry for entry in data.get("fingerprints") or [] if isinstance(entry, Mapping)]

    # Unique rules inside the profile.
    seen: dict[tuple[str, str], int] = {}
    for entry in fingerprints:
        key = (str(entry.get("observation_type")), str(entry.get("pattern")))
        seen[key] = seen.get(key, 0) + 1
    for (observation_type, pattern), count in seen.items():
        if count > 1:
            report.issues.append(
                QualityIssue(
                    "error",
                    "duplicate-fingerprint",
                    f"{observation_type}:{pattern} is declared {count} times",
                )
            )

    # Provenance and confidence rationale.  A per-rule rationale is best; a
    # profile-level rationale in the review block is accepted as a fallback.
    review_block = data.get("review") if isinstance(data.get("review"), Mapping) else {}
    profile_rationale = str(review_block.get("rationale", "") or "").strip()
    for entry in fingerprints:
        label = f"{entry.get('observation_type')}:{entry.get('pattern')}"
        if not str(entry.get("source", "")).strip():
            report.issues.append(
                QualityIssue("error", "missing-source", f"{label} has no source reference")
            )
        if _is_high_confidence(entry) and not entry.get("last_verified"):
            report.issues.append(
                QualityIssue(
                    "warning",
                    "unverified-high-confidence",
                    f"{label} is high confidence but has no verification date",
                )
            )
        if (
            _is_high_confidence(entry)
            and not str(entry.get("rationale", "")).strip()
            and not profile_rationale
        ):
            report.issues.append(
                QualityIssue(
                    "warning",
                    "missing-rationale",
                    f"{label} is high confidence but carries no confidence rationale",
                )
            )

    # Positive and negative fixture per high-confidence rule.
    fixtures = _fixture_index(data)
    for entry in fingerprints:
        if not _is_high_confidence(entry):
            continue
        key = (str(entry.get("observation_type")), str(entry.get("pattern")))
        label = f"{key[0]}:{key[1]}"
        fixture = fixtures.get(key)
        if fixture is None:
            report.issues.append(
                QualityIssue(
                    "error",
                    "missing-fixtures",
                    f"high-confidence rule {label} has no positive/negative fixture",
                )
            )
            continue
        fingerprint = _as_fingerprint(entry)
        positive = fixture.get("positive")
        negative = fixture.get("negative")
        if not positive or not fingerprint_matches(
            fingerprint, VendorObservation(key[0], str(positive))
        ):
            report.issues.append(
                QualityIssue(
                    "error",
                    "positive-fixture-mismatch",
                    f"{label} positive fixture does not match the rule",
                )
            )
        if not negative or fingerprint_matches(
            fingerprint, VendorObservation(key[0], str(negative))
        ):
            report.issues.append(
                QualityIssue(
                    "error",
                    "negative-fixture-match",
                    f"{label} negative fixture matches the rule (false positive risk)",
                )
            )

    # Review status and version history are required metadata.
    review = data.get("review")
    if not isinstance(review, Mapping):
        report.issues.append(QualityIssue("warning", "missing-review", "no review block"))
    elif review.get("status") not in PROFILE_REVIEW_STATUSES:
        report.issues.append(
            QualityIssue("error", "bad-review-status", "review.status is missing or invalid")
        )
    if not data.get("version_history"):
        report.issues.append(
            QualityIssue("warning", "missing-version-history", "no version_history entries")
        )

    # A verified profile must cite fixtures.
    if data.get("status") == "verified" and not data.get("fixtures"):
        report.issues.append(
            QualityIssue(
                "error", "verified-without-fixtures", "status verified but fixtures is empty"
            )
        )
    return report


# --------------------------------------------------------------------------- directory


def audit_directory(directory: str | Path) -> VendorAudit:
    """Audit every ``*.yaml``/``*.yml`` profile in ``directory``."""
    audit = VendorAudit()
    by_id: dict[str, list[str]] = {}
    for path in sorted(Path(directory).glob("*.y*ml")):
        try:
            data = yaml.safe_load(path.read_text(encoding="utf-8"))
        except (OSError, yaml.YAMLError) as exc:
            report = ProfileQuality(profile_id="", source_path=str(path))
            report.issues.append(QualityIssue("error", "unreadable", f"{type(exc).__name__}: {exc}"))
            audit.profiles.append(report)
            continue
        report = profile_quality(data)
        report.source_path = str(path)
        audit.profiles.append(report)
        if report.profile_id:
            by_id.setdefault(report.profile_id, []).append(str(path))
    audit.duplicate_ids = {key: paths for key, paths in by_id.items() if len(paths) > 1}
    return audit
