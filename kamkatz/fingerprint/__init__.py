"""Vendor/OEM fingerprint profiles.

Profiles are declarative YAML documents validated by
:mod:`kamkatz.fingerprint.vendor`; matching is explainable and never
confirms an OEM relationship from a brand alias alone.
"""

from .vendor import (
    FINGERPRINT_CONFIDENCES,
    OBSERVATION_TYPES,
    PROFILE_KINDS,
    PROFILE_STATUSES,
    SCHEMA_VERSION,
    Fingerprint,
    MatchedFingerprint,
    VendorHypothesis,
    VendorObservation,
    VendorProfile,
    VendorProfileError,
    VendorProfileRegistry,
    bundled_registry,
    bundled_schema_path,
    bundled_vendor_dir,
    load_schema,
    validate_profile_data,
    validate_profile_file,
)

__all__ = [
    "FINGERPRINT_CONFIDENCES",
    "OBSERVATION_TYPES",
    "PROFILE_KINDS",
    "PROFILE_STATUSES",
    "SCHEMA_VERSION",
    "Fingerprint",
    "MatchedFingerprint",
    "VendorHypothesis",
    "VendorObservation",
    "VendorProfile",
    "VendorProfileError",
    "VendorProfileRegistry",
    "bundled_registry",
    "bundled_schema_path",
    "bundled_vendor_dir",
    "load_schema",
    "validate_profile_data",
    "validate_profile_file",
]
