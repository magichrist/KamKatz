"""Vendor coverage reporting.

Turns vendor profile data into an explicit tested-model/firmware matrix so the
tool never claims more coverage than it has actually verified.  A profile with
no verified fixtures reports empty coverage and ``None`` precision/recall
instead of invented numbers.
"""

from __future__ import annotations

import dataclasses
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from importlib import resources
from pathlib import Path
from typing import Any

import yaml

_VENDOR_DATA_PKG = "kamkatz.data"
_VENDOR_DATA_DIR = "vendors"
_YAML_SUFFIXES = (".yaml", ".yml")


@dataclass(frozen=True, slots=True)
class VendorCoverageReport:
    """Measured coverage for one vendor/OEM profile.

    Empty ``tested_models``/``tested_firmware`` and ``None`` precision/recall
    mean "not measured", never "complete".
    """

    profile_id: str
    tested_models: tuple[str, ...] = ()
    tested_firmware: tuple[str, ...] = ()
    known_limitations: tuple[str, ...] = ()
    last_verified: str | None = None
    precision: float | None = None
    recall: float | None = None

    def as_dict(self) -> dict[str, Any]:
        """JSON-friendly view, keeping ``None`` distinguishable from zero."""
        return {
            "profile_id": self.profile_id,
            "tested_models": list(self.tested_models),
            "tested_firmware": list(self.tested_firmware),
            "known_limitations": list(self.known_limitations),
            "last_verified": self.last_verified,
            "precision": self.precision,
            "recall": self.recall,
        }


def vendor_data_dir() -> Path:
    """Directory holding the bundled vendor profile YAML files."""
    return Path(str(resources.files(_VENDOR_DATA_PKG).joinpath(_VENDOR_DATA_DIR)))


def load_vendor_profiles(path: str | Path | None = None) -> list[dict[str, Any]]:
    """Load vendor profile mappings from a YAML file or directory.

    Files without a ``profile_id`` are ignored (they are indexes or notes, not
    profiles).  Duplicate profile ids are a data error and raise ``ValueError``.
    """
    root = Path(path) if path is not None else vendor_data_dir()
    profiles: list[dict[str, Any]] = []
    seen: set[str] = set()
    for file in _yaml_files(root):
        raw = yaml.safe_load(file.read_text(encoding="utf-8"))
        if raw is None:
            continue
        if not isinstance(raw, Mapping):
            raise ValueError(f"{file}: vendor profile must be a mapping")
        profile = dict(raw)
        profile_id = str(profile.get("profile_id") or "").strip()
        if not profile_id:
            continue
        if profile_id in seen:
            raise ValueError(f"duplicate vendor profile_id {profile_id!r} in {file}")
        seen.add(profile_id)
        profiles.append(profile)
    return profiles


def generate_coverage_report(registry: Any = None) -> list[VendorCoverageReport]:
    """Build one coverage report per vendor profile, sorted by profile id.

    ``registry`` may be ``None`` (load the bundled profiles), a profile
    directory or YAML file, a mapping of profile id to profile, an iterable of
    profiles, or a registry object exposing ``.profiles`` or ``all_profiles()``.
    Profiles may be mappings or dataclass-like objects carrying the same
    fields.
    """
    reports: dict[str, VendorCoverageReport] = {}
    for profile in _profiles_from_registry(registry):
        report = _report_from_profile(profile)
        if report.profile_id in reports:
            raise ValueError(f"duplicate vendor profile_id {report.profile_id!r}")
        reports[report.profile_id] = report
    return sorted(reports.values(), key=lambda report: report.profile_id)


# ------------------------------------------------------------------ internals
def _yaml_files(root: Path) -> list[Path]:
    if not root.exists():
        raise FileNotFoundError(f"vendor profile path does not exist: {root}")
    if root.is_file():
        if root.suffix.lower() not in _YAML_SUFFIXES:
            raise ValueError(f"unsupported vendor profile format: {root}")
        return [root]
    return sorted(
        path for path in root.iterdir() if path.is_file() and path.suffix.lower() in _YAML_SUFFIXES
    )


def _profiles_from_registry(registry: Any) -> list[Any]:
    if registry is None:
        return load_vendor_profiles()
    if isinstance(registry, (str, Path)):
        return load_vendor_profiles(registry)
    if isinstance(registry, Mapping):
        if "profile_id" in registry:
            return [registry]
        if "profiles" in registry:
            return _profiles_from_registry(registry["profiles"])
        return list(registry.values())
    profiles_attr = getattr(registry, "profiles", None)
    if profiles_attr is not None:
        return _profiles_from_registry(profiles_attr)
    all_profiles = getattr(registry, "all_profiles", None)
    if callable(all_profiles):
        return list(all_profiles())
    if getattr(registry, "profile_id", None):
        return [registry]
    if isinstance(registry, Iterable) and not isinstance(registry, (str, bytes)):
        return list(registry)
    raise TypeError(f"unsupported vendor registry: {type(registry).__name__}")


def _as_mapping(profile: Any) -> dict[str, Any]:
    if isinstance(profile, Mapping):
        return dict(profile)
    if dataclasses.is_dataclass(profile) and not isinstance(profile, type):
        return {f.name: getattr(profile, f.name) for f in dataclasses.fields(profile)}
    to_dict = getattr(profile, "to_dict", None)
    if callable(to_dict):
        data = to_dict()
        if isinstance(data, Mapping):
            return dict(data)
    keys = (
        "profile_id",
        "kind",
        "names",
        "relationships",
        "coverage",
        "tested_models",
        "tested_firmware",
        "known_limitations",
        "last_verified",
        "precision",
        "recall",
    )
    return {key: getattr(profile, key) for key in keys if hasattr(profile, key)}


def _report_from_profile(profile: Any) -> VendorCoverageReport:
    data = _as_mapping(profile)
    profile_id = str(data.get("profile_id") or "").strip()
    if not profile_id:
        raise ValueError("vendor profile is missing profile_id")

    coverage = data.get("coverage") or {}
    if not isinstance(coverage, Mapping):
        raise ValueError(f"{profile_id}: coverage must be a mapping")

    limitations = list(
        _string_tuple(coverage.get("known_limitations", data.get("known_limitations")))
    )
    relationships = data.get("relationships") or {}
    if isinstance(relationships, Mapping):
        limitations.extend(_string_tuple(relationships.get("caveats")))

    last_verified = coverage.get("last_verified", data.get("last_verified"))
    return VendorCoverageReport(
        profile_id=profile_id,
        tested_models=_string_tuple(
            coverage.get("tested_models", data.get("tested_models"))
        ),
        tested_firmware=_string_tuple(
            coverage.get("tested_firmware", data.get("tested_firmware"))
        ),
        known_limitations=tuple(dict.fromkeys(limitations)),
        last_verified=str(last_verified) if last_verified else None,
        precision=_ratio(profile_id, "precision", coverage.get("precision", data.get("precision"))),
        recall=_ratio(profile_id, "recall", coverage.get("recall", data.get("recall"))),
    )


def _string_tuple(value: Any) -> tuple[str, ...]:
    if value is None:
        return ()
    if isinstance(value, str):
        return (value.strip(),) if value.strip() else ()
    return tuple(str(item).strip() for item in value if str(item).strip())


def _ratio(profile_id: str, name: str, value: Any) -> float | None:
    if value is None or value == "":
        return None
    if isinstance(value, bool):
        raise ValueError(f"{profile_id}: {name} must be a number, got {value!r}")
    try:
        number = float(value)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{profile_id}: {name} must be a number, got {value!r}") from exc
    if not 0.0 <= number <= 1.0:
        raise ValueError(f"{profile_id}: {name} must be between 0 and 1, got {number}")
    return number
