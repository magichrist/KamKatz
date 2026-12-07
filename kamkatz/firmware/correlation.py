"""Exact-evidence correlation between a firmware artifact and a live asset.

A firmware image and a running camera are only related when something
identifying actually matches: the artifact hash, an exact firmware version,
an exact model string, or an embedded web-stack string.  Vendor names are
recorded for context but are never a match basis - "it is a Hikvision" says
nothing about *which* firmware is running.

Both inputs are duck-typed: plain mappings (the firmware analysis record, the
inventory asset JSON) and objects with matching attributes both work.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

__all__ = [
    "FirmwareCorrelation",
    "correlate_firmware_to_asset",
]

MATCH_BASES = frozenset({"hash", "version", "model_string", "stack"})
CONFIDENCE_LEVELS = frozenset({"confirmed", "likely", "possible"})

#: Shorter strings match too often to be evidence ("1.0", "IPC").
_MIN_EQUALITY_CHARS = 3
_MIN_CONTAINMENT_CHARS = 6
_MIN_VERSION_CHARS = 4
_MAX_GATHER_ITEMS = 200
_MAX_GATHER_DEPTH = 4

_FW_ID_KEYS = ("artifact_id", "analysis_id", "firmware_id", "id")
_FW_HASH_KEYS = ("sha256", "firmware_sha256", "artifact_sha256", "hash", "sha256_hash")
_FW_VERSION_KEYS = ("version", "firmware_version", "fw_version", "version_string", "build")
_FW_VERSION_LISTS = ("version_strings", "versions", "firmware_versions", "build_strings")
_FW_MODEL_KEYS = ("model", "device_model", "product", "model_string")
_FW_MODEL_LISTS = ("model_strings", "models")
_FW_STACK_KEYS = ("stack", "web_stack", "http_server", "web_server", "server")
_FW_STACK_LISTS = ("stack_strings", "stacks", "web_stacks")
_FW_VENDOR_KEYS = ("vendor", "manufacturer", "oem")

_LIVE_ID_KEYS = ("asset_id", "id", "target_id")
_LIVE_HASH_KEYS = ("sha256", "firmware_sha256", "firmware_hash", "artifact_sha256", "hash")
_LIVE_VERSION_KEYS = ("firmware", "firmware_version", "fw_version", "version")
_LIVE_MODEL_KEYS = ("model", "device_model", "product", "onvif_model")
_LIVE_STACK_KEYS = ("stack", "web_server", "http_server", "server_header", "server")
_LIVE_BANNER_KEYS = ("banner", "http_banner", "raw_banner", "server_banner", "response")
_LIVE_ONVIF_KEYS = ("onvif", "onvif_response", "onvif_device_info", "device_info")
_LIVE_VENDOR_KEYS = ("vendor", "manufacturer", "onvif_manufacturer")
_NESTED_CONTAINERS = ("artifact", "source", "firmware", "image", "extraction")


@dataclass(frozen=True, slots=True)
class FirmwareCorrelation:
    """One evidence-backed link between a firmware artifact and a live asset."""

    asset_id: str
    artifact_id: str
    match_basis: str
    confidence: str
    evidence_refs: tuple[str, ...]
    rationale: str

    def __post_init__(self) -> None:
        if self.match_basis not in MATCH_BASES:
            raise ValueError(f"unsupported match basis: {self.match_basis!r}")
        if self.confidence not in CONFIDENCE_LEVELS:
            raise ValueError(f"unsupported confidence: {self.confidence!r}")
        if not self.rationale.strip():
            raise ValueError("a correlation must explain its rationale")

    def to_dict(self) -> dict[str, Any]:
        return {
            "asset_id": self.asset_id,
            "artifact_id": self.artifact_id,
            "match_basis": self.match_basis,
            "confidence": self.confidence,
            "evidence_refs": list(self.evidence_refs),
            "rationale": self.rationale,
        }


# ------------------------------------------------------------------ duck typing
def _get(obj: Any, *names: str, default: Any = None) -> Any:
    """Return the first non-empty field from a mapping or object."""
    if obj is None:
        return default
    for name in names:
        value = obj.get(name) if isinstance(obj, Mapping) else getattr(obj, name, None)
        if value is None:
            continue
        if isinstance(value, str) and not value.strip():
            continue
        if isinstance(value, (list, tuple, dict)) and not value:
            continue
        return value
    return default


def _get_nested(obj: Any, keys: tuple[str, ...]) -> Any:
    """Look ``keys`` up on ``obj`` and one level down in common containers."""
    direct = _get(obj, *keys)
    if direct is not None:
        return direct
    for container in _NESTED_CONTAINERS:
        nested = _get(obj, container)
        if isinstance(nested, Mapping) or (
            nested is not None and not isinstance(nested, (str, bytes, list, tuple))
        ):
            found = _get(nested, *keys)
            if found is not None:
                return found
    return None


def _strings(value: Any) -> list[str]:
    """Flatten a scalar / list / mapping value into non-empty stripped strings."""
    if value is None:
        return []
    if isinstance(value, str):
        return [value.strip()] if value.strip() else []
    if isinstance(value, Mapping):
        return [text for item in value.values() for text in _strings(item)]
    if isinstance(value, (list, tuple, set, frozenset)):
        return [text for item in value for text in _strings(item)]
    return [str(value).strip()] if str(value).strip() else []


def _gather_strings(value: Any, depth: int = 0) -> list[str]:
    """Collect strings from a nested structure with depth and count caps."""
    if depth > _MAX_GATHER_DEPTH:
        return []
    if isinstance(value, str):
        return [value.strip()] if value.strip() else []
    if isinstance(value, Mapping):
        out: list[str] = []
        for item in value.values():
            out.extend(_gather_strings(item, depth + 1))
            if len(out) >= _MAX_GATHER_ITEMS:
                return out[:_MAX_GATHER_ITEMS]
        return out
    if isinstance(value, (list, tuple, set, frozenset)):
        out = []
        for item in value:
            out.extend(_gather_strings(item, depth + 1))
            if len(out) >= _MAX_GATHER_ITEMS:
                return out[:_MAX_GATHER_ITEMS]
        return out
    if value is None or isinstance(value, bool):
        return []
    return [str(value).strip()] if str(value).strip() else []


def _norm(value: str) -> str:
    return " ".join(str(value).split()).strip()


def _fold(value: str) -> str:
    return _norm(value).casefold()


def _normalize_hash(value: Any) -> str:
    text = _fold(str(value))
    if text.startswith("sha256:"):
        text = text[len("sha256:") :]
    return text if len(text) == 64 and all(char in "0123456789abcdef" for char in text) else ""


def _values(obj: Any, keys: tuple[str, ...], lists: tuple[str, ...] = ()) -> list[str]:
    out: list[str] = []
    for key_set in (keys, lists):
        for name in key_set:
            out.extend(_strings(_get_nested(obj, (name,))))
    return _dedupe(out)


def _dedupe(values: list[str]) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for value in values:
        folded = _fold(value)
        if not folded or folded in seen:
            continue
        seen.add(folded)
        out.append(_norm(value))
    return out


def _live_text(live_asset: Any) -> str:
    parts: list[str] = []
    for name in _LIVE_BANNER_KEYS:
        parts.extend(_strings(_get(live_asset, name)))
    for name in _LIVE_ONVIF_KEYS:
        parts.extend(_gather_strings(_get(live_asset, name)))
    for name in (*_LIVE_MODEL_KEYS, *_LIVE_STACK_KEYS, *_LIVE_VERSION_KEYS):
        parts.extend(_strings(_get(live_asset, name)))
    return _fold(" ".join(parts))


def _vendor_words(*sources: Any) -> set[str]:
    words: set[str] = set()
    for source in sources:
        if source is None:
            continue
        for name in (*_FW_VENDOR_KEYS, *_LIVE_VENDOR_KEYS):
            for value in _strings(_get(source, name)):
                folded = _fold(value)
                if folded:
                    words.add(folded)
    return words


def _vendor_derived(candidate: str, vendors: set[str]) -> bool:
    """True when matching ``candidate`` would really just be matching a vendor."""
    folded = _fold(candidate)
    return any(vendor and vendor in folded for vendor in vendors)


# ------------------------------------------------------------------ correlation
def correlate_firmware_to_asset(
    analysis: Any,
    live_asset: Any,
) -> FirmwareCorrelation | None:
    """Correlate one firmware analysis record with one live asset.

    Returns ``None`` unless exact evidence (hash, version, model string or
    stack string) supports a link.  Vendor names alone never do.
    """
    if analysis is None or live_asset is None:
        return None
    asset_id = _norm(str(_get(live_asset, *_LIVE_ID_KEYS, default="") or ""))
    artifact_id = _norm(str(_get(analysis, *_FW_ID_KEYS, default="") or ""))
    vendors = _vendor_words(analysis, live_asset)

    firmware_hash = _normalize_hash(_get_nested(analysis, _FW_HASH_KEYS))
    live_hash = _normalize_hash(_get_nested(live_asset, _LIVE_HASH_KEYS))
    if firmware_hash and live_hash and firmware_hash == live_hash:
        return FirmwareCorrelation(
            asset_id=asset_id,
            artifact_id=artifact_id or firmware_hash[:12],
            match_basis="hash",
            confidence="confirmed",
            evidence_refs=(
                f"firmware artifact sha256 {firmware_hash}",
                "live asset reports the same sha256",
            ),
            rationale="The live asset presents the exact hash of this firmware artifact.",
        )

    live_versions = _values(live_asset, _LIVE_VERSION_KEYS)
    live_text = _live_text(live_asset)
    for version in _values(analysis, _FW_VERSION_KEYS, _FW_VERSION_LISTS):
        folded = _fold(version)
        if len(folded) < _MIN_VERSION_CHARS:
            continue
        for live_version in live_versions:
            if _fold(live_version) == folded:
                return FirmwareCorrelation(
                    asset_id=asset_id,
                    artifact_id=artifact_id,
                    match_basis="version",
                    confidence="confirmed",
                    evidence_refs=(
                        f"firmware version {version!r}",
                        f"live asset firmware version {live_version!r}",
                    ),
                    rationale="The firmware version string is exactly equal on both sides.",
                )
        if len(folded) >= _MIN_VERSION_CHARS and folded in live_text:
            return FirmwareCorrelation(
                asset_id=asset_id,
                artifact_id=artifact_id,
                match_basis="version",
                confidence="likely",
                evidence_refs=(
                    f"firmware version {version!r}",
                    "version string appears in the live banner/ONVIF response",
                ),
                rationale="The firmware version string appears verbatim in live device output.",
            )

    live_models = _values(live_asset, _LIVE_MODEL_KEYS)
    for model in _values(analysis, _FW_MODEL_KEYS, _FW_MODEL_LISTS):
        folded = _fold(model)
        if len(folded) < _MIN_EQUALITY_CHARS or _vendor_derived(model, vendors):
            continue
        if any(_fold(live_model) == folded for live_model in live_models):
            return FirmwareCorrelation(
                asset_id=asset_id,
                artifact_id=artifact_id,
                match_basis="model_string",
                confidence="likely",
                evidence_refs=(
                    f"firmware model string {model!r}",
                    f"live asset model {next(m for m in live_models if _fold(m) == folded)!r}",
                ),
                rationale="The exact model string appears in the firmware and on the live asset.",
            )
        if len(folded) >= _MIN_CONTAINMENT_CHARS and folded in live_text:
            return FirmwareCorrelation(
                asset_id=asset_id,
                artifact_id=artifact_id,
                match_basis="model_string",
                confidence="possible",
                evidence_refs=(
                    f"firmware model string {model!r}",
                    "model string appears in the live banner/ONVIF response",
                ),
                rationale="The firmware model string is embedded in live device output.",
            )

    for stack in _values(analysis, _FW_STACK_KEYS, _FW_STACK_LISTS):
        folded = _fold(stack)
        if (
            len(folded) < _MIN_EQUALITY_CHARS
            or _vendor_derived(stack, vendors)
            or folded not in live_text
        ):
            continue
        return FirmwareCorrelation(
            asset_id=asset_id,
            artifact_id=artifact_id,
            match_basis="stack",
            confidence="possible",
            evidence_refs=(
                f"firmware embedded stack {stack!r}",
                "stack string appears in the live banner/server header",
            ),
            rationale=(
                "The embedded web stack matches live output; stacks are shared, "
                "so this is weak evidence."
            ),
        )

    return None
