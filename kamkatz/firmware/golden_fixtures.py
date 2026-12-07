"""Golden identity fixtures for vendor/OEM fingerprint validation.

A golden fixture pairs a sanitized capture with the identity a correct
fingerprint pipeline must produce.  Loading is strict about structure
(ids, duplicates, types) and ignores unknown keys so the corpus can grow
without code changes.
"""

from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

_FIXTURE_SUFFIXES = (".yaml", ".yml", ".json")


@dataclass(frozen=True, slots=True)
class GoldenFixture:
    """One sanitized capture and the identity it should resolve to."""

    fixture_id: str
    vendor: str
    model: str = ""
    firmware: str = ""
    protocols_observed: tuple[str, ...] = ()
    capture_source: str = ""
    sanitized: bool = False
    expected_identity: dict[str, Any] = field(default_factory=dict)


def load_golden_fixtures(path: str | Path) -> list[GoldenFixture]:
    """Load golden fixtures from one YAML/JSON file or a directory of them.

    Accepted document shapes: a list of fixtures, a mapping with a
    ``fixtures`` list, or a single fixture mapping.  Fixture ids must be
    present and unique across every loaded file.
    """
    root = Path(path)
    if not root.exists():
        raise FileNotFoundError(f"golden fixture path does not exist: {root}")
    files = (
        [root]
        if root.is_file()
        else sorted(
            entry
            for entry in root.iterdir()
            if entry.is_file() and entry.suffix.lower() in _FIXTURE_SUFFIXES
        )
    )
    fixtures: list[GoldenFixture] = []
    seen: set[str] = set()
    for file in files:
        if file.suffix.lower() not in _FIXTURE_SUFFIXES:
            raise ValueError(f"unsupported golden fixture format: {file}")
        raw = _read(file)
        for index, item in enumerate(_fixture_items(raw, file)):
            fixture = _fixture_from_mapping(item, file=file, index=index)
            if fixture.fixture_id in seen:
                raise ValueError(f"duplicate golden fixture_id {fixture.fixture_id!r} ({file})")
            seen.add(fixture.fixture_id)
            fixtures.append(fixture)
    return fixtures


# ------------------------------------------------------------------ internals
def _read(file: Path) -> Any:
    text = file.read_text(encoding="utf-8")
    if file.suffix.lower() == ".json":
        return json.loads(text)
    return yaml.safe_load(text)


def _fixture_items(raw: Any, file: Path) -> list[Any]:
    if raw is None:
        return []
    if isinstance(raw, Mapping):
        if "fixtures" in raw:
            items = raw["fixtures"]
            if not isinstance(items, Sequence) or isinstance(items, (str, bytes)):
                raise ValueError(f"{file}: fixtures must be a list")
            return list(items)
        return [raw]
    if isinstance(raw, Sequence) and not isinstance(raw, (str, bytes)):
        return list(raw)
    raise ValueError(f"{file}: golden fixture document must be a mapping or a list")


def _fixture_from_mapping(item: Any, *, file: Path, index: int) -> GoldenFixture:
    if not isinstance(item, Mapping):
        raise ValueError(f"{file}: fixture #{index} must be a mapping")
    fixture_id = str(item.get("fixture_id") or "").strip()
    if not fixture_id:
        raise ValueError(f"{file}: fixture #{index} is missing fixture_id")
    vendor = str(item.get("vendor") or "").strip()
    if not vendor:
        raise ValueError(f"{file}: fixture {fixture_id} is missing vendor")

    identity = item.get("expected_identity")
    if identity is None:
        expected_identity: dict[str, Any] = {}
    elif isinstance(identity, Mapping):
        expected_identity = dict(identity)
    else:
        raise ValueError(f"{file}: fixture {fixture_id} expected_identity must be a mapping")

    return GoldenFixture(
        fixture_id=fixture_id,
        vendor=vendor,
        model=str(item.get("model") or ""),
        firmware=str(item.get("firmware") or ""),
        protocols_observed=_protocols(item.get("protocols_observed")),
        capture_source=str(item.get("capture_source") or ""),
        sanitized=bool(item.get("sanitized", False)),
        expected_identity=expected_identity,
    )


def _protocols(value: Any) -> tuple[str, ...]:
    if value is None:
        return ()
    if isinstance(value, str):
        return tuple(part.strip() for part in value.split(",") if part.strip())
    if isinstance(value, Mapping):
        return tuple(str(name) for name, observed in value.items() if observed)
    return tuple(str(item).strip() for item in value if str(item).strip())
