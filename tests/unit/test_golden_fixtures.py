"""Tests for golden identity fixture loading (Phase 5b).

Golden fixtures are the evidence base for vendor precision/recall.  These
tests pin the accepted document shapes, field normalization and the strict
failure modes (missing ids, duplicates, bad types).
"""

from __future__ import annotations

import json
from dataclasses import FrozenInstanceError

import pytest

from kamkatz.firmware.golden_fixtures import GoldenFixture, load_golden_fixtures


def _write(tmp_path, name: str, text: str):
    path = tmp_path / name
    path.write_text(text, encoding="utf-8")
    return path


def test_loads_a_list_document(tmp_path) -> None:
    path = _write(
        tmp_path,
        "fixtures.yaml",
        """
- fixture_id: ax-001
  vendor: Axis
  model: P3265-LV
  firmware: "11.8"
  protocols_observed: [onvif, rtsp]
  capture_source: "sanitized lab capture"
  sanitized: true
  expected_identity:
    vendor: Axis Communications
    role: camera
""",
    )
    [fixture] = load_golden_fixtures(path)
    assert isinstance(fixture, GoldenFixture)
    assert fixture.fixture_id == "ax-001"
    assert fixture.vendor == "Axis"
    assert fixture.model == "P3265-LV"
    assert fixture.firmware == "11.8"
    assert fixture.protocols_observed == ("onvif", "rtsp")
    assert fixture.capture_source == "sanitized lab capture"
    assert fixture.sanitized is True
    assert fixture.expected_identity == {"vendor": "Axis Communications", "role": "camera"}


def test_loads_a_fixtures_mapping_document(tmp_path) -> None:
    path = _write(
        tmp_path,
        "fixtures.yml",
        "fixtures:\n  - fixture_id: a\n    vendor: A\n  - fixture_id: b\n    vendor: B\n",
    )
    fixtures = load_golden_fixtures(path)
    assert [fixture.fixture_id for fixture in fixtures] == ["a", "b"]


def test_loads_a_single_fixture_mapping(tmp_path) -> None:
    path = _write(tmp_path, "one.yaml", "fixture_id: solo\nvendor: Solo\n")
    [fixture] = load_golden_fixtures(path)
    assert fixture.fixture_id == "solo"


def test_loads_json(tmp_path) -> None:
    path = _write(
        tmp_path,
        "fixtures.json",
        json.dumps([{"fixture_id": "j1", "vendor": "J", "protocols_observed": ["http"]}]),
    )
    [fixture] = load_golden_fixtures(path)
    assert fixture.protocols_observed == ("http",)


def test_protocols_accept_comma_string_and_observation_mapping(tmp_path) -> None:
    path = _write(
        tmp_path,
        "fixtures.yaml",
        """
- fixture_id: comma
  vendor: V
  protocols_observed: "onvif, rtsp ,http"
- fixture_id: mapping
  vendor: V
  protocols_observed: {onvif: true, rtsp: false, http: true}
""",
    )
    fixtures = {fixture.fixture_id: fixture for fixture in load_golden_fixtures(path)}
    assert fixtures["comma"].protocols_observed == ("onvif", "rtsp", "http")
    assert fixtures["mapping"].protocols_observed == ("onvif", "http")


def test_defaults_are_empty_and_unsanitized(tmp_path) -> None:
    path = _write(tmp_path, "min.yaml", "fixture_id: min\nvendor: V\n")
    [fixture] = load_golden_fixtures(path)
    assert fixture.model == ""
    assert fixture.firmware == ""
    assert fixture.protocols_observed == ()
    assert fixture.capture_source == ""
    assert fixture.sanitized is False
    assert fixture.expected_identity == {}


def test_directory_merges_files(tmp_path) -> None:
    _write(tmp_path, "b.yaml", "- fixture_id: b\n  vendor: B\n")
    _write(tmp_path, "a.json", json.dumps([{"fixture_id": "a", "vendor": "A"}]))
    _write(tmp_path, "notes.txt", "ignored")
    assert [f.fixture_id for f in load_golden_fixtures(tmp_path)] == ["a", "b"]


def test_fixture_is_immutable() -> None:
    fixture = GoldenFixture(fixture_id="x", vendor="V")
    with pytest.raises(FrozenInstanceError):
        fixture.vendor = "other"  # type: ignore[misc]


def test_missing_fixture_id_is_rejected(tmp_path) -> None:
    path = _write(tmp_path, "bad.yaml", "- vendor: V\n")
    with pytest.raises(ValueError, match="fixture_id"):
        load_golden_fixtures(path)


def test_missing_vendor_is_rejected(tmp_path) -> None:
    path = _write(tmp_path, "bad.yaml", "- fixture_id: x\n")
    with pytest.raises(ValueError, match="vendor"):
        load_golden_fixtures(path)


def test_duplicate_fixture_ids_across_files_are_rejected(tmp_path) -> None:
    _write(tmp_path, "a.yaml", "- fixture_id: same\n  vendor: A\n")
    _write(tmp_path, "b.yaml", "- fixture_id: same\n  vendor: B\n")
    with pytest.raises(ValueError, match="duplicate golden fixture_id"):
        load_golden_fixtures(tmp_path)


def test_non_mapping_fixture_is_rejected(tmp_path) -> None:
    path = _write(tmp_path, "bad.yaml", "- just-a-string\n")
    with pytest.raises(ValueError, match="must be a mapping"):
        load_golden_fixtures(path)


def test_expected_identity_must_be_a_mapping(tmp_path) -> None:
    path = _write(tmp_path, "bad.yaml", "- fixture_id: x\n  vendor: V\n  expected_identity: [a]\n")
    with pytest.raises(ValueError, match="expected_identity"):
        load_golden_fixtures(path)


def test_fixtures_key_must_be_a_list(tmp_path) -> None:
    path = _write(tmp_path, "bad.yaml", "fixtures: nope\n")
    with pytest.raises(ValueError, match="fixtures must be a list"):
        load_golden_fixtures(path)


def test_unsupported_document_shape_is_rejected(tmp_path) -> None:
    path = _write(tmp_path, "bad.yaml", "just a scalar\n")
    with pytest.raises(ValueError, match="mapping or a list"):
        load_golden_fixtures(path)


def test_unsupported_extension_is_rejected(tmp_path) -> None:
    path = _write(tmp_path, "fixtures.txt", "- fixture_id: x\n  vendor: V\n")
    with pytest.raises(ValueError, match="unsupported golden fixture format"):
        load_golden_fixtures(path)


def test_missing_path_raises(tmp_path) -> None:
    with pytest.raises(FileNotFoundError):
        load_golden_fixtures(tmp_path / "absent.yaml")
