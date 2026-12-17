"""Unit tests for native KAMKATZ template schema validation."""

from __future__ import annotations

from pathlib import Path

from kamkatz.templates.loader import library_dir
from kamkatz.templates.schema import (
    DSL_PATTERN,
    validate_template,
    validate_template_dir,
    validate_template_file,
)


def _template(**overrides):
    data = {
        "id": "demo-check",
        "info": {
            "name": "Demo check",
            "author": "kamkatz",
            "severity": "high",
            "tags": "camera,tech",
        },
        "http": [
            {
                "method": "GET",
                "path": ["{{BaseURL}}/"],
                "matchers-condition": "and",
                "matchers": [
                    {"type": "status", "status": [200]},
                    {"type": "word", "part": "body", "words": ["login"]},
                    {"type": "regex", "part": "header", "regex": ["Server: .+"]},
                    {"type": "binary", "binary": ["ffd8ff"]},
                    {"type": "dsl", "dsl": ["status_code == 200", "len(body) > 0"]},
                ],
                "extractors": [
                    {"type": "regex", "name": "server", "group": 1, "regex": ["Server: (.+)"]},
                    {"type": "kval", "name": "ctype", "kval": ["content_type"]},
                ],
            }
        ],
    }
    data.update(overrides)
    return data


def test_valid_template_has_no_errors() -> None:
    assert validate_template(_template()) == []


def test_requests_alias_is_accepted() -> None:
    data = _template()
    data["requests"] = data.pop("http")
    assert validate_template(data) == []


def test_not_a_mapping() -> None:
    assert validate_template(["not", "a", "template"]) == ["template must be a mapping"]


def test_required_fields() -> None:
    errors = validate_template({})
    assert any("id" in error for error in errors)
    assert any("info" in error for error in errors)
    assert any("http" in error or "requests" in error for error in errors)


def test_info_name_and_severity_are_required() -> None:
    data = _template(info={"tags": "x"})
    errors = validate_template(data)
    assert any("info.name" in error for error in errors)
    assert any("info.severity" in error for error in errors)


def test_requests_must_have_matchers() -> None:
    data = _template()
    data["http"][0]["matchers"] = []
    assert any("matchers" in error for error in validate_template(data))


def test_unknown_matcher_type_is_rejected() -> None:
    data = _template()
    data["http"][0]["matchers"] = [{"type": "python", "script": "print(1)"}]
    assert any("type must be one of" in error for error in validate_template(data))


def test_dsl_is_a_strict_read_only_subset() -> None:
    assert DSL_PATTERN.match("status_code == 200")
    assert DSL_PATTERN.match("len(body) > 1024")
    assert not DSL_PATTERN.match("__import__('os').system('id')")
    assert not DSL_PATTERN.match("len(body) > 0; os.system('id')")

    data = _template()
    data["http"][0]["matchers"] = [{"type": "dsl", "dsl": ["__import__('os').system('id')"]}]
    errors = validate_template(data)
    assert any("outside the supported read-only subset" in error for error in errors)


def test_invalid_regex_is_reported() -> None:
    data = _template()
    data["http"][0]["matchers"] = [{"type": "regex", "regex": ["[unclosed"]}]
    assert any("invalid pattern" in error for error in validate_template(data))


def test_invalid_status_and_binary_values() -> None:
    data = _template()
    data["http"][0]["matchers"] = [
        {"type": "status", "status": [999]},
        {"type": "binary", "binary": ["xyz"]},
    ]
    errors = validate_template(data)
    assert any("invalid HTTP code" in error for error in errors)
    assert any("hex string" in error for error in errors)


def test_invalid_part_and_condition() -> None:
    data = _template()
    data["http"][0]["matchers"] = [{"type": "word", "part": "body_2", "words": ["x"], "condition": "xor"}]
    errors = validate_template(data)
    assert any(".part must be one of" in error for error in errors)
    assert any(".condition" in error for error in errors)


def test_extractor_types_are_restricted() -> None:
    data = _template()
    data["http"][0]["extractors"] = [{"type": "shell", "command": "id"}]
    assert any("extractors[0].type" in error for error in validate_template(data))


def test_intrusive_tag_requires_a_description() -> None:
    data = _template()
    data["info"]["tags"] = "cve,intrusive"
    errors = validate_template(data)
    assert any("intrusive" in error for error in errors)

    data["info"]["description"] = "Writes a marker file to the device web root."
    assert validate_template(data) == []


def test_provenance_fields_are_validated() -> None:
    good = _template(
        provenance={
            "author": "alice",
            "source": "https://example.test/template",
            "sha256": "a" * 64,
            "created_at": "2026-01-01T00:00:00+00:00",
            "tags": ["camera"],
            "cve": "CVE-2017-7921",
        }
    )
    assert validate_template(good) == []

    bad = _template(
        provenance={
            "sha256": "nope",
            "created_at": "yesterday",
            "cve": "not-a-cve",
        }
    )
    errors = validate_template(bad)
    assert any("provenance.sha256" in error for error in errors)
    assert any("provenance.created_at" in error for error in errors)
    assert any("provenance.cve" in error for error in errors)


def test_validate_template_dir_summarizes(tmp_path: Path) -> None:
    good = tmp_path / "good.yaml"
    good.write_text(
        "id: good\ninfo:\n  name: good\n  severity: low\nhttp:\n"
        "  - path: ['{{BaseURL}}/']\n    matchers:\n      - type: status\n        status: [200]\n",
        encoding="utf-8",
    )
    bad = tmp_path / "bad.yaml"
    bad.write_text("id: bad\ninfo:\n  name: bad\n  severity: nonsense\n", encoding="utf-8")
    (tmp_path / "notes.md").write_text("not a template", encoding="utf-8")

    summary = validate_template_dir(tmp_path)
    assert summary["files"] == 2
    assert summary["valid"] == 1
    assert summary["invalid"] == 1
    assert str(bad) in summary["errors"]
    assert summary["by_severity"] == {"low": 1}


def test_validate_template_file_reads_yaml_as_data(tmp_path: Path) -> None:
    path = tmp_path / "template.yaml"
    path.write_text("id: x\ninfo: {name: x, severity: low}\n", encoding="utf-8")
    errors = validate_template_file(path)
    assert any("http" in error for error in errors)


def test_bundled_library_validates() -> None:
    summary = validate_template_dir(library_dir())
    assert summary["files"] > 0
    assert summary["invalid"] == 0, summary["errors"]
    assert summary["intrusive"] >= 1
