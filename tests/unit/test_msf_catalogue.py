"""Unit tests for the Metasploit module catalogue: search, persistence, diff."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from kamkatz.cli import main
from kamkatz.integrations.metasploit.catalogue import (
    CatalogueError,
    ModuleCatalogue,
)
from kamkatz.integrations.metasploit.indexer import (
    MetasploitIndex,
    ModuleMetadata,
)


def _module(path: str = "auxiliary/scanner/http/hikvision_backdoor", **overrides) -> ModuleMetadata:
    data = {
        "module_path": path,
        "module_type": path.split("/")[0],
        "name": "Hikvision IP Camera Backdoor",
        "description": "Command injection in the embedded web server.",
        "authors": ["alice"],
        "references": ["CVE-2017-7921", "https://example.test/advisory"],
        "disclosure_date": "2017-06-05",
        "rank": "Excellent",
        "platforms": ["linux"],
        "arch": ["cmd"],
        "targets": ["Hikvision DS-2CD"],
        "default_options": {"RPORT": "80", "TARGETURI": "/"},
        "required_options": ["TARGETURI"],
        "check_supported": True,
        "file_path": f"/fake/modules/{path}.rb",
        "sha256": "a" * 64,
        "ports": [80],
        "relevance_score": 0.8,
        "relevance_reasons": ["keyword:hikvision"],
        "tags": ["hikvision", "ip camera", "nvr", "http", "cve-2017-7921"],
    }
    data.update(overrides)
    return ModuleMetadata(**data)


def _catalogue() -> ModuleCatalogue:
    return ModuleCatalogue(
        modules=[
            _module(),
            _module(
                path="exploit/linux/http/dahua_rtsp_rce",
                name="Dahua RTSP Remote Code Execution",
                description="Dahua NVR RTSP stack overflow.",
                references=["CVE-2020-1234"],
                rank="Good",
                platforms=["linux", "unix"],
                targets=["Dahua NVR"],
                default_options={"RPORT": "554"},
                required_options=[],
                check_supported=False,
                ports=[554],
                relevance_score=0.9,
                tags=["dahua", "rtsp", "nvr", "cve-2020-1234"],
                sha256="b" * 64,
            ),
            _module(
                path="auxiliary/gather/ftp_banner",
                name="Generic FTP Banner Grabber",
                description="Reads an FTP banner.",
                references=[],
                rank="Normal",
                platforms=["windows"],
                targets=[],
                default_options={"RPORT": "21"},
                required_options=[],
                check_supported=False,
                ports=[21],
                relevance_score=0.0,
                tags=["ftp"],
                sha256="c" * 64,
            ),
        ],
        framework_version="6.4.19",
        framework_root="/fake/msf",
        modules_path="/fake/msf/modules",
        generated_at="2026-01-01T00:00:00+00:00",
        tree_signature="deadbeef",
    )


# ------------------------------------------------------------------ search
@pytest.mark.parametrize(
    ("filters", "expected"),
    [
        ({"vendor": "hikvision"}, ["auxiliary/scanner/http/hikvision_backdoor"]),
        ({"vendor": "HIKVISION"}, ["auxiliary/scanner/http/hikvision_backdoor"]),
        ({"cve": "CVE-2017-7921"}, ["auxiliary/scanner/http/hikvision_backdoor"]),
        ({"cve": "2017-7921"}, ["auxiliary/scanner/http/hikvision_backdoor"]),
        ({"cve": "CVE-2020-1234"}, ["exploit/linux/http/dahua_rtsp_rce"]),
        ({"protocol": "rtsp"}, ["exploit/linux/http/dahua_rtsp_rce"]),
        ({"service": "ftp"}, ["auxiliary/gather/ftp_banner"]),
        ({"port": 554}, ["exploit/linux/http/dahua_rtsp_rce"]),
        ({"platform": "windows"}, ["auxiliary/gather/ftp_banner"]),
        ({"rank": "excellent"}, ["auxiliary/scanner/http/hikvision_backdoor"]),
        ({"check_supported": True}, ["auxiliary/scanner/http/hikvision_backdoor"]),
        (
            {"check_supported": False},
            ["exploit/linux/http/dahua_rtsp_rce", "auxiliary/gather/ftp_banner"],
        ),
        ({"module_type": "exploit"}, ["exploit/linux/http/dahua_rtsp_rce"]),
        ({"text": "backdoor"}, ["auxiliary/scanner/http/hikvision_backdoor"]),
        (
            {"vendor": "dahua", "cve": "CVE-2020-1234"},
            ["exploit/linux/http/dahua_rtsp_rce"],
        ),
    ],
)
def test_search_filters(filters: dict, expected: list[str]) -> None:
    results = _catalogue().search(**filters)
    assert [module.module_path for module in results] == expected


def test_search_results_are_sorted_by_relevance() -> None:
    results = _catalogue().search()
    assert [module.module_path for module in results] == [
        "exploit/linux/http/dahua_rtsp_rce",
        "auxiliary/scanner/http/hikvision_backdoor",
        "auxiliary/gather/ftp_banner",
    ]


def test_search_without_match_returns_empty() -> None:
    assert _catalogue().search(vendor="no-such-vendor") == []


# ------------------------------------------------------------------ lookup
def test_get_and_find() -> None:
    catalogue = _catalogue()
    assert catalogue.get("auxiliary/gather/ftp_banner") is not None
    assert catalogue.get("ftp_banner") is None
    assert catalogue.find("ftp_banner") is not None
    assert catalogue.find("auxiliary/gather/ftp_banner.rb") is not None
    assert catalogue.find("Dahua RTSP") is not None
    assert catalogue.find("") is None
    assert catalogue.find("does-not-exist") is None


# ------------------------------------------------------------------ persistence
def test_save_load_round_trip(tmp_path: Path) -> None:
    catalogue = _catalogue()
    path = catalogue.save(tmp_path / "catalogue.json")
    loaded = ModuleCatalogue.load(path)
    assert loaded.to_dict() == catalogue.to_dict()
    assert len(loaded) == 3
    assert [module.module_path for module in loaded] == [
        module.module_path for module in catalogue
    ]


def test_save_appends_json_suffix(tmp_path: Path) -> None:
    saved = _catalogue().save(tmp_path / "catalogue")
    assert saved.name == "catalogue.json"
    assert saved.is_file()


def test_load_rejects_unsupported_schema_version(tmp_path: Path) -> None:
    path = tmp_path / "catalogue.json"
    path.write_text(json.dumps({"schema_version": "99", "modules": []}), encoding="utf-8")
    with pytest.raises(CatalogueError, match="schema_version"):
        ModuleCatalogue.load(path)


def test_load_rejects_invalid_json(tmp_path: Path) -> None:
    path = tmp_path / "catalogue.json"
    path.write_text("{not json", encoding="utf-8")
    with pytest.raises(CatalogueError, match="invalid JSON"):
        ModuleCatalogue.load(path)


def test_load_rejects_non_object(tmp_path: Path) -> None:
    path = tmp_path / "catalogue.json"
    path.write_text("[]", encoding="utf-8")
    with pytest.raises(CatalogueError, match="must be an object"):
        ModuleCatalogue.load(path)


def test_load_missing_file(tmp_path: Path) -> None:
    with pytest.raises(CatalogueError, match="cannot read"):
        ModuleCatalogue.load(tmp_path / "nope.json")


def test_from_index(tmp_path: Path) -> None:
    index = MetasploitIndex(
        framework_version="6.4.19",
        framework_root=str(tmp_path),
        modules_path=str(tmp_path / "modules"),
        modules=[_module()],
        tree_signature="abc",
    )
    catalogue = ModuleCatalogue.from_index(index)
    assert catalogue.framework_version == "6.4.19"
    assert catalogue.tree_signature == "abc"
    assert len(catalogue) == 1


# ------------------------------------------------------------------ diff
def test_catalogue_diff() -> None:
    old = ModuleCatalogue(modules=[_module(sha256="a" * 64)])
    new = ModuleCatalogue(
        modules=[
            _module(sha256="b" * 64),
            _module(path="exploit/linux/http/new_module", sha256="d" * 64),
        ]
    )
    diff = old.diff(new)
    assert diff.changed == ("auxiliary/scanner/http/hikvision_backdoor",)
    assert diff.added == ("exploit/linux/http/new_module",)
    assert diff.removed == ()
    assert diff.unchanged == 0


# ------------------------------------------------------------------ CLI
def test_msf_search_cli_json(tmp_path: Path, capsys) -> None:
    path = _catalogue().save(tmp_path / "catalogue.json")
    assert main(
        ["msf", "search", "--catalogue", str(path), "--vendor", "hikvision", "--json"]
    ) == 0
    output = capsys.readouterr().out
    assert "auxiliary/scanner/http/hikvision_backdoor" in output


def test_msf_info_cli_json(tmp_path: Path, capsys) -> None:
    path = _catalogue().save(tmp_path / "catalogue.json")
    assert main(["msf", "info", "hikvision", "--catalogue", str(path), "--json"]) == 0
    output = capsys.readouterr().out
    assert "Hikvision IP Camera Backdoor" in output
    assert "CVE-2017-7921" in output


def test_msf_info_cli_unknown_module(tmp_path: Path, capsys) -> None:
    path = _catalogue().save(tmp_path / "catalogue.json")
    assert main(["msf", "info", "nope", "--catalogue", str(path)]) == 1
    assert "no module matching" in capsys.readouterr().out


def test_msf_search_cli_missing_catalogue(tmp_path: Path, capsys) -> None:
    assert main(["msf", "search", "--catalogue", str(tmp_path / "none.json")]) == 1
    assert "msf index" in capsys.readouterr().out
