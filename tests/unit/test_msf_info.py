"""Unit tests for module info views, option validation and target mapping."""

from __future__ import annotations

import pytest

from kamkatz.integrations.metasploit.catalogue import ModuleCatalogue
from kamkatz.integrations.metasploit.indexer import ModuleMetadata
from kamkatz.integrations.metasploit.info import (
    ModuleNotFound,
    module_info,
    options_to_target,
    split_target,
    target_to_options,
    validate_option_names,
    validate_options,
)


def _metadata(**overrides) -> ModuleMetadata:
    data = {
        "module_path": "auxiliary/scanner/http/hikvision_backdoor",
        "module_type": "auxiliary",
        "name": "Hikvision IP Camera Backdoor",
        "description": "Command injection in the web server.",
        "authors": ["alice", "bob"],
        "references": ["CVE-2017-7921", "https://example.test/advisory"],
        "disclosure_date": "2017-06-05",
        "rank": "Excellent",
        "platforms": ["linux"],
        "arch": ["cmd"],
        "targets": ["Hikvision DS-2CD"],
        "default_options": {"RPORT": "80", "TARGETURI": "/"},
        "required_options": ["TARGETURI"],
        "check_supported": True,
        "sha256": "a" * 64,
        "relevance_score": 0.8,
    }
    data.update(overrides)
    return ModuleMetadata(**data)


# ------------------------------------------------------------------ module info
def test_module_info_from_metadata() -> None:
    info = module_info(_metadata())
    assert info.module_path == "auxiliary/scanner/http/hikvision_backdoor"
    assert info.module_type == "auxiliary"
    assert info.name == "Hikvision IP Camera Backdoor"
    assert info.authors == ("alice", "bob")
    assert info.references == ("CVE-2017-7921", "https://example.test/advisory")
    assert info.cves == ("CVE-2017-7921",)
    assert info.rank == "Excellent"
    assert info.platforms == ("linux",)
    assert info.check_supported is True
    assert info.to_dict()["options"] == {
        "defaults": {"RPORT": "80", "TARGETURI": "/"},
        "required": ["TARGETURI"],
    }


def test_module_info_falls_back_to_path_for_name() -> None:
    info = module_info(_metadata(name=""))
    assert info.name == "auxiliary/scanner/http/hikvision_backdoor"


def test_module_info_resolves_from_catalogue() -> None:
    catalogue = ModuleCatalogue(modules=[_metadata()])
    assert module_info("hikvision_backdoor", catalogue).name == "Hikvision IP Camera Backdoor"
    assert module_info("auxiliary/scanner/http/hikvision_backdoor", catalogue).rank == "Excellent"


def test_module_info_unknown_module_raises() -> None:
    catalogue = ModuleCatalogue(modules=[_metadata()])
    with pytest.raises(ModuleNotFound):
        module_info("nope", catalogue)


def test_module_info_without_catalogue_raises() -> None:
    with pytest.raises(ModuleNotFound):
        module_info("hikvision_backdoor")


# ------------------------------------------------------------------ option validation
def test_validate_options_missing_required() -> None:
    assert validate_options(_metadata(), {}) == ["missing required option: TARGETURI"]
    assert validate_options(_metadata(), {"TARGETURI": "  "}) == [
        "missing required option: TARGETURI"
    ]


def test_validate_options_unknown_option() -> None:
    errors = validate_options(_metadata(), {"TARGETURI": "/", "BOGUS": "x"})
    assert errors == ["unknown option: BOGUS"]


def test_validate_options_accepts_declared_and_mixin_options() -> None:
    options = {
        "TARGETURI": "/",
        "RPORT": "80",
        "RHOSTS": "10.0.0.1",
        "SSL": "false",
    }
    assert validate_options(_metadata(), options) == []


def test_validate_option_names() -> None:
    assert validate_option_names({"RHOSTS": "x", "TARGETURI": "/"}) == []
    assert validate_option_names({"bad name": "x", "1PORT": "80"}) == [
        "invalid option name: bad name",
        "invalid option name: 1PORT",
    ]


# ------------------------------------------------------------------ target mapping
@pytest.mark.parametrize(
    ("target", "expected"),
    [
        ("10.0.0.1", ("10.0.0.1", None)),
        ("10.0.0.1:8080", ("10.0.0.1", 8080)),
        ("http://10.0.0.1:80/index", ("10.0.0.1", 80)),
        ("[::1]:554", ("::1", 554)),
        ("::1", ("::1", None)),
        ("", ("", None)),
    ],
)
def test_split_target(target: str, expected: tuple[str, int | None]) -> None:
    assert split_target(target) == expected


def test_target_to_options_prefers_rhosts() -> None:
    options = target_to_options("10.0.0.1:8080", _metadata())
    assert options == {"RHOSTS": "10.0.0.1", "RPORT": "8080"}


def test_target_to_options_uses_rhost_when_declared() -> None:
    module = _metadata(default_options={"RHOST": "", "RPORT": "80"})
    assert target_to_options("10.0.0.1", module) == {"RHOST": "10.0.0.1"}


def test_target_to_options_sets_ssl_for_443() -> None:
    options = target_to_options("https://10.0.0.1:443", _metadata())
    assert options["SSL"] == "true"
    assert options["RPORT"] == "443"


def test_options_to_target_round_trip() -> None:
    options = target_to_options("10.0.0.1:8080", _metadata())
    assert options_to_target(options) == "10.0.0.1:8080"
    assert options_to_target({"RHOST": "10.0.0.2"}) == "10.0.0.2"
    assert options_to_target({}) is None
