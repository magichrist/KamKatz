"""Code-only tests for evidence-based Metasploit/asset mapping."""

from __future__ import annotations

from typing import Any

from kamkatz.integrations.metasploit.mapping import (
    MappingState,
    ModuleCandidate,
    asset_facts,
    map_modules_to_asset,
    module_facts,
)

ASSET: dict[str, Any] = {
    "host": "192.0.2.10",
    "vendor": "Hikvision",
    "model": "DS-2CD2143G0-I",
    "firmware": "V5.6.0",
    "device_type": "camera",
    "services": [
        {"port": 80, "protocol": "http", "name": "http"},
        {"port": 554, "protocol": "rtsp", "name": "rtsp"},
    ],
    "credential_refs": ["cam-admin"],
    "evidence_refs": ["inventory:192.0.2.10"],
}


def _module(path: str, **overrides: Any) -> dict[str, Any]:
    data: dict[str, Any] = {
        "module_path": path,
        "module_type": path.split("/")[0],
        "name": path.rsplit("/", 1)[-1],
        "description": "",
        "references": [],
        "targets": [],
        "platforms": [],
        "default_options": {},
        "required_options": [],
        "check_supported": False,
        "sha256": "a" * 64,
        "ports": [],
    }
    data.update(overrides)
    return data


def _state(asset: dict[str, Any], *modules: dict[str, Any]) -> list[ModuleCandidate]:
    return map_modules_to_asset(asset, list(modules))


def _candidate(asset: dict[str, Any], module: dict[str, Any]) -> ModuleCandidate:
    results = _state(asset, module)
    assert len(results) == 1
    return results[0]


def test_exact_product_and_service_evidence_is_likely_applicable() -> None:
    module = _module(
        "exploit/linux/http/hikvision_rce",
        description="Hikvision IP camera DS-2CD2143G0-I remote command execution",
        references=["CVE-2021-36260"],
        ports=[80],
    )
    candidate = _candidate(ASSET, module)
    assert candidate.state is MappingState.LIKELY_APPLICABLE
    assert any("exact product/family" in line for line in candidate.rationale)
    assert any("affected service" in line for line in candidate.rationale)
    assert "inventory:192.0.2.10" in candidate.evidence_refs


def test_check_supported_upgrades_likely_applicable() -> None:
    module = _module(
        "auxiliary/scanner/http/hikvision_probe",
        description="Hikvision camera probe",
        ports=[80],
        check_supported=True,
    )
    assert _candidate(ASSET, module).state is MappingState.CHECK_SUPPORTED


def test_keyword_only_match_is_not_applicable() -> None:
    module = _module(
        "auxiliary/gather/camera_cctv_discovery",
        description="generic IP camera and CCTV discovery",
    )
    candidate = _candidate(ASSET, module)
    assert candidate.state is MappingState.NOT_APPLICABLE
    assert any("keyword-only" in line for line in candidate.rationale)


def test_service_only_match_is_candidate_not_likely() -> None:
    module = _module(
        "auxiliary/scanner/http/web_probe",
        description="web server probe",
        default_options={"RPORT": "80"},
    )
    candidate = _candidate(ASSET, module)
    assert candidate.state is MappingState.CANDIDATE
    assert any("service match only" in line for line in candidate.rationale)


def test_vendor_contradiction_is_not_applicable() -> None:
    module = _module(
        "auxiliary/scanner/http/dahua_probe",
        description="Dahua camera probe",
        vendors=["Dahua"],
        ports=[80],
    )
    candidate = _candidate(ASSET, module)
    assert candidate.state is MappingState.NOT_APPLICABLE
    assert any("contradict" in line for line in candidate.rationale)


def test_version_range_conflict_is_not_applicable() -> None:
    module = _module(
        "exploit/linux/http/hikvision_old_rce",
        description="Hikvision camera RCE",
        affected_versions=["< 5.0"],
        ports=[80],
    )
    candidate = _candidate(ASSET, module)
    assert candidate.state is MappingState.NOT_APPLICABLE
    assert any("exclude asset firmware" in line for line in candidate.rationale)


def test_version_range_match_adds_evidence() -> None:
    module = _module(
        "exploit/linux/http/hikvision_rce",
        description="Hikvision camera RCE",
        affected_versions=["5.0 - 5.7"],
        ports=[80],
    )
    candidate = _candidate(ASSET, module)
    assert candidate.state is MappingState.LIKELY_APPLICABLE
    assert any("firmware/version range matches" in line for line in candidate.rationale)


def test_verified_cve_is_verified_vulnerable() -> None:
    asset = {**ASSET, "verified_cves": ["CVE-2021-36260"]}
    module = _module(
        "exploit/linux/http/hikvision_rce",
        description="Hikvision camera RCE",
        references=["CVE-2021-36260"],
        ports=[80],
    )
    candidate = _candidate(asset, module)
    assert candidate.state is MappingState.VERIFIED_VULNERABLE
    assert any("verified CVE-2021-36260" in line for line in candidate.rationale)


def test_unsupported_module_type_is_not_applicable() -> None:
    module = _module("payload/windows/x64/meterpreter", module_type="payload")
    candidate = _candidate(ASSET, module)
    assert candidate.state is MappingState.NOT_APPLICABLE
    assert any("not supported" in line for line in candidate.rationale)


def test_required_credentials_are_reported_and_cap_the_state() -> None:
    asset = {key: value for key, value in ASSET.items() if key != "credential_refs"}
    module = _module(
        "auxiliary/scanner/http/hikvision_login",
        description="Hikvision camera login",
        ports=[80],
        check_supported=True,
        default_options={"PASSWORD": {"required": True}},
    )
    candidate = _candidate(asset, module)
    assert candidate.state is MappingState.CANDIDATE
    assert candidate.required_credentials == ("PASSWORD",)
    assert any("requires credentials" in line for line in candidate.rationale)


def test_target_constraints_are_preserved() -> None:
    module = _module(
        "exploit/linux/http/hikvision_rce",
        description="Hikvision camera RCE",
        targets=["Hikvision IP Camera", "Linux"],
        platforms=["Linux"],
        ports=[80],
    )
    candidate = _candidate(ASSET, module)
    assert "Hikvision IP Camera" in candidate.target_constraints
    assert "Linux" in candidate.target_constraints


def test_results_are_sorted_by_strength_then_path() -> None:
    asset = {**ASSET, "verified_cves": ["CVE-2021-36260"]}
    verified = _module(
        "exploit/linux/http/hikvision_rce",
        description="Hikvision camera RCE",
        references=["CVE-2021-36260"],
        ports=[80],
    )
    irrelevant = _module("auxiliary/gather/camera_cctv_discovery", description="camera cctv")
    candidate = _module("auxiliary/scanner/http/hikvision_probe", description="Hikvision probe", ports=[80])
    states = [item.state for item in _state(asset, irrelevant, candidate, verified)]
    assert states[0] is MappingState.VERIFIED_VULNERABLE
    assert states[-1] is MappingState.NOT_APPLICABLE


def test_asset_facts_normalizes_services_ports_and_verified_findings() -> None:
    facts = asset_facts(
        {
            "host": "192.0.2.20",
            "vendor": "Dahua",
            "services": [{"port": "37777", "proto": "tcp", "service": "dvrip"}],
            "ports": [80],
            "findings": [{"cve": "cve-2020-0001", "module": "exploit/linux/http/x"}],
        }
    )
    assert facts.vendor == "Dahua"
    assert facts.ports == frozenset({37777, 80})
    assert "dvrip" in facts.protocols()
    assert facts.verified_cves == ("CVE-2020-0001",)
    assert facts.verified_modules == ("exploit/linux/http/x",)


def test_module_facts_extracts_ports_cves_and_check_support() -> None:
    facts = module_facts(
        _module(
            "auxiliary/scanner/http/foo",
            references=["CVE-2019-0708", "https://example.invalid/advisory"],
            default_options={"RPORT": 8080},
            targets=["Camera 80/tcp"],
            check_supported=True,
        )
    )
    assert facts.path == "auxiliary/scanner/http/foo"
    assert facts.module_type == "auxiliary"
    assert facts.cves == ("CVE-2019-0708",)
    assert 8080 in facts.default_ports
    assert 80 in facts.default_ports
    assert facts.check_supported is True


def test_indexed_catalogue_objects_are_accepted() -> None:
    from kamkatz.integrations.metasploit import ModuleCatalogue, ModuleMetadata

    metadata = ModuleMetadata(
        module_path="auxiliary/scanner/http/hikvision_probe",
        module_type="auxiliary",
        name="Hikvision probe",
        description="Hikvision camera probe",
        references=["CVE-2021-36260"],
        ports=[80],
        check_supported=True,
        sha256="b" * 64,
    )
    catalogue = ModuleCatalogue(modules=[metadata])
    candidate = map_modules_to_asset(ASSET, catalogue)[0]
    assert candidate.module == metadata.module_path
    assert candidate.state is MappingState.CHECK_SUPPORTED
