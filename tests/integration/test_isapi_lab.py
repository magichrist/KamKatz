"""ISAPI lab: the real Hikvision adapter against the in-memory simulator.

Covers deviceInfo parsing, authentication challenges, several firmware
branches, malformed XML and the deliberate absence of the legacy CGI tree.

Rule under test: a banner alone is never a confirmed finding, and 404s or
truncated documents never crash the adapter.
"""

from __future__ import annotations

import pytest

from kamkatz.recon.adapters.base import AdapterCredentials, AdapterTarget
from kamkatz.recon.adapters.hikvision_isapi import (
    LEGACY_CGI_PATHS_NOT_ASSUMED,
    SAFE_ISAPI_PATHS,
    HikvisionISAPIAdapter,
    fingerprint_response,
    parse_device_info,
    parse_input_proxy_channels,
    parse_streaming_channels,
)
from tests.protocol_simulators.isapi_sim import ISAPISimulator

TARGET = AdapterTarget("127.0.0.1", 80, "http")


async def test_inspect_anonymous() -> None:
    sim = ISAPISimulator(require_auth=False)
    result = await HikvisionISAPIAdapter(fetch=sim.fetch).inspect(TARGET)
    assert result.reachable
    assert result.auth_state == "none"
    assert result.model == sim.model
    assert result.capabilities["channels"]["input_proxy"] == len(sim.channels)
    assert any(obs.confidence == "confirmed" for obs in result.observations)


async def test_auth_required_without_credentials() -> None:
    sim = ISAPISimulator(require_auth=True)
    result = await HikvisionISAPIAdapter(fetch=sim.fetch).inspect(TARGET)
    assert result.reachable
    assert result.auth_state == "required-not-supplied"
    assert result.model == ""
    assert result.observations == []


async def test_auth_required_with_credentials() -> None:
    sim = ISAPISimulator(require_auth=True)
    result = await HikvisionISAPIAdapter(fetch=sim.fetch).inspect(
        TARGET, AdapterCredentials(sim.username, sim.password)
    )
    assert result.authenticated
    assert result.auth_state == "digest"
    assert result.model == sim.model


async def test_wrong_credentials_never_confirm() -> None:
    sim = ISAPISimulator(require_auth=True)
    result = await HikvisionISAPIAdapter(fetch=sim.fetch).inspect(
        TARGET, AdapterCredentials(sim.username, "wrong")
    )
    assert not result.authenticated
    assert result.auth_state == "failed"
    assert result.model == ""
    assert not any(obs.confidence == "confirmed" for obs in result.observations)


async def test_legacy_branch_has_no_isapi() -> None:
    sim = ISAPISimulator(branch="legacy-cgi", require_auth=False)
    result = await HikvisionISAPIAdapter(fetch=sim.fetch).inspect(TARGET)
    assert result.reachable
    assert result.auth_state == "not-applicable"
    assert result.model == ""
    assert result.observations == []


async def test_malformed_xml_never_crashes() -> None:
    sim = ISAPISimulator(branch="truncated", require_auth=False)
    result = await HikvisionISAPIAdapter(fetch=sim.fetch).inspect(TARGET)
    assert result.reachable
    assert result.model == ""
    assert parse_device_info(sim.device_info_xml("truncated")).model == ""


async def test_minimal_branch_parses_only_present_fields() -> None:
    sim = ISAPISimulator(branch="minimal", require_auth=False)
    info = parse_device_info(sim.device_info_xml())
    assert info.model == sim.model
    assert info.firmware == sim.firmware
    assert info.serial == ""


async def test_recorder_branch_is_recognised() -> None:
    sim = ISAPISimulator(branch="nvr", require_auth=False)
    sim.model = "DS-7616NI-K2"
    sim.device_type = "NVR"
    result = await HikvisionISAPIAdapter(fetch=sim.fetch).inspect(TARGET)
    assert result.capabilities["recorder"] is True
    assert "nvr" in result.capabilities["device_roles"]


def test_banner_alone_is_not_enough() -> None:
    bare = fingerprint_response("/anything", {"Server": "nginx"}, "")
    assert not bare.matched
    path_only = fingerprint_response("/ISAPI/System/deviceInfo", {}, "")
    assert not path_only.matched


def test_legacy_cgi_is_never_assumed() -> None:
    assert set(LEGACY_CGI_PATHS_NOT_ASSUMED).isdisjoint(SAFE_ISAPI_PATHS)
    sim = ISAPISimulator()
    for path in LEGACY_CGI_PATHS_NOT_ASSUMED:
        assert sim.handle(path)[0] == 404


@pytest.mark.parametrize("branch", ["modern", "nvr", "minimal"])
def test_channel_parsers_are_bounded(branch: str) -> None:
    sim = ISAPISimulator(branch=branch)
    assert len(parse_input_proxy_channels(sim.input_channels_xml())) == len(sim.channels)
    assert len(parse_streaming_channels(sim.streaming_channels_xml())) == len(sim.channels)
    assert parse_input_proxy_channels("not xml") == []
    assert parse_streaming_channels("<StreamingChannelList>") == []
