"""Dahua lab: the real Dahua adapter against the in-memory simulator.

Covers magicBox system information, the RPC2 Digest challenge, several
model/firmware branches, redaction of config values and evidence scoring.

Rule under test: a path or banner alone is evidence, not a finding, and
malformed key/value documents never crash the parsers.
"""

from __future__ import annotations

import pytest

from kamkatz.recon.adapters.base import AdapterCredentials, AdapterTarget
from kamkatz.recon.adapters.dahua import (
    MAGICBOX_SYSTEM_INFO,
    DahuaAdapter,
    digest_authorization,
    fingerprint_response,
    parse_digest_challenge,
    parse_kv_lines,
    parse_system_info,
)
from tests.protocol_simulators.dahua_sim import BRANCHES, DahuaSimulator

TARGET = AdapterTarget("127.0.0.1", 80, "http")


async def test_inspect_anonymous() -> None:
    sim = DahuaSimulator(require_auth=False)
    result = await DahuaAdapter(fetch=sim.fetch).inspect(
        TARGET, config_names=("General", "AVServer")
    )
    assert result.reachable
    assert result.auth_state == "none"
    assert result.model == sim.model
    assert result.firmware == sim.firmware
    assert "AVServer" in result.evidence["configs"]


async def test_config_values_are_redacted() -> None:
    sim = DahuaSimulator(require_auth=False)
    result = await DahuaAdapter(fetch=sim.fetch).inspect(TARGET, config_names=("AVServer",))
    rendered = repr(result.evidence["configs"])
    assert "should-not-leak" not in rendered


async def test_auth_required_without_credentials() -> None:
    sim = DahuaSimulator(require_auth=True)
    result = await DahuaAdapter(fetch=sim.fetch).inspect(TARGET)
    assert result.reachable
    assert result.auth_state == "required-not-supplied"
    assert result.model == ""


async def test_auth_required_with_credentials() -> None:
    sim = DahuaSimulator(require_auth=True)
    result = await DahuaAdapter(fetch=sim.fetch).inspect(
        TARGET, AdapterCredentials(sim.username, sim.password)
    )
    assert result.authenticated
    assert result.auth_state == "digest"
    assert result.model == sim.model


async def test_wrong_credentials_never_confirm() -> None:
    sim = DahuaSimulator(require_auth=True)
    result = await DahuaAdapter(fetch=sim.fetch).inspect(
        TARGET, AdapterCredentials(sim.username, "wrong")
    )
    assert not result.authenticated
    assert result.auth_state == "failed"
    assert result.model == ""
    assert not any(obs.confidence == "confirmed" for obs in result.observations)


@pytest.mark.parametrize("branch", sorted(BRANCHES))
def test_firmware_branches(branch: str) -> None:
    sim = DahuaSimulator(branch=branch)
    info = parse_system_info(sim.system_info_text())
    assert info.model == BRANCHES[branch]["model"]
    assert info.firmware == BRANCHES[branch]["firmware"]


@pytest.mark.parametrize("variant", ["truncated", "junk", "oversized"])
def test_malformed_system_info_never_crashes(variant: str) -> None:
    sim = DahuaSimulator()
    text = sim.malformed_system_info(variant)
    info = parse_system_info(text)
    assert len(info.raw) <= 256
    if variant == "junk":
        assert info.model == ""
        assert info.firmware == ""


def test_digest_challenge_parsing_and_math() -> None:
    sim = DahuaSimulator(qop="")
    challenge = parse_digest_challenge(sim.challenge_header())
    assert challenge is not None
    assert challenge.realm == sim.realm
    assert challenge.nonce == sim.nonce
    assert challenge.qop == ()
    header = digest_authorization(
        challenge, AdapterCredentials(sim.username, sim.password), uri="/RPC2"
    )
    assert sim.verify_digest(header, "GET", "/RPC2")
    assert not sim.verify_digest(header, "GET", "/other")


def test_digest_qop_auth_math() -> None:
    sim = DahuaSimulator(qop="auth")
    challenge = parse_digest_challenge(sim.challenge_header())
    assert challenge is not None
    assert challenge.qop == ("auth",)
    header = digest_authorization(
        challenge, AdapterCredentials(sim.username, sim.password), uri="/RPC2", cnonce="0a1b2c3d"
    )
    assert sim.verify_digest(header, "GET", "/RPC2")


def test_fingerprint_scoring() -> None:
    empty = fingerprint_response("/foo", {}, "")
    assert not empty.matched

    magicbox = fingerprint_response(MAGICBOX_SYSTEM_INFO, {"Server": "webs"}, "")
    assert magicbox.matched
    assert magicbox.reasons

    rpc2 = fingerprint_response(
        "/RPC2", {"WWW-Authenticate": 'Digest realm="Login to IPC"'}, ""
    )
    assert rpc2.matched


def test_kv_parser_limit() -> None:
    text = "".join(f"key{i}=value{i}\n" for i in range(300))
    parsed = parse_kv_lines(text, limit=16)
    assert len(parsed) == 16
