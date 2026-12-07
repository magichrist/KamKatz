"""Default scan safety: credentials, state-changing and intrusive actions are opt-in.

Tests run against the mock vulnerable camera over a loopback socket. No real device
is touched.
"""

from __future__ import annotations

import asyncio

import pytest

from kamkatz.core.engine import Engine, ScanOptions
from kamkatz.core.models import Confidence, Severity
from kamkatz.core.net import NetConfig
from kamkatz.core.runmeta import prepare


@pytest.fixture
def scan(mock_camera, tmp_path):
    """Run a default (safe) scan against the mock camera and return the result."""

    def run(**overrides):
        options = ScanOptions(
            ports=[mock_camera.port],
            run_templates=False,
            run_screenshots=False,
            outdir=tmp_path,
            cred_delay=0.0,
            **overrides,
        )
        meta, _ = prepare(["127.0.0.1"], label="TSAFE")
        engine = Engine(NetConfig(timeout=3.0, connect_timeout=1.0), options, meta)
        return asyncio.run(engine.run(["127.0.0.1"]))

    return run


def _sources(result):
    return {f.source for f in result.findings}


def test_defaults_are_safe(scan):
    """The out-of-the-box options never guess credentials or allow intrusive tests."""
    options = ScanOptions(ports=[80], run_templates=False)
    assert options.run_creds is False
    assert options.allow_intrusive is False


def test_default_scan_sends_no_credential_attempts(scan):
    result = scan()
    assert "default-credentials" not in _sources(result)
    assert result.alive[0].credentials == []
    assert result.stats.get("credentials_found", 0) == 0


def test_default_scan_has_no_confirmed_state_changing_finding(scan):
    result = scan()
    intrusive = [
        f for f in result.findings if f.confidence is Confidence.CONFIRMED and "rce" in f.tags
    ]
    assert intrusive == [], f"intrusive checks must not run by default: {intrusive}"


def test_intrusive_entry_is_reported_as_unverified_candidate_not_claimed(scan):
    result = scan()
    rce = [f for f in result.findings if f.source == "hikvision-webdav-rce"]
    assert rce, "the intrusive issue should still surface as a candidate"
    assert rce[0].confidence is Confidence.POSSIBLE
    assert "unverified" in rce[0].tags
    assert rce[0].title.startswith("[unverified]")


def test_credential_spray_is_explicit_opt_in(scan):
    safe = scan()
    assert "default-credentials" not in _sources(safe)
    assert safe.alive[0].credentials == []
    sprayed = scan(run_creds=True)
    assert "default-credentials" in _sources(sprayed)
    assert ("admin", "12345") in [
        (c.username, c.password) for c in sprayed.alive[0].credentials
    ]


def test_read_only_critical_checks_still_run_by_default(scan):
    """Read-only verification (auth bypass) still runs; only intrusive actions are opt-in."""
    result = scan()
    hits = [f for f in result.findings if f.source == "hikvision-auth-bypass"]
    assert hits
    assert hits[0].severity is Severity.CRITICAL
    assert hits[0].confidence is Confidence.CONFIRMED
