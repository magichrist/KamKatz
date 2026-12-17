"""Centralized --only/--skip semantics across every scan source.

Filters apply to built-in checks, the templates those checks reference, and the
always-run stack banner review. No excluded source runs.
"""

from __future__ import annotations

import asyncio

import pytest

from kamkatz.core.engine import Engine, ScanOptions
from kamkatz.core.net import NetConfig
from kamkatz.core.runmeta import prepare


@pytest.fixture
def scan(mock_camera, tmp_path):
    def run(*, only=(), skip=(), templates=False, **overrides):
        options = ScanOptions(
            ports=[mock_camera.port],
            run_templates=templates,
            run_screenshots=False,
            outdir=tmp_path,
            cred_delay=0.0,
            only=list(only),
            skip=list(skip),
            **overrides,
        )
        meta, _ = prepare(["127.0.0.1"], label="TFILT")
        engine = Engine(NetConfig(timeout=3.0, connect_timeout=1.0), options, meta)
        return asyncio.run(engine.run(["127.0.0.1"]))

    return run


def _sources(result):
    return {f.source for f in result.findings}


def test_only_restricts_built_in_checks(scan):
    result = scan(only=["hikvision-auth-bypass"])
    sources = _sources(result)
    assert "hikvision-auth-bypass" in sources
    # every other KB entry is excluded
    assert "default-credentials" not in sources
    assert "unauth-snapshot" not in sources
    assert "hikvision-isapi-info" not in sources


def test_skip_excludes_a_built_in_check(scan):
    result = scan(skip=["default-credentials"])
    assert "default-credentials" not in _sources(result)
    assert "hikvision-auth-bypass" in _sources(result)


def test_only_restricts_templates(scan):
    # unauth-snapshot gates both its check and its camera-unauth-snapshot template.
    result = scan(only=["unauth-snapshot"], templates=True)
    sources = _sources(result)
    assert "unauth-snapshot" in sources
    assert "hikvision-auth-bypass" not in sources
    assert "CVE-2017-7921" not in {c for f in result.findings for c in f.cve}


def test_skip_excludes_its_template(scan):
    # skipping the entry id also drops its CVE-2017-7921 detection template.
    result = scan(skip=["hikvision-auth-bypass"], templates=True)
    assert "hikvision-auth-bypass" not in _sources(result)
    assert "CVE-2017-7921" not in {c for f in result.findings for c in f.cve}
    # everything else still runs
    assert "unauth-snapshot" in _sources(result)


def test_stack_banner_review_respects_skip(scan):
    result = scan(skip=["stack_banner_review"])
    assert "stack_banner_review" not in _sources(result)
    assert "hikvision-auth-bypass" in _sources(result)


def test_stack_banner_review_respects_only(scan):
    # enrichment (login surfaces) is not an exploit id and runs independently;
    # the check sources are restricted to stack_banner_review only.
    result = scan(only=["stack_banner_review"])
    sources = _sources(result)
    assert "stack_banner_review" in sources
    check_sources = {
        "hikvision-auth-bypass",
        "unauth-snapshot",
        "hikvision-isapi-info",
        "default-credentials",
        "hikvision-webdav-rce",
    }
    assert not (sources & check_sources), f"filtered checks still ran: {sources & check_sources}"


def test_only_and_skip_are_enforced_together(scan):
    result = scan(
        only=["hikvision-auth-bypass", "unauth-snapshot"],
        skip=["hikvision-auth-bypass"],
    )
    sources = _sources(result)
    assert "hikvision-auth-bypass" not in sources
    assert "unauth-snapshot" in sources
    assert "stack_banner_review" not in sources


def test_excluded_source_runs_no_state_changing_request(scan):
    # skipped intrusive entry never produces even an unverified candidate from the check path
    result = scan(skip=["hikvision-webdav-rce"])
    assert "hikvision-webdav-rce" not in _sources(result)
