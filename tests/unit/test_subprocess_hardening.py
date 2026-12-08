"""Hardened subprocess execution: policy gate, argv-only, env allowlist,
bounded output, timeout, redaction and process-group kill on cancellation.

The executable is the running interpreter, so these tests are deterministic
and cross-platform.  No real network is used; the policy is a local scope.
"""

from __future__ import annotations

import asyncio
import dataclasses
import os
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from kamkatz.network import NetworkPolicy
from kamkatz.network.workers import (
    SubprocessDenied,
    build_environment,
    run_hardened,
)
from kamkatz.scope import ScopePolicy, TimeWindow, parse_scope

PY = sys.executable


def _scope(**overrides: object):
    data = {
        "schema_version": 1,
        "scope_id": "subproc-lab",
        "operator": "alice",
        "engagement": "Owned camera lab",
        "authorized": ["192.168.1.0/29"],
        "exclusions": [],
        "allowed_interfaces": ["en0"],
        "discovery_methods": ["passive"],
        "allowed_action_classes": [
            "passive",
            "safe-read-only",
            "offline-analysis",
            "firmware-local",
        ],
        "allowed_ports": [80, 443],
        "allowed_protocols": ["tcp", "http"],
        "credentials": [],
        "external_services": [],
        "expires_at": (datetime.now(timezone.utc) + timedelta(days=1)).isoformat(),
        "max_hosts": 64,
        "max_requests": 10,
        "rate_limit": 1000.0,
        "concurrency": 4,
        "max_response_bytes": 4096,
        "max_duration_seconds": 120.0,
        "approvals": [{"approver": "bob", "decision": "approved"}],
    }
    data.update(overrides)
    return parse_scope(data)


def _policy(**overrides: object) -> NetworkPolicy:
    return NetworkPolicy(ScopePolicy(_scope(**overrides)), rate=1_000_000.0)


async def _run(argv, **kwargs):
    options = {
        "policy": _policy(),
        "target": "192.168.1.1",
        "action_class": "safe-read-only",
        "port": 80,
        "protocol": "tcp",
        "timeout": 10.0,
    }
    options.update(kwargs)
    return await run_hardened(argv, **options)


# --- allow / deny -----------------------------------------------------------


async def test_allowed_subprocess_runs_and_is_bounded() -> None:
    result = await _run([PY, "-c", "print('hello from kamkatz')"])
    assert result.ok is True
    assert result.returncode == 0
    assert "hello from kamkatz" in result.stdout
    assert result.timed_out is False
    # The executable is resolved to an absolute path before spawning.
    assert os.path.isabs(result.argv[0])


async def test_denied_subprocess_is_never_started(monkeypatch) -> None:
    async def forbidden(*_args, **_kwargs):
        raise AssertionError("a denied operation must not start a subprocess")

    monkeypatch.setattr(asyncio, "create_subprocess_exec", forbidden)

    # A scope that authorizes a different host denies this target.
    policy = _policy(authorized=["10.0.0.0/29"])
    with pytest.raises(SubprocessDenied, match="denied"):
        await _run([PY, "-c", "print('never')"], policy=policy)


async def test_missing_policy_fails_closed(monkeypatch) -> None:
    async def forbidden(*_args, **_kwargs):
        raise AssertionError("no policy means no subprocess")

    monkeypatch.setattr(asyncio, "create_subprocess_exec", forbidden)
    with pytest.raises(SubprocessDenied, match="no network policy"):
        await run_hardened(
            [PY, "-c", "print('never')"],
            policy=None,
            target="192.168.1.1",
            action_class="safe-read-only",
        )


async def test_unknown_action_class_fails_closed(monkeypatch) -> None:
    async def forbidden(*_args, **_kwargs):
        raise AssertionError("unknown action class must not start a subprocess")

    monkeypatch.setattr(asyncio, "create_subprocess_exec", forbidden)
    with pytest.raises(SubprocessDenied, match="unknown action class"):
        await _run([PY, "-c", "print('never')"], action_class="no-such-class")


async def test_budget_is_enforced_before_spawn(monkeypatch) -> None:
    policy = _policy(max_requests=1)
    first = await _run([PY, "-c", "print('one')"], policy=policy)
    assert first.ok

    async def forbidden(*_args, **_kwargs):
        raise AssertionError("budget exhaustion must not start a subprocess")

    monkeypatch.setattr(asyncio, "create_subprocess_exec", forbidden)
    with pytest.raises(SubprocessDenied):
        await _run([PY, "-c", "print('two')"], policy=policy)


async def test_time_window_is_enforced_before_spawn(monkeypatch) -> None:
    scope = dataclasses.replace(
        _scope(),
        time_window=TimeWindow(not_after=datetime(2020, 1, 1, tzinfo=timezone.utc)),
    )
    policy = NetworkPolicy(ScopePolicy(scope), rate=1_000_000.0)

    async def forbidden(*_args, **_kwargs):
        raise AssertionError("expired scope must not start a subprocess")

    monkeypatch.setattr(asyncio, "create_subprocess_exec", forbidden)
    with pytest.raises(SubprocessDenied, match="expired"):
        await _run([PY, "-c", "print('never')"], policy=policy)


# --- subprocess hygiene -----------------------------------------------------


async def test_environment_is_allowlisted(monkeypatch) -> None:
    monkeypatch.setenv("KAMKATZ_LEAKY_TOKEN", "should-not-reach-child")
    result = await _run(
        [
            PY,
            "-c",
            "import os; print(os.environ.get('KAMKATZ_LEAKY_TOKEN', 'MISSING'))",
        ],
        env_allowlist=("PATH",),
    )
    assert result.stdout.strip() == "MISSING"


def test_build_environment_only_copies_allowlisted_keys() -> None:
    env = build_environment(
        ("PATH", "HOME"),
        source={"PATH": "/bin", "HOME": "/root", "SECRET": "x"},
        overrides={"LANG": "C"},
    )
    assert env == {"PATH": "/bin", "HOME": "/root", "LANG": "C"}


async def test_shell_keyword_is_not_supported() -> None:
    with pytest.raises(TypeError):
        await _run([PY, "-c", "print(1)"], shell=True)  # type: ignore[call-arg]


async def test_output_is_capped_and_truncated() -> None:
    result = await _run(
        [PY, "-c", "print('A' * 100000)"], max_output_bytes=128
    )
    assert len(result.stdout) <= 128
    assert result.truncated is True


async def test_timeout_kills_the_process() -> None:
    result = await _run(
        [PY, "-c", "import time; time.sleep(30)"], timeout=0.3
    )
    assert result.timed_out is True
    assert result.returncode is not None
    assert result.duration < 10.0


async def test_secrets_are_redacted_from_argv_and_output() -> None:
    secret = "S3CRET-canary-9f8e7d"
    result = await _run(
        [PY, "-c", f"print({secret!r})", "--token", secret],
        secrets=[secret],
    )
    assert secret not in result.stdout
    assert secret not in " ".join(result.argv)
    assert "[REDACTED]" in result.stdout


# --- cancellation -----------------------------------------------------------


async def test_cancellation_kills_the_process_group(tmp_path: Path) -> None:
    """A cancelled run kills the whole group, including grandchildren."""
    marker = tmp_path / "child-survived.txt"
    child_code = (
        "import time, pathlib; "
        f"time.sleep(1.0); pathlib.Path({str(marker)!r}).write_text('alive')"
    )
    parent_code = (
        "import subprocess, sys, time; "
        f"subprocess.Popen([sys.executable, '-c', {child_code!r}]); "
        "time.sleep(30)"
    )

    task = asyncio.create_task(_run([PY, "-c", parent_code], timeout=30.0))
    await asyncio.sleep(0.4)  # let the parent start the grandchild
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task

    await asyncio.sleep(1.2)  # longer than the grandchild's own delay
    assert not marker.exists(), "the grandchild survived: process group was not killed"
