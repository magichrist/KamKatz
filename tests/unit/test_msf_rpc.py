"""Code-only tests for the governed Metasploit RPC client.

A fake transport stands in for the RPC server: no socket is opened and no
Metasploit installation is required.
"""

from __future__ import annotations

import os
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest

from kamkatz.integrations.metasploit.rpc import (
    CheckCode,
    ExecutionApproval,
    ExecutionNotApproved,
    InsecureSecretFileError,
    MetasploitRPC,
    OptionNotAllowed,
    RPCConfigurationError,
    RPCResponseError,
    TargetNotAllowed,
    UnsafeRPCEndpoint,
    token_from_secret_file,
    validate_single_target,
)

TOKEN = "canary-MSF-TOKEN-123456"
MODULE = "auxiliary/scanner/http/hikvision_probe"


class FakeTransport:
    """Records JSON-RPC envelopes and returns scripted results."""

    def __init__(self, responses: dict[str, Any] | None = None) -> None:
        self.responses = dict(responses or {})
        self.calls: list[dict[str, Any]] = []
        self.token: str | None = None

    def set_token(self, token: str) -> None:
        self.token = token

    def post(self, payload: dict[str, Any]) -> dict[str, Any]:
        self.calls.append(payload)
        method = payload["method"]
        if method not in self.responses:
            raise AssertionError(f"unexpected RPC method {method}")
        handler = self.responses[method]
        result = handler(payload["params"]) if callable(handler) else handler
        if isinstance(result, dict) and "jsonrpc" in result:
            return result
        return {"jsonrpc": "2.0", "id": payload["id"], "result": result}

    def methods(self) -> list[str]:
        return [call["method"] for call in self.calls]


@pytest.fixture
def secret_file(tmp_path: Path) -> Path:
    path = tmp_path / "msf-token"
    path.write_text(TOKEN + "\n", encoding="utf-8")
    path.chmod(0o600)
    return path


def _rpc(transport: FakeTransport, secret_file: Path, **kwargs: Any) -> MetasploitRPC:
    return MetasploitRPC(
        secret_file=secret_file,
        transport=transport,
        poll_interval=0,
        poll_attempts=3,
        **kwargs,
    )


def _version(version: str = "6.4.0-dev", api: str = "1.0") -> dict[str, Any]:
    return {"version": version, "ruby": "3.2.0", "api": api}


def _approval(**overrides: Any) -> ExecutionApproval:
    values: dict[str, Any] = {
        "module_path": MODULE,
        "module_hash": "a" * 64,
        "target": "192.0.2.10",
        "operator": "alice",
        "approved_at": datetime.now(timezone.utc),
        "impact_preview_ack": True,
        "second_confirmation": True,
    }
    values.update(overrides)
    return ExecutionApproval(**values)


# --- authentication and version -------------------------------------------


def test_login_sets_token_and_reads_version(secret_file: Path) -> None:
    transport = FakeTransport({"core.version": _version()})
    rpc = _rpc(transport, secret_file)
    assert rpc.login() == "6.4.0-dev"
    assert transport.token == TOKEN
    assert transport.methods() == ["core.version"]
    assert rpc.framework_version == "6.4.0-dev"
    assert rpc.compatibility is not None and rpc.compatibility.compatible


def test_token_from_secret_file_rejects_loose_permissions(tmp_path: Path) -> None:
    if os.name != "posix":
        pytest.skip("permission bits are only enforced on POSIX")
    path = tmp_path / "token"
    path.write_text(TOKEN, encoding="utf-8")
    path.chmod(0o644)
    with pytest.raises(InsecureSecretFileError):
        token_from_secret_file(path)


def test_token_from_secret_file_rejects_missing_and_empty(tmp_path: Path) -> None:
    with pytest.raises(RPCConfigurationError):
        token_from_secret_file(tmp_path / "missing")
    empty = tmp_path / "empty"
    empty.write_text("   \n", encoding="utf-8")
    empty.chmod(0o600)
    with pytest.raises(RPCConfigurationError):
        token_from_secret_file(empty)


def test_login_without_token_source_is_refused() -> None:
    transport = FakeTransport({"core.version": _version()})
    rpc = MetasploitRPC(transport=transport)
    with pytest.raises(RPCConfigurationError):
        rpc.login()


def test_remote_endpoint_requires_tls_and_explicit_opt_in() -> None:
    transport = FakeTransport()
    with pytest.raises(UnsafeRPCEndpoint):
        MetasploitRPC(host="203.0.113.5", port=55553, transport=transport)
    with pytest.raises(UnsafeRPCEndpoint):
        MetasploitRPC(
            host="203.0.113.5", port=55553, allow_remote=True, transport=transport
        )
    client = MetasploitRPC(
        host="203.0.113.5", port=55553, allow_remote=True, tls=True, transport=transport
    )
    assert client.host == "203.0.113.5"


def test_incompatible_framework_version_is_refused(secret_file: Path) -> None:
    transport = FakeTransport({"core.version": _version("5.11.0")})
    rpc = _rpc(transport, secret_file)
    report = rpc.compatibility_report()
    assert report.compatible is False
    with pytest.raises(RPCConfigurationError):
        rpc.login()


def test_health_reports_availability(secret_file: Path) -> None:
    transport = FakeTransport({"core.version": _version()})
    rpc = _rpc(transport, secret_file)
    assert rpc.health() is True
    assert "6.4.0" in rpc.health_reason


# --- module operations ----------------------------------------------------


def test_module_info_passes_type_and_path(secret_file: Path) -> None:
    transport = FakeTransport(
        {
            "core.version": _version(),
            "module.info": {"name": "probe", "check": True},
        }
    )
    rpc = _rpc(transport, secret_file)
    info = rpc.module_info("auxiliary", MODULE)
    assert info["check"] is True
    call = transport.calls[-1]
    assert call["method"] == "module.info"
    assert call["params"] == ["auxiliary", MODULE]


def test_module_info_rejects_payload_modules(secret_file: Path) -> None:
    transport = FakeTransport({"core.version": _version()})
    rpc = _rpc(transport, secret_file)
    with pytest.raises(RPCConfigurationError):
        rpc.module_info("payload", "payload/windows/x64/meterpreter")
    assert transport.calls == []


def test_module_check_returns_check_code(secret_file: Path) -> None:
    transport = FakeTransport(
        {
            "core.version": _version(),
            "module.check": {"uuid": "job-1", "job_id": 0},
            "module.results": {
                "status": "completed",
                "result": {"code": "vulnerable", "message": "The target is vulnerable."},
            },
        }
    )
    rpc = _rpc(transport, secret_file)
    rpc.login()
    code = rpc.module_check("auxiliary", MODULE, "192.0.2.10")
    assert code is CheckCode.VULNERABLE
    assert rpc.last_check_message == "The target is vulnerable."
    check_call = next(call for call in transport.calls if call["method"] == "module.check")
    assert check_call["params"] == ["auxiliary", MODULE, {"RHOST": "192.0.2.10"}]
    assert "module.execute" not in transport.methods()


def test_module_check_maps_unknown_codes_to_unknown(secret_file: Path) -> None:
    transport = FakeTransport(
        {
            "core.version": _version(),
            "module.check": {"code": "something-new", "message": "?"},
        }
    )
    rpc = _rpc(transport, secret_file)
    rpc.login()
    assert rpc.module_check("auxiliary", MODULE, "192.0.2.10") is CheckCode.UNKNOWN


def test_module_check_rejects_wildcard_target(secret_file: Path) -> None:
    transport = FakeTransport({"core.version": _version()})
    rpc = _rpc(transport, secret_file)
    rpc.login()
    before = len(transport.calls)
    with pytest.raises(TargetNotAllowed):
        rpc.module_check("auxiliary", MODULE, "192.0.2.0/24")
    assert len(transport.calls) == before


def test_module_check_rejects_payload_options(secret_file: Path) -> None:
    transport = FakeTransport({"core.version": _version()})
    rpc = _rpc(transport, secret_file)
    rpc.login()
    with pytest.raises(OptionNotAllowed):
        rpc.module_check(
            "auxiliary", MODULE, "192.0.2.10", {"PAYLOAD": "cmd/unix/generic"}
        )


def test_rpc_error_response_raises(secret_file: Path) -> None:
    transport = FakeTransport(
        {
            "core.version": _version(),
            "module.info": {
                "jsonrpc": "2.0",
                "error": {"code": -32601, "message": "Method not found"},
                "id": 2,
            },
        }
    )
    rpc = _rpc(transport, secret_file)
    rpc.login()
    with pytest.raises(RPCResponseError):
        rpc.module_info("auxiliary", MODULE)


# --- execution gate -------------------------------------------------------


def test_module_execute_denied_without_approval(secret_file: Path) -> None:
    transport = FakeTransport({"core.version": _version()})
    rpc = _rpc(transport, secret_file)
    rpc.login()
    with pytest.raises(ExecutionNotApproved):
        rpc.module_execute("auxiliary", MODULE, "192.0.2.10", approval=None)
    assert "module.execute" not in transport.methods()


@pytest.mark.parametrize(
    "overrides",
    [
        {"impact_preview_ack": False},
        {"second_confirmation": False},
        {"operator": ""},
        {"module_hash": ""},
        {"target": "192.0.2.99"},
        {"module_path": "auxiliary/scanner/http/other"},
        {"approved_at": datetime.now(timezone.utc) - timedelta(hours=2)},
    ],
)
def test_module_execute_denied_with_incomplete_or_stale_approval(
    secret_file: Path, overrides: dict[str, Any]
) -> None:
    transport = FakeTransport({"core.version": _version()})
    rpc = _rpc(transport, secret_file)
    rpc.login()
    with pytest.raises(ExecutionNotApproved):
        rpc.module_execute(
            "auxiliary", MODULE, "192.0.2.10", approval=_approval(**overrides)
        )
    assert "module.execute" not in transport.methods()


def test_module_execute_rejects_hash_mismatch(secret_file: Path) -> None:
    transport = FakeTransport({"core.version": _version()})
    rpc = _rpc(transport, secret_file)
    rpc.login()
    with pytest.raises(ExecutionNotApproved):
        rpc.module_execute(
            "auxiliary",
            MODULE,
            "192.0.2.10",
            approval=_approval(),
            expected_module_hash="b" * 64,
        )
    assert "module.execute" not in transport.methods()


def test_module_execute_runs_with_complete_approval(secret_file: Path) -> None:
    transport = FakeTransport(
        {
            "core.version": _version(),
            "module.execute": {"uuid": "job-9"},
            "module.results": {
                "status": "completed",
                "result": {"status": "completed", "job_id": "job-9"},
            },
        }
    )
    rpc = _rpc(transport, secret_file)
    rpc.login()
    result = rpc.module_execute(
        "auxiliary",
        MODULE,
        "192.0.2.10",
        approval=_approval(),
        expected_module_hash="a" * 64,
    )
    assert result.outcome == "completed"
    execute_call = next(call for call in transport.calls if call["method"] == "module.execute")
    assert execute_call["params"] == ["auxiliary", MODULE, {"RHOST": "192.0.2.10"}]


def test_module_execute_refuses_exploit_modules(secret_file: Path) -> None:
    exploit = "exploit/linux/http/hikvision_rce"
    transport = FakeTransport({"core.version": _version()})
    rpc = _rpc(transport, secret_file)
    rpc.login()
    with pytest.raises(ExecutionNotApproved):
        rpc.module_execute(
            "exploit",
            exploit,
            "192.0.2.10",
            approval=_approval(module_path=exploit),
        )
    assert "module.execute" not in transport.methods()


def test_module_execute_rejects_wildcard_target(secret_file: Path) -> None:
    transport = FakeTransport({"core.version": _version()})
    rpc = _rpc(transport, secret_file)
    rpc.login()
    with pytest.raises(TargetNotAllowed):
        rpc.module_execute(
            "auxiliary",
            MODULE,
            "192.0.2.0/24",
            approval=_approval(target="192.0.2.0/24"),
        )
    assert "module.execute" not in transport.methods()


# --- secret hygiene -------------------------------------------------------


def test_token_never_appears_in_logs_repr_or_messages(secret_file: Path) -> None:
    transport = FakeTransport(
        {
            "core.version": _version(),
            "module.check": {"uuid": "job-1"},
            "module.results": {
                "status": "completed",
                "result": {"code": "safe", "message": f"server echoed {TOKEN}"},
            },
        }
    )
    rpc = _rpc(transport, secret_file)
    rpc.login()
    rpc.module_check("auxiliary", MODULE, "192.0.2.10")
    logs = "\n".join(rpc.request_log())
    assert TOKEN not in logs
    assert TOKEN not in repr(rpc)
    assert TOKEN not in rpc.last_check_message
    assert str(secret_file) not in repr(rpc)


def test_validate_single_target_accepts_hosts_and_rejects_lists() -> None:
    assert validate_single_target("192.0.2.10") == "192.0.2.10"
    assert validate_single_target("camera-01.lab:554") == "camera-01.lab:554"
    for bad in ("", "all", "*", "192.0.2.0/24", "192.0.2.1-50", "192.0.2.1,192.0.2.2", "a b"):
        with pytest.raises(TargetNotAllowed):
            validate_single_target(bad)


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("safe", CheckCode.SAFE),
        ("detected", CheckCode.DETECTED),
        ("vulnerable", CheckCode.VULNERABLE),
        ("appears", CheckCode.APPEARS_VULNERABLE),
        ("unknown", CheckCode.UNKNOWN),
        ("unsafe", CheckCode.UNSAFE),
        ("error", CheckCode.ERROR),
        ("unsupported", CheckCode.NOT_SUPPORTED),
        ("brand-new", CheckCode.UNKNOWN),
    ],
)
def test_check_code_mapping(raw: str, expected: CheckCode) -> None:
    assert CheckCode.from_msf(raw) is expected
