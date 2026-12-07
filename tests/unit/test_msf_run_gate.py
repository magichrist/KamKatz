"""Code-only tests for the msf run gate and the scan-path separation.

Proves three things:
* ``scan``/``discover``/``assess`` code cannot reach ``module.check`` or
  ``module.execute`` (checked structurally and at runtime);
* ``msf check`` never calls ``module.execute``;
* ``msf run`` needs an explicit module, one explicit target, scope
  authorization, ``--confirm-impact`` and an interactive second confirmation.
"""

from __future__ import annotations

import ast
import io
from pathlib import Path
from typing import Any

import pytest
import yaml
from rich.console import Console

import kamkatz
from kamkatz.cli import (
    AssetStore,
    _build_msf_parser,
    cmd_msf_check,
    cmd_msf_run,
    cmd_scan,
)
from kamkatz.core.models import ScanResult
from kamkatz.integrations.metasploit import ModuleCatalogue, ModuleMetadata
from kamkatz.integrations.metasploit.audit import MsfAuditLog
from kamkatz.integrations.metasploit.rpc import CheckCode, ExecutionResult

MODULE = "auxiliary/admin/http/hikvision_config"
MODULE_HASH = "a" * 64


class FakeRPC:
    """In-memory stand-in for :class:`MetasploitRPC` recording every call."""

    def __init__(self, check_code: CheckCode = CheckCode.SAFE) -> None:
        self.calls: list[tuple[Any, ...]] = []
        self.framework_version = "6.4.0-dev"
        self.last_check_message = "The target is safe."
        self.check_code = check_code

    def login(self) -> str:
        self.calls.append(("login",))
        return self.framework_version

    def module_info(self, module_type: str, name: str) -> dict[str, Any]:
        self.calls.append(("info", module_type, name))
        return {
            "check": True,
            "description": "Hikvision camera configuration module",
            "required_options": ["RPORT"],
        }

    def module_check(
        self, module_type: str, name: str, target: str, options: dict[str, Any]
    ) -> CheckCode:
        self.calls.append(("check", module_type, name, target, dict(options)))
        return self.check_code

    def module_execute(
        self,
        module_type: str,
        name: str,
        target: str,
        options: dict[str, Any],
        *,
        approval: Any,
        expected_module_hash: str | None = None,
    ) -> ExecutionResult:
        self.calls.append(
            ("execute", module_type, name, target, dict(options), approval, expected_module_hash)
        )
        return ExecutionResult(job_id="job-1", outcome="completed")

    def methods(self) -> list[str]:
        return [call[0] for call in self.calls]


def _console() -> Console:
    return Console(file=io.StringIO(), force_terminal=False, width=200)


def _output(console: Console) -> str:
    return console.file.getvalue()  # type: ignore[union-attr]


def _args(*argv: str) -> Any:
    return _build_msf_parser().parse_args(list(argv))


@pytest.fixture
def fake_rpc(monkeypatch: pytest.MonkeyPatch) -> FakeRPC:
    fake = FakeRPC()
    monkeypatch.setattr("kamkatz.cli._msf_rpc", lambda args: fake)
    return fake


@pytest.fixture
def inventory(tmp_path: Path) -> Path:
    directory = tmp_path / "inventory"
    AssetStore(directory).save(
        "cam-01",
        {
            "host": "192.0.2.10",
            "vendor": "Hikvision",
            "model": "DS-2CD2143G0-I",
            "firmware": "V5.6.0",
            "services": [{"port": 80, "protocol": "http"}],
        },
    )
    return directory


@pytest.fixture
def catalogue(tmp_path: Path) -> Path:
    metadata = ModuleMetadata(
        module_path=MODULE,
        module_type="auxiliary",
        name="Hikvision configuration",
        description="Hikvision camera configuration",
        references=["CVE-2021-36260"],
        ports=[80],
        check_supported=True,
        sha256=MODULE_HASH,
    )
    return ModuleCatalogue(modules=[metadata]).save(tmp_path / "catalogue.json")


def _scope_document(**overrides: Any) -> dict[str, Any]:
    data: dict[str, Any] = {
        "schema_version": 1,
        "scope_id": "msf-lab",
        "operator": "alice",
        "engagement": "Owned camera lab",
        "authorized": ["192.0.2.10"],
        "exclusions": [],
        "allowed_interfaces": ["en0"],
        "discovery_methods": ["tcp-connect"],
        "allowed_action_classes": ["safe-read-only", "intrusive-state-change"],
        "allowed_ports": [80, 443, 554],
        "allowed_protocols": ["tcp", "http"],
        "credentials": [],
        "external_services": [],
        "max_hosts": 8,
        "max_requests": 20,
        "rate_limit": 2.0,
        "concurrency": 1,
        "max_response_bytes": 262144,
        "max_duration_seconds": 120.0,
        "approvals": [
            {
                "approver": "bob",
                "decision": "approved",
                "approved_action_classes": ["intrusive-state-change"],
            }
        ],
    }
    data.update(overrides)
    return data


def _scope(tmp_path: Path, **overrides: Any) -> Path:
    path = tmp_path / "scope.yaml"
    path.write_text(yaml.safe_dump(_scope_document(**overrides)), encoding="utf-8")
    return path


def _run_argv(
    tmp_path: Path,
    inventory: Path,
    catalogue: Path,
    scope: Path,
    *extra: str,
    operator: str = "alice",
) -> list[str]:
    argv = [
        "run",
        MODULE,
        "--target",
        "cam-01",
        "--inventory-dir",
        str(inventory),
        "--catalogue",
        str(catalogue),
        "--scope",
        str(scope),
        "--operator",
        operator,
        "--audit-log",
        str(tmp_path / "audit.jsonl"),
        "--run-id",
        "run-1",
        *extra,
    ]
    return argv


# --- structural separation -------------------------------------------------


def test_check_and_run_are_distinct_commands() -> None:
    check = _args("check", MODULE, "--target", "cam-01")
    run = _args("run", MODULE, "--target", "cam-01")
    assert check.msf_command == "check"
    assert run.msf_command == "run"
    assert not hasattr(check, "confirm_impact")
    assert run.confirm_impact is False


def test_scan_path_source_cannot_reach_module_check_or_execute() -> None:
    root = Path(kamkatz.__file__).parent
    tree = ast.parse((root / "cli.py").read_text(encoding="utf-8"))

    def is_msf_entry(name: str) -> bool:
        return name.startswith(("cmd_msf", "_msf", "_add_msf"))

    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and is_msf_entry(node.name):
            continue
        for child in ast.walk(node):
            if isinstance(child, ast.Attribute):
                assert child.attr not in {"module_check", "module_execute"}
            elif isinstance(child, ast.Name):
                assert child.id not in {"module_check", "module_execute"}

    for path in (
        root / "services.py",
        root / "core" / "engine.py",
        root / "tui" / "app.py",
        root / "recon" / "pipeline.py",
    ):
        text = path.read_text(encoding="utf-8").lower()
        assert "module_check" not in text
        assert "module_execute" not in text
        assert "metasploit" not in text


def test_scan_runtime_never_touches_msf(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    calls: list[str] = []
    from kamkatz.integrations.metasploit.rpc import MetasploitRPC

    monkeypatch.setattr(MetasploitRPC, "module_execute", lambda *a, **k: calls.append("execute"))
    monkeypatch.setattr(MetasploitRPC, "module_check", lambda *a, **k: calls.append("check"))

    class FakeAssessment:
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            pass

        async def run(self, hosts: list[str]) -> ScanResult:
            return ScanResult()

    class FakeReport:
        def write_all(self, result: Any, outdir: Any, formats: Any) -> list[Any]:
            return []

    monkeypatch.setattr("kamkatz.cli.AssessmentService", FakeAssessment)
    monkeypatch.setattr("kamkatz.cli.ReportService", FakeReport)

    from kamkatz.cli import build_parser

    args = build_parser().parse_args(
        ["192.0.2.10", "--out", str(tmp_path / "out"), "--no-banner", "--quiet"]
    )
    assert cmd_scan(_console(), args) == 0
    assert calls == []


# --- msf check -------------------------------------------------------------


def test_check_command_never_calls_execute(
    fake_rpc: FakeRPC, tmp_path: Path, inventory: Path, catalogue: Path
) -> None:
    console = _console()
    args = _args(
        "check",
        MODULE,
        "--target",
        "cam-01",
        "--inventory-dir",
        str(inventory),
        "--catalogue",
        str(catalogue),
        "--audit-log",
        str(tmp_path / "audit.jsonl"),
        "--run-id",
        "run-1",
        "--operator",
        "alice",
    )
    assert cmd_msf_check(console, args) == 0
    assert "execute" not in fake_rpc.methods()
    assert "check" in fake_rpc.methods()
    records = MsfAuditLog(tmp_path / "audit.jsonl").entries(run_id="run-1")
    assert len(records) == 1
    assert records[0].action == "check"
    assert records[0].check_code == "safe"
    assert records[0].module_hash == MODULE_HASH


def test_check_returns_vulnerable_exit_code(
    fake_rpc: FakeRPC, tmp_path: Path, inventory: Path
) -> None:
    fake_rpc.check_code = CheckCode.VULNERABLE
    console = _console()
    args = _args(
        "check",
        MODULE,
        "--target",
        "cam-01",
        "--inventory-dir",
        str(inventory),
        "--audit-log",
        str(tmp_path / "audit.jsonl"),
    )
    assert cmd_msf_check(console, args) == 1


# --- msf run gate ----------------------------------------------------------


def test_run_requires_confirm_impact(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, inventory: Path, catalogue: Path
) -> None:
    def boom(args: Any) -> Any:
        raise AssertionError("RPC must not be built before the approval gate")

    monkeypatch.setattr("kamkatz.cli._msf_rpc", boom)
    console = _console()
    args = _args(*_run_argv(tmp_path, inventory, catalogue, _scope(tmp_path)))
    assert cmd_msf_run(console, args) == 2
    assert "confirm-impact" in _output(console)


def test_run_requires_scope(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, inventory: Path, catalogue: Path
) -> None:
    monkeypatch.setattr(
        "kamkatz.cli._msf_rpc",
        lambda args: pytest.fail("RPC must not be built without a scope"),
    )
    console = _console()
    argv = _run_argv(tmp_path, inventory, catalogue, _scope(tmp_path), "--confirm-impact")
    index = argv.index("--scope")
    del argv[index : index + 2]
    assert cmd_msf_run(console, _args(*argv)) == 2
    assert "scope is required" in _output(console)


def test_run_requires_operator(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, inventory: Path, catalogue: Path
) -> None:
    monkeypatch.setattr(
        "kamkatz.cli._msf_rpc",
        lambda args: pytest.fail("RPC must not be built without an operator"),
    )
    console = _console()
    argv = _run_argv(
        tmp_path, inventory, catalogue, _scope(tmp_path), "--confirm-impact", operator=""
    )
    assert cmd_msf_run(console, _args(*argv)) == 2
    assert "operator" in _output(console)


def test_run_requires_interactive_second_confirmation(
    monkeypatch: pytest.MonkeyPatch,
    fake_rpc: FakeRPC,
    tmp_path: Path,
    inventory: Path,
    catalogue: Path,
) -> None:
    monkeypatch.setattr("builtins.input", lambda prompt="": "yes")
    console = _console()
    argv = _run_argv(tmp_path, inventory, catalogue, _scope(tmp_path), "--confirm-impact")
    assert cmd_msf_run(console, _args(*argv)) == 2
    assert "execute" not in fake_rpc.methods()
    assert "aborted" in _output(console)


def test_run_executes_only_after_full_approval(
    monkeypatch: pytest.MonkeyPatch,
    fake_rpc: FakeRPC,
    tmp_path: Path,
    inventory: Path,
    catalogue: Path,
) -> None:
    monkeypatch.setattr("builtins.input", lambda prompt="": "RUN")
    console = _console()
    argv = _run_argv(tmp_path, inventory, catalogue, _scope(tmp_path), "--confirm-impact")
    assert cmd_msf_run(console, _args(*argv)) == 0

    execute_calls = [call for call in fake_rpc.calls if call[0] == "execute"]
    assert len(execute_calls) == 1
    _, module_type, name, target, options, approval, expected_hash = execute_calls[0]
    assert (module_type, name) == ("auxiliary", MODULE)
    assert target == "192.0.2.10"
    assert options == {"RHOST": "192.0.2.10"}
    assert approval.module_path == MODULE
    assert approval.module_hash == MODULE_HASH
    assert approval.target == "192.0.2.10"
    assert approval.operator == "alice"
    assert approval.impact_preview_ack is True
    assert approval.second_confirmation is True
    assert expected_hash == MODULE_HASH

    records = MsfAuditLog(tmp_path / "audit.jsonl").entries(run_id="run-1")
    assert len(records) == 1
    assert records[0].action == "run"
    assert records[0].module_hash == MODULE_HASH
    assert records[0].approval is not None
    assert records[0].approval["second_confirmation"] is True


def test_run_dry_run_never_executes(
    monkeypatch: pytest.MonkeyPatch,
    fake_rpc: FakeRPC,
    tmp_path: Path,
    inventory: Path,
    catalogue: Path,
) -> None:
    monkeypatch.setattr(
        "builtins.input", lambda prompt="": pytest.fail("dry run must not prompt")
    )
    console = _console()
    argv = _run_argv(
        tmp_path, inventory, catalogue, _scope(tmp_path), "--confirm-impact", "--dry-run"
    )
    assert cmd_msf_run(console, _args(*argv)) == 0
    assert "execute" not in fake_rpc.methods()
    assert "impact preview" in _output(console)


def test_run_rejects_wildcard_target(
    fake_rpc: FakeRPC, tmp_path: Path, inventory: Path, catalogue: Path
) -> None:
    AssetStore(inventory).save("cam-range", {"host": "192.0.2.0/24"})
    console = _console()
    argv = _run_argv(tmp_path, inventory, catalogue, _scope(tmp_path), "--confirm-impact")
    argv[argv.index("cam-01")] = "cam-range"
    assert cmd_msf_run(console, _args(*argv)) == 2
    assert "execute" not in fake_rpc.methods()


def test_run_requires_exact_module_hash(
    fake_rpc: FakeRPC, tmp_path: Path, inventory: Path
) -> None:
    empty = ModuleCatalogue(modules=[]).save(tmp_path / "empty.json")
    console = _console()
    argv = _run_argv(tmp_path, inventory, empty, _scope(tmp_path), "--confirm-impact")
    assert cmd_msf_run(console, _args(*argv)) == 2
    assert "execute" not in fake_rpc.methods()


def test_run_rejects_exploit_module(
    fake_rpc: FakeRPC, tmp_path: Path, inventory: Path, catalogue: Path
) -> None:
    console = _console()
    argv = _run_argv(tmp_path, inventory, catalogue, _scope(tmp_path), "--confirm-impact")
    argv[1] = "exploit/linux/http/hikvision_rce"
    assert cmd_msf_run(console, _args(*argv)) == 2
    assert "execute" not in fake_rpc.methods()
    assert "payload and session handling" in _output(console)


def test_run_rejects_scope_without_intrusive_approval(
    fake_rpc: FakeRPC, tmp_path: Path, inventory: Path, catalogue: Path
) -> None:
    scope = _scope(
        tmp_path,
        approvals=[
            {
                "approver": "bob",
                "decision": "approved",
                "approved_action_classes": ["safe-read-only"],
            }
        ],
    )
    console = _console()
    argv = _run_argv(tmp_path, inventory, catalogue, scope, "--confirm-impact")
    assert cmd_msf_run(console, _args(*argv)) == 2
    assert "execute" not in fake_rpc.methods()
    assert "scope denied" in _output(console)
