"""Tests for the explicitly requested, isolated emulation boundary (plan 06 §8)."""

from __future__ import annotations

import hashlib

import pytest

from kamkatz.firmware.emulation_sandbox import (
    EmulationExecution,
    EmulationLimitError,
    EmulationLimits,
    EmulationRequest,
    parse_emulation_log,
    plan_emulation,
    run_emulation,
    sandbox_environment,
)

FIRMWARE_BYTES = b"fake firmware image"


def _firmware(tmp_path):
    path = tmp_path / "firmware.bin"
    path.write_bytes(FIRMWARE_BYTES)
    return path


def _request(tmp_path, **overrides) -> EmulationRequest:
    values = {
        "firmware_path": str(_firmware(tmp_path)),
        "architecture": "mips",
        "output_dir": str(tmp_path / "out"),
    }
    values.update(overrides)
    return EmulationRequest(**values)


def _fake_qemu(name: str) -> str:
    return f"/opt/fake/{name}"


# ------------------------------------------------------------------- default
def test_emulation_is_disabled_by_default_and_never_probes_qemu(tmp_path) -> None:
    def forbidden_lookup(name: str) -> str:  # pragma: no cover - must not run
        raise AssertionError("QEMU must not be looked up for a disabled request")

    result = run_emulation(_request(tmp_path), qemu_lookup=forbidden_lookup)
    assert result.requested is False
    assert result.enabled is False
    assert result.ran is False
    assert result.success is None
    assert result.plan.qemu_available is False
    assert "disabled by default" in result.failure_reason


def test_explicit_request_without_qemu_reports_absence_gracefully(tmp_path) -> None:
    result = run_emulation(_request(tmp_path, enabled=True), qemu_lookup=lambda name: None)
    assert result.requested is True
    assert result.enabled is True
    assert result.ran is False
    assert result.success is None
    assert result.boot_success is None
    assert "not installed" in result.failure_reason
    assert "nothing was emulated" in result.failure_reason


# ------------------------------------------------------------------ boundary
def test_boundary_has_no_host_secret_mounts_and_no_default_network(tmp_path) -> None:
    plan = plan_emulation(_request(tmp_path, enabled=True), qemu_lookup=_fake_qemu)
    assert plan.host_secret_mounts == ()
    assert plan.network_mode == "none"
    assert "-nic" in plan.arguments
    assert plan.arguments[plan.arguments.index("-nic") + 1] == "none"
    assert plan.environment_keys == ("HOME", "LANG", "PATH", "TMPDIR")
    env = sandbox_environment(plan.writable_mounts[0])
    assert set(env) == {"HOME", "LANG", "PATH", "TMPDIR"}
    assert "AWS_SECRET_ACCESS_KEY" not in env
    assert env["HOME"].startswith(plan.writable_mounts[0])
    # The firmware is read-only input; only the output directory is writable.
    assert plan.read_only_mounts == (str(_firmware(tmp_path).resolve()),)
    assert plan.writable_mounts == (str(tmp_path / "out"),)


def test_isolated_network_is_explicit_and_socket_only(tmp_path) -> None:
    plan = plan_emulation(
        _request(tmp_path, enabled=True, isolated_network=True, network_name="lab-net"),
        qemu_lookup=_fake_qemu,
    )
    joined = " ".join(plan.arguments)
    assert plan.network_mode == "isolated"
    assert plan.isolated_network == "lab-net"
    assert "socket,id=net0" in joined
    assert "-nic none" not in joined
    assert "-netdev user" not in joined
    assert "hostfwd" not in joined


def test_snapshot_and_revert_are_enabled_by_default(tmp_path) -> None:
    plan = plan_emulation(_request(tmp_path, enabled=True), qemu_lookup=_fake_qemu)
    assert plan.snapshot is True
    assert "-snapshot" in plan.arguments
    no_snapshot = plan_emulation(
        _request(tmp_path, enabled=True, snapshot=False), qemu_lookup=_fake_qemu
    )
    assert "-snapshot" not in no_snapshot.arguments


def test_resource_limits_are_in_the_plan_and_passed_to_the_runner(tmp_path) -> None:
    limits = EmulationLimits(
        cpus=2, memory_mb=512, disk_mb=1024, max_processes=64, timeout_seconds=30
    )
    captured = {}

    def runner(cmd, *, timeout, log_path, limits, env):
        captured.update(cmd=cmd, timeout=timeout, limits=limits, env=env, log_path=log_path)
        log_path.write_text("Linux version 5.10.1\nstarting telnetd\n", encoding="utf-8")
        return EmulationExecution(returncode=0)

    result = run_emulation(
        _request(tmp_path, enabled=True, limits=limits),
        qemu_lookup=_fake_qemu,
        runner=runner,
    )
    assert result.success is True
    assert captured["timeout"] == 30
    assert captured["limits"] is limits
    assert captured["cmd"][captured["cmd"].index("-m") + 1] == "512M"
    assert captured["cmd"][captured["cmd"].index("-smp") + 1] == "2"
    plan = plan_emulation(_request(tmp_path, enabled=True, limits=limits), qemu_lookup=_fake_qemu)
    assert plan.limits == limits


def test_invalid_limits_are_rejected() -> None:
    with pytest.raises(EmulationLimitError):
        EmulationLimits(memory_mb=0)
    with pytest.raises(EmulationLimitError):
        EmulationLimits(cpus=999)


def test_extra_arguments_cannot_break_the_boundary(tmp_path) -> None:
    with pytest.raises(ValueError, match="boundary"):
        plan_emulation(
            _request(tmp_path, enabled=True, extra_args=("-netdev", "user,id=n0")),
            qemu_lookup=_fake_qemu,
        )


# -------------------------------------------------------------- observations
def test_log_parsing_records_services_errors_and_unsupported_hardware() -> None:
    observations = parse_emulation_log(
        "Linux version 5.10.1\n"
        "[ ok ] starting telnetd\n"
        "starting httpd\n"
        "error: unsupported wifi chip\n"
        "no such device: sensor0\n"
    )
    assert observations.boot_success is True
    assert observations.services == ("telnetd", "httpd")
    assert any("unsupported" in item for item in observations.unsupported_hardware)
    assert any("sensor0" in item for item in observations.missing_peripherals)
    assert observations.errors


def test_partial_emulation_is_clearly_labelled(tmp_path) -> None:
    def runner(cmd, *, timeout, log_path, limits, env):
        log_path.write_text(
            "Linux version 5.10.1\n"
            "[ ok ] starting telnetd\n"
            "error: unsupported sensor bus\n"
            "no such device: ptz-motor\n",
            encoding="utf-8",
        )
        return EmulationExecution(returncode=0)

    result = run_emulation(_request(tmp_path, enabled=True), qemu_lookup=_fake_qemu, runner=runner)
    assert result.boot_success is True
    assert result.success is True
    assert result.partial is True
    assert result.services_observed == ("telnetd",)
    assert result.errors
    assert result.unsupported_hardware
    assert result.missing_peripherals
    assert any("partial emulation" in item for item in result.limitations)
    assert any("missing peripherals" in item for item in result.limitations)


def test_no_boot_marker_never_claims_success(tmp_path) -> None:
    def runner(cmd, *, timeout, log_path, limits, env):
        log_path.write_text("qemu: could not load kernel\n", encoding="utf-8")
        return EmulationExecution(returncode=1)

    result = run_emulation(_request(tmp_path, enabled=True), qemu_lookup=_fake_qemu, runner=runner)
    assert result.boot_success is False
    assert result.success is False
    assert "not claimed" in result.failure_reason
    assert result.partial is False


def test_timeout_is_reported_and_labelled() -> None:
    def runner(cmd, *, timeout, log_path, limits, env):
        log_path.write_text("Linux version 5.10.1\n", encoding="utf-8")
        return EmulationExecution(timed_out=True)

    import tempfile

    with tempfile.TemporaryDirectory() as directory:
        from pathlib import Path

        base = Path(directory)
        (base / "firmware.bin").write_bytes(FIRMWARE_BYTES)
        request = EmulationRequest(
            firmware_path=str(base / "firmware.bin"),
            architecture="mips",
            enabled=True,
            output_dir=str(base / "out"),
        )
        result = run_emulation(request, qemu_lookup=_fake_qemu, runner=runner)
    assert result.success is False
    assert result.partial is True
    assert "timed out" in result.failure_reason


def test_emulation_links_to_the_original_hash_and_leaves_firmware_alone(tmp_path) -> None:
    firmware = _firmware(tmp_path)
    before = firmware.read_bytes()
    plan = plan_emulation(_request(tmp_path, enabled=True), qemu_lookup=_fake_qemu)
    assert plan.firmware_sha256 == hashlib.sha256(before).hexdigest()
    run_emulation(
        _request(tmp_path, enabled=True),
        qemu_lookup=_fake_qemu,
        runner=lambda cmd, **kwargs: EmulationExecution(returncode=0),
    )
    assert firmware.read_bytes() == before
