"""Unit tests for sandbox policy validation and command construction.

The command is only ever *built*, never executed: these tests inspect the
argument list, not its effects.
"""

from __future__ import annotations

from kamkatz.poc.metadata import FileMetadata, PoCArtifact
from kamkatz.poc.sandbox_policy import (
    SANDBOX_IMAGE,
    SandboxPolicy,
    SandboxPolicyError,
    build_command,
    destination_allowed,
    parse_destination,
    policy_permits_artifact,
    validate_policy,
)


def _artifact(destinations: list[str] | None = None) -> PoCArtifact:
    artifact = PoCArtifact(artifact_id="demo-poc")
    artifact.file = FileMetadata(path="pocs/demo.py", size_bytes=10, file_type="py")
    artifact.execution.language = "python"
    artifact.execution.destinations = destinations or []
    artifact.execution.requires_network = bool(destinations)
    return artifact


def test_default_policy_is_valid() -> None:
    assert validate_policy(SandboxPolicy()) == []


def test_insecure_policy_is_rejected() -> None:
    policy = SandboxPolicy(
        container_runtime="qemu",
        no_host_credentials=False,
        read_only_inputs=False,
        evidence_output_dir_only=False,
        cpu_limit=0,
        memory_limit="lots",
        pid_limit=0,
        time_limit=0,
    )
    errors = validate_policy(policy)
    assert len(errors) >= 8
    assert any("container_runtime" in error for error in errors)
    assert any("host credentials" in error for error in errors)
    assert any("read_only_inputs" in error for error in errors)
    assert any("evidence" in error for error in errors)


def test_limits_are_bounded() -> None:
    assert validate_policy(SandboxPolicy(cpu_limit=99))
    assert validate_policy(SandboxPolicy(pid_limit=100_000))
    assert validate_policy(SandboxPolicy(time_limit=999_999))
    assert validate_policy(SandboxPolicy(memory_limit="512M"))  # uppercase is not a valid limit


def test_egress_requires_an_allowlist() -> None:
    errors = validate_policy(SandboxPolicy(no_internet_egress=False))
    assert any("egress" in error for error in errors)
    assert validate_policy(
        SandboxPolicy(no_internet_egress=False, allowed_destinations=["10.0.0.1"])
    ) == []


def test_wildcard_destinations_are_rejected() -> None:
    assert validate_policy(SandboxPolicy(allowed_destinations=["*"]))


def test_destination_parsing_and_matching() -> None:
    assert parse_destination("http://Example.test:8080/x") == ("example.test", 8080)
    assert parse_destination("10.0.0.1:554") == ("10.0.0.1", 554)
    assert parse_destination("10.0.0.0/24") == ("10.0.0.0/24", None)
    assert destination_allowed("10.0.0.5:80", ["10.0.0.0/24"]) is True
    assert destination_allowed("10.0.1.5:80", ["10.0.0.0/24"]) is False
    assert destination_allowed("http://camera.local:80", ["camera.local"]) is True
    assert destination_allowed("http://camera.local:81", ["camera.local:80"]) is False


def test_policy_permits_artifact_checks_destinations() -> None:
    allowed, reasons = policy_permits_artifact(SandboxPolicy(), _artifact(["10.0.0.1"]))
    assert allowed is False
    assert any("not allowlisted" in reason for reason in reasons)

    allowed, reasons = policy_permits_artifact(
        SandboxPolicy(allowed_destinations=["10.0.0.1"]), _artifact(["10.0.0.1"])
    )
    assert allowed is True
    assert reasons == []


def test_network_artifact_without_destinations_is_refused() -> None:
    artifact = _artifact()
    artifact.execution.requires_network = True
    allowed, reasons = policy_permits_artifact(SandboxPolicy(), artifact)
    assert allowed is False
    assert any("no destinations" in reason for reason in reasons)


def test_build_command_is_a_list_of_sandbox_flags() -> None:
    command = build_command(_artifact(), SandboxPolicy())
    assert isinstance(command, list)
    assert command[0] == "podman"
    assert command[1] == "run"
    for flag in ("--rm", "--read-only", "--cap-drop", "--security-opt", "--pids-limit",
                 "--memory", "--cpus"):
        assert flag in command
    assert "ALL" in command
    assert "no-new-privileges" in command
    assert command[
        command.index("--network") : command.index("--network") + 2
    ] == ["--network", "none"]
    assert SANDBOX_IMAGE in command
    assert any(entry.startswith("KAMKATZ_TIME_LIMIT=") for entry in command)
    assert any(entry.startswith("KAMKATZ_ARTIFACT_ID=demo-poc") for entry in command)


def test_build_command_uses_the_restricted_network_with_allowlist() -> None:
    command = build_command(
        _artifact(["10.0.0.1"]), SandboxPolicy(allowed_destinations=["10.0.0.1"])
    )
    index = command.index("--network")
    assert command[index + 1] == "kamkatz-sandbox"
    assert any(entry == "KAMKATZ_ALLOWED_DESTINATIONS=10.0.0.1" for entry in command)


def test_build_command_refuses_invalid_policy() -> None:
    try:
        build_command(_artifact(), SandboxPolicy(no_host_credentials=False))
    except SandboxPolicyError as exc:
        assert "host credentials" in str(exc)
    else:  # pragma: no cover - the policy is invalid, so this must not happen
        raise AssertionError("invalid policy was accepted")
