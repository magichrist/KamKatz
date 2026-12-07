"""Sandbox policy scaffolding for a future, explicitly approved PoC executor.

Nothing in this module runs an artifact. It defines the constraints an executor
would have to satisfy, validates that a policy is actually restrictive, and
renders the container invocation as a list of arguments so an operator can read
it before anything is ever run.

Execution is disabled: :func:`kamkatz.poc.trust.eligible_for_execution`
returns ``False`` for every artifact that has not been reviewed, lab-tested and
paired with a valid policy, and no code path in KAMKATZ invokes the command.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

from .metadata import PoCArtifact, TrustStatus

#: container image a future sandbox executor would use
SANDBOX_IMAGE = "kamkatz/poc-sandbox:latest"

#: name of the externally administered network that enforces the destination allowlist
RESTRICTED_NETWORK = "kamkatz-sandbox"

#: container runtimes this policy understands
CONTAINER_RUNTIMES: tuple[str, ...] = ("podman", "docker")

#: hard ceilings so a "limit" stays a limit
MAX_CPU_LIMIT = 4.0
MAX_PID_LIMIT = 1024
MAX_TIME_LIMIT = 3600

_MEMORY_RE = re.compile(r"^[1-9]\d*[mg]$")
_SLUG_RE = re.compile(r"[^a-zA-Z0-9_.-]+")


class SandboxPolicyError(ValueError):
    """Raised when a sandbox policy is unsafe or malformed."""


@dataclass(slots=True)
class SandboxPolicy:
    """Everything an executor must enforce before running an external artifact.

    Defaults are the restrictive ones: Podman, no host credentials, read-only
    inputs, small limits, no unrestricted egress, evidence output only.
    """

    container_runtime: str = "podman"
    no_host_credentials: bool = True
    read_only_inputs: bool = True
    cpu_limit: float = 1.0
    memory_limit: str = "512m"
    pid_limit: int = 128
    time_limit: int = 60
    allowed_destinations: list[str] = field(default_factory=list)
    no_internet_egress: bool = True
    evidence_output_dir_only: bool = True

    def to_dict(self) -> dict[str, Any]:
        return {
            "container_runtime": self.container_runtime,
            "no_host_credentials": self.no_host_credentials,
            "read_only_inputs": self.read_only_inputs,
            "cpu_limit": self.cpu_limit,
            "memory_limit": self.memory_limit,
            "pid_limit": self.pid_limit,
            "time_limit": self.time_limit,
            "allowed_destinations": list(self.allowed_destinations),
            "no_internet_egress": self.no_internet_egress,
            "evidence_output_dir_only": self.evidence_output_dir_only,
        }


# ----------------------------------------------------------------- validation
def validate_policy(policy: SandboxPolicy) -> list[str]:
    """Return every problem with a policy; an empty list means it is acceptable."""
    errors: list[str] = []
    if policy.container_runtime not in CONTAINER_RUNTIMES:
        errors.append(f"container_runtime must be one of: {', '.join(CONTAINER_RUNTIMES)}")
    if not policy.no_host_credentials:
        errors.append("no_host_credentials must be true: host credentials are never mounted")
    if not policy.read_only_inputs:
        errors.append("read_only_inputs must be true: inputs are mounted read-only")
    if not policy.evidence_output_dir_only:
        errors.append("evidence_output_dir_only must be true: only the evidence directory is writable")

    cpu = policy.cpu_limit
    if isinstance(cpu, bool) or not isinstance(cpu, (int, float)) or not 0 < cpu <= MAX_CPU_LIMIT:
        errors.append(f"cpu_limit must be a number in (0, {MAX_CPU_LIMIT:g}]")
    if not isinstance(policy.memory_limit, str) or not _MEMORY_RE.match(policy.memory_limit):
        errors.append("memory_limit must look like 512m or 1g")
    if (
        isinstance(policy.pid_limit, bool)
        or not isinstance(policy.pid_limit, int)
        or not 1 <= policy.pid_limit <= MAX_PID_LIMIT
    ):
        errors.append(f"pid_limit must be an integer in [1, {MAX_PID_LIMIT}]")
    if (
        isinstance(policy.time_limit, bool)
        or not isinstance(policy.time_limit, int)
        or not 1 <= policy.time_limit <= MAX_TIME_LIMIT
    ):
        errors.append(f"time_limit must be an integer in [1, {MAX_TIME_LIMIT}] seconds")

    for entry in policy.allowed_destinations:
        try:
            parse_destination(entry)
        except ValueError as exc:
            errors.append(f"allowed_destinations entry {entry!r}: {exc}")
    if not policy.no_internet_egress and not policy.allowed_destinations:
        errors.append("internet egress requires an explicit allowed_destinations allowlist")
    return errors


# ----------------------------------------------------------------- destinations
def parse_destination(value: str) -> tuple[str, int | None]:
    """Normalize ``host``, ``host:port``, ``CIDR`` or a URL into ``(host, port)``."""
    text = str(value).strip()
    if not text:
        raise ValueError("empty destination")
    if text == "*":
        raise ValueError("wildcard destinations defeat the allowlist")
    if "://" in text:
        parts = urlsplit(text)
        host = parts.hostname or ""
        port = parts.port or (443 if parts.scheme == "https" else 80 if parts.scheme == "http" else None)
    elif "/" in text:
        try:
            network = ipaddress.ip_network(text, strict=False)
        except ValueError as exc:
            raise ValueError(f"not a CIDR network: {text}") from exc
        return str(network), None
    else:
        host, separator, tail = text.rpartition(":")
        if separator and tail.isdigit():
            port = int(tail)
        else:
            host, port = text, None
        host = host.strip("[]")
        try:
            ipaddress.ip_address(host)
        except ValueError:
            if not re.match(r"^[a-zA-Z0-9][a-zA-Z0-9.-]*$", host):
                raise ValueError(f"not a host, IP or CIDR: {text}") from None
    host = host.strip("[]").lower().rstrip(".")
    if not host:
        raise ValueError("destination has no host")
    if port is not None and not 1 <= port <= 65535:
        raise ValueError(f"port out of range: {port}")
    return host, port


def destination_allowed(destination: str, allowlist: list[str]) -> bool:
    """Whether one destination is covered by the explicit allowlist."""
    try:
        host, port = parse_destination(destination)
    except ValueError:
        return False
    for entry in allowlist:
        try:
            allowed_host, allowed_port = parse_destination(entry)
        except ValueError:
            continue
        if allowed_port is not None and port != allowed_port:
            continue
        if _host_matches(host, allowed_host):
            return True
    return False


def _host_matches(host: str, allowed: str) -> bool:
    if host == allowed:
        return True
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return False
    try:
        network = ipaddress.ip_network(allowed, strict=False)
    except ValueError:
        return False
    return address in network


def policy_permits_artifact(policy: SandboxPolicy, artifact: PoCArtifact) -> tuple[bool, list[str]]:
    """Check the artifact-level conditions a policy must satisfy."""
    reasons: list[str] = []
    if artifact.trust.status in (TrustStatus.BLOCKED, TrustStatus.DEPRECATED):
        reasons.append(f"artifact trust status is {artifact.trust.status.value}")
    destinations = artifact.execution.destinations
    if artifact.execution.requires_network and not destinations:
        reasons.append("artifact requires network but declares no destinations to allowlist")
    for destination in destinations:
        if not destination_allowed(destination, policy.allowed_destinations):
            reasons.append(f"destination not allowlisted: {destination}")
    return (not reasons, reasons)


# --------------------------------------------------------------------- command
def build_command(
    artifact: PoCArtifact,
    policy: SandboxPolicy,
    *,
    input_path: str | None = None,
    evidence_dir: str = "kamkatz-evidence",
) -> list[str]:
    """Render the sandbox invocation as an argument list. Never runs it.

    The returned command is intentionally complete up to the container image:
    a future executor appends the reviewed entrypoint. Every policy field that
    can be expressed as a container flag appears here, and the rest (time limit,
    destination allowlist) is passed as environment for the executor to enforce.
    """
    errors = validate_policy(policy)
    if errors:
        raise SandboxPolicyError("; ".join(errors))

    runtime = policy.container_runtime
    artifact_path = input_path or artifact.file.path or artifact.source.uri
    name = _SLUG_RE.sub("-", f"kamkatz-{artifact.artifact_id}").strip("-")[:60] or "kamkatz-poc"

    command: list[str] = [
        runtime,
        "run",
        "--rm",
        "--name",
        name,
        # the container filesystem is immutable; only the evidence mount is writable
        "--read-only",
        "--cap-drop",
        "ALL",
        "--security-opt",
        "no-new-privileges",
        "--pids-limit",
        str(policy.pid_limit),
        "--memory",
        policy.memory_limit,
        "--cpus",
        f"{policy.cpu_limit:g}",
    ]
    if policy.allowed_destinations:
        # a dedicated network managed outside the container enforces the allowlist
        command += ["--network", RESTRICTED_NETWORK]
    else:
        command += ["--network", "none"]
    if artifact_path:
        target = f"/input/{artifact_path.replace(chr(92), '/').rsplit('/', 1)[-1]}"
        command += ["--mount", f"type=bind,src={artifact_path},dst={target},readonly"]
    command += ["--mount", f"type=bind,src={evidence_dir},dst=/evidence"]
    command += [
        "--env",
        f"KAMKATZ_ARTIFACT_ID={artifact.artifact_id}",
        "--env",
        f"KAMKATZ_TIME_LIMIT={policy.time_limit}",
        "--env",
        "KAMKATZ_ALLOWED_DESTINATIONS=" + ",".join(policy.allowed_destinations),
        "--env",
        f"KAMKATZ_NO_INTERNET_EGRESS={1 if policy.no_internet_egress else 0}",
        SANDBOX_IMAGE,
    ]
    return command
