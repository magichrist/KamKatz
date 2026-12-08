"""Explicitly requested, disposable firmware emulation boundary (v3 plan 06 §8).

Emulation is **off by default**.  A request must set ``enabled=True`` before a
plan is produced or a VM is started; nothing here runs during ordinary firmware
analysis.

When it is requested, this module describes and (if QEMU exists) runs a
disposable QEMU VM with a deliberately small boundary:

* the firmware, kernel, initrd and disk image are attached **read-only**;
* the only writable location is the dedicated output directory;
* no host secrets, home directory or environment are exposed - the child gets
  a minimal allowlisted environment pointing at the output directory;
* there is **no network** by default (``-nic none``); a dynamic test that needs
  one must ask for an explicit isolated socket network, which provides no
  external DNS or internet;
* CPU, memory, process count, file size and wall-clock limits are applied to
  the QEMU process tree;
* ``-snapshot`` keeps disk writes in a temporary overlay so the VM can be
  discarded/reverted, and ``-no-reboot`` stops a crash loop.

QEMU is frequently absent.  That is reported as a clear optional-capability
state (``ran=False``, ``success=None``) rather than an error, and no firmware
binary is ever executed directly on the host.
"""

from __future__ import annotations

import contextlib
import os
import re
import shlex
import shutil
import subprocess
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .emulation import (
    _open_private_log,
    _read_log_excerpt,
    _terminate,
    detect_architecture,
    normalize_architecture,
)

__all__ = [
    "DEFAULT_EMULATION_LIMITS",
    "QEMU_SYSTEM_BINARIES",
    "EmulationExecution",
    "EmulationLimitError",
    "EmulationLimits",
    "EmulationObservations",
    "EmulationPlan",
    "EmulationRequest",
    "SandboxEmulationResult",
    "parse_emulation_log",
    "plan_emulation",
    "run_emulation",
    "sandbox_environment",
]

#: QEMU system binaries for each normalized architecture.
QEMU_SYSTEM_BINARIES: dict[str, str] = {
    "mips": "qemu-system-mips",
    "mipsel": "qemu-system-mipsel",
    "mips64": "qemu-system-mips64",
    "mips64el": "qemu-system-mips64el",
    "arm": "qemu-system-arm",
    "armel": "qemu-system-arm",
    "aarch64": "qemu-system-aarch64",
    "x86": "qemu-system-i386",
    "x86_64": "qemu-system-x86_64",
    "ppc": "qemu-system-ppc",
    "ppc64": "qemu-system-ppc64",
    "sparc": "qemu-system-sparc",
}

#: Hard ceilings so a "limit" stays a limit.
MAX_CPUS = 8
MAX_MEMORY_MB = 16_384
MAX_DISK_MB = 65_536
MAX_PROCESSES = 4_096
MAX_TIMEOUT_SECONDS = 7_200.0

#: The only environment variables the emulated process tree may see.
SANDBOX_ENV_ALLOWLIST: tuple[str, ...] = ("HOME", "LANG", "PATH", "TMPDIR")

#: Substrings that must not appear in operator-supplied extra QEMU arguments:
#: they would break the boundary (host networking, host filesystems/devices).
FORBIDDEN_EXTRA_ARG_PATTERNS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("host networking", ("-netdev user", "-nic user", "hostfwd", "-net tap", "-netdev tap")),
    ("host filesystem sharing", ("-virtfs", "-fsdev", "-drive file=/", "-hda /")),
    ("host device access", ("-device vfio", "-device usb-host", "/dev/")),
    ("KVM acceleration", ("-enable-kvm", "-accel kvm", "accel=kvm")),
)

_NETWORK_NONE = "none"
_NETWORK_ISOLATED = "isolated"

_BOOT_SUCCESS_MARKERS = (
    "linux version",
    "booting linux",
    "kernel command line",
    "freeing unused kernel memory",
    "starting init",
    "login:",
)
_ERROR_MARKERS = (
    "error",
    "failed",
    "failure",
    "panic",
    "oops",
    "call trace",
    "segmentation fault",
    "timed out",
    "timeout",
)
_UNSUPPORTED_MARKERS = (
    "unsupported",
    "not supported",
    "unknown machine",
    "cannot find device",
    "no such device",
)
_MISSING_PERIPHERAL_MARKERS = (
    "no such device",
    "device not found",
    "could not find",
    "unable to find",
    "failed to probe",
    "not present",
    "missing",
)
_SERVICE_RE = re.compile(
    r"^\s*(?:\[\s*(?:ok|done)\s*\]\s*)?(?:init:\s*)?(?:starting|started)\s+([A-Za-z0-9_.@:/-]+)",
    re.IGNORECASE,
)
_MAX_OBSERVED = 200
_MAX_LINE_CHARS = 300


class EmulationLimitError(ValueError):
    """A requested resource limit is malformed or above its hard ceiling."""


# --------------------------------------------------------------------- limits
@dataclass(frozen=True, slots=True)
class EmulationLimits:
    """Resource bounds applied to the emulated process tree."""

    cpus: int = 1
    memory_mb: int = 256
    disk_mb: int = 512
    max_processes: int = 128
    timeout_seconds: float = 120.0

    def __post_init__(self) -> None:
        errors = self.validation_errors()
        if errors:
            raise EmulationLimitError("; ".join(errors))

    def validation_errors(self) -> tuple[str, ...]:
        errors: list[str] = []
        if isinstance(self.cpus, bool) or not isinstance(self.cpus, int) or not 1 <= self.cpus <= MAX_CPUS:
            errors.append(f"cpus must be an integer in [1, {MAX_CPUS}]")
        if (
            isinstance(self.memory_mb, bool)
            or not isinstance(self.memory_mb, int)
            or not 1 <= self.memory_mb <= MAX_MEMORY_MB
        ):
            errors.append(f"memory_mb must be an integer in [1, {MAX_MEMORY_MB}]")
        if (
            isinstance(self.disk_mb, bool)
            or not isinstance(self.disk_mb, int)
            or not 1 <= self.disk_mb <= MAX_DISK_MB
        ):
            errors.append(f"disk_mb must be an integer in [1, {MAX_DISK_MB}]")
        if (
            isinstance(self.max_processes, bool)
            or not isinstance(self.max_processes, int)
            or not 1 <= self.max_processes <= MAX_PROCESSES
        ):
            errors.append(f"max_processes must be an integer in [1, {MAX_PROCESSES}]")
        timeout = self.timeout_seconds
        if (
            isinstance(timeout, bool)
            or not isinstance(timeout, (int, float))
            or not 0 < float(timeout) <= MAX_TIMEOUT_SECONDS
        ):
            errors.append(f"timeout_seconds must be a number in (0, {MAX_TIMEOUT_SECONDS:g}]")
        return tuple(errors)

    def qemu_arguments(self) -> tuple[str, ...]:
        return ("-m", f"{self.memory_mb}M", "-smp", str(self.cpus))

    def to_dict(self) -> dict[str, Any]:
        return {
            "cpus": self.cpus,
            "memory_mb": self.memory_mb,
            "disk_mb": self.disk_mb,
            "max_processes": self.max_processes,
            "timeout_seconds": self.timeout_seconds,
        }


DEFAULT_EMULATION_LIMITS = EmulationLimits()


# -------------------------------------------------------------------- request
@dataclass(frozen=True, slots=True)
class EmulationRequest:
    """One explicit emulation request; ``enabled`` must be set deliberately."""

    firmware_path: str
    architecture: str = ""
    enabled: bool = False
    isolated_network: bool = False
    network_name: str = ""
    snapshot: bool = True
    kernel_path: str = ""
    initrd_path: str = ""
    disk_path: str = ""
    output_dir: str = ""
    extra_args: tuple[str, ...] = ()
    limits: EmulationLimits = field(default_factory=EmulationLimits)


# ----------------------------------------------------------------------- plan
@dataclass(frozen=True, slots=True)
class EmulationPlan:
    """The complete, inspectable boundary for one requested emulation."""

    requested: bool
    enabled: bool
    architecture: str = ""
    qemu_binary: str = ""
    qemu_available: bool = False
    arguments: tuple[str, ...] = ()
    command_preview: str = ""
    firmware_path: str = ""
    firmware_sha256: str = ""
    read_only_mounts: tuple[str, ...] = ()
    writable_mounts: tuple[str, ...] = ()
    host_secret_mounts: tuple[str, ...] = ()
    environment_keys: tuple[str, ...] = ()
    network_mode: str = _NETWORK_NONE
    isolated_network: str = ""
    snapshot: bool = True
    limits: EmulationLimits = field(default_factory=EmulationLimits)
    limitations: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "requested": self.requested,
            "enabled": self.enabled,
            "architecture": self.architecture,
            "qemu_binary": self.qemu_binary,
            "qemu_available": self.qemu_available,
            "arguments": list(self.arguments),
            "command_preview": self.command_preview,
            "firmware_path": self.firmware_path,
            "firmware_sha256": self.firmware_sha256,
            "read_only_mounts": list(self.read_only_mounts),
            "writable_mounts": list(self.writable_mounts),
            "host_secret_mounts": list(self.host_secret_mounts),
            "environment_keys": list(self.environment_keys),
            "network_mode": self.network_mode,
            "isolated_network": self.isolated_network,
            "snapshot": self.snapshot,
            "limits": self.limits.to_dict(),
            "limitations": list(self.limitations),
        }


# ------------------------------------------------------------------ execution
@dataclass(frozen=True, slots=True)
class EmulationExecution:
    """Outcome of the low-level guarded QEMU process (never a success claim)."""

    returncode: int | None = None
    timed_out: bool = False
    start_error: str = ""


@dataclass(frozen=True, slots=True)
class EmulationObservations:
    """What the emulator log actually showed."""

    boot_success: bool | None = None
    services: tuple[str, ...] = ()
    errors: tuple[str, ...] = ()
    unsupported_hardware: tuple[str, ...] = ()
    missing_peripherals: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class SandboxEmulationResult:
    """Honest, structured result of one requested emulation."""

    requested: bool
    enabled: bool
    ran: bool
    success: bool | None
    plan: EmulationPlan
    boot_success: bool | None = None
    services_observed: tuple[str, ...] = ()
    errors: tuple[str, ...] = ()
    unsupported_hardware: tuple[str, ...] = ()
    missing_peripherals: tuple[str, ...] = ()
    partial: bool = False
    log_excerpt: str = ""
    output_dir: str = ""
    failure_reason: str = ""
    returncode: int | None = None
    limitations: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "requested": self.requested,
            "enabled": self.enabled,
            "ran": self.ran,
            "success": self.success,
            "boot_success": self.boot_success,
            "services_observed": list(self.services_observed),
            "errors": list(self.errors),
            "unsupported_hardware": list(self.unsupported_hardware),
            "missing_peripherals": list(self.missing_peripherals),
            "partial": self.partial,
            "log_excerpt": self.log_excerpt,
            "output_dir": self.output_dir,
            "failure_reason": self.failure_reason,
            "returncode": self.returncode,
            "limitations": list(self.limitations),
            "plan": self.plan.to_dict(),
        }


# ------------------------------------------------------------------- helpers
def _sha256_file(path: Path) -> str:
    import hashlib

    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _default_output_dir(firmware: Path, sha256: str) -> Path:
    safe_stem = re.sub(r"[^A-Za-z0-9._-]+", "-", firmware.stem).strip("-") or "firmware"
    return Path(".kamkatz-firmware") / "emulation" / f"{safe_stem}-{sha256[:12]}"


def sandbox_environment(output_dir: str | Path) -> dict[str, str]:
    """A minimal child environment: no host secrets, no host home directory."""
    out = Path(output_dir)
    return {
        "HOME": str(out / "home"),
        "LANG": "C",
        "PATH": os.defpath,
        "TMPDIR": str(out / "tmp"),
    }


def _validate_extra_args(extra_args: Sequence[str]) -> None:
    joined = " ".join(str(arg) for arg in extra_args).casefold()
    for label, patterns in FORBIDDEN_EXTRA_ARG_PATTERNS:
        for pattern in patterns:
            if pattern in joined:
                raise ValueError(
                    f"extra QEMU argument would break the emulation boundary ({label}): {pattern!r}"
                )


def _isolated_network_arguments(network_socket: Path) -> tuple[str, ...]:
    # A host-side unix socket is the only way in/out: no bridge, no NAT, no DNS.
    return (
        "-netdev",
        f"socket,id=net0,listen={network_socket}",
        "-device",
        "virtio-net-device,netdev=net0",
    )


def _qemu_arguments(
    binary: str,
    *,
    firmware: Path,
    outdir: Path,
    limits: EmulationLimits,
    kernel: Path | None,
    initrd: Path | None,
    disk: Path | None,
    isolated_network: bool,
    snapshot: bool,
    extra_args: Sequence[str],
) -> tuple[str, ...]:
    args: list[str] = [
        binary,
        *limits.qemu_arguments(),
        "-nographic",
        "-display",
        "none",
        "-monitor",
        "none",
        "-serial",
        f"file:{outdir / 'serial.log'}",
        "-no-reboot",
    ]
    if snapshot:
        args.append("-snapshot")
    if kernel is not None:
        args.extend(("-kernel", str(kernel)))
    if initrd is not None:
        args.extend(("-initrd", str(initrd)))
    args.extend(("-drive", f"file={firmware},format=raw,if=virtio,readonly=on"))
    if disk is not None:
        args.extend(("-drive", f"file={disk},format=raw,if=virtio,readonly=on"))
    if isolated_network:
        args.extend(_isolated_network_arguments(outdir / "net.sock"))
    else:
        args.extend(("-nic", "none"))
    args.extend(str(arg) for arg in extra_args)
    return tuple(args)


def plan_emulation(
    request: EmulationRequest,
    *,
    qemu_lookup: Callable[[str], str | None] = shutil.which,
) -> EmulationPlan:
    """Build the boundary plan for a request without creating or running anything."""
    firmware = Path(request.firmware_path)
    if not firmware.exists():
        raise FileNotFoundError(f"firmware file does not exist: {firmware}")
    if not firmware.is_file():
        raise ValueError(f"firmware path is not a regular file: {firmware}")
    _validate_extra_args(request.extra_args)

    architecture = normalize_architecture(request.architecture) or detect_architecture(firmware)
    binary_name = QEMU_SYSTEM_BINARIES.get(architecture, "")
    # A disabled request never probes the host: emulation stays fully optional.
    qemu_binary = (qemu_lookup(binary_name) or "") if binary_name and request.enabled else ""
    sha256 = _sha256_file(firmware)
    outdir = Path(request.output_dir) if request.output_dir else _default_output_dir(firmware, sha256)
    kernel = Path(request.kernel_path) if request.kernel_path else None
    initrd = Path(request.initrd_path) if request.initrd_path else None
    disk = Path(request.disk_path) if request.disk_path else None

    read_only: list[str] = [str(firmware.resolve())]
    for label, path in (("kernel", kernel), ("initrd", initrd), ("disk", disk)):
        if path is None:
            continue
        if not path.is_file():
            raise FileNotFoundError(f"{label} file does not exist: {path}")
        read_only.append(str(path.resolve()))

    isolated = bool(request.isolated_network)
    arguments = _qemu_arguments(
        qemu_binary or binary_name or "qemu-system",
        firmware=firmware,
        outdir=outdir,
        limits=request.limits,
        kernel=kernel,
        initrd=initrd,
        disk=disk,
        isolated_network=isolated,
        snapshot=request.snapshot,
        extra_args=request.extra_args,
    )

    limitations: list[str] = [
        "QEMU is a generic VM boundary; vendor boot loaders may need machine-specific arguments",
        "host secrets are not mounted: only the firmware inputs are visible read-only",
        "missing peripherals are expected; emulation is labelled partial when they appear",
    ]
    if not request.enabled:
        limitations.append("emulation is disabled by default and was not requested")
    if not architecture:
        limitations.append("no architecture was supplied and none could be detected from the image")
    elif not binary_name:
        limitations.append(f"no QEMU system binary is known for architecture {architecture!r}")
    if kernel is None:
        limitations.append("no kernel was supplied; many firmware images will not boot")
    if isolated:
        limitations.append(
            "isolated virtual network only: no external DNS or internet is provided"
        )
    else:
        limitations.append("no network device is attached (default)")

    return EmulationPlan(
        requested=request.enabled,
        enabled=request.enabled,
        architecture=architecture,
        qemu_binary=qemu_binary or binary_name,
        qemu_available=bool(qemu_binary),
        arguments=arguments,
        command_preview=shlex.join(arguments),
        firmware_path=str(firmware),
        firmware_sha256=sha256,
        read_only_mounts=tuple(read_only),
        writable_mounts=(str(outdir),),
        host_secret_mounts=(),
        environment_keys=tuple(sorted(SANDBOX_ENV_ALLOWLIST)),
        network_mode=_NETWORK_ISOLATED if isolated else _NETWORK_NONE,
        isolated_network=(request.network_name or "kamkatz-isolated") if isolated else "",
        snapshot=request.snapshot,
        limits=request.limits,
        limitations=tuple(limitations),
    )


def parse_emulation_log(text: str) -> EmulationObservations:
    """Extract boot success, services, errors and unsupported hardware from a log."""
    if not text.strip():
        return EmulationObservations(boot_success=None)
    booted = False
    services: list[str] = []
    errors: list[str] = []
    unsupported: list[str] = []
    missing: list[str] = []
    seen_errors: set[str] = set()
    seen_unsupported: set[str] = set()
    seen_missing: set[str] = set()
    for raw in text.splitlines():
        line = raw.strip()[:_MAX_LINE_CHARS]
        if not line:
            continue
        folded = line.casefold()
        if any(marker in folded for marker in _BOOT_SUCCESS_MARKERS):
            booted = True
        service = _SERVICE_RE.match(line)
        if service and len(services) < _MAX_OBSERVED:
            services.append(service.group(1))
        if any(marker in folded for marker in _UNSUPPORTED_MARKERS) and line not in seen_unsupported:
            seen_unsupported.add(line)
            unsupported.append(line)
        if any(marker in folded for marker in _MISSING_PERIPHERAL_MARKERS) and line not in seen_missing:
            seen_missing.add(line)
            missing.append(line)
        if any(marker in folded for marker in _ERROR_MARKERS) and line not in seen_errors:
            seen_errors.add(line)
            errors.append(line)
    return EmulationObservations(
        boot_success=booted,
        services=tuple(dict.fromkeys(services)),
        errors=tuple(errors),
        unsupported_hardware=tuple(unsupported),
        missing_peripherals=tuple(missing),
    )


def _sandbox_preexec(limits: EmulationLimits) -> Any:
    """Apply POSIX rlimits to the QEMU process tree."""

    def _limit() -> None:
        try:
            import resource
        except ImportError:  # pragma: no cover - POSIX-only feature
            return
        settings = (
            (resource.RLIMIT_AS, limits.memory_mb * 1024 * 1024),
            (resource.RLIMIT_CPU, int(limits.timeout_seconds)),
            (resource.RLIMIT_NPROC, limits.max_processes),
            (resource.RLIMIT_FSIZE, limits.disk_mb * 1024 * 1024),
            (resource.RLIMIT_CORE, 0),
        )
        for resource_type, value in settings:
            with contextlib.suppress(ValueError, OSError):
                resource.setrlimit(resource_type, (value, value))

    return _limit


def _execute_guarded(
    cmd: Sequence[str],
    *,
    timeout: float,
    log_path: Path,
    limits: EmulationLimits,
    env: Mapping[str, str],
) -> EmulationExecution:
    preexec = _sandbox_preexec(limits) if os.name == "posix" else None
    try:
        log = _open_private_log(log_path)
    except OSError as exc:
        return EmulationExecution(start_error=f"cannot write log file {log_path}: {exc}")
    with log:
        try:
            proc = subprocess.Popen(
                list(cmd),
                stdin=subprocess.DEVNULL,
                stdout=log,
                stderr=subprocess.STDOUT,
                env=dict(env),
                start_new_session=True,
                preexec_fn=preexec,
            )
        except (OSError, ValueError) as exc:
            return EmulationExecution(start_error=f"could not start {cmd[0]}: {exc}")
        try:
            returncode = proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            _terminate(proc)
            return EmulationExecution(timed_out=True)
    return EmulationExecution(returncode)


def run_emulation(
    request: EmulationRequest,
    *,
    qemu_lookup: Callable[[str], str | None] = shutil.which,
    runner: Callable[..., EmulationExecution] | None = None,
) -> SandboxEmulationResult:
    """Plan and, only when explicitly requested and possible, run the emulation.

    ``runner`` is injectable for tests; the default executes the guarded QEMU
    process.  A disabled request never looks up QEMU and never starts a process.
    """
    plan = plan_emulation(request, qemu_lookup=qemu_lookup)
    if not request.enabled:
        return SandboxEmulationResult(
            requested=False,
            enabled=False,
            ran=False,
            success=None,
            plan=plan,
            failure_reason=(
                "emulation is disabled by default; set enabled=True to explicitly request it "
                "(nothing was emulated)"
            ),
            limitations=plan.limitations,
        )
    outdir = Path(plan.writable_mounts[0])
    outdir.mkdir(parents=True, exist_ok=True, mode=0o700)
    log_path = outdir / "emulation.log"
    if not plan.qemu_available:
        return SandboxEmulationResult(
            requested=True,
            enabled=True,
            ran=False,
            success=None,
            plan=plan,
            output_dir=str(outdir),
            failure_reason=(
                f"{plan.qemu_binary or 'QEMU'} is not installed; nothing was emulated "
                "(install QEMU for the target architecture to enable it)"
            ),
            limitations=plan.limitations,
        )

    env = sandbox_environment(outdir)
    if runner is None:
        execution = _execute_guarded(
            plan.arguments,
            timeout=request.limits.timeout_seconds,
            log_path=log_path,
            limits=request.limits,
            env=env,
        )
    else:
        execution = runner(
            plan.arguments,
            timeout=request.limits.timeout_seconds,
            log_path=log_path,
            limits=request.limits,
            env=env,
        )

    log_excerpt = _read_log_excerpt(log_path)
    observations = parse_emulation_log(log_excerpt)
    partial = bool(observations.boot_success) and bool(
        observations.errors
        or observations.unsupported_hardware
        or observations.missing_peripherals
        or execution.timed_out
    )
    limitations = list(plan.limitations)
    if partial:
        limitations.append(
            "partial emulation: the VM booted but errors, unsupported hardware or "
            "missing peripherals were observed"
        )
    if observations.missing_peripherals:
        limitations.append(
            f"missing peripherals: {', '.join(observations.missing_peripherals[:10])}"
        )

    if execution.timed_out:
        success: bool | None = False
        failure_reason = f"emulation timed out after {request.limits.timeout_seconds:g}s and was killed"
    elif execution.start_error:
        success = False
        failure_reason = execution.start_error
    elif observations.boot_success:
        success = True
        failure_reason = ""
    else:
        success = False
        failure_reason = (
            f"no boot success marker in the emulator output (exit status "
            f"{execution.returncode}); emulation is not claimed"
        )

    return SandboxEmulationResult(
        requested=True,
        enabled=True,
        ran=execution.start_error == "",
        success=success,
        plan=plan,
        boot_success=observations.boot_success,
        services_observed=observations.services,
        errors=observations.errors,
        unsupported_hardware=observations.unsupported_hardware,
        missing_peripherals=observations.missing_peripherals,
        partial=partial,
        log_excerpt=log_excerpt,
        output_dir=str(outdir),
        failure_reason=failure_reason,
        returncode=execution.returncode,
        limitations=tuple(limitations),
    )
