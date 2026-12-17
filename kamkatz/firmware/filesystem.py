"""Static root filesystem inventory for extracted firmware.

The tree is walked without following symlinks and within file/byte caps.  Each
interesting file is only ever *read as text* (init scripts, configs) or probed by
magic bytes: nothing from the firmware is executed, sourced or imported.

Init-script parsing is deliberately regex-based.  It extracts the service names
a boot would start, which is exactly the information an assessor needs, without
running any of the shell code that would perform the start.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Any

from ._paths import read_head, walk_files
from .elf_inventory import ELF_MAGIC

#: Default caps for one rootfs walk.
DEFAULT_MAX_FILES = 100_000
DEFAULT_MAX_BYTES = 4 * 1024**3
#: How many entries are listed per category before the list is truncated.
DEFAULT_MAX_LISTED = 1000
#: How many init scripts are read, and how much of each.
MAX_INIT_SCRIPTS = 200
MAX_SCRIPT_BYTES = 64 * 1024

_ELF_MAGIC = ELF_MAGIC
_CONFIG_SUFFIXES = frozenset(
    {".conf", ".cfg", ".ini", ".json", ".xml", ".yaml", ".yml", ".properties", ".rules"}
)
_CONFIG_NAMES = frozenset(
    {
        "passwd",
        "shadow",
        "group",
        "gshadow",
        "hosts",
        "fstab",
        "resolv.conf",
        "sudoers",
        "crontab",
        "inittab",
    }
)
_CERT_SUFFIXES = frozenset({".crt", ".cer", ".der", ".p7b", ".p12", ".pfx", ".jks", ".csr"})
_KEY_SUFFIXES = frozenset({".key", ".ppk", ".p8"})
_SSH_KEY_NAMES = frozenset(
    {
        "id_rsa",
        "id_dsa",
        "id_ecdsa",
        "id_ed25519",
        "authorized_keys",
        "ssh_host_rsa_key",
        "ssh_host_dsa_key",
        "ssh_host_ecdsa_key",
        "ssh_host_ed25519_key",
    }
)
_WEB_DIR_NAMES = frozenset({"www", "htdocs", "web"})
_MANIFEST_SUFFIXES = ("opkg/status", "dpkg/status", "apk/db/installed")

_INIT_PREFIX_RE = re.compile(r"^[SK]\d{2,3}(?=[A-Za-z])")
_SERVICE_ASSIGN_RE = re.compile(
    r"^\s*(?:export\s+)?(?:DAEMON|PROG|NAME|BINARY|EXEC|STARTUP)=[\"']?([^\s\"';]+)"
)
_START_STOP_RE = re.compile(r"start-stop-daemon\b[^\n]*?--(?:exec|name|startas)\s+([^\s;\"']+)")
_INITTAB_RE = re.compile(r"^\s*[^#:\n]*:[^:\n]*:[a-z]+:(?P<process>[^\n]+)")
_RC_CMD_RE = re.compile(r"^\s*(?:exec\s+)?(?P<path>/[^\s;&|\"'#]+)")
_SHELL_NOISE = frozenset(
    {
        "sh",
        "bash",
        "ash",
        "echo",
        "mount",
        "umount",
        "insmod",
        "rmmod",
        "modprobe",
        "sleep",
        "true",
        "false",
        "test",
        "[",
        "chmod",
        "chown",
        "mkdir",
        "rm",
        "cp",
        "mv",
        "ln",
        "cat",
        "grep",
        "sed",
        "awk",
        "ifconfig",
    }
)


@dataclass(frozen=True, slots=True)
class RootfsInventory:
    """What one extracted root filesystem contains.

    All lists hold paths relative to ``root``.  Category lists are capped at
    ``DEFAULT_MAX_LISTED`` entries; ``truncated`` says whether any cap was hit,
    so an empty-looking report is never mistaken for a complete one.
    """

    root: str
    total_files: int = 0
    total_bytes: int = 0
    by_extension: dict[str, int] = field(default_factory=dict)
    init_scripts: tuple[str, ...] = ()
    services: tuple[str, ...] = ()
    web_roots: tuple[str, ...] = ()
    certificates: tuple[str, ...] = ()
    private_keys: tuple[str, ...] = ()
    config_files: tuple[str, ...] = ()
    package_manifests: tuple[str, ...] = ()
    binaries: tuple[str, ...] = ()
    libraries: tuple[str, ...] = ()
    truncated: bool = False
    warnings: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "root": self.root,
            "total_files": self.total_files,
            "total_bytes": self.total_bytes,
            "by_extension": dict(self.by_extension),
            "init_scripts": list(self.init_scripts),
            "services": list(self.services),
            "web_roots": list(self.web_roots),
            "certificates": list(self.certificates),
            "private_keys": list(self.private_keys),
            "config_files": list(self.config_files),
            "package_manifests": list(self.package_manifests),
            "binaries": list(self.binaries),
            "libraries": list(self.libraries),
            "truncated": self.truncated,
            "warnings": list(self.warnings),
        }


def analyze_rootfs(
    root: str | Path,
    *,
    max_files: int = DEFAULT_MAX_FILES,
    max_bytes: int = DEFAULT_MAX_BYTES,
    max_listed: int = DEFAULT_MAX_LISTED,
) -> RootfsInventory:
    """Inventory one extracted root filesystem (read-only, never executes it)."""
    root = Path(root)
    if not root.is_dir():
        raise NotADirectoryError(f"rootfs is not a directory: {root}")
    walk = walk_files(root, max_files=max_files, max_bytes=max_bytes)
    warnings: list[str] = []
    if walk.skipped:
        warnings.append(f"skipped {len(walk.skipped)} symlink/special entries (never followed)")
    by_extension: dict[str, int] = {}
    init_scripts = _Capped(max_listed)
    web_roots = _Capped(max_listed)
    certificates = _Capped(max_listed)
    private_keys = _Capped(max_listed)
    config_files = _Capped(max_listed)
    package_manifests = _Capped(max_listed)
    binaries = _Capped(max_listed)
    libraries = _Capped(max_listed)
    script_paths: list[Path] = []
    for path in walk.files:
        relative = PurePosixPath(path.relative_to(root).as_posix())
        extension = path.suffix.lower() or "none"
        by_extension[extension] = by_extension.get(extension, 0) + 1
        if ".so" in path.name:
            libraries.add(relative)
        if _is_init_script(relative):
            init_scripts.add(relative)
            if len(script_paths) < MAX_INIT_SCRIPTS:
                script_paths.append(path)
        elif (
            relative.suffix.lower() in _CONFIG_SUFFIXES
            or path.name in _CONFIG_NAMES
            or (_is_config_under_etc(relative) and not _is_key_material(path))
        ):
            config_files.add(relative)
        manifest = _manifest_kind(relative)
        if manifest is not None:
            package_manifests.add(relative)
        kind = _classify_key_material(path)
        if kind == "cert":
            certificates.add(relative)
        elif kind == "key":
            private_keys.add(relative)
        if _is_elf_binary(path):
            binaries.add(relative)
        for index, part in enumerate(relative.parts[:-1]):
            if part.lower() in _WEB_DIR_NAMES:
                web_roots.add(PurePosixPath(*relative.parts[: index + 1]))
                break
    services = _extract_services(script_paths)
    truncated = walk.truncated or any(
        capped.truncated
        for capped in (
            init_scripts,
            web_roots,
            certificates,
            private_keys,
            config_files,
            package_manifests,
            binaries,
            libraries,
        )
    )
    return RootfsInventory(
        root=str(root),
        total_files=len(walk.files),
        total_bytes=walk.total_bytes,
        by_extension=dict(sorted(by_extension.items())),
        init_scripts=init_scripts.items,
        services=services,
        web_roots=web_roots.items,
        certificates=certificates.items,
        private_keys=private_keys.items,
        config_files=config_files.items,
        package_manifests=package_manifests.items,
        binaries=binaries.items,
        libraries=libraries.items,
        truncated=truncated,
        warnings=tuple(warnings),
    )


def extract_service_names(text: str) -> set[str]:
    """Service names referenced by one init script or ``inittab`` (regex only)."""
    services: set[str] = set()
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        for pattern in (_SERVICE_ASSIGN_RE, _START_STOP_RE):
            match = pattern.search(stripped)
            if match:
                name = _service_name(match.group(1))
                if name:
                    services.add(name)
        inittab = _INITTAB_RE.match(stripped)
        if inittab:
            name = _service_name(inittab.group("process").split()[0])
            if name:
                services.add(name)
        rc_command = _RC_CMD_RE.match(stripped)
        if rc_command:
            name = _service_name(rc_command.group("path"))
            if name:
                services.add(name)
    return services


# ------------------------------------------------------------------ helpers
class _Capped:
    """Ordered, de-duplicated list with a hard cap and a truncation flag."""

    def __init__(self, limit: int) -> None:
        self._limit = limit
        self._seen: dict[str, None] = {}
        self.truncated = False

    def add(self, item: PurePosixPath | str) -> None:
        value = str(item)
        if value in self._seen:
            return
        if len(self._seen) >= self._limit:
            self.truncated = True
            return
        self._seen[value] = None

    @property
    def items(self) -> tuple[str, ...]:
        return tuple(sorted(self._seen))


def _is_init_script(relative: PurePosixPath) -> bool:
    parts = relative.parts
    if "init.d" in parts or "rcS.d" in parts or "rc.d" in parts:
        return True
    return (
        len(parts) >= 2
        and parts[0] == "etc"
        and relative.name
        in {
            "inittab",
            "rc.local",
            "rcS",
            "rc",
        }
    )


def _is_config_under_etc(relative: PurePosixPath) -> bool:
    return len(relative.parts) >= 2 and relative.parts[0] == "etc" and not _is_init_script(relative)


def _manifest_kind(relative: PurePosixPath) -> str | None:
    text = relative.as_posix()
    for suffix in _MANIFEST_SUFFIXES:
        if text.endswith(suffix):
            return suffix
    return None


def _classify_key_material(path: Path) -> str | None:
    """Return ``"cert"``/``"key"`` for certificate or private-key files."""
    suffix = path.suffix.lower()
    name = path.name.lower()
    if suffix in _CERT_SUFFIXES:
        return "cert"
    if suffix in _KEY_SUFFIXES:
        return "key"
    if name in _SSH_KEY_NAMES:
        return "key"
    if suffix == ".pem" or name.endswith(".pem"):
        head = read_head(path, 512)
        if b"PRIVATE KEY" in head:
            return "key"
        if b"CERTIFICATE" in head:
            return "cert"
    return None


def _is_key_material(path: Path) -> bool:
    return _classify_key_material(path) is not None


def _is_elf_binary(path: Path) -> bool:
    try:
        if not path.stat().st_mode & 0o111:
            return False
        return read_head(path, 4) == _ELF_MAGIC
    except OSError:
        return False


def _extract_services(script_paths: Iterable[Path]) -> tuple[str, ...]:
    services: set[str] = set()
    for path in script_paths:
        stem = _INIT_PREFIX_RE.sub("", path.name)
        if stem.removesuffix(".sh") not in ("", "rcS", "rcK", "rc"):
            services.add(stem.removesuffix(".sh"))
        try:
            text = path.read_text(encoding="utf-8", errors="replace")[:MAX_SCRIPT_BYTES]
        except OSError:
            continue
        services |= extract_service_names(text)
        services.discard("")
    return tuple(sorted(name for name in services if name.lower() not in _SHELL_NOISE))


def _service_name(value: str) -> str:
    cleaned = value.strip().strip("\"'")
    if not cleaned or cleaned.startswith("$"):
        return ""
    return PurePosixPath(cleaned.replace("\\", "/")).name


__all__ = [
    "DEFAULT_MAX_FILES",
    "DEFAULT_MAX_LISTED",
    "RootfsInventory",
    "analyze_rootfs",
    "extract_service_names",
]
