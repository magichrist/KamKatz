"""Whole-image firmware inventory (v3 plan 06 §5).

Everything here is derived from bytes that are actually in the image or the
extracted tree.  Nothing is executed, nothing is imported from the firmware, and
a version is only reported when a concrete string proves it - otherwise the
field stays empty and the uncertainty is recorded.

The inventory aggregates what the other firmware modules already know
(:mod:`kamkatz.firmware.filesystem`, :mod:`kamkatz.firmware.elf_inventory`,
:mod:`kamkatz.firmware.sbom`) into one evidence-linked document:

* CPU architecture, endianness and ELF class,
* bootloader and kernel clues,
* root filesystem type and partition layout,
* OS/distribution and build metadata,
* BusyBox version and applet inventory,
* web-server, RTSP, crypto/TLS and SSH components,
* init scripts, services, shared libraries and package metadata,
* certificates and public trust stores.

Every derived artifact carries ``source_sha256`` so it stays linked to the
original firmware artifact recorded during intake.
"""

from __future__ import annotations

import os
import re
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Any

from ._paths import read_head, walk_files
from .elf_inventory import ELFInfo, inventory_elf
from .filesystem import RootfsInventory, analyze_rootfs
from .sbom import SBOMComponent, generate_sbom

#: Default caps for the inventory walk.
DEFAULT_MAX_FILES = 100_000
DEFAULT_MAX_BYTES = 4 * 1024**3
#: How many bytes of a firmware image are scanned for partition signatures.
DEFAULT_PARTITION_SCAN = 64 * 1024 * 1024
#: Chunk used while scanning an image for signatures.
_SCAN_CHUNK = 1024 * 1024
#: How many entries are listed per category before truncation.
DEFAULT_MAX_LISTED = 1000
#: How much of each candidate file is read while looking for clues.
_MAX_CLUE_BYTES = 64 * 1024
#: How much of a BusyBox binary is scanned for its applet string table.
_MAX_BUSYBOX_BYTES = 8 * 1024 * 1024

_BUSYBOX_VERSION_RE = re.compile(rb"BusyBox v(\d+\.\d+\.\d+[^\s\x00]*)")
_KERNEL_VERSION_RE = re.compile(rb"Linux version (\d+\.\d+\.\d+[^\s\x00]*)")
_GCC_VERSION_RE = re.compile(rb"GCC: \([^)]*\) (\d+\.\d+\.\d+)")
_KEY_VALUE_RE = re.compile(r"^(?P<key>[A-Za-z0-9_]+)=(?P<value>.*)$")
_NUL_TOKEN_RE = re.compile(rb"[\x20-\x7e]{2,64}")

#: BusyBox applet names recognised as NUL-delimited strings inside the binary.
#: A name is only reported when it literally appears; this list just bounds the
#: search to known applets so arbitrary strings are not mistaken for them.
BUSYBOX_APPLETS: frozenset[str] = frozenset(
    {
        "acpid",
        "addgroup",
        "adduser",
        "adjtimex",
        "applet",
        "arp",
        "arping",
        "ash",
        "awk",
        "base64",
        "basename",
        "blkid",
        "blockdev",
        "brctl",
        "bunzip2",
        "bzcat",
        "bzip2",
        "cal",
        "cat",
        "chgrp",
        "chmod",
        "chown",
        "chpasswd",
        "chroot",
        "chrt",
        "chvt",
        "cksum",
        "clear",
        "cmp",
        "cp",
        "cpio",
        "crond",
        "crontab",
        "cryptpw",
        "cut",
        "date",
        "dc",
        "dd",
        "delgroup",
        "deluser",
        "depmod",
        "df",
        "diff",
        "dirname",
        "dmesg",
        "dnsdomainname",
        "dos2unix",
        "du",
        "dumpkmap",
        "echo",
        "ed",
        "egrep",
        "env",
        "ether-wake",
        "expr",
        "false",
        "fbset",
        "fdisk",
        "fgrep",
        "find",
        "flock",
        "free",
        "fsck",
        "fstrim",
        "getopt",
        "grep",
        "gunzip",
        "gzip",
        "halt",
        "hdparm",
        "head",
        "hexdump",
        "hostid",
        "hostname",
        "hwclock",
        "id",
        "ifconfig",
        "ifdown",
        "ifenslave",
        "ifup",
        "init",
        "inotifyd",
        "insmod",
        "install",
        "ip",
        "ipaddr",
        "ipcalc",
        "ipcrm",
        "ipcs",
        "iplink",
        "ipneigh",
        "iproute",
        "iprule",
        "iptunnel",
        "kbd_mode",
        "kill",
        "killall",
        "killall5",
        "klogd",
        "less",
        "link",
        "linux32",
        "linux64",
        "ln",
        "loadfont",
        "loadkmap",
        "logger",
        "login",
        "logname",
        "losetup",
        "ls",
        "lsmod",
        "lsof",
        "lspci",
        "lsusb",
        "lzcat",
        "lzma",
        "lzop",
        "lzopcat",
        "md5sum",
        "mdev",
        "mesg",
        "microcom",
        "mkdir",
        "mkdosfs",
        "mke2fs",
        "mkfifo",
        "mkfs.ext2",
        "mkfs.vfat",
        "mknod",
        "mkpasswd",
        "mkswap",
        "mktemp",
        "modinfo",
        "modprobe",
        "more",
        "mount",
        "mountpoint",
        "mpstat",
        "mv",
        "nameif",
        "nc",
        "netstat",
        "nice",
        "nl",
        "nohup",
        "nproc",
        "nsenter",
        "nslookup",
        "od",
        "openvt",
        "passwd",
        "paste",
        "patch",
        "pgrep",
        "pidof",
        "ping",
        "ping6",
        "pivot_root",
        "pkill",
        "pmap",
        "poweroff",
        "printenv",
        "printf",
        "ps",
        "pstree",
        "pwd",
        "raidautorun",
        "readahead",
        "readlink",
        "realpath",
        "reboot",
        "renice",
        "reset",
        "resize",
        "rev",
        "rfkill",
        "rm",
        "rmdir",
        "rmmod",
        "route",
        "rpm",
        "rpm2cpio",
        "rtcwake",
        "run-parts",
        "runlevel",
        "runsv",
        "runsvdir",
        "rx",
        "sed",
        "seq",
        "setconsole",
        "setfattr",
        "setfont",
        "setkeycodes",
        "setlogcons",
        "setpriv",
        "setserial",
        "setsid",
        "sh",
        "sha1sum",
        "sha256sum",
        "sha3sum",
        "sha512sum",
        "showkey",
        "shred",
        "shuf",
        "sleep",
        "sort",
        "split",
        "ssl_client",
        "start-stop-daemon",
        "stat",
        "strings",
        "stty",
        "su",
        "sulogin",
        "sum",
        "sv",
        "svc",
        "svlogd",
        "swapoff",
        "swapon",
        "switch_root",
        "sync",
        "sysctl",
        "syslogd",
        "tail",
        "tar",
        "taskset",
        "tc",
        "tcpsvd",
        "tee",
        "telnet",
        "telnetd",
        "test",
        "tftp",
        "tftpd",
        "time",
        "timeout",
        "top",
        "touch",
        "tr",
        "traceroute",
        "traceroute6",
        "true",
        "truncate",
        "tty",
        "ttysize",
        "tunctl",
        "ubiattach",
        "ubidetach",
        "ubirename",
        "ubirmvol",
        "ubirsvol",
        "ubupdate",
        "udhcpc",
        "udhcpd",
        "udpsvd",
        "uevent",
        "umount",
        "uname",
        "uncompress",
        "unexpand",
        "uniq",
        "unix2dos",
        "unlink",
        "unlzma",
        "unshare",
        "unxz",
        "unzip",
        "uptime",
        "usleep",
        "uudecode",
        "uuencode",
        "vconfig",
        "vi",
        "vlock",
        "volname",
        "w",
        "wall",
        "watch",
        "watchdog",
        "wc",
        "wget",
        "which",
        "who",
        "whoami",
        "xargs",
        "xxd",
        "xz",
        "xzcat",
        "yes",
        "zcat",
    }
)

#: Filename tokens that indicate a bootloader.
_BOOTLOADER_TOKENS = frozenset(
    {"u-boot", "uboot", "u_boot", "bootloader", "boot.bin", "bl2.bin", "u-boot.bin", "uboot.bin", "uenv.txt"}
)
#: Filename tokens that indicate a kernel image.
_KERNEL_TOKENS = frozenset(
    {"zimage", "bzimage", "vmlinux", "vmlinuz", "uimage", "kernel", "kernel.img", "image"}
)
#: Candidate trust-store locations, by path prefix or file name.
_TRUST_STORE_PREFIXES = ("etc/ssl/certs", "etc/pki/tls/certs", "usr/share/ca-certificates")
_TRUST_STORE_NAMES = frozenset(
    {"ca-certificates.crt", "cacert.pem", "ca-bundle.crt", "cert.pem", "cert.pem.crt"}
)
#: OS/build metadata files, relative to the rootfs.
_METADATA_FILES = (
    "etc/os-release",
    "usr/lib/os-release",
    "etc/openwrt_release",
    "etc/issue",
    "etc/version",
    "etc/build",
    "etc/device_info",
    "etc/fw_version",
    "etc/signature",
)

#: Component name fragments (normalized) grouped by role.
_COMPONENT_ROLES: tuple[tuple[str, tuple[str, ...]], ...] = (
    (
        "web-server",
        (
            "httpd",
            "lighttpd",
            "nginx",
            "boa",
            "goahead",
            "thttpd",
            "shttpd",
            "uhttpd",
            "webs",
            "alphapd",
            "mongoose",
            "civetweb",
            "minihttpd",
        ),
    ),
    (
        "rtsp-server",
        ("rtspd", "live555", "rtspserver", "onvif", "gsoap", "osip", "exosip", "pjproject", "rtsp"),
    ),
    (
        "crypto",
        (
            "openssl",
            "libressl",
            "mbedtls",
            "wolfssl",
            "boringssl",
            "gnutls",
            "libssl",
            "libcrypto",
            "libmbedtls",
        ),
    ),
    (
        "ssh",
        ("dropbear", "openssh", "libssh", "sshd", "opensshserver", "opensshclient"),
    ),
)

#: Signatures searched in a raw firmware image, with the filesystem they imply.
_PARTITION_MAGICS: tuple[tuple[bytes, str], ...] = (
    (b"hsqs", "squashfs"),
    (b"sqsh", "squashfs (big-endian)"),
    (b"\x45\x3d\xcd\x28", "cramfs"),
    (b"UBI#", "ubi"),
    (b"\x19\x85", "jffs2"),
    (b"\x85\x19", "jffs2 (big-endian)"),
    (b"\x27\x05\x19\x56", "u-boot uimage"),
    (b"\x1f\x8b\x08", "gzip"),
    (b"\xfd7zXZ\x00", "xz"),
    (b"070701", "cpio (newc)"),
    (b"070702", "cpio (crc)"),
    (b"-rom1fs-", "romfs"),
)
_EXT_SB_MAGIC = b"\x53\xef"
_MAX_OVERLAP = max(len(magic) for magic, _ in _PARTITION_MAGICS) - 1
#: Signatures that wrap a filesystem rather than being one.
_CONTAINER_KINDS = frozenset({"gzip", "xz", "cpio (newc)", "cpio (crc)", "u-boot uimage"})


@dataclass(frozen=True, slots=True)
class ArchitectureProfile:
    """One (architecture, endianness, ELF class) combination and its count."""

    architecture: str
    endianness: str
    elf_class: int
    binaries: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "architecture": self.architecture,
            "endianness": self.endianness,
            "elf_class": self.elf_class,
            "binaries": self.binaries,
        }


@dataclass(frozen=True, slots=True)
class BusyBoxInfo:
    """BusyBox presence, version and applets, each backed by an evidence path.

    ``version`` is empty when no banner proved it; ``version_uncertain`` is then
    true rather than a guess being made.
    """

    present: bool = False
    version: str = ""
    version_uncertain: bool = False
    applets: tuple[str, ...] = ()
    evidence_paths: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "present": self.present,
            "version": self.version,
            "version_uncertain": self.version_uncertain,
            "applets": list(self.applets),
            "evidence_paths": list(self.evidence_paths),
        }


@dataclass(frozen=True, slots=True)
class ComponentEvidence:
    """A named component with the file that proves it exists."""

    name: str
    version: str = ""
    evidence_path: str = ""
    detection_method: str = ""
    version_confidence: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "version": self.version,
            "evidence_path": self.evidence_path,
            "detection_method": self.detection_method,
            "version_confidence": self.version_confidence,
        }


@dataclass(frozen=True, slots=True)
class PartitionEntry:
    """A filesystem/container signature found at an offset in the image."""

    offset: int
    kind: str
    magic: str

    def to_dict(self) -> dict[str, Any]:
        return {"offset": self.offset, "kind": self.kind, "magic": self.magic}


@dataclass(frozen=True, slots=True)
class FirmwareInventory:
    """Evidence-linked inventory of one firmware image.

    ``source_sha256`` is the hash of the original artifact this document was
    derived from; every other field is a fact read from that artifact.
    """

    source_sha256: str = ""
    rootfs: str = ""
    architectures: tuple[ArchitectureProfile, ...] = ()
    bootloader_clues: tuple[str, ...] = ()
    kernel_clues: tuple[str, ...] = ()
    rootfs_types: tuple[str, ...] = ()
    os_clues: tuple[str, ...] = ()
    distribution: str = ""
    busybox: BusyBoxInfo = field(default_factory=BusyBoxInfo)
    web_servers: tuple[ComponentEvidence, ...] = ()
    rtsp_servers: tuple[ComponentEvidence, ...] = ()
    crypto_components: tuple[ComponentEvidence, ...] = ()
    ssh_components: tuple[ComponentEvidence, ...] = ()
    init_scripts: tuple[str, ...] = ()
    services: tuple[str, ...] = ()
    shared_libraries: tuple[str, ...] = ()
    package_manifests: tuple[str, ...] = ()
    certificates: tuple[str, ...] = ()
    trust_stores: tuple[str, ...] = ()
    build_metadata: tuple[tuple[str, str], ...] = ()
    partition_layout: tuple[PartitionEntry, ...] = ()
    components: tuple[SBOMComponent, ...] = ()
    warnings: tuple[str, ...] = ()
    truncated: bool = False

    def network_component_names(self) -> tuple[str, ...]:
        """Component names that are network-facing by their observed role.

        This is the conservative reachability input for vulnerability
        correlation: a component is only listed when its role is a server that
        a boot service could expose.
        """
        names = {item.name.lower() for item in (*self.web_servers, *self.rtsp_servers) if item.name}
        return tuple(sorted(names))

    def to_dict(self) -> dict[str, Any]:
        return {
            "source_sha256": self.source_sha256,
            "rootfs": self.rootfs,
            "architectures": [item.to_dict() for item in self.architectures],
            "bootloader_clues": list(self.bootloader_clues),
            "kernel_clues": list(self.kernel_clues),
            "rootfs_types": list(self.rootfs_types),
            "os_clues": list(self.os_clues),
            "distribution": self.distribution,
            "busybox": self.busybox.to_dict(),
            "web_servers": [item.to_dict() for item in self.web_servers],
            "rtsp_servers": [item.to_dict() for item in self.rtsp_servers],
            "crypto_components": [item.to_dict() for item in self.crypto_components],
            "ssh_components": [item.to_dict() for item in self.ssh_components],
            "init_scripts": list(self.init_scripts),
            "services": list(self.services),
            "shared_libraries": list(self.shared_libraries),
            "package_manifests": list(self.package_manifests),
            "certificates": list(self.certificates),
            "trust_stores": list(self.trust_stores),
            "build_metadata": [{"key": key, "value": value} for key, value in self.build_metadata],
            "partition_layout": [item.to_dict() for item in self.partition_layout],
            "components": [component.to_dict() for component in self.components],
            "warnings": list(self.warnings),
            "truncated": self.truncated,
        }


# ------------------------------------------------------------------- builder
def build_firmware_inventory(
    root: str | Path,
    *,
    source_sha256: str = "",
    image_path: str | Path | None = None,
    elf_entries: tuple[ELFInfo, ...] | list[ELFInfo] | None = None,
    components: tuple[SBOMComponent, ...] | list[SBOMComponent] | None = None,
    max_files: int = DEFAULT_MAX_FILES,
    max_bytes: int = DEFAULT_MAX_BYTES,
    max_listed: int = DEFAULT_MAX_LISTED,
    partition_scan_bytes: int = DEFAULT_PARTITION_SCAN,
) -> FirmwareInventory:
    """Inventory one extracted rootfs (and optionally its source image)."""
    root = Path(root)
    rootfs: RootfsInventory = analyze_rootfs(root, max_files=max_files, max_bytes=max_bytes)
    elves = tuple(elf_entries) if elf_entries is not None else tuple(inventory_elf(root))
    sbom = tuple(components) if components is not None else tuple(generate_sbom(rootfs))
    walk = walk_files(root, max_files=max_files, max_bytes=max_bytes)

    warnings: list[str] = list(rootfs.warnings)
    if walk.truncated or rootfs.truncated:
        warnings.append("inventory walk was truncated by the configured limits")

    architectures = _architecture_profiles(elves)
    bootloader, kernel = _boot_and_kernel_clues(walk.files, root)
    metadata = _metadata(root, walk.files)
    distribution = _distribution(metadata)
    os_clues = tuple(f"{key}={value}" for key, value in metadata)
    busybox = _busybox(root, walk.files, max_listed=max_listed)
    roles = _component_roles(sbom, rootfs, root)
    trust_stores = _trust_stores(root, walk.files, max_listed=max_listed)
    layout: tuple[PartitionEntry, ...] = ()
    if image_path is not None:
        layout = scan_partition_layout(image_path, max_scan_bytes=partition_scan_bytes)
    rootfs_types = tuple(sorted({entry.kind for entry in layout if entry.kind not in _CONTAINER_KINDS}))

    return FirmwareInventory(
        source_sha256=source_sha256,
        rootfs=str(root),
        architectures=architectures,
        bootloader_clues=bootloader,
        kernel_clues=kernel,
        rootfs_types=rootfs_types,
        os_clues=os_clues,
        distribution=distribution,
        busybox=busybox,
        web_servers=roles["web-server"],
        rtsp_servers=roles["rtsp-server"],
        crypto_components=roles["crypto"],
        ssh_components=roles["ssh"],
        init_scripts=rootfs.init_scripts,
        services=rootfs.services,
        shared_libraries=rootfs.libraries,
        package_manifests=rootfs.package_manifests,
        certificates=rootfs.certificates,
        trust_stores=trust_stores,
        build_metadata=metadata,
        partition_layout=layout,
        components=sbom,
        warnings=tuple(dict.fromkeys(warnings)),
        truncated=walk.truncated or rootfs.truncated,
    )


# ------------------------------------------------------------------- pieces
def _architecture_profiles(elves: tuple[ELFInfo, ...]) -> tuple[ArchitectureProfile, ...]:
    counts: Counter[tuple[str, str, int]] = Counter()
    for entry in elves:
        if not entry.architecture:
            continue
        counts[(entry.architecture, entry.endianness or "unknown", entry.bits)] += 1
    return tuple(
        ArchitectureProfile(
            architecture=architecture,
            endianness=endianness,
            elf_class=bits,
            binaries=count,
        )
        for (architecture, endianness, bits), count in sorted(counts.items())
    )


def _boot_and_kernel_clues(files: tuple[Path, ...], root: Path) -> tuple[tuple[str, ...], tuple[str, ...]]:
    bootloader: dict[str, None] = {}
    kernel: dict[str, None] = {}
    for path in files:
        relative = _relative(path, root)
        name = path.name.lower()
        parts = PurePosixPath(relative).parts
        if name in _BOOTLOADER_TOKENS or any(token in name for token in ("u-boot", "uboot")):
            bootloader[relative] = None
        if name in _KERNEL_TOKENS or name.startswith("vmlinu") or ("modules" in parts and "lib" in parts):
            kernel[relative] = None
            continue
        head = _head(path, 64)
        if head.startswith(b"\x27\x05\x19\x56"):
            bootloader[relative] = None
        elif head[:2] == b"\x1f\x8b" and ("kernel" in name or "image" in name):
            kernel[relative] = None
    return tuple(sorted(bootloader)), tuple(sorted(kernel))


def _metadata(root: Path, files: tuple[Path, ...]) -> tuple[tuple[str, str], ...]:
    """Parse key/value metadata out of known text files (never executed)."""
    entries: dict[tuple[str, str], None] = {}
    by_relative = {_relative(path, root): path for path in files}
    for relative in _METADATA_FILES:
        path = by_relative.get(relative)
        if path is None:
            continue
        text = _read_text(path)
        for line in text.splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            match = _KEY_VALUE_RE.match(stripped)
            if match:
                key = match.group("key").strip()
                value = match.group("value").strip().strip("\"'")
            else:
                key, _, value = stripped.partition(":")
                key, value = key.strip(), value.strip()
            if key and value:
                entries[(key, value)] = None
    # Compiler/build strings embedded in ELF binaries are real evidence too.
    scanned = 0
    for path in files:
        if not _looks_like_elf(path):
            continue
        scanned += 1
        head = _head(path, _MAX_CLUE_BYTES)
        gcc = _GCC_VERSION_RE.search(head)
        if gcc:
            entries[("GCC", gcc.group(1).decode("ascii", "replace"))] = None
        if scanned >= 20:
            break
    return tuple(sorted(entries))


def _distribution(metadata: tuple[tuple[str, str], ...]) -> str:
    values = dict(metadata)
    for key in ("PRETTY_NAME", "DISTRIB_DESCRIPTION", "VERSION", "ID", "DISTRIB_ID"):
        value = values.get(key, "").strip()
        if value:
            return value
    return ""


def _busybox(root: Path, files: tuple[Path, ...], *, max_listed: int) -> BusyBoxInfo:
    busybox_paths = [path for path in files if path.name.lower() == "busybox"]
    if not busybox_paths:
        return BusyBoxInfo()
    applets: dict[str, None] = {}
    evidence: dict[str, None] = {}
    version = ""
    for path in busybox_paths:
        relative = _relative(path, root)
        evidence[relative] = None
        data = _head(path, _MAX_BUSYBOX_BYTES)
        match = _BUSYBOX_VERSION_RE.search(data)
        if match and not version:
            version = match.group(1).decode("ascii", "replace")
        for token in _NUL_TOKEN_RE.findall(data):
            name = token.decode("ascii", "replace")
            if name in BUSYBOX_APPLETS:
                applets[name] = None
    # Applet links are the strongest evidence: /bin/ls -> busybox.
    inodes = {_inode(path) for path in busybox_paths}
    for path in files:
        if path in busybox_paths:
            continue
        if _inode(path) in inodes:
            applets[path.name] = None
            evidence[_relative(path, root)] = None
    for name, relative_link in _symlinks_to_busybox(root, max_listed=max_listed):
        applets[name] = None
        evidence[relative_link] = None
    return BusyBoxInfo(
        present=True,
        version=version,
        version_uncertain=not version,
        applets=tuple(sorted(applets)[:max_listed]),
        evidence_paths=tuple(sorted(evidence)[:max_listed]),
    )


def _symlinks_to_busybox(root: Path, *, max_listed: int) -> list[tuple[str, str]]:
    """Return ``(name, relative_link_path)`` for symlinks that target busybox."""
    found: list[tuple[str, str]] = []
    stack: list[Path] = [root]
    seen_dirs = 0
    while stack and len(found) < max_listed and seen_dirs < max_listed:
        directory = stack.pop()
        seen_dirs += 1
        try:
            with os.scandir(directory) as iterator:
                entries = sorted(iterator, key=lambda entry: entry.name)
        except OSError:
            continue
        for entry in entries:
            try:
                if entry.is_symlink():
                    target = os.readlink(entry.path)
                    if PurePosixPath(target).name.lower() == "busybox":
                        found.append((entry.name, _relative(Path(entry.path), root)))
                elif entry.is_dir(follow_symlinks=False):
                    stack.append(Path(entry.path))
            except OSError:
                continue
    return found


def _component_roles(
    components: tuple[SBOMComponent, ...],
    rootfs: RootfsInventory,
    root: Path,
) -> dict[str, tuple[ComponentEvidence, ...]]:
    buckets: dict[str, dict[tuple[str, str, str], ComponentEvidence]] = {
        role: {} for role, _ in _COMPONENT_ROLES
    }

    def add(role: str, item: ComponentEvidence) -> None:
        key = (item.name.lower(), item.version, item.evidence_path)
        buckets[role].setdefault(key, item)

    for component in components:
        role = _role_for_name(component.name)
        if role is None:
            continue
        add(
            role,
            ComponentEvidence(
                name=component.name,
                version=component.version,
                evidence_path=component.evidence_path,
                detection_method=component.detection_method,
                version_confidence=component.version_confidence,
            ),
        )
    for relative in rootfs.binaries:
        name = PurePosixPath(relative).name
        role = _role_for_name(name)
        if role is None:
            continue
        add(
            role,
            ComponentEvidence(
                name=name,
                version="",
                evidence_path=relative,
                detection_method="elf-filename",
                version_confidence="unknown",
            ),
        )
    for relative in rootfs.libraries:
        name = PurePosixPath(relative).name
        role = _role_for_name(name)
        if role is None:
            continue
        add(
            role,
            ComponentEvidence(
                name=name,
                version="",
                evidence_path=relative,
                detection_method="shared-library-filename",
                version_confidence="uncertain",
            ),
        )
    return {
        role: tuple(
            sorted(
                items.values(),
                key=lambda item: (item.name.lower(), item.version, item.evidence_path),
            )
        )
        for role, items in buckets.items()
    }


def _role_for_name(name: str) -> str | None:
    normalized = re.sub(r"[^a-z0-9]+", "", name.lower())
    if not normalized:
        return None
    for role, fragments in _COMPONENT_ROLES:
        if any(fragment in normalized for fragment in fragments):
            return role
    return None


def _trust_stores(root: Path, files: tuple[Path, ...], *, max_listed: int) -> tuple[str, ...]:
    found: dict[str, None] = {}
    for path in files:
        relative = _relative(path, root)
        if path.name.lower() in _TRUST_STORE_NAMES or any(
            relative == prefix or relative.startswith(prefix + "/") for prefix in _TRUST_STORE_PREFIXES
        ):
            found[relative] = None
            if len(found) >= max_listed:
                break
    return tuple(sorted(found))


# ------------------------------------------------------------------- image scan
def scan_partition_layout(
    image_path: str | Path,
    *,
    max_scan_bytes: int = DEFAULT_PARTITION_SCAN,
) -> tuple[PartitionEntry, ...]:
    """Find filesystem/container signatures in the first ``max_scan_bytes``.

    The scan is bounded and read-only.  Offsets are absolute in the file, so a
    later extraction step can map each entry back to its source bytes.
    """
    path = Path(image_path)
    if not path.is_file():
        return ()
    found: dict[int, PartitionEntry] = {}
    processed = 0
    tail = b""
    base = 0
    try:
        with open(path, "rb") as handle:
            while processed < max_scan_bytes:
                chunk = handle.read(min(_SCAN_CHUNK, max_scan_bytes - processed))
                if not chunk:
                    break
                data = tail + chunk
                data_base = base - len(tail)
                for magic, kind in _PARTITION_MAGICS:
                    start = 0
                    while True:
                        index = data.find(magic, start)
                        if index < 0:
                            break
                        offset = data_base + index
                        if offset >= 0:
                            found.setdefault(
                                offset,
                                PartitionEntry(offset=offset, kind=kind, magic=magic.hex()),
                            )
                        start = index + 1
                start = 0
                while True:
                    index = data.find(_EXT_SB_MAGIC, start)
                    if index < 0:
                        break
                    offset = data_base + index
                    superblock = offset - 1080
                    if superblock >= 0 and superblock % 1024 == 0:
                        found.setdefault(
                            superblock,
                            PartitionEntry(
                                offset=superblock,
                                kind="ext2/3/4 filesystem",
                                magic=_EXT_SB_MAGIC.hex(),
                            ),
                        )
                    start = index + 1
                base += len(chunk)
                processed += len(chunk)
                tail = data[-_MAX_OVERLAP:] if _MAX_OVERLAP else b""
    except OSError:
        return ()
    return tuple(found[offset] for offset in sorted(found))


# ------------------------------------------------------------------- helpers
def _relative(path: Path, root: Path) -> str:
    try:
        return path.relative_to(root).as_posix()
    except ValueError:
        return path.name


def _head(path: Path, limit: int) -> bytes:
    try:
        return read_head(path, limit)
    except OSError:
        return b""


def _read_text(path: Path) -> str:
    return _head(path, _MAX_CLUE_BYTES).decode("utf-8", errors="replace")


def _inode(path: Path) -> tuple[int, int] | None:
    try:
        stat = path.stat()
    except OSError:
        return None
    return (stat.st_dev, stat.st_ino)


def _looks_like_elf(path: Path) -> bool:
    return _head(path, 4) == b"\x7fELF"


__all__ = [
    "BUSYBOX_APPLETS",
    "DEFAULT_MAX_BYTES",
    "DEFAULT_MAX_FILES",
    "DEFAULT_PARTITION_SCAN",
    "ArchitectureProfile",
    "BusyBoxInfo",
    "ComponentEvidence",
    "FirmwareInventory",
    "PartitionEntry",
    "build_firmware_inventory",
    "scan_partition_layout",
]
