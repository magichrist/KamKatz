"""Static ELF inventory for extracted firmware.

Headers are parsed directly with :mod:`struct` from a bounded read of each
file, so ``readelf`` is never required and nothing is executed.  The inventory
answers the questions that matter for a camera/NVR firmware image: which
architectures and ABI widths are present, what libraries and interpreters the
binaries expect, and which binaries were built without common hardening.
"""

from __future__ import annotations

import hashlib
import struct
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ._paths import walk_files

#: ELF magic, shared with the artifact sniffer.
ELF_MAGIC = b"\x7fELF"

#: e_machine -> architecture name (the ones embedded firmware actually uses,
#: with a generic fallback for anything else).
ELF_MACHINE_NAMES: dict[int, str] = {
    0: "none",
    2: "sparc",
    3: "x86",
    4: "m68k",
    8: "mips",
    20: "ppc",
    21: "ppc64",
    22: "s390",
    40: "arm",
    42: "sh",
    43: "sparcv9",
    50: "ia64",
    62: "x86_64",
    93: "arc",
    183: "aarch64",
    243: "riscv",
    258: "loongarch",
}

_ELF_CLASS = {1: 32, 2: 64}
_ELF_DATA = {1: "little", 2: "big"}
_ELF_TYPES = {0: "none", 1: "rel", 2: "exec", 3: "shared", 4: "core"}

PT_LOAD = 1
PT_DYNAMIC = 2
PT_INTERP = 3
PT_GNU_STACK = 0x6474E551
PT_GNU_RELRO = 0x6474E552
PF_X = 0x1

DT_NULL = 0
DT_NEEDED = 1
DT_STRTAB = 5
DT_SONAME = 14
DT_RPATH = 15
DT_BIND_NOW = 24
DT_RUNPATH = 29
DT_FLAGS = 30
DT_FLAGS_1 = 0x6FFFFFFB
DF_BIND_NOW = 0x8
DF_1_NOW = 0x1

SHT_SYMTAB = 2
SHT_DYNSYM = 11

#: Upper bound for one ELF file read into memory (headers are tiny, but the
#: dynamic string table can sit anywhere in the file).
DEFAULT_MAX_ELF_SIZE = 64 * 1024 * 1024
#: Upper bound for the dynamic string table slice.
_MAX_DYNSTR = 1024 * 1024


@dataclass(frozen=True, slots=True)
class HardeningHints:
    """Cheaply detectable hardening properties of one ELF binary.

    Values are ``"enabled"``/``"disabled"``/``"unknown"`` (``relro`` adds
    ``"partial"``/``"full"``, ``canary`` uses ``"present"``/``"absent"``).
    These are header-level hints, not a proof of exploitability.
    """

    nx: str = "unknown"
    pie: str = "unknown"
    relro: str = "unknown"
    canary: str = "unknown"

    def to_dict(self) -> dict[str, str]:
        return {"nx": self.nx, "pie": self.pie, "relro": self.relro, "canary": self.canary}


@dataclass(frozen=True, slots=True)
class ELFInfo:
    """One parsed ELF file; ``path`` is stored as it was walked."""

    path: str
    architecture: str = ""
    bits: int = 0
    endianness: str = ""
    type: str = ""
    interpreter: str = ""
    needed_libraries: tuple[str, ...] = ()
    rpath: str = ""
    runpath: str = ""
    symbols_count: int = 0
    stripped: bool = True
    sha256: str = ""
    hardening: HardeningHints = field(default_factory=HardeningHints)

    def to_dict(self) -> dict[str, Any]:
        return {
            "path": self.path,
            "architecture": self.architecture,
            "bits": self.bits,
            "endianness": self.endianness,
            "type": self.type,
            "interpreter": self.interpreter,
            "needed_libraries": list(self.needed_libraries),
            "rpath": self.rpath,
            "runpath": self.runpath,
            "symbols_count": self.symbols_count,
            "stripped": self.stripped,
            "sha256": self.sha256,
            "hardening": self.hardening.to_dict(),
        }


@dataclass(frozen=True, slots=True)
class ELFHeader:
    """The parts of the ELF file header this module needs."""

    bits: int
    endianness: str
    e_type: int
    e_machine: int
    phoff: int
    shoff: int
    phentsize: int
    phnum: int
    shentsize: int
    shnum: int


@dataclass(frozen=True, slots=True)
class _Segment:
    p_type: int
    p_offset: int
    p_vaddr: int
    p_filesz: int
    p_flags: int


@dataclass(frozen=True, slots=True)
class _Section:
    sh_type: int
    sh_size: int
    sh_entsize: int


def parse_elf_header(data: bytes) -> ELFHeader | None:
    """Parse the ELF file header, or return ``None`` when the bytes are not one."""
    if len(data) < 20 or not data.startswith(ELF_MAGIC):
        return None
    bits = _ELF_CLASS.get(data[4])
    endianness = _ELF_DATA.get(data[5])
    if bits is None or endianness is None:
        return None
    order = "<" if endianness == "little" else ">"
    try:
        if bits == 64:
            if len(data) < 64:
                return None
            (
                e_type,
                e_machine,
                _version,
                _entry,
                phoff,
                shoff,
                _flags,
                _ehsize,
                phentsize,
                phnum,
                shentsize,
                shnum,
                _shstrndx,
            ) = struct.unpack_from(order + "HHIQQQIHHHHHH", data, 16)
        else:
            if len(data) < 52:
                return None
            (
                e_type,
                e_machine,
                _version,
                _entry,
                phoff,
                shoff,
                _flags,
                _ehsize,
                phentsize,
                phnum,
                shentsize,
                shnum,
                _shstrndx,
            ) = struct.unpack_from(order + "HHIIIIIHHHHHH", data, 16)
    except struct.error:
        return None
    return ELFHeader(
        bits=bits,
        endianness=endianness,
        e_type=e_type,
        e_machine=e_machine,
        phoff=phoff,
        shoff=shoff,
        phentsize=phentsize,
        phnum=phnum,
        shentsize=shentsize,
        shnum=shnum,
    )


def inspect_elf(path: str | Path, *, max_size: int = DEFAULT_MAX_ELF_SIZE) -> ELFInfo | None:
    """Parse one file into an :class:`ELFInfo`, or ``None`` when it is not an ELF.

    The file is read, never mapped executable and never run.  Corrupt or
    truncated structures degrade to empty fields instead of raising.
    """
    path = Path(path)
    try:
        with open(path, "rb") as handle:
            head = handle.read(4)
            if head != ELF_MAGIC:
                return None
            handle.seek(0)
            data = handle.read(max_size)
        sha256 = _sha256_file(path)
    except OSError:
        return None
    header = parse_elf_header(data)
    if header is None:
        return None
    order = "<" if header.endianness == "little" else ">"
    segments = _segments(header, data, order)
    sections = _sections(header, data, order)
    dynamic = _dynamic_entries(header, data, order, segments)
    dynstr = _dynamic_strings(header, segments, dynamic, data)
    needed = tuple(
        name for tag, value in dynamic if tag == DT_NEEDED and (name := _cstring(dynstr, value))
    )
    rpath = ":".join(
        name for tag, value in dynamic if tag == DT_RPATH and (name := _cstring(dynstr, value))
    )
    runpath = ":".join(
        name for tag, value in dynamic if tag == DT_RUNPATH and (name := _cstring(dynstr, value))
    )
    interpreter = next(
        (
            _decode(data[segment.p_offset : segment.p_offset + segment.p_filesz])
            for segment in segments
            if segment.p_type == PT_INTERP and segment.p_offset + segment.p_filesz <= len(data)
        ),
        "",
    )
    symbols = sum(
        section.sh_size // section.sh_entsize
        for section in sections
        if section.sh_type in (SHT_SYMTAB, SHT_DYNSYM) and section.sh_entsize
    )
    has_symtab = any(section.sh_type == SHT_SYMTAB for section in sections)
    has_interp = any(segment.p_type == PT_INTERP for segment in segments)
    has_soname = any(tag == DT_SONAME for tag, _value in dynamic)
    elf_type = _elf_type(header.e_type, has_interp, has_soname)
    return ELFInfo(
        path=str(path),
        architecture=ELF_MACHINE_NAMES.get(header.e_machine, f"machine-{header.e_machine}"),
        bits=header.bits,
        endianness=header.endianness,
        type=elf_type,
        interpreter=interpreter,
        needed_libraries=needed,
        rpath=rpath,
        runpath=runpath,
        symbols_count=symbols,
        stripped=not has_symtab,
        sha256=sha256,
        hardening=_hardening(header, segments, dynamic, dynstr, elf_type),
    )


def inventory_elf(
    root: str | Path,
    *,
    max_files: int = 50_000,
    max_bytes: int = 4 * 1024**3,
    max_size: int = DEFAULT_MAX_ELF_SIZE,
) -> list[ELFInfo]:
    """Inventory every ELF file under ``root`` (a directory or a single file).

    The walk is bounded and never follows symlinks; non-ELF and corrupt files
    are skipped.  Results are sorted by path for deterministic reports.
    """
    root = Path(root)
    if root.is_file():
        candidates: tuple[Path, ...] = (root,)
    else:
        candidates = walk_files(root, max_files=max_files, max_bytes=max_bytes).files
    inventory: list[ELFInfo] = []
    for path in candidates:
        info = inspect_elf(path, max_size=max_size)
        if info is not None:
            inventory.append(info)
    return sorted(inventory, key=lambda item: item.path)


def summarize_elf_inventory(inventory: list[ELFInfo] | tuple[ELFInfo, ...]) -> dict[str, Any]:
    """Counts by architecture, bit width, type and hardening state."""
    entries = list(inventory)
    by_architecture = Counter(entry.architecture for entry in entries)
    by_bits = Counter(str(entry.bits) for entry in entries)
    by_type = Counter(entry.type for entry in entries)
    hardening = {
        "nx_enabled": sum(1 for entry in entries if entry.hardening.nx == "enabled"),
        "nx_disabled": sum(1 for entry in entries if entry.hardening.nx == "disabled"),
        "pie_enabled": sum(1 for entry in entries if entry.hardening.pie == "enabled"),
        "full_relro": sum(1 for entry in entries if entry.hardening.relro == "full"),
        "canary_present": sum(1 for entry in entries if entry.hardening.canary == "present"),
    }
    return {
        "total": len(entries),
        "by_architecture": dict(sorted(by_architecture.items())),
        "by_bits": dict(sorted(by_bits.items())),
        "by_type": dict(sorted(by_type.items())),
        "hardening": hardening,
    }


# ------------------------------------------------------------------ internals
def _segments(header: ELFHeader, data: bytes, order: str) -> list[_Segment]:
    segments: list[_Segment] = []
    for index in range(header.phnum):
        offset = header.phoff + index * header.phentsize
        try:
            if header.bits == 64:
                p_type, p_flags, p_offset, p_vaddr, _paddr, p_filesz, _memsz, _align = (
                    struct.unpack_from(order + "IIQQQQQQ", data, offset)
                )
            else:
                p_type, p_offset, p_vaddr, _paddr, p_filesz, _memsz, p_flags, _align = (
                    struct.unpack_from(order + "IIIIIIII", data, offset)
                )
        except struct.error:
            break
        segments.append(
            _Segment(
                p_type=p_type,
                p_offset=p_offset,
                p_vaddr=p_vaddr,
                p_filesz=p_filesz,
                p_flags=p_flags,
            )
        )
    return segments


def _sections(header: ELFHeader, data: bytes, order: str) -> list[_Section]:
    sections: list[_Section] = []
    for index in range(header.shnum):
        offset = header.shoff + index * header.shentsize
        try:
            if header.bits == 64:
                (_name, sh_type, _flags, _addr, _offset, sh_size, _link, _info, _align, sh_entsize) = (
                    struct.unpack_from(order + "IIQQQQIIQQ", data, offset)
                )
            else:
                (_name, sh_type, _flags, _addr, _offset, sh_size, _link, _info, _align, sh_entsize) = (
                    struct.unpack_from(order + "IIIIIIIIII", data, offset)
                )
        except struct.error:
            break
        sections.append(_Section(sh_type=sh_type, sh_size=sh_size, sh_entsize=sh_entsize))
    return sections


def _dynamic_entries(
    header: ELFHeader, data: bytes, order: str, segments: list[_Segment]
) -> list[tuple[int, int]]:
    dynamic = next((segment for segment in segments if segment.p_type == PT_DYNAMIC), None)
    if dynamic is None:
        return []
    entry_size = 16 if header.bits == 64 else 8
    fmt = order + ("qQ" if header.bits == 64 else "iI")
    entries: list[tuple[int, int]] = []
    for index in range(dynamic.p_filesz // entry_size):
        offset = dynamic.p_offset + index * entry_size
        try:
            tag, value = struct.unpack_from(fmt, data, offset)
        except struct.error:
            break
        if tag == DT_NULL:
            break
        entries.append((tag, value))
    return entries


def _dynamic_strings(
    header: ELFHeader, segments: list[_Segment], dynamic: list[tuple[int, int]], data: bytes
) -> bytes:
    strtab_vaddr = next((value for tag, value in dynamic if tag == DT_STRTAB), None)
    if strtab_vaddr is None:
        return b""
    for segment in segments:
        if (
            segment.p_type == PT_LOAD
            and segment.p_vaddr <= strtab_vaddr < segment.p_vaddr + segment.p_filesz
        ):
            offset = strtab_vaddr - segment.p_vaddr + segment.p_offset
            if 0 <= offset < len(data):
                return data[offset : offset + _MAX_DYNSTR]
    return b""


def _cstring(blob: bytes, index: int) -> str:
    if not blob or index < 0 or index >= len(blob):
        return ""
    end = blob.find(b"\x00", index)
    if end < 0:
        end = len(blob)
    return _decode(blob[index:end])


def _decode(raw: bytes) -> str:
    return raw.split(b"\x00", 1)[0].decode("utf-8", errors="replace").strip()


def _elf_type(e_type: int, has_interp: bool, has_soname: bool) -> str:
    if e_type == 3:  # ET_DYN
        if has_interp:
            return "exec"  # PIE executable
        return "lib" if has_soname else "shared"
    return _ELF_TYPES.get(e_type, "unknown")


def _hardening(
    header: ELFHeader,
    segments: list[_Segment],
    dynamic: list[tuple[int, int]],
    dynstr: bytes,
    elf_type: str,
) -> HardeningHints:
    stack = next((segment for segment in segments if segment.p_type == PT_GNU_STACK), None)
    nx = "unknown" if stack is None else "disabled" if stack.p_flags & PF_X else "enabled"
    has_interp = any(segment.p_type == PT_INTERP for segment in segments)
    if elf_type in ("lib", "shared"):
        pie = "not-applicable"
    elif header.e_type == 3 and has_interp:
        pie = "enabled"
    elif header.e_type == 2:
        pie = "disabled"
    else:
        pie = "unknown"
    bind_now = (
        any(tag in (DT_BIND_NOW,) for tag, _value in dynamic)
        or any(tag == DT_FLAGS and value & DF_BIND_NOW for tag, value in dynamic)
        or any(tag == DT_FLAGS_1 and value & DF_1_NOW for tag, value in dynamic)
    )
    if not any(segment.p_type == PT_GNU_RELRO for segment in segments):
        relro = "none"
    elif bind_now:
        relro = "full"
    else:
        relro = "partial"
    canary = ("present" if b"__stack_chk_fail" in dynstr else "absent") if dynstr else "unknown"
    return HardeningHints(nx=nx, pie=pie, relro=relro, canary=canary)


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        while chunk := handle.read(1024 * 1024):
            digest.update(chunk)
    return digest.hexdigest()


__all__ = [
    "DEFAULT_MAX_ELF_SIZE",
    "ELF_MACHINE_NAMES",
    "ELF_MAGIC",
    "ELFHeader",
    "ELFInfo",
    "HardeningHints",
    "inspect_elf",
    "inventory_elf",
    "parse_elf_header",
    "summarize_elf_inventory",
]
