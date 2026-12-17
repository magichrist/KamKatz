"""ELF header parsing and inventory, using synthetic ELF fixtures built in-test.

The fixtures are assembled byte-by-byte with :mod:`struct`, so the tests run on
any host (no cross-compiler, no readelf) and never execute anything.
"""

from __future__ import annotations

import hashlib
import struct
from pathlib import Path

from kamkatz.firmware.elf_inventory import (
    ELFInfo,
    HardeningHints,
    inspect_elf,
    inventory_elf,
    parse_elf_header,
    summarize_elf_inventory,
)

PT_LOAD = 1
PT_DYNAMIC = 2
PT_INTERP = 3
PT_GNU_STACK = 0x6474E551
PT_GNU_RELRO = 0x6474E552


def _ident(bits: int, endian: str) -> bytes:
    return b"\x7fELF" + bytes([2 if bits == 64 else 1, 1 if endian == "little" else 2, 1]) + b"\x00" * 9


def _build_elf64(
    *,
    machine: int = 40,
    e_type: int = 3,
    interp: str | None = "/lib/ld-linux.so.3",
    needed: tuple[str, ...] = ("libc.so.6",),
    rpath: str | None = None,
    runpath: str | None = None,
    soname: str | None = None,
    canary: bool = False,
    nx: bool = True,
    relro: bool = False,
    bind_now: bool = False,
    dynsym_count: int = 0,
) -> bytes:
    """Assemble a little-endian ELF64 with optional dynamic metadata."""
    dynstr = b"\x00"
    string_offsets: dict[str, int] = {}

    def add_string(value: str) -> int:
        nonlocal dynstr
        if value not in string_offsets:
            string_offsets[value] = len(dynstr)
            dynstr += value.encode() + b"\x00"
        return string_offsets[value]

    needed_offsets = [add_string(name) for name in needed]
    rpath_offset = add_string(rpath) if rpath else None
    runpath_offset = add_string(runpath) if runpath else None
    soname_offset = add_string(soname) if soname else None
    if canary:
        add_string("__stack_chk_fail")

    interp_bytes = (interp.encode() + b"\x00") if interp else b""
    phnum = 2 + (1 if interp_bytes else 0) + 1 + (1 if relro else 0)
    phoff = 64
    cursor = phoff + phnum * 56
    interp_offset = cursor
    cursor += len(interp_bytes)
    dynstr_offset = cursor
    cursor += len(dynstr)

    entries: list[tuple[int, int]] = [(5, dynstr_offset)]  # DT_STRTAB
    entries += [(1, offset) for offset in needed_offsets]  # DT_NEEDED
    if rpath_offset is not None:
        entries.append((15, rpath_offset))
    if runpath_offset is not None:
        entries.append((29, runpath_offset))
    if soname_offset is not None:
        entries.append((14, soname_offset))
    if bind_now:
        entries.append((30, 0x8))  # DT_FLAGS | DF_BIND_NOW
    entries.append((0, 0))
    dynamic = b"".join(struct.pack("<qQ", tag, value) for tag, value in entries)
    dynamic_offset = cursor
    cursor += len(dynamic)
    dynsym_offset = cursor
    dynsym_size = dynsym_count * 16
    cursor += dynsym_size
    shoff = cursor
    total = shoff + (64 if dynsym_count else 0)

    phdrs = [
        struct.pack("<IIQQQQQQ", PT_LOAD, 5, 0, 0, 0, total, total, 0),
    ]
    if interp_bytes:
        phdrs.append(
            struct.pack(
                "<IIQQQQQQ",
                PT_INTERP,
                4,
                interp_offset,
                interp_offset,
                interp_offset,
                len(interp_bytes),
                len(interp_bytes),
                1,
            )
        )
    phdrs.append(
        struct.pack(
            "<IIQQQQQQ",
            PT_DYNAMIC,
            6,
            dynamic_offset,
            dynamic_offset,
            dynamic_offset,
            len(dynamic),
            len(dynamic),
            8,
        )
    )
    phdrs.append(struct.pack("<IIQQQQQQ", PT_GNU_STACK, 6 if nx else 7, 0, 0, 0, 0, 0, 16))
    if relro:
        phdrs.append(struct.pack("<IIQQQQQQ", PT_GNU_RELRO, 4, 0, 0, 0, 0, 0, 0))

    header = _ident(64, "little") + struct.pack(
        "<HHIQQQIHHHHHH",
        e_type,
        machine,
        1,
        0,
        phoff,
        shoff if dynsym_count else 0,
        0,
        64,
        56,
        phnum,
        64 if dynsym_count else 0,
        1 if dynsym_count else 0,
        0,
    )
    section = b""
    if dynsym_count:
        section = struct.pack("<IIQQQQIIQQ", 0, 11, 0, 0, dynsym_offset, dynsym_size, 0, 0, 0, 16)
    blob = header + b"".join(phdrs) + interp_bytes + dynstr + dynamic + b"\x00" * dynsym_size + section
    assert len(blob) == total
    return blob


def _build_elf32(*, machine: int = 8, endian: str = "big", e_type: int = 2) -> bytes:
    order = ">" if endian == "big" else "<"
    return _ident(32, endian) + struct.pack(
        order + "HHIIIIIHHHHHH", e_type, machine, 1, 0, 0, 0, 0, 52, 0, 0, 0, 0, 0
    )


def _write(path: Path, data: bytes, mode: int = 0o755) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    path.chmod(mode)
    return path


# ------------------------------------------------------------------ header parsing
def test_parse_header_elf64_arm() -> None:
    header = parse_elf_header(_build_elf64())
    assert header is not None
    assert header.bits == 64
    assert header.endianness == "little"
    assert header.e_machine == 40
    assert header.e_type == 3


def test_parse_header_elf32_mips_big_endian() -> None:
    header = parse_elf_header(_build_elf32())
    assert header is not None
    assert header.bits == 32
    assert header.endianness == "big"
    assert header.e_machine == 8


def test_parse_header_rejects_non_elf_and_truncated() -> None:
    assert parse_elf_header(b"not an elf at all") is None
    # Mach-O magic (macOS native binaries) is not ELF.
    assert parse_elf_header(b"\xcf\xfa\xed\xfe" + b"\x00" * 60) is None
    # ELF magic but a truncated header.
    assert parse_elf_header(b"\x7fELF\x02\x01\x01" + b"\x00" * 10) is None


# ------------------------------------------------------------------ inspect_elf
def test_inspect_elf64_extracts_dynamic_metadata(tmp_path: Path) -> None:
    data = _build_elf64(
        needed=("libc.so.6", "libpthread.so.0"),
        rpath="/opt/lib:/usr/lib",
        runpath="/usr/local/lib",
        canary=True,
        relro=True,
        bind_now=True,
        dynsym_count=3,
    )
    path = _write(tmp_path / "bin" / "daemon", data)
    info = inspect_elf(path)
    assert info is not None
    assert info.architecture == "arm"
    assert info.bits == 64
    assert info.endianness == "little"
    assert info.type == "exec"  # ET_DYN with PT_INTERP is a PIE executable
    assert info.interpreter == "/lib/ld-linux.so.3"
    assert info.needed_libraries == ("libc.so.6", "libpthread.so.0")
    assert info.rpath == "/opt/lib:/usr/lib"
    assert info.runpath == "/usr/local/lib"
    assert info.symbols_count == 3
    assert info.stripped is True  # only .dynsym, no .symtab
    assert info.sha256 == hashlib.sha256(data).hexdigest()
    assert info.hardening == HardeningHints(nx="enabled", pie="enabled", relro="full", canary="present")


def test_inspect_elf64_without_hardening(tmp_path: Path) -> None:
    data = _build_elf64(e_type=2, interp=None, nx=False, relro=False, canary=False)
    info = inspect_elf(_write(tmp_path / "bin" / "old-daemon", data))
    assert info is not None
    assert info.type == "exec"
    assert info.interpreter == ""
    assert info.hardening.nx == "disabled"
    assert info.hardening.pie == "disabled"
    assert info.hardening.relro == "none"
    assert info.hardening.canary == "absent"


def test_inspect_elf32_mips(tmp_path: Path) -> None:
    info = inspect_elf(_write(tmp_path / "bin" / "mipsd", _build_elf32()))
    assert info is not None
    assert info.architecture == "mips"
    assert info.bits == 32
    assert info.endianness == "big"
    assert info.type == "exec"
    assert info.needed_libraries == ()
    assert info.symbols_count == 0
    assert info.stripped is True
    assert info.hardening.nx == "unknown"


def test_inspect_elf_skips_non_elf_and_corrupt(tmp_path: Path) -> None:
    assert inspect_elf(_write(tmp_path / "notes.txt", b"hello world")) is None
    assert inspect_elf(_write(tmp_path / "broken", b"\x7fELF\x02\x01\x01" + b"\x00" * 8)) is None
    assert inspect_elf(tmp_path / "missing") is None


# ------------------------------------------------------------------ inventory
def test_inventory_elf_walks_a_tree(tmp_path: Path) -> None:
    _write(tmp_path / "bin" / "one", _build_elf64())
    _write(
        tmp_path / "usr" / "lib" / "libthing.so",
        _build_elf64(e_type=3, interp=None, soname="libthing.so"),
    )
    _write(tmp_path / "etc" / "config.txt", b"not an elf")
    inventory = inventory_elf(tmp_path)
    assert len(inventory) == 2
    assert all(isinstance(entry, ELFInfo) for entry in inventory)
    assert [entry.path for entry in inventory] == sorted(entry.path for entry in inventory)
    library = next(entry for entry in inventory if entry.path.endswith("libthing.so"))
    assert library.type == "lib"
    assert library.hardening.pie == "not-applicable"


def test_inventory_elf_single_file(tmp_path: Path) -> None:
    path = _write(tmp_path / "bin" / "one", _build_elf64())
    assert len(inventory_elf(path)) == 1


def test_inventory_elf_never_follows_symlinks(tmp_path: Path) -> None:
    outside = _write(tmp_path.parent / "outside-elf", _build_elf64())
    root = tmp_path / "rootfs"
    _write(root / "bin" / "real", _build_elf64())
    (root / "bin" / "link").symlink_to(outside)
    inventory = inventory_elf(root)
    assert len(inventory) == 1
    assert inventory[0].path.endswith("real")


def test_summarize_elf_inventory() -> None:
    inventory = [
        ELFInfo(
            path="/a",
            architecture="arm",
            bits=32,
            type="exec",
            hardening=HardeningHints(nx="enabled", pie="disabled", relro="partial", canary="absent"),
        ),
        ELFInfo(
            path="/b",
            architecture="arm",
            bits=32,
            type="lib",
            hardening=HardeningHints(nx="disabled", pie="not-applicable", relro="full", canary="present"),
        ),
        ELFInfo(
            path="/c",
            architecture="mips",
            bits=32,
            type="exec",
            hardening=HardeningHints(nx="enabled", pie="enabled", relro="full", canary="present"),
        ),
    ]
    summary = summarize_elf_inventory(inventory)
    assert summary["total"] == 3
    assert summary["by_architecture"] == {"arm": 2, "mips": 1}
    assert summary["by_bits"] == {"32": 3}
    assert summary["by_type"] == {"exec": 2, "lib": 1}
    assert summary["hardening"] == {
        "nx_enabled": 2,
        "nx_disabled": 1,
        "pie_enabled": 1,
        "full_relro": 2,
        "canary_present": 2,
    }
    assert summarize_elf_inventory([])["total"] == 0
