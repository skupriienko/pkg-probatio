"""Hermetic package archive relocation, symbol-closure, and normal-form prover."""

from __future__ import annotations

import io
import struct
import tarfile
import zipfile
import zlib
from pathlib import Path
from typing import Any

from pkg_probatio.contracts import (
    MAX_ARCHIVE_BYTES,
    MAX_EXPANSION_RATIO,
    MAX_STDIN_BYTES,
    finalize_receipt,
    invariant_contract,
    rule_contract,
    sha256_bytes,
    sha256_text,
)
from pkg_probatio.rust_bridge import invoke_kernel, register_python_fallback

DEFAULT_SYS_ALLOWLIST: tuple[str, ...] = (
    "libc.so.6",
    "libm.so.6",
    "libdl.so.2",
    "libpthread.so.0",
    "librt.so.1",
    "libgcc_s.so.1",
    "libstdc++.so.6",
    "ld-linux-x86-64.so.2",
    "ld-linux-aarch64.so.1",
    "libsystem.b.dylib",
    "libc++.1.dylib",
    "kernel32.dll",
    "ntdll.dll",
    "ucrtbase.dll",
    "msvcrt.dll",
    "advapi32.dll",
    "ws2_32.dll",
)

_BOMB_MIN_TRIGGER_BYTES = 65_536


class _DecompressionBombError(Exception):
    """Raised mid-stream when archive expansion violates 64 MiB or 32:1 bounds."""


def _has_drive_prefix(path: str) -> bool:
    return len(path) >= 2 and path[1] == ":"


def _is_unsafe_member_path(path: str) -> bool:
    if not path or path.startswith(("/", "\\")) or "\\" in path:
        return True
    return _has_drive_prefix(path) or (".." in path.split("/"))


def _parent_depth(member_path: str) -> int:
    if "/" not in member_path:
        return 0
    parent = member_path.rsplit("/", 1)[0]
    return sum(1 for seg in parent.split("/") if seg and seg != ".")


def _is_escaping_link(member_path: str, target: str) -> bool:
    if not target or target.startswith(("/", "\\")) or _has_drive_prefix(target):
        return True
    depth = _parent_depth(member_path)
    for seg in target.split("/"):
        if seg == "..":
            depth -= 1
            if depth < 0:
                return True
        elif seg and seg != ".":
            depth += 1
    return False


def _extract_pyc_zlib_payloads(path: str, raw: bytes) -> bytes:
    """Decompress bounded inner zlib streams inside .pyc files if present."""
    if not path.lower().endswith(".pyc") or len(raw) < 18:
        return b""
    out = bytearray()
    for sig in (b"\x78\x9c", b"\x78\xda", b"\x78\x01"):
        _collect_zlib_matches(raw, sig, out)
    return bytes(out[:262_144])


def _collect_zlib_matches(raw: bytes, sig: bytes, out: bytearray) -> None:
    start = 0
    while True:
        idx = raw.find(sig, start)
        if idx < 0:
            return
        start = idx + 1
        try:
            dobj = zlib.decompressobj()
            chunk = dobj.decompress(raw[idx:], 262_144)
            if chunk and not dobj.unconsumed_tail:
                out.extend(chunk)
        except zlib.error:
            continue


def _check_header_bomb(uncomp_size: int, comp_ref: int) -> None:
    over_ratio = uncomp_size >= _BOMB_MIN_TRIGGER_BYTES and uncomp_size > MAX_EXPANSION_RATIO * max(
        comp_ref, 1
    )
    if uncomp_size > MAX_ARCHIVE_BYTES or over_ratio:
        raise _DecompressionBombError("archive header declared bomb ratio")


def _read_bounded_stream(
    reader: Any,
    *,
    compressed_ref: int,
    running_total: int,
) -> tuple[bytes, int]:
    """Read stream in 64 KiB blocks enforcing 64 MiB and 32:1 expansion caps."""
    chunks: list[bytes] = []
    total = running_total
    denom = max(compressed_ref, 1)
    while True:
        block = reader.read(65_536)
        if not block:
            break
        total += len(block)
        _check_header_bomb(total, denom)
        chunks.append(block)
    return b"".join(chunks), total


def _zip_entry_to_member(
    zf: zipfile.ZipFile,
    info: zipfile.ZipInfo,
    comp_total: int,
    total: int,
    record_digests: dict[str, str],
) -> tuple[dict[str, Any], int]:
    _check_header_bomb(info.file_size, info.compress_size)
    with zf.open(info, "r") as fh:
        data, new_total = _read_bounded_stream(fh, compressed_ref=comp_total, running_total=total)
    attr_hi = info.external_attr >> 16
    is_symlink = (attr_hi & 0o170000) == 0o120000
    mode = (attr_hi & 0o777) or 0o644
    link_target = data.decode("utf-8", errors="replace") if is_symlink else ""
    if info.filename.endswith("/RECORD") or info.filename == "RECORD":
        _parse_wheel_record(data.decode("utf-8", errors="replace"), record_digests)
    member = {
        "path": info.filename,
        "kind": "symlink" if is_symlink else "file",
        "link_target": link_target,
        "mode": mode,
        "uid": 0,
        "gid": 0,
        "mtime": 0,
        "data_hex": (b"" if is_symlink else data).hex(),
        "extra_scan_hex": _extract_pyc_zlib_payloads(info.filename, data).hex(),
        "declared_sha256": "",
    }
    return member, new_total


def _load_zip_members(raw_archive: bytes) -> list[dict[str, Any]]:
    total = 0
    comp_total = max(len(raw_archive), 1)
    members: list[dict[str, Any]] = []
    record_digests: dict[str, str] = {}
    with zipfile.ZipFile(io.BytesIO(raw_archive), "r") as zf:
        for info in zf.infolist():
            if not info.is_dir():
                member, total = _zip_entry_to_member(zf, info, comp_total, total, record_digests)
                members.append(member)
    for m in members:
        p = str(m["path"])
        if p in record_digests:
            m["declared_sha256"] = record_digests[p]
    return members


def _parse_wheel_record(text: str, out: dict[str, str]) -> None:
    for line in text.splitlines():
        parts = line.split(",")
        if len(parts) >= 2 and parts[1].startswith("sha256=") and len(parts[1]) == 71:
            out[parts[0]] = parts[1][7:]


def _tar_entry_to_member(
    tf: tarfile.TarFile,
    ti: tarfile.TarInfo,
    comp_total: int,
    total: int,
) -> tuple[dict[str, Any], int]:
    _check_header_bomb(ti.size, comp_total)
    data = b""
    kind = "file"
    link_target = ""
    new_total = total
    if ti.issym() or ti.islnk():
        kind = "symlink" if ti.issym() else "hardlink"
        link_target = ti.linkname
    else:
        extracted = tf.extractfile(ti)
        if extracted is not None:
            data, new_total = _read_bounded_stream(
                extracted, compressed_ref=comp_total, running_total=total
            )
    member = {
        "path": ti.name,
        "kind": kind,
        "link_target": link_target,
        "mode": (ti.mode & 0o777) or 0o644,
        "uid": ti.uid,
        "gid": ti.gid,
        "mtime": int(ti.mtime),
        "data_hex": data.hex(),
        "extra_scan_hex": _extract_pyc_zlib_payloads(ti.name, data).hex(),
        "declared_sha256": "",
    }
    return member, new_total


def _load_tar_members(raw_archive: bytes) -> list[dict[str, Any]]:
    total = 0
    comp_total = max(len(raw_archive), 1)
    members: list[dict[str, Any]] = []
    with tarfile.open(fileobj=io.BytesIO(raw_archive), mode="r:*") as tf:
        for ti in tf.getmembers():
            if not ti.isdir():
                member, total = _tar_entry_to_member(tf, ti, comp_total, total)
                members.append(member)
    return members


def _load_deb_members(raw_archive: bytes) -> list[dict[str, Any]]:
    """Extract data.tar* member from a Debian ar archive without filesystem writes."""
    pos = 8
    while pos + 60 <= len(raw_archive):
        hdr = raw_archive[pos : pos + 60]
        name = hdr[:16].decode("ascii", errors="replace").strip().rstrip("/")
        size_str = hdr[48:58].decode("ascii", errors="replace").strip()
        size = int(size_str) if size_str.isdigit() else 0
        body_start = pos + 60
        body_end = min(body_start + size, len(raw_archive))
        if name.startswith("data.tar"):
            return _load_tar_members(raw_archive[body_start:body_end])
        pos = body_end + (body_end % 2)
    return []


def load_archive_members(source: Path | bytes) -> list[dict[str, Any]]:
    """Parse archive bytes into bounded in-memory member records with zero extraction."""
    raw = source.read_bytes() if isinstance(source, Path) else source
    if len(raw) > MAX_ARCHIVE_BYTES:
        raise _DecompressionBombError("archive exceeds 64 MiB")
    if raw.startswith(b"!<arch>\n"):
        return _load_deb_members(raw)
    if raw.startswith((b"PK\x03\x04", b"PK\x05\x06")):
        return _load_zip_members(raw)
    return _load_tar_members(raw)


def _add_canonical_tar_member(
    out_tf: tarfile.TarFile,
    m: dict[str, Any],
    source_date_epoch: int,
) -> None:
    info = tarfile.TarInfo(name=str(m["path"]).lstrip("./"))
    info.uid = 0
    info.gid = 0
    info.uname = ""
    info.gname = ""
    info.mtime = min(int(m["mtime"]), source_date_epoch) if source_date_epoch >= 0 else 0
    info.mode = 0o755 if (int(m["mode"]) & 0o111) else 0o644
    kind = str(m["kind"])
    if kind in ("symlink", "hardlink"):
        info.type = tarfile.SYMTYPE if kind == "symlink" else tarfile.LNKTYPE
        info.linkname = str(m["link_target"])
        out_tf.addfile(info)
    else:
        data = bytes.fromhex(str(m["data_hex"]))
        info.size = len(data)
        out_tf.addfile(info, io.BytesIO(data))


def canonicalize_tar_bytes(raw_tar: bytes, *, source_date_epoch: int = 0) -> bytes:
    """Rewrite a tar archive into deterministic normal form (sorted, uid/gid=0, modes)."""
    clean_sorted = sorted(_load_tar_members(raw_tar), key=lambda m: str(m["path"]).lstrip("./"))
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as out_tf:
        for m in clean_sorted:
            _add_canonical_tar_member(out_tf, m, source_date_epoch)
    return buf.getvalue()


def _in_reloc_slot_py(
    slots: list[dict[str, Any]],
    member: str,
    pos: int,
    pat_len: int,
) -> bool:
    for sl in slots:
        st = int(sl.get("start", 0))
        ln = int(sl.get("length", 0))
        if str(sl.get("member", "")) == member and pos >= st and pos + pat_len <= st + ln:
            return True
    return False


def _find_outside_slots(
    haystack: bytes,
    needle: bytes,
    slots: list[dict[str, Any]],
    member: str,
    *,
    enforce_slots: bool,
) -> int | None:
    if not needle or len(haystack) < len(needle):
        return None
    start = 0
    while True:
        pos = haystack.find(needle, start)
        if pos < 0:
            return None
        if not (enforce_slots and _in_reloc_slot_py(slots, member, pos, len(needle))):
            return pos
        start = pos + 1


def _scan_member_prefixes_py(
    m: dict[str, Any],
    data: bytes,
    extra: bytes,
    prefixes: list[str],
    slots: list[dict[str, Any]],
) -> tuple[int, str, str] | None:
    path = str(m.get("path", ""))
    for p in prefixes:
        if not p:
            continue
        fwd, bwd = p.replace("\\", "/"), p.replace("/", "\\")
        patterns = (
            (fwd.encode("utf-8"), "utf-8"),
            (bwd.encode("utf-8"), "utf-8"),
            (fwd.encode("utf-16le"), "utf-16le"),
            (bwd.encode("utf-16le"), "utf-16le"),
        )
        for pat, enc in patterns:
            off = _find_outside_slots(data, pat, slots, path, enforce_slots=True)
            if off is not None:
                return off, p, enc
            off2 = _find_outside_slots(extra, pat, slots, path, enforce_slots=False)
            if off2 is not None:
                return off2, p, f"pyc-{enc}"
    return None


def _read_u16(buf: bytes, off: int, le: bool) -> int | None:
    if off < 0 or off + 2 > len(buf):
        return None
    val: int = struct.unpack("<H" if le else ">H", buf[off : off + 2])[0]
    return val


def _read_u32(buf: bytes, off: int, le: bool) -> int | None:
    if off < 0 or off + 4 > len(buf):
        return None
    val: int = struct.unpack("<I" if le else ">I", buf[off : off + 4])[0]
    return val


def _read_u64(buf: bytes, off: int, le: bool) -> int | None:
    if off < 0 or off + 8 > len(buf):
        return None
    val: int = struct.unpack("<Q" if le else ">Q", buf[off : off + 8])[0]
    return val


def _read_cstr(buf: bytes, off: int) -> str | None:
    if off < 0 or off > len(buf):
        return None
    tail = buf[off:]
    nul = tail.find(b"\x00")
    raw = tail[:nul] if nul >= 0 else tail
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return None


def _read_elf_layout_py(data: bytes, is64: bool, le: bool) -> tuple[int, int, int] | None:
    if is64:
        if len(data) < 64:
            return None
        phoff, phent, phnum = (
            _read_u64(data, 32, le),
            _read_u16(data, 54, le),
            _read_u16(data, 56, le),
        )
    else:
        phoff, phent, phnum = (
            _read_u32(data, 28, le),
            _read_u16(data, 42, le),
            _read_u16(data, 44, le),
        )
    if phoff is None or phent is None or phnum is None:
        return None
    return phoff, phent, phnum


def _parse_elf_py(data: bytes) -> tuple[list[str], list[str]]:
    if len(data) < 52 or data[4] not in (1, 2) or data[5] not in (1, 2):
        raise ValueError("invalid or truncated ELF header")
    is64 = data[4] == 2
    le = data[5] == 1
    layout = _read_elf_layout_py(data, is64, le)
    if layout is None:
        raise ValueError("truncated ELF layout")
    return _parse_elf_phdrs_py(data, is64, le, layout[0], layout[1], layout[2])


def _read_one_phdr_py(data: bytes, base: int, is64: bool, le: bool) -> tuple[int, int, int, int]:
    p_type = _read_u32(data, base, le) or 0
    if is64:
        return (
            p_type,
            _read_u64(data, base + 8, le) or 0,
            _read_u64(data, base + 16, le) or 0,
            _read_u64(data, base + 32, le) or 0,
        )
    return (
        p_type,
        _read_u32(data, base + 4, le) or 0,
        _read_u32(data, base + 8, le) or 0,
        _read_u32(data, base + 16, le) or 0,
    )


def _parse_elf_phdrs_py(
    data: bytes,
    is64: bool,
    le: bool,
    phoff: int,
    phentsize: int,
    phnum: int,
) -> tuple[list[str], list[str]]:
    min_ent = 56 if is64 else 32
    if (phnum > 0 and phentsize < min_ent) or (phoff + phnum * phentsize > len(data)):
        raise ValueError("ELF phdr table out of bounds")
    loads: list[tuple[int, int, int]] = []
    dyn_range: tuple[int, int] | None = None
    for i in range(phnum):
        p_type, p_offset, p_vaddr, p_filesz = _read_one_phdr_py(
            data, phoff + i * phentsize, is64, le
        )
        end = p_offset + p_filesz
        if end > len(data):
            raise ValueError("ELF segment out of bounds")
        if p_type == 1:
            loads.append((p_vaddr, p_offset, p_filesz))
        elif p_type == 2:
            dyn_range = (p_offset, end)
    if dyn_range is None:
        return [], []
    return _extract_elf_dynamic_py(data, is64, le, loads, data[dyn_range[0] : dyn_range[1]])


def _read_dyn_pair_py(dyn_slice: bytes, pos: int, is64: bool, le: bool) -> tuple[int, int]:
    if is64:
        return _read_u64(dyn_slice, pos, le) or 0, _read_u64(dyn_slice, pos + 8, le) or 0
    return _read_u32(dyn_slice, pos, le) or 0, _read_u32(dyn_slice, pos + 4, le) or 0


def _scan_dyn_tags_py(
    dyn_slice: bytes,
    is64: bool,
    le: bool,
) -> tuple[list[int], list[int], int | None, int]:
    step = 16 if is64 else 8
    needed_offs: list[int] = []
    rpath_offs: list[int] = []
    strtab_vaddr: int | None = None
    strsz = 0
    for pos in range(0, len(dyn_slice) - step + 1, step):
        tag, val = _read_dyn_pair_py(dyn_slice, pos, is64, le)
        if tag == 0:
            break
        if tag == 1:
            needed_offs.append(val)
        elif tag in (15, 29):
            rpath_offs.append(val)
        elif tag == 5:
            strtab_vaddr = val
        elif tag == 10:
            strsz = val
    return needed_offs, rpath_offs, strtab_vaddr, strsz


def _extract_elf_dynamic_py(
    data: bytes,
    is64: bool,
    le: bool,
    loads: list[tuple[int, int, int]],
    dyn_slice: bytes,
) -> tuple[list[str], list[str]]:
    needed_offs, rpath_offs, strtab_vaddr, strsz = _scan_dyn_tags_py(dyn_slice, is64, le)
    if strtab_vaddr is None:
        return [], []
    mapped = _map_vaddr_py(strtab_vaddr, loads)
    str_off = strtab_vaddr if mapped is None else mapped
    if str_off + strsz > len(data):
        raise ValueError("ELF strtab out of bounds")
    strtab = data[str_off : str_off + strsz]
    needed = [s for o in needed_offs if (s := _read_cstr(strtab, o))]
    rpaths = [
        part for o in rpath_offs if (s := _read_cstr(strtab, o)) for part in s.split(":") if part
    ]
    return needed, rpaths


def _map_vaddr_py(vaddr: int, loads: list[tuple[int, int, int]]) -> int | None:
    for lv, loff, lsz in loads:
        if lv <= vaddr < lv + lsz:
            return loff + (vaddr - lv)
    return None


_MACHO_LAYOUTS: dict[int, tuple[int, bool]] = {
    0xFEEDFACE: (28, False),
    0xCEFAEDFE: (28, True),
    0xFEEDFACF: (32, False),
    0xCFFAEDFE: (32, True),
}


def _parse_macho_cmd_py(
    cslice: bytes,
    cmd: int,
    le: bool,
    needed: list[str],
    rpaths: list[str],
) -> None:
    if cmd in (0x0C, 0x80000018, 0x8000001F):
        soff = _read_u32(cslice, 8, le)
        raw = _read_cstr(cslice, soff) if soff is not None else None
        if raw is None:
            raise ValueError("dylib name out of bounds")
        base = raw.rsplit("/", 1)[-1]
        if base:
            needed.append(base)
    elif cmd == 0x8000001C:
        soff = _read_u32(cslice, 8, le)
        raw = _read_cstr(cslice, soff) if soff is not None else None
        if raw is None:
            raise ValueError("rpath out of bounds")
        if raw:
            rpaths.append(raw)


def _parse_macho_py(data: bytes) -> tuple[list[str], list[str]]:
    magic = _read_u32(data, 0, False)
    if magic not in _MACHO_LAYOUTS:
        raise ValueError("unknown Mach-O magic")
    hdr_sz, le = _MACHO_LAYOUTS[magic]
    ncmds = _read_u32(data, 16, le)
    sizeofcmds = _read_u32(data, 20, le)
    if ncmds is None or sizeofcmds is None or hdr_sz + sizeofcmds > len(data):
        raise ValueError("Mach-O load commands out of bounds")
    cmds_end = hdr_sz + sizeofcmds
    pos = hdr_sz
    needed: list[str] = []
    rpaths: list[str] = []
    for _ in range(ncmds):
        cmd = _read_u32(data, pos, le)
        cmdsize = _read_u32(data, pos + 4, le)
        if cmd is None or cmdsize is None or cmdsize < 8 or pos + cmdsize > cmds_end:
            raise ValueError("invalid Mach-O cmdsize")
        _parse_macho_cmd_py(data[pos : pos + cmdsize], cmd, le, needed, rpaths)
        pos += cmdsize
    return needed, rpaths


def _is_non_text_byte(b: int) -> bool:
    return b == 0 or (b < 0x20 and b not in (9, 10, 13)) or b > 0x7E


def _is_pe_candidate_py(path: str, data: bytes) -> bool:
    if data[:2] != b"MZ":
        return False
    if path.lower().endswith((".exe", ".dll", ".pyd", ".sys")):
        return True
    return any(_is_non_text_byte(b) for b in data[:64])


def _parse_pe_py(data: bytes) -> tuple[list[str], list[str]]:
    pe_off = _read_u32(data, 0x3C, True)
    if len(data) < 64 or pe_off is None or data[pe_off : pe_off + 4] != b"PE\x00\x00":
        raise ValueError("missing PE signature")
    coff_off = pe_off + 4
    num_sec = _read_u16(data, coff_off + 2, True)
    opt_sz = _read_u16(data, coff_off + 16, True)
    opt_off = coff_off + 20
    if (
        num_sec is None
        or opt_sz is None
        or opt_sz < 2
        or opt_off + opt_sz + num_sec * 40 > len(data)
    ):
        raise ValueError("PE optional/section headers out of bounds")
    return _parse_pe_imports_py(data, opt_off, opt_sz, opt_off + opt_sz, num_sec), []


def _read_pe_sections_py(data: bytes, sec_off: int, num_sec: int) -> list[tuple[int, int, int]]:
    sections: list[tuple[int, int, int]] = []
    for i in range(num_sec):
        b = sec_off + i * 40
        vsz = _read_u32(data, b + 8, True) or 0
        vaddr = _read_u32(data, b + 12, True) or 0
        rsz = _read_u32(data, b + 16, True) or 0
        roff = _read_u32(data, b + 20, True) or 0
        if roff + rsz > len(data):
            raise ValueError("PE section raw data out of bounds")
        sections.append((vaddr, max(vsz, rsz), roff))
    return sections


def _scan_pe_import_table_py(
    data: bytes,
    pos: int,
    sections: list[tuple[int, int, int]],
) -> list[str]:
    needed: list[str] = []
    while pos + 20 <= len(data):
        name_rva = _read_u32(data, pos + 12, True) or 0
        ft = _read_u32(data, pos + 16, True) or 0
        if name_rva == 0 and ft == 0:
            break
        noff = _map_vaddr_py(name_rva, sections)
        dll = _read_cstr(data, noff) if noff is not None else None
        if dll is None:
            raise ValueError("PE DLL name invalid")
        if dll:
            needed.append(dll)
        pos += 20
    return needed


def _parse_pe_imports_py(
    data: bytes,
    opt_off: int,
    opt_sz: int,
    sec_off: int,
    num_sec: int,
) -> list[str]:
    magic_offsets = {0x10B: 96, 0x20B: 112}
    opt_magic = _read_u16(data, opt_off, True)
    if opt_magic not in magic_offsets:
        raise ValueError("unknown PE optional magic")
    dd_off = opt_off + magic_offsets[opt_magic]
    sections = _read_pe_sections_py(data, sec_off, num_sec)
    if dd_off + 16 > opt_off + opt_sz:
        return []
    imp_rva = _read_u32(data, dd_off + 8, True) or 0
    imp_sz = _read_u32(data, dd_off + 12, True) or 0
    if imp_rva == 0 or imp_sz == 0:
        return []
    pos = _map_vaddr_py(imp_rva, sections)
    if pos is None:
        raise ValueError("PE import RVA unmapped")
    return _scan_pe_import_table_py(data, pos, sections)


def _check_not_upx_py(data: bytes) -> None:
    if b"UPX!" in data:
        raise RuntimeError("UPX_PACKED")


def _inspect_binary_py(path: str, data: bytes) -> tuple[list[str], list[str]] | None:
    if data.startswith(b"\x7fELF"):
        _check_not_upx_py(data)
        try:
            return _parse_elf_py(data)
        except ValueError as exc:
            raise ValueError("malformed_elf_header") from exc
    if _read_u32(data, 0, False) in _MACHO_LAYOUTS:
        _check_not_upx_py(data)
        try:
            return _parse_macho_py(data)
        except ValueError as exc:
            raise ValueError("malformed_macho_header") from exc
    if _is_pe_candidate_py(path, data):
        _check_not_upx_py(data)
        try:
            return _parse_pe_py(data)
        except ValueError as exc:
            raise ValueError("malformed_pe_header") from exc
    return None


def _make_payload_resp(
    verdict: str,
    reason_code: str,
    nf_sha: str,
    witness: dict[str, Any],
) -> dict[str, Any]:
    return finalize_receipt(
        {
            "verdict": verdict,
            "reason_code": reason_code,
            "normal_form_sha256": nf_sha,
            "witness": witness,
        }
    )


def _prove_payload_python_ir(ir: dict[str, Any]) -> dict[str, Any]:
    members = [dict(m) for m in ir.get("members", [])]
    prefixes = [str(p) for p in ir.get("forbidden_prefixes", [])]
    slots = [dict(s) for s in ir.get("relocation_slots", [])]
    sde = int(ir.get("source_date_epoch", -1))
    allowed = {
        str(item).lower()
        for key in ("declared_run_exports", "sys_allowlist", "provided_libs")
        for item in ir.get(key, [])
    }
    for m in members:
        if str(m.get("kind", "")) == "file":
            allowed.add(str(m.get("path", "")).rsplit("/", 1)[-1].lower())
    decoded_pairs: list[tuple[dict[str, Any], bytes, bytes]] = []
    for m in members:
        try:
            data = bytes.fromhex(str(m.get("data_hex", "")))
            extra = bytes.fromhex(str(m.get("extra_scan_hex", "")))
        except ValueError as exc:
            return _make_payload_resp(
                "BLACK", "BLACK_MALFORMED_PAYLOAD_IR", "", {"decode_error": str(exc)}
            )
        decoded_pairs.append((m, data, extra))
    err = _audit_members_py(decoded_pairs, prefixes, slots, allowed)
    return err if err is not None else _check_normal_form_py(decoded_pairs, sde)


def _is_bad_path_or_link_py(path: str, kind: str, ltarget: str) -> bool:
    is_link = kind in ("symlink", "hardlink")
    return _is_unsafe_member_path(path) or (is_link and _is_escaping_link(path, ltarget))


def _audit_members_py(
    decoded_pairs: list[tuple[dict[str, Any], bytes, bytes]],
    prefixes: list[str],
    slots: list[dict[str, Any]],
    allowed: set[str],
) -> dict[str, Any] | None:
    for m, data, extra in decoded_pairs:
        path = str(m.get("path", ""))
        kind = str(m.get("kind", "file"))
        ltarget = str(m.get("link_target", ""))
        if _is_bad_path_or_link_py(path, kind, ltarget):
            return _make_payload_resp(
                "BLACK",
                "BLACK_ARCHIVE_LINK_OR_PATH_ESCAPE",
                "",
                {"member": path, "link_target": ltarget},
            )
        leak = _scan_member_prefixes_py(m, data, extra, prefixes, slots)
        if leak is not None:
            off, leaked_p, enc = leak
            return _make_payload_resp(
                "BLACK",
                "BLACK_BUILD_PREFIX_LEAK",
                "",
                {
                    "member": path,
                    "byte_offset_hex": f"0x{off:08x}",
                    "leaked_prefix": leaked_p,
                    "encoding": enc,
                },
            )
        bin_err = _audit_single_binary_py(path, data, prefixes, allowed)
        if bin_err is not None:
            return bin_err
    return None


def _audit_single_binary_py(
    path: str,
    data: bytes,
    prefixes: list[str],
    allowed: set[str],
) -> dict[str, Any] | None:
    try:
        parsed = _inspect_binary_py(path, data)
    except RuntimeError:
        return _make_payload_resp("BLACK", "BLACK_PACKED_BINARY", "", {"member": path})
    except ValueError as exc:
        return _make_payload_resp(
            "BLACK", "BLACK_MALFORMED_BINARY_HEADER", "", {"member": path, "detail": str(exc)}
        )
    if parsed is None:
        return None
    needed, rpaths = parsed
    for rp in rpaths:
        for p in prefixes:
            if p and p in rp:
                return _make_payload_resp(
                    "BLACK",
                    "BLACK_BUILD_PREFIX_LEAK",
                    "",
                    {"member": path, "rpath": rp, "leaked_prefix": p},
                )
    for lib in needed:
        base = lib.replace("\\", "/").rsplit("/", 1)[-1]
        if base.lower() not in allowed:
            return _make_payload_resp(
                "BLACK",
                "BLACK_UNDECLARED_DYNAMIC_NEED",
                "",
                {"member": path, "undeclared_needed": base},
            )
    return None


def _validate_member_meta_py(
    idx: int,
    prev_path: str,
    m: dict[str, Any],
    sde: int,
    actual_sha: str,
) -> dict[str, Any] | None:
    path = str(m.get("path", ""))
    if idx > 0 and path < prev_path:
        return {"field": "entry_order", "prev_member": prev_path, "member": path}
    if int(m.get("uid", 0)) != 0 or int(m.get("gid", 0)) != 0:
        return {"field": "uid_gid", "member": path}
    perm = int(m.get("mode", 0o644)) & 0o777
    if perm not in (0o644, 0o755):
        return {"field": "mode", "member": path, "observed_mode": perm}
    if sde >= 0 and int(m.get("mtime", 0)) > sde:
        return {"field": "mtime", "member": path}
    decl = str(m.get("declared_sha256", ""))
    if decl and decl != actual_sha:
        return {"field": "manifest_digest", "member": path}
    return None


def _check_normal_form_py(
    decoded_pairs: list[tuple[dict[str, Any], bytes, bytes]],
    sde: int,
) -> dict[str, Any]:
    prev_path = ""
    digest_lines: list[str] = []
    for idx, (m, data, _) in enumerate(decoded_pairs):
        actual_sha = sha256_bytes(data)
        bad_meta = _validate_member_meta_py(idx, prev_path, m, sde, actual_sha)
        if bad_meta is not None:
            return _make_payload_resp("BLACK", "BLACK_NON_CANONICAL_NORMAL_FORM", "", bad_meta)
        path = str(m.get("path", ""))
        prev_path = path
        perm = int(m.get("mode", 0o644)) & 0o777
        kind = str(m.get("kind", "file"))
        ltarget = str(m.get("link_target", ""))
        digest_lines.append(f"{path}:{kind}:{perm:o}:{ltarget}:{actual_sha}\n")
    nf_sha = sha256_text("".join(digest_lines))
    return _make_payload_resp(
        "WHITE", "WHITE_PAYLOAD_CLOSURE_PROVEN", nf_sha, {"member_count": len(decoded_pairs)}
    )


def _load_archive_ir_or_error(
    target: Path | str | bytes,
    *,
    forbidden_prefixes: list[str] | None,
    relocation_slots: list[dict[str, Any]] | None,
    declared_run_exports: list[str] | None,
    sys_allowlist: list[str] | None,
    provided_libs: list[str] | None,
    source_date_epoch: int,
) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
    src: Path | bytes = Path(target) if isinstance(target, str) else target
    try:
        members = load_archive_members(src)
    except _DecompressionBombError as exc:
        return None, _make_payload_resp(
            "BLACK", "BLACK_DECOMPRESSION_BOMB", "", {"detail": str(exc)}
        )
    except (tarfile.TarError, zipfile.BadZipFile, EOFError, OSError) as exc:
        return None, _make_payload_resp(
            "BLACK", "BLACK_MALFORMED_ARCHIVE", "", {"detail": str(exc)}
        )
    allow = sys_allowlist if sys_allowlist is not None else DEFAULT_SYS_ALLOWLIST
    ir = {
        "cmd": "prove_payload",
        "members": members,
        "forbidden_prefixes": list(forbidden_prefixes or []),
        "relocation_slots": list(relocation_slots or []),
        "declared_run_exports": list(declared_run_exports or []),
        "sys_allowlist": list(allow),
        "provided_libs": list(provided_libs or []),
        "source_date_epoch": source_date_epoch,
    }
    return ir, None


@invariant_contract(
    "archive_bytes <= 67108864 and member_expansion_ratio <= 32 and forbid_dynamic_loader_exec",
    max_bytes=MAX_ARCHIVE_BYTES,
)
@rule_contract(
    "WHITE iff prefix_leaks == 0 and undeclared_dt_needed == 0 and normal_form_meta else BLACK",
    max_bytes=MAX_ARCHIVE_BYTES,
)
def prove_payload(
    target: Path | str | bytes | dict[str, Any],
    *,
    forbidden_prefixes: list[str] | None = None,
    relocation_slots: list[dict[str, Any]] | None = None,
    declared_run_exports: list[str] | None = None,
    sys_allowlist: list[str] | None = None,
    provided_libs: list[str] | None = None,
    source_date_epoch: int = -1,
    use_rust: bool = True,
) -> dict[str, Any]:
    """Prove package archive prefix relocation, dynamic symbol closure, and normal form."""
    if isinstance(target, dict):
        ir = dict(target)
        ir["cmd"] = "prove_payload"
        ir.setdefault("sys_allowlist", list(DEFAULT_SYS_ALLOWLIST))
    else:
        maybe_ir, err_resp = _load_archive_ir_or_error(
            target,
            forbidden_prefixes=forbidden_prefixes,
            relocation_slots=relocation_slots,
            declared_run_exports=declared_run_exports,
            sys_allowlist=sys_allowlist,
            provided_libs=provided_libs,
            source_date_epoch=source_date_epoch,
        )
        if err_resp is not None or maybe_ir is None:
            return err_resp or _make_payload_resp("BLACK", "BLACK_MALFORMED_ARCHIVE", "", {})
        ir = maybe_ir
    total_hex = sum(len(str(m.get("data_hex", ""))) for m in ir.get("members", []))
    effective_rust = use_rust and (total_hex + 65_536 <= MAX_STDIN_BYTES)
    return invoke_kernel(ir, _prove_payload_python_ir, use_rust=effective_rust)


register_python_fallback("prove_payload", _prove_payload_python_ir)
