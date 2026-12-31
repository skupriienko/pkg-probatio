"""Comprehensive tests for the 5 Wave 5 static provers with 100% Rust == Python parity.

Covers:
1. prove_dlopen: 4-level constant-folding lattice, C/Rust/ELF/Mach-O/PE/.pyc, hard dominance.
2. prove_freethread: cp313t/cp314t/cp315t layout, abi3/abi3t, PyModuleDef_Slot, lock-across-import.
3. prove_waves: Kahn waves, cycles + bootstrap_seeds, transitive run_exports pinch + MUS, budget.
4. prove_script: 5 hermeticity planes across POSIX, Windows BAT, and meta.yaml build.script.
5. bisect_builds & project_quotient_stratum: Q0..Q3 idempotence, policies, 0% tamper leak, Merkle.
6. CLI subcommands, 5 new MCP tools + PKG_PROBATIO_ALLOWED_ROOT, and 10-stage certify_lifecycle.
"""

from __future__ import annotations

import io
import json
import math
import os
import struct
import tarfile
import time
import zipfile
import zlib
from pathlib import Path
from typing import Any

import pytest

from pkg_probatio import (
    MAX_WIRE_CHARS,
    RECEIPT_SCHEMA_VERSION,
    bisect_builds,
    certify_lifecycle,
    project_quotient_stratum,
    prove_dlopen,
    prove_freethread,
    prove_script,
    prove_waves,
    sha256_bytes,
)
from pkg_probatio.cli import main as cli_main
from pkg_probatio.mcp_server import handle_request
from pkg_probatio.zstd_codec import ZSTD_MAGIC, xxh64

# ---------------------------------------------------------------------------
# Deterministic Binary & Archive Builders (Pure Python, 3.10-3.14)
# ---------------------------------------------------------------------------


def _encode_zstd_raw_frame(payload: bytes) -> bytes:
    fhd = 0xA4  # fcs_flag=2 (4B), single_segment=1, checksum=1
    out = bytearray(ZSTD_MAGIC)
    out.append(fhd)
    out.extend(struct.pack("<I", len(payload)))
    if not payload:
        out.extend(b"\x01\x00\x00")
    else:
        pos = 0
        total = len(payload)
        while pos < total:
            chunk = payload[pos : pos + 131_072]
            pos += len(chunk)
            last_flag = 1 if pos >= total else 0
            bh = (len(chunk) << 3) | last_flag
            out.extend(bh.to_bytes(3, "little"))
            out.extend(chunk)
    out.extend(struct.pack("<I", xxh64(payload, seed=0) & 0xFFFFFFFF))
    return bytes(out)


def _build_tar(entries: list[dict[str, Any]], *, mode: str = "w") -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode=mode) as tf:  # type: ignore[call-overload]
        for ent in entries:
            ti = tarfile.TarInfo(name=str(ent["path"]))
            ti.mode = int(ent.get("mode", 0o644))
            ti.uid = int(ent.get("uid", 0))
            ti.gid = int(ent.get("gid", 0))
            ti.mtime = int(ent.get("mtime", 100))
            kind = str(ent.get("kind", "file"))
            if kind == "symlink":
                ti.type = tarfile.SYMTYPE
                ti.linkname = str(ent["link_target"])
                tf.addfile(ti)
            else:
                data = bytes(ent.get("data", b""))
                ti.size = len(data)
                tf.addfile(ti, io.BytesIO(data))
    return buf.getvalue()


def _build_conda_v2(
    out_path: Path,
    *,
    pkg_name: str,
    version: str,
    build_str: str,
    index_json: dict[str, Any],
    pkg_entries: list[dict[str, Any]],
    paths_json: dict[str, Any] | None = None,
) -> Path:
    info_entries: list[dict[str, Any]] = [
        {"path": "info/index.json", "mode": 0o664, "data": json.dumps(index_json).encode("utf-8")}
    ]
    if paths_json is not None:
        info_entries.append(
            {
                "path": "info/paths.json",
                "mode": 0o664,
                "data": json.dumps(paths_json).encode("utf-8"),
            }
        )
    stem = f"{pkg_name}-{version}-{build_str}"
    with zipfile.ZipFile(out_path, "w", compression=zipfile.ZIP_STORED) as zf:
        zi_m = zipfile.ZipInfo("metadata.json")
        zi_m.external_attr = 0o100600 << 16
        zf.writestr(zi_m, b'{"conda_pkg_format_version":2}')
        zi_i = zipfile.ZipInfo(f"info-{stem}.tar.zst")
        zi_i.external_attr = 0o100644 << 16
        zf.writestr(zi_i, _encode_zstd_raw_frame(_build_tar(info_entries)))
        zi_p = zipfile.ZipInfo(f"pkg-{stem}.tar.zst")
        zi_p.external_attr = 0o100644 << 16
        zf.writestr(zi_p, _encode_zstd_raw_frame(_build_tar(pkg_entries)))
    return out_path


def _build_elf64_full(
    *,
    needed: list[str] | None = None,
    rpath: str = "",
    soname: str = "",
    imported_syms: list[str] | None = None,
    exported_syms: list[str] | None = None,
    text_bytes: bytes = b"\x90\xc3\x90\xc3\x90\xc3\x90\xc3",
    rodata_bytes: bytes = b"clean_rodata\x00",
    data_bytes: bytes = b"\x00" * 32,
    build_id: bytes = b"BUILDID_0001",
    comment: bytes = b"GCC: 12.2.0\x00",
    debug_info: bytes = b"DWARF_LINE_001",
) -> bytes:
    """Build a valid ELF64 little-endian image with PT_LOAD, PT_DYNAMIC, and rich sections."""
    dynstr = bytearray(b"\x00")
    dyn_entries: list[tuple[int, int]] = []

    def _add_dynstr(s: str) -> int:
        off = len(dynstr)
        dynstr.extend(s.encode("utf-8") + b"\x00")
        return off

    for lib in needed or []:
        dyn_entries.append((1, _add_dynstr(lib)))  # DT_NEEDED
    if soname:
        dyn_entries.append((14, _add_dynstr(soname)))  # DT_SONAME
    if rpath:
        dyn_entries.append((15, _add_dynstr(rpath)))  # DT_RPATH

    dynsym = bytearray(b"\x00" * 24)  # STN_UNDEF
    for sym in imported_syms or []:
        off = _add_dynstr(sym)
        dynsym.extend(struct.pack("<IBBHQQ", off, (1 << 4) | 2, 0, 0, 0, 0))
    for sym in exported_syms or []:
        off = _add_dynstr(sym)
        dynsym.extend(struct.pack("<IBBHQQ", off, (1 << 4) | 2, 0, 1, 0x1000, 16))

    ehdr_sz = 64
    phent_sz = 56
    phnum = 2
    dynstr_off = 0x200
    dyn_entries.append((5, dynstr_off))  # DT_STRTAB
    dyn_entries.append((10, len(dynstr)))  # DT_STRSZ
    dyn_entries.append((0, 0))  # DT_NULL
    dyn_bytes = b"".join(struct.pack("<QQ", tag, val) for tag, val in dyn_entries)

    shstrtab = bytearray(b"\x00")
    sec_specs: list[tuple[str, int, int, bytes, int, int]] = [
        # (name, sh_type, sh_flags, content, sh_link, sh_entsize)
        (".dynstr", 3, 0x2, bytes(dynstr), 0, 0),
        (".dynamic", 6, 0x3, dyn_bytes, 1, 16),
        (".dynsym", 11, 0x2, bytes(dynsym), 1, 24),
        (".text", 1, 0x6, text_bytes, 0, 0),
        (".rodata", 1, 0x2, rodata_bytes, 0, 0),
        (".data", 1, 0x3, data_bytes, 0, 0),
        (".note.gnu.build-id", 7, 0x2, build_id, 0, 0),
        (".comment", 1, 0x0, comment, 0, 0),
        (".debug_info", 1, 0x0, debug_info, 0, 0),
    ]
    sh_name_offs: list[int] = []
    for sname, *_ in sec_specs:
        sh_name_offs.append(len(shstrtab))
        shstrtab.extend(sname.encode("ascii") + b"\x00")
    shstr_name_off = len(shstrtab)
    shstrtab.extend(b".shstrtab\x00")

    body = bytearray(b"\x00" * (dynstr_off - (ehdr_sz + phent_sz * phnum)))
    sec_offsets: list[int] = []
    cur_off = dynstr_off
    for _sname, _st, _sf, content, _lk, _es in sec_specs:
        pad_align = (-cur_off) % 8
        if pad_align:
            body.extend(b"\x00" * pad_align)
            cur_off += pad_align
        sec_offsets.append(cur_off)
        body.extend(content)
        cur_off += len(content)

    shstr_off = cur_off
    body.extend(shstrtab)
    cur_off += len(shstrtab)
    pad_sh = (-cur_off) % 8
    if pad_sh:
        body.extend(b"\x00" * pad_sh)
        cur_off += pad_sh
    shoff = cur_off

    dyn_file_off = sec_offsets[1]
    load_end = sec_offsets[6] + len(build_id)
    ph_load = struct.pack(
        "<IIQQQQQQ", 1, 5, dynstr_off, dynstr_off, dynstr_off, load_end - dynstr_off, 0x10000, 8
    )
    ph_dyn = struct.pack(
        "<IIQQQQQQ", 2, 6, dyn_file_off, dyn_file_off, 0, len(dyn_bytes), len(dyn_bytes), 8
    )

    shdrs = bytearray(b"\x00" * 64)  # SHT_NULL
    for idx, (_sname, stype, sflags, content, slink, sentsz) in enumerate(sec_specs):
        shdrs.extend(
            struct.pack(
                "<IIQQQQIIQQ",
                sh_name_offs[idx],
                stype,
                sflags,
                sec_offsets[idx] if (sflags & 0x2) else 0,
                sec_offsets[idx],
                len(content),
                slink,
                0,
                8,
                sentsz,
            )
        )
    shstr_idx = len(sec_specs) + 1
    shdrs.extend(
        struct.pack("<IIQQQQIIQQ", shstr_name_off, 3, 0, 0, shstr_off, len(shstrtab), 0, 0, 1, 0)
    )
    shnum = shstr_idx + 1

    e_ident = b"\x7fELF" + bytes([2, 1, 1, 0]) + b"\x00" * 8
    ehdr = e_ident + struct.pack(
        "<HHIQQQIHHHHHH",
        3,
        0x3E,
        1,
        0,
        ehdr_sz,
        shoff,
        0,
        ehdr_sz,
        phent_sz,
        phnum,
        64,
        shnum,
        shstr_idx,
    )
    return ehdr + ph_load + ph_dyn + bytes(body) + bytes(shdrs)


def _build_macho64_full(
    *,
    rpath: str = "",
    imported_syms: list[str] | None = None,
    exported_syms: list[str] | None = None,
    cstring_bytes: bytes = b"clean\x00",
    data_bytes: bytes = b"\x00" * 32,
    uuid_bytes: bytes = b"\x11" * 16,
    dwarf_bytes: bytes = b"DWARF_MAC_01",
    codesig_bytes: bytes = b"SIG_V1_000000000",
) -> bytes:
    """Build a valid 64-bit little-endian Mach-O image with segments, symtab, UUID, codesig."""
    # Assemble load commands with placeholders for file offsets, then patch offsets cleanly.
    cmds: list[bytes] = []
    if rpath:
        rp_raw = rpath.encode("utf-8") + b"\x00"
        rp_len = 12 + len(rp_raw)
        rp_pad = (-rp_len) % 8
        rp_cmd = struct.pack("<III", 0x8000001C, rp_len + rp_pad, 12) + rp_raw + b"\x00" * rp_pad
        cmds.append(rp_cmd)

    cmds.append(struct.pack("<II", 0x1B, 24) + uuid_bytes[:16].ljust(16, b"\x00"))  # LC_UUID

    # Compute header + load-command region size.
    # Sections: __TEXT/__cstring, __DATA/__data, __DWARF/__debug_info + LC_SYMTAB + LC_CODE_SIG
    seg_text_sz = 72 + 80
    seg_data_sz = 72 + 80
    seg_dwarf_sz = 72 + 80
    symtab_cmd_sz = 24
    codesig_cmd_sz = 16
    hdr_sz = 32
    sizeofcmds = (
        sum(len(c) for c in cmds)
        + seg_text_sz
        + seg_data_sz
        + seg_dwarf_sz
        + symtab_cmd_sz
        + codesig_cmd_sz
    )
    off_cur = hdr_sz + sizeofcmds

    def _alloc(blob: bytes) -> tuple[int, int]:
        nonlocal off_cur
        start = off_cur
        off_cur += len(blob)
        return start, len(blob)

    cstr_off, cstr_sz = _alloc(cstring_bytes)
    data_off, data_sz = _alloc(data_bytes)
    dwarf_off, dwarf_sz = _alloc(dwarf_bytes)

    strtab = bytearray(b"\x00")
    nlists = bytearray()
    nsyms = 0
    for sym in imported_syms or []:
        s_off = len(strtab)
        strtab.extend(sym.encode("utf-8") + b"\x00")
        nlists.extend(struct.pack("<IBBHQ", s_off, 0x01, 0, 0, 0))
        nsyms += 1
    for sym in exported_syms or []:
        s_off = len(strtab)
        strtab.extend(sym.encode("utf-8") + b"\x00")
        nlists.extend(struct.pack("<IBBHQ", s_off, 0x0F, 1, 0, 0x1000))
        nsyms += 1

    sym_off, _ = _alloc(bytes(nlists))
    str_off, str_sz = _alloc(bytes(strtab))
    sig_off, sig_sz = _alloc(codesig_bytes)

    def _mk_seg64(seg: str, sect: str, foff: int, fsz: int) -> bytes:
        seg_b = seg.encode("ascii").ljust(16, b"\x00")[:16]
        sec_b = sect.encode("ascii").ljust(16, b"\x00")[:16]
        seg_hdr = struct.pack(
            "<II16sQQQQIIII", 0x19, 72 + 80, seg_b, 0, fsz, foff, fsz, 7, 5, 1, 0
        )
        sec_hdr = struct.pack("<16s16sQQIIIIIIII", sec_b, seg_b, 0, fsz, foff, 0, 0, 0, 0, 0, 0, 0)
        return seg_hdr + sec_hdr

    cmds.append(_mk_seg64("__TEXT", "__cstring", cstr_off, cstr_sz))
    cmds.append(_mk_seg64("__DATA", "__data", data_off, data_sz))
    cmds.append(_mk_seg64("__DWARF", "__debug_info", dwarf_off, dwarf_sz))
    cmds.append(struct.pack("<IIIIII", 0x02, 24, sym_off, nsyms, str_off, str_sz))
    cmds.append(struct.pack("<IIII", 0x1D, 16, sig_off, sig_sz))

    all_cmds = b"".join(cmds)
    hdr = struct.pack("<IIIIIIII", 0xFEEDFACF, 0x0100000C, 0, 6, len(cmds), len(all_cmds), 0, 0)
    return hdr + all_cmds + cstring_bytes + data_bytes + dwarf_bytes + bytes(nlists) + bytes(
        strtab
    ) + codesig_bytes


def _build_pe64_full(
    *,
    timestamp: int = 0x65000000,
    checksum: int = 0x12345678,
    imported_dll: str = "KERNEL32.dll",
    imported_funcs: list[str] | None = None,
    exported_funcs: list[str] | None = None,
    rdata_bytes: bytes = b"clean\x00",
    data_bytes: bytes = b"\x00" * 32,
) -> bytes:
    """Build a minimal valid PE32+ image with .rdata, .data, .idata, and optional .edata."""
    dos = bytearray(64)
    dos[0:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, 64)
    pe_sig = b"PE\x00\x00"
    opt_sz = 128

    # Build .idata at RVA 0x2000
    idata = bytearray(b"\x00" * 40)  # 1 descriptor + null terminator
    dll_rva = 0x2000 + len(idata)
    idata.extend(imported_dll.encode("ascii") + b"\x00")
    while len(idata) % 8:
        idata.append(0)
    funcs = list(imported_funcs or [])
    thunk_rva = 0x2000 + len(idata)
    hn_rvas: list[int] = []
    thunk_pos = len(idata)
    idata.extend(b"\x00" * (8 * (len(funcs) + 1)))
    for fn in funcs:
        hn_rvas.append(0x2000 + len(idata))
        idata.extend(b"\x00\x00" + fn.encode("ascii") + b"\x00")
    for idx, rva in enumerate(hn_rvas):
        struct.pack_into("<Q", idata, thunk_pos + idx * 8, rva)
    struct.pack_into("<IIIII", idata, 0, thunk_rva, 0, 0, dll_rva, thunk_rva)

    # Build .edata at RVA 0x3000 if exports requested
    edata = bytearray()
    exp_list = list(exported_funcs or [])
    if exp_list:
        edata.extend(b"\x00" * 40)
        names_table_rva = 0x3000 + len(edata)
        names_pos = len(edata)
        edata.extend(b"\x00" * (4 * len(exp_list)))
        for idx, fn in enumerate(exp_list):
            fn_rva = 0x3000 + len(edata)
            edata.extend(fn.encode("ascii") + b"\x00")
            struct.pack_into("<I", edata, names_pos + idx * 4, fn_rva)
        struct.pack_into("<I", edata, 24, len(exp_list))
        struct.pack_into("<I", edata, 32, names_table_rva)

    sections_in: list[tuple[bytes, int, bytes]] = [
        (b".rdata\x00\x00", 0x1000, rdata_bytes),
        (b".idata\x00\x00", 0x2000, bytes(idata)),
        (b".data\x00\x00\x00", 0x4000, data_bytes),
    ]
    if edata:
        sections_in.append((b".edata\x00\x00", 0x3000, bytes(edata)))

    coff = struct.pack("<HHIIIHH", 0x8664, len(sections_in), timestamp, 0, 0, opt_sz, 0x2002)
    opt = bytearray(opt_sz)
    struct.pack_into("<H", opt, 0, 0x20B)
    struct.pack_into("<I", opt, 64, checksum)
    if edata:
        struct.pack_into("<II", opt, 112, 0x3000, len(edata))
    struct.pack_into("<II", opt, 112 + 8, 0x2000, len(idata))

    raw_off = 0x200
    sec_hdrs = bytearray()
    sec_bodies = bytearray()
    for name8, rva, body in sections_in:
        sec_hdrs.extend(
            name8 + struct.pack("<IIIIIIHHI", len(body), rva, len(body), raw_off, 0, 0, 0, 0, 0x40)
        )
        sec_bodies.extend(body)
        raw_off += len(body)

    prefix = bytes(dos) + pe_sig + coff + bytes(opt) + bytes(sec_hdrs)
    return prefix + b"\x00" * (0x200 - len(prefix)) + bytes(sec_bodies)


def _py_mod_gil_slot64(val: int) -> bytes:
    """Encode PEP 489/703 64-bit little-endian PyModuleDef_Slot {4, val}, {0, 0}."""
    return struct.pack("<IIQIIQ", 4, 0, val, 0, 0, 0)


# ===========================================================================
# 1. prove_dlopen Tests
# ===========================================================================


def test_dlopen_python_lattice_c_rust_sources_and_pyc_parity() -> None:
    """prove_dlopen folds Const/PrefixSet/Top across Python, C/Rust, and .pyc with Rust==Py."""
    # Python Const, PrefixSet, and Top lattice states
    py_const = 'import ctypes\nLIB = "libfoo.so.1"\nctypes.CDLL(LIB)\n'
    m_const = {"members": [{"path": "pkg/a.py", "data_hex": py_const.encode().hex()}]}
    r1_r, r1_p = prove_dlopen(m_const, use_rust=True), prove_dlopen(m_const, use_rust=False)
    assert r1_r == r1_p
    assert r1_r["verdict"] == "BLACK"
    assert r1_r["reason_code"] == "BLACK_SHADOW_DEP_UNDECLARED"
    assert r1_r["schema_version"] == RECEIPT_SCHEMA_VERSION

    r1_ok_r = prove_dlopen(m_const, declared_run_exports=["libfoo.so.1"], use_rust=True)
    r1_ok_p = prove_dlopen(m_const, declared_run_exports=["libfoo.so.1"], use_rust=False)
    assert r1_ok_r == r1_ok_p
    assert r1_ok_r["verdict"] == "WHITE"
    assert r1_ok_r["reason_code"] == "WHITE_DLOPEN_CLOSED"

    # PrefixSet via tuple + f-string prefix
    py_pset = (
        "import ctypes\n"
        'for name in ("libalpha.so.1", "libbeta.so.2"):\n'
        "    ctypes.CDLL(name)\n"
        'ctypes.CDLL(f"libplug_{dyn}.so")\n'
    )
    m_pset = {"members": [{"path": "pkg/b.py", "data_hex": py_pset.encode().hex()}]}
    rp_r, rp_p = prove_dlopen(m_pset, use_rust=True), prove_dlopen(m_pset, use_rust=False)
    assert rp_r == rp_p
    assert rp_r["verdict"] == "BLACK"
    assert rp_r["reason_code"] == "BLACK_SHADOW_DEP_UNDECLARED"

    allow = ["libalpha.so.1", "libbeta.so.2", "libplug_*.so"]
    rp_ok_r = prove_dlopen(m_pset, dlopen_allowlist=allow, use_rust=True)
    rp_ok_p = prove_dlopen(m_pset, dlopen_allowlist=allow, use_rust=False)
    assert rp_ok_r == rp_ok_p
    assert rp_ok_r["verdict"] == "WHITE"

    # Top dynamic load blocked unless allow_top_patterns matches
    py_top = "import ctypes\ndef load(path):\n    return ctypes.CDLL(path)\n"
    m_top = {"members": [{"path": "pkg/dyn.py", "data_hex": py_top.encode().hex()}]}
    rt_r, rt_p = prove_dlopen(m_top, use_rust=True), prove_dlopen(m_top, use_rust=False)
    assert rt_r == rt_p
    assert rt_r["verdict"] == "BLACK"
    assert rt_r["reason_code"] == "BLACK_UNBOUNDED_DYNAMIC_LOAD"

    rt_ok_r = prove_dlopen(m_top, allow_top_patterns=["pkg/dyn.py*"], use_rust=True)
    rt_ok_p = prove_dlopen(m_top, allow_top_patterns=["pkg/dyn.py*"], use_rust=False)
    assert rt_ok_r == rt_ok_p
    assert rt_ok_r["verdict"] == "WHITE"

    # C / Rust sources: dlopen, dlmopen, LoadLibraryA, Library::new
    c_src = (
        'void f(void) { dlopen("libchelper.so.1", 2); '
        'dlmopen(0, "libns.so.1", 2); LoadLibraryA("winhelp.dll"); }\n'
    )
    rs_src = 'fn load() { let _ = unsafe { Library::new("librsplug.so.1") }; }\n'
    m_src = {
        "members": [
            {"path": "src/load.c", "data_hex": c_src.encode().hex()},
            {"path": "src/load.rs", "data_hex": rs_src.encode().hex()},
        ]
    }
    rs_b_r, rs_b_p = prove_dlopen(m_src, use_rust=True), prove_dlopen(m_src, use_rust=False)
    assert rs_b_r == rs_b_p
    assert rs_b_r["verdict"] == "BLACK"
    assert rs_b_r["reason_code"] == "BLACK_SHADOW_DEP_UNDECLARED"

    exports = ["libchelper.so.1", "libns.so.1", "winhelp.dll", "librsplug.so.1"]
    rs_w_r = prove_dlopen(m_src, declared_run_exports=exports, use_rust=True)
    rs_w_p = prove_dlopen(m_src, declared_run_exports=exports, use_rust=False)
    assert rs_w_r == rs_w_p
    assert rs_w_r["verdict"] == "WHITE"

    # .pyc inner-zlib scan
    pyc_blob = b"\xcb\r\r\n" + b"\x00" * 12 + zlib.compress(b"CDLL\x00libhidden.so.1\x00")
    pyc_tar = _build_tar([{"path": "pkg/__pycache__/x.cpython-314.pyc", "data": pyc_blob}])
    ry_b_r, ry_b_p = prove_dlopen(pyc_tar, use_rust=True), prove_dlopen(pyc_tar, use_rust=False)
    assert ry_b_r == ry_b_p
    assert ry_b_r["verdict"] == "BLACK"
    assert ry_b_r["reason_code"] == "BLACK_SHADOW_DEP_UNDECLARED"

    ry_w_r = prove_dlopen(pyc_tar, declared_run_exports=["libhidden.so.1"], use_rust=True)
    ry_w_p = prove_dlopen(pyc_tar, declared_run_exports=["libhidden.so.1"], use_rust=False)
    assert ry_w_r == ry_w_p
    assert ry_w_r["verdict"] == "WHITE"


def test_dlopen_elf_macho_pe_rpath_closure_and_hard_security_dominance(tmp_path: Path) -> None:
    """Binary ELF/Mach-O/PE dlopen closure and non-bypassable hard security dominance gates."""
    # ELF64 with DT_RPATH=$ORIGIN/../lib + .rodata libplugin.so.1
    elf_loader = _build_elf64_full(
        needed=["libc.so.6"],
        rpath="$ORIGIN/../lib",
        imported_syms=["dlopen"],
        rodata_bytes=b"prefix\x00libplugin.so.1\x00",
    )
    elf_plug = _build_elf64_full(needed=["libc.so.6"], soname="libplugin.so.1")
    ok_arc = tmp_path / "elf_origin_ok.tar"
    ok_arc.write_bytes(
        _build_tar(
            [
                {"path": "bin/app", "mode": 0o755, "data": elf_loader},
                {"path": "lib/libplugin.so.1", "mode": 0o755, "data": elf_plug},
            ]
        )
    )
    re_r, re_p = prove_dlopen(ok_arc, use_rust=True), prove_dlopen(ok_arc, use_rust=False)
    assert re_r == re_p
    assert re_r["verdict"] == "WHITE"

    # Mach-O 64 with LC_RPATH=@loader_path/../lib + __cstring libmacplug.dylib
    macho_loader = _build_macho64_full(
        rpath="@loader_path/../lib",
        imported_syms=["_dlopen"],
        cstring_bytes=b"libmacplug.dylib\x00",
    )
    macho_arc = tmp_path / "macho_ok.tar"
    macho_arc.write_bytes(
        _build_tar(
            [
                {"path": "bin/mapp", "mode": 0o755, "data": macho_loader},
                {"path": "lib/libmacplug.dylib", "mode": 0o755, "data": b"stub"},
            ]
        )
    )
    rm_r, rm_p = prove_dlopen(macho_arc, use_rust=True), prove_dlopen(macho_arc, use_rust=False)
    assert rm_r == rm_p
    assert rm_r["verdict"] == "WHITE"

    # PE64 importing LoadLibraryW with UTF-16LE winplug.dll in .rdata
    pe_loader = _build_pe64_full(
        imported_funcs=["LoadLibraryW"],
        rdata_bytes="winplug.dll\x00".encode("utf-16le"),
    )
    pe_arc = tmp_path / "pe_loader.tar"
    pe_arc.write_bytes(_build_tar([{"path": "bin/app.exe", "mode": 0o755, "data": pe_loader}]))
    rpe_b_r, rpe_b_p = prove_dlopen(pe_arc, use_rust=True), prove_dlopen(pe_arc, use_rust=False)
    assert rpe_b_r == rpe_b_p
    assert rpe_b_r["verdict"] == "BLACK"
    assert rpe_b_r["reason_code"] == "BLACK_SHADOW_DEP_UNDECLARED"
    assert prove_dlopen(pe_arc, declared_run_exports=["winplug.dll"], use_rust=True)["verdict"] == (
        "WHITE"
    )

    # Hard security dominance: allowlists CANNOT bypass RPATH escape, bomb, malformed, arena, FIFO
    esc_elf = _build_elf64_full(needed=["libc.so.6"], rpath="$ORIGIN/../../../etc")
    esc_arc = tmp_path / "rpath_escape.tar"
    esc_arc.write_bytes(_build_tar([{"path": "bin/app", "mode": 0o755, "data": esc_elf}]))
    resc_r = prove_dlopen(
        esc_arc, dlopen_allowlist=["*"], allow_top_patterns=["*"], use_rust=True
    )
    resc_p = prove_dlopen(
        esc_arc, dlopen_allowlist=["*"], allow_top_patterns=["*"], use_rust=False
    )
    assert resc_r == resc_p
    assert resc_r["verdict"] == "BLACK"
    assert resc_r["reason_code"] == "BLACK_RPATH_ESCAPE"

    bomb_zip = tmp_path / "dlopen_bomb.zip"
    with zipfile.ZipFile(bomb_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("z.bin", b"\x00" * 512_000)
    rb_r = prove_dlopen(bomb_zip, dlopen_allowlist=["*"], allow_top_patterns=["*"], use_rust=True)
    rb_p = prove_dlopen(bomb_zip, dlopen_allowlist=["*"], allow_top_patterns=["*"], use_rust=False)
    assert rb_r == rb_p
    assert rb_r["reason_code"] == "BLACK_DECOMPRESSION_BOMB"

    bad_hdr = tmp_path / "bad_elf.tar"
    bad_hdr.write_bytes(
        _build_tar([{"path": "bin/bad", "data": b"\x7fELF\x02\x01\x01\x00" + b"\xff" * 20}])
    )
    rmal_r = prove_dlopen(bad_hdr, dlopen_allowlist=["*"], allow_top_patterns=["*"], use_rust=True)
    rmal_p = prove_dlopen(bad_hdr, dlopen_allowlist=["*"], allow_top_patterns=["*"], use_rust=False)
    assert rmal_r == rmal_p
    assert rmal_r["reason_code"] == "BLACK_MALFORMED_BINARY_HEADER"

    with pytest.raises(ValueError, match="REJECTED_EXTERNAL_ARENA_PATH"):
        prove_dlopen({"arena_path": str(ok_arc), "members": []}, use_rust=True)

    if hasattr(os, "mkfifo"):
        fifo = tmp_path / "dlopen.fifo"
        os.mkfifo(fifo)
        t0 = time.perf_counter()
        for use_rust in (True, False):
            with pytest.raises(ValueError, match="REJECTED_NON_REGULAR_FILE"):
                prove_dlopen(fifo, use_rust=use_rust)
        assert time.perf_counter() - t0 < 1.0


# ===========================================================================
# 2. prove_freethread Tests
# ===========================================================================


def test_freethread_layout_abi3_binary_slots_borrowed_refs_and_lock_order(tmp_path: Path) -> None:
    """prove_freethread checks all 4 planes across ELF/Mach-O/PE and Python with Rust==Py."""
    # Plane 1: Layout mismatch and abi3 vs abi3t
    gil_layout = _build_tar(
        [{"path": "lib/python3.14/site-packages/demo/__init__.py", "data": b"X = 1\n"}]
    )
    rl_r = prove_freethread(gil_layout, target_abi="cp314t", use_rust=True)
    rl_p = prove_freethread(gil_layout, target_abi="cp314t", use_rust=False)
    assert rl_r == rl_p
    assert rl_r["verdict"] == "BLACK"
    assert rl_r["reason_code"] == "BLACK_FREETHREAD_LAYOUT_MISMATCH"

    elf_ok = _build_elf64_full(
        exported_syms=["PyInit_fast"],
        data_bytes=_py_mod_gil_slot64(1),
    )
    abi3_tar = _build_tar(
        [{"path": "lib/python3.14t/site-packages/demo/_fast.abi3.so", "data": elf_ok}]
    )
    ra3_r = prove_freethread(abi3_tar, target_abi="cp314t", use_rust=True)
    ra3_p = prove_freethread(abi3_tar, target_abi="cp314t", use_rust=False)
    assert ra3_r == ra3_p
    assert ra3_r["reason_code"] == "BLACK_FREETHREAD_ABI3_INCOMPATIBLE"

    abi3t_tar = _build_tar(
        [{"path": "lib/python3.14t/site-packages/demo/_fast.abi3t.so", "data": elf_ok}]
    )
    assert (
        prove_freethread(abi3t_tar, target_abi="cp314t", allow_pep803_abi3t=False, use_rust=True)[
            "reason_code"
        ]
        == "BLACK_FREETHREAD_ABI3_INCOMPATIBLE"
    )
    rt3_r = prove_freethread(
        abi3t_tar, target_abi="cp314t", allow_pep803_abi3t=True, use_rust=True
    )
    rt3_p = prove_freethread(
        abi3t_tar, target_abi="cp314t", allow_pep803_abi3t=True, use_rust=False
    )
    assert rt3_r == rt3_p
    assert rt3_r["verdict"] == "WHITE"
    assert rt3_r["reason_code"] == "WHITE_FREETHREAD_SAFE"

    # Plane 2: ELF64 / Mach-O 64 / PE64 PyModuleDef_Slot, SetGIL, Legacy GIL API
    ext_path = "lib/python3.14t/site-packages/demo/_fast.cpython-314t-x86_64-linux-gnu.so"
    tar_slot_ok = _build_tar([{"path": ext_path, "mode": 0o755, "data": elf_ok}])
    rs_ok_r = prove_freethread(tar_slot_ok, target_abi="cp314t", use_rust=True)
    rs_ok_p = prove_freethread(tar_slot_ok, target_abi="cp314t", use_rust=False)
    assert rs_ok_r == rs_ok_p
    assert rs_ok_r["verdict"] == "WHITE"
    assert rs_ok_r["extensions_checked"] == 1

    elf_fallback = _build_elf64_full(
        exported_syms=["PyInit_fast"],
        data_bytes=_py_mod_gil_slot64(0),
    )
    tar_fb = _build_tar([{"path": ext_path, "mode": 0o755, "data": elf_fallback}])
    rfb_r = prove_freethread(tar_fb, target_abi="cp314t", use_rust=True)
    rfb_p = prove_freethread(tar_fb, target_abi="cp314t", use_rust=False)
    assert rfb_r == rfb_p
    assert rfb_r["reason_code"] == "BLACK_FREETHREAD_GIL_FALLBACK"

    elf_setgil = _build_elf64_full(
        exported_syms=["PyInit_fast"],
        imported_syms=["PyUnstable_Module_SetGIL"],
        data_bytes=b"\x00" * 32,
    )
    tar_sg = _build_tar([{"path": ext_path, "mode": 0o755, "data": elf_setgil}])
    assert prove_freethread(tar_sg, target_abi="cp314t", use_rust=True) == prove_freethread(
        tar_sg, target_abi="cp314t", use_rust=False
    )
    assert prove_freethread(tar_sg, target_abi="cp314t", use_rust=True)["verdict"] == "WHITE"

    elf_legacy = _build_elf64_full(
        exported_syms=["PyInit_fast"],
        imported_syms=["PyEval_InitThreads"],
        data_bytes=_py_mod_gil_slot64(1),
    )
    tar_leg = _build_tar([{"path": ext_path, "mode": 0o755, "data": elf_legacy}])
    rleg_r = prove_freethread(tar_leg, target_abi="cp314t", use_rust=True)
    rleg_p = prove_freethread(tar_leg, target_abi="cp314t", use_rust=False)
    assert rleg_r == rleg_p
    assert rleg_r["reason_code"] == "BLACK_FREETHREAD_LEGACY_GIL_API"

    # Mach-O 64 & PE64 free-threaded extensions
    macho_ok = _build_macho64_full(
        exported_syms=["_PyInit_fast"],
        data_bytes=_py_mod_gil_slot64(1),
    )
    pe_ok = _build_pe64_full(
        exported_funcs=["PyInit_fast"],
        data_bytes=_py_mod_gil_slot64(1),
    )
    m_tar = _build_tar(
        [
            {
                "path": "lib/python3.14t/site-packages/demo/_m.cpython-314t-darwin.so",
                "data": macho_ok,
            },
            {"path": "Lib/site-packages/demo/_w.cp314t-win_amd64.pyd", "data": pe_ok},
        ]
    )
    rmp_r = prove_freethread(m_tar, target_abi="cp314t", use_rust=True)
    rmp_p = prove_freethread(m_tar, target_abi="cp314t", use_rust=False)
    assert rmp_r == rmp_p
    assert rmp_r["verdict"] == "WHITE"
    assert rmp_r["extensions_checked"] == 2

    # Plane 3: Borrowed-ref C-API + PEP 703 critical-section mitigation
    elf_borrow = _build_elf64_full(
        exported_syms=["PyInit_fast"],
        imported_syms=["PyDict_GetItem"],
        data_bytes=_py_mod_gil_slot64(1),
    )
    tar_bor = _build_tar([{"path": ext_path, "mode": 0o755, "data": elf_borrow}])
    rbor_r = prove_freethread(tar_bor, target_abi="cp314t", use_rust=True)
    rbor_p = prove_freethread(tar_bor, target_abi="cp314t", use_rust=False)
    assert rbor_r == rbor_p
    assert rbor_r["reason_code"] == "BLACK_UNSAFE_BORROWED_REF"
    assert (
        prove_freethread(
            tar_bor, target_abi="cp314t", allow_borrowed_ref_apis=True, use_rust=True
        )["verdict"]
        == "WHITE"
    )

    elf_crit = _build_elf64_full(
        exported_syms=["PyInit_fast"],
        imported_syms=["PyDict_GetItem", "PyCriticalSection_Begin"],
        data_bytes=_py_mod_gil_slot64(1),
    )
    tar_crit = _build_tar([{"path": ext_path, "mode": 0o755, "data": elf_crit}])
    rcrit_r = prove_freethread(tar_crit, target_abi="cp314t", use_rust=True)
    rcrit_p = prove_freethread(tar_crit, target_abi="cp314t", use_rust=False)
    assert rcrit_r == rcrit_p
    assert rcrit_r["verdict"] == "WHITE"

    # Plane 4: Python lock-across-import (with, acquire/release, transitive helper)
    for snippet in (
        "import threading\nlock = threading.Lock()\nwith lock:\n    import json\n",
        (
            "import threading\nlk = threading.RLock()\n"
            "lk.acquire()\nfrom os import path\nlk.release()\n"
        ),
        (
            "import importlib, threading\n"
            "mu = threading.Lock()\n"
            "def _helper():\n"
            "    return importlib.import_module('math')\n"
            "def run():\n"
            "    with mu:\n"
            "        return _helper()\n"
        ),
    ):
        t_py = _build_tar(
            [{"path": "lib/python3.14t/site-packages/demo/mod.py", "data": snippet.encode()}]
        )
        rlk_r = prove_freethread(t_py, target_abi="cp314t", use_rust=True)
        rlk_p = prove_freethread(t_py, target_abi="cp314t", use_rust=False)
        assert rlk_r == rlk_p
        assert rlk_r["verdict"] == "BLACK"
        assert rlk_r["reason_code"] == "BLACK_LOCK_ACROSS_IMPORT_HAZARD"

    # Direct Path check on real conda archive
    ft_conda = _build_conda_v2(
        tmp_path / "ft-1.0.0-py314th000_0.conda",
        pkg_name="ft",
        version="1.0.0",
        build_str="py314th000_0",
        index_json={
            "name": "ft",
            "version": "1.0.0",
            "build": "py314th000_0",
            "subdir": "linux-64",
            "depends": ["python >=3.14,<3.15", "python-freethreading 3.14.*"],
        },
        pkg_entries=[
            {"path": ext_path, "mode": 0o775, "data": elf_ok},
            {
                "path": "lib/python3.14t/site-packages/demo/__init__.py",
                "mode": 0o664,
                "data": b"import json\n",
            },
        ],
    )
    rc_r = prove_freethread(ft_conda, use_rust=True)
    rc_p = prove_freethread(ft_conda, use_rust=False)
    assert rc_r == rc_p
    assert rc_r["verdict"] == "WHITE"
    assert rc_r["target_abi"] == "cp314t"


# ===========================================================================
# 3. prove_waves Tests
# ===========================================================================


def test_wave_pinch_kahn_cycles_pinch_mus_ignore_freethread_and_budget() -> None:
    """prove_waves verifies Kahn waves, cycles, transitive run_exports pinch, pairs, and cap."""
    # 1. Clean Kahn topological waves
    clean_buildout = {
        "recipes": [
            {"name": "zlib", "version": "1.3.1", "requirements": {}},
            {
                "name": "libpng",
                "version": "1.6.43",
                "requirements": {"host": ["zlib >=1.2.13,<2.0"], "run": ["zlib >=1.2.13,<2.0"]},
            },
            {
                "name": "openssl",
                "version": "3.3.0",
                "requirements": {"host": ["zlib >=1.2.13,<2.0"], "run": ["zlib >=1.2.13,<2.0"]},
            },
            {
                "name": "app",
                "version": "1.0.0",
                "requirements": {"host": ["libpng >=1.6", "openssl >=3.0"]},
            },
        ]
    }
    rw_r = prove_waves(clean_buildout, use_rust=True)
    rw_p = prove_waves(clean_buildout, use_rust=False)
    assert rw_r == rw_p
    assert rw_r["verdict"] == "WHITE"
    assert rw_r["reason_code"] == "WHITE_WAVES_PINCH_FREE"
    assert rw_r["waves"] == [["zlib"], ["libpng", "openssl"], ["app"]]

    # 2. Duplicate output producer
    dup_out = {
        "recipes": [
            {"id": "rec_a", "name": "rec_a", "outputs": ["shared_lib"]},
            {"id": "rec_b", "name": "rec_b", "outputs": ["shared_lib"]},
        ]
    }
    rdup_r, rdup_p = prove_waves(dup_out, use_rust=True), prove_waves(dup_out, use_rust=False)
    assert rdup_r == rdup_p
    assert rdup_r["reason_code"] == "BLACK_DUPLICATE_OUTPUT_PRODUCER"

    # 3. Cycle detection + bootstrap_seeds break
    cyc = {
        "recipes": [
            {"name": "a", "requirements": {"host": ["c >=1.0"]}},
            {"name": "b", "requirements": {"host": ["a >=1.0"]}},
            {"name": "c", "requirements": {"host": ["b >=1.0"]}},
        ]
    }
    rcyc_r, rcyc_p = prove_waves(cyc, use_rust=True), prove_waves(cyc, use_rust=False)
    assert rcyc_r == rcyc_p
    assert rcyc_r["reason_code"] == "BLACK_BUILDOUT_CYCLE"
    assert rcyc_r["witness"]["cycle"] == ["a", "b", "c", "a"]

    cyc_seeded = {**cyc, "bootstrap_seeds": ["c"]}
    rseed_r = prove_waves(cyc_seeded, use_rust=True)
    rseed_p = prove_waves(cyc_seeded, use_rust=False)
    assert rseed_r == rseed_p
    assert rseed_r["verdict"] == "WHITE"

    # 4. Transitive run_exports pinch + QuickXplain MUS + ignore_run_exports suppression
    pinch_recipes: list[dict[str, Any]] = [
        {
            "name": "libbase",
            "version": "2.1.0",
            "run_exports": [
                {
                    "pkg": "libbase",
                    "source_pkg": "libbase",
                    "strength": "strong",
                    "min_ver": "2.0.0",
                    "min_inc": True,
                    "max_ver": "3.0.0",
                    "max_inc": False,
                }
            ],
        },
        {
            "name": "libmid",
            "version": "1.0.0",
            "requirements": {"host": ["libbase >=2.0.0,<3.0.0"]},
            "run_exports": [
                {
                    "pkg": "libmid",
                    "source_pkg": "libmid",
                    "strength": "weak",
                    "min_ver": "1.0.0",
                    "min_inc": True,
                    "max_ver": "2.0.0",
                    "max_inc": False,
                }
            ],
        },
        {
            "name": "top_app",
            "version": "0.5.0",
            "requirements": {
                "host": ["libmid >=1.0.0,<2.0.0"],
                "run": ["libbase <2.0.0"],
            },
        },
    ]
    rpin_r = prove_waves({"recipes": pinch_recipes}, use_rust=True)
    rpin_p = prove_waves({"recipes": pinch_recipes}, use_rust=False)
    assert rpin_r == rpin_p
    assert rpin_r["verdict"] == "BLACK"
    assert rpin_r["reason_code"] == "BLACK_TRANSITIVE_RUN_EXPORTS_PINCH"
    assert rpin_r["witness"]["pinched_recipe"] == "top_app"
    assert rpin_r["witness"]["pinched_package"] == "libbase"
    assert len(rpin_r["mus"]) >= 2

    # Suppressing via ignore_run_exports or ignore_run_exports_from resolves pinch
    for ignore_patch in (
        {"ignore_run_exports": ["libbase"]},
        {"ignore_run_exports_from": ["libbase"]},
    ):
        fixed_recipes = [
            pinch_recipes[0],
            {**pinch_recipes[1], **ignore_patch},
            {**pinch_recipes[2], **ignore_patch},
        ]
        rfx_r = prove_waves({"recipes": fixed_recipes}, use_rust=True)
        rfx_p = prove_waves({"recipes": fixed_recipes}, use_rust=False)
        assert rfx_r == rfx_p
        assert rfx_r["verdict"] == "WHITE"

    # 5. require_freethread_pairs (cp314 -> cp314t)
    ft_miss = {"recipes": [{"name": "numpy", "abi_tag": "cp314"}]}
    rft_r = prove_waves(ft_miss, require_freethread_pairs=True, use_rust=True)
    rft_p = prove_waves(ft_miss, require_freethread_pairs=True, use_rust=False)
    assert rft_r == rft_p
    assert rft_r["reason_code"] == "BLACK_MISSING_FREETHREAD_WAVE_PAIR"

    ft_pair = {
        "recipes": [
            {"name": "numpy", "abi_tag": "cp314"},
            {"name": "numpy", "abi_tag": "cp314t"},
        ]
    }
    rftp_r = prove_waves(ft_pair, require_freethread_pairs=True, use_rust=True)
    rftp_p = prove_waves(ft_pair, require_freethread_pairs=True, use_rust=False)
    assert rftp_r == rftp_p
    assert rftp_r["verdict"] == "WHITE"

    # 6. Budget cap (> 1,024 recipes)
    over_cap = {"recipes": [{"name": f"pkg_{i:04d}"} for i in range(1025)]}
    rcap_r = prove_waves(over_cap, use_rust=True)
    rcap_p = prove_waves(over_cap, use_rust=False)
    assert rcap_r == rcap_p
    assert rcap_r["reason_code"] == "BLACK_WAVE_BUDGET_EXCEEDED"


# ===========================================================================
# 4. prove_script Tests
# ===========================================================================


def test_script_hermetic_all_5_planes_posix_bat_meta_yaml_fifo_and_size_cap(
    tmp_path: Path,
) -> None:
    """prove_script verifies all 5 planes across POSIX, BAT, meta.yaml, FIFO, and size cap."""
    # Clean POSIX build.sh
    clean_sh = (
        "#!/usr/bin/env bash\n"
        "set -euo pipefail\n"
        "$BUILD_PREFIX/bin/cmake -S . -B build -DCMAKE_INSTALL_PREFIX=$PREFIX\n"
        "cmake --build build\n"
        "$PYTHON -m pip install --no-deps --no-build-isolation .\n"
    )
    rsh_r = prove_script(clean_sh, dialect="posix", use_rust=True)
    rsh_p = prove_script(clean_sh, dialect="posix", use_rust=False)
    assert rsh_r == rsh_p
    assert rsh_r["verdict"] == "WHITE"
    assert rsh_r["reason_code"] == "WHITE_SCRIPT_HERMETIC"

    # Clean Windows bld.bat
    clean_bat = (
        "@echo off\n"
        "%PYTHON% -m pip install --no-deps --no-build-isolation .\n"
        "if errorlevel 1 exit /b 1\n"
    )
    rbat_r = prove_script(clean_bat, dialect="bat", use_rust=True)
    rbat_p = prove_script(clean_bat, dialect="bat", use_rust=False)
    assert rbat_r == rbat_p
    assert rbat_r["verdict"] == "WHITE"

    # Recipe dir with meta.yaml inline build.script
    rec_dir = tmp_path / "recipe_dir"
    rec_dir.mkdir()
    (rec_dir / "meta.yaml").write_text(
        "package:\n  name: demo\n  version: 1.0\n"
        "build:\n  script: '{{ PYTHON }} -m pip install --no-deps --no-build-isolation .'\n",
        encoding="utf-8",
    )
    rdir_r = prove_script(rec_dir, use_rust=True)
    rdir_p = prove_script(rec_dir, use_rust=False)
    assert rdir_r == rdir_p
    assert rdir_r["verdict"] == "WHITE"

    # Plane 1: CWE78_AND_SECRET_HYGIENE
    for bad_s in (
        'set -euo pipefail\neval "$USER_CMD"\n',
        "set -euo pipefail\nrm -rf /\n",
        "set -euo pipefail\nprintenv\n",
        "set -euo pipefail\necho $MY_API_KEY\n",
    ):
        r1_r = prove_script(bad_s, dialect="posix", use_rust=True)
        r1_p = prove_script(bad_s, dialect="posix", use_rust=False)
        assert r1_r == r1_p
        assert r1_r["reason_code"] == "BLACK_SCRIPT_UNSAFE_EVAL_OR_SECRET"

    # Plane 2: OFFLINE_NETWORK_HERMETICITY (+ allow_network override)
    net_sh = "set -euo pipefail\ncurl -fsSL https://example.org/dep.tar.gz -o dep.tar.gz\n"
    rnet_r = prove_script(net_sh, dialect="posix", use_rust=True)
    rnet_p = prove_script(net_sh, dialect="posix", use_rust=False)
    assert rnet_r == rnet_p
    assert rnet_r["reason_code"] == "BLACK_SCRIPT_NETWORK_EGRESS"

    rnet_ok_r = prove_script(net_sh, dialect="posix", allow_network=True, use_rust=True)
    rnet_ok_p = prove_script(net_sh, dialect="posix", allow_network=True, use_rust=False)
    assert rnet_ok_r == rnet_ok_p
    assert rnet_ok_r["verdict"] == "WHITE"

    # Plane 3: PIPE_DEADLOCK_AND_BUFFERED_RUNNER
    for pipe_sh in (
        "set -euo pipefail\nconda run -n bld pytest -q\n",
        (
            "set -euo pipefail\n"
            'python3 -c "import subprocess; '
            "p = subprocess.Popen(['ls'], stdout=subprocess.PIPE); "
            'p.wait()"\n'
        ),
    ):
        r3_r = prove_script(pipe_sh, dialect="posix", use_rust=True)
        r3_p = prove_script(pipe_sh, dialect="posix", use_rust=False)
        assert r3_r == r3_p
        assert r3_r["reason_code"] == "BLACK_SCRIPT_PIPE_DEADLOCK_RISK"

    # Plane 4: BUILD_PREFIX_QUARANTINE
    for pref_sh in (
        "set -euo pipefail\ncp $BUILD_PREFIX/lib/libfoo.so $PREFIX/lib/\n",
        "set -euo pipefail\nexport LDFLAGS=\"-Wl,-rpath,$BUILD_PREFIX/lib\"\n",
    ):
        r4_r = prove_script(pref_sh, dialect="posix", use_rust=True)
        r4_p = prove_script(pref_sh, dialect="posix", use_rust=False)
        assert r4_r == r4_p
        assert r4_r["reason_code"] == "BLACK_SCRIPT_BUILD_PREFIX_LEAK"

    # Plane 5: FAIL_CLOSED_EXIT_DISCIPLINE (POSIX & BAT)
    for fail_open, dial in (
        ("echo step1\necho step2\n", "posix"),
        ("set -e\ncat file.txt | grep ok\n", "posix"),
        ("set -euo pipefail\ncmake --build build || true\n", "posix"),
        ("@echo off\ncmake --build build\necho done\n", "bat"),
    ):
        r5_r = prove_script(fail_open, dialect=dial, use_rust=True)
        r5_p = prove_script(fail_open, dialect=dial, use_rust=False)
        assert r5_r == r5_p
        assert r5_r["reason_code"] == "BLACK_SCRIPT_FAIL_OPEN"

    # Security: size cap and POSIX FIFO
    with pytest.raises(ValueError, match="PAYLOAD_TOO_LARGE"):
        prove_script("x" * 1_048_600, dialect="posix")

    if hasattr(os, "mkfifo"):
        fifo = tmp_path / "script.fifo"
        os.mkfifo(fifo)
        t0 = time.perf_counter()
        with pytest.raises(ValueError, match="REJECTED_NON_REGULAR_FILE"):
            prove_script(fifo)
        assert time.perf_counter() - t0 < 1.0


# ===========================================================================
# 5. bisect_builds & project_quotient_stratum Tests
# ===========================================================================


def test_quotient_bisect_idempotence_policies_tamper_and_merkle_steps(tmp_path: Path) -> None:
    """Q0..Q3 idempotence, policy ladder, 0% semantic tamper leak, and O(log2 N) bisection."""
    pyc_l = b"\xcb\r\r\n" + b"\x11" * 12 + b"BYTECODE_BODY_V1"
    pyc_r = b"\xcb\r\r\n" + b"\x22" * 12 + b"BYTECODE_BODY_V1"
    pyc_tamper = b"\xcb\r\r\n" + b"\x22" * 12 + b"BYTECODE_BODY_V2"

    elf_l = _build_elf64_full(
        text_bytes=b"\x90\xc3\x90\xc3\x90\xc3\x90\xc3",
        rodata_bytes=b"hello_world\x00",
        build_id=b"BUILDID_AAAA",
        comment=b"GCC: 12.1.0\x00",
        debug_info=b"DWARF_A_1111",
    )
    elf_r = _build_elf64_full(
        text_bytes=b"\x90\xc3\x90\xc3\x90\xc3\x90\xc3",
        rodata_bytes=b"hello_world\x00",
        build_id=b"BUILDID_BBBB",
        comment=b"GCC: 12.2.0\x00",
        debug_info=b"DWARF_B_2222",
    )
    elf_text_tamper = _build_elf64_full(
        text_bytes=b"\x90\xc3\x90\xc3\x90\xc3\x90\xc4",
        rodata_bytes=b"hello_world\x00",
        build_id=b"BUILDID_BBBB",
        comment=b"GCC: 12.2.0\x00",
        debug_info=b"DWARF_B_2222",
    )
    pe_l = _build_pe64_full(timestamp=0x11111111, checksum=0xAAAAAAAA)
    pe_r = _build_pe64_full(timestamp=0x22222222, checksum=0xBBBBBBBB)
    macho_l = _build_macho64_full(
        uuid_bytes=b"\xaa" * 16, dwarf_bytes=b"DWARF_111111", codesig_bytes=b"SIG_AAA_00000000"
    )
    macho_r = _build_macho64_full(
        uuid_bytes=b"\xbb" * 16, dwarf_bytes=b"DWARF_222222", codesig_bytes=b"SIG_BBB_00000000"
    )

    # 1. Strict idempotence Q_k(Q_k(x)) == Q_k(x) across all strata & formats
    samples = [
        ("pkg/m.pyc", pyc_l),
        ("bin/app", elf_l),
        ("bin/app.dll", pe_l),
        ("bin/mapp", macho_l),
        ("info/index.json", b'{"name":"demo","timestamp":1700000001}'),
        ("share/cfg.txt", b"root=/bld/slot_a/work\n"),
    ]
    for mpath, blob in samples:
        for stratum in ("Q0", "Q1", "Q2", "Q3"):
            once = project_quotient_stratum(
                blob,
                stratum=stratum,
                build_prefixes=["/bld/slot_a"],
                ignore_code_signatures=True,
                member_path=mpath,
            )
            twice = project_quotient_stratum(
                once,
                stratum=stratum,
                build_prefixes=["/bld/slot_a"],
                ignore_code_signatures=True,
                member_path=mpath,
            )
            assert once == twice

    # 2. Q0 identical -> WHITE_REPRODUCIBLE_AT_Q0 under strict_q0
    a_q0 = tmp_path / "q0_a.tar"
    b_q0 = tmp_path / "q0_b.tar"
    same_tar = _build_tar([{"path": "a.txt", "mtime": 100, "data": b"exact\n"}])
    a_q0.write_bytes(same_tar)
    b_q0.write_bytes(same_tar)
    rq0_r = bisect_builds(a_q0, b_q0, policy="strict_q0", use_rust=True)
    rq0_p = bisect_builds(a_q0, b_q0, policy="strict_q0", use_rust=False)
    assert rq0_r == rq0_p
    assert rq0_r["verdict"] == "WHITE"
    assert rq0_r["reason_code"] == "WHITE_REPRODUCIBLE_AT_Q0"
    assert rq0_r["raw_sha256_left"] == sha256_bytes(same_tar)
    assert rq0_r["raw_sha256_right"] == sha256_bytes(same_tar)

    # 3. Container mtime/order diff -> BLACK at strict_q0, WHITE_REPRODUCIBLE_AT_Q1 at allow_q1
    a_q1 = tmp_path / "q1_a.tar"
    b_q1 = tmp_path / "q1_b.tar"
    tar_l = _build_tar(
        [
            {"path": "a.txt", "mtime": 100, "data": b"ok"},
            {"path": "b.txt", "mtime": 100, "data": b"2"},
        ]
    )
    tar_r = _build_tar(
        [
            {"path": "b.txt", "mtime": 999, "data": b"2"},
            {"path": "a.txt", "mtime": 999, "data": b"ok"},
        ]
    )
    a_q1.write_bytes(tar_l)
    b_q1.write_bytes(tar_r)
    assert bisect_builds(a_q1, b_q1, policy="strict_q0", use_rust=True)["verdict"] == "BLACK"
    rq1_r = bisect_builds(a_q1, b_q1, policy="allow_q1", use_rust=True)
    rq1_p = bisect_builds(a_q1, b_q1, policy="allow_q1", use_rust=False)
    assert rq1_r == rq1_p
    assert rq1_r["verdict"] == "WHITE"
    assert rq1_r["reason_code"] == "WHITE_REPRODUCIBLE_AT_Q1"
    assert rq1_r["raw_sha256_left"] == sha256_bytes(tar_l)
    assert rq1_r["raw_sha256_right"] == sha256_bytes(tar_r)
    assert rq1_r["raw_sha256_left"] != rq1_r["raw_sha256_right"]

    # 4. Q2 normalization: .pyc header + prefix + ELF build-id/debug + PE timestamp + Mach-O codesig
    a_q2 = tmp_path / "q2_a.tar"
    b_q2 = tmp_path / "q2_b.tar"
    a_q2.write_bytes(
        _build_tar(
            [
                {"path": "bin/app", "mode": 0o755, "data": elf_l},
                {"path": "bin/app.dll", "mode": 0o755, "data": pe_l},
                {"path": "bin/mapp", "mode": 0o755, "data": macho_l},
                {"path": "pkg/m.pyc", "mode": 0o644, "data": pyc_l},
                {"path": "share/p.txt", "mode": 0o644, "data": b"dir=/bld/run_1/src\n"},
            ]
        )
    )
    b_q2.write_bytes(
        _build_tar(
            [
                {"path": "bin/app", "mode": 0o755, "data": elf_r},
                {"path": "bin/app.dll", "mode": 0o755, "data": pe_r},
                {"path": "bin/mapp", "mode": 0o755, "data": macho_r},
                {"path": "pkg/m.pyc", "mode": 0o644, "data": pyc_r},
                {"path": "share/p.txt", "mode": 0o644, "data": b"dir=/bld/run_2/src\n"},
            ]
        )
    )
    # Without ignore_code_signatures, Mach-O LC_CODE_SIGNATURE diverges at Q2
    rsig_off = bisect_builds(
        a_q2,
        b_q2,
        policy="allow_q2",
        build_prefixes=["/bld/run_1", "/bld/run_2"],
        ignore_code_signatures=False,
        use_rust=True,
    )
    assert rsig_off["verdict"] == "BLACK"

    rq2_r = bisect_builds(
        a_q2,
        b_q2,
        policy="allow_q2",
        build_prefixes=["/bld/run_1", "/bld/run_2"],
        ignore_code_signatures=True,
        use_rust=True,
    )
    rq2_p = bisect_builds(
        a_q2,
        b_q2,
        policy="allow_q2",
        build_prefixes=["/bld/run_1", "/bld/run_2"],
        ignore_code_signatures=True,
        use_rust=False,
    )
    assert rq2_r == rq2_p
    assert rq2_r["verdict"] == "WHITE"
    assert rq2_r["reason_code"] == "WHITE_REPRODUCIBLE_AT_Q2"

    # 5. Conda info/index.json timestamp diff -> WHITE_REPRODUCIBLE_AT_Q3 under semantic_q3
    c_l = _build_conda_v2(
        tmp_path / "c_left.conda",
        pkg_name="cbi",
        version="1.0.0",
        build_str="h000_0",
        index_json={"name": "cbi", "version": "1.0.0", "timestamp": 1_700_000_001},
        pkg_entries=[{"path": "bin/app", "mode": 0o775, "data": elf_l}],
    )
    c_r = _build_conda_v2(
        tmp_path / "c_right.conda",
        pkg_name="cbi",
        version="1.0.0",
        build_str="h000_0",
        index_json={"name": "cbi", "version": "1.0.0", "timestamp": 1_700_000_999},
        pkg_entries=[{"path": "bin/app", "mode": 0o775, "data": elf_r}],
    )
    rq3_r = bisect_builds(c_l, c_r, policy="semantic_q3", use_rust=True)
    rq3_p = bisect_builds(c_l, c_r, policy="semantic_q3", use_rust=False)
    assert rq3_r == rq3_p
    assert rq3_r["verdict"] == "WHITE"
    assert rq3_r["reason_code"] == "WHITE_REPRODUCIBLE_AT_Q3"

    # 6. 0% semantic tamper leakage on 1-byte ELF .text or .pyc bytecode mutation at Q3
    for m_path, b_left, b_right in (
        ("bin/app", elf_l, elf_text_tamper),
        ("pkg/m.pyc", pyc_l, pyc_tamper),
    ):
        tl = tmp_path / f"tamper_l_{Path(m_path).name}.tar"
        tr = tmp_path / f"tamper_r_{Path(m_path).name}.tar"
        tl.write_bytes(_build_tar([{"path": m_path, "mode": 0o755, "data": b_left}]))
        tr.write_bytes(_build_tar([{"path": m_path, "mode": 0o755, "data": b_right}]))
        rtam_r = bisect_builds(tl, tr, policy="semantic_q3", use_rust=True)
        rtam_p = bisect_builds(tl, tr, policy="semantic_q3", use_rust=False)
        assert rtam_r == rtam_p
        assert rtam_r["verdict"] == "BLACK"
        assert rtam_r["reason_code"] == "BLACK_REPRODUCIBILITY_DIVERGENCE"
        assert rtam_r["member_path"] == m_path

    # 7. O(log2 N) Merkle bisection step bound on 128-member archive
    n_members = 128
    left_ents = [
        {"path": f"m_{i:03d}.txt", "data": f"payload-{i:03d}\n".encode()} for i in range(n_members)
    ]
    right_ents = [dict(e) for e in left_ents]
    right_ents[97]["data"] = b"payload-097-MUTATED\n"
    ml_p = tmp_path / "merkle_l.tar"
    mr_p = tmp_path / "merkle_r.tar"
    ml_p.write_bytes(_build_tar(left_ents))
    mr_p.write_bytes(_build_tar(right_ents))
    rmk_r = bisect_builds(ml_p, mr_p, policy="semantic_q3", use_rust=True)
    rmk_p = bisect_builds(ml_p, mr_p, policy="semantic_q3", use_rust=False)
    assert rmk_r == rmk_p
    assert rmk_r["verdict"] == "BLACK"
    assert rmk_r["member_path"] == "m_097.txt"
    assert rmk_r["bisection_steps"] <= math.ceil(math.log2(n_members)) + 1


# ===========================================================================
# 6. CLI, 5 New MCP Tools (+ Confinement), and 10-Stage certify_lifecycle
# ===========================================================================


def test_wave5_cli_mcp_confinement_and_10_stage_certify_lifecycle(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Verify all 5 new CLI subcommands, 5 new MCP tools + root confinement, and 10-stage pipe."""
    root_dir = tmp_path / "allowed"
    root_dir.mkdir()
    outside_f = tmp_path / "outside.sh"
    outside_f.write_text("set -euo pipefail\necho hi\n", encoding="utf-8")

    # Fixtures inside allowed root
    elf_ok = _build_elf64_full(exported_syms=["PyInit_ok"], data_bytes=_py_mod_gil_slot64(1))
    ft_tar = root_dir / "pkg_ft.tar"
    ft_tar.write_bytes(
        _build_tar(
            [
                {
                    "path": "lib/python3.14t/site-packages/p/_ok.cpython-314t-x86_64-linux-gnu.so",
                    "mode": 0o755,
                    "data": elf_ok,
                },
                {
                    "path": "lib/python3.14t/site-packages/p/__init__.py",
                    "mode": 0o644,
                    "data": b"OK = 1\n",
                },
            ]
        )
    )
    ft_tar_copy = root_dir / "pkg_ft_copy.tar"
    ft_tar_copy.write_bytes(ft_tar.read_bytes())

    waves_json = root_dir / "waves.json"
    waves_json.write_text(
        json.dumps(
            {"recipes": [{"name": "base"}, {"name": "top", "requirements": {"host": ["base"]}}]}
        ),
        encoding="utf-8",
    )
    script_sh = root_dir / "build.sh"
    script_sh.write_text("#!/bin/sh\nset -euo pipefail\necho build_ok\n", encoding="utf-8")

    # 1. All 5 new CLI subcommands: Rust vs --no-rust parity
    for argv in (
        ["prove-dlopen", str(ft_tar), "--json"],
        ["prove-freethread", str(ft_tar), "--target-abi", "cp314t", "--json"],
        ["prove-waves", str(waves_json), "--json"],
        ["prove-script", str(script_sh), "--json"],
        ["bisect-builds", str(ft_tar), str(ft_tar_copy), "--policy", "strict_q0", "--json"],
    ):
        assert cli_main(argv) == 0
        out_rust = json.loads(capsys.readouterr().out)
        assert cli_main([*argv, "--no-rust"]) == 0
        out_py = json.loads(capsys.readouterr().out)
        assert out_rust == out_py
        assert out_rust["verdict"] == "WHITE"

    # 2. All 5 new MCP tools + PKG_PROBATIO_ALLOWED_ROOT confinement
    monkeypatch.setenv("PKG_PROBATIO_ALLOWED_ROOT", str(root_dir))
    mcp_calls: list[tuple[str, dict[str, Any]]] = [
        ("pkg_probatio_prove_dlopen", {"archive_path": str(ft_tar)}),
        ("pkg_probatio_prove_freethread", {"archive_path": str(ft_tar), "target_abi": "cp314t"}),
        ("pkg_probatio_prove_waves", {"buildout_path": str(waves_json)}),
        ("pkg_probatio_prove_script", {"script_path": str(script_sh)}),
        (
            "pkg_probatio_bisect_builds",
            {"left_path": str(ft_tar), "right_path": str(ft_tar_copy), "policy": "strict_q0"},
        ),
    ]
    for idx, (tool_name, tool_args) in enumerate(mcp_calls, start=1):
        resp = handle_request(
            {
                "jsonrpc": "2.0",
                "id": idx,
                "method": "tools/call",
                "params": {"name": tool_name, "arguments": tool_args},
            }
        )
        wire = resp["result"]["content"][0]["text"]
        assert len(wire) <= MAX_WIRE_CHARS
        assert json.loads(wire)["verdict"] == "WHITE"

    # Traversal outside PKG_PROBATIO_ALLOWED_ROOT rejected cleanly
    trav = handle_request(
        {
            "jsonrpc": "2.0",
            "id": 99,
            "method": "tools/call",
            "params": {
                "name": "pkg_probatio_prove_script",
                "arguments": {"script_path": str(root_dir / ".." / "outside.sh")},
            },
        }
    )
    assert "error" in trav
    assert "PATH_OUTSIDE_ALLOWED_ROOT" in trav["error"]["message"]

    # 3. 5-stage default bundle receipt stability + extended 10-stage certify_lifecycle
    base_5: dict[str, Any] = {
        "pkg_name": "ten-stage-demo",
        "version": "1.0.0",
        "recipe": {
            "ecosystem": "conda",
            "name": "ten-stage-demo",
            "requirements": {"run": ["zlib >=1.2"]},
        },
        "autopsy": {"log_text": "build ok\n", "build_succeeded": True},
        "payload": {
            "members": [
                {"path": "a.py", "kind": "file", "mode": 0o644, "data_hex": b"A=1\n".hex()}
            ],
            "source_date_epoch": 100,
        },
        "revdep": {},
        "notary": {
            "vcs_tree": {"a.py": "A=1\n"},
            "tarball_tree": {"a.py": "A=1\n"},
            "approval": {
                "auto_sign": True,
                "builder_id": "ci",
                "builder_key": "bk",
                "approver_id": "rel",
                "approver_key": "ak",
                "secret_key": "sk",
                "src_channel": "staging",
                "dst_channel": "stable",
                "expiry_epoch": 2_000_000_000,
                "now_epoch": 1_750_000_000,
            },
        },
    }
    r5_r = certify_lifecycle(base_5, use_rust=True)
    r5_p = certify_lifecycle(base_5, use_rust=False)
    assert r5_r == r5_p
    assert r5_r["verdict"] == "WHITE"
    assert len(r5_r["stages"]) == 5

    bundle_10: dict[str, Any] = {
        **base_5,
        "dlopen": {"archive_path": str(ft_tar)},
        "freethread": {"archive_path": str(ft_tar), "target_abi": "cp314t"},
        "waves": {"buildout_path": str(waves_json)},
        "script": {"script_path": str(script_sh)},
        "bisect": {"left_path": str(ft_tar), "right_path": str(ft_tar_copy), "policy": "strict_q0"},
    }
    r10_r = certify_lifecycle(bundle_10, use_rust=True)
    r10_p = certify_lifecycle(bundle_10, use_rust=False)
    assert r10_r == r10_p
    assert r10_r["verdict"] == "WHITE"
    assert len(r10_r["stages"]) == 10
    assert r10_r["input_sha256"] != r5_r["input_sha256"]

    # Failing optional stage propagates BLACK cleanly
    bundle_10_bad = {**bundle_10, "script": "set -euo pipefail\ncurl https://example.org/x\n"}
    r10b_r = certify_lifecycle(bundle_10_bad, use_rust=True)
    r10b_p = certify_lifecycle(bundle_10_bad, use_rust=False)
    assert r10b_r == r10b_p
    assert r10b_r["verdict"] == "BLACK"
    assert "script_hermetic" in r10b_r["failing_stages"]
