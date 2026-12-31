"""Python free-threaded (cp313t/cp314t/cp315t) ABI and lock-order static prover."""

from __future__ import annotations

import contextlib
import lzma
import os
import stat
import struct
import tarfile
import tempfile
import zipfile
import zlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from pkg_probatio.contracts import (
    MAX_ARCHIVE_BYTES,
    MAX_EXPANSION_RATIO,
    MAX_STDIN_BYTES,
    RECEIPT_SCHEMA_VERSION,
    canonical_json,
    finalize_receipt,
    invariant_contract,
    rule_contract,
    sha256_bytes,
    sha256_text,
    value_has_bidi_or_nul,
)
from pkg_probatio.payload_closure import (
    MAX_ARCHIVE_MEMBERS,
    MAX_TRUSTED_ARCHIVE_BYTES,
    _ArchiveEscapeError,
    _DecompressionBombError,
    _format_bomb_hint_py,
    _is_bad_path_or_link_py,
    _load_archive_bundle,
    _open_regular_file_bytes,
    _parse_ir_members_py,
    _RawMember,
    _read_source_bytes_bounded,
    _strip_dot_slash,
    _write_binary_arena,
)
from pkg_probatio.rust_bridge import (
    call_rust_worker,
    find_worker_binary,
    invoke_kernel,
    register_python_fallback,
)

_MAX_BINARY_SYMBOLS = 65_536

_MACHO_LAYOUTS: dict[int, tuple[int, bool, bool]] = {
    0xFEEDFACE: (28, False, False),
    0xCEFAEDFE: (28, True, False),
    0xFEEDFACF: (32, False, True),
    0xCFFAEDFE: (32, True, True),
}

_LEGACY_GIL_APIS: frozenset[str] = frozenset(
    {"PyEval_InitThreads", "PyEval_AcquireLock", "PyEval_ReleaseLock"}
)

_BORROWED_REF_APIS: frozenset[str] = frozenset(
    {
        "PyDict_GetItem",
        "PyDict_GetItemString",
        "PyDict_GetItemWithError",
        "PyList_GetItem",
        "PyTuple_GetItem",
        "PyWeakref_GetObject",
    }
)

_MITIGATION_APIS: frozenset[str] = frozenset(
    {
        "PyCriticalSection_Begin",
        "PyCriticalSection2_Begin",
        "PyDict_GetItemRef",
        "PyList_GetItemRef",
        "PyMutex_Lock",
    }
)

_HAZARD_PRIORITY: dict[str, int] = {
    "BLACK_FREETHREAD_LAYOUT_MISMATCH": 1,
    "BLACK_FREETHREAD_ABI3_INCOMPATIBLE": 2,
    "BLACK_FREETHREAD_LEGACY_GIL_API": 3,
    "BLACK_FREETHREAD_GIL_FALLBACK": 4,
    "BLACK_UNSAFE_BORROWED_REF": 5,
    "BLACK_LOCK_ACROSS_IMPORT_HAZARD": 6,
}

_LOCK_CONSTRUCTORS: frozenset[str] = frozenset(
    {
        "Lock",
        "RLock",
        "Semaphore",
        "BoundedSemaphore",
        "Condition",
        "Barrier",
        "allocate_lock",
    }
)

_NON_LOCK_WORDS: frozenset[str] = frozenset(
    {
        "block",
        "blocks",
        "clock",
        "clocks",
        "unlock",
        "deadlock",
        "warlock",
        "padlock",
        "airlock",
        "interlock",
        "gridlock",
        "headlock",
        "wedlock",
        "hemlock",
        "shylock",
    }
)

_LOCK_WORDS: frozenset[str] = frozenset(
    {"lock", "locks", "rlock", "mutex", "semaphore", "rwlock", "spinlock", "flock"}
)

_PY_KEYWORDS: frozenset[str] = frozenset(
    {
        "and",
        "as",
        "assert",
        "async",
        "await",
        "break",
        "class",
        "continue",
        "def",
        "del",
        "elif",
        "else",
        "except",
        "finally",
        "for",
        "from",
        "global",
        "if",
        "import",
        "in",
        "is",
        "lambda",
        "nonlocal",
        "not",
        "or",
        "pass",
        "raise",
        "return",
        "try",
        "while",
        "with",
        "yield",
    }
)


# ---------------------------------------------------------------------------
# ABI Tag Normalization & Auto-Detection (1:1 Rust Parity)
# ---------------------------------------------------------------------------


def _normalize_target_abi(raw: str) -> str:
    s = raw.strip().lower()
    if not s or s == "auto":
        return "auto"
    if s.startswith("py3") and len(s) > 3:
        return "cp" + s[2:]
    if s.startswith("3.") and len(s) > 2:
        return "cp3" + s[2:]
    return s


def _parse_abi_spec(abi: str) -> tuple[bool, str | None]:
    low = abi.strip().lower()
    if low == "abi3t":
        return True, None
    if low.startswith("cp3"):
        rest = low[3:]
        is_ft = rest.endswith("t")
        digits = rest[:-1] if is_ft else rest
        if digits and digits.isdigit():
            return is_ft, digits
    return low.endswith("t") and low.startswith("cp3"), None


def _find_py_build_tag(s: str) -> tuple[str, bool] | None:
    low = s.lower()
    n = len(low)
    i = 0
    while i + 3 < n:
        if low[i : i + 2] in ("py", "cp") and low[i + 2] == "3":
            d_start = i + 3
            d_end = d_start
            while d_end < n and low[d_end].isdigit():
                d_end += 1
            if d_end > d_start:
                has_t = d_end < n and low[d_end] == "t"
                after = d_end + 1 if has_t else d_end
                valid_tail = False
                if after >= n or low[after] == "_" or not low[after].isalnum():
                    valid_tail = True
                elif low[after] == "h":
                    hex_cnt = 0
                    k = after + 1
                    while k < n and low[k] in "0123456789abcdef":
                        hex_cnt += 1
                        k += 1
                    valid_tail = hex_cnt >= 4
                if valid_tail:
                    return low[d_start:d_end], has_t
        i += 1
    return None


def _parse_site_pkg_dir(path: str) -> tuple[str, bool] | None:
    low = _strip_dot_slash(path).lower()
    if not low.startswith("lib/python3."):
        return None
    rest = low[12:]
    d_end = 0
    while d_end < len(rest) and rest[d_end].isdigit():
        d_end += 1
    if d_end == 0:
        return None
    minor = rest[:d_end]
    tail = rest[d_end:]
    if tail.startswith("t/site-packages/"):
        return minor, True
    if tail.startswith("/site-packages/"):
        return minor, False
    return None


def _find_ext_tag(path: str, prefix: str) -> tuple[str, bool] | None:
    low = _strip_dot_slash(path).lower()
    idx = low.find(prefix)
    if idx < 0:
        return None
    rest = low[idx + len(prefix) :]
    d_end = 0
    while d_end < len(rest) and rest[d_end].isdigit():
        d_end += 1
    if d_end == 0:
        return None
    minor = rest[:d_end]
    tail = rest[d_end:]
    if tail.startswith("t-") or tail.startswith("t."):
        return minor, True
    if tail.startswith("-") or tail.startswith("."):
        return minor, False
    return None


def _is_abi3t_path(low: str) -> bool:
    return any(tok in low for tok in (".abi3t.so", ".abi3t.pyd", ".abi3t.dylib", ".abi3t-"))


def _is_abi3_path(low: str) -> bool:
    if _is_abi3t_path(low):
        return False
    return any(tok in low for tok in (".abi3.so", ".abi3.pyd", ".abi3.dylib", ".abi3-"))


def _is_compiled_extension_member(low_path: str) -> bool:
    return low_path.endswith((".so", ".pyd", ".dll", ".dylib")) or ".so." in low_path


def _extract_dep_pkg_name_ft(spec: str) -> str:
    s = spec.strip()
    if "::" in s:
        s = s.rsplit("::", 1)[-1]
    tok = s.split()[0] if s.split() else ""
    for sep in ("<", ">", "=", "!", "~"):
        if sep in tok:
            tok = tok.split(sep, 1)[0]
    return tok.strip().lower()


def _resolve_target_abi(
    req_abi: str,
    conda_build: str,
    conda_depends: list[str],
    members: list[_RawMember],
) -> tuple[str, bool, str | None]:
    norm_req = _normalize_target_abi(req_abi)
    if norm_req != "auto":
        is_ft, minor = _parse_abi_spec(norm_req)
        return norm_req, is_ft, minor

    build_tag = _find_py_build_tag(conda_build) if conda_build else None
    build_minor = build_tag[0] if build_tag is not None else None
    build_has_t = build_tag[1] if build_tag is not None else False

    # 1. Inspect Conda depends first (python-freethreading / python_abi / explicit python pin).
    for dep in conda_depends:
        pkg_name = _extract_dep_pkg_name_ft(dep)
        low = dep.lower()
        if "python-freethreading" in low or "freethreading" in pkg_name:
            pos = low.find("3.")
            if pos >= 0:
                rest = low[pos + 2 :]
                d_end = 0
                while d_end < len(rest) and rest[d_end].isdigit():
                    d_end += 1
                if d_end > 0:
                    minor = rest[:d_end]
                    return f"cp3{minor}t", True, minor
            if build_minor is not None:
                return f"cp3{build_minor}t", True, build_minor
            return "cp313t", True, None
        if pkg_name == "python_abi":
            tag = _find_py_build_tag(low)
            if tag is not None:
                minor, is_ft = tag
                abi = f"cp3{minor}t" if is_ft else f"cp3{minor}"
                return abi, is_ft, minor
        if pkg_name == "python":
            parts = low.split()
            if len(parts) >= 3:
                tag = _find_py_build_tag(parts[2])
                if tag is not None:
                    minor, is_ft = tag
                    abi = f"cp3{minor}t" if is_ft else f"cp3{minor}"
                    return abi, is_ft, minor

    if build_minor is not None and build_has_t:
        return f"cp3{build_minor}t", True, build_minor

    # 2. Inspect sorted member paths (prefer free-threaded indicator first).
    sorted_paths = sorted(_strip_dot_slash(m.path) for m in members)
    for p in sorted_paths:
        sp = _parse_site_pkg_dir(p)
        if sp is not None and sp[1]:
            return f"cp3{sp[0]}t", True, sp[0]
        low = p.lower()
        if _is_compiled_extension_member(low):
            et = _find_ext_tag(p, ".cpython-3")
            if et is not None and et[1]:
                return f"cp3{et[0]}t", True, et[0]
            if low.endswith(".pyd"):
                pt = _find_ext_tag(p, ".cp3")
                if pt is not None and pt[1]:
                    return f"cp3{pt[0]}t", True, pt[0]
            if _is_abi3t_path(low):
                return "abi3t", True, None

    for p in sorted_paths:
        sp = _parse_site_pkg_dir(p)
        if sp is not None and not sp[1]:
            return f"cp3{sp[0]}", False, sp[0]
        low = p.lower()
        if _is_compiled_extension_member(low):
            et = _find_ext_tag(p, ".cpython-3")
            if et is not None and not et[1]:
                return f"cp3{et[0]}", False, et[0]
            if low.endswith(".pyd"):
                pt = _find_ext_tag(p, ".cp3")
                if pt is not None and not pt[1]:
                    return f"cp3{pt[0]}", False, pt[0]

    if build_minor is not None:
        return f"cp3{build_minor}", False, build_minor

    return "auto", False, None


# ---------------------------------------------------------------------------
# Bounds-Safe ELF / Mach-O / PE Parser for C-Extension Symbols & GIL Slots
# ---------------------------------------------------------------------------


@dataclass
class _ParsedExtBinary:
    is64: bool = True
    le: bool = True
    imported_symbols: list[str] = field(default_factory=list)
    exported_symbols: list[str] = field(default_factory=list)
    slot_sections: list[bytes] = field(default_factory=list)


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


def _map_vaddr(vaddr: int, segments: list[tuple[int, int, int]]) -> int | None:
    for lv, loff, lsz in segments:
        if lv <= vaddr < lv + lsz:
            return loff + (vaddr - lv)
    return None


def _normalize_py_sym(sym: str) -> str:
    s = sym
    if s.startswith("_Py"):
        s = s[1:]
    at = s.find("@")
    if at > 0 and s[at + 1 :].isdigit():
        s = s[:at]
    return s


def _is_elf_slot_section(name: str) -> bool:
    return name in (".data", ".data.rel.ro", ".data.rel.ro.local", ".rodata") or name.startswith(
        ".rodata."
    )


def _parse_elf_ext(data: bytes) -> _ParsedExtBinary:
    if len(data) < 52 or data[4] not in (1, 2) or data[5] not in (1, 2):
        raise ValueError("malformed_elf_header")
    is64 = data[4] == 2
    le = data[5] == 1
    if is64:
        if len(data) < 64:
            raise ValueError("malformed_elf_header")
        phoff = _read_u64(data, 32, le)
        shoff = _read_u64(data, 40, le)
        phentsize = _read_u16(data, 54, le)
        phnum = _read_u16(data, 56, le)
        shentsize = _read_u16(data, 58, le)
        shnum = _read_u16(data, 60, le)
        shstrndx = _read_u16(data, 62, le)
    else:
        phoff = _read_u32(data, 28, le)
        shoff = _read_u32(data, 32, le)
        phentsize = _read_u16(data, 42, le)
        phnum = _read_u16(data, 44, le)
        shentsize = _read_u16(data, 46, le)
        shnum = _read_u16(data, 48, le)
        shstrndx = _read_u16(data, 50, le)
    if (
        phoff is None
        or shoff is None
        or phentsize is None
        or phnum is None
        or shentsize is None
        or shnum is None
        or shstrndx is None
    ):
        raise ValueError("malformed_elf_header")

    min_ph = 56 if is64 else 32
    if (phnum > 0 and phentsize < min_ph) or phoff + phnum * phentsize > len(data):
        raise ValueError("malformed_elf_header")

    loads: list[tuple[int, int, int]] = []
    dyn_range: tuple[int, int] | None = None
    for i in range(phnum):
        base = phoff + i * phentsize
        p_type = _read_u32(data, base, le) or 0
        if is64:
            p_offset = _read_u64(data, base + 8, le) or 0
            p_vaddr = _read_u64(data, base + 16, le) or 0
            p_filesz = _read_u64(data, base + 32, le) or 0
        else:
            p_offset = _read_u32(data, base + 4, le) or 0
            p_vaddr = _read_u32(data, base + 8, le) or 0
            p_filesz = _read_u32(data, base + 16, le) or 0
        end = p_offset + p_filesz
        if end > len(data):
            raise ValueError("malformed_elf_header")
        if p_type == 1:
            loads.append((p_vaddr, p_offset, p_filesz))
        elif p_type == 2:
            dyn_range = (p_offset, end)

    imported: set[str] = set()
    exported: set[str] = set()
    slot_sections: list[bytes] = []

    if shnum > 0 and shoff > 0:
        min_sh = 64 if is64 else 40
        if shentsize < min_sh or shoff + shnum * shentsize > len(data):
            raise ValueError("malformed_elf_header")
        sections: list[tuple[int, int, int, int, int, int]] = []
        for i in range(shnum):
            base = shoff + i * shentsize
            sh_name = _read_u32(data, base, le) or 0
            sh_type = _read_u32(data, base + 4, le) or 0
            if is64:
                sh_offset = _read_u64(data, base + 24, le) or 0
                sh_size = _read_u64(data, base + 32, le) or 0
                sh_link = _read_u32(data, base + 40, le) or 0
                sh_entsize = _read_u64(data, base + 56, le) or 0
            else:
                sh_offset = _read_u32(data, base + 16, le) or 0
                sh_size = _read_u32(data, base + 20, le) or 0
                sh_link = _read_u32(data, base + 24, le) or 0
                sh_entsize = _read_u32(data, base + 36, le) or 0
            if sh_type != 8 and sh_offset + sh_size > len(data):
                raise ValueError("malformed_elf_header")
            sections.append((sh_name, sh_type, sh_offset, sh_size, sh_link, sh_entsize))

        shstr = b""
        if 0 <= shstrndx < len(sections) and sections[shstrndx][1] != 8:
            _, _, soff, ssz, _, _ = sections[shstrndx]
            shstr = data[soff : soff + ssz]

        sym_min = 24 if is64 else 16
        for sh_name, sh_type, sh_offset, sh_size, sh_link, sh_entsize in sections:
            sname = (_read_cstr(shstr, sh_name) if shstr else "") or ""
            if sh_type in (2, 11) and 0 <= sh_link < len(sections):
                step = sh_entsize if sh_entsize >= sym_min else sym_min
                _, ltype, loff, lsz, _, _ = sections[sh_link]
                if ltype != 8 and step > 0:
                    str_slice = data[loff : loff + lsz]
                    for idx in range(min(sh_size // step, _MAX_BINARY_SYMBOLS)):
                        pos = sh_offset + idx * step
                        st_name = _read_u32(data, pos, le) or 0
                        st_shndx = (
                            _read_u16(data, pos + 6, le) if is64 else _read_u16(data, pos + 14, le)
                        ) or 0
                        if st_name > 0:
                            sym = _read_cstr(str_slice, st_name)
                            if sym:
                                norm_s = _normalize_py_sym(sym)
                                if st_shndx == 0:
                                    imported.add(norm_s)
                                else:
                                    exported.add(norm_s)
            elif sh_type != 8 and sh_size > 0 and _is_elf_slot_section(sname):
                slot_sections.append(data[sh_offset : sh_offset + sh_size])
    else:
        # Fallback when section headers are stripped: read PT_DYNAMIC symtab + PT_LOAD bytes.
        for _, loff, lsz in loads:
            if lsz > 0:
                slot_sections.append(data[loff : loff + lsz])
        if dyn_range is not None:
            dyn_slice = data[dyn_range[0] : dyn_range[1]]
            step = 16 if is64 else 8
            strtab_vaddr: int | None = None
            strsz = 0
            symtab_vaddr: int | None = None
            syment = 24 if is64 else 16
            hash_vaddr: int | None = None
            for pos in range(0, len(dyn_slice) - step + 1, step):
                if is64:
                    tag = _read_u64(dyn_slice, pos, le) or 0
                    val = _read_u64(dyn_slice, pos + 8, le) or 0
                else:
                    tag = _read_u32(dyn_slice, pos, le) or 0
                    val = _read_u32(dyn_slice, pos + 4, le) or 0
                if tag == 0:
                    break
                if tag == 5:
                    strtab_vaddr = val
                elif tag == 10:
                    strsz = val
                elif tag == 6:
                    symtab_vaddr = val
                elif tag == 11 and val >= (24 if is64 else 16):
                    syment = val
                elif tag == 4:
                    hash_vaddr = val
            if strtab_vaddr is not None and symtab_vaddr is not None:
                mstr = _map_vaddr(strtab_vaddr, loads)
                str_off = strtab_vaddr if mstr is None else mstr
                if str_off + strsz > len(data):
                    raise ValueError("malformed_elf_header")
                strtab = data[str_off : str_off + strsz]
                msym = _map_vaddr(symtab_vaddr, loads)
                sym_off = symtab_vaddr if msym is None else msym
                nsyms = 0
                if hash_vaddr is not None:
                    mh = _map_vaddr(hash_vaddr, loads)
                    h_off = hash_vaddr if mh is None else mh
                    nchain = _read_u32(data, h_off + 4, le)
                    if nchain is not None:
                        nsyms = min(nchain, _MAX_BINARY_SYMBOLS)
                elif sym_off < str_off and syment > 0:
                    nsyms = min((str_off - sym_off) // syment, _MAX_BINARY_SYMBOLS)
                for idx in range(nsyms):
                    sp = sym_off + idx * syment
                    if sp + syment > len(data):
                        break
                    st_name = _read_u32(data, sp, le) or 0
                    st_shndx = (
                        _read_u16(data, sp + 6, le) if is64 else _read_u16(data, sp + 14, le)
                    ) or 0
                    if st_name > 0:
                        sym = _read_cstr(strtab, st_name)
                        if sym:
                            norm_s = _normalize_py_sym(sym)
                            if st_shndx == 0:
                                imported.add(norm_s)
                            else:
                                exported.add(norm_s)

    return _ParsedExtBinary(
        is64=is64,
        le=le,
        imported_symbols=sorted(imported),
        exported_symbols=sorted(exported),
        slot_sections=slot_sections,
    )


def _parse_macho_ext(data: bytes) -> _ParsedExtBinary:
    magic = _read_u32(data, 0, False)
    if magic not in _MACHO_LAYOUTS:
        raise ValueError("malformed_macho_header")
    hdr_sz, le, is64 = _MACHO_LAYOUTS[magic]
    ncmds = _read_u32(data, 16, le)
    sizeofcmds = _read_u32(data, 20, le)
    if ncmds is None or sizeofcmds is None or hdr_sz + sizeofcmds > len(data):
        raise ValueError("malformed_macho_header")
    cmds_end = hdr_sz + sizeofcmds
    pos = hdr_sz
    imported: set[str] = set()
    exported: set[str] = set()
    slot_sections: list[bytes] = []

    for _ in range(ncmds):
        cmd = _read_u32(data, pos, le)
        cmdsize = _read_u32(data, pos + 4, le)
        if cmd is None or cmdsize is None or cmdsize < 8 or pos + cmdsize > cmds_end:
            raise ValueError("malformed_macho_header")
        cslice = data[pos : pos + cmdsize]
        if cmd == 0x02:
            if cmdsize < 24:
                raise ValueError("malformed_macho_header")
            symoff = _read_u32(cslice, 8, le) or 0
            nsyms = _read_u32(cslice, 12, le) or 0
            stroff = _read_u32(cslice, 16, le) or 0
            strsize = _read_u32(cslice, 20, le) or 0
            nlist_sz = 16 if is64 else 12
            if symoff + nsyms * nlist_sz > len(data) or stroff + strsize > len(data):
                raise ValueError("malformed_macho_header")
            strtab = data[stroff : stroff + strsize]
            for idx in range(min(nsyms, _MAX_BINARY_SYMBOLS)):
                sp = symoff + idx * nlist_sz
                n_strx = _read_u32(data, sp, le) or 0
                n_type = data[sp + 4]
                n_sect = data[sp + 5]
                if (n_type & 0xE0) != 0 or n_strx == 0:
                    continue
                sname = _read_cstr(strtab, n_strx)
                if not sname:
                    continue
                norm_s = _normalize_py_sym(sname)
                if (n_type & 0x0E) == 0 and n_sect == 0:
                    imported.add(norm_s)
                elif n_sect != 0:
                    exported.add(norm_s)
        elif (cmd == 0x19 and is64) or (cmd == 0x01 and not is64):
            seg_hdr = 72 if is64 else 56
            sect_sz = 80 if is64 else 68
            if cmdsize < seg_hdr:
                raise ValueError("malformed_macho_header")
            nsects = _read_u32(cslice, 64 if is64 else 48, le) or 0
            if seg_hdr + nsects * sect_sz > cmdsize:
                raise ValueError("malformed_macho_header")
            for idx in range(nsects):
                sb = seg_hdr + idx * sect_sz
                sectname = (
                    cslice[sb : sb + 16].split(b"\x00", 1)[0].decode("ascii", errors="ignore")
                )
                segname = (
                    cslice[sb + 16 : sb + 32].split(b"\x00", 1)[0].decode("ascii", errors="ignore")
                )
                if is64:
                    size = _read_u64(cslice, sb + 40, le) or 0
                    offset = _read_u32(cslice, sb + 48, le) or 0
                    flags = _read_u32(cslice, sb + 64, le) or 0
                else:
                    size = _read_u32(cslice, sb + 36, le) or 0
                    offset = _read_u32(cslice, sb + 40, le) or 0
                    flags = _read_u32(cslice, sb + 56, le) or 0
                if (flags & 0xFF) != 1 and size > 0:
                    if offset + size > len(data):
                        raise ValueError("malformed_macho_header")
                    if segname.startswith("__DATA") or (
                        segname == "__TEXT" and sectname == "__const"
                    ):
                        slot_sections.append(data[offset : offset + size])
        pos += cmdsize

    return _ParsedExtBinary(
        is64=is64,
        le=le,
        imported_symbols=sorted(imported),
        exported_symbols=sorted(exported),
        slot_sections=slot_sections,
    )


def _is_non_text_byte(b: int) -> bool:
    return b == 0 or (b < 0x20 and b not in (9, 10, 13)) or b > 0x7E


def _is_pe_candidate(path: str, data: bytes) -> bool:
    if data[:2] != b"MZ":
        return False
    if path.lower().endswith((".exe", ".dll", ".pyd", ".sys")):
        return True
    return any(_is_non_text_byte(b) for b in data[:64])


def _parse_pe_ext(data: bytes) -> _ParsedExtBinary:
    pe_off = _read_u32(data, 0x3C, True)
    if len(data) < 64 or pe_off is None or data[pe_off : pe_off + 4] != b"PE\x00\x00":
        raise ValueError("malformed_pe_header")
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
        raise ValueError("malformed_pe_header")
    opt_magic = _read_u16(data, opt_off, True)
    if opt_magic == 0x10B:
        is64 = False
        dd_off = opt_off + 96
    elif opt_magic == 0x20B:
        is64 = True
        dd_off = opt_off + 112
    else:
        raise ValueError("malformed_pe_header")

    sec_off = opt_off + opt_sz
    sections: list[tuple[int, int, int]] = []
    slot_sections: list[bytes] = []
    for i in range(num_sec):
        b = sec_off + i * 40
        sec_name = data[b : b + 8].split(b"\x00", 1)[0].decode("ascii", errors="ignore")
        vsz = _read_u32(data, b + 8, True) or 0
        vaddr = _read_u32(data, b + 12, True) or 0
        rsz = _read_u32(data, b + 16, True) or 0
        roff = _read_u32(data, b + 20, True) or 0
        if roff + rsz > len(data):
            raise ValueError("malformed_pe_header")
        sections.append((vaddr, roff, max(vsz, rsz)))
        if sec_name in (".data", ".rdata", ".rodata") and rsz > 0:
            slot_sections.append(data[roff : roff + rsz])

    imported: set[str] = set()
    exported: set[str] = set()

    # Export directory (data directory 0)
    if dd_off + 8 <= opt_off + opt_sz:
        exp_rva = _read_u32(data, dd_off, True) or 0
        exp_sz = _read_u32(data, dd_off + 4, True) or 0
        if exp_rva != 0 and exp_sz != 0:
            epos = _map_vaddr(exp_rva, sections)
            if epos is not None and epos + 40 <= len(data):
                num_names = _read_u32(data, epos + 24, True) or 0
                names_rva = _read_u32(data, epos + 32, True) or 0
                npos = _map_vaddr(names_rva, sections) if names_rva != 0 else None
                if npos is not None:
                    for idx in range(min(num_names, _MAX_BINARY_SYMBOLS)):
                        nrva = _read_u32(data, npos + idx * 4, True)
                        if nrva is None:
                            break
                        noff = _map_vaddr(nrva, sections)
                        if noff is not None:
                            en = _read_cstr(data, noff)
                            if en:
                                exported.add(_normalize_py_sym(en))

    # Import directory (data directory 1)
    if dd_off + 16 <= opt_off + opt_sz:
        imp_rva = _read_u32(data, dd_off + 8, True) or 0
        imp_sz = _read_u32(data, dd_off + 12, True) or 0
        if imp_rva != 0 and imp_sz != 0:
            pos = _map_vaddr(imp_rva, sections)
            if pos is None:
                raise ValueError("malformed_pe_header")
            thunk_step = 8 if is64 else 4
            ord_mask = (1 << 63) if is64 else (1 << 31)
            while pos + 20 <= len(data):
                oft = _read_u32(data, pos, True) or 0
                name_rva = _read_u32(data, pos + 12, True) or 0
                ft = _read_u32(data, pos + 16, True) or 0
                if name_rva == 0 and ft == 0:
                    break
                thunk_rva = oft if oft != 0 else ft
                tpos = _map_vaddr(thunk_rva, sections) if thunk_rva != 0 else None
                if tpos is not None:
                    for _ in range(_MAX_BINARY_SYMBOLS):
                        if tpos + thunk_step > len(data):
                            break
                        entry = (
                            _read_u64(data, tpos, True)
                            if is64
                            else _read_u32(data, tpos, True)
                        )
                        if entry is None or entry == 0:
                            break
                        if (entry & ord_mask) == 0:
                            hn_off = _map_vaddr(entry & 0x7FFFFFFF, sections)
                            if hn_off is not None and hn_off + 2 <= len(data):
                                fn = _read_cstr(data, hn_off + 2)
                                if fn:
                                    imported.add(_normalize_py_sym(fn))
                        tpos += thunk_step
                pos += 20

    return _ParsedExtBinary(
        is64=is64,
        le=True,
        imported_symbols=sorted(imported),
        exported_symbols=sorted(exported),
        slot_sections=slot_sections,
    )


def _inspect_binary_ext(m: _RawMember) -> tuple[str, _ParsedExtBinary | str | None]:
    if m.digest_only or m.kind != "file" or not m.data:
        return "ok", None
    data = m.data
    if data.startswith(b"\x7fELF"):
        if b"UPX!" in data:
            return "upx", None
        try:
            return "ok", _parse_elf_ext(data)
        except ValueError as exc:
            return "err", str(exc)
    if _read_u32(data, 0, False) in _MACHO_LAYOUTS:
        if b"UPX!" in data:
            return "upx", None
        try:
            return "ok", _parse_macho_ext(data)
        except ValueError as exc:
            return "err", str(exc)
    if _is_pe_candidate(m.path, data):
        if b"UPX!" in data:
            return "upx", None
        try:
            return "ok", _parse_pe_ext(data)
        except ValueError as exc:
            return "err", str(exc)
    return "ok", None


def _scan_py_mod_gil_slots(bin_info: _ParsedExtBinary) -> tuple[bool, bool]:
    """Return (has_gil_not_used, has_gil_used) by scanning PEP 489/703 PyModuleDef_Slot arrays."""
    found_not_used = False
    found_used = False
    is64 = bin_info.is64
    le = bin_info.le
    align = 8 if is64 else 4
    entry_sz = 16 if is64 else 8

    for sec in bin_info.slot_sections:
        slen = len(sec)
        if slen < entry_sz:
            continue
        off = 0
        while off + entry_sz <= slen:
            slot = _read_u32(sec, off, le) or 0
            if is64:
                pad = _read_u32(sec, off + 4, le) or 0
                val = _read_u64(sec, off + 8, le) or 0
            else:
                pad = 0
                val = _read_u32(sec, off + 4, le) or 0
            if slot == 4 and pad == 0 and val in (0, 1):
                valid_table = False
                for step in range(1, 9):
                    nxt = off + step * entry_sz
                    if nxt == slen:
                        valid_table = True
                        break
                    if nxt + entry_sz > slen:
                        break
                    ns = _read_u32(sec, nxt, le) or 0
                    if is64:
                        npad = _read_u32(sec, nxt + 4, le) or 0
                        nval = _read_u64(sec, nxt + 8, le) or 0
                    else:
                        npad = 0
                        nval = _read_u32(sec, nxt + 4, le) or 0
                    if ns == 0 and npad == 0 and nval == 0:
                        valid_table = True
                        break
                    if 1 <= ns <= 5 and npad == 0:
                        continue
                    break
                if valid_table:
                    if val == 1:
                        found_not_used = True
                    else:
                        found_used = True
            off += align
    return found_not_used, found_used


def _is_python_extension(path: str, pbin: _ParsedExtBinary, is_ft_target: bool) -> bool:
    if any(sym.startswith("PyInit_") for sym in pbin.exported_symbols):
        return True
    low = _strip_dot_slash(path).lower()
    if _is_abi3_path(low) or _is_abi3t_path(low):
        return True
    et = _find_ext_tag(low, ".cpython-3")
    if et is not None and (et[1] or is_ft_target):
        return True
    if low.endswith(".pyd"):
        pt = _find_ext_tag(low, ".cp3")
        if pt is not None and (pt[1] or is_ft_target):
            return True
    return False


# ---------------------------------------------------------------------------
# Plane 4: Deterministic Indentation/Token Lock-Across-Import Analyzer
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class _CodeLine:
    line_no: int
    indent: int
    code: str


def _preprocess_py_lines(src: str) -> list[_CodeLine]:
    """Strip comments and mask string interiors with 100% deterministic line/indent tracking."""
    out: list[_CodeLine] = []
    in_triple: str | None = None
    for idx, raw_line in enumerate(src.split("\n"), start=1):
        line = raw_line[:-1] if raw_line.endswith("\r") else raw_line
        indent = 0
        pos = 0
        n = len(line)
        while pos < n and line[pos] in (" ", "\t"):
            indent += 4 if line[pos] == "\t" else 1
            pos += 1
        buf: list[str] = []
        i = pos
        while i < n:
            if in_triple is not None:
                if line[i : i + 3] == in_triple:
                    in_triple = None
                    i += 3
                else:
                    i += 1
                continue
            ch = line[i]
            if ch == "#":
                break
            if line[i : i + 3] in ('"""', "'''"):
                in_triple = line[i : i + 3]
                buf.append('""')
                i += 3
                continue
            if ch in ('"', "'"):
                q = ch
                buf.append('""')
                i += 1
                while i < n:
                    if line[i] == "\\":
                        i += 2
                        continue
                    if line[i] == q:
                        i += 1
                        break
                    i += 1
                continue
            buf.append(ch)
            i += 1
        cleaned = "".join(buf).strip()
        if cleaned:
            out.append(_CodeLine(line_no=idx, indent=indent, code=cleaned))
    return out


def _is_ident_char(ch: str) -> bool:
    return ch.isalnum() or ch == "_"


def _is_lock_ident(ident: str) -> bool:
    low = ident.lower()
    parts = [p for p in low.split("_") if p]
    for p in parts:
        if p in _LOCK_WORDS:
            return True
        if p.endswith("mutex"):
            return True
        if p.endswith("lock") and p not in _NON_LOCK_WORDS and not p.endswith(("block", "clock")):
            return True
    return False


def _extract_call_names(code: str) -> list[str]:
    """Return bare callee names called in code (normalizing self.foo(...) -> foo)."""
    names: list[str] = []
    n = len(code)
    i = 0
    while i < n:
        ch = code[i]
        if ch.isalpha() or ch == "_":
            start = i
            while i < n and _is_ident_char(code[i]):
                i += 1
            ident = code[start:i]
            j = i
            while j < n and code[j] == " ":
                j += 1
            if j < n and code[j] == "(" and ident not in _PY_KEYWORDS:
                # Check if preceded by '.' (accept `self.foo(` or `<obj>.foo(`).
                if start == 0 or code[start - 1] != ".":
                    names.append(ident)
                else:
                    # Record method name if called on `self` or `cls`.
                    k = start - 2
                    while k >= 0 and _is_ident_char(code[k]):
                        k -= 1
                    recv = code[k + 1 : start - 1]
                    if recv in ("self", "cls"):
                        names.append(ident)
        else:
            i += 1
    return names


def _detect_direct_import(code: str) -> str | None:
    """Return import kind if code executes an import statement or dynamic import call."""
    for seg in code.split(";"):
        s = seg.strip()
        if not s:
            continue
        if s.startswith("import ") or s.startswith("import\t"):
            return "import_stmt"
        if s.startswith("from ") and " import " in s:
            return "from_import_stmt"
        if "importlib.import_module(" in s or _has_bare_call(s, "import_module"):
            return "importlib.import_module"
        if _has_bare_call(s, "__import__"):
            return "__import__"
    return None


def _has_bare_call(code: str, func_name: str) -> bool:
    idx = 0
    flen = len(func_name)
    n = len(code)
    while True:
        pos = code.find(func_name, idx)
        if pos < 0:
            return False
        before_ok = pos == 0 or not _is_ident_char(code[pos - 1])
        after = pos + flen
        while after < n and code[after] == " ":
            after += 1
        if before_ok and after < n and code[after] == "(":
            return True
        idx = pos + 1


def _strip_tail_ident(expr: str) -> str:
    s = expr.strip()
    if s.endswith(")"):
        open_p = s.rfind("(")
        if open_p > 0:
            s = s[:open_p].strip()
    if "." in s:
        s = s.rsplit(".", 1)[-1].strip()
    return s


def _split_top_level_commas(text: str) -> list[str]:
    parts: list[str] = []
    cur: list[str] = []
    depth = 0
    for ch in text:
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth = max(0, depth - 1)
        elif ch == "," and depth == 0:
            parts.append("".join(cur).strip())
            cur = []
            continue
        cur.append(ch)
    tail = "".join(cur).strip()
    if tail:
        parts.append(tail)
    return parts


def _find_top_level_colon(text: str) -> int:
    depth = 0
    for i, ch in enumerate(text):
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth = max(0, depth - 1)
        elif ch == ":" and depth == 0:
            return i
    return -1


def _extract_method_receiver(code: str, method: str) -> str | None:
    needle = f".{method}("
    pos = code.find(needle)
    if pos <= 0:
        return None
    end = pos
    start = end
    while start > 0 and (_is_ident_char(code[start - 1]) or code[start - 1] in ".[]"):
        start -= 1
    recv = code[start:end].strip()
    return recv if recv else None


def _collect_known_locks(lines: list[_CodeLine]) -> set[str]:
    locks: set[str] = set()
    for cl in lines:
        code = cl.code
        for meth in ("acquire", "release"):
            recv = _extract_method_receiver(code, meth)
            if recv:
                locks.add(recv)
                locks.add(_strip_tail_ident(recv))
        eq_idx = code.find("=")
        if (
            eq_idx > 0
            and (eq_idx + 1 >= len(code) or code[eq_idx + 1] != "=")
            and code[eq_idx - 1] not in ("!", "<", ">", ":")
        ):
            lhs = code[:eq_idx].strip()
            rhs = code[eq_idx + 1 :].strip()
            if lhs and any(
                _has_bare_call(rhs, ctor) or f".{ctor}(" in rhs for ctor in _LOCK_CONSTRUCTORS
            ):
                locks.add(lhs)
                locks.add(_strip_tail_ident(lhs))
    return {x for x in locks if x}


def _match_lock_in_with(ctx_header: str, known_locks: set[str]) -> str | None:
    for item in _split_top_level_commas(ctx_header):
        expr = item
        as_pos = expr.find(" as ")
        if as_pos >= 0:
            expr = expr[:as_pos].strip()
        if not expr:
            continue
        if expr in known_locks:
            return expr
        tail = _strip_tail_ident(expr)
        if tail in known_locks:
            return expr
        if any(_has_bare_call(expr, ctor) or f".{ctor}(" in expr for ctor in _LOCK_CONSTRUCTORS):
            return expr
        if tail and _is_lock_ident(tail):
            return expr
    return None


def _parse_def_name(code: str) -> str | None:
    s = code
    if s.startswith("async def "):
        s = s[10:]
    elif s.startswith("def "):
        s = s[4:]
    else:
        return None
    end = 0
    while end < len(s) and _is_ident_char(s[end]):
        end += 1
    return s[:end] if end > 0 else None


def _analyze_py_lock_across_import(member_path: str, data: bytes) -> list[dict[str, Any]]:
    text = data.decode("utf-8", errors="replace")
    lines = _preprocess_py_lines(text)
    if not lines:
        return []

    known_locks = _collect_known_locks(lines)

    # Pass 1: collect same-file function direct imports & intra-file call graph.
    direct_import: dict[str, str] = {}
    func_calls: dict[str, set[str]] = {}
    def_stack: list[tuple[int, str]] = []

    for cl in lines:
        while def_stack and cl.indent <= def_stack[-1][0]:
            def_stack.pop()
        fname = _parse_def_name(cl.code)
        if fname is not None:
            def_stack.append((cl.indent, fname))
            func_calls.setdefault(fname, set())
            continue
        if def_stack:
            cur_fn = def_stack[-1][1]
            imp = _detect_direct_import(cl.code)
            if imp is not None and cur_fn not in direct_import:
                direct_import[cur_fn] = imp
            for callee in _extract_call_names(cl.code):
                if callee != cur_fn:
                    func_calls[cur_fn].add(callee)

    # Fixed-point propagation: any helper calling an importing helper is an importing helper.
    importing_funcs: dict[str, str] = dict(direct_import)
    changed = True
    while changed:
        changed = False
        for fname in sorted(func_calls):
            if fname in importing_funcs:
                continue
            for callee in sorted(func_calls[fname]):
                if callee in importing_funcs:
                    importing_funcs[fname] = f"helper:{callee}"
                    changed = True
                    break

    # Pass 2: track LockHeld scopes (`with <lock>:` and `<lock>.acquire()`..`<lock>.release()`).
    hazards: list[dict[str, Any]] = []
    with_stack: list[tuple[int, str]] = []
    acq_stack: list[tuple[int, str]] = []
    func_indent_stack: list[int] = []
    nested_def_indent: int | None = None

    for cl in lines:
        # Pop exited scopes on dedent.
        if nested_def_indent is not None and cl.indent <= nested_def_indent:
            nested_def_indent = None
        while with_stack and cl.indent <= with_stack[-1][0]:
            with_stack.pop()
        while func_indent_stack and cl.indent <= func_indent_stack[-1]:
            exited = func_indent_stack.pop()
            acq_stack = [(fi, lk) for (fi, lk) in acq_stack if fi != exited]

        if nested_def_indent is not None:
            continue

        code = cl.code
        is_def = _parse_def_name(code) is not None
        if is_def:
            if with_stack or acq_stack:
                nested_def_indent = cl.indent
            else:
                func_indent_stack.append(cl.indent)
            continue

        # Handle `with <ctx>:` / `async with <ctx>:`
        with_rest = ""
        if code.startswith("with "):
            with_rest = code[5:]
        elif code.startswith("async with "):
            with_rest = code[11:]
        if with_rest:
            colon = _find_top_level_colon(with_rest)
            header = with_rest[:colon] if colon >= 0 else with_rest
            inline_body = with_rest[colon + 1 :].strip() if colon >= 0 else ""
            lock_expr = _match_lock_in_with(header, known_locks)
            if lock_expr is not None:
                if inline_body:
                    imp = _detect_direct_import(inline_body)
                    if imp is not None:
                        hazards.append(
                            {
                                "detail": f"lock={lock_expr};import={imp}",
                                "line": cl.line_no,
                                "member": member_path,
                                "reason_code": "BLACK_LOCK_ACROSS_IMPORT_HAZARD",
                            }
                        )
                    else:
                        for callee in _extract_call_names(inline_body):
                            if callee in importing_funcs:
                                hazards.append(
                                    {
                                        "detail": f"lock={lock_expr};helper={callee}",
                                        "line": cl.line_no,
                                        "member": member_path,
                                        "reason_code": "BLACK_LOCK_ACROSS_IMPORT_HAZARD",
                                    }
                                )
                                break
                else:
                    with_stack.append((cl.indent, lock_expr))
            continue

        # Handle `<lock>.acquire(...)` and `<lock>.release()`
        acq_recv = _extract_method_receiver(code, "acquire")
        if acq_recv is not None:
            if code.startswith("if "):
                with_stack.append((cl.indent, acq_recv))
            else:
                owner_fi = func_indent_stack[-1] if func_indent_stack else -1
                acq_stack.append((owner_fi, acq_recv))
            continue

        rel_recv = _extract_method_receiver(code, "release")
        if rel_recv is not None:
            for ridx in range(len(acq_stack) - 1, -1, -1):
                if acq_stack[ridx][1] == rel_recv or _strip_tail_ident(
                    acq_stack[ridx][1]
                ) == _strip_tail_ident(rel_recv):
                    acq_stack.pop(ridx)
                    break
            continue

        # Check LockHeld ^ ImportEdge
        active_lock = (
            with_stack[-1][1]
            if with_stack
            else (acq_stack[-1][1] if acq_stack else None)
        )
        if active_lock is not None:
            imp = _detect_direct_import(code)
            if imp is not None:
                hazards.append(
                    {
                        "detail": f"lock={active_lock};import={imp}",
                        "line": cl.line_no,
                        "member": member_path,
                        "reason_code": "BLACK_LOCK_ACROSS_IMPORT_HAZARD",
                    }
                )
            else:
                for callee in _extract_call_names(code):
                    if callee in importing_funcs:
                        hazards.append(
                            {
                                "detail": f"lock={active_lock};helper={callee}",
                                "line": cl.line_no,
                                "member": member_path,
                                "reason_code": "BLACK_LOCK_ACROSS_IMPORT_HAZARD",
                            }
                        )
                        break

    return hazards


# ---------------------------------------------------------------------------
# Core Kernel & Receipt Binding (1:1 Rust Parity)
# ---------------------------------------------------------------------------


def _compute_ft_pre_ir_sha(
    artifact_sha256: str,
    target_abi: str,
    allow_pep803_abi3t: bool,
    allow_borrowed_ref_apis: bool,
) -> str:
    return sha256_text(
        canonical_json(
            {
                "allow_borrowed_ref_apis": allow_borrowed_ref_apis,
                "allow_pep803_abi3t": allow_pep803_abi3t,
                "artifact_sha256": artifact_sha256,
                "cmd": "prove_freethread",
                "target_abi": target_abi,
            }
        )
    )


def _compute_ft_malformed_sha(artifact_sha256: str) -> str:
    return sha256_text(
        canonical_json(
            {
                "artifact_sha256": artifact_sha256,
                "cmd": "prove_freethread",
                "error": "malformed_ir",
            }
        )
    )


def _compute_ft_input_sha(
    *,
    artifact_sha256: str,
    target_abi: str,
    allow_pep803_abi3t: bool,
    allow_borrowed_ref_apis: bool,
    conda_build: str,
    conda_depends: list[str],
    members: list[_RawMember],
    member_data_shas: list[str],
) -> str:
    mem_arr = [
        {
            "data_sha256": dsha,
            "kind": m.kind,
            "link_target": m.link_target,
            "path": m.path,
        }
        for m, dsha in zip(members, member_data_shas, strict=True)
    ]
    return sha256_text(
        canonical_json(
            {
                "allow_borrowed_ref_apis": allow_borrowed_ref_apis,
                "allow_pep803_abi3t": allow_pep803_abi3t,
                "artifact_sha256": artifact_sha256,
                "cmd": "prove_freethread",
                "conda_build": conda_build,
                "conda_depends": conda_depends,
                "members": mem_arr,
                "target_abi": target_abi,
            }
        )
    )


def _make_ft_resp(
    *,
    artifact_sha256: str,
    input_sha256: str,
    target_abi: str,
    extensions_checked: int,
    python_files_checked: int,
    verdict: str,
    reason_code: str,
    hazards: list[dict[str, Any]],
    witness: dict[str, Any],
) -> dict[str, Any]:
    return finalize_receipt(
        {
            "schema_version": RECEIPT_SCHEMA_VERSION,
            "artifact_sha256": artifact_sha256,
            "input_sha256": input_sha256,
            "target_abi": target_abi,
            "extensions_checked": extensions_checked,
            "python_files_checked": python_files_checked,
            "verdict": verdict,
            "reason_code": reason_code,
            "hazards": hazards,
            "witness": witness,
        }
    )


def _prove_freethread_resolved(
    *,
    artifact_sha256: str,
    target_abi_req: str,
    allow_pep803_abi3t: bool,
    allow_borrowed_ref_apis: bool,
    conda_build: str,
    conda_depends: list[str],
    members: list[_RawMember],
) -> dict[str, Any]:
    member_data_shas = [
        m.precomputed_data_sha256 if m.precomputed_data_sha256 is not None else sha256_bytes(m.data)
        for m in members
    ]
    input_sha = _compute_ft_input_sha(
        artifact_sha256=artifact_sha256,
        target_abi=target_abi_req,
        allow_pep803_abi3t=allow_pep803_abi3t,
        allow_borrowed_ref_apis=allow_borrowed_ref_apis,
        conda_build=conda_build,
        conda_depends=conda_depends,
        members=members,
        member_data_shas=member_data_shas,
    )

    # Hard Security Dominance Gate (Pass 1): path/link escapes.
    for m in members:
        if _is_bad_path_or_link_py(m):
            return _make_ft_resp(
                artifact_sha256=artifact_sha256,
                input_sha256=input_sha,
                target_abi=_normalize_target_abi(target_abi_req),
                extensions_checked=0,
                python_files_checked=0,
                verdict="BLACK",
                reason_code="BLACK_ARCHIVE_LINK_OR_PATH_ESCAPE",
                hazards=[],
                witness={"member": m.path, "link_target": m.link_target},
            )

    # Hard Security Dominance Gate (Pass 2): binary header / UPX validation.
    parsed_bins: list[_ParsedExtBinary | None] = []
    for m in members:
        status, parsed = _inspect_binary_ext(m)
        if status == "upx":
            return _make_ft_resp(
                artifact_sha256=artifact_sha256,
                input_sha256=input_sha,
                target_abi=_normalize_target_abi(target_abi_req),
                extensions_checked=0,
                python_files_checked=0,
                verdict="BLACK",
                reason_code="BLACK_PACKED_BINARY",
                hazards=[],
                witness={"member": m.path},
            )
        if status == "err":
            return _make_ft_resp(
                artifact_sha256=artifact_sha256,
                input_sha256=input_sha,
                target_abi=_normalize_target_abi(target_abi_req),
                extensions_checked=0,
                python_files_checked=0,
                verdict="BLACK",
                reason_code="BLACK_MALFORMED_BINARY_HEADER",
                hazards=[],
                witness={"member": m.path, "detail": str(parsed)},
            )
        parsed_bins.append(parsed if isinstance(parsed, _ParsedExtBinary) else None)

    effective_abi, is_ft_target, expected_minor = _resolve_target_abi(
        target_abi_req, conda_build, conda_depends, members
    )

    hazards: list[dict[str, Any]] = []
    extensions_checked = 0
    python_files_checked = 0

    for m, pbin in zip(members, parsed_bins, strict=True):
        norm = _strip_dot_slash(m.path)
        low = norm.lower()

        # Plane 1: Free-threaded ABI & layout alignment.
        if is_ft_target:
            sp = _parse_site_pkg_dir(norm)
            if sp is not None:
                obs_minor, obs_t = sp
                if not obs_t:
                    hazards.append(
                        {
                            "detail": "gil_site_packages_in_freethread_package",
                            "line": 0,
                            "member": m.path,
                            "reason_code": "BLACK_FREETHREAD_LAYOUT_MISMATCH",
                        }
                    )
                elif expected_minor is not None and obs_minor != expected_minor:
                    hazards.append(
                        {
                            "detail": "python_minor_version_mismatch",
                            "line": 0,
                            "member": m.path,
                            "reason_code": "BLACK_FREETHREAD_LAYOUT_MISMATCH",
                        }
                    )
            if _is_compiled_extension_member(low):
                et = _find_ext_tag(norm, ".cpython-3")
                if et is not None:
                    obs_minor, obs_t = et
                    if not obs_t:
                        hazards.append(
                            {
                                "detail": "gil_extension_tag_in_freethread_package",
                                "line": 0,
                                "member": m.path,
                                "reason_code": "BLACK_FREETHREAD_LAYOUT_MISMATCH",
                            }
                        )
                    elif expected_minor is not None and obs_minor != expected_minor:
                        hazards.append(
                            {
                                "detail": "extension_minor_version_mismatch",
                                "line": 0,
                                "member": m.path,
                                "reason_code": "BLACK_FREETHREAD_LAYOUT_MISMATCH",
                            }
                        )
                if low.endswith(".pyd"):
                    pt = _find_ext_tag(norm, ".cp3")
                    if pt is not None:
                        obs_minor, obs_t = pt
                        if not obs_t:
                            hazards.append(
                                {
                                    "detail": "gil_extension_tag_in_freethread_package",
                                    "line": 0,
                                    "member": m.path,
                                    "reason_code": "BLACK_FREETHREAD_LAYOUT_MISMATCH",
                                }
                            )
                        elif expected_minor is not None and obs_minor != expected_minor:
                            hazards.append(
                                {
                                    "detail": "extension_minor_version_mismatch",
                                    "line": 0,
                                    "member": m.path,
                                    "reason_code": "BLACK_FREETHREAD_LAYOUT_MISMATCH",
                                }
                            )
                if _is_abi3t_path(low):
                    if not allow_pep803_abi3t:
                        hazards.append(
                            {
                                "detail": "pep803_abi3t_requires_allow_pep803_abi3t",
                                "line": 0,
                                "member": m.path,
                                "reason_code": "BLACK_FREETHREAD_ABI3_INCOMPATIBLE",
                            }
                        )
                elif _is_abi3_path(low):
                    hazards.append(
                        {
                            "detail": "abi3_incompatible_with_freethreaded_python",
                            "line": 0,
                            "member": m.path,
                            "reason_code": "BLACK_FREETHREAD_ABI3_INCOMPATIBLE",
                        }
                    )

        # Plane 2 & 3: Binary C-extension GIL slot, legacy GIL API, and borrowed-ref check.
        if (
            m.kind == "file"
            and pbin is not None
            and _is_python_extension(m.path, pbin, is_ft_target)
        ):
            extensions_checked += 1
            imp_set = set(pbin.imported_symbols)
            legacy_found = sorted(imp_set & _LEGACY_GIL_APIS)
            if legacy_found:
                hazards.append(
                    {
                        "detail": ",".join(legacy_found),
                        "line": 0,
                        "member": m.path,
                        "reason_code": "BLACK_FREETHREAD_LEGACY_GIL_API",
                    }
                )
            has_set_gil = "PyUnstable_Module_SetGIL" in imp_set
            has_not_used, has_used = _scan_py_mod_gil_slots(pbin)
            if has_used:
                hazards.append(
                    {
                        "detail": "explicit_py_mod_gil_used_slot",
                        "line": 0,
                        "member": m.path,
                        "reason_code": "BLACK_FREETHREAD_GIL_FALLBACK",
                    }
                )
            elif not (has_set_gil or has_not_used):
                hazards.append(
                    {
                        "detail": "missing_py_mod_gil_not_used_declaration",
                        "line": 0,
                        "member": m.path,
                        "reason_code": "BLACK_FREETHREAD_GIL_FALLBACK",
                    }
                )
            if not allow_borrowed_ref_apis:
                borrowed_found = sorted(imp_set & _BORROWED_REF_APIS)
                mitigated = bool(imp_set & _MITIGATION_APIS)
                if borrowed_found and not mitigated:
                    hazards.append(
                        {
                            "detail": ",".join(borrowed_found),
                            "line": 0,
                            "member": m.path,
                            "reason_code": "BLACK_UNSAFE_BORROWED_REF",
                        }
                    )

        # Plane 4: Python lock-across-import analyzer.
        if m.kind == "file" and low.endswith(".py"):
            python_files_checked += 1
            if m.data:
                hazards.extend(_analyze_py_lock_across_import(m.path, m.data))

    # Deduplicate and deterministically sort hazards.
    seen_keys: set[tuple[str, str, int, str]] = set()
    uniq_hazards: list[dict[str, Any]] = []
    for h in hazards:
        k = (str(h["reason_code"]), str(h["member"]), int(h["line"]), str(h["detail"]))
        if k not in seen_keys:
            seen_keys.add(k)
            uniq_hazards.append(h)

    uniq_hazards.sort(
        key=lambda h: (
            _HAZARD_PRIORITY.get(str(h["reason_code"]), 99),
            str(h["member"]),
            int(h["line"]),
            str(h["reason_code"]),
            str(h["detail"]),
        )
    )

    if uniq_hazards:
        first = uniq_hazards[0]
        return _make_ft_resp(
            artifact_sha256=artifact_sha256,
            input_sha256=input_sha,
            target_abi=effective_abi,
            extensions_checked=extensions_checked,
            python_files_checked=python_files_checked,
            verdict="BLACK",
            reason_code=str(first["reason_code"]),
            hazards=uniq_hazards,
            witness={
                "detail": first["detail"],
                "hazard_count": len(uniq_hazards),
                "line": first["line"],
                "member": first["member"],
            },
        )

    return _make_ft_resp(
        artifact_sha256=artifact_sha256,
        input_sha256=input_sha,
        target_abi=effective_abi,
        extensions_checked=extensions_checked,
        python_files_checked=python_files_checked,
        verdict="WHITE",
        reason_code="WHITE_FREETHREAD_SAFE",
        hazards=[],
        witness={
            "extensions_checked": extensions_checked,
            "hazard_count": 0,
            "python_files_checked": python_files_checked,
            "target_abi": effective_abi,
        },
    )


def _python_prove_freethread(ir: dict[str, Any]) -> dict[str, Any]:
    artifact_sha256 = str(ir.get("artifact_sha256", "") or "")
    target_abi_req = str(ir.get("target_abi", "auto") or "auto")
    allow_pep803_abi3t = bool(ir.get("allow_pep803_abi3t", False))
    allow_borrowed_ref_apis = bool(ir.get("allow_borrowed_ref_apis", False))
    conda_build = str(ir.get("conda_build", "") or "")
    conda_depends = [str(x) for x in ir.get("conda_depends", []) if isinstance(x, str)]

    raw_members = ir.get("members", [])
    if isinstance(raw_members, list) and len(raw_members) > MAX_ARCHIVE_MEMBERS:
        raw_max = int(ir.get("max_archive_bytes", MAX_ARCHIVE_BYTES))
        max_arc = max(1, min(raw_max, MAX_TRUSTED_ARCHIVE_BYTES))
        return _make_ft_resp(
            artifact_sha256=artifact_sha256,
            input_sha256=_compute_ft_pre_ir_sha(
                artifact_sha256, target_abi_req, allow_pep803_abi3t, allow_borrowed_ref_apis
            ),
            target_abi=_normalize_target_abi(target_abi_req),
            extensions_checked=0,
            python_files_checked=0,
            verdict="BLACK",
            reason_code="BLACK_DECOMPRESSION_BOMB",
            hazards=[],
            witness={
                "detail": "archive_expansion_limit_exceeded",
                "hint": _format_bomb_hint_py(max_arc),
                "max_archive_bytes": max_arc,
            },
        )

    try:
        members = _parse_ir_members_py(ir)
    except ValueError as exc:
        return _make_ft_resp(
            artifact_sha256=artifact_sha256,
            input_sha256=_compute_ft_malformed_sha(artifact_sha256),
            target_abi=_normalize_target_abi(target_abi_req),
            extensions_checked=0,
            python_files_checked=0,
            verdict="BLACK",
            reason_code="BLACK_MALFORMED_PAYLOAD_IR",
            hazards=[],
            witness={"decode_error": str(exc)},
        )

    return _prove_freethread_resolved(
        artifact_sha256=artifact_sha256,
        target_abi_req=target_abi_req,
        allow_pep803_abi3t=allow_pep803_abi3t,
        allow_borrowed_ref_apis=allow_borrowed_ref_apis,
        conda_build=conda_build,
        conda_depends=conda_depends,
        members=members,
    )


# ---------------------------------------------------------------------------
# Transport & Public Entrypoint
# ---------------------------------------------------------------------------


def _assert_regular_if_exists(path: Path) -> None:
    try:
        st = os.stat(path)
    except OSError:
        return
    if not stat.S_ISREG(st.st_mode):
        raise ValueError("REJECTED_NON_REGULAR_FILE")


def _peek_magic(path: Path) -> bytes:
    try:
        return _open_regular_file_bytes(path, 5)[:6]
    except OSError:
        return b""


def _try_direct_rust_freethread(
    archive_path: Path,
    *,
    target_abi: str,
    allow_pep803_abi3t: bool,
    allow_borrowed_ref_apis: bool,
    max_archive_bytes: int,
    max_expansion_ratio: int,
) -> dict[str, Any] | None:
    if find_worker_binary() is None:
        return None
    magic = _peek_magic(archive_path)
    if magic.startswith((b"BZh", b"\xfd7zXZ\x00")):
        return None
    req: dict[str, Any] = {
        "cmd": "prove_freethread",
        "archive_path": str(archive_path),
        "target_abi": target_abi,
        "allow_pep803_abi3t": allow_pep803_abi3t,
        "allow_borrowed_ref_apis": allow_borrowed_ref_apis,
        "max_archive_bytes": max_archive_bytes,
        "max_expansion_ratio": max_expansion_ratio,
    }
    try:
        return call_rust_worker(req, timeout=60.0)
    except ValueError as exc:
        if "UNSUPPORTED_ARCHIVE_COMPRESSION" in str(exc):
            return None
        raise


def _prove_freethread_archive(
    source: Path | bytes,
    *,
    target_abi: str,
    allow_pep803_abi3t: bool,
    allow_borrowed_ref_apis: bool,
    max_archive_bytes: int,
    max_expansion_ratio: int,
    use_rust: bool,
) -> dict[str, Any]:
    if isinstance(source, Path):
        if value_has_bidi_or_nul(str(source)):
            raise ValueError("REJECTED_BIDI_OR_NUL")
        _assert_regular_if_exists(source)
    if value_has_bidi_or_nul(target_abi):
        raise ValueError("REJECTED_BIDI_OR_NUL")

    if use_rust:
        if isinstance(source, Path):
            direct = _try_direct_rust_freethread(
                source,
                target_abi=target_abi,
                allow_pep803_abi3t=allow_pep803_abi3t,
                allow_borrowed_ref_apis=allow_borrowed_ref_apis,
                max_archive_bytes=max_archive_bytes,
                max_expansion_ratio=max_expansion_ratio,
            )
            if direct is not None:
                return direct
        elif (
            len(source) <= max_archive_bytes
            and not source.startswith((b"BZh", b"\xfd7zXZ\x00"))
            and find_worker_binary() is not None
        ):
            fd, tmp_arc = tempfile.mkstemp(prefix="probatio_arc_", suffix=".bin")
            try:
                os.chmod(tmp_arc, 0o600)
                with os.fdopen(fd, "wb") as fh:
                    fh.write(source)
                direct = _try_direct_rust_freethread(
                    Path(tmp_arc),
                    target_abi=target_abi,
                    allow_pep803_abi3t=allow_pep803_abi3t,
                    allow_borrowed_ref_apis=allow_borrowed_ref_apis,
                    max_archive_bytes=max_archive_bytes,
                    max_expansion_ratio=max_expansion_ratio,
                )
                if direct is not None:
                    return direct
            finally:
                with contextlib.suppress(OSError):
                    os.unlink(tmp_arc)

    pre_art_sha = ""
    norm_req = _normalize_target_abi(target_abi)
    try:
        raw_bytes = _read_source_bytes_bounded(source, max_archive_bytes)
        pre_art_sha = sha256_bytes(raw_bytes)
        bundle = _load_archive_bundle(
            raw_bytes,
            max_archive_bytes=max_archive_bytes,
            max_expansion_ratio=max_expansion_ratio,
        )
    except _DecompressionBombError as exc:
        return _make_ft_resp(
            artifact_sha256=pre_art_sha,
            input_sha256=_compute_ft_pre_ir_sha(
                pre_art_sha, target_abi, allow_pep803_abi3t, allow_borrowed_ref_apis
            ),
            target_abi=norm_req,
            extensions_checked=0,
            python_files_checked=0,
            verdict="BLACK",
            reason_code="BLACK_DECOMPRESSION_BOMB",
            hazards=[],
            witness={
                "detail": str(exc),
                "hint": _format_bomb_hint_py(max_archive_bytes),
                "max_archive_bytes": max_archive_bytes,
            },
        )
    except _ArchiveEscapeError as exc:
        return _make_ft_resp(
            artifact_sha256=pre_art_sha,
            input_sha256=_compute_ft_pre_ir_sha(
                pre_art_sha, target_abi, allow_pep803_abi3t, allow_borrowed_ref_apis
            ),
            target_abi=norm_req,
            extensions_checked=0,
            python_files_checked=0,
            verdict="BLACK",
            reason_code="BLACK_ARCHIVE_LINK_OR_PATH_ESCAPE",
            hazards=[],
            witness={"member": exc.member, "link_target": exc.link_target},
        )
    except (
        tarfile.TarError,
        zipfile.BadZipFile,
        lzma.LZMAError,
        zlib.error,
        EOFError,
        OSError,
    ):
        return _make_ft_resp(
            artifact_sha256=pre_art_sha,
            input_sha256=_compute_ft_pre_ir_sha(
                pre_art_sha, target_abi, allow_pep803_abi3t, allow_borrowed_ref_apis
            ),
            target_abi=norm_req,
            extensions_checked=0,
            python_files_checked=0,
            verdict="BLACK",
            reason_code="BLACK_MALFORMED_ARCHIVE",
            hazards=[],
            witness={"detail": "malformed_archive"},
        )

    index_doc = bundle.conda_meta.get("index") if bundle.is_conda else None
    conda_build = ""
    conda_depends: list[str] = []
    if isinstance(index_doc, dict):
        conda_build = str(index_doc.get("build", "") or "")
        raw_deps = index_doc.get("depends", [])
        if isinstance(raw_deps, list):
            conda_depends = [str(d) for d in raw_deps if isinstance(d, str)]

    arena_path, compact_members, arena_bytes_written = _write_binary_arena(bundle.members)
    try:
        arena_cap = min(MAX_TRUSTED_ARCHIVE_BYTES, max(max_archive_bytes, arena_bytes_written))
        ir = {
            "cmd": "prove_freethread",
            "arena_path": arena_path,
            "max_archive_bytes": arena_cap,
            "artifact_sha256": bundle.artifact_sha256,
            "target_abi": target_abi,
            "allow_pep803_abi3t": allow_pep803_abi3t,
            "allow_borrowed_ref_apis": allow_borrowed_ref_apis,
            "conda_build": conda_build,
            "conda_depends": conda_depends,
            "members": compact_members,
        }
        wire_size = len(canonical_json(ir).encode("utf-8"))
        effective_rust = use_rust and (wire_size <= MAX_STDIN_BYTES)
        wire_cap = max(MAX_STDIN_BYTES, wire_size + 4096)
        return invoke_kernel(
            ir,
            _python_prove_freethread,
            use_rust=effective_rust,
            max_wire_bytes=wire_cap,
        )
    finally:
        with contextlib.suppress(OSError):
            os.unlink(arena_path)


@invariant_contract(
    "archive_bytes <= 1073741824 and member_expansion_ratio <= cap and freethread_abi_safe",
    max_bytes=MAX_TRUSTED_ARCHIVE_BYTES,
)
@rule_contract(
    "WHITE iff abi_aligned and gil_not_used and safe_refs and lock_import_disjoint else BLACK",
    max_bytes=MAX_TRUSTED_ARCHIVE_BYTES,
)
def prove_freethread(
    payload: bytes | Path | str | dict[str, Any],
    *,
    target_abi: str = "auto",
    allow_pep803_abi3t: bool = False,
    allow_borrowed_ref_apis: bool = False,
    max_archive_bytes: int = MAX_ARCHIVE_BYTES,
    max_expansion_ratio: int = MAX_EXPANSION_RATIO,
    use_rust: bool = True,
) -> dict[str, Any]:
    """Prove Python free-threaded (cp313t/cp314t/cp315t) ABI and lock-order safety."""
    if max_archive_bytes < 1 or max_archive_bytes > MAX_TRUSTED_ARCHIVE_BYTES:
        raise ValueError(
            f"max_archive_bytes must be in [1, {MAX_TRUSTED_ARCHIVE_BYTES}], "
            f"got {max_archive_bytes}"
        )
    if max_expansion_ratio < 1:
        raise ValueError(f"max_expansion_ratio must be >= 1, got {max_expansion_ratio}")

    if isinstance(payload, dict):
        if "arena_path" in payload:
            raise ValueError("REJECTED_EXTERNAL_ARENA_PATH")
        if payload.get("archive_path"):
            arc_path = Path(str(payload["archive_path"]))
            return _prove_freethread_archive(
                arc_path,
                target_abi=(
                    str(payload.get("target_abi", target_abi))
                    if target_abi == "auto"
                    else target_abi
                ),
                allow_pep803_abi3t=bool(
                    allow_pep803_abi3t or payload.get("allow_pep803_abi3t", False)
                ),
                allow_borrowed_ref_apis=bool(
                    allow_borrowed_ref_apis or payload.get("allow_borrowed_ref_apis", False)
                ),
                max_archive_bytes=int(payload.get("max_archive_bytes", max_archive_bytes)),
                max_expansion_ratio=int(payload.get("max_expansion_ratio", max_expansion_ratio)),
                use_rust=use_rust,
            )
        ir = dict(payload)
        ir["cmd"] = "prove_freethread"
        if target_abi != "auto":
            ir["target_abi"] = target_abi
        else:
            ir.setdefault("target_abi", "auto")
        if allow_pep803_abi3t:
            ir["allow_pep803_abi3t"] = True
        else:
            ir.setdefault("allow_pep803_abi3t", False)
        if allow_borrowed_ref_apis:
            ir["allow_borrowed_ref_apis"] = True
        else:
            ir.setdefault("allow_borrowed_ref_apis", False)
        ir.setdefault("conda_build", "")
        ir.setdefault("conda_depends", [])
        ir.setdefault("max_archive_bytes", max_archive_bytes)
        ir.setdefault("artifact_sha256", "")
        wire_size = len(canonical_json(ir).encode("utf-8"))
        effective_rust = use_rust and (wire_size <= MAX_STDIN_BYTES)
        wire_cap = max(MAX_STDIN_BYTES, max_archive_bytes * 2 + 1_048_576)
        return invoke_kernel(
            ir,
            _python_prove_freethread,
            use_rust=effective_rust,
            max_wire_bytes=wire_cap,
        )

    src: Path | bytes = Path(payload) if isinstance(payload, str) else payload
    return _prove_freethread_archive(
        src,
        target_abi=target_abi,
        allow_pep803_abi3t=allow_pep803_abi3t,
        allow_borrowed_ref_apis=allow_borrowed_ref_apis,
        max_archive_bytes=max_archive_bytes,
        max_expansion_ratio=max_expansion_ratio,
        use_rust=use_rust,
    )


register_python_fallback("prove_freethread", _python_prove_freethread)
