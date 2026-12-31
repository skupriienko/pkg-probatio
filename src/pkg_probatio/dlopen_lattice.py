"""Dynamic-loader (dlopen/ctypes/LoadLibrary) and RPATH-lattice closure prover."""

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
    DEFAULT_SYS_ALLOWLIST,
    MAX_ARCHIVE_MEMBERS,
    MAX_TRUSTED_ARCHIVE_BYTES,
    _ArchiveEscapeError,
    _DecompressionBombError,
    _derive_conda_metadata,
    _extract_pyc_zlib_payloads,
    _format_bomb_hint_py,
    _is_bad_path_or_link_py,
    _is_escaping_link,
    _is_unsafe_member_path,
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

_MAX_PREFIX_SET_SIZE = 32
_MAX_BINARY_SYMBOLS = 65_536

DLOPEN_DEFAULT_SYS_ALLOWLIST: tuple[str, ...] = (
    *DEFAULT_SYS_ALLOWLIST,
    "libc.so",
    "libm.so",
    "libdl.so",
    "libpthread.so",
    "librt.so",
    "libutil.so",
    "libutil.so.1",
    "libresolv.so",
    "libresolv.so.2",
    "libnsl.so.1",
    "ld64.so.2",
    "ld64.so.1",
    "libsystem.dylib",
    "libc.dylib",
    "libm.dylib",
    "libdl.dylib",
    "libpthread.dylib",
    "libresolv.dylib",
    "libutil.dylib",
    "libobjc.a.dylib",
    "libz.1.dylib",
    "corefoundation",
    "foundation",
    "security",
    "systemconfiguration",
    "accelerate",
    "metal",
    "iokit",
    "cfnetwork",
    "user32.dll",
    "shell32.dll",
    "ole32.dll",
    "oleaut32.dll",
    "bcrypt.dll",
    "crypt32.dll",
    "shlwapi.dll",
    "rpcrt4.dll",
    "secur32.dll",
    "psapi.dll",
    "iphlpapi.dll",
    "userenv.dll",
    "dbghelp.dll",
    "version.dll",
    "netapi32.dll",
    "gdi32.dll",
    "comctl32.dll",
    "winhttp.dll",
    "wininet.dll",
    "api-ms-win-crt-runtime-l1-1-0.dll",
    "api-ms-win-crt-heap-l1-1-0.dll",
    "api-ms-win-crt-stdio-l1-1-0.dll",
    "api-ms-win-crt-string-l1-1-0.dll",
    "api-ms-win-crt-math-l1-1-0.dll",
    "api-ms-win-crt-convert-l1-1-0.dll",
    "api-ms-win-crt-locale-l1-1-0.dll",
    "api-ms-win-crt-time-l1-1-0.dll",
    "api-ms-win-crt-filesystem-l1-1-0.dll",
    "api-ms-win-crt-environment-l1-1-0.dll",
    "api-ms-win-crt-utility-l1-1-0.dll",
    "api-ms-win-crt-process-l1-1-0.dll",
    "api-ms-win-crt-conio-l1-1-0.dll",
    "api-ms-win-crt-multibyte-l1-1-0.dll",
)


def _merge_dlopen_sys_allowlist(base: list[str]) -> list[str]:
    out: list[str] = []
    seen: set[str] = set()
    for item in (*base, *DLOPEN_DEFAULT_SYS_ALLOWLIST):
        low = item.lower()
        if item and low not in seen:
            seen.add(low)
            out.append(item)
    return out


def _is_shipped_test_member(path: str) -> bool:
    norm = _strip_dot_slash(path.replace("\\", "/")).lower()
    segs = [s for s in norm.split("/") if s and s != "."]
    if not segs:
        return False
    if any(seg in ("tests", "test") for seg in segs[:-1]):
        return True
    base = segs[-1]
    if base == "conftest.py":
        return True
    if base.endswith((".py", ".c", ".cc", ".cpp", ".cxx", ".rs")):
        stem = base.rsplit(".", 1)[0]
        if (
            base.startswith(("test_", "tests_"))
            or stem.endswith(("_test", "_tests"))
        ):
            return True
    if base.endswith(".pyc"):
        stem = base.split(".", 1)[0]
        if (
            stem == "conftest"
            or stem.startswith(("test_", "tests_"))
            or stem.endswith(("_test", "_tests"))
        ):
            return True
    return False

_MACHO_LAYOUTS: dict[int, tuple[int, bool, bool]] = {
    0xFEEDFACE: (28, False, False),
    0xCEFAEDFE: (28, True, False),
    0xFEEDFACF: (32, False, True),
    0xCFFAEDFE: (32, True, True),
}

_BINARY_DLOPEN_SYMS: frozenset[str] = frozenset(
    {
        "dlopen",
        "dlmopen",
        "_dlopen",
        "_dlmopen",
        "LoadLibraryA",
        "LoadLibraryW",
        "LoadLibraryExA",
        "LoadLibraryExW",
    }
)

_PY_EXACT_SINKS: frozenset[str] = frozenset(
    {
        "ctypes.CDLL",
        "CDLL",
        "ctypes.WinDLL",
        "WinDLL",
        "ctypes.PyDLL",
        "PyDLL",
        "ctypes.OleDLL",
        "OleDLL",
        "ctypes.cdll.LoadLibrary",
        "cdll.LoadLibrary",
        "ctypes.windll.LoadLibrary",
        "windll.LoadLibrary",
        "ctypes.pydll.LoadLibrary",
        "pydll.LoadLibrary",
        "ctypes.oledll.LoadLibrary",
        "oledll.LoadLibrary",
        "ctypes.util.find_library",
        "util.find_library",
        "find_library",
    }
)

_PY_FIND_LIB_SINKS: frozenset[str] = frozenset(
    {"ctypes.util.find_library", "util.find_library", "find_library"}
)

_C_SOURCE_EXTS: tuple[str, ...] = (".c", ".cc", ".cpp", ".h", ".hpp", ".cxx", ".rs")

_C_TYPE_KEYWORDS: frozenset[str] = frozenset(
    {
        "const",
        "char",
        "void",
        "int",
        "unsigned",
        "signed",
        "long",
        "short",
        "struct",
        "wchar_t",
        "LPCSTR",
        "LPCWSTR",
        "LPCTSTR",
        "Lmid_t",
        "HMODULE",
        "HANDLE",
    }
)

_PYC_TRIGGER_WORDS: frozenset[str] = frozenset(
    {
        "CDLL",
        "WinDLL",
        "PyDLL",
        "OleDLL",
        "LoadLibrary",
        "LoadLibraryA",
        "LoadLibraryW",
        "LoadLibraryExA",
        "LoadLibraryExW",
        "dlopen",
        "dlmopen",
        "find_library",
    }
)


# ---------------------------------------------------------------------------
# 4-Level Constant-Folding Lattice
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class _LatticeVal:
    kind: str  # "Bottom" | "Const" | "PrefixSet" | "Top"
    value: str = ""
    prefixes: tuple[str, ...] = ()


_BOTTOM = _LatticeVal("Bottom")
_TOP = _LatticeVal("Top")


def _l_const(s: str) -> _LatticeVal:
    return _LatticeVal("Const", value=s)


def _l_prefix_set(items: list[str] | tuple[str, ...]) -> _LatticeVal:
    uniq = sorted({p for p in items if p})
    if not uniq:
        return _BOTTOM
    if len(uniq) > _MAX_PREFIX_SET_SIZE:
        return _TOP
    if len(uniq) == 1 and not uniq[0].endswith("*"):
        return _l_const(uniq[0])
    return _LatticeVal("PrefixSet", prefixes=tuple(uniq))


def _l_join(a: _LatticeVal, b: _LatticeVal) -> _LatticeVal:
    if a.kind == "Bottom":
        return b
    if b.kind == "Bottom":
        return a
    if a.kind == "Top" or b.kind == "Top":
        return _TOP
    if a.kind == "Const" and b.kind == "Const":
        if a.value == b.value:
            return a
        return _l_prefix_set([a.value, b.value])
    items: list[str] = []
    if a.kind == "Const":
        items.append(a.value)
    else:
        items.extend(a.prefixes)
    if b.kind == "Const":
        items.append(b.value)
    else:
        items.extend(b.prefixes)
    return _l_prefix_set(items)


def _has_specific_lib_prefix(raw_prefix: str) -> bool:
    """Return True if raw_prefix pins a concrete library stem (>= 2 chars after 'lib')."""
    base = raw_prefix.replace("\\", "/").rsplit("/", 1)[-1]
    if not base:
        return False
    low = base.lower()
    stem = low[3:] if low.startswith("lib") else low
    alnum_count = sum(1 for ch in stem if ch.isalnum())
    return alnum_count >= 2


def _make_dynamic_prefix(raw_prefix: str) -> _LatticeVal:
    if _has_specific_lib_prefix(raw_prefix):
        return _LatticeVal("PrefixSet", prefixes=(f"{raw_prefix}*",))
    return _TOP


def _l_concat(a: _LatticeVal, b: _LatticeVal) -> _LatticeVal:
    if a.kind == "Bottom":
        return b
    if b.kind == "Bottom":
        return a
    if a.kind == "Const" and b.kind == "Const":
        return _l_const(a.value + b.value)
    if a.kind == "Const" and b.kind == "PrefixSet":
        return _l_prefix_set([a.value + p for p in b.prefixes])
    if a.kind == "PrefixSet" and b.kind == "Const":
        out = [p if p.endswith("*") else p + b.value for p in a.prefixes]
        return _l_prefix_set(out)
    if a.kind == "Const" and b.kind == "Top":
        return _make_dynamic_prefix(a.value)
    if a.kind == "PrefixSet" and b.kind == "Top":
        out_p: list[str] = []
        for p in a.prefixes:
            clean = p[:-1] if p.endswith("*") else p
            if not _has_specific_lib_prefix(clean):
                return _TOP
            out_p.append(f"{clean}*")
        return _l_prefix_set(out_p)
    if a.kind == "Top" and b.kind == "Const":
        tail = b.value.replace("\\", "/").rsplit("/", 1)[-1]
        if "/" in b.value.replace("\\", "/") and _is_shared_lib_literal(tail):
            return _l_const(tail)
        return _TOP
    return _TOP


def _posix_parent(path: str) -> str:
    norm = _strip_dot_slash(path.replace("\\", "/"))
    if "/" not in norm:
        return ""
    return norm.rsplit("/", 1)[0]


def _posix_join_two(left: str, right: str) -> str:
    r = right.replace("\\", "/")
    if not left or r.startswith("/"):
        return r
    l_clean = left.rstrip("/")
    r_clean = r.lstrip("/")
    if not r_clean:
        return l_clean
    return f"{l_clean}/{r_clean}"


def _l_path_join(a: _LatticeVal, b: _LatticeVal) -> _LatticeVal:
    if a.kind == "Bottom":
        return b
    if b.kind == "Bottom":
        return a
    if a.kind == "Const" and b.kind == "Const":
        return _l_const(_posix_join_two(a.value, b.value))
    if a.kind == "Const" and b.kind == "PrefixSet":
        return _l_prefix_set([_posix_join_two(a.value, p) for p in b.prefixes])
    if b.kind == "Const" and _is_shared_lib_literal(b.value):
        return b
    if b.kind == "PrefixSet":
        return b
    return _TOP


def _glob_match(pattern: str, text: str) -> bool:
    """Iterative O(N*M) wildcard matcher supporting '*' and '?' with zero regexes."""
    pi = 0
    ti = 0
    star_idx = -1
    match_idx = 0
    plen = len(pattern)
    tlen = len(text)
    while ti < tlen:
        if pi < plen and (pattern[pi] == "?" or pattern[pi] == text[ti]):
            pi += 1
            ti += 1
        elif pi < plen and pattern[pi] == "*":
            star_idx = pi
            match_idx = ti
            pi += 1
        elif star_idx != -1:
            pi = star_idx + 1
            match_idx += 1
            ti = match_idx
        else:
            return False
    while pi < plen and pattern[pi] == "*":
        pi += 1
    return pi == plen


# ---------------------------------------------------------------------------
# Shared-Library Literal & RPATH Escape Rules
# ---------------------------------------------------------------------------


def _is_valid_lib_char(ch: str) -> bool:
    return ch.isalnum() or ch in "._+-"


def _is_shared_lib_literal(raw: str) -> bool:
    """Return True if raw looks like a concrete shared library name or path."""
    s = raw.strip()
    if len(s) < 4 or len(s) > 256:
        return False
    for bad in (" ", "\t", "\n", "\r", "*", "?", "<", ">", "|", "'", '"', "%"):
        if bad in s:
            return False
    norm = s.replace("\\", "/")
    base = norm.rsplit("/", 1)[-1]
    if len(base) < 4 or base.startswith("."):
        return False
    if not all(_is_valid_lib_char(ch) for ch in base):
        return False
    low = base.lower()
    if low.endswith(".dylib") and len(base) > 6:
        return True
    if low.endswith(".dll") and len(base) > 4:
        return True
    if base.startswith("lib"):
        if base.endswith(".so") and len(base) > 6:
            return True
        idx = base.find(".so.")
        if idx > 3:
            ver = base[idx + 4 :]
            if (
                ver
                and ver[-1].isdigit()
                and all(ch.isdigit() or ch == "." for ch in ver)
                and ".." not in ver
            ):
                return True
    return False


def _strip_rpath_token(entry: str) -> tuple[bool, str]:
    """Check for $ORIGIN, ${ORIGIN}, @loader_path, or @executable_path prefix."""
    for tok in ("${ORIGIN}", "$ORIGIN", "@loader_path", "@executable_path"):
        if entry == tok:
            return True, ""
        if entry.startswith(tok):
            nxt = entry[len(tok)]
            if nxt in ("/", "\\"):
                return True, entry[len(tok) + 1 :]
    return False, ""


def _resolve_rpath_entry(member_path: str, entry: str) -> tuple[bool, str | None]:
    """Return (escaped, resolved_archive_dir) for an RPATH/RUNPATH/LC_RPATH entry."""
    norm_member = _strip_dot_slash(member_path.replace("\\", "/"))
    parent = _posix_parent(norm_member)
    base_parts = [seg for seg in parent.split("/") if seg and seg != "."]

    is_tok, suffix = _strip_rpath_token(entry)
    if is_tok:
        parts = list(base_parts)
        for seg in suffix.replace("\\", "/").split("/"):
            if seg == "..":
                if not parts:
                    return True, None
                parts.pop()
            elif seg and seg != ".":
                parts.append(seg)
        return False, "/".join(parts)

    if (
        entry
        and not entry.startswith(("/", "\\", "@", "$"))
        and ".." in entry.replace("\\", "/").split("/")
    ):
        parts = list(base_parts)
        for seg in entry.replace("\\", "/").split("/"):
            if seg == "..":
                if not parts:
                    return True, None
                parts.pop()
            elif seg and seg != ".":
                parts.append(seg)
        return False, "/".join(parts)

    return False, None


# ---------------------------------------------------------------------------
# Bounds-Safe ELF / Mach-O / PE Parser (Dynamic + Symbols + Read-Only Strings)
# ---------------------------------------------------------------------------


@dataclass
class _ParsedDlopenBinary:
    needed: list[str] = field(default_factory=list)
    rpaths: list[str] = field(default_factory=list)
    sonames: list[str] = field(default_factory=list)
    imported_symbols: list[str] = field(default_factory=list)
    ro_strings: list[str] = field(default_factory=list)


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


def _extract_ascii_cstrings(blob: bytes, out: set[str]) -> None:
    start = -1
    n = len(blob)
    for idx in range(n):
        b = blob[idx]
        if 0x20 <= b <= 0x7E:
            if start < 0:
                start = idx
        elif start >= 0:
            if 4 <= idx - start <= 256:
                s = blob[start:idx].decode("ascii")
                if _is_shared_lib_literal(s):
                    out.add(s)
            start = -1
    if start >= 0 and 4 <= n - start <= 256:
        s = blob[start:n].decode("ascii")
        if _is_shared_lib_literal(s):
            out.add(s)


def _extract_utf16le_lib_strings(blob: bytes, out: set[str]) -> None:
    n = len(blob)
    i = 0
    while i + 1 < n:
        if 0x20 <= blob[i] <= 0x7E and blob[i + 1] == 0:
            chars: list[int] = []
            j = i
            while j + 1 < n and 0x20 <= blob[j] <= 0x7E and blob[j + 1] == 0 and len(chars) < 257:
                chars.append(blob[j])
                j += 2
            if 4 <= len(chars) <= 256:
                s = bytes(chars).decode("ascii")
                if _is_shared_lib_literal(s):
                    out.add(s)
            i = j + 2
        else:
            i += 1


def _map_vaddr(vaddr: int, segments: list[tuple[int, int, int]]) -> int | None:
    for lv, loff, lsz in segments:
        if lv <= vaddr < lv + lsz:
            return loff + (vaddr - lv)
    return None


def _parse_elf_sections(
    data: bytes,
    is64: bool,
    le: bool,
    shoff: int,
    shentsize: int,
    shnum: int,
    shstrndx: int,
) -> tuple[list[str], set[str]]:
    min_sh = 64 if is64 else 40
    if shnum == 0 or shoff == 0:
        return [], set()
    if shentsize < min_sh or shoff + shnum * shentsize > len(data):
        raise ValueError("ELF section header table out of bounds")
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
            raise ValueError("ELF section data out of bounds")
        sections.append((sh_name, sh_type, sh_offset, sh_size, sh_link, sh_entsize))

    shstr_slice = b""
    if 0 <= shstrndx < len(sections):
        _, stype, soff, ssz, _, _ = sections[shstrndx]
        if stype != 8:
            shstr_slice = data[soff : soff + ssz]

    imported: list[str] = []
    ro_strings: set[str] = set()
    sym_min = 24 if is64 else 16

    for sh_name, sh_type, sh_offset, sh_size, sh_link, sh_entsize in sections:
        sec_name = _read_cstr(shstr_slice, sh_name) if shstr_slice else ""
        sec_name = sec_name or ""
        if sh_type in (2, 11) and 0 <= sh_link < len(sections):
            step = sh_entsize if sh_entsize >= sym_min else sym_min
            _, ltype, loff, lsz, _, _ = sections[sh_link]
            if ltype != 8 and step > 0:
                str_slice = data[loff : loff + lsz]
                count = min(sh_size // step, _MAX_BINARY_SYMBOLS)
                for idx in range(count):
                    pos = sh_offset + idx * step
                    st_name = _read_u32(data, pos, le) or 0
                    st_shndx = (
                        _read_u16(data, pos + 6, le) if is64 else _read_u16(data, pos + 14, le)
                    ) or 0
                    if st_shndx == 0 and st_name > 0:
                        sname = _read_cstr(str_slice, st_name)
                        if sname:
                            imported.append(sname)
        elif sh_type != 8 and (sec_name == ".rodata" or sec_name.startswith(".rodata.")):
            _extract_ascii_cstrings(data[sh_offset : sh_offset + sh_size], ro_strings)

    return imported, ro_strings


def _parse_elf_dlopen(data: bytes) -> _ParsedDlopenBinary:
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
    if (phnum > 0 and phentsize < min_ph) or (phoff + phnum * phentsize > len(data)):
        raise ValueError("malformed_elf_header")

    loads: list[tuple[int, int, int]] = []
    ro_loads: list[tuple[int, int]] = []
    dyn_range: tuple[int, int] | None = None
    for i in range(phnum):
        base = phoff + i * phentsize
        p_type = _read_u32(data, base, le) or 0
        if is64:
            p_flags = _read_u32(data, base + 4, le) or 0
            p_offset = _read_u64(data, base + 8, le) or 0
            p_vaddr = _read_u64(data, base + 16, le) or 0
            p_filesz = _read_u64(data, base + 32, le) or 0
        else:
            p_offset = _read_u32(data, base + 4, le) or 0
            p_vaddr = _read_u32(data, base + 8, le) or 0
            p_filesz = _read_u32(data, base + 16, le) or 0
            p_flags = _read_u32(data, base + 24, le) or 0
        end = p_offset + p_filesz
        if end > len(data):
            raise ValueError("malformed_elf_header")
        if p_type == 1:
            loads.append((p_vaddr, p_offset, p_filesz))
            if (p_flags & 2) == 0:
                ro_loads.append((p_offset, end))
        elif p_type == 2:
            dyn_range = (p_offset, end)

    needed: list[str] = []
    rpaths: list[str] = []
    sonames: list[str] = []
    dyn_imported: list[str] = []
    dyn_strtab_range: tuple[int, int] | None = None

    if dyn_range is not None:
        dyn_slice = data[dyn_range[0] : dyn_range[1]]
        step = 16 if is64 else 8
        needed_offs: list[int] = []
        rpath_offs: list[int] = []
        soname_offs: list[int] = []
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
            if tag == 1:
                needed_offs.append(val)
            elif tag == 14:
                soname_offs.append(val)
            elif tag in (15, 29):
                rpath_offs.append(val)
            elif tag == 5:
                strtab_vaddr = val
            elif tag == 10:
                strsz = val
            elif tag == 6:
                symtab_vaddr = val
            elif tag == 11 and val >= (24 if is64 else 16):
                syment = val
            elif tag == 4:
                hash_vaddr = val

        if strtab_vaddr is not None:
            mapped = _map_vaddr(strtab_vaddr, loads)
            str_off = strtab_vaddr if mapped is None else mapped
            if str_off + strsz > len(data):
                raise ValueError("malformed_elf_header")
            dyn_strtab_range = (str_off, str_off + strsz)
            strtab = data[str_off : str_off + strsz]
            needed = [s for o in needed_offs if (s := _read_cstr(strtab, o))]
            sonames = [s for o in soname_offs if (s := _read_cstr(strtab, o))]
            rpaths = [
                part
                for o in rpath_offs
                if (s := _read_cstr(strtab, o))
                for part in s.split(":")
                if part
            ]
            if symtab_vaddr is not None and (shnum == 0 or shoff == 0):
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
                    pos = sym_off + idx * syment
                    if pos + syment > len(data):
                        break
                    st_name = _read_u32(data, pos, le) or 0
                    st_shndx = (
                        _read_u16(data, pos + 6, le) if is64 else _read_u16(data, pos + 14, le)
                    ) or 0
                    if st_shndx == 0 and st_name > 0:
                        sname = _read_cstr(strtab, st_name)
                        if sname:
                            dyn_imported.append(sname)

    try:
        sec_imported, ro_strings = _parse_elf_sections(
            data, is64, le, shoff, shentsize, shnum, shstrndx
        )
    except ValueError as exc:
        raise ValueError("malformed_elf_header") from exc

    if shnum == 0 or shoff == 0:
        for seg_s, seg_e in ro_loads:
            if dyn_strtab_range is not None:
                ds, de = dyn_strtab_range
                if seg_s < ds:
                    _extract_ascii_cstrings(data[seg_s : min(seg_e, ds)], ro_strings)
                if seg_e > de:
                    _extract_ascii_cstrings(data[max(seg_s, de) : seg_e], ro_strings)
            else:
                _extract_ascii_cstrings(data[seg_s:seg_e], ro_strings)

    imported_all = sorted(set(sec_imported) | set(dyn_imported))
    return _ParsedDlopenBinary(
        needed=needed,
        rpaths=rpaths,
        sonames=sonames,
        imported_symbols=imported_all,
        ro_strings=sorted(ro_strings),
    )


def _parse_macho_dlopen(data: bytes) -> _ParsedDlopenBinary:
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
    needed: list[str] = []
    rpaths: list[str] = []
    sonames: list[str] = []
    imported: set[str] = set()
    ro_strings: set[str] = set()

    for _ in range(ncmds):
        cmd = _read_u32(data, pos, le)
        cmdsize = _read_u32(data, pos + 4, le)
        if cmd is None or cmdsize is None or cmdsize < 8 or pos + cmdsize > cmds_end:
            raise ValueError("malformed_macho_header")
        cslice = data[pos : pos + cmdsize]
        if cmd in (0x0C, 0x80000018, 0x8000001F, 0x20):
            soff = _read_u32(cslice, 8, le)
            raw = _read_cstr(cslice, soff) if soff is not None else None
            if raw is None:
                raise ValueError("malformed_macho_header")
            base = raw.rsplit("/", 1)[-1]
            if base:
                needed.append(base)
        elif cmd == 0x0D:
            soff = _read_u32(cslice, 8, le)
            raw = _read_cstr(cslice, soff) if soff is not None else None
            if raw is None:
                raise ValueError("malformed_macho_header")
            base = raw.rsplit("/", 1)[-1]
            if base:
                sonames.append(base)
        elif cmd == 0x8000001C:
            soff = _read_u32(cslice, 8, le)
            raw = _read_cstr(cslice, soff) if soff is not None else None
            if raw is None:
                raise ValueError("malformed_macho_header")
            if raw:
                rpaths.append(raw)
        elif cmd == 0x02:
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
                is_stab = (n_type & 0xE0) != 0
                is_undef = (n_type & 0x0E) == 0 and n_sect == 0
                if not is_stab and is_undef and n_strx > 0:
                    sname = _read_cstr(strtab, n_strx)
                    if sname:
                        imported.add(sname)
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
                    if sectname == "__cstring" or (segname == "__TEXT" and sectname == "__const"):
                        _extract_ascii_cstrings(data[offset : offset + size], ro_strings)
        pos += cmdsize

    return _ParsedDlopenBinary(
        needed=needed,
        rpaths=rpaths,
        sonames=sonames,
        imported_symbols=sorted(imported),
        ro_strings=sorted(ro_strings),
    )


def _is_non_text_byte(b: int) -> bool:
    return b == 0 or (b < 0x20 and b not in (9, 10, 13)) or b > 0x7E


def _is_pe_candidate(path: str, data: bytes) -> bool:
    if data[:2] != b"MZ":
        return False
    if path.lower().endswith((".exe", ".dll", ".pyd", ".sys")):
        return True
    return any(_is_non_text_byte(b) for b in data[:64])


def _normalize_pe_sym(sym: str) -> str:
    s = sym
    if s.startswith("_") and not s.startswith("__"):
        s = s[1:]
    at = s.find("@")
    if at > 0 and s[at + 1 :].isdigit():
        s = s[:at]
    return s


def _parse_pe_dlopen(data: bytes) -> _ParsedDlopenBinary:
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
    ro_strings: set[str] = set()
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
        if sec_name in (".rdata", ".rodata"):
            sec_slice = data[roff : roff + rsz]
            _extract_ascii_cstrings(sec_slice, ro_strings)
            _extract_utf16le_lib_strings(sec_slice, ro_strings)

    needed: list[str] = []
    imported: set[str] = set()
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
                noff = _map_vaddr(name_rva, sections)
                dll = _read_cstr(data, noff) if noff is not None else None
                if dll is None:
                    raise ValueError("malformed_pe_header")
                if dll:
                    needed.append(dll)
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
                                    imported.add(_normalize_pe_sym(fn))
                        tpos += thunk_step
                pos += 20

    return _ParsedDlopenBinary(
        needed=needed,
        rpaths=[],
        sonames=[],
        imported_symbols=sorted(imported),
        ro_strings=sorted(ro_strings),
    )


def _inspect_binary_dlopen(m: _RawMember) -> tuple[str, _ParsedDlopenBinary | str | None]:
    if m.digest_only or m.kind != "file" or not m.data:
        return "ok", None
    data = m.data
    if data.startswith(b"\x7fELF"):
        if b"UPX!" in data:
            return "upx", None
        try:
            return "ok", _parse_elf_dlopen(data)
        except ValueError as exc:
            return "err", str(exc)
    if _read_u32(data, 0, False) in _MACHO_LAYOUTS:
        if b"UPX!" in data:
            return "upx", None
        try:
            return "ok", _parse_macho_dlopen(data)
        except ValueError as exc:
            return "err", str(exc)
    if _is_pe_candidate(m.path, data):
        if b"UPX!" in data:
            return "upx", None
        try:
            return "ok", _parse_pe_dlopen(data)
        except ValueError as exc:
            return "err", str(exc)
    return "ok", None


# ---------------------------------------------------------------------------
# Deterministic Zero-Regex Python Source Tokenizer & Lattice Evaluator
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class _Tok:
    kind: str  # "IDENT" | "STR" | "FSTR" | "PUNCT" | "NL"
    text: str
    line: int


def _decode_escape(ch: str) -> str:
    if ch == "n":
        return "\n"
    if ch == "t":
        return "\t"
    if ch == "r":
        return "\r"
    return ch


def _read_py_string(
    src: str, pos: int, quote: str, is_raw: bool, line: int
) -> tuple[str, int, int]:
    n = len(src)
    triple = pos + 2 < n and src[pos : pos + 3] == quote * 3
    if triple:
        pos += 3
        end_mark = quote * 3
    else:
        pos += 1
        end_mark = quote
    out: list[str] = []
    cur_line = line
    while pos < n:
        if triple and src[pos : pos + 3] == end_mark:
            return "".join(out), pos + 3, cur_line
        if not triple and src[pos] == end_mark:
            return "".join(out), pos + 1, cur_line
        ch = src[pos]
        if ch == "\n":
            cur_line += 1
        if ch == "\\" and not is_raw and pos + 1 < n:
            nxt = src[pos + 1]
            if nxt == "\n":
                cur_line += 1
                pos += 2
                continue
            out.append(_decode_escape(nxt))
            pos += 2
            continue
        if ch == "\\" and is_raw and pos + 1 < n and src[pos + 1] in (quote, "\\"):
            out.append(ch)
            out.append(src[pos + 1])
            pos += 2
            continue
        out.append(ch)
        pos += 1
    return "".join(out), pos, cur_line


def _tokenize_py(src: str) -> list[_Tok]:
    tokens: list[_Tok] = []
    n = len(src)
    pos = 0
    line = 1
    while pos < n:
        ch = src[pos]
        if ch in (" ", "\t", "\r"):
            pos += 1
            continue
        if ch == "\\":
            if pos + 1 < n and src[pos + 1] == "\n":
                line += 1
                pos += 2
            else:
                pos += 1
            continue
        if ch == "\n":
            tokens.append(_Tok("NL", "\n", line))
            line += 1
            pos += 1
            continue
        if ch == "#":
            while pos < n and src[pos] != "\n":
                pos += 1
            continue
        if ch in ("'", '"'):
            s, pos, line = _read_py_string(src, pos, ch, False, line)
            tokens.append(_Tok("STR", s, line))
            continue
        if ch.isalpha() or ch == "_":
            start = pos
            while pos < n and (src[pos].isalnum() or src[pos] == "_"):
                pos += 1
            ident = src[start:pos]
            if pos < n and src[pos] in ("'", '"') and len(ident) <= 2:
                low_p = ident.lower()
                if all(c in "rfbu" for c in low_p):
                    is_raw = "r" in low_p
                    is_f = "f" in low_p
                    s, pos, line = _read_py_string(src, pos, src[pos], is_raw, line)
                    tokens.append(_Tok("FSTR" if is_f else "STR", s, line))
                    continue
            tokens.append(_Tok("IDENT", ident, line))
            continue
        if ch.isdigit():
            start = pos
            while pos < n and (src[pos].isalnum() or src[pos] in "._"):
                pos += 1
            tokens.append(_Tok("PUNCT", "0", line))
            continue
        if ch in ("=", "!", "<", ">") and pos + 1 < n and src[pos + 1] == "=":
            tokens.append(_Tok("PUNCT", ch + "=", line))
            pos += 2
            continue
        if ch in ("(", ")", "[", "]", "{", "}", ",", ".", "=", "+", "/", ":", ";"):
            tokens.append(_Tok("PUNCT", ch, line))
        pos += 1
    return tokens


def _find_matching_close(tokens: list[_Tok], open_idx: int, open_ch: str, close_ch: str) -> int:
    depth = 0
    for idx in range(open_idx, len(tokens)):
        t = tokens[idx]
        if t.kind == "PUNCT":
            if t.text == open_ch:
                depth += 1
            elif t.text == close_ch:
                depth -= 1
                if depth == 0:
                    return idx
    return len(tokens) - 1


def _split_top_level(tokens: list[_Tok], sep: str) -> list[list[_Tok]]:
    parts: list[list[_Tok]] = []
    cur: list[_Tok] = []
    depth = 0
    for t in tokens:
        if t.kind == "NL":
            continue
        if t.kind == "PUNCT":
            if t.text in ("(", "[", "{"):
                depth += 1
            elif t.text in (")", "]", "}"):
                depth = max(0, depth - 1)
            elif t.text == sep and depth == 0:
                parts.append(cur)
                cur = []
                continue
        cur.append(t)
    if cur or parts:
        parts.append(cur)
    return parts


def _parse_fstring_parts(raw: str) -> list[tuple[bool, str]]:
    """Split an f-string body into (is_expr, content) pairs."""
    parts: list[tuple[bool, str]] = []
    buf: list[str] = []
    i = 0
    n = len(raw)
    while i < n:
        ch = raw[i]
        if ch == "{" and i + 1 < n and raw[i + 1] == "{":
            buf.append("{")
            i += 2
            continue
        if ch == "}" and i + 1 < n and raw[i + 1] == "}":
            buf.append("}")
            i += 2
            continue
        if ch == "{":
            if buf:
                parts.append((False, "".join(buf)))
                buf = []
            depth = 1
            j = i + 1
            while j < n and depth > 0:
                if raw[j] == "{":
                    depth += 1
                elif raw[j] == "}":
                    depth -= 1
                j += 1
            inner = raw[i + 1 : j - 1] if depth == 0 else raw[i + 1 :]
            # Strip format spec (:...) and conversion (!r/!s/!a) at top-level.
            cut = len(inner)
            in_d = 0
            for k, ic in enumerate(inner):
                if ic in "([{":
                    in_d += 1
                elif ic in ")]}":
                    in_d = max(0, in_d - 1)
                elif in_d == 0 and ic in (":", "!"):
                    cut = k
                    break
            parts.append((True, inner[:cut].strip()))
            i = j
            continue
        buf.append(ch)
        i += 1
    if buf:
        parts.append((False, "".join(buf)))
    return parts


def _eval_py_expr(tokens: list[_Tok], env: dict[str, _LatticeVal], depth: int = 0) -> _LatticeVal:
    if depth > 12:
        return _TOP
    toks = [t for t in tokens if t.kind != "NL"]
    if not toks:
        return _BOTTOM

    # Unwrap outer parentheses (or tuple literal if top-level commas exist).
    if (
        len(toks) >= 2
        and toks[0].kind == "PUNCT"
        and toks[0].text in ("(", "[")
        and _find_matching_close(
            toks, 0, toks[0].text, ")" if toks[0].text == "(" else "]"
        )
        == len(toks) - 1
    ):
        inner = toks[1:-1]
        if not inner:
            return _BOTTOM
        items = _split_top_level(inner, ",")
        if len(items) > 1 or toks[0].text == "[":
            acc = _BOTTOM
            for item in items:
                if item:
                    acc = _l_join(acc, _eval_py_expr(item, env, depth + 1))
            return acc
        return _eval_py_expr(inner, env, depth + 1)

    # Top-level '+' concatenation.
    plus_parts = _split_top_level(toks, "+")
    if len(plus_parts) > 1:
        acc = _eval_py_expr(plus_parts[0], env, depth + 1)
        for part in plus_parts[1:]:
            acc = _l_concat(acc, _eval_py_expr(part, env, depth + 1))
        return acc

    # Top-level '/' pathlib join.
    slash_parts = _split_top_level(toks, "/")
    if len(slash_parts) > 1:
        acc = _eval_py_expr(slash_parts[0], env, depth + 1)
        for part in slash_parts[1:]:
            acc = _l_path_join(acc, _eval_py_expr(part, env, depth + 1))
        return acc

    # Trailing `.parent` attribute on expression (e.g. Path(__file__).parent).
    if (
        len(toks) >= 3
        and toks[-2].kind == "PUNCT"
        and toks[-2].text == "."
        and toks[-1].kind == "IDENT"
        and toks[-1].text == "parent"
    ):
        base_val = _eval_py_expr(toks[:-2], env, depth + 1)
        if base_val.kind == "Const":
            return _l_const(_posix_parent(base_val.value))
        return _TOP

    # Adjacent string literals (implicit concatenation in Python).
    if all(t.kind in ("STR", "FSTR") for t in toks):
        acc = _l_const("")
        for t in toks:
            if t.kind == "STR":
                acc = _l_concat(acc, _l_const(t.text))
            else:
                acc = _l_concat(acc, _eval_fstring(t.text, env, depth + 1))
        return acc

    if len(toks) == 1:
        t0 = toks[0]
        if t0.kind == "IDENT":
            if t0.text == "None":
                return _BOTTOM
            return env.get(t0.text, _TOP)
        return _TOP

    # Function call: dotted_name(args...)
    open_idx = -1
    for idx, t in enumerate(toks):
        if t.kind == "PUNCT" and t.text == "(":
            open_idx = idx
            break
    if open_idx > 0 and _find_matching_close(toks, open_idx, "(", ")") == len(toks) - 1:
        callee_toks = toks[:open_idx]
        if all(
            (i % 2 == 0 and ct.kind == "IDENT")
            or (i % 2 == 1 and ct.kind == "PUNCT" and ct.text == ".")
            for i, ct in enumerate(callee_toks)
        ):
            callee = "".join(ct.text for ct in callee_toks)
            arg_toks = toks[open_idx + 1 : -1]
            args = [a for a in _split_top_level(arg_toks, ",") if a]
            if callee in ("str", "os.fspath", "fspath", "Path", "pathlib.Path") and args:
                return _eval_py_expr(args[0], env, depth + 1)
            if callee in ("os.path.dirname", "dirname") and args:
                inner_v = _eval_py_expr(args[0], env, depth + 1)
                if inner_v.kind == "Const":
                    return _l_const(_posix_parent(inner_v.value))
                return _TOP
            if callee in ("os.path.join", "join") and args:
                acc = _eval_py_expr(args[0], env, depth + 1)
                for a in args[1:]:
                    acc = _l_path_join(acc, _eval_py_expr(a, env, depth + 1))
                return acc
    return _TOP


def _eval_fstring(raw: str, env: dict[str, _LatticeVal], depth: int) -> _LatticeVal:
    parts = _parse_fstring_parts(raw)
    if not parts:
        return _l_const("")
    acc = _l_const("")
    for is_expr, content in parts:
        if not is_expr:
            acc = _l_concat(acc, _l_const(content))
        else:
            etoks = _tokenize_py(content)
            acc = _l_concat(acc, _eval_py_expr(etoks, env, depth + 1))
    return acc


@dataclass
class _Callsite:
    member: str
    line: int
    sink: str
    is_find_library: bool
    rpath_dirs: list[str]
    val: _LatticeVal


def _split_py_statements(tokens: list[_Tok]) -> list[list[_Tok]]:
    stmts: list[list[_Tok]] = []
    cur: list[_Tok] = []
    depth = 0
    for t in tokens:
        if t.kind == "PUNCT":
            if t.text in ("(", "[", "{"):
                depth += 1
            elif t.text in (")", "]", "}"):
                depth = max(0, depth - 1)
        if depth == 0 and (t.kind == "NL" or (t.kind == "PUNCT" and t.text == ";")):
            if cur:
                stmts.append(cur)
                cur = []
            continue
        if t.kind != "NL":
            cur.append(t)
    if cur:
        stmts.append(cur)
    return stmts


def _match_py_sink(callee: str) -> tuple[bool, bool]:
    """Return (is_sink, is_find_library) for a Python dotted call target."""
    if callee in _PY_FIND_LIB_SINKS:
        return True, True
    if callee in _PY_EXACT_SINKS:
        return True, False
    if callee.endswith(".dlopen") or callee == "dlopen":
        return True, False
    return False, False


def _extract_first_call_arg(arg_toks: list[_Tok]) -> list[_Tok]:
    args = [a for a in _split_top_level(arg_toks, ",") if a]
    if not args:
        return []
    for a in args:
        if (
            len(a) >= 3
            and a[0].kind == "IDENT"
            and a[0].text == "name"
            and a[1].kind == "PUNCT"
            and a[1].text == "="
        ):
            return a[2:]
    first = args[0]
    if (
        len(first) >= 3
        and first[0].kind == "IDENT"
        and first[1].kind == "PUNCT"
        and first[1].text == "="
    ):
        return first[2:]
    return first


def _is_direct_find_library_call(toks: list[_Tok]) -> tuple[bool, list[_Tok]]:
    open_idx = -1
    for i, t in enumerate(toks):
        if t.kind == "PUNCT" and t.text == "(":
            open_idx = i
            break
    if open_idx <= 0 or _find_matching_close(toks, open_idx, "(", ")") != len(toks) - 1:
        return False, []
    callee_toks = toks[:open_idx]
    if not all(
        (i % 2 == 0 and ct.kind == "IDENT")
        or (i % 2 == 1 and ct.kind == "PUNCT" and ct.text == ".")
        for i, ct in enumerate(callee_toks)
    ):
        return False, []
    callee = "".join(ct.text for ct in callee_toks)
    if callee in _PY_FIND_LIB_SINKS:
        return True, _extract_first_call_arg(toks[open_idx + 1 : -1])
    return False, []


def _scan_py_source(member_path: str, data: bytes) -> list[_Callsite]:
    text = data.decode("utf-8", errors="replace")
    tokens = _tokenize_py(text)
    stmts = _split_py_statements(tokens)
    norm_path = _strip_dot_slash(member_path)
    parent = _posix_parent(norm_path)
    rpath_dirs = [parent] if parent else []

    env: dict[str, _LatticeVal] = {"__file__": _l_const(norm_path)}
    callsites: list[_Callsite] = []

    for stmt in stmts:
        # Track `for VAR in <expr>:`
        if (
            len(stmt) >= 5
            and stmt[0].kind == "IDENT"
            and stmt[0].text == "for"
            and stmt[1].kind == "IDENT"
            and stmt[2].kind == "IDENT"
            and stmt[2].text == "in"
        ):
            colon_idx = -1
            depth = 0
            for idx in range(3, len(stmt)):
                if stmt[idx].kind == "PUNCT":
                    if stmt[idx].text in ("(", "[", "{"):
                        depth += 1
                    elif stmt[idx].text in (")", "]", "}"):
                        depth = max(0, depth - 1)
                    elif stmt[idx].text == ":" and depth == 0:
                        colon_idx = idx
                        break
            rhs = stmt[3:colon_idx] if colon_idx > 3 else stmt[3:]
            val = _eval_py_expr(rhs, env)
            var_name = stmt[1].text
            env[var_name] = _l_join(env[var_name], val) if var_name in env else val

        # Track simple assignment `VAR = <expr>`
        if (
            len(stmt) >= 3
            and stmt[0].kind == "IDENT"
            and stmt[1].kind == "PUNCT"
            and stmt[1].text == "="
        ):
            var_name = stmt[0].text
            rhs = stmt[2:]
            val = _eval_py_expr(rhs, env)
            rhs_refs_self = any(t.kind == "IDENT" and t.text == var_name for t in rhs)
            if var_name in env and not rhs_refs_self:
                env[var_name] = _l_join(env[var_name], val)
            else:
                env[var_name] = val

        # Scan all dynamic-load call sinks inside stmt.
        i = 0
        slen = len(stmt)
        while i < slen:
            if stmt[i].kind != "IDENT":
                i += 1
                continue
            if i > 0 and stmt[i - 1].kind == "IDENT" and stmt[i - 1].text in ("def", "class"):
                i += 1
                continue
            # Collect dotted chain ending right before '('
            j = i
            while (
                j + 2 < slen
                and stmt[j + 1].kind == "PUNCT"
                and stmt[j + 1].text == "."
                and stmt[j + 2].kind == "IDENT"
            ):
                j += 2
            # Also handle `cffi.FFI().dlopen(...)` pattern: after `)` followed by `.dlopen(`
            if (
                j + 1 < slen
                and stmt[j + 1].kind == "PUNCT"
                and stmt[j + 1].text == "("
            ):
                callee = "".join(t.text for t in stmt[i : j + 1])
                close_idx = _find_matching_close(stmt, j + 1, "(", ")")
                is_sink, is_find_lib = _match_py_sink(callee)
                if is_sink:
                    arg_toks = stmt[j + 2 : close_idx]
                    first_arg = _extract_first_call_arg(arg_toks)
                    is_nested_fl, fl_arg = _is_direct_find_library_call(first_arg)
                    if is_nested_fl and not is_find_lib:
                        val = _eval_py_expr(fl_arg, env)
                        if val.kind != "Bottom":
                            callsites.append(
                                _Callsite(
                                    member=member_path,
                                    line=stmt[i].line,
                                    sink="find_library",
                                    is_find_library=True,
                                    rpath_dirs=rpath_dirs,
                                    val=val,
                                )
                            )
                        i = close_idx + 1
                        continue
                    val = _eval_py_expr(first_arg, env) if first_arg else _BOTTOM
                    if val.kind != "Bottom":
                        callsites.append(
                            _Callsite(
                                member=member_path,
                                line=stmt[i].line,
                                sink=callee,
                                is_find_library=is_find_lib,
                                rpath_dirs=rpath_dirs,
                                val=val,
                            )
                        )
                    i = close_idx + 1
                    continue
                # Check chained `.dlopen(` right after `)` (e.g. `cffi.FFI().dlopen("libx.so")`)
                if (
                    close_idx + 3 < slen
                    and stmt[close_idx + 1].kind == "PUNCT"
                    and stmt[close_idx + 1].text == "."
                    and stmt[close_idx + 2].kind == "IDENT"
                    and stmt[close_idx + 2].text == "dlopen"
                    and stmt[close_idx + 3].kind == "PUNCT"
                    and stmt[close_idx + 3].text == "("
                ):
                    dl_close = _find_matching_close(stmt, close_idx + 3, "(", ")")
                    first_arg = _extract_first_call_arg(stmt[close_idx + 4 : dl_close])
                    val = _eval_py_expr(first_arg, env) if first_arg else _BOTTOM
                    if val.kind != "Bottom":
                        callsites.append(
                            _Callsite(
                                member=member_path,
                                line=stmt[close_idx + 2].line,
                                sink="ffi.dlopen",
                                is_find_library=False,
                                rpath_dirs=rpath_dirs,
                                val=val,
                            )
                        )
                    i = dl_close + 1
                    continue
            i += 1

    return callsites


# ---------------------------------------------------------------------------
# Deterministic Zero-Regex C / C++ / Rust Source Scanner
# ---------------------------------------------------------------------------


def _tokenize_c_rs(src: str) -> list[_Tok]:
    tokens: list[_Tok] = []
    n = len(src)
    pos = 0
    line = 1
    while pos < n:
        ch = src[pos]
        if ch in (" ", "\t", "\r"):
            pos += 1
            continue
        if ch == "\n":
            tokens.append(_Tok("NL", "\n", line))
            line += 1
            pos += 1
            continue
        if ch == "/" and pos + 1 < n and src[pos + 1] == "/":
            while pos < n and src[pos] != "\n":
                pos += 1
            continue
        if ch == "/" and pos + 1 < n and src[pos + 1] == "*":
            pos += 2
            while pos + 1 < n and not (src[pos] == "*" and src[pos + 1] == "/"):
                if src[pos] == "\n":
                    line += 1
                pos += 1
            pos = min(pos + 2, n)
            continue
        if ch == '"':
            s, pos, line = _read_py_string(src, pos, '"', False, line)
            tokens.append(_Tok("STR", s, line))
            continue
        if ch == "'":
            # Skip char literal or Rust lifetime.
            pos += 1
            if pos < n and src[pos] == "\\":
                pos += 2
            elif pos < n:
                pos += 1
            if pos < n and src[pos] == "'":
                pos += 1
            continue
        # Rust raw string r#"..."# or r"..."
        if ch == "r" and pos + 1 < n and src[pos + 1] in ('"', "#"):
            j = pos + 1
            hashes = 0
            while j < n and src[j] == "#":
                hashes += 1
                j += 1
            if j < n and src[j] == '"':
                j += 1
                end_seq = '"' + "#" * hashes
                end_idx = src.find(end_seq, j)
                if end_idx >= 0:
                    s = src[j:end_idx]
                    line += s.count("\n")
                    tokens.append(_Tok("STR", s, line))
                    pos = end_idx + len(end_seq)
                    continue
        if ch.isalpha() or ch == "_":
            start = pos
            while pos < n and (src[pos].isalnum() or src[pos] == "_"):
                pos += 1
            ident = src[start:pos]
            if ident in ("L", "u8", "u", "U") and pos < n and src[pos] == '"':
                s, pos, line = _read_py_string(src, pos, '"', False, line)
                tokens.append(_Tok("STR", s, line))
                continue
            tokens.append(_Tok("IDENT", ident, line))
            continue
        if ch.isdigit():
            start = pos
            while pos < n and (src[pos].isalnum() or src[pos] in "._"):
                pos += 1
            tokens.append(_Tok("IDENT", src[start:pos], line))
            continue
        if ch == ":" and pos + 1 < n and src[pos + 1] == ":":
            tokens.append(_Tok("PUNCT", "::", line))
            pos += 2
            continue
        if ch in ("(", ")", "[", "]", "{", "}", ",", ".", "=", "+", ";", "#", "*", "!", "&", ":"):
            tokens.append(_Tok("PUNCT", ch, line))
        pos += 1
    return tokens


def _eval_c_rs_arg(toks: list[_Tok], env: dict[str, _LatticeVal]) -> _LatticeVal:
    cleaned = [t for t in toks if t.kind != "NL"]
    if not cleaned:
        return _BOTTOM
    # Strip leading `&` or C-style casts like `(const char *)`
    while cleaned and cleaned[0].kind == "PUNCT" and cleaned[0].text == "&":
        cleaned = cleaned[1:]
    if not cleaned:
        return _BOTTOM
    if len(cleaned) == 1 and cleaned[0].kind == "IDENT":
        ident = cleaned[0].text
        if ident in ("NULL", "nullptr", "0", "None"):
            return _BOTTOM
        return env.get(ident, _TOP)
    if all(t.kind == "STR" for t in cleaned):
        return _l_const("".join(t.text for t in cleaned))
    # Rust `format!("libfoo_{}.so", x)`
    if (
        len(cleaned) >= 4
        and cleaned[0].kind == "IDENT"
        and cleaned[0].text == "format"
        and cleaned[1].kind == "PUNCT"
        and cleaned[1].text == "!"
        and cleaned[2].kind == "PUNCT"
        and cleaned[2].text == "("
    ):
        c_end = _find_matching_close(cleaned, 2, "(", ")")
        fargs = [a for a in _split_top_level(cleaned[3:c_end], ",") if a]
        if fargs and len(fargs[0]) == 1 and fargs[0][0].kind == "STR":
            fmt = fargs[0][0].text
            brace = fmt.find("{")
            if brace < 0:
                return _l_const(fmt)
            prefix = fmt[:brace]
            if len(fargs) == 2:
                arg_val = _eval_c_rs_arg(fargs[1], env)
                if arg_val.kind == "Const":
                    close_b = fmt.find("}", brace)
                    if close_b >= 0 and fmt.find("{", close_b + 1) < 0:
                        return _l_const(prefix + arg_val.value + fmt[close_b + 1 :])
            return _make_dynamic_prefix(prefix)
    # Check `IDENT.c_str()` / `IDENT.as_str()`
    if (
        len(cleaned) >= 4
        and cleaned[0].kind == "IDENT"
        and cleaned[1].kind == "PUNCT"
        and cleaned[1].text == "."
        and cleaned[2].kind == "IDENT"
        and cleaned[2].text in ("c_str", "as_str", "as_ptr")
    ):
        return env.get(cleaned[0].text, _TOP)
    # `+` string concat in C++/Rust
    plus_parts = _split_top_level(cleaned, "+")
    if len(plus_parts) > 1:
        acc = _eval_c_rs_arg(plus_parts[0], env)
        for part in plus_parts[1:]:
            acc = _l_concat(acc, _eval_c_rs_arg(part, env))
        return acc
    return _TOP


def _scan_c_rs_source(member_path: str, data: bytes) -> list[_Callsite]:
    text = data.decode("utf-8", errors="replace")
    tokens = _tokenize_c_rs(text)
    norm_path = _strip_dot_slash(member_path)
    parent = _posix_parent(norm_path)
    rpath_dirs = [parent] if parent else []

    env: dict[str, _LatticeVal] = {}
    n = len(tokens)
    # Pass 1: collect constant string definitions (#define, const/static/let NAME = "...").
    i = 0
    while i < n:
        t = tokens[i]
        if (
            t.kind == "PUNCT"
            and t.text == "#"
            and i + 3 < n
            and tokens[i + 1].kind == "IDENT"
            and tokens[i + 1].text == "define"
            and tokens[i + 2].kind == "IDENT"
        ):
            name = tokens[i + 2].text
            j = i + 3
            s_parts: list[str] = []
            while j < n and tokens[j].kind == "STR":
                s_parts.append(tokens[j].text)
                j += 1
            if s_parts:
                val = _l_const("".join(s_parts))
                env[name] = _l_join(env[name], val) if name in env else val
            i = j
            continue
        if (
            t.kind == "IDENT"
            and i + 2 < n
            and tokens[i + 1].kind == "PUNCT"
            and tokens[i + 1].text == "="
            and tokens[i + 2].kind == "STR"
        ):
            name = t.text
            j = i + 2
            s_parts = []
            while j < n and tokens[j].kind == "STR":
                s_parts.append(tokens[j].text)
                j += 1
            val = _l_const("".join(s_parts))
            env[name] = _l_join(env[name], val) if name in env else val
            i = j
            continue
        # Rust `const NAME: &str = "lit"` or C `const char NAME[] = "lit"`
        if (
            t.kind == "IDENT"
            and i + 4 < n
            and tokens[i + 1].kind == "PUNCT"
            and tokens[i + 1].text == "["
        ):
            c_idx = _find_matching_close(tokens, i + 1, "[", "]")
            if (
                c_idx + 2 < n
                and tokens[c_idx + 1].kind == "PUNCT"
                and tokens[c_idx + 1].text == "="
                and tokens[c_idx + 2].kind == "STR"
            ):
                name = t.text
                j = c_idx + 2
                s_parts = []
                while j < n and tokens[j].kind == "STR":
                    s_parts.append(tokens[j].text)
                    j += 1
                val = _l_const("".join(s_parts))
                env[name] = _l_join(env[name], val) if name in env else val
                i = j
                continue
        if (
            t.kind == "IDENT"
            and t.text in ("const", "static", "let")
            and i + 3 < n
            and tokens[i + 1].kind == "IDENT"
            and tokens[i + 2].kind == "PUNCT"
            and tokens[i + 2].text == ":"
        ):
            name = tokens[i + 1].text
            j = i + 3
            while j < n and tokens[j].kind != "NL" and not (
                tokens[j].kind == "PUNCT" and tokens[j].text in ("=", ";")
            ):
                j += 1
            if (
                j + 1 < n
                and tokens[j].kind == "PUNCT"
                and tokens[j].text == "="
                and tokens[j + 1].kind == "STR"
            ):
                k = j + 1
                s_parts = []
                while k < n and tokens[k].kind == "STR":
                    s_parts.append(tokens[k].text)
                    k += 1
                val = _l_const("".join(s_parts))
                env[name] = _l_join(env[name], val) if name in env else val
                i = k
                continue
        i += 1

    # Pass 2: collect dynamic-load call sinks.
    callsites: list[_Callsite] = []
    non_nl = [t for t in tokens if t.kind != "NL"]
    m = len(non_nl)
    i = 0
    while i < m:
        t = non_nl[i]
        sink = ""
        arg_index = 0
        open_idx = -1
        if (
            t.kind == "IDENT"
            and t.text
            in (
                "dlopen",
                "dlmopen",
                "LoadLibraryA",
                "LoadLibraryW",
                "LoadLibraryExA",
                "LoadLibraryExW",
            )
            and i + 1 < m
            and non_nl[i + 1].kind == "PUNCT"
            and non_nl[i + 1].text == "("
        ):
            # Skip function prototypes (`extern void *dlopen(...)` / `fn dlopen(...)`).
            prev_is_decl = i > 0 and non_nl[i - 1].kind == "IDENT" and non_nl[i - 1].text in (
                "fn",
                "extern",
                "typedef",
                "define",
            )
            if not prev_is_decl:
                sink = t.text
                arg_index = 1 if sink == "dlmopen" else 0
                open_idx = i + 1
        elif (
            t.kind == "IDENT"
            and t.text == "Library"
            and i + 3 < m
            and non_nl[i + 1].kind == "PUNCT"
            and non_nl[i + 1].text == "::"
            and non_nl[i + 2].kind == "IDENT"
            and non_nl[i + 2].text == "new"
            and non_nl[i + 3].kind == "PUNCT"
            and non_nl[i + 3].text == "("
        ):
            sink = "Library::new"
            arg_index = 0
            open_idx = i + 3

        if sink and open_idx >= 0:
            close_idx = _find_matching_close(non_nl, open_idx, "(", ")")
            args = [a for a in _split_top_level(non_nl[open_idx + 1 : close_idx], ",") if a]
            if len(args) > arg_index:
                target_arg = args[arg_index]
                # Skip C prototype parameter lists (e.g. `const char *filename`).
                if target_arg[0].kind == "IDENT" and target_arg[0].text in _C_TYPE_KEYWORDS:
                    i = close_idx + 1
                    continue
                val = _eval_c_rs_arg(target_arg, env)
                if val.kind != "Bottom":
                    callsites.append(
                        _Callsite(
                            member=member_path,
                            line=t.line,
                            sink=sink,
                            is_find_library=False,
                            rpath_dirs=rpath_dirs,
                            val=val,
                        )
                    )
            i = close_idx + 1
            continue
        i += 1
    return callsites


# ---------------------------------------------------------------------------
# Plane 4: .pyc Extracted Zlib / Bytecode Scanner
# ---------------------------------------------------------------------------


def _scan_pyc_member(m: _RawMember) -> list[_Callsite]:
    if m.kind != "file" or not m.path.lower().endswith(".pyc"):
        return []
    extra = m.extra_scan
    if not extra and m.data:
        extra = _extract_pyc_zlib_payloads(m.path, m.data)
    combined = extra + (m.data[16:] if len(m.data) > 16 else b"")
    if not combined:
        return []

    has_trigger = False
    lib_lits: set[str] = set()
    # Extract identifier words for trigger detection.
    n = len(combined)
    idx = 0
    while idx < n:
        b = combined[idx]
        if (65 <= b <= 90) or (97 <= b <= 122) or b == 95:
            start = idx
            while idx < n and (
                (65 <= combined[idx] <= 90)
                or (97 <= combined[idx] <= 122)
                or (48 <= combined[idx] <= 57)
                or combined[idx] == 95
            ):
                idx += 1
            if idx - start <= 32:
                word = combined[start:idx].decode("ascii")
                if word in _PYC_TRIGGER_WORDS:
                    has_trigger = True
                    break
        else:
            idx += 1

    if not has_trigger:
        return []

    # Extract path/library tokens (split on non-path bytes).
    idx = 0
    while idx < n:
        b = combined[idx]
        if (
            (65 <= b <= 90)
            or (97 <= b <= 122)
            or (48 <= b <= 57)
            or b in (46, 45, 43, 95, 47, 92, 64, 36, 123, 125)
        ):
            start = idx
            while idx < n and (
                (65 <= combined[idx] <= 90)
                or (97 <= combined[idx] <= 122)
                or (48 <= combined[idx] <= 57)
                or combined[idx] in (46, 45, 43, 95, 47, 92, 64, 36, 123, 125)
            ):
                idx += 1
            if 4 <= idx - start <= 256:
                cand = combined[start:idx].decode("ascii")
                if _is_shared_lib_literal(cand):
                    lib_lits.add(cand)
        else:
            idx += 1

    parent = _posix_parent(_strip_dot_slash(m.path))
    rpath_dirs = [parent] if parent else []
    return [
        _Callsite(
            member=m.path,
            line=0,
            sink="pyc_dlopen",
            is_find_library=False,
            rpath_dirs=rpath_dirs,
            val=_l_const(lit),
        )
        for lit in sorted(lib_lits)
    ]


# ---------------------------------------------------------------------------
# Candidate Resolution & Core Kernel (1:1 Rust Parity)
# ---------------------------------------------------------------------------


def _match_find_library(stem: str, allowed_libs: set[str]) -> bool:
    low = stem.strip().lower()
    if not low:
        return False
    if low in allowed_libs:
        return True
    base = low.replace("\\", "/").rsplit("/", 1)[-1]
    if base in allowed_libs:
        return True
    prefixes = [base] if base.startswith("lib") else [f"lib{base}", base]
    for pref in prefixes:
        if f"{pref}.so" in allowed_libs:
            return True
        if f"{pref}.dylib" in allowed_libs:
            return True
        if f"{pref}.dll" in allowed_libs:
            return True
        so_dot = f"{pref}.so."
        for lib in allowed_libs:
            if lib.startswith(so_dot):
                return True
            if lib.startswith(f"{pref}.") and lib.endswith(".dylib"):
                return True
    return False


def _resolve_const_candidate(
    member_path: str,
    candidate: str,
    is_find_library: bool,
    rpath_dirs: list[str],
    provided_paths: set[str],
    allowed_libs: set[str],
) -> bool:
    if is_find_library:
        return _match_find_library(candidate, allowed_libs)
    norm_cand = candidate.replace("\\", "/")
    if norm_cand.lower() in allowed_libs:
        return True
    if _strip_dot_slash(norm_cand).lower() in provided_paths:
        return True
    # Resolve $ORIGIN / ${ORIGIN} / @loader_path / @executable_path in candidate path.
    is_tok, _ = _strip_rpath_token(norm_cand)
    if is_tok:
        escaped, resolved_rel = _resolve_rpath_entry(member_path, norm_cand)
        if not escaped and resolved_rel is not None and resolved_rel.lower() in provided_paths:
            return True
    # Resolve @rpath/<subpath> against binary's archive-relative RPATH dirs.
    if norm_cand.startswith("@rpath/"):
        sub = norm_cand[7:]
        for rdir in rpath_dirs:
            joined = _posix_join_two(rdir, sub)
            if _strip_dot_slash(joined).lower() in provided_paths:
                return True
    base = norm_cand.rsplit("/", 1)[-1]
    if base.lower() in allowed_libs:
        return True
    for rdir in rpath_dirs:
        joined = _posix_join_two(rdir, base)
        if _strip_dot_slash(joined).lower() in provided_paths:
            return True
    return False


def _resolve_prefix_item(
    member_path: str,
    item: str,
    is_find_library: bool,
    rpath_dirs: list[str],
    provided_paths: set[str],
    allowed_libs: set[str],
) -> bool:
    if item.endswith("*"):
        raw = item[:-1]
        base_pref = raw.replace("\\", "/").rsplit("/", 1)[-1].lower()
        if not base_pref:
            return False
        if any(lib.startswith(base_pref) for lib in allowed_libs):
            return True
        if is_find_library:
            lib_pref = base_pref if base_pref.startswith("lib") else f"lib{base_pref}"
            return any(lib.startswith(lib_pref) for lib in allowed_libs)
        return False
    return _resolve_const_candidate(
        member_path, item, is_find_library, rpath_dirs, provided_paths, allowed_libs
    )


def _compute_dlopen_pre_ir_sha(
    artifact_sha256: str,
    declared_run_exports: list[str],
    dlopen_allowlist: list[str],
    allow_top_patterns: list[str],
    *,
    exclude_tests: bool = False,
) -> str:
    obj: dict[str, Any] = {
        "allow_top_patterns": allow_top_patterns,
        "artifact_sha256": artifact_sha256,
        "cmd": "prove_dlopen",
        "declared_run_exports": declared_run_exports,
        "dlopen_allowlist": dlopen_allowlist,
    }
    if exclude_tests:
        obj["exclude_tests"] = True
    return sha256_text(canonical_json(obj))


def _compute_dlopen_malformed_sha(artifact_sha256: str) -> str:
    return sha256_text(
        canonical_json(
            {
                "artifact_sha256": artifact_sha256,
                "cmd": "prove_dlopen",
                "error": "malformed_ir",
            }
        )
    )


def _compute_dlopen_input_sha(
    *,
    artifact_sha256: str,
    declared_run_exports: list[str],
    dlopen_allowlist: list[str],
    allow_top_patterns: list[str],
    sys_allowlist: list[str],
    provided_libs: list[str],
    members: list[_RawMember],
    member_data_shas: list[str],
    exclude_tests: bool = False,
) -> str:
    mem_arr = [
        {
            "data_sha256": dsha,
            "extra_scan_sha256": sha256_bytes(m.extra_scan),
            "kind": m.kind,
            "link_target": m.link_target,
            "path": m.path,
        }
        for m, dsha in zip(members, member_data_shas, strict=True)
    ]
    obj: dict[str, Any] = {
        "allow_top_patterns": allow_top_patterns,
        "artifact_sha256": artifact_sha256,
        "cmd": "prove_dlopen",
        "declared_run_exports": declared_run_exports,
        "dlopen_allowlist": dlopen_allowlist,
        "members": mem_arr,
        "provided_libs": provided_libs,
        "sys_allowlist": sys_allowlist,
    }
    if exclude_tests:
        obj["exclude_tests"] = True
    return sha256_text(canonical_json(obj))


def _make_dlopen_resp(
    artifact_sha256: str,
    input_sha256: str,
    verdict: str,
    reason_code: str,
    witness: dict[str, Any],
) -> dict[str, Any]:
    return finalize_receipt(
        {
            "schema_version": RECEIPT_SCHEMA_VERSION,
            "artifact_sha256": artifact_sha256,
            "input_sha256": input_sha256,
            "verdict": verdict,
            "reason_code": reason_code,
            "witness": witness,
        }
    )


def _prove_dlopen_resolved(
    *,
    artifact_sha256: str,
    members: list[_RawMember],
    declared_run_exports: list[str],
    dlopen_allowlist: list[str],
    allow_top_patterns: list[str],
    sys_allowlist: list[str],
    provided_libs: list[str],
    exclude_tests: bool = False,
) -> dict[str, Any]:
    member_data_shas = [
        m.precomputed_data_sha256 if m.precomputed_data_sha256 is not None else sha256_bytes(m.data)
        for m in members
    ]
    input_sha = _compute_dlopen_input_sha(
        artifact_sha256=artifact_sha256,
        declared_run_exports=declared_run_exports,
        dlopen_allowlist=dlopen_allowlist,
        allow_top_patterns=allow_top_patterns,
        sys_allowlist=sys_allowlist,
        provided_libs=provided_libs,
        members=members,
        member_data_shas=member_data_shas,
        exclude_tests=exclude_tests,
    )

    # Hard Security Dominance Gate (Pass 1): path/link escapes NEVER overridable.
    for m in members:
        if _is_bad_path_or_link_py(m):
            return _make_dlopen_resp(
                artifact_sha256,
                input_sha,
                "BLACK",
                "BLACK_ARCHIVE_LINK_OR_PATH_ESCAPE",
                {"member": m.path, "link_target": m.link_target},
            )

    allowed_libs: set[str] = {
        item.lower()
        for group in (sys_allowlist, declared_run_exports, dlopen_allowlist, provided_libs)
        for item in group
        if item
    }
    provided_paths: set[str] = set()
    for m in members:
        if _is_unsafe_member_path(m.path):
            continue
        is_link = m.kind in ("symlink", "hardlink")
        if m.kind == "file" or (is_link and not _is_escaping_link(m.path, m.link_target)):
            norm = _strip_dot_slash(m.path)
            if norm:
                provided_paths.add(norm.lower())
            base = norm.rsplit("/", 1)[-1]
            if base:
                allowed_libs.add(base.lower())

    # Hard Security Dominance Gate (Pass 2): binary header, UPX, and RPATH escape.
    parsed_bins: list[_ParsedDlopenBinary | None] = []
    resolved_rpath_map: list[list[str]] = []
    for m in members:
        status, parsed = _inspect_binary_dlopen(m)
        if status == "upx":
            return _make_dlopen_resp(
                artifact_sha256,
                input_sha,
                "BLACK",
                "BLACK_PACKED_BINARY",
                {"member": m.path},
            )
        if status == "err":
            return _make_dlopen_resp(
                artifact_sha256,
                input_sha,
                "BLACK",
                "BLACK_MALFORMED_BINARY_HEADER",
                {"member": m.path, "detail": str(parsed)},
            )
        if isinstance(parsed, _ParsedDlopenBinary):
            for sn in parsed.sonames:
                base = sn.replace("\\", "/").rsplit("/", 1)[-1]
                if base:
                    allowed_libs.add(base.lower())
            rdirs: list[str] = []
            for rp in parsed.rpaths:
                escaped, rdir = _resolve_rpath_entry(m.path, rp)
                if escaped:
                    return _make_dlopen_resp(
                        artifact_sha256,
                        input_sha,
                        "BLACK",
                        "BLACK_RPATH_ESCAPE",
                        {"member": m.path, "rpath": rp},
                    )
                if rdir is not None and rdir not in rdirs:
                    rdirs.append(rdir)
            parsed_bins.append(parsed)
            resolved_rpath_map.append(rdirs)
        else:
            parsed_bins.append(None)
            resolved_rpath_map.append([])

    # Collect callsites across all 4 planes.
    callsites: list[_Callsite] = []
    excluded_test_members = 0
    for m, pbin, rdirs in zip(members, parsed_bins, resolved_rpath_map, strict=True):
        if m.kind != "file":
            continue
        if exclude_tests and _is_shipped_test_member(m.path):
            excluded_test_members += 1
            continue
        low_path = m.path.lower()
        if low_path.endswith(".py") and m.data:
            callsites.extend(_scan_py_source(m.path, m.data))
        elif low_path.endswith(_C_SOURCE_EXTS) and m.data:
            callsites.extend(_scan_c_rs_source(m.path, m.data))
        elif low_path.endswith(".pyc"):
            callsites.extend(_scan_pyc_member(m))
        elif pbin is not None:
            matched_syms = [s for s in pbin.imported_symbols if s in _BINARY_DLOPEN_SYMS]
            if matched_syms:
                static_known = {
                    x.replace("\\", "/").rsplit("/", 1)[-1].lower()
                    for x in (*pbin.needed, *pbin.sonames)
                }
                cands = [
                    lit
                    for lit in pbin.ro_strings
                    if lit.replace("\\", "/").rsplit("/", 1)[-1].lower() not in static_known
                ]
                sink = matched_syms[0]
                if cands:
                    for cand in cands:
                        callsites.append(
                            _Callsite(
                                member=m.path,
                                line=0,
                                sink=sink,
                                is_find_library=False,
                                rpath_dirs=rdirs,
                                val=_l_const(cand),
                            )
                        )
                else:
                    callsites.append(
                        _Callsite(
                            member=m.path,
                            line=0,
                            sink=sink,
                            is_find_library=False,
                            rpath_dirs=rdirs,
                            val=_TOP,
                        )
                    )

    # Evaluate callsites against closure set & allow_top_patterns.
    resolved_count = 0
    unresolved: list[dict[str, Any]] = []
    unbounded: list[dict[str, Any]] = []

    for cs in callsites:
        if cs.val.kind == "Const":
            # Also enforce RPATH escape on candidate strings using $ORIGIN/@loader_path.
            is_tok, _ = _strip_rpath_token(cs.val.value)
            if is_tok:
                escaped, _ = _resolve_rpath_entry(cs.member, cs.val.value)
                if escaped:
                    return _make_dlopen_resp(
                        artifact_sha256,
                        input_sha,
                        "BLACK",
                        "BLACK_RPATH_ESCAPE",
                        {"member": cs.member, "rpath": cs.val.value},
                    )
            if _resolve_const_candidate(
                cs.member,
                cs.val.value,
                cs.is_find_library,
                cs.rpath_dirs,
                provided_paths,
                allowed_libs,
            ):
                resolved_count += 1
            else:
                unresolved.append(
                    {
                        "candidate": cs.val.value,
                        "lattice": "Const",
                        "line": cs.line,
                        "member": cs.member,
                        "sink": cs.sink,
                    }
                )
        elif cs.val.kind == "PrefixSet":
            bad_items = [
                item
                for item in cs.val.prefixes
                if not _resolve_prefix_item(
                    cs.member,
                    item,
                    cs.is_find_library,
                    cs.rpath_dirs,
                    provided_paths,
                    allowed_libs,
                )
            ]
            if not bad_items:
                resolved_count += 1
            else:
                for item in bad_items:
                    unresolved.append(
                        {
                            "candidate": item,
                            "lattice": "PrefixSet",
                            "line": cs.line,
                            "member": cs.member,
                            "sink": cs.sink,
                        }
                    )
        elif cs.val.kind == "Top":
            norm_m = _strip_dot_slash(cs.member)
            tagged = f"{norm_m}:{cs.sink}"
            if any(
                _glob_match(pat, norm_m) or _glob_match(pat, tagged)
                for pat in allow_top_patterns
            ):
                resolved_count += 1
            else:
                unbounded.append(
                    {
                        "lattice": "Top",
                        "line": cs.line,
                        "member": cs.member,
                        "sink": cs.sink,
                    }
                )

    unresolved.sort(key=lambda d: (d["member"], d["line"], d["sink"], d["candidate"]))
    unbounded.sort(key=lambda d: (d["member"], d["line"], d["sink"]))

    members_scanned = len(members) - excluded_test_members
    if unresolved:
        first = unresolved[0]
        w_unres: dict[str, Any] = {
            "candidate": first["candidate"],
            "member": first["member"],
            "members_scanned": members_scanned,
            "resolved_count": resolved_count,
            "sink": first["sink"],
            "unbounded": unbounded,
            "unresolved": unresolved,
        }
        if exclude_tests:
            w_unres["excluded_test_members"] = excluded_test_members
        return _make_dlopen_resp(
            artifact_sha256,
            input_sha,
            "BLACK",
            "BLACK_SHADOW_DEP_UNDECLARED",
            w_unres,
        )
    if unbounded:
        first = unbounded[0]
        w_unb: dict[str, Any] = {
            "member": first["member"],
            "members_scanned": members_scanned,
            "resolved_count": resolved_count,
            "sink": first["sink"],
            "unbounded": unbounded,
            "unresolved": unresolved,
        }
        if exclude_tests:
            w_unb["excluded_test_members"] = excluded_test_members
        return _make_dlopen_resp(
            artifact_sha256,
            input_sha,
            "BLACK",
            "BLACK_UNBOUNDED_DYNAMIC_LOAD",
            w_unb,
        )
    w_ok: dict[str, Any] = {
        "members_scanned": members_scanned,
        "resolved_count": resolved_count,
        "unbounded": [],
        "unresolved": [],
    }
    if exclude_tests:
        w_ok["excluded_test_members"] = excluded_test_members
    return _make_dlopen_resp(
        artifact_sha256,
        input_sha,
        "WHITE",
        "WHITE_DLOPEN_CLOSED",
        w_ok,
    )


def _python_prove_dlopen(ir: dict[str, Any]) -> dict[str, Any]:
    artifact_sha256 = str(ir.get("artifact_sha256", "") or "")
    declared_run_exports = [
        str(x) for x in ir.get("declared_run_exports", []) if isinstance(x, str)
    ]
    dlopen_allowlist = [str(x) for x in ir.get("dlopen_allowlist", []) if isinstance(x, str)]
    allow_top_patterns = [str(x) for x in ir.get("allow_top_patterns", []) if isinstance(x, str)]
    provided_libs = [str(x) for x in ir.get("provided_libs", []) if isinstance(x, str)]
    exclude_tests = bool(ir.get("exclude_tests", False))
    if "sys_allowlist" in ir and isinstance(ir["sys_allowlist"], list):
        sys_allowlist = [str(x) for x in ir["sys_allowlist"] if isinstance(x, str)]
    else:
        sys_allowlist = _merge_dlopen_sys_allowlist([])

    raw_members = ir.get("members", [])
    if isinstance(raw_members, list) and len(raw_members) > MAX_ARCHIVE_MEMBERS:
        raw_max = int(ir.get("max_archive_bytes", MAX_ARCHIVE_BYTES))
        max_arc = max(1, min(raw_max, MAX_TRUSTED_ARCHIVE_BYTES))
        return _make_dlopen_resp(
            artifact_sha256,
            _compute_dlopen_pre_ir_sha(
                artifact_sha256,
                declared_run_exports,
                dlopen_allowlist,
                allow_top_patterns,
                exclude_tests=exclude_tests,
            ),
            "BLACK",
            "BLACK_DECOMPRESSION_BOMB",
            {
                "detail": "archive_expansion_limit_exceeded",
                "hint": _format_bomb_hint_py(max_arc),
                "max_archive_bytes": max_arc,
            },
        )

    try:
        members = _parse_ir_members_py(ir)
    except ValueError as exc:
        return _make_dlopen_resp(
            artifact_sha256,
            _compute_dlopen_malformed_sha(artifact_sha256),
            "BLACK",
            "BLACK_MALFORMED_PAYLOAD_IR",
            {"decode_error": str(exc)},
        )

    return _prove_dlopen_resolved(
        artifact_sha256=artifact_sha256,
        members=members,
        declared_run_exports=declared_run_exports,
        dlopen_allowlist=dlopen_allowlist,
        allow_top_patterns=allow_top_patterns,
        sys_allowlist=sys_allowlist,
        provided_libs=provided_libs,
        exclude_tests=exclude_tests,
    )


# ---------------------------------------------------------------------------
# Transport & Public API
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


def _try_direct_rust_dlopen(
    archive_path: Path,
    *,
    declared_run_exports: list[str],
    dlopen_allowlist: list[str],
    allow_top_patterns: list[str],
    exclude_tests: bool,
    max_archive_bytes: int,
    max_expansion_ratio: int,
) -> dict[str, Any] | None:
    if find_worker_binary() is None:
        return None
    magic = _peek_magic(archive_path)
    if magic.startswith((b"BZh", b"\xfd7zXZ\x00")):
        return None
    req: dict[str, Any] = {
        "cmd": "prove_dlopen",
        "archive_path": str(archive_path),
        "declared_run_exports": declared_run_exports,
        "dlopen_allowlist": dlopen_allowlist,
        "allow_top_patterns": allow_top_patterns,
        "exclude_tests": exclude_tests,
        "max_archive_bytes": max_archive_bytes,
        "max_expansion_ratio": max_expansion_ratio,
    }
    try:
        return call_rust_worker(req, timeout=60.0)
    except ValueError as exc:
        if "UNSUPPORTED_ARCHIVE_COMPRESSION" in str(exc):
            return None
        raise


def _prove_dlopen_archive(
    source: Path | bytes,
    *,
    declared_run_exports: list[str],
    dlopen_allowlist: list[str],
    allow_top_patterns: list[str],
    exclude_tests: bool,
    max_archive_bytes: int,
    max_expansion_ratio: int,
    use_rust: bool,
) -> dict[str, Any]:
    if isinstance(source, Path):
        if value_has_bidi_or_nul(str(source)):
            raise ValueError("REJECTED_BIDI_OR_NUL")
        _assert_regular_if_exists(source)
    if value_has_bidi_or_nul(
        {
            "declared_run_exports": declared_run_exports,
            "dlopen_allowlist": dlopen_allowlist,
            "allow_top_patterns": allow_top_patterns,
        }
    ):
        raise ValueError("REJECTED_BIDI_OR_NUL")

    if use_rust:
        if isinstance(source, Path):
            direct = _try_direct_rust_dlopen(
                source,
                declared_run_exports=declared_run_exports,
                dlopen_allowlist=dlopen_allowlist,
                allow_top_patterns=allow_top_patterns,
                exclude_tests=exclude_tests,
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
                direct = _try_direct_rust_dlopen(
                    Path(tmp_arc),
                    declared_run_exports=declared_run_exports,
                    dlopen_allowlist=dlopen_allowlist,
                    allow_top_patterns=allow_top_patterns,
                    exclude_tests=exclude_tests,
                    max_archive_bytes=max_archive_bytes,
                    max_expansion_ratio=max_expansion_ratio,
                )
                if direct is not None:
                    return direct
            finally:
                with contextlib.suppress(OSError):
                    os.unlink(tmp_arc)

    pre_art_sha = ""
    try:
        raw_bytes = _read_source_bytes_bounded(source, max_archive_bytes)
        pre_art_sha = sha256_bytes(raw_bytes)
        bundle = _load_archive_bundle(
            raw_bytes,
            max_archive_bytes=max_archive_bytes,
            max_expansion_ratio=max_expansion_ratio,
        )
    except _DecompressionBombError as exc:
        return _make_dlopen_resp(
            pre_art_sha,
            _compute_dlopen_pre_ir_sha(
                pre_art_sha,
                declared_run_exports,
                dlopen_allowlist,
                allow_top_patterns,
                exclude_tests=exclude_tests,
            ),
            "BLACK",
            "BLACK_DECOMPRESSION_BOMB",
            {
                "detail": str(exc),
                "hint": _format_bomb_hint_py(max_archive_bytes),
                "max_archive_bytes": max_archive_bytes,
            },
        )
    except _ArchiveEscapeError as exc:
        return _make_dlopen_resp(
            pre_art_sha,
            _compute_dlopen_pre_ir_sha(
                pre_art_sha,
                declared_run_exports,
                dlopen_allowlist,
                allow_top_patterns,
                exclude_tests=exclude_tests,
            ),
            "BLACK",
            "BLACK_ARCHIVE_LINK_OR_PATH_ESCAPE",
            {"member": exc.member, "link_target": exc.link_target},
        )
    except (
        tarfile.TarError,
        zipfile.BadZipFile,
        lzma.LZMAError,
        zlib.error,
        EOFError,
        OSError,
    ):
        return _make_dlopen_resp(
            pre_art_sha,
            _compute_dlopen_pre_ir_sha(
                pre_art_sha,
                declared_run_exports,
                dlopen_allowlist,
                allow_top_patterns,
                exclude_tests=exclude_tests,
            ),
            "BLACK",
            "BLACK_MALFORMED_ARCHIVE",
            {"detail": "malformed_archive"},
        )

    if bundle.is_conda:
        _, exports_list, base_allow_list = _derive_conda_metadata(
            bundle,
            existing_slots=[],
            existing_run_exports=list(declared_run_exports),
            caller_sys_allowlist=None,
        )
        allow_list = _merge_dlopen_sys_allowlist(base_allow_list)
    else:
        exports_list = list(declared_run_exports)
        allow_list = _merge_dlopen_sys_allowlist([])

    arena_path, compact_members, arena_bytes_written = _write_binary_arena(bundle.members)
    try:
        arena_cap = min(MAX_TRUSTED_ARCHIVE_BYTES, max(max_archive_bytes, arena_bytes_written))
        ir = {
            "cmd": "prove_dlopen",
            "arena_path": arena_path,
            "max_archive_bytes": arena_cap,
            "artifact_sha256": bundle.artifact_sha256,
            "members": compact_members,
            "declared_run_exports": exports_list,
            "dlopen_allowlist": dlopen_allowlist,
            "allow_top_patterns": allow_top_patterns,
            "exclude_tests": exclude_tests,
            "sys_allowlist": allow_list,
            "provided_libs": [],
        }
        wire_size = len(canonical_json(ir).encode("utf-8"))
        effective_rust = use_rust and (wire_size <= MAX_STDIN_BYTES)
        wire_cap = max(MAX_STDIN_BYTES, wire_size + 4096)
        return invoke_kernel(
            ir,
            _python_prove_dlopen,
            use_rust=effective_rust,
            max_wire_bytes=wire_cap,
        )
    finally:
        with contextlib.suppress(OSError):
            os.unlink(arena_path)


@invariant_contract(
    "archive_bytes <= 1073741824 and member_expansion_ratio <= cap and no_rpath_escape",
    max_bytes=MAX_TRUSTED_ARCHIVE_BYTES,
)
@rule_contract(
    "WHITE iff security_gate_clear and unresolved_dlopen == 0 and unbounded_top == 0 else BLACK",
    max_bytes=MAX_TRUSTED_ARCHIVE_BYTES,
)
def prove_dlopen(
    payload: bytes | Path | str | dict[str, Any],
    *,
    declared_run_exports: list[str] | None = None,
    dlopen_allowlist: list[str] | None = None,
    allow_top_patterns: list[str] | None = None,
    exclude_tests: bool = False,
    max_archive_bytes: int = MAX_ARCHIVE_BYTES,
    max_expansion_ratio: int = MAX_EXPANSION_RATIO,
    use_rust: bool = True,
) -> dict[str, Any]:
    """Prove dynamic-loader (dlopen/ctypes/LoadLibrary) and RPATH-lattice closure."""
    if max_archive_bytes < 1 or max_archive_bytes > MAX_TRUSTED_ARCHIVE_BYTES:
        raise ValueError(
            f"max_archive_bytes must be in [1, {MAX_TRUSTED_ARCHIVE_BYTES}], "
            f"got {max_archive_bytes}"
        )
    if max_expansion_ratio < 1:
        raise ValueError(f"max_expansion_ratio must be >= 1, got {max_expansion_ratio}")

    exports = list(declared_run_exports or [])
    allowlist = list(dlopen_allowlist or [])
    top_pats = list(allow_top_patterns or [])

    if isinstance(payload, dict):
        if "arena_path" in payload:
            raise ValueError("REJECTED_EXTERNAL_ARENA_PATH")
        eff_exclude_tests = bool(exclude_tests or payload.get("exclude_tests", False))
        if payload.get("archive_path"):
            arc_path = Path(str(payload["archive_path"]))
            return _prove_dlopen_archive(
                arc_path,
                declared_run_exports=(
                    exports
                    if declared_run_exports is not None
                    else [str(x) for x in payload.get("declared_run_exports", [])]
                ),
                dlopen_allowlist=(
                    allowlist
                    if dlopen_allowlist is not None
                    else [str(x) for x in payload.get("dlopen_allowlist", [])]
                ),
                allow_top_patterns=(
                    top_pats
                    if allow_top_patterns is not None
                    else [str(x) for x in payload.get("allow_top_patterns", [])]
                ),
                exclude_tests=eff_exclude_tests,
                max_archive_bytes=int(payload.get("max_archive_bytes", max_archive_bytes)),
                max_expansion_ratio=int(payload.get("max_expansion_ratio", max_expansion_ratio)),
                use_rust=use_rust,
            )
        ir = dict(payload)
        ir["cmd"] = "prove_dlopen"
        if declared_run_exports is not None:
            ir["declared_run_exports"] = exports
        else:
            ir.setdefault("declared_run_exports", [])
        if dlopen_allowlist is not None:
            ir["dlopen_allowlist"] = allowlist
        else:
            ir.setdefault("dlopen_allowlist", [])
        if allow_top_patterns is not None:
            ir["allow_top_patterns"] = top_pats
        else:
            ir.setdefault("allow_top_patterns", [])
        ir["exclude_tests"] = eff_exclude_tests
        if "sys_allowlist" not in ir:
            ir["sys_allowlist"] = _merge_dlopen_sys_allowlist([])
        ir.setdefault("provided_libs", [])
        ir.setdefault("max_archive_bytes", max_archive_bytes)
        ir.setdefault("artifact_sha256", "")
        wire_size = len(canonical_json(ir).encode("utf-8"))
        effective_rust = use_rust and (wire_size <= MAX_STDIN_BYTES)
        wire_cap = max(MAX_STDIN_BYTES, max_archive_bytes * 2 + 1_048_576)
        return invoke_kernel(
            ir,
            _python_prove_dlopen,
            use_rust=effective_rust,
            max_wire_bytes=wire_cap,
        )

    src: Path | bytes = Path(payload) if isinstance(payload, str) else payload
    return _prove_dlopen_archive(
        src,
        declared_run_exports=exports,
        dlopen_allowlist=allowlist,
        allow_top_patterns=top_pats,
        exclude_tests=exclude_tests,
        max_archive_bytes=max_archive_bytes,
        max_expansion_ratio=max_expansion_ratio,
        use_rust=use_rust,
    )


register_python_fallback("prove_dlopen", _python_prove_dlopen)
