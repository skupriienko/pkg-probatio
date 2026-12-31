"""4-stratum Quotient-Normal-Form dual-build reproducibility bisector."""

from __future__ import annotations

import contextlib
import io
import json
import lzma
import os
import stat
import struct
import tarfile
import tempfile
import zipfile
import zlib
from dataclasses import dataclass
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
)
from pkg_probatio.payload_closure import (
    MAX_ARCHIVE_MEMBERS,
    MAX_TRUSTED_ARCHIVE_BYTES,
    _ArchiveEscapeError,
    _DecompressionBombError,
    _format_bomb_hint_py,
    _is_escaping_link,
    _is_unsafe_member_path,
    _load_archive_bundle,
    _load_tar_raw_members,
    _load_validated_arena_py,
    _parse_has_prefix_lines,
    _RawMember,
    _slice_arena_py,
    _strip_dot_slash,
    _write_binary_arena,
)
from pkg_probatio.rust_bridge import (
    call_rust_worker,
    find_worker_binary,
    invoke_kernel,
    register_python_fallback,
)

SUPPORTED_POLICIES: tuple[str, ...] = ("strict_q0", "allow_q1", "allow_q2", "semantic_q3")
SUPPORTED_STRATA: tuple[str, ...] = ("Q0", "Q1", "Q2", "Q3")
BUILD_ROOT_PLACEHOLDER = "<PROBATIO_BUILD_ROOT>"
_BUILD_ROOT_UTF8 = BUILD_ROOT_PLACEHOLDER.encode("utf-8")
_BUILD_ROOT_UTF16LE = BUILD_ROOT_PLACEHOLDER.encode("utf-16le")

_ELF_SHF_ALLOC = 0x2
_ELF_SHT_NOBITS = 8
_ELF_PT_LOAD = 1
_PE_SEMANTIC_SECTIONS = frozenset({".text", ".rdata", ".data", ".idata", ".edata"})
_CONDA_VOLATILE_JSON_PATHS = frozenset(
    {"info/index.json", "info/about.json", "info/paths.json"}
)
_PE_EXTS = (".exe", ".dll", ".pyd", ".sys")
_MACHO_MAGICS: dict[bytes, tuple[bool, bool]] = {
    b"\xcf\xfa\xed\xfe": (True, True),
    b"\xfe\xed\xfa\xcf": (True, False),
    b"\xce\xfa\xed\xfe": (False, True),
    b"\xfe\xed\xfa\xce": (False, False),
}


@dataclass(frozen=True)
class _BuildMember:
    path: str
    kind: str
    link_target: str
    mode: int
    uid: int
    gid: int
    mtime: int
    data: bytes
    placeholders: tuple[str, ...] = ()


@dataclass(frozen=True)
class _MerkleNode:
    digest: str
    left: _MerkleNode | None
    right: _MerkleNode | None
    leaf_idx: int | None


@dataclass(frozen=True)
class _SectionSpan:
    name: str
    offset: int
    size: int
    is_q2_zero: bool
    is_q3_semantic: bool


# ---------------------------------------------------------------------------
# Low-Level Bounds-Safe Binary Readers & Format Parsers (1:1 Rust Parity)
# ---------------------------------------------------------------------------


def _u16(buf: bytes, off: int, le: bool) -> int | None:
    if off < 0 or off + 2 > len(buf):
        return None
    val: int = struct.unpack("<H" if le else ">H", buf[off : off + 2])[0]
    return val


def _u32(buf: bytes, off: int, le: bool) -> int | None:
    if off < 0 or off + 4 > len(buf):
        return None
    val: int = struct.unpack("<I" if le else ">I", buf[off : off + 4])[0]
    return val


def _u64(buf: bytes, off: int, le: bool) -> int | None:
    if off < 0 or off + 8 > len(buf):
        return None
    val: int = struct.unpack("<Q" if le else ">Q", buf[off : off + 8])[0]
    return val


def _read_cstr_lossy(buf: bytes, off: int) -> str:
    if off < 0 or off >= len(buf):
        return ""
    end = buf.find(b"\x00", off)
    raw = buf[off:] if end < 0 else buf[off:end]
    return raw.decode("utf-8", errors="replace")


def _trim_nul_name(raw: bytes) -> str:
    nul = raw.find(b"\x00")
    trimmed = raw if nul < 0 else raw[:nul]
    return trimmed.decode("utf-8", errors="replace")


def _is_non_text_byte(b: int) -> bool:
    return b == 0 or (b < 0x20 and b not in (9, 10, 13)) or b > 0x7E


def _is_pe_candidate(path: str, data: bytes) -> bool:
    if len(data) < 2 or data[:2] != b"MZ":
        return False
    low = path.lower()
    if any(low.endswith(ext) for ext in _PE_EXTS):
        return True
    return any(_is_non_text_byte(b) for b in data[: min(len(data), 64)])


def _detect_binary_format(path: str, data: bytes) -> str:
    if data.startswith(b"\x7fELF"):
        return "elf"
    if len(data) >= 4 and data[:4] in _MACHO_MAGICS:
        return "macho"
    if _is_pe_candidate(path, data):
        return "pe"
    return ""


def _parse_elf_sections(data: bytes) -> list[_SectionSpan]:
    if len(data) < 52 or data[4] not in (1, 2) or data[5] not in (1, 2):
        raise ValueError("invalid or truncated ELF header")
    is64 = data[4] == 2
    le = data[5] == 1
    if is64:
        if len(data) < 64:
            raise ValueError("truncated ELF64 header")
        phoff = _u64(data, 32, le)
        shoff = _u64(data, 40, le)
        phent = _u16(data, 54, le)
        phnum = _u16(data, 56, le)
        shent = _u16(data, 58, le)
        shnum = _u16(data, 60, le)
        shstrndx = _u16(data, 62, le)
    else:
        phoff = _u32(data, 28, le)
        shoff = _u32(data, 32, le)
        phent = _u16(data, 42, le)
        phnum = _u16(data, 44, le)
        shent = _u16(data, 46, le)
        shnum = _u16(data, 48, le)
        shstrndx = _u16(data, 50, le)
    if (
        phoff is None
        or shoff is None
        or phent is None
        or phnum is None
        or shent is None
        or shnum is None
        or shstrndx is None
    ):
        raise ValueError("truncated ELF layout")

    min_phent = 56 if is64 else 32
    if phnum > 0:
        if phent < min_phent or phoff + phnum * phent > len(data):
            raise ValueError("out-of-bounds ELF program header table")
        for i in range(phnum):
            base = phoff + i * phent
            p_type = _u32(data, base, le) or 0
            p_off = (_u64(data, base + 8, le) if is64 else _u32(data, base + 4, le)) or 0
            p_fsz = (_u64(data, base + 32, le) if is64 else _u32(data, base + 16, le)) or 0
            if p_type == _ELF_PT_LOAD and p_fsz > 0 and p_off + p_fsz > len(data):
                raise ValueError("out-of-bounds ELF PT_LOAD segment")

    if shnum == 0:
        spans: list[_SectionSpan] = []
        load_idx = 0
        for i in range(phnum):
            base = phoff + i * phent
            p_type = _u32(data, base, le) or 0
            if p_type != _ELF_PT_LOAD:
                continue
            p_off = (_u64(data, base + 8, le) if is64 else _u32(data, base + 4, le)) or 0
            p_fsz = (_u64(data, base + 32, le) if is64 else _u32(data, base + 16, le)) or 0
            if p_fsz > 0:
                spans.append(_SectionSpan(f"PT_LOAD#{load_idx}", p_off, p_fsz, False, True))
                load_idx += 1
        return spans

    min_shent = 64 if is64 else 40
    if shent < min_shent or shoff + shnum * shent > len(data):
        raise ValueError("out-of-bounds ELF section header table")

    strtab = b""
    if shstrndx < shnum:
        sbase = shoff + shstrndx * shent
        st_off = (_u64(data, sbase + 24, le) if is64 else _u32(data, sbase + 16, le)) or 0
        st_sz = (_u64(data, sbase + 32, le) if is64 else _u32(data, sbase + 20, le)) or 0
        if st_off + st_sz > len(data):
            raise ValueError("out-of-bounds ELF shstrtab")
        strtab = data[st_off : st_off + st_sz]

    spans = []
    for i in range(shnum):
        base = shoff + i * shent
        sh_name = _u32(data, base, le) or 0
        sh_type = _u32(data, base + 4, le) or 0
        sh_flags = (_u64(data, base + 8, le) if is64 else _u32(data, base + 8, le)) or 0
        sh_off = (_u64(data, base + 24, le) if is64 else _u32(data, base + 16, le)) or 0
        sh_sz = (_u64(data, base + 32, le) if is64 else _u32(data, base + 20, le)) or 0
        if sh_type == _ELF_SHT_NOBITS or sh_sz == 0:
            continue
        if sh_off + sh_sz > len(data):
            raise ValueError("out-of-bounds ELF section")
        name = _read_cstr_lossy(strtab, sh_name) if strtab else f"sec#{i}"
        is_alloc = (sh_flags & _ELF_SHF_ALLOC) != 0
        is_build_or_comment = name in (".note.gnu.build-id", ".comment")
        is_debug = (not is_alloc) and (
            name.startswith(".debug_")
            or name.startswith(".zdebug_")
            or name == ".gnu_debuglink"
        )
        is_q2 = is_build_or_comment or is_debug
        is_q3 = is_alloc and (not is_build_or_comment)
        spans.append(_SectionSpan(name, sh_off, sh_sz, is_q2, is_q3))
    return spans


def _parse_pe_sections(data: bytes) -> tuple[list[tuple[str, int, int]], list[_SectionSpan]]:
    if len(data) < 64:
        raise ValueError("truncated PE DOS header")
    pe_off = _u32(data, 0x3C, True)
    if pe_off is None or pe_off + 24 > len(data) or data[pe_off : pe_off + 4] != b"PE\x00\x00":
        raise ValueError("invalid or truncated PE signature")
    sec_cnt = _u16(data, pe_off + 6, True)
    opt_sz = _u16(data, pe_off + 20, True)
    if sec_cnt is None or opt_sz is None:
        raise ValueError("truncated PE COFF header")
    opt_off = pe_off + 24
    sec_table = opt_off + opt_sz
    if sec_table + sec_cnt * 40 > len(data):
        raise ValueError("out-of-bounds PE section table")

    q2_fields: list[tuple[str, int, int]] = [("coff_timestamp", pe_off + 8, 4)]
    if opt_sz >= 68:
        magic = _u16(data, opt_off, True)
        if magic in (0x010B, 0x020B):
            q2_fields.append(("optional_checksum", opt_off + 64, 4))

    spans: list[_SectionSpan] = []
    for i in range(sec_cnt):
        base = sec_table + i * 40
        name = _trim_nul_name(data[base : base + 8])
        raw_sz = _u32(data, base + 16, True) or 0
        raw_ptr = _u32(data, base + 20, True) or 0
        if raw_sz == 0 or raw_ptr == 0:
            continue
        if raw_ptr + raw_sz > len(data):
            raise ValueError("out-of-bounds PE section data")
        is_sem = name.lower() in _PE_SEMANTIC_SECTIONS
        spans.append(_SectionSpan(name, raw_ptr, raw_sz, False, is_sem))
    return q2_fields, spans


def _parse_macho_sections(
    data: bytes,
    *,
    ignore_code_signatures: bool,
) -> list[_SectionSpan]:
    magic_info = _MACHO_MAGICS.get(data[:4])
    if magic_info is None:
        raise ValueError("invalid Mach-O magic")
    is64, le = magic_info
    hdr_sz = 32 if is64 else 28
    if len(data) < hdr_sz:
        raise ValueError("truncated Mach-O header")
    ncmds = _u32(data, 16, le)
    sizeofcmds = _u32(data, 20, le)
    if ncmds is None or sizeofcmds is None or hdr_sz + sizeofcmds > len(data):
        raise ValueError("out-of-bounds Mach-O load commands")

    pos = hdr_sz
    end_cmds = hdr_sz + sizeofcmds
    spans: list[_SectionSpan] = []
    for _ in range(ncmds):
        if pos + 8 > end_cmds:
            raise ValueError("truncated Mach-O load command")
        cmd = _u32(data, pos, le) or 0
        cmdsize = _u32(data, pos + 4, le) or 0
        if cmdsize < 8 or pos + cmdsize > end_cmds:
            raise ValueError("out-of-bounds Mach-O load command size")
        if cmd == 0x1B:  # LC_UUID
            if cmdsize < 24:
                raise ValueError("truncated Mach-O LC_UUID")
            spans.append(_SectionSpan("LC_UUID", pos + 8, 16, True, False))
        elif cmd == 0x1D:  # LC_CODE_SIGNATURE
            if cmdsize < 16:
                raise ValueError("truncated Mach-O LC_CODE_SIGNATURE")
            d_off = _u32(data, pos + 8, le) or 0
            d_sz = _u32(data, pos + 12, le) or 0
            if d_sz > 0:
                if d_off + d_sz > len(data):
                    raise ValueError("out-of-bounds Mach-O LC_CODE_SIGNATURE")
                spans.append(
                    _SectionSpan("LC_CODE_SIGNATURE", d_off, d_sz, ignore_code_signatures, False)
                )
        elif (cmd == 0x19 and is64) or (cmd == 0x01 and not is64):
            seg_hdr = 72 if is64 else 56
            sec_ent = 80 if is64 else 68
            if cmdsize < seg_hdr:
                raise ValueError("truncated Mach-O segment command")
            segname = _trim_nul_name(data[pos + 8 : pos + 24])
            fileoff = (_u64(data, pos + 40, le) if is64 else _u32(data, pos + 32, le)) or 0
            filesz = (_u64(data, pos + 48, le) if is64 else _u32(data, pos + 36, le)) or 0
            nsects = (_u32(data, pos + 64, le) if is64 else _u32(data, pos + 48, le)) or 0
            if filesz > 0 and fileoff + filesz > len(data):
                raise ValueError("out-of-bounds Mach-O segment range")
            if seg_hdr + nsects * sec_ent > cmdsize:
                raise ValueError("out-of-bounds Mach-O section list")
            if segname == "__DWARF" and filesz > 0:
                spans.append(_SectionSpan("__DWARF", fileoff, filesz, True, False))
            if nsects == 0 and filesz > 0 and (segname == "__TEXT" or segname.startswith("__DATA")):
                spans.append(_SectionSpan(f"{segname},*", fileoff, filesz, False, True))
            for k in range(nsects):
                sbase = pos + seg_hdr + k * sec_ent
                sectname = _trim_nul_name(data[sbase : sbase + 16])
                sseg = _trim_nul_name(data[sbase + 16 : sbase + 32]) or segname
                s_sz = (_u64(data, sbase + 40, le) if is64 else _u32(data, sbase + 36, le)) or 0
                s_off = (_u32(data, sbase + 48, le) if is64 else _u32(data, sbase + 40, le)) or 0
                s_flags = (_u32(data, sbase + 64, le) if is64 else _u32(data, sbase + 56, le)) or 0
                is_zerofill = (s_flags & 0xFF) in (0x1, 0xC, 0x12)
                if is_zerofill or s_sz == 0:
                    continue
                if s_off + s_sz > len(data):
                    raise ValueError("out-of-bounds Mach-O section range")
                is_dwarf = sseg == "__DWARF" or sectname.startswith("__debug_")
                is_sem = (not is_dwarf) and (sseg == "__TEXT" or sseg.startswith("__DATA"))
                label = f"{sseg},{sectname}"
                spans.append(_SectionSpan(label, s_off, s_sz, is_dwarf, is_sem))
        pos += cmdsize
    return spans


def _validate_binary_member(path: str, data: bytes) -> str | None:
    fmt = _detect_binary_format(path, data)
    if not fmt:
        return None
    try:
        if fmt == "elf":
            _parse_elf_sections(data)
        elif fmt == "pe":
            _parse_pe_sections(data)
        elif fmt == "macho":
            _parse_macho_sections(data, ignore_code_signatures=False)
    except ValueError as exc:
        return str(exc)
    return None


# ---------------------------------------------------------------------------
# Idempotent 4-Stratum Quotient Projection (1:1 Rust Parity)
# ---------------------------------------------------------------------------


def _replace_build_prefixes(data: bytes, build_prefixes: list[str] | tuple[str, ...]) -> bytes:
    if not data or not build_prefixes:
        return data
    unique = sorted(
        {p for p in build_prefixes if p and p not in BUILD_ROOT_PLACEHOLDER},
        key=lambda s: (-len(s), s),
    )
    if not unique:
        return data
    out = data
    for p in unique:
        fwd = p.replace("\\", "/")
        bwd = p.replace("/", "\\")
        utf8_variants = [fwd.encode("utf-8")]
        if bwd != fwd:
            utf8_variants.append(bwd.encode("utf-8"))
        for pat in utf8_variants:
            if pat and pat in out:
                out = out.replace(pat, _BUILD_ROOT_UTF8)
        utf16_variants = [fwd.encode("utf-16le")]
        if bwd != fwd:
            utf16_variants.append(bwd.encode("utf-16le"))
        for pat in utf16_variants:
            if pat and pat in out:
                out = out.replace(pat, _BUILD_ROOT_UTF16LE)
    return out


def _strip_volatile_json_timestamps(val: Any) -> Any:
    if isinstance(val, dict):
        return {
            k: _strip_volatile_json_timestamps(v)
            for k, v in val.items()
            if k not in ("timestamp", "_timestamp")
        }
    if isinstance(val, list):
        return [_strip_volatile_json_timestamps(x) for x in val]
    return val


def _normalize_conda_json_q3(data: bytes) -> bytes:
    try:
        parsed = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return data
    cleaned = _strip_volatile_json_timestamps(parsed)
    return canonical_json(cleaned).encode("utf-8")


def _zero_binary_q2_in_place(
    data: bytes,
    *,
    member_path: str,
    ignore_code_signatures: bool,
) -> bytes:
    fmt = _detect_binary_format(member_path, data)
    if not fmt:
        return data
    # Preserve idempotence when prefixes already shifted a binary on a prior Q2 pass.
    if _BUILD_ROOT_UTF8 in data or _BUILD_ROOT_UTF16LE in data:
        return data
    buf = bytearray(data)
    if fmt == "elf":
        try:
            spans = _parse_elf_sections(data)
        except ValueError:
            return data
        for sp in spans:
            if sp.is_q2_zero:
                buf[sp.offset : sp.offset + sp.size] = b"\x00" * sp.size
        return bytes(buf)
    if fmt == "pe":
        try:
            q2_fields, _ = _parse_pe_sections(data)
        except ValueError:
            return data
        for _name, off, sz in q2_fields:
            buf[off : off + sz] = b"\x00" * sz
        return bytes(buf)
    if fmt == "macho":
        try:
            spans = _parse_macho_sections(data, ignore_code_signatures=ignore_code_signatures)
        except ValueError:
            return data
        for sp in spans:
            if sp.is_q2_zero:
                buf[sp.offset : sp.offset + sp.size] = b"\x00" * sp.size
        return bytes(buf)
    return data


def _extract_q3_semantic_sections(
    data: bytes,
    *,
    member_path: str,
    build_prefixes: list[str] | tuple[str, ...],
    ignore_code_signatures: bool,
) -> tuple[str, list[tuple[str, int, bytes]]] | None:
    fmt = _detect_binary_format(member_path, data)
    if not fmt:
        return None
    if fmt == "elf":
        try:
            spans = _parse_elf_sections(data)
        except ValueError:
            return None
        tag = "PROBATIO_Q3_ELF"
    elif fmt == "pe":
        try:
            _, spans = _parse_pe_sections(data)
        except ValueError:
            return None
        tag = "PROBATIO_Q3_PE"
    else:
        try:
            spans = _parse_macho_sections(data, ignore_code_signatures=ignore_code_signatures)
        except ValueError:
            return None
        tag = "PROBATIO_Q3_MACHO"

    sections: list[tuple[str, int, bytes]] = []
    for sp in spans:
        if sp.is_q3_semantic:
            sec_bytes = _replace_build_prefixes(
                data[sp.offset : sp.offset + sp.size], build_prefixes
            )
            sections.append((sp.name, sp.offset, sec_bytes))
    return tag, sections


def project_quotient_stratum(
    data: bytes,
    *,
    stratum: str = "Q1",
    build_prefixes: list[str] | None = None,
    ignore_code_signatures: bool = False,
    member_path: str = "",
) -> bytes:
    """Project member bytes into stratum Q0/Q1/Q2/Q3 with guaranteed idempotence."""
    if stratum not in SUPPORTED_STRATA:
        raise ValueError(f"unsupported stratum: {stratum}")
    if stratum in ("Q0", "Q1"):
        return bytes(data)

    prefixes = list(build_prefixes or [])
    norm_path = _strip_dot_slash(member_path)
    low_path = norm_path.lower()

    if stratum == "Q2":
        if low_path.endswith(".pyc") and len(data) >= 16:
            buf = bytearray(data)
            buf[4:16] = b"\x00" * 12
            return bytes(buf[:16]) + _replace_build_prefixes(bytes(buf[16:]), prefixes)
        zeroed = _zero_binary_q2_in_place(
            data, member_path=norm_path, ignore_code_signatures=ignore_code_signatures
        )
        return _replace_build_prefixes(zeroed, prefixes)

    # Stratum Q3
    sem = _extract_q3_semantic_sections(
        data,
        member_path=norm_path,
        build_prefixes=prefixes,
        ignore_code_signatures=ignore_code_signatures,
    )
    if sem is not None:
        tag, sections = sem
        digest_rows = sorted((name, sha256_bytes(sec_b)) for name, _off, sec_b in sections)
        lines = [f"{tag}\n"] + [f"{name}:{dig}\n" for name, dig in digest_rows]
        return "".join(lines).encode("utf-8")

    q2_bytes = project_quotient_stratum(
        data,
        stratum="Q2",
        build_prefixes=prefixes,
        ignore_code_signatures=ignore_code_signatures,
        member_path=norm_path,
    )
    if low_path in _CONDA_VOLATILE_JSON_PATHS:
        return _normalize_conda_json_q3(q2_bytes)
    return q2_bytes


# ---------------------------------------------------------------------------
# Balanced Binary SHA-256 Merkle Tree & O(log2 N) Bisection
# ---------------------------------------------------------------------------


def _norm_mode(kind: str, mode: int) -> int:
    if kind == "symlink":
        return 0o777
    return 0o755 if (mode & 0o111) else 0o644


def _build_merkle_tree(leaves: list[str], stratum: str) -> _MerkleNode:
    if not leaves:
        return _MerkleNode(sha256_text(f"EMPTY:{stratum}\n"), None, None, None)

    def _rec(lo: int, hi: int) -> _MerkleNode:
        if hi - lo == 1:
            return _MerkleNode(leaves[lo], None, None, lo)
        mid = lo + (hi - lo) // 2
        left_n = _rec(lo, mid)
        right_n = _rec(mid, hi)
        digest = sha256_text(f"NODE:{left_n.digest}:{right_n.digest}\n")
        return _MerkleNode(digest, left_n, right_n, None)

    return _rec(0, len(leaves))


def _bisect_merkle(left_root: _MerkleNode, right_root: _MerkleNode) -> tuple[int | None, int]:
    if left_root.digest == right_root.digest:
        return None, 0
    steps = 0
    cur_l, cur_r = left_root, right_root
    while cur_l.leaf_idx is None:
        steps += 1
        ll, lr = cur_l.left, cur_l.right
        rl, rr = cur_r.left, cur_r.right
        if ll is None or lr is None or rl is None or rr is None:
            break
        if ll.digest != rl.digest:
            cur_l, cur_r = ll, rl
        else:
            cur_l, cur_r = lr, rr
    steps += 1
    return cur_l.leaf_idx, steps


def _first_diff_offset(a: bytes, b: bytes) -> int | None:
    limit = min(len(a), len(b))
    for i in range(limit):
        if a[i] != b[i]:
            return i
    if len(a) != len(b):
        return limit
    return None


def _member_leaf_digest(
    stratum: str,
    path: str,
    member: _BuildMember | None,
    proj_bytes: bytes,
) -> tuple[str, str]:
    if member is None:
        return sha256_text(f"ABSENT:{stratum}:{path}\n"), ""
    content_sha = sha256_bytes(proj_bytes) if member.kind == "file" else sha256_bytes(b"")
    nm = _norm_mode(member.kind, member.mode)
    leaf = sha256_text(
        f"LEAF:{stratum}:{path}:{member.kind}:{nm:o}:{member.link_target}:{content_sha}\n"
    )
    return leaf, content_sha


def _align_members(
    left_members: list[_BuildMember],
    right_members: list[_BuildMember],
) -> list[tuple[str, _BuildMember | None, _BuildMember | None]]:
    def _group(items: list[_BuildMember]) -> dict[tuple[str, int], _BuildMember]:
        sorted_items = sorted(
            items,
            key=lambda m: (
                m.path,
                m.kind,
                _norm_mode(m.kind, m.mode),
                m.link_target,
                sha256_bytes(m.data),
            ),
        )
        counts: dict[str, int] = {}
        out: dict[tuple[str, int], _BuildMember] = {}
        for m in sorted_items:
            occ = counts.get(m.path, 0)
            counts[m.path] = occ + 1
            out[(m.path, occ)] = m
        return out

    lmap = _group(left_members)
    rmap = _group(right_members)
    all_keys = sorted(set(lmap) | set(rmap))
    return [(k[0], lmap.get(k), rmap.get(k)) for k in all_keys]


def _classify_q1_to_q2_diff(
    path: str,
    lm: _BuildMember,
    rm: _BuildMember,
    *,
    ignore_code_signatures: bool,
) -> tuple[str, str, int | None]:
    off = _first_diff_offset(lm.data, rm.data)
    if (
        path.lower().endswith(".pyc")
        and len(lm.data) >= 16
        and len(rm.data) >= 16
        and lm.data[:4] == rm.data[:4]
        and lm.data[16:] == rm.data[16:]
    ):
        return "PYC_HEADER_TIMESTAMP_OR_HASH", "pyc_header", off
    fmt = _detect_binary_format(path, lm.data)
    if fmt == "elf" and _detect_binary_format(path, rm.data) == "elf":
        try:
            spans = _parse_elf_sections(lm.data)
        except ValueError:
            spans = []
        if off is not None:
            for sp in spans:
                if sp.is_q2_zero and sp.offset <= off < sp.offset + sp.size:
                    if sp.name == ".note.gnu.build-id":
                        return "ELF_BUILD_ID", sp.name, off
                    if sp.name == ".comment":
                        return "ELF_COMPILER_COMMENT", sp.name, off
                    return "ELF_DEBUG_INFO", sp.name, off
        return "BUILD_PREFIX_EMBEDDED", "", off
    if fmt == "pe" and _detect_binary_format(path, rm.data) == "pe":
        try:
            q2_fields, _ = _parse_pe_sections(lm.data)
        except ValueError:
            q2_fields = []
        if off is not None:
            for fname, foff, fsz in q2_fields:
                if foff <= off < foff + fsz:
                    cause = "PE_TIMESTAMP" if fname == "coff_timestamp" else "PE_CHECKSUM"
                    return cause, fname, off
        return "BUILD_PREFIX_EMBEDDED", "", off
    if fmt == "macho" and _detect_binary_format(path, rm.data) == "macho":
        try:
            spans = _parse_macho_sections(
                lm.data, ignore_code_signatures=ignore_code_signatures
            )
        except ValueError:
            spans = []
        if off is not None:
            for sp in spans:
                if sp.is_q2_zero and sp.offset <= off < sp.offset + sp.size:
                    if sp.name == "LC_UUID":
                        return "MACHO_UUID", "LC_UUID", off
                    if sp.name == "LC_CODE_SIGNATURE":
                        return "MACHO_CODE_SIGNATURE", "LC_CODE_SIGNATURE", off
                    return "MACHO_DWARF", sp.name, off
        return "BUILD_PREFIX_EMBEDDED", "", off
    return "BUILD_PREFIX_EMBEDDED", "", off


def _classify_q3_semantic_diff(
    path: str,
    lm: _BuildMember | None,
    rm: _BuildMember | None,
    q2_l: bytes,
    q2_r: bytes,
    prefixes_l: list[str],
    prefixes_r: list[str],
    *,
    ignore_code_signatures: bool,
) -> tuple[str, str, int | None]:
    if lm is None or rm is None:
        return "MISSING_OR_EXTRA_MEMBER", "", None
    if (
        lm.kind != rm.kind
        or _norm_mode(lm.kind, lm.mode) != _norm_mode(rm.kind, rm.mode)
        or lm.link_target != rm.link_target
    ):
        return "MEMBER_METADATA_SEMANTIC_DIFF", "", None
    sem_l = _extract_q3_semantic_sections(
        lm.data,
        member_path=path,
        build_prefixes=prefixes_l,
        ignore_code_signatures=ignore_code_signatures,
    )
    sem_r = _extract_q3_semantic_sections(
        rm.data,
        member_path=path,
        build_prefixes=prefixes_r,
        ignore_code_signatures=ignore_code_signatures,
    )
    if sem_l is not None and sem_r is not None:
        map_l: dict[str, tuple[int, bytes]] = {}
        for name, off, b in sem_l[1]:
            map_l.setdefault(name, (off, b))
        map_r: dict[str, tuple[int, bytes]] = {}
        for name, off, b in sem_r[1]:
            map_r.setdefault(name, (off, b))
        for sname in sorted(set(map_l) | set(map_r)):
            ent_l = map_l.get(sname)
            ent_r = map_r.get(sname)
            if ent_l is None or ent_r is None:
                return "BINARY_SEMANTIC_CODE_OR_DATA", sname, 0
            if ent_l[1] != ent_r[1]:
                rel = _first_diff_offset(ent_l[1], ent_r[1])
                abs_off = ent_l[0] + rel if rel is not None else ent_l[0]
                return "BINARY_SEMANTIC_CODE_OR_DATA", sname, abs_off
        return "BINARY_SEMANTIC_CODE_OR_DATA", "", _first_diff_offset(q2_l, q2_r)
    if path.lower().endswith(".pyc"):
        return "PYC_BYTECODE_DIVERGENCE", "pyc_bytecode", _first_diff_offset(q2_l, q2_r)
    return "SEMANTIC_CONTENT_DIVERGENCE", "", _first_diff_offset(q2_l, q2_r)


def _classify_q0_container_diff(
    left_raw: list[_BuildMember],
    right_raw: list[_BuildMember],
) -> tuple[str, str]:
    if len(left_raw) != len(right_raw):
        return "CONTAINER_COMPRESSION_OR_HEADER", ""
    l_paths = [m.path for m in left_raw]
    r_paths = [m.path for m in right_raw]
    if l_paths != r_paths:
        first = next((lp for lp, rp in zip(l_paths, r_paths, strict=True) if lp != rp), "")
        return "CONTAINER_ENTRY_ORDER", first
    for lm, rm in zip(left_raw, right_raw, strict=True):
        if lm.mtime != rm.mtime:
            return "CONTAINER_MTIME", lm.path
        if lm.uid != rm.uid or lm.gid != rm.gid:
            return "CONTAINER_UID_GID", lm.path
        if (lm.mode & 0o7777) != (rm.mode & 0o7777):
            return "CONTAINER_MODE", lm.path
    return "CONTAINER_COMPRESSION_OR_HEADER", ""


# ---------------------------------------------------------------------------
# Receipt Construction & Core Quotient Bisection Engine
# ---------------------------------------------------------------------------


def _canonical_member_summary(m: _BuildMember) -> dict[str, Any]:
    return {
        "data_sha256": sha256_bytes(m.data),
        "gid": m.gid,
        "kind": m.kind,
        "link_target": m.link_target,
        "mode": m.mode & 0o7777,
        "mtime": m.mtime,
        "path": m.path,
        "placeholders": list(m.placeholders),
        "uid": m.uid,
    }


def _compute_bisect_input_sha256(
    *,
    policy: str,
    build_prefixes: list[str],
    ignore_code_signatures: bool,
    raw_sha256_left: str,
    raw_sha256_right: str,
    left_members: list[_BuildMember] | None,
    right_members: list[_BuildMember] | None,
) -> str:
    payload: dict[str, Any] = {
        "cmd": "bisect_builds",
        "policy": policy,
        "build_prefixes": build_prefixes,
        "ignore_code_signatures": ignore_code_signatures,
        "raw_sha256_left": raw_sha256_left,
        "raw_sha256_right": raw_sha256_right,
    }
    if left_members is not None and right_members is not None:
        payload["left_members"] = [_canonical_member_summary(m) for m in left_members]
        payload["right_members"] = [_canonical_member_summary(m) for m in right_members]
    return sha256_text(canonical_json(payload))


def _make_bisect_error_resp(
    *,
    policy: str,
    build_prefixes: list[str],
    ignore_code_signatures: bool,
    raw_sha256_left: str,
    raw_sha256_right: str,
    reason_code: str,
    witness: dict[str, Any],
    left_members: list[_BuildMember] | None = None,
    right_members: list[_BuildMember] | None = None,
) -> dict[str, Any]:
    inp_sha = _compute_bisect_input_sha256(
        policy=policy,
        build_prefixes=build_prefixes,
        ignore_code_signatures=ignore_code_signatures,
        raw_sha256_left=raw_sha256_left,
        raw_sha256_right=raw_sha256_right,
        left_members=left_members,
        right_members=right_members,
    )
    return finalize_receipt(
        {
            "schema_version": RECEIPT_SCHEMA_VERSION,
            "input_sha256": inp_sha,
            "policy": policy,
            "verdict": "BLACK",
            "reason_code": reason_code,
            "raw_sha256_left": raw_sha256_left,
            "raw_sha256_right": raw_sha256_right,
            "merkle_roots": {
                "Q1": {"left": "", "right": ""},
                "Q2": {"left": "", "right": ""},
                "Q3": {"left": "", "right": ""},
            },
            "equivalent_at_stratum": "NONE",
            "divergence_stratum": "Q0",
            "cause_class": reason_code,
            "member_path": str(witness.get("member", "")),
            "section_name": "",
            "first_divergent_offset": None,
            "bisection_steps": 0,
            "left_member_sha256": "",
            "right_member_sha256": "",
            "member_count_left": len(left_members) if left_members is not None else 0,
            "member_count_right": len(right_members) if right_members is not None else 0,
            "witness": witness,
        }
    )


def _audit_members_security(
    side: str,
    members: list[_BuildMember],
    *,
    policy: str,
    build_prefixes: list[str],
    ignore_code_signatures: bool,
    raw_sha256_left: str,
    raw_sha256_right: str,
    left_members: list[_BuildMember],
    right_members: list[_BuildMember],
) -> dict[str, Any] | None:
    for m in members:
        is_link = m.kind in ("symlink", "hardlink")
        if _is_unsafe_member_path(m.path) or (is_link and _is_escaping_link(m.path, m.link_target)):
            return _make_bisect_error_resp(
                policy=policy,
                build_prefixes=build_prefixes,
                ignore_code_signatures=ignore_code_signatures,
                raw_sha256_left=raw_sha256_left,
                raw_sha256_right=raw_sha256_right,
                reason_code="BLACK_ARCHIVE_LINK_OR_PATH_ESCAPE",
                witness={"side": side, "member": m.path, "link_target": m.link_target},
                left_members=left_members,
                right_members=right_members,
            )
        if m.kind == "file":
            bin_err = _validate_binary_member(m.path, m.data)
            if bin_err is not None:
                return _make_bisect_error_resp(
                    policy=policy,
                    build_prefixes=build_prefixes,
                    ignore_code_signatures=ignore_code_signatures,
                    raw_sha256_left=raw_sha256_left,
                    raw_sha256_right=raw_sha256_right,
                    reason_code="BLACK_MALFORMED_BINARY_HEADER",
                    witness={"side": side, "member": m.path, "detail": bin_err},
                    left_members=left_members,
                    right_members=right_members,
                )
    return None


def _evaluate_bisect_core(
    *,
    policy: str,
    build_prefixes: list[str],
    ignore_code_signatures: bool,
    raw_sha256_left: str,
    raw_sha256_right: str,
    left_members: list[_BuildMember],
    right_members: list[_BuildMember],
) -> dict[str, Any]:
    for side, members in (("left", left_members), ("right", right_members)):
        err = _audit_members_security(
            side,
            members,
            policy=policy,
            build_prefixes=build_prefixes,
            ignore_code_signatures=ignore_code_signatures,
            raw_sha256_left=raw_sha256_left,
            raw_sha256_right=raw_sha256_right,
            left_members=left_members,
            right_members=right_members,
        )
        if err is not None:
            return err

    inp_sha = _compute_bisect_input_sha256(
        policy=policy,
        build_prefixes=build_prefixes,
        ignore_code_signatures=ignore_code_signatures,
        raw_sha256_left=raw_sha256_left,
        raw_sha256_right=raw_sha256_right,
        left_members=left_members,
        right_members=right_members,
    )

    aligned = _align_members(left_members, right_members)

    q1_leaves_l: list[str] = []
    q1_leaves_r: list[str] = []
    q2_leaves_l: list[str] = []
    q2_leaves_r: list[str] = []
    q3_leaves_l: list[str] = []
    q3_leaves_r: list[str] = []

    q1_sha_l: list[str] = []
    q1_sha_r: list[str] = []
    q2_sha_l: list[str] = []
    q2_sha_r: list[str] = []
    q3_sha_l: list[str] = []
    q3_sha_r: list[str] = []
    q2_bytes_cache: list[tuple[bytes, bytes, list[str], list[str]]] = []

    for path, lm, rm in aligned:
        p_l = [*build_prefixes, *(lm.placeholders if lm is not None else ())]
        p_r = [*build_prefixes, *(rm.placeholders if rm is not None else ())]

        b1_l = lm.data if (lm is not None and lm.kind == "file") else b""
        b1_r = rm.data if (rm is not None and rm.kind == "file") else b""
        l1, s1_l = _member_leaf_digest("Q1", path, lm, b1_l)
        r1, s1_r = _member_leaf_digest("Q1", path, rm, b1_r)
        q1_leaves_l.append(l1)
        q1_leaves_r.append(r1)
        q1_sha_l.append(s1_l)
        q1_sha_r.append(s1_r)

        b2_l = (
            project_quotient_stratum(
                b1_l,
                stratum="Q2",
                build_prefixes=p_l,
                ignore_code_signatures=ignore_code_signatures,
                member_path=path,
            )
            if (lm is not None and lm.kind == "file")
            else b""
        )
        b2_r = (
            project_quotient_stratum(
                b1_r,
                stratum="Q2",
                build_prefixes=p_r,
                ignore_code_signatures=ignore_code_signatures,
                member_path=path,
            )
            if (rm is not None and rm.kind == "file")
            else b""
        )
        l2, s2_l = _member_leaf_digest("Q2", path, lm, b2_l)
        r2, s2_r = _member_leaf_digest("Q2", path, rm, b2_r)
        q2_leaves_l.append(l2)
        q2_leaves_r.append(r2)
        q2_sha_l.append(s2_l)
        q2_sha_r.append(s2_r)
        q2_bytes_cache.append((b2_l, b2_r, p_l, p_r))

        b3_l = (
            project_quotient_stratum(
                b1_l,
                stratum="Q3",
                build_prefixes=p_l,
                ignore_code_signatures=ignore_code_signatures,
                member_path=path,
            )
            if (lm is not None and lm.kind == "file")
            else b""
        )
        b3_r = (
            project_quotient_stratum(
                b1_r,
                stratum="Q3",
                build_prefixes=p_r,
                ignore_code_signatures=ignore_code_signatures,
                member_path=path,
            )
            if (rm is not None and rm.kind == "file")
            else b""
        )
        l3, s3_l = _member_leaf_digest("Q3", path, lm, b3_l)
        r3, s3_r = _member_leaf_digest("Q3", path, rm, b3_r)
        q3_leaves_l.append(l3)
        q3_leaves_r.append(r3)
        q3_sha_l.append(s3_l)
        q3_sha_r.append(s3_r)

    t1_l, t1_r = _build_merkle_tree(q1_leaves_l, "Q1"), _build_merkle_tree(q1_leaves_r, "Q1")
    t2_l, t2_r = _build_merkle_tree(q2_leaves_l, "Q2"), _build_merkle_tree(q2_leaves_r, "Q2")
    t3_l, t3_r = _build_merkle_tree(q3_leaves_l, "Q3"), _build_merkle_tree(q3_leaves_r, "Q3")

    eq_q0 = bool(raw_sha256_left) and raw_sha256_left == raw_sha256_right
    eq_q1 = t1_l.digest == t1_r.digest
    eq_q2 = t2_l.digest == t2_r.digest
    eq_q3 = t3_l.digest == t3_r.digest

    member_path = ""
    section_name = ""
    first_off: int | None = None
    steps = 0
    left_m_sha = ""
    right_m_sha = ""

    if eq_q0:
        eq_stratum = "Q0"
        div_stratum = ""
        cause_class = "IDENTICAL_Q0"
    elif eq_q1:
        eq_stratum = "Q1"
        div_stratum = "Q0"
        cause_class, member_path = _classify_q0_container_diff(left_members, right_members)
        steps = 1 if member_path else 0
    elif eq_q2:
        eq_stratum = "Q2"
        div_stratum = "Q1"
        idx, steps = _bisect_merkle(t1_l, t1_r)
        if idx is not None:
            member_path, lm, rm = aligned[idx]
            left_m_sha, right_m_sha = q1_sha_l[idx], q1_sha_r[idx]
            if lm is not None and rm is not None:
                cause_class, section_name, first_off = _classify_q1_to_q2_diff(
                    member_path, lm, rm, ignore_code_signatures=ignore_code_signatures
                )
            else:
                cause_class = "MISSING_OR_EXTRA_MEMBER"
        else:
            cause_class = "Q1_DIVERGENCE"
    elif eq_q3:
        eq_stratum = "Q3"
        div_stratum = "Q2"
        idx, steps = _bisect_merkle(t2_l, t2_r)
        if idx is not None:
            member_path, lm, rm = aligned[idx]
            left_m_sha, right_m_sha = q2_sha_l[idx], q2_sha_r[idx]
            b2_l, b2_r, _, _ = q2_bytes_cache[idx]
            first_off = _first_diff_offset(b2_l, b2_r)
            if member_path.lower() in _CONDA_VOLATILE_JSON_PATHS:
                cause_class = "CONDA_METADATA_TIMESTAMP"
                section_name = member_path
            elif lm is not None and _detect_binary_format(member_path, lm.data):
                cause_class = "BINARY_NON_SEMANTIC_LAYOUT"
                section_name = "binary_layout"
            else:
                cause_class = "NON_SEMANTIC_METADATA"
        else:
            cause_class = "Q2_DIVERGENCE"
    else:
        eq_stratum = "NONE"
        div_stratum = "Q3"
        idx, steps = _bisect_merkle(t3_l, t3_r)
        if idx is not None:
            member_path, lm, rm = aligned[idx]
            left_m_sha, right_m_sha = q3_sha_l[idx], q3_sha_r[idx]
            b2_l, b2_r, p_l, p_r = q2_bytes_cache[idx]
            cause_class, section_name, first_off = _classify_q3_semantic_diff(
                member_path,
                lm,
                rm,
                b2_l,
                b2_r,
                p_l,
                p_r,
                ignore_code_signatures=ignore_code_signatures,
            )
        else:
            cause_class = "SEMANTIC_CONTENT_DIVERGENCE"

    stratum_rank = {"Q0": 0, "Q1": 1, "Q2": 2, "Q3": 3, "NONE": 99}
    policy_max = {"strict_q0": 0, "allow_q1": 1, "allow_q2": 2, "semantic_q3": 3}[policy]
    passed = stratum_rank[eq_stratum] <= policy_max
    verdict = "WHITE" if passed else "BLACK"
    reason_code = (
        f"WHITE_REPRODUCIBLE_AT_{eq_stratum}" if passed else "BLACK_REPRODUCIBILITY_DIVERGENCE"
    )
    witness = {
        "equivalent_at_stratum": eq_stratum,
        "divergence_stratum": div_stratum,
        "cause_class": cause_class,
        "member_path": member_path,
        "section_name": section_name,
        "first_divergent_offset": first_off,
        "bisection_steps": steps,
        "left_member_sha256": left_m_sha,
        "right_member_sha256": right_m_sha,
    }
    return finalize_receipt(
        {
            "schema_version": RECEIPT_SCHEMA_VERSION,
            "input_sha256": inp_sha,
            "policy": policy,
            "verdict": verdict,
            "reason_code": reason_code,
            "raw_sha256_left": raw_sha256_left,
            "raw_sha256_right": raw_sha256_right,
            "merkle_roots": {
                "Q1": {"left": t1_l.digest, "right": t1_r.digest},
                "Q2": {"left": t2_l.digest, "right": t2_r.digest},
                "Q3": {"left": t3_l.digest, "right": t3_r.digest},
            },
            "equivalent_at_stratum": eq_stratum,
            "divergence_stratum": div_stratum,
            "cause_class": cause_class,
            "member_path": member_path,
            "section_name": section_name,
            "first_divergent_offset": first_off,
            "bisection_steps": steps,
            "left_member_sha256": left_m_sha,
            "right_member_sha256": right_m_sha,
            "member_count_left": len(left_members),
            "member_count_right": len(right_members),
            "witness": witness,
        }
    )


# ---------------------------------------------------------------------------
# Input Loading, Security Guards, & Python Fallback Kernel
# ---------------------------------------------------------------------------


def _assert_regular_file_py(path: Path) -> None:
    try:
        st = os.stat(path)
    except OSError:
        return
    if not stat.S_ISREG(st.st_mode):
        raise ValueError("REJECTED_NON_REGULAR_FILE")


def _extract_placeholders_by_rel(conda_meta: dict[str, Any]) -> dict[str, tuple[str, ...]]:
    by_rel: dict[str, list[str]] = {}
    paths_doc = conda_meta.get("paths")
    if isinstance(paths_doc, dict):
        for entry in paths_doc.get("paths", []):
            if not isinstance(entry, dict):
                continue
            rel = _strip_dot_slash(str(entry.get("_path", "") or ""))
            ph = str(entry.get("prefix_placeholder", "") or "")
            if rel and ph:
                by_rel.setdefault(rel, []).append(ph)
    has_prefix = str(conda_meta.get("has_prefix", "") or "")
    if has_prefix:
        for rel, ph in _parse_has_prefix_lines(has_prefix):
            if rel and ph:
                by_rel.setdefault(rel, []).append(ph)
    return {k: tuple(sorted(set(v))) for k, v in by_rel.items()}


def _read_regular_bounded_py(path: Path, max_archive_bytes: int) -> bytes:
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
    fd = os.open(path, flags)
    try:
        fst = os.fstat(fd)
        if not stat.S_ISREG(fst.st_mode):
            raise ValueError("REJECTED_NON_REGULAR_FILE")
        with os.fdopen(fd, "rb") as fh:
            fd = -1
            return fh.read(max_archive_bytes + 1)
    finally:
        if fd >= 0:
            os.close(fd)


def _load_conda_info_raw_members_py(
    raw_archive: bytes,
    *,
    max_archive_bytes: int,
    max_expansion_ratio: int,
) -> list[_RawMember]:
    if raw_archive.startswith((b"PK\x03\x04", b"PK\x05\x06")):
        out: list[_RawMember] = []
        with zipfile.ZipFile(io.BytesIO(raw_archive), "r") as zf:
            for info in zf.infolist():
                if info.is_dir():
                    continue
                attr_hi = info.external_attr >> 16
                if (attr_hi & 0o170000) == 0o120000:
                    continue
                if info.filename.startswith("info-") and ".tar" in info.filename:
                    blob = zf.read(info)
                    out.extend(
                        _load_tar_raw_members(
                            blob,
                            compressed_ref=len(blob),
                            max_archive_bytes=max_archive_bytes,
                            max_expansion_ratio=max_expansion_ratio,
                        )
                    )
        return out
    all_m = _load_tar_raw_members(
        raw_archive,
        max_archive_bytes=max_archive_bytes,
        max_expansion_ratio=max_expansion_ratio,
    )
    return [m for m in all_m if _strip_dot_slash(m.path).startswith("info/")]


def _compute_dict_raw_sha256(members: list[_BuildMember]) -> str:
    rows = [
        {
            "data_sha256": sha256_bytes(m.data),
            "gid": m.gid,
            "kind": m.kind,
            "link_target": m.link_target,
            "mode": m.mode & 0o7777,
            "mtime": m.mtime,
            "path": m.path,
            "uid": m.uid,
        }
        for m in members
    ]
    return sha256_text(canonical_json(rows))


def _load_side_from_source(
    source: bytes | Path | str | dict[str, Any],
    *,
    max_archive_bytes: int,
    max_expansion_ratio: int,
) -> tuple[str, list[_BuildMember]]:
    if isinstance(source, dict):
        if "arena_path" in source:
            raise ValueError("REJECTED_EXTERNAL_ARENA_PATH")
        if source.get("archive_path"):
            return _load_side_from_source(
                Path(str(source["archive_path"])),
                max_archive_bytes=max_archive_bytes,
                max_expansion_ratio=max_expansion_ratio,
            )
        raw_list = source.get("members", [])
        if not isinstance(raw_list, list):
            raise ValueError("members must be a list")
        if len(raw_list) > MAX_ARCHIVE_MEMBERS:
            raise _DecompressionBombError("archive_expansion_limit_exceeded")
        members: list[_BuildMember] = []
        for item in raw_list:
            if not isinstance(item, dict):
                continue
            path = _strip_dot_slash(str(item.get("path", "")))
            kind = str(item.get("kind", "") or "file")
            data = bytes.fromhex(str(item.get("data_hex", "")))
            phs = tuple(str(p) for p in item.get("placeholders", []) if isinstance(p, str) and p)
            members.append(
                _BuildMember(
                    path=path,
                    kind=kind,
                    link_target=str(item.get("link_target", "")),
                    mode=int(item.get("mode", 0o644)),
                    uid=int(item.get("uid", 0)),
                    gid=int(item.get("gid", 0)),
                    mtime=int(item.get("mtime", 0)),
                    data=data,
                    placeholders=phs,
                )
            )
        raw_sha = str(source.get("raw_sha256", "") or "") or _compute_dict_raw_sha256(members)
        return raw_sha, members

    src: bytes | Path = Path(source) if isinstance(source, str) else source
    if isinstance(src, Path):
        _assert_regular_file_py(src)
    bundle = _load_archive_bundle(
        src,
        max_archive_bytes=max_archive_bytes,
        max_expansion_ratio=max_expansion_ratio,
    )
    ph_map = _extract_placeholders_by_rel(bundle.conda_meta) if bundle.is_conda else {}
    all_phs = tuple(sorted({p for vals in ph_map.values() for p in vals if p}))
    raw_all = list(bundle.members)
    if bundle.is_conda:
        raw_arc = (
            src if isinstance(src, bytes) else _read_regular_bounded_py(src, max_archive_bytes)
        )
        raw_all.extend(
            _load_conda_info_raw_members_py(
                raw_arc,
                max_archive_bytes=max_archive_bytes,
                max_expansion_ratio=max_expansion_ratio,
            )
        )
    members = []
    for m in raw_all:
        norm = _strip_dot_slash(m.path)
        phs = all_phs if norm in ("info/paths.json", "info/has_prefix") else ph_map.get(norm, ())
        members.append(
            _BuildMember(
                path=norm,
                kind=m.kind,
                link_target=m.link_target,
                mode=m.mode,
                uid=m.uid,
                gid=m.gid,
                mtime=m.mtime,
                data=m.data,
                placeholders=phs,
            )
        )
    return bundle.artifact_sha256, members


def _decode_ir_side_members(
    raw_list: list[Any],
    arena_buf: bytes | None,
) -> list[_BuildMember]:
    if len(raw_list) > MAX_ARCHIVE_MEMBERS:
        raise _DecompressionBombError("archive_expansion_limit_exceeded")
    out: list[_BuildMember] = []
    for item in raw_list:
        if not isinstance(item, dict):
            continue
        if "data_len" in item:
            data = _slice_arena_py(
                arena_buf, int(item.get("data_off", 0)), int(item.get("data_len", 0))
            )
        else:
            data = bytes.fromhex(str(item.get("data_hex", "")))
        phs = tuple(str(p) for p in item.get("placeholders", []) if isinstance(p, str) and p)
        out.append(
            _BuildMember(
                path=_strip_dot_slash(str(item.get("path", ""))),
                kind=str(item.get("kind", "") or "file"),
                link_target=str(item.get("link_target", "")),
                mode=int(item.get("mode", 0o644)),
                uid=int(item.get("uid", 0)),
                gid=int(item.get("gid", 0)),
                mtime=int(item.get("mtime", 0)),
                data=data,
                placeholders=phs,
            )
        )
    return out


def _python_bisect_builds(ir: dict[str, Any]) -> dict[str, Any]:
    policy = str(ir.get("policy", "allow_q1") or "allow_q1")
    if policy not in SUPPORTED_POLICIES:
        raise ValueError(f"unsupported policy: {policy}")
    build_prefixes = [str(p) for p in ir.get("build_prefixes", []) if isinstance(p, str) and p]
    ignore_code_signatures = bool(ir.get("ignore_code_signatures", False))
    max_archive_bytes = int(ir.get("max_archive_bytes", MAX_ARCHIVE_BYTES))
    max_expansion_ratio = int(ir.get("max_expansion_ratio", MAX_EXPANSION_RATIO))

    left_arc = str(ir.get("left_archive_path", "") or "")
    right_arc = str(ir.get("right_archive_path", "") or "")

    raw_sha_l = str(ir.get("raw_sha256_left", "") or "")
    raw_sha_r = str(ir.get("raw_sha256_right", "") or "")

    if left_arc or right_arc:
        if left_arc:
            _assert_regular_file_py(Path(left_arc))
        if right_arc:
            _assert_regular_file_py(Path(right_arc))
        loaded: list[tuple[str, list[_BuildMember]]] = []
        for side_name, arc_path in (("left", left_arc), ("right", right_arc)):
            try:
                sha_s, mems = _load_side_from_source(
                    Path(arc_path),
                    max_archive_bytes=max_archive_bytes,
                    max_expansion_ratio=max_expansion_ratio,
                )
                loaded.append((sha_s, mems))
            except _DecompressionBombError as exc:
                cur_l = loaded[0][0] if loaded else ""
                return _make_bisect_error_resp(
                    policy=policy,
                    build_prefixes=build_prefixes,
                    ignore_code_signatures=ignore_code_signatures,
                    raw_sha256_left=cur_l,
                    raw_sha256_right="",
                    reason_code="BLACK_DECOMPRESSION_BOMB",
                    witness={
                        "side": side_name,
                        "detail": str(exc),
                        "hint": _format_bomb_hint_py(max_archive_bytes),
                        "max_archive_bytes": max_archive_bytes,
                    },
                )
            except _ArchiveEscapeError as exc:
                cur_l = loaded[0][0] if loaded else ""
                return _make_bisect_error_resp(
                    policy=policy,
                    build_prefixes=build_prefixes,
                    ignore_code_signatures=ignore_code_signatures,
                    raw_sha256_left=cur_l,
                    raw_sha256_right="",
                    reason_code="BLACK_ARCHIVE_LINK_OR_PATH_ESCAPE",
                    witness={
                        "side": side_name,
                        "member": exc.member,
                        "link_target": exc.link_target,
                    },
                )
            except (
                tarfile.TarError,
                zipfile.BadZipFile,
                lzma.LZMAError,
                zlib.error,
                EOFError,
                OSError,
            ):
                cur_l = loaded[0][0] if loaded else ""
                return _make_bisect_error_resp(
                    policy=policy,
                    build_prefixes=build_prefixes,
                    ignore_code_signatures=ignore_code_signatures,
                    raw_sha256_left=cur_l,
                    raw_sha256_right="",
                    reason_code="BLACK_MALFORMED_ARCHIVE",
                    witness={"side": side_name, "detail": "malformed_archive"},
                )
        raw_sha_l, left_members = loaded[0]
        raw_sha_r, right_members = loaded[1]
    else:
        arena_path = str(ir.get("arena_path", "") or "")
        arena_buf = (
            _load_validated_arena_py(arena_path, max_archive_bytes * 2) if arena_path else None
        )
        left_members = _decode_ir_side_members(list(ir.get("left_members", [])), arena_buf)
        right_members = _decode_ir_side_members(list(ir.get("right_members", [])), arena_buf)
        if not raw_sha_l:
            raw_sha_l = _compute_dict_raw_sha256(left_members)
        if not raw_sha_r:
            raw_sha_r = _compute_dict_raw_sha256(right_members)

    return _evaluate_bisect_core(
        policy=policy,
        build_prefixes=build_prefixes,
        ignore_code_signatures=ignore_code_signatures,
        raw_sha256_left=raw_sha_l,
        raw_sha256_right=raw_sha_r,
        left_members=left_members,
        right_members=right_members,
    )


def _reject_external_arena_keys(obj: Any) -> None:
    if isinstance(obj, dict):
        for bad in ("arena_path", "left_arena_path", "right_arena_path"):
            if bad in obj:
                raise ValueError("REJECTED_EXTERNAL_ARENA_PATH")


def _peek_magic(path: Path) -> bytes:
    st = os.stat(path)
    if not stat.S_ISREG(st.st_mode):
        raise ValueError("REJECTED_NON_REGULAR_FILE")
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
    fd = os.open(path, flags)
    try:
        fst = os.fstat(fd)
        if not stat.S_ISREG(fst.st_mode):
            raise ValueError("REJECTED_NON_REGULAR_FILE")
        with os.fdopen(fd, "rb") as fh:
            fd = -1
            return fh.read(6)
    finally:
        if fd >= 0:
            os.close(fd)


def _try_direct_rust_bisect(
    left_path: Path,
    right_path: Path,
    *,
    policy: str,
    build_prefixes: list[str],
    ignore_code_signatures: bool,
    max_archive_bytes: int,
    max_expansion_ratio: int,
) -> dict[str, Any] | None:
    if find_worker_binary() is None:
        return None
    m_l = _peek_magic(left_path)
    m_r = _peek_magic(right_path)
    if m_l.startswith((b"BZh", b"\xfd7zXZ\x00")) or m_r.startswith((b"BZh", b"\xfd7zXZ\x00")):
        return None
    req: dict[str, Any] = {
        "cmd": "bisect_builds",
        "left_archive_path": str(left_path.resolve()),
        "right_archive_path": str(right_path.resolve()),
        "policy": policy,
        "build_prefixes": build_prefixes,
        "ignore_code_signatures": ignore_code_signatures,
        "max_archive_bytes": max_archive_bytes,
        "max_expansion_ratio": max_expansion_ratio,
    }
    try:
        return call_rust_worker(req, timeout=60.0)
    except ValueError as exc:
        if "UNSUPPORTED_ARCHIVE_COMPRESSION" in str(exc) or "unknown cmd" in str(exc):
            return None
        raise


def _to_raw_member(m: _BuildMember) -> _RawMember:
    return _RawMember(
        path=m.path,
        kind=m.kind,
        link_target=m.link_target,
        mode=m.mode,
        uid=m.uid,
        gid=m.gid,
        mtime=m.mtime,
        data=m.data,
        extra_scan=b"",
    )


def _bisect_via_arena_or_hex(
    *,
    policy: str,
    build_prefixes: list[str],
    ignore_code_signatures: bool,
    raw_sha_l: str,
    raw_sha_r: str,
    left_members: list[_BuildMember],
    right_members: list[_BuildMember],
    max_archive_bytes: int,
    use_rust: bool,
) -> dict[str, Any]:
    if not use_rust or find_worker_binary() is None:
        return _evaluate_bisect_core(
            policy=policy,
            build_prefixes=build_prefixes,
            ignore_code_signatures=ignore_code_signatures,
            raw_sha256_left=raw_sha_l,
            raw_sha256_right=raw_sha_r,
            left_members=left_members,
            right_members=right_members,
        )

    combined = [_to_raw_member(m) for m in left_members] + [
        _to_raw_member(m) for m in right_members
    ]
    arena_path, compact, written = _write_binary_arena(combined)
    try:
        n_l = len(left_members)
        left_desc: list[dict[str, Any]] = []
        for desc, m in zip(compact[:n_l], left_members, strict=True):
            d = dict(desc)
            d["placeholders"] = list(m.placeholders)
            left_desc.append(d)
        right_desc: list[dict[str, Any]] = []
        for desc, m in zip(compact[n_l:], right_members, strict=True):
            d = dict(desc)
            d["placeholders"] = list(m.placeholders)
            right_desc.append(d)
        arena_cap = min(MAX_TRUSTED_ARCHIVE_BYTES, max(max_archive_bytes, written))
        ir: dict[str, Any] = {
            "cmd": "bisect_builds",
            "arena_path": arena_path,
            "max_archive_bytes": arena_cap,
            "policy": policy,
            "build_prefixes": build_prefixes,
            "ignore_code_signatures": ignore_code_signatures,
            "raw_sha256_left": raw_sha_l,
            "raw_sha256_right": raw_sha_r,
            "left_members": left_desc,
            "right_members": right_desc,
        }
        wire_size = len(canonical_json(ir).encode("utf-8"))
        effective_rust = use_rust and (wire_size <= MAX_STDIN_BYTES)
        wire_cap = max(MAX_STDIN_BYTES, wire_size + 4096)
        try:
            return invoke_kernel(
                ir,
                _python_bisect_builds,
                use_rust=effective_rust,
                max_wire_bytes=wire_cap,
            )
        except ValueError as exc:
            if "unknown cmd" in str(exc):
                return _python_bisect_builds(ir)
            raise
    finally:
        with contextlib.suppress(OSError):
            os.unlink(arena_path)


@invariant_contract(
    "archive_bytes <= 1073741824 and quotient_idempotent and bisection_steps <= ceil(log2(N)) + 1",
    max_bytes=MAX_TRUSTED_ARCHIVE_BYTES,
)
@rule_contract(
    "WHITE iff equivalent_at_stratum <= policy_threshold else BLACK(merkle_bisect_witness)",
    max_bytes=MAX_TRUSTED_ARCHIVE_BYTES,
)
def bisect_builds(
    left: bytes | Path | dict[str, Any],
    right: bytes | Path | dict[str, Any] | None = None,
    *,
    policy: str = "allow_q1",
    build_prefixes: list[str] | None = None,
    ignore_code_signatures: bool = False,
    max_archive_bytes: int = MAX_ARCHIVE_BYTES,
    max_expansion_ratio: int = MAX_EXPANSION_RATIO,
    use_rust: bool = True,
) -> dict[str, Any]:
    """Bisect two builds across Q0..Q3 quotient strata using balanced SHA-256 Merkle trees."""
    _reject_external_arena_keys(left)
    _reject_external_arena_keys(right)

    left_src: bytes | Path | str | dict[str, Any]
    right_src: bytes | Path | str | dict[str, Any]

    if isinstance(left, dict) and right is None and ("left" in left or "right" in left):
        if "left" not in left or "right" not in left:
            raise ValueError("manifest dict requires both 'left' and 'right'")
        _reject_external_arena_keys(left["left"])
        _reject_external_arena_keys(left["right"])
        left_src = left["left"]
        right_src = left["right"]
        policy = str(left.get("policy", policy) or policy)
        if build_prefixes is None and isinstance(left.get("build_prefixes"), list):
            build_prefixes = [str(p) for p in left["build_prefixes"]]
        if not ignore_code_signatures:
            ignore_code_signatures = bool(left.get("ignore_code_signatures", False))
        if "max_archive_bytes" in left and max_archive_bytes == MAX_ARCHIVE_BYTES:
            max_archive_bytes = int(left["max_archive_bytes"])
        if "max_expansion_ratio" in left and max_expansion_ratio == MAX_EXPANSION_RATIO:
            max_expansion_ratio = int(left["max_expansion_ratio"])
    else:
        if right is None:
            raise ValueError("bisect_builds requires both left and right builds")
        left_src = left
        right_src = right

    if policy not in SUPPORTED_POLICIES:
        raise ValueError(f"unsupported policy: {policy}")
    if max_archive_bytes < 1 or max_archive_bytes > MAX_TRUSTED_ARCHIVE_BYTES:
        raise ValueError(
            f"max_archive_bytes must be in [1, {MAX_TRUSTED_ARCHIVE_BYTES}], "
            f"got {max_archive_bytes}"
        )
    if max_expansion_ratio < 1:
        raise ValueError(f"max_expansion_ratio must be >= 1, got {max_expansion_ratio}")

    prefixes = [str(p) for p in (build_prefixes or []) if p]

    left_path_opt: Path | None = None
    right_path_opt: Path | None = None
    if isinstance(left_src, Path):
        left_path_opt = left_src
    elif isinstance(left_src, str):
        left_path_opt = Path(left_src)
    elif isinstance(left_src, dict) and left_src.get("archive_path"):
        left_path_opt = Path(str(left_src["archive_path"]))

    if isinstance(right_src, Path):
        right_path_opt = right_src
    elif isinstance(right_src, str):
        right_path_opt = Path(right_src)
    elif isinstance(right_src, dict) and right_src.get("archive_path"):
        right_path_opt = Path(str(right_src["archive_path"]))

    if left_path_opt is not None:
        _assert_regular_file_py(left_path_opt)
    if right_path_opt is not None:
        _assert_regular_file_py(right_path_opt)

    if use_rust and left_path_opt is not None and right_path_opt is not None:
        direct = _try_direct_rust_bisect(
            left_path_opt,
            right_path_opt,
            policy=policy,
            build_prefixes=prefixes,
            ignore_code_signatures=ignore_code_signatures,
            max_archive_bytes=max_archive_bytes,
            max_expansion_ratio=max_expansion_ratio,
        )
        if direct is not None:
            return direct

    if (
        use_rust
        and isinstance(left_src, bytes)
        and isinstance(right_src, bytes)
        and len(left_src) <= max_archive_bytes
        and len(right_src) <= max_archive_bytes
        and not left_src.startswith((b"BZh", b"\xfd7zXZ\x00"))
        and not right_src.startswith((b"BZh", b"\xfd7zXZ\x00"))
        and find_worker_binary() is not None
    ):
        fd_l, tmp_l = tempfile.mkstemp(prefix="probatio_qarc_", suffix=".bin")
        fd_r, tmp_r = tempfile.mkstemp(prefix="probatio_qarc_", suffix=".bin")
        try:
            os.chmod(tmp_l, 0o600)
            os.chmod(tmp_r, 0o600)
            with os.fdopen(fd_l, "wb") as fl:
                fl.write(left_src)
            with os.fdopen(fd_r, "wb") as fr:
                fr.write(right_src)
            direct = _try_direct_rust_bisect(
                Path(tmp_l),
                Path(tmp_r),
                policy=policy,
                build_prefixes=prefixes,
                ignore_code_signatures=ignore_code_signatures,
                max_archive_bytes=max_archive_bytes,
                max_expansion_ratio=max_expansion_ratio,
            )
            if direct is not None:
                return direct
        finally:
            with contextlib.suppress(OSError):
                os.unlink(tmp_l)
            with contextlib.suppress(OSError):
                os.unlink(tmp_r)

    loaded_sides: list[tuple[str, list[_BuildMember]]] = []
    for side_name, src in (("left", left_src), ("right", right_src)):
        try:
            sha_s, mems = _load_side_from_source(
                src,
                max_archive_bytes=max_archive_bytes,
                max_expansion_ratio=max_expansion_ratio,
            )
            loaded_sides.append((sha_s, mems))
        except _DecompressionBombError as exc:
            cur_l = loaded_sides[0][0] if loaded_sides else ""
            return _make_bisect_error_resp(
                policy=policy,
                build_prefixes=prefixes,
                ignore_code_signatures=ignore_code_signatures,
                raw_sha256_left=cur_l,
                raw_sha256_right="",
                reason_code="BLACK_DECOMPRESSION_BOMB",
                witness={
                    "side": side_name,
                    "detail": str(exc),
                    "hint": _format_bomb_hint_py(max_archive_bytes),
                    "max_archive_bytes": max_archive_bytes,
                },
            )
        except _ArchiveEscapeError as exc:
            cur_l = loaded_sides[0][0] if loaded_sides else ""
            return _make_bisect_error_resp(
                policy=policy,
                build_prefixes=prefixes,
                ignore_code_signatures=ignore_code_signatures,
                raw_sha256_left=cur_l,
                raw_sha256_right="",
                reason_code="BLACK_ARCHIVE_LINK_OR_PATH_ESCAPE",
                witness={
                    "side": side_name,
                    "member": exc.member,
                    "link_target": exc.link_target,
                },
            )
        except (
            tarfile.TarError,
            zipfile.BadZipFile,
            lzma.LZMAError,
            zlib.error,
            EOFError,
            OSError,
        ):
            cur_l = loaded_sides[0][0] if loaded_sides else ""
            return _make_bisect_error_resp(
                policy=policy,
                build_prefixes=prefixes,
                ignore_code_signatures=ignore_code_signatures,
                raw_sha256_left=cur_l,
                raw_sha256_right="",
                reason_code="BLACK_MALFORMED_ARCHIVE",
                witness={"side": side_name, "detail": "malformed_archive"},
            )

    raw_sha_l, left_members = loaded_sides[0]
    raw_sha_r, right_members = loaded_sides[1]
    return _bisect_via_arena_or_hex(
        policy=policy,
        build_prefixes=prefixes,
        ignore_code_signatures=ignore_code_signatures,
        raw_sha_l=raw_sha_l,
        raw_sha_r=raw_sha_r,
        left_members=left_members,
        right_members=right_members,
        max_archive_bytes=max_archive_bytes,
        use_rust=use_rust,
    )


register_python_fallback("bisect_builds", _python_bisect_builds)
