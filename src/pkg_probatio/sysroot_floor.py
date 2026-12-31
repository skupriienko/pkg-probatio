"""Binary sysroot floor prover (glibc, macOS SDK, CUDA SM, CXXABI, PT_GNU_STACK, arch)."""

from __future__ import annotations

import contextlib
import json
import lzma
import os
import re
import stat
import struct
import tarfile
import tempfile
import zipfile
import zlib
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
    _is_escaping_link,
    _is_unsafe_member_path,
    _load_archive_bundle,
    _open_regular_file_bytes,
    _parse_ir_members_py,
    _RawMember,
    _read_source_bytes_bounded,
    _write_binary_arena,
)
from pkg_probatio.rust_bridge import (
    call_rust_worker,
    find_worker_binary,
    invoke_kernel,
    register_python_fallback,
)

MAX_SYSROOT_MEMBERS = 4096
_MAX_HEADERS = 4096

_SUBDIR_EXPECTED_ARCH: dict[str, tuple[str, int, str]] = {
    "linux-64": ("ELF", 0x3E, "x86_64"),
    "linux-aarch64": ("ELF", 0xB7, "aarch64"),
    "linux-ppc64le": ("ELF", 0x15, "ppc64le"),
    "osx-64": ("MACHO", 0x01000007, "x86_64"),
    "osx-arm64": ("MACHO", 0x0100000C, "arm64"),
    "win-64": ("PE", 0x8664, "amd64"),
    "win-arm64": ("PE", 0xAA64, "arm64"),
}

_MACHO_MAGIC_LAYOUTS: dict[int, tuple[int, bool, bool]] = {
    0xFEEDFACE: (28, False, False),
    0xCEFAEDFE: (28, True, False),
    0xFEEDFACF: (32, False, True),
    0xCFFAEDFE: (32, True, True),
}

_GCC_TO_CXXABI: tuple[tuple[int, str, str], ...] = (
    (14, "3.4.33", "1.3.15"),
    (13, "3.4.32", "1.3.15"),
    (12, "3.4.30", "1.3.13"),
    (11, "3.4.29", "1.3.13"),
    (10, "3.4.28", "1.3.12"),
    (9, "3.4.28", "1.3.12"),
    (8, "3.4.25", "1.3.11"),
    (7, "3.4.24", "1.3.11"),
    (6, "3.4.22", "1.3.10"),
    (5, "3.4.21", "1.3.9"),
    (4, "3.4.20", "1.3.8"),
)

_GLIBC_RE = re.compile(rb"GLIBC_(\d+\.\d+(?:\.\d+)?)")
_GLIBCXX_RE = re.compile(rb"GLIBCXX_(\d+\.\d+\.\d+)")
_CXXABI_RE = re.compile(rb"CXXABI_(\d+\.\d+(?:\.\d+)?)")
_PTX_SM_RE = re.compile(rb"\.target\s+(?:sm|compute)_(\d+)a?\b")
_FATBIN_MAGIC_LE = b"\x50\xed\x55\xba"


def _parse_ver_tuple(raw: str) -> tuple[int, int, int] | None:
    s = raw.strip()
    if not s:
        return None
    parts = s.split(".")
    if not (1 <= len(parts) <= 3):
        return None
    nums: list[int] = []
    for p in parts:
        if not p.isdigit():
            return None
        nums.append(int(p))
    while len(nums) < 3:
        nums.append(0)
    return (nums[0], nums[1], nums[2])


def _format_ver_u32(val: int) -> str:
    major = (val >> 16) & 0xFFFF
    minor = (val >> 8) & 0xFF
    patch = val & 0xFF
    if patch == 0:
        return f"{major}.{minor}"
    return f"{major}.{minor}.{patch}"


def _extract_dep_pkg_name(spec: str) -> str:
    s = spec.strip()
    if "::" in s:
        s = s.rsplit("::", 1)[1]
    tok = s.split(None, 1)[0] if s else ""
    for sep in ("<", ">", "=", "!", "~"):
        if sep in tok:
            tok = tok.split(sep, 1)[0]
    return tok.strip().lower()


def _extract_dep_lower_bound(spec: str) -> str:
    parts = spec.strip().split(None, 1)
    if len(parts) < 2:
        return ""
    ver_expr = parts[1].split()[0]
    for clause in ver_expr.split(","):
        c = clause.strip()
        if c.startswith((">=", "==")):
            cand = c[2:].strip().rstrip(".*")
            if _parse_ver_tuple(cand) is not None:
                return cand
        elif c and c[0].isdigit():
            cand = c.rstrip(".*")
            if _parse_ver_tuple(cand) is not None:
                return cand
    return ""


def _map_gcc_ver_to_cxxabi(ver_str: str) -> tuple[str, str]:
    vt = _parse_ver_tuple(ver_str)
    if vt is None:
        return "", ""
    if vt[0] == 3 and vt[1] == 4:
        return f"GLIBCXX_{ver_str}", ""
    for gcc_major, glibcxx, cxxabi in _GCC_TO_CXXABI:
        if vt[0] >= gcc_major:
            return f"GLIBCXX_{glibcxx},CXXABI_{cxxabi}", ""
    return "GLIBCXX_3.4.20,CXXABI_1.3.8", ""


def _parse_declared_cxxabi(
    raw: str,
) -> tuple[tuple[int, int, int] | None, tuple[int, int, int] | None]:
    max_glibcxx: tuple[int, int, int] | None = None
    max_cxxabi: tuple[int, int, int] | None = None
    for part in raw.split(","):
        tok = part.strip()
        if not tok:
            continue
        upper = tok.upper()
        if upper.startswith("GLIBCXX_"):
            vt = _parse_ver_tuple(tok[8:])
            if vt is not None:
                max_glibcxx = vt
        elif upper.startswith("CXXABI_"):
            vt = _parse_ver_tuple(tok[7:])
            if vt is not None:
                max_cxxabi = vt
        else:
            vt = _parse_ver_tuple(tok)
            if vt is not None:
                if vt[0] == 3:
                    max_glibcxx = vt
                elif vt[0] == 1:
                    max_cxxabi = vt
    return max_glibcxx, max_cxxabi


def _cuda_min_for_sm(sm: int) -> tuple[int, int, int]:
    if sm >= 100:
        return (12, 8, 0)
    if sm >= 89:
        return (11, 8, 0)
    if sm >= 87:
        return (11, 4, 0)
    if sm >= 86:
        return (11, 1, 0)
    if sm >= 80:
        return (11, 0, 0)
    if sm >= 75:
        return (10, 0, 0)
    if sm >= 70:
        return (9, 0, 0)
    if sm >= 60:
        return (8, 0, 0)
    if sm >= 50:
        return (7, 0, 0)
    return (6, 5, 0)


def _normalize_cuda_arch(raw: str) -> int | None:
    s = raw.strip().lower()
    if s.startswith("sm_"):
        s = s[3:]
    elif s.startswith("compute_"):
        s = s[8:]
    s = s.rstrip("a")
    return int(s) if s.isdigit() else None


def _extract_index_json_from_members(members: list[_RawMember]) -> tuple[str, list[str]]:
    for m in members:
        if m.kind != "file":
            continue
        norm = m.path.lstrip("./")
        if norm == "info/index.json" and m.data:
            try:
                doc = json.loads(m.data.decode("utf-8", errors="replace"))
            except ValueError:
                return "", []
            if isinstance(doc, dict):
                subdir = str(doc.get("subdir", "") or "")
                if not subdir and doc.get("noarch"):
                    subdir = "noarch"
                raw_deps = doc.get("depends", [])
                deps = (
                    [str(d) for d in raw_deps if isinstance(d, str)]
                    if isinstance(raw_deps, list)
                    else []
                )
                return subdir, deps
    return "", []


def _resolve_sysroot_policy(
    *,
    declared_glibc: str,
    declared_osx: str,
    declared_cuda: str,
    declared_cxxabi: str,
    target_subdir: str,
    conda_subdir: str,
    conda_depends: list[str],
) -> tuple[str, str, str, str, str]:
    eff_subdir = target_subdir.strip().lower() or conda_subdir.strip().lower()
    eff_glibc = declared_glibc.strip()
    eff_osx = declared_osx.strip()
    eff_cuda = declared_cuda.strip()
    eff_cxxabi = declared_cxxabi.strip()

    for dep in conda_depends:
        pkg = _extract_dep_pkg_name(dep)
        if pkg == "__glibc" and not eff_glibc:
            eff_glibc = _extract_dep_lower_bound(dep)
        elif pkg == "__osx" and not eff_osx:
            eff_osx = _extract_dep_lower_bound(dep)
        elif pkg == "__cuda" and not eff_cuda:
            eff_cuda = _extract_dep_lower_bound(dep)
        elif pkg in ("libstdcxx-ng", "libstdcxx") and not eff_cxxabi:
            lb = _extract_dep_lower_bound(dep)
            if lb:
                mapped, _ = _map_gcc_ver_to_cxxabi(lb)
                if mapped:
                    eff_cxxabi = mapped

    return eff_subdir, eff_glibc, eff_osx, eff_cuda, eff_cxxabi


# ---------------------------------------------------------------------------
# Bounded Binary Parsers (ELF, Mach-O, PE, CUDA Fatbin/PTX)
# ---------------------------------------------------------------------------


def _read_u16(data: bytes, off: int, le: bool) -> int | None:
    if off < 0 or off + 2 > len(data):
        return None
    return int(struct.unpack_from("<H" if le else ">H", data, off)[0])


def _read_u32(data: bytes, off: int, le: bool) -> int | None:
    if off < 0 or off + 4 > len(data):
        return None
    return int(struct.unpack_from("<I" if le else ">I", data, off)[0])


def _read_u64(data: bytes, off: int, le: bool) -> int | None:
    if off < 0 or off + 8 > len(data):
        return None
    return int(struct.unpack_from("<Q" if le else ">Q", data, off)[0])


def _read_cstr(data: bytes, off: int, limit: int = 256) -> str:
    if off < 0 or off >= len(data):
        return ""
    end = data.find(b"\x00", off, min(len(data), off + limit))
    if end < 0:
        end = min(len(data), off + limit)
    return data[off:end].decode("ascii", errors="ignore")


def _parse_elf_info(data: bytes) -> dict[str, Any] | None:
    if len(data) < 20 or data[:4] != b"\x7fELF":
        return None
    ei_class = data[4]
    ei_data = data[5]
    if ei_class not in (1, 2) or ei_data not in (1, 2):
        return None
    le = ei_data == 1
    is_64 = ei_class == 2
    e_machine = _read_u16(data, 18, le)
    if e_machine is None:
        return None

    if is_64:
        e_phoff = _read_u64(data, 32, le) or 0
        e_shoff = _read_u64(data, 40, le) or 0
        e_flags = _read_u32(data, 48, le) or 0
        e_phentsize = _read_u16(data, 54, le) or 0
        e_phnum = _read_u16(data, 56, le) or 0
        e_shentsize = _read_u16(data, 58, le) or 0
        e_shnum = _read_u16(data, 60, le) or 0
    else:
        e_phoff = _read_u32(data, 28, le) or 0
        e_shoff = _read_u32(data, 32, le) or 0
        e_flags = _read_u32(data, 36, le) or 0
        e_phentsize = _read_u16(data, 42, le) or 0
        e_phnum = _read_u16(data, 44, le) or 0
        e_shentsize = _read_u16(data, 46, le) or 0
        e_shnum = _read_u16(data, 48, le) or 0

    exec_stack_flags: int | None = None
    min_ph_size = 56 if is_64 else 32
    if e_phoff > 0 and e_phentsize >= min_ph_size:
        for idx in range(min(e_phnum, _MAX_HEADERS)):
            off = e_phoff + idx * e_phentsize
            if off + e_phentsize > len(data):
                break
            p_type = _read_u32(data, off, le)
            if p_type == 0x6474E551:
                p_flags = _read_u32(data, off + (4 if is_64 else 24), le)
                if p_flags is not None and (p_flags & 1) != 0:
                    exec_stack_flags = p_flags
                    break

    verneed_strings: list[str] = []
    min_sh_size = 64 if is_64 else 40
    if e_shoff > 0 and e_shentsize >= min_sh_size and e_shnum > 0:
        sh_limit = min(e_shnum, _MAX_HEADERS)
        sections: list[tuple[int, int, int, int]] = []
        for idx in range(sh_limit):
            off = e_shoff + idx * e_shentsize
            if off + e_shentsize > len(data):
                break
            sh_type = _read_u32(data, off + 4, le) or 0
            if is_64:
                sh_offset = _read_u64(data, off + 24, le) or 0
                sh_size = _read_u64(data, off + 32, le) or 0
                sh_link = _read_u32(data, off + 40, le) or 0
            else:
                sh_offset = _read_u32(data, off + 16, le) or 0
                sh_size = _read_u32(data, off + 20, le) or 0
                sh_link = _read_u32(data, off + 24, le) or 0
            sections.append((sh_type, sh_offset, sh_size, sh_link))

        for sh_type, sh_offset, sh_size, sh_link in sections:
            if sh_type != 0x6FFFFFFE or sh_link >= len(sections):
                continue
            _, str_off, str_size, _ = sections[sh_link]
            if str_off >= len(data) or sh_offset >= len(data):
                continue
            str_end = min(len(data), str_off + str_size)
            ver_end = min(len(data), sh_offset + sh_size)
            cur = sh_offset
            for _ in range(_MAX_HEADERS):
                if cur + 16 > ver_end:
                    break
                vn_cnt = _read_u16(data, cur + 2, le) or 0
                vn_aux = _read_u32(data, cur + 8, le) or 0
                vn_next = _read_u32(data, cur + 12, le) or 0
                aux_cur = cur + vn_aux
                for _ in range(min(vn_cnt, _MAX_HEADERS)):
                    if aux_cur + 16 > ver_end:
                        break
                    vna_name = _read_u32(data, aux_cur + 8, le) or 0
                    vna_next = _read_u32(data, aux_cur + 12, le) or 0
                    if str_off + vna_name < str_end:
                        s = _read_cstr(data, str_off + vna_name)
                        if s:
                            verneed_strings.append(s)
                    if vna_next == 0:
                        break
                    aux_cur += vna_next
                if vn_next == 0:
                    break
                cur += vn_next

    if not verneed_strings and e_shnum == 0:
        for m in _GLIBC_RE.finditer(data):
            verneed_strings.append("GLIBC_" + m.group(1).decode("ascii"))
        for m in _GLIBCXX_RE.finditer(data):
            verneed_strings.append("GLIBCXX_" + m.group(1).decode("ascii"))
        for m in _CXXABI_RE.finditer(data):
            verneed_strings.append("CXXABI_" + m.group(1).decode("ascii"))

    return {
        "e_machine": e_machine,
        "e_flags": e_flags,
        "exec_stack_flags": exec_stack_flags,
        "verneed_strings": verneed_strings,
    }


def _parse_macho_slice(data: bytes, offset: int) -> tuple[int, list[int]] | None:
    if offset + 4 > len(data):
        return None
    magic = struct.unpack_from(">I", data, offset)[0]
    layout = _MACHO_MAGIC_LAYOUTS.get(magic)
    if layout is None:
        return None
    hdr_size, le, _ = layout
    if offset + hdr_size > len(data):
        return None
    cputype = _read_u32(data, offset + 4, le)
    ncmds = _read_u32(data, offset + 16, le)
    if cputype is None or ncmds is None:
        return None
    osx_versions: list[int] = []
    cur = offset + hdr_size
    for _ in range(min(ncmds, _MAX_HEADERS)):
        if cur + 8 > len(data):
            break
        cmd = _read_u32(data, cur, le)
        cmdsize = _read_u32(data, cur + 4, le)
        if cmd is None or cmdsize is None or cmdsize < 8 or cur + cmdsize > len(data):
            break
        if cmd == 0x24 and cmdsize >= 16:
            ver = _read_u32(data, cur + 8, le)
            if ver is not None and ver > 0:
                osx_versions.append(ver)
        elif cmd == 0x32 and cmdsize >= 24:
            platform = _read_u32(data, cur + 8, le)
            minos = _read_u32(data, cur + 12, le)
            if platform == 1 and minos is not None and minos > 0:
                osx_versions.append(minos)
        cur += cmdsize
    return cputype, osx_versions


def _parse_macho_info(data: bytes) -> tuple[list[int], list[int]] | None:
    if len(data) < 8:
        return None
    magic_be = struct.unpack_from(">I", data, 0)[0]
    if magic_be in _MACHO_MAGIC_LAYOUTS:
        res = _parse_macho_slice(data, 0)
        if res is None:
            return None
        return [res[0]], res[1]
    if magic_be in (0xCAFEBABE, 0xCAFEBABF):
        nfat = struct.unpack_from(">I", data, 4)[0]
        if nfat == 0 or nfat > 16:
            return None
        entry_size = 32 if magic_be == 0xCAFEBABF else 20
        if 8 + nfat * entry_size > len(data):
            return None
        cputypes: list[int] = []
        versions: list[int] = []
        for idx in range(nfat):
            eoff = 8 + idx * entry_size
            slice_off = (
                struct.unpack_from(">Q", data, eoff + 8)[0]
                if magic_be == 0xCAFEBABF
                else struct.unpack_from(">I", data, eoff + 8)[0]
            )
            res = _parse_macho_slice(data, slice_off)
            if res is not None:
                cputypes.append(res[0])
                versions.extend(res[1])
        return (cputypes, versions) if cputypes else None
    return None


def _parse_pe_machine(data: bytes) -> int | None:
    if len(data) < 64 or data[:2] != b"MZ":
        return None
    pe_off = _read_u32(data, 0x3C, True)
    if pe_off is None or pe_off + 6 > len(data):
        return None
    if data[pe_off : pe_off + 4] != b"PE\x00\x00":
        return None
    return _read_u16(data, pe_off + 4, True)


def _extract_cuda_sms(path: str, data: bytes) -> list[int]:
    sms: list[int] = []
    low_path = path.lower()
    has_fatbin = _FATBIN_MAGIC_LE in data
    is_ptx = low_path.endswith(".ptx")
    if is_ptx or has_fatbin or b".target sm_" in data or b".target compute_" in data:
        for m in _PTX_SM_RE.finditer(data):
            sms.append(int(m.group(1)))
    if len(data) >= 52 and data[:4] == b"\x7fELF":
        e_machine = _read_u16(data, 18, data[5] == 1)
        if e_machine == 0xBE:
            e_flags = _read_u32(data, 48 if data[4] == 2 else 36, data[5] == 1) or 0
            sm = e_flags & 0xFF
            if sm > 0:
                sms.append(sm)
    return sms


# ---------------------------------------------------------------------------
# Core Prover & Receipt Builder (1:1 Rust Parity)
# ---------------------------------------------------------------------------


def _compute_sysroot_pre_ir_sha(
    artifact_sha256: str,
    declared_glibc: str,
    declared_osx: str,
    declared_cuda: str,
    declared_cxxabi: str,
    target_subdir: str,
    allow_executable_stack: bool,
) -> str:
    return sha256_text(
        canonical_json(
            {
                "allow_executable_stack": allow_executable_stack,
                "artifact_sha256": artifact_sha256,
                "cmd": "prove_sysroot",
                "declared_cuda": declared_cuda,
                "declared_cxxabi": declared_cxxabi,
                "declared_glibc": declared_glibc,
                "declared_osx": declared_osx,
                "target_subdir": target_subdir,
            }
        )
    )


def _compute_sysroot_malformed_sha(artifact_sha256: str) -> str:
    return sha256_text(
        canonical_json(
            {
                "artifact_sha256": artifact_sha256,
                "cmd": "prove_sysroot",
                "error": "malformed_ir",
            }
        )
    )


def _compute_sysroot_input_sha(
    *,
    artifact_sha256: str,
    declared_glibc: str,
    declared_osx: str,
    declared_cuda: str,
    declared_cxxabi: str,
    target_subdir: str,
    allow_executable_stack: bool,
    required_cuda_archs: list[str],
    conda_subdir: str,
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
                "allow_executable_stack": allow_executable_stack,
                "artifact_sha256": artifact_sha256,
                "cmd": "prove_sysroot",
                "conda_depends": conda_depends,
                "conda_subdir": conda_subdir,
                "declared_cuda": declared_cuda,
                "declared_cxxabi": declared_cxxabi,
                "declared_glibc": declared_glibc,
                "declared_osx": declared_osx,
                "members": mem_arr,
                "required_cuda_archs": required_cuda_archs,
                "target_subdir": target_subdir,
            }
        )
    )


def _make_sysroot_resp(
    *,
    artifact_sha256: str,
    input_sha256: str,
    target_subdir: str,
    declared_glibc: str,
    declared_osx: str,
    declared_cuda: str,
    declared_cxxabi: str,
    binaries_checked: int,
    verdict: str,
    reason_code: str,
    witness: dict[str, Any],
) -> dict[str, Any]:
    return finalize_receipt(
        {
            "schema_version": RECEIPT_SCHEMA_VERSION,
            "artifact_sha256": artifact_sha256,
            "input_sha256": input_sha256,
            "target_subdir": target_subdir,
            "declared_glibc": declared_glibc,
            "declared_osx": declared_osx,
            "declared_cuda": declared_cuda,
            "declared_cxxabi": declared_cxxabi,
            "binaries_checked": binaries_checked,
            "verdict": verdict,
            "reason_code": reason_code,
            "witness": witness,
        }
    )


def _prove_sysroot_resolved(
    *,
    artifact_sha256: str,
    declared_glibc: str,
    declared_osx: str,
    declared_cuda: str,
    declared_cxxabi: str,
    target_subdir: str,
    allow_executable_stack: bool,
    required_cuda_archs: list[str],
    conda_subdir: str,
    conda_depends: list[str],
    members: list[_RawMember],
    max_archive_bytes: int,
) -> dict[str, Any]:
    member_data_shas = [
        m.precomputed_data_sha256 if m.precomputed_data_sha256 is not None else sha256_bytes(m.data)
        for m in members
    ]
    input_sha = _compute_sysroot_input_sha(
        artifact_sha256=artifact_sha256,
        declared_glibc=declared_glibc,
        declared_osx=declared_osx,
        declared_cuda=declared_cuda,
        declared_cxxabi=declared_cxxabi,
        target_subdir=target_subdir,
        allow_executable_stack=allow_executable_stack,
        required_cuda_archs=required_cuda_archs,
        conda_subdir=conda_subdir,
        conda_depends=conda_depends,
        members=members,
        member_data_shas=member_data_shas,
    )

    if not conda_subdir and not conda_depends:
        idx_subdir, idx_deps = _extract_index_json_from_members(members)
        if idx_subdir:
            conda_subdir = idx_subdir
        if idx_deps:
            conda_depends = idx_deps

    eff_subdir, eff_glibc, eff_osx, eff_cuda, eff_cxxabi = _resolve_sysroot_policy(
        declared_glibc=declared_glibc,
        declared_osx=declared_osx,
        declared_cuda=declared_cuda,
        declared_cxxabi=declared_cxxabi,
        target_subdir=target_subdir,
        conda_subdir=conda_subdir,
        conda_depends=conda_depends,
    )

    def _fail(reason_code: str, witness: dict[str, Any], checked: int = 0) -> dict[str, Any]:
        return _make_sysroot_resp(
            artifact_sha256=artifact_sha256,
            input_sha256=input_sha,
            target_subdir=eff_subdir,
            declared_glibc=eff_glibc,
            declared_osx=eff_osx,
            declared_cuda=eff_cuda,
            declared_cxxabi=eff_cxxabi,
            binaries_checked=checked,
            verdict="BLACK",
            reason_code=reason_code,
            witness=witness,
        )

    if len(members) > MAX_SYSROOT_MEMBERS:
        return _fail(
            "BLACK_DECOMPRESSION_BOMB",
            {
                "detail": "sysroot_member_limit_exceeded",
                "hint": _format_bomb_hint_py(max_archive_bytes),
                "max_archive_bytes": max_archive_bytes,
                "member_count": len(members),
            },
        )

    # Check (1): Archive safety dominance
    for m in members:
        if _is_unsafe_member_path(m.path):
            return _fail("BLACK_UNSAFE_MEMBER_PATH", {"member": m.path})
        if m.kind in ("symlink", "hardlink") and _is_escaping_link(m.path, m.link_target):
            return _fail(
                "BLACK_ESCAPING_LINK",
                {"member": m.path, "link_target": m.link_target},
            )

    glibc_floor = _parse_ver_tuple(eff_glibc) if eff_glibc else None
    osx_floor = _parse_ver_tuple(eff_osx) if eff_osx else None
    cuda_floor = _parse_ver_tuple(eff_cuda) if eff_cuda else None
    glibcxx_floor, cxxabi_floor = _parse_declared_cxxabi(eff_cxxabi) if eff_cxxabi else (None, None)
    req_cuda_set = {
        v for raw_arch in required_cuda_archs if (v := _normalize_cuda_arch(raw_arch)) is not None
    }

    binaries_checked = 0
    for m in members:
        if m.kind != "file" or not m.data:
            continue

        elf = _parse_elf_info(m.data)
        macho = None if elf is not None else _parse_macho_info(m.data)
        pe_machine = None if (elf is not None or macho is not None) else _parse_pe_machine(m.data)
        cuda_sms = _extract_cuda_sms(m.path, m.data)

        is_native = elf is not None or macho is not None or pe_machine is not None
        if is_native or cuda_sms:
            binaries_checked += 1

        # Check (2): ELF PT_GNU_STACK executable stack
        if elf is not None and elf["exec_stack_flags"] is not None and not allow_executable_stack:
            return _fail(
                "BLACK_EXECUTABLE_STACK",
                {"member": m.path, "p_flags": elf["exec_stack_flags"]},
                binaries_checked,
            )

        # Check (3): Target subdir vs binary arch mismatch
        if eff_subdir and is_native:
            if eff_subdir == "noarch":
                return _fail(
                    "BLACK_SUBDIR_ARCH_MISMATCH",
                    {"member": m.path, "target_subdir": "noarch", "detected_format": "native"},
                    binaries_checked,
                )
            exp = _SUBDIR_EXPECTED_ARCH.get(eff_subdir)
            if exp is not None:
                exp_fmt, exp_arch, exp_name = exp
                if exp_fmt == "ELF":
                    if elf is None:
                        return _fail(
                            "BLACK_SUBDIR_ARCH_MISMATCH",
                            {
                                "member": m.path,
                                "target_subdir": eff_subdir,
                                "expected_arch": exp_name,
                                "detected_format": "MACHO" if macho is not None else "PE",
                            },
                            binaries_checked,
                        )
                    if elf["e_machine"] != 0xBE and elf["e_machine"] != exp_arch:
                        return _fail(
                            "BLACK_SUBDIR_ARCH_MISMATCH",
                            {
                                "member": m.path,
                                "target_subdir": eff_subdir,
                                "expected_arch": exp_name,
                                "detected_e_machine": elf["e_machine"],
                            },
                            binaries_checked,
                        )
                elif exp_fmt == "MACHO":
                    if macho is None or exp_arch not in macho[0]:
                        return _fail(
                            "BLACK_SUBDIR_ARCH_MISMATCH",
                            {
                                "member": m.path,
                                "target_subdir": eff_subdir,
                                "expected_arch": exp_name,
                                "detected_format": (
                                    "ELF"
                                    if elf is not None
                                    else ("PE" if pe_machine is not None else "MACHO")
                                ),
                            },
                            binaries_checked,
                        )
                elif exp_fmt == "PE":
                    if pe_machine is None or pe_machine != exp_arch:
                        return _fail(
                            "BLACK_SUBDIR_ARCH_MISMATCH",
                            {
                                "member": m.path,
                                "target_subdir": eff_subdir,
                                "expected_arch": exp_name,
                                "detected_machine": pe_machine if pe_machine is not None else 0,
                            },
                            binaries_checked,
                        )

        # Check (4): ELF GLIBC / GLIBCXX / CXXABI floor
        if elf is not None:
            for vstr in elf["verneed_strings"]:
                if vstr.startswith("GLIBC_") and glibc_floor is not None:
                    vt = _parse_ver_tuple(vstr[6:])
                    if vt is not None and vt > glibc_floor:
                        return _fail(
                            "BLACK_GLIBC_FLOOR_EXCEEDED",
                            {
                                "member": m.path,
                                "found_version": vstr,
                                "declared_glibc": eff_glibc,
                            },
                            binaries_checked,
                        )
                elif vstr.startswith("GLIBCXX_") and glibcxx_floor is not None:
                    vt = _parse_ver_tuple(vstr[8:])
                    if vt is not None and vt > glibcxx_floor:
                        return _fail(
                            "BLACK_CXXABI_FLOOR_EXCEEDED",
                            {
                                "member": m.path,
                                "found_version": vstr,
                                "declared_cxxabi": eff_cxxabi,
                            },
                            binaries_checked,
                        )
                elif vstr.startswith("CXXABI_") and cxxabi_floor is not None:
                    vt = _parse_ver_tuple(vstr[7:])
                    if vt is not None and vt > cxxabi_floor:
                        return _fail(
                            "BLACK_CXXABI_FLOOR_EXCEEDED",
                            {
                                "member": m.path,
                                "found_version": vstr,
                                "declared_cxxabi": eff_cxxabi,
                            },
                            binaries_checked,
                        )

        # Check (5): Mach-O minos / LC_VERSION_MIN_MACOSX
        if macho is not None and osx_floor is not None:
            for raw_ver in macho[1]:
                ver_s = _format_ver_u32(raw_ver)
                vt = _parse_ver_tuple(ver_s)
                if vt is not None and vt > osx_floor:
                    return _fail(
                        "BLACK_OSX_SDK_FLOOR_EXCEEDED",
                        {
                            "member": m.path,
                            "found_version": ver_s,
                            "declared_osx": eff_osx,
                        },
                        binaries_checked,
                    )

        # Check (6): CUDA fatbin / PTX SM floor
        if cuda_sms:
            for sm in cuda_sms:
                if req_cuda_set and sm not in req_cuda_set:
                    return _fail(
                        "BLACK_CUDA_ARCH_FLOOR_MISMATCH",
                        {
                            "member": m.path,
                            "found_sm": f"sm_{sm}",
                            "required_cuda_archs": required_cuda_archs,
                        },
                        binaries_checked,
                    )
                if cuda_floor is not None:
                    need = _cuda_min_for_sm(sm)
                    if need > cuda_floor:
                        return _fail(
                            "BLACK_CUDA_ARCH_FLOOR_MISMATCH",
                            {
                                "member": m.path,
                                "found_sm": f"sm_{sm}",
                                "min_cuda": f"{need[0]}.{need[1]}",
                                "declared_cuda": eff_cuda,
                            },
                            binaries_checked,
                        )

    return _make_sysroot_resp(
        artifact_sha256=artifact_sha256,
        input_sha256=input_sha,
        target_subdir=eff_subdir,
        declared_glibc=eff_glibc,
        declared_osx=eff_osx,
        declared_cuda=eff_cuda,
        declared_cxxabi=eff_cxxabi,
        binaries_checked=binaries_checked,
        verdict="WHITE",
        reason_code="WHITE_SYSROOT_FLOOR_VERIFIED",
        witness={"binaries_checked": binaries_checked, "target_subdir": eff_subdir},
    )


def _python_prove_sysroot(ir: dict[str, Any]) -> dict[str, Any]:
    artifact_sha256 = str(ir.get("artifact_sha256", "") or "")
    declared_glibc = str(ir.get("declared_glibc", "") or "")
    declared_osx = str(ir.get("declared_osx", "") or "")
    declared_cuda = str(ir.get("declared_cuda", "") or "")
    declared_cxxabi = str(ir.get("declared_cxxabi", "") or "")
    target_subdir = str(ir.get("target_subdir", "") or "")
    allow_executable_stack = bool(ir.get("allow_executable_stack", False))
    required_cuda_archs = [str(x) for x in ir.get("required_cuda_archs", []) if isinstance(x, str)]
    conda_subdir = str(ir.get("conda_subdir", "") or "")
    conda_depends = [str(x) for x in ir.get("conda_depends", []) if isinstance(x, str)]
    raw_max = int(ir.get("max_archive_bytes", MAX_ARCHIVE_BYTES))
    max_arc = max(1, min(raw_max, MAX_TRUSTED_ARCHIVE_BYTES))

    raw_members = ir.get("members", [])
    if isinstance(raw_members, list) and len(raw_members) > MAX_ARCHIVE_MEMBERS:
        return _make_sysroot_resp(
            artifact_sha256=artifact_sha256,
            input_sha256=_compute_sysroot_pre_ir_sha(
                artifact_sha256,
                declared_glibc,
                declared_osx,
                declared_cuda,
                declared_cxxabi,
                target_subdir,
                allow_executable_stack,
            ),
            target_subdir=target_subdir.strip().lower(),
            declared_glibc=declared_glibc.strip(),
            declared_osx=declared_osx.strip(),
            declared_cuda=declared_cuda.strip(),
            declared_cxxabi=declared_cxxabi.strip(),
            binaries_checked=0,
            verdict="BLACK",
            reason_code="BLACK_DECOMPRESSION_BOMB",
            witness={
                "detail": "archive_expansion_limit_exceeded",
                "hint": _format_bomb_hint_py(max_arc),
                "max_archive_bytes": max_arc,
            },
        )

    try:
        members = _parse_ir_members_py(ir)
    except ValueError as exc:
        return _make_sysroot_resp(
            artifact_sha256=artifact_sha256,
            input_sha256=_compute_sysroot_malformed_sha(artifact_sha256),
            target_subdir=target_subdir.strip().lower(),
            declared_glibc=declared_glibc.strip(),
            declared_osx=declared_osx.strip(),
            declared_cuda=declared_cuda.strip(),
            declared_cxxabi=declared_cxxabi.strip(),
            binaries_checked=0,
            verdict="BLACK",
            reason_code="BLACK_MALFORMED_PAYLOAD_IR",
            witness={"decode_error": str(exc)},
        )

    return _prove_sysroot_resolved(
        artifact_sha256=artifact_sha256,
        declared_glibc=declared_glibc,
        declared_osx=declared_osx,
        declared_cuda=declared_cuda,
        declared_cxxabi=declared_cxxabi,
        target_subdir=target_subdir,
        allow_executable_stack=allow_executable_stack,
        required_cuda_archs=required_cuda_archs,
        conda_subdir=conda_subdir,
        conda_depends=conda_depends,
        members=members,
        max_archive_bytes=max_arc,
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


def _try_direct_rust_sysroot(
    archive_path: Path,
    *,
    declared_glibc: str,
    declared_osx: str,
    declared_cuda: str,
    declared_cxxabi: str,
    target_subdir: str,
    allow_executable_stack: bool,
    max_archive_bytes: int,
    max_expansion_ratio: int,
) -> dict[str, Any] | None:
    if find_worker_binary() is None:
        return None
    magic = _peek_magic(archive_path)
    if magic.startswith((b"BZh", b"\xfd7zXZ\x00")):
        return None
    req: dict[str, Any] = {
        "cmd": "prove_sysroot",
        "archive_path": str(archive_path),
        "declared_glibc": declared_glibc,
        "declared_osx": declared_osx,
        "declared_cuda": declared_cuda,
        "declared_cxxabi": declared_cxxabi,
        "target_subdir": target_subdir,
        "allow_executable_stack": allow_executable_stack,
        "max_archive_bytes": max_archive_bytes,
        "max_expansion_ratio": max_expansion_ratio,
    }
    try:
        return call_rust_worker(req, timeout=60.0)
    except ValueError as exc:
        if "UNSUPPORTED_ARCHIVE_COMPRESSION" in str(exc):
            return None
        raise


def _prove_sysroot_archive(
    source: Path | bytes,
    *,
    declared_glibc: str,
    declared_osx: str,
    declared_cuda: str,
    declared_cxxabi: str,
    target_subdir: str,
    allow_executable_stack: bool,
    max_archive_bytes: int,
    max_expansion_ratio: int,
    use_rust: bool,
) -> dict[str, Any]:
    if isinstance(source, Path):
        if value_has_bidi_or_nul(str(source)):
            raise ValueError("REJECTED_BIDI_OR_NUL")
        _assert_regular_if_exists(source)
    for txt in (declared_glibc, declared_osx, declared_cuda, declared_cxxabi, target_subdir):
        if value_has_bidi_or_nul(txt):
            raise ValueError("REJECTED_BIDI_OR_NUL")

    if use_rust:
        if isinstance(source, Path):
            direct = _try_direct_rust_sysroot(
                source,
                declared_glibc=declared_glibc,
                declared_osx=declared_osx,
                declared_cuda=declared_cuda,
                declared_cxxabi=declared_cxxabi,
                target_subdir=target_subdir,
                allow_executable_stack=allow_executable_stack,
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
            fd, tmp_arc = tempfile.mkstemp(prefix="probatio_sys_", suffix=".bin")
            try:
                os.chmod(tmp_arc, 0o600)
                with os.fdopen(fd, "wb") as fh:
                    fh.write(source)
                direct = _try_direct_rust_sysroot(
                    Path(tmp_arc),
                    declared_glibc=declared_glibc,
                    declared_osx=declared_osx,
                    declared_cuda=declared_cuda,
                    declared_cxxabi=declared_cxxabi,
                    target_subdir=target_subdir,
                    allow_executable_stack=allow_executable_stack,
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
        return _make_sysroot_resp(
            artifact_sha256=pre_art_sha,
            input_sha256=_compute_sysroot_pre_ir_sha(
                pre_art_sha,
                declared_glibc,
                declared_osx,
                declared_cuda,
                declared_cxxabi,
                target_subdir,
                allow_executable_stack,
            ),
            target_subdir=target_subdir.strip().lower(),
            declared_glibc=declared_glibc.strip(),
            declared_osx=declared_osx.strip(),
            declared_cuda=declared_cuda.strip(),
            declared_cxxabi=declared_cxxabi.strip(),
            binaries_checked=0,
            verdict="BLACK",
            reason_code="BLACK_DECOMPRESSION_BOMB",
            witness={
                "detail": str(exc),
                "hint": _format_bomb_hint_py(max_archive_bytes),
                "max_archive_bytes": max_archive_bytes,
            },
        )
    except _ArchiveEscapeError as exc:
        reason = (
            "BLACK_UNSAFE_MEMBER_PATH"
            if _is_unsafe_member_path(exc.member)
            else "BLACK_ESCAPING_LINK"
        )
        witness = (
            {"member": exc.member}
            if reason == "BLACK_UNSAFE_MEMBER_PATH"
            else {"member": exc.member, "link_target": exc.link_target}
        )
        return _make_sysroot_resp(
            artifact_sha256=pre_art_sha,
            input_sha256=_compute_sysroot_pre_ir_sha(
                pre_art_sha,
                declared_glibc,
                declared_osx,
                declared_cuda,
                declared_cxxabi,
                target_subdir,
                allow_executable_stack,
            ),
            target_subdir=target_subdir.strip().lower(),
            declared_glibc=declared_glibc.strip(),
            declared_osx=declared_osx.strip(),
            declared_cuda=declared_cuda.strip(),
            declared_cxxabi=declared_cxxabi.strip(),
            binaries_checked=0,
            verdict="BLACK",
            reason_code=reason,
            witness=witness,
        )
    except (
        tarfile.TarError,
        zipfile.BadZipFile,
        lzma.LZMAError,
        zlib.error,
        EOFError,
        OSError,
    ):
        return _make_sysroot_resp(
            artifact_sha256=pre_art_sha,
            input_sha256=_compute_sysroot_pre_ir_sha(
                pre_art_sha,
                declared_glibc,
                declared_osx,
                declared_cuda,
                declared_cxxabi,
                target_subdir,
                allow_executable_stack,
            ),
            target_subdir=target_subdir.strip().lower(),
            declared_glibc=declared_glibc.strip(),
            declared_osx=declared_osx.strip(),
            declared_cuda=declared_cuda.strip(),
            declared_cxxabi=declared_cxxabi.strip(),
            binaries_checked=0,
            verdict="BLACK",
            reason_code="BLACK_MALFORMED_ARCHIVE",
            witness={"detail": "malformed_archive"},
        )

    index_doc = bundle.conda_meta.get("index") if bundle.is_conda else None
    conda_subdir = ""
    conda_depends: list[str] = []
    if isinstance(index_doc, dict):
        conda_subdir = str(index_doc.get("subdir", "") or "")
        if not conda_subdir and index_doc.get("noarch"):
            conda_subdir = "noarch"
        raw_deps = index_doc.get("depends", [])
        if isinstance(raw_deps, list):
            conda_depends = [str(d) for d in raw_deps if isinstance(d, str)]

    arena_path, compact_members, arena_bytes_written = _write_binary_arena(bundle.members)
    try:
        arena_cap = min(MAX_TRUSTED_ARCHIVE_BYTES, max(max_archive_bytes, arena_bytes_written))
        ir = {
            "cmd": "prove_sysroot",
            "arena_path": arena_path,
            "max_archive_bytes": arena_cap,
            "artifact_sha256": bundle.artifact_sha256,
            "declared_glibc": declared_glibc,
            "declared_osx": declared_osx,
            "declared_cuda": declared_cuda,
            "declared_cxxabi": declared_cxxabi,
            "target_subdir": target_subdir,
            "allow_executable_stack": allow_executable_stack,
            "required_cuda_archs": [],
            "conda_subdir": conda_subdir,
            "conda_depends": conda_depends,
            "members": compact_members,
        }
        wire_size = len(canonical_json(ir).encode("utf-8"))
        effective_rust = use_rust and (wire_size <= MAX_STDIN_BYTES)
        wire_cap = max(MAX_STDIN_BYTES, wire_size + 4096)
        return invoke_kernel(
            ir,
            _python_prove_sysroot,
            use_rust=effective_rust,
            max_wire_bytes=wire_cap,
        )
    finally:
        with contextlib.suppress(OSError):
            os.unlink(arena_path)


@invariant_contract(
    "archive_bytes <= 1073741824 and member_expansion_ratio <= cap and sysroot_floor_safe",
    max_bytes=MAX_TRUSTED_ARCHIVE_BYTES,
)
@rule_contract(
    "WHITE iff archive_safe and stack_safe and arch_aligned "
    "and sysroot_floors_respected else BLACK",
    max_bytes=MAX_TRUSTED_ARCHIVE_BYTES,
)
def prove_sysroot(
    archive_or_manifest: bytes | Path | str | dict[str, Any],
    *,
    declared_glibc: str = "",
    declared_osx: str = "",
    declared_cuda: str = "",
    declared_cxxabi: str = "",
    target_subdir: str = "",
    allow_executable_stack: bool = False,
    max_archive_bytes: int = MAX_ARCHIVE_BYTES,
    max_expansion_ratio: int = MAX_EXPANSION_RATIO,
    use_rust: bool = True,
) -> dict[str, Any]:
    """Prove binary sysroot floors, target subdir arch alignment, and stack safety."""
    if max_archive_bytes < 1 or max_archive_bytes > MAX_TRUSTED_ARCHIVE_BYTES:
        raise ValueError(
            f"max_archive_bytes must be in [1, {MAX_TRUSTED_ARCHIVE_BYTES}], "
            f"got {max_archive_bytes}"
        )
    if max_expansion_ratio < 1:
        raise ValueError(f"max_expansion_ratio must be >= 1, got {max_expansion_ratio}")

    if isinstance(archive_or_manifest, dict):
        if "arena_path" in archive_or_manifest:
            raise ValueError("REJECTED_EXTERNAL_ARENA_PATH")
        if value_has_bidi_or_nul(archive_or_manifest):
            raise ValueError("REJECTED_BIDI_OR_NUL")
        if archive_or_manifest.get("archive_path"):
            arc_path = Path(str(archive_or_manifest["archive_path"]))
            return _prove_sysroot_archive(
                arc_path,
                declared_glibc=declared_glibc
                or str(archive_or_manifest.get("declared_glibc", "") or ""),
                declared_osx=declared_osx
                or str(archive_or_manifest.get("declared_osx", "") or ""),
                declared_cuda=declared_cuda
                or str(archive_or_manifest.get("declared_cuda", "") or ""),
                declared_cxxabi=declared_cxxabi
                or str(archive_or_manifest.get("declared_cxxabi", "") or ""),
                target_subdir=target_subdir
                or str(archive_or_manifest.get("target_subdir", "") or ""),
                allow_executable_stack=bool(
                    allow_executable_stack
                    or archive_or_manifest.get("allow_executable_stack", False)
                ),
                max_archive_bytes=int(
                    archive_or_manifest.get("max_archive_bytes", max_archive_bytes)
                ),
                max_expansion_ratio=int(
                    archive_or_manifest.get("max_expansion_ratio", max_expansion_ratio)
                ),
                use_rust=use_rust,
            )
        ir = dict(archive_or_manifest)
        ir["cmd"] = "prove_sysroot"
        ir["declared_glibc"] = declared_glibc or str(ir.get("declared_glibc", "") or "")
        ir["declared_osx"] = declared_osx or str(ir.get("declared_osx", "") or "")
        ir["declared_cuda"] = declared_cuda or str(ir.get("declared_cuda", "") or "")
        ir["declared_cxxabi"] = declared_cxxabi or str(ir.get("declared_cxxabi", "") or "")
        ir["target_subdir"] = target_subdir or str(ir.get("target_subdir", "") or "")
        ir["allow_executable_stack"] = bool(
            allow_executable_stack or ir.get("allow_executable_stack", False)
        )
        ir.setdefault("required_cuda_archs", [])
        ir.setdefault("conda_subdir", "")
        ir.setdefault("conda_depends", [])
        ir.setdefault("max_archive_bytes", max_archive_bytes)
        ir.setdefault("artifact_sha256", "")
        wire_size = len(canonical_json(ir).encode("utf-8"))
        effective_rust = use_rust and (wire_size <= MAX_STDIN_BYTES)
        wire_cap = max(MAX_STDIN_BYTES, max_archive_bytes * 2 + 1_048_576)
        return invoke_kernel(
            ir,
            _python_prove_sysroot,
            use_rust=effective_rust,
            max_wire_bytes=wire_cap,
        )

    src: Path | bytes = (
        Path(archive_or_manifest)
        if isinstance(archive_or_manifest, str)
        else archive_or_manifest
    )
    return _prove_sysroot_archive(
        src,
        declared_glibc=declared_glibc,
        declared_osx=declared_osx,
        declared_cuda=declared_cuda,
        declared_cxxabi=declared_cxxabi,
        target_subdir=target_subdir,
        allow_executable_stack=allow_executable_stack,
        max_archive_bytes=max_archive_bytes,
        max_expansion_ratio=max_expansion_ratio,
        use_rust=use_rust,
    )


register_python_fallback("prove_sysroot", _python_prove_sysroot)
