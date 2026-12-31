"""Sterile-install surface fingerprint & reverse-dependency SemVer contract bisimulator."""

from __future__ import annotations

import os
import struct
import subprocess  # nosec B404
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from pkg_probatio.contracts import (
    MAX_STDIN_BYTES,
    canonical_json,
    finalize_receipt,
    has_bidi_or_nul,
    invariant_contract,
    rule_contract,
    sha256_text,
)
from pkg_probatio.rust_bridge import invoke_kernel, register_python_fallback

RECEIPT_SCHEMA_VERSION = "probatio-receipt/v2"

_AUDIT_ENV_KEYS: tuple[str, ...] = (
    "PYTHONPATH",
    "LD_LIBRARY_PATH",
    "DYLD_LIBRARY_PATH",
    "PKG_CONFIG_PATH",
    "CMAKE_PREFIX_PATH",
    "NODE_PATH",
)

_SHELL_METACHARS: tuple[str, ...] = (";", "|", "&", "`", "$(", ">", "<", "\n")

_BLOCKED_CLI_EXES: frozenset[str] = frozenset(
    {
        "sh",
        "bash",
        "zsh",
        "dash",
        "fish",
        "ksh",
        "csh",
        "tcsh",
        "cmd",
        "cmd.exe",
        "powershell",
        "pwsh",
        "env",
        "xargs",
        "sudo",
        "su",
        "nohup",
        "timeout",
        "perl",
        "ruby",
        "node",
        "php",
        "lua",
        "awk",
        "gawk",
        "sed",
        "find",
    }
)


def _clean_prefix(path: str) -> str:
    norm = path.replace("\\", "/")
    return norm if norm == "/" else norm.rstrip("/")


def _path_is_within(candidate: str, root: str) -> bool:
    c = _clean_prefix(candidate)
    r = _clean_prefix(root)
    if not c or not r:
        return False
    return c == r or c.startswith(f"{r}/")


def _resolve_path_with_map(raw: str, *, cwd: str, symlink_map: dict[str, str]) -> str:
    """Resolve raw path using explicit symlink_map and os.path.realpath."""
    base = cwd if (raw in ("", ".")) else raw
    if not os.path.isabs(base) and cwd:
        base = os.path.join(cwd, base)
    norm = os.path.normpath(base)
    visited: set[str] = set()
    while norm in symlink_map and norm not in visited:
        visited.add(norm)
        target = symlink_map[norm]
        norm = (
            os.path.normpath(target)
            if os.path.isabs(target)
            else os.path.normpath(os.path.join(os.path.dirname(norm), target))
        )
    return os.path.realpath(norm)


def _scan_pth_lines(
    lines: Sequence[str],
    *,
    pth_dir: str,
    symlink_map: dict[str, str],
) -> list[dict[str, str]]:
    traces: list[dict[str, str]] = []
    for raw_line in lines:
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if stripped.startswith(("import ", "import\t")):
            traces.append({"source": "pth_exec_hook", "raw": stripped, "real": stripped})
        else:
            real = _resolve_path_with_map(stripped, cwd=pth_dir, symlink_map=symlink_map)
            traces.append({"source": "pth_entry", "raw": stripped, "real": real})
    return traces


def _collect_trace_paths(manifest: dict[str, Any]) -> tuple[str, str, list[dict[str, str]]]:
    symlink_map = {str(k): str(v) for k, v in dict(manifest.get("symlink_map") or {}).items()}
    raw_src = str(manifest.get("source_dir", ""))
    raw_inst = str(manifest.get("installed_prefix", ""))
    cwd = str(manifest.get("cwd", ""))
    src_real = _resolve_path_with_map(raw_src, cwd="", symlink_map=symlink_map) if raw_src else ""
    inst_real = (
        _resolve_path_with_map(raw_inst, cwd="", symlink_map=symlink_map) if raw_inst else ""
    )
    traces: list[dict[str, str]] = [dict(t) for t in manifest.get("trace_paths", [])]
    if cwd:
        traces.append(
            {
                "source": "cwd",
                "raw": cwd,
                "real": _resolve_path_with_map(cwd, cwd="", symlink_map=symlink_map),
            }
        )
    for sp in manifest.get("sys_path", []):
        s = str(sp)
        traces.append(
            {
                "source": "sys_path",
                "raw": s,
                "real": _resolve_path_with_map(s, cwd=cwd or ".", symlink_map=symlink_map),
            }
        )
    _collect_env_and_pth_traces(manifest, inst_real, cwd, symlink_map, traces)
    for rf in manifest.get("resolved_files", []):
        r = str(rf)
        traces.append(
            {
                "source": "resolved_file",
                "raw": r,
                "real": _resolve_path_with_map(r, cwd=cwd or ".", symlink_map=symlink_map),
            }
        )
    return src_real, inst_real, traces


def _scan_installed_pth_files(
    inst_real: str,
    symlink_map: dict[str, str],
) -> list[dict[str, str]]:
    if not inst_real or not os.path.isdir(inst_real):
        return []
    out: list[dict[str, str]] = []
    for pth_file in sorted(Path(inst_real).rglob("*.pth")):
        lines = pth_file.read_text(encoding="utf-8", errors="replace").splitlines()
        out.extend(_scan_pth_lines(lines, pth_dir=str(pth_file.parent), symlink_map=symlink_map))
    return out


def _collect_env_and_pth_traces(
    manifest: dict[str, Any],
    inst_real: str,
    cwd: str,
    symlink_map: dict[str, str],
    traces: list[dict[str, str]],
) -> None:
    env_map = dict(manifest.get("env") or {})
    base_cwd = cwd or "."
    for key in _AUDIT_ENV_KEYS:
        val = str(env_map.get(key, ""))
        for entry in val.split(os.pathsep) if val else ():
            traces.append(
                {
                    "source": f"env:{key}",
                    "raw": entry,
                    "real": _resolve_path_with_map(entry, cwd=base_cwd, symlink_map=symlink_map),
                }
            )
    pth_base = inst_real or base_cwd
    traces.extend(
        _scan_pth_lines(
            [str(x) for x in manifest.get("pth_entries", [])],
            pth_dir=pth_base,
            symlink_map=symlink_map,
        )
    )
    traces.extend(_scan_installed_pth_files(inst_real, symlink_map))


def extract_elf_abi_surface(elf_bytes: bytes) -> dict[str, Any]:
    """Bounds-safe ELF64/ELF32 .dynsym + .dynstr + .gnu.version_d ABI surface extractor."""
    if len(elf_bytes) < 64 or not elf_bytes.startswith(b"\x7fELF"):
        raise ValueError("invalid ELF header")
    is64 = elf_bytes[4] == 2
    le = elf_bytes[5] == 1
    endian = "<" if le else ">"
    if is64:
        shoff = struct.unpack_from(f"{endian}Q", elf_bytes, 40)[0]
        shentsize, shnum = struct.unpack_from(f"{endian}HH", elf_bytes, 58)
    else:
        shoff = struct.unpack_from(f"{endian}I", elf_bytes, 32)[0]
        shentsize, shnum = struct.unpack_from(f"{endian}HH", elf_bytes, 46)
    if shoff + shnum * shentsize > len(elf_bytes):
        raise ValueError("ELF section table out of bounds")
    return _parse_elf_sym_sections(elf_bytes, is64, endian, shoff, shentsize, shnum)


def _parse_elf_sym_sections(
    data: bytes,
    is64: bool,
    endian: str,
    shoff: int,
    shentsize: int,
    shnum: int,
) -> dict[str, Any]:
    sections: list[tuple[int, int, int, int, int]] = []
    for i in range(shnum):
        b = shoff + i * shentsize
        sh_type = struct.unpack_from(f"{endian}I", data, b + 4)[0]
        if is64:
            off, sz = struct.unpack_from(f"{endian}QQ", data, b + 24)
            link = struct.unpack_from(f"{endian}I", data, b + 40)[0]
            entsz = struct.unpack_from(f"{endian}Q", data, b + 56)[0]
        else:
            off, sz, link = struct.unpack_from(f"{endian}III", data, b + 16)
            entsz = struct.unpack_from(f"{endian}I", data, b + 36)[0]
        if off + sz > len(data):
            raise ValueError("ELF section data out of bounds")
        sections.append((sh_type, off, sz, link, entsz))
    ver_names = _extract_verdef_map(data, endian, sections)
    versym_idx = _extract_versym_list(data, endian, sections)
    symbols: dict[str, dict[str, Any]] = {}
    soname = ""
    for sh_type, off, sz, link, entsz in sections:
        if sh_type == 6 and link < len(sections):
            soname = _extract_soname_from_dyn(data, is64, endian, (off, sz), sections[link])
        if sh_type == 11 and link < len(sections):
            _collect_dynsyms(
                data, is64, endian, (off, sz, entsz), sections[link], versym_idx, ver_names, symbols
            )
    return {"soname": soname, "symbols": symbols}


def _read_zstr(buf: bytes, off: int) -> str:
    if off < 0 or off >= len(buf):
        return ""
    end = buf.find(b"\x00", off)
    raw = buf[off:end] if end >= 0 else buf[off:]
    return raw.decode("utf-8", errors="replace")


def _extract_soname_from_dyn(
    data: bytes,
    is64: bool,
    endian: str,
    dyn_sec: tuple[int, int],
    str_sec: tuple[int, int, int, int, int],
) -> str:
    off, sz = dyn_sec
    strtab = data[str_sec[1] : str_sec[1] + str_sec[2]]
    step = 16 if is64 else 8
    fmt = f"{endian}QQ" if is64 else f"{endian}II"
    for pos in range(off, off + sz - step + 1, step):
        tag, val = struct.unpack_from(fmt, data, pos)
        if tag == 14:
            return _read_zstr(strtab, val)
    return ""


def _extract_versym_list(
    data: bytes,
    endian: str,
    sections: list[tuple[int, int, int, int, int]],
) -> list[int]:
    for sh_type, off, sz, _, _ in sections:
        if sh_type == 0x6FFFFFFF:
            count = sz // 2
            return [
                struct.unpack_from(f"{endian}H", data, off + i * 2)[0] & 0x7FFF
                for i in range(count)
            ]
    return []


def _extract_verdef_map(
    data: bytes,
    endian: str,
    sections: list[tuple[int, int, int, int, int]],
) -> dict[int, str]:
    out: dict[int, str] = {}
    for sh_type, off, sz, link, _ in sections:
        if sh_type != 0x6FFFFFFD or link >= len(sections):
            continue
        strtab = data[sections[link][1] : sections[link][1] + sections[link][2]]
        pos = off
        while pos + 20 <= off + sz:
            vd_ndx = struct.unpack_from(f"{endian}H", data, pos + 4)[0] & 0x7FFF
            vd_aux, vd_next = struct.unpack_from(f"{endian}II", data, pos + 12)
            if pos + vd_aux + 8 <= off + sz:
                vda_name = struct.unpack_from(f"{endian}I", data, pos + vd_aux)[0]
                out[vd_ndx] = _read_zstr(strtab, vda_name)
            if vd_next == 0:
                break
            pos += vd_next
    return out


def _collect_dynsyms(
    data: bytes,
    is64: bool,
    endian: str,
    sym_sec: tuple[int, int, int],
    str_sec: tuple[int, int, int, int, int],
    versym_idx: list[int],
    ver_names: dict[int, str],
    out: dict[str, dict[str, Any]],
) -> None:
    off, sz, entsz = sym_sec
    step = entsz or (24 if is64 else 16)
    strtab = data[str_sec[1] : str_sec[1] + str_sec[2]]
    bind_names = {0: "LOCAL", 1: "GLOBAL", 2: "WEAK"}
    type_names = {0: "NOTYPE", 1: "OBJECT", 2: "FUNC"}
    for idx, pos in enumerate(range(off, off + sz - step + 1, step)):
        if is64:
            st_name, st_info, _, st_shndx, _, st_size = struct.unpack_from(
                f"{endian}IBBHQQ", data, pos
            )
        else:
            st_name, _, st_size, st_info, _, st_shndx = struct.unpack_from(
                f"{endian}IIIBBH", data, pos
            )
        name = _read_zstr(strtab, st_name)
        if name and st_shndx != 0:
            v_id = versym_idx[idx] if idx < len(versym_idx) else 1
            out[name] = {
                "size": int(st_size),
                "binding": bind_names.get(st_info >> 4, str(st_info >> 4)),
                "sym_type": type_names.get(st_info & 0xF, str(st_info & 0xF)),
                "verdef": ver_names.get(v_id, ""),
            }


def probe_cli_surface(
    argv: Sequence[str],
    *,
    timeout: float = 5.0,
) -> dict[str, Any]:
    """Safely probe a CLI binary with shell=False, stdin=DEVNULL, scrubbed env, and timeout."""
    args = [str(a) for a in argv]
    if not args or args[0].startswith("-") or any(has_bidi_or_nul(a) for a in args):
        return {"ok": False, "reason_code": "BLACK_UNSAFE_CLI_PROBE"}
    exe_base = os.path.basename(args[0]).lower()
    if exe_base in _BLOCKED_CLI_EXES:
        return {"ok": False, "reason_code": "BLACK_UNSAFE_CLI_PROBE"}
    if exe_base.startswith("python"):
        for arg in args[1:]:
            if arg in ("-c", "--command", "-m") or arg.startswith(("-c", "-m", "--command=")):
                return {"ok": False, "reason_code": "BLACK_UNSAFE_CLI_PROBE"}
    if any(any(mc in a for mc in _SHELL_METACHARS) for a in args):
        return {"ok": False, "reason_code": "BLACK_UNSAFE_CLI_PROBE"}
    capped_timeout = min(max(timeout, 0.05), 5.0)
    sterile_env = {"LC_ALL": "C", "LANG": "C", "PATH": "/usr/bin:/bin"}
    try:
        proc = subprocess.run(  # noqa: S603
            args,
            shell=False,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            env=sterile_env,
            timeout=capped_timeout,
            close_fds=True,
            check=False,
        )  # nosec B603
    except subprocess.TimeoutExpired:
        return {"ok": False, "reason_code": "BLACK_CLI_PROBE_TIMEOUT"}
    except OSError as exc:
        return {"ok": False, "reason_code": "BLACK_CLI_PROBE_OSERROR", "detail": str(exc)}
    stdout = proc.stdout.decode("utf-8", errors="replace")[:16_384]
    flags = sorted(
        {
            tok.split("=", 1)[0].rstrip(",;)]")
            for tok in stdout.split()
            if tok.startswith("--") and len(tok) > 2
        }
    )
    return {
        "ok": True,
        "exit_code": proc.returncode,
        "flags": flags,
    }


def _make_break(
    consumer_id: str,
    plane: str,
    item: str,
    expected: str,
    observed: str,
) -> dict[str, str]:
    return {
        "consumer_id": consumer_id,
        "plane": plane,
        "item": item,
        "expected": expected,
        "observed": observed,
    }


def _compare_abi_sym_py(
    consumer: str,
    sym: str,
    rm: dict[str, Any],
    cm: dict[str, Any],
    breaks: list[dict[str, str]],
) -> None:
    r_sz = int(rm.get("size", -1))
    c_sz = int(cm.get("size", -1))
    if r_sz >= 0 and r_sz != c_sz:
        breaks.append(_make_break(consumer, "abi", f"{sym}:st_size", str(r_sz), str(c_sz)))
    for fld in ("binding", "sym_type", "verdef"):
        rv = str(rm.get(fld, ""))
        cv = str(cm.get(fld, ""))
        if rv and rv != cv:
            breaks.append(_make_break(consumer, "abi", f"{sym}:{fld}", rv, cv))


def _diff_abi_py(
    consumer: str,
    req: dict[str, Any],
    cand: dict[str, Any],
    breaks: list[dict[str, str]],
) -> None:
    r_so = str(req.get("soname", ""))
    c_so = str(cand.get("soname", ""))
    if r_so and r_so != c_so:
        breaks.append(_make_break(consumer, "abi", "soname", r_so, c_so))
    req_syms = dict(req.get("symbols") or {})
    cand_syms = dict(cand.get("symbols") or {})
    for sym in sorted(req_syms):
        rm = req_syms[sym]
        if not isinstance(rm, dict):
            continue
        cm = cand_syms.get(sym)
        if not isinstance(cm, dict):
            breaks.append(_make_break(consumer, "abi", sym, "present", "missing"))
        else:
            _compare_abi_sym_py(consumer, sym, rm, cm, breaks)


def _compare_cli_cmd_py(
    consumer: str,
    cmd: str,
    rm: dict[str, Any],
    cm: dict[str, Any],
    breaks: list[dict[str, str]],
) -> None:
    c_flags = {str(x) for x in cm.get("flags", [])}
    for fl in rm.get("flags", []):
        if str(fl) not in c_flags:
            breaks.append(_make_break(consumer, "cli", f"{cmd}:{fl}", "supported", "removed"))
    _diff_kv_py(
        consumer,
        "cli",
        f"{cmd}:exit",
        dict(rm.get("exit_codes") or {}),
        dict(cm.get("exit_codes") or {}),
        breaks,
    )


def _diff_cli_py(
    consumer: str,
    req: dict[str, Any],
    cand: dict[str, Any],
    breaks: list[dict[str, str]],
) -> None:
    req_cmds = dict(req.get("commands") or {})
    cand_cmds = dict(cand.get("commands") or {})
    for cmd in sorted(req_cmds):
        rm = req_cmds[cmd]
        if not isinstance(rm, dict):
            continue
        cm = cand_cmds.get(cmd)
        if not isinstance(cm, dict):
            breaks.append(_make_break(consumer, "cli", cmd, "present", "missing"))
        else:
            _compare_cli_cmd_py(consumer, cmd, rm, cm, breaks)


def _diff_kv_py(
    consumer: str,
    plane: str,
    prefix: str,
    req_map: dict[str, Any],
    cand_map: dict[str, Any],
    breaks: list[dict[str, str]],
) -> None:
    for k in sorted(req_map):
        item = f"{prefix}:{k}" if prefix else k
        rv = req_map[k]
        if k not in cand_map:
            breaks.append(_make_break(consumer, plane, item, canonical_json(rv), "missing"))
        elif cand_map[k] != rv:
            breaks.append(
                _make_break(consumer, plane, item, canonical_json(rv), canonical_json(cand_map[k]))
            )


def _compare_single_pc_py(
    consumer: str,
    pc: str,
    rm: dict[str, Any],
    cm: dict[str, Any],
    breaks: list[dict[str, str]],
) -> None:
    for lkey in ("libs", "cflags"):
        cset = {str(x) for x in cm.get(lkey, [])}
        for flag in rm.get(lkey, []):
            if str(flag) not in cset:
                item_key = f"pc:{pc}:{lkey}:{flag}"
                breaks.append(
                    _make_break(consumer, "pkgconfig_cmake", item_key, "present", "missing")
                )
    _diff_kv_py(
        consumer,
        "pkgconfig_cmake",
        f"pc:{pc}:var",
        dict(rm.get("variables") or {}),
        dict(cm.get("variables") or {}),
        breaks,
    )


def _diff_pc_cmake_py(
    consumer: str,
    req: dict[str, Any],
    cand: dict[str, Any],
    breaks: list[dict[str, str]],
) -> None:
    c_targets = {str(t) for t in cand.get("cmake_targets", [])}
    for t in req.get("cmake_targets", []):
        if str(t) not in c_targets:
            breaks.append(
                _make_break(consumer, "pkgconfig_cmake", f"cmake:{t}", "present", "missing")
            )
    req_pcs = dict(req.get("pkgconfig") or {})
    cand_pcs = dict(cand.get("pkgconfig") or {})
    for pc in sorted(req_pcs):
        rm = req_pcs[pc]
        if not isinstance(rm, dict):
            continue
        cm = cand_pcs.get(pc)
        if not isinstance(cm, dict):
            breaks.append(
                _make_break(consumer, "pkgconfig_cmake", f"pc:{pc}", "present", "missing")
            )
        else:
            _compare_single_pc_py(consumer, pc, rm, cm, breaks)


def _diff_entrypoints_py(
    consumer: str,
    req_ep: dict[str, Any],
    cand_ep: dict[str, Any],
    breaks: list[dict[str, str]],
) -> None:
    for grp in sorted(req_ep):
        rm = req_ep[grp]
        if isinstance(rm, dict):
            _diff_kv_py(consumer, "entrypoints", grp, rm, dict(cand_ep.get(grp) or {}), breaks)


def _plane_dict(surface: dict[str, Any], key: str) -> dict[str, Any]:
    val = surface.get(key)
    return dict(val) if isinstance(val, dict) else {}


def _diff_api_py(
    consumer: str,
    req_api: dict[str, Any],
    cand_api: dict[str, Any],
    breaks: list[dict[str, str]],
) -> None:
    _diff_kv_py(
        consumer,
        "api",
        "",
        _plane_dict(req_api, "exports"),
        _plane_dict(cand_api, "exports"),
        breaks,
    )


def diff_5planes(
    consumer: str,
    req: dict[str, Any],
    cand: dict[str, Any],
) -> list[dict[str, str]]:
    """Compute deterministic 5-plane contract breaks from req surface/slice to cand surface."""
    breaks: list[dict[str, str]] = []
    handlers = (
        ("abi", _diff_abi_py),
        ("cli", _diff_cli_py),
        ("api", _diff_api_py),
        ("pkgconfig_cmake", _diff_pc_cmake_py),
        ("entrypoints", _diff_entrypoints_py),
    )
    for key, fn in handlers:
        r_sub = req.get(key)
        if isinstance(r_sub, dict):
            fn(consumer, dict(r_sub), _plane_dict(cand, key), breaks)
    return breaks


def is_surface_compatible(
    prev_surface: dict[str, Any],
    cand_surface: dict[str, Any],
) -> tuple[bool, list[dict[str, str]]]:
    """Return (True, []) iff cand_surface simulates prev_surface across all 5 contract planes."""
    breaks = diff_5planes("bisim", prev_surface, cand_surface)
    return (len(breaks) == 0), breaks


def _make_revdep_resp(
    verdict: str,
    reason_code: str,
    breaks: list[dict[str, str]],
    witness: dict[str, Any],
    *,
    input_sha256: str,
) -> dict[str, Any]:
    return finalize_receipt(
        {
            "schema_version": RECEIPT_SCHEMA_VERSION,
            "input_sha256": input_sha256,
            "verdict": verdict,
            "reason_code": reason_code,
            "breaks": breaks,
            "witness": witness,
        }
    )


def _inspect_trace_item_py(
    item: dict[str, Any],
    src_real: str,
    inst_real: str,
) -> tuple[dict[str, str] | None, bool, int]:
    source = str(item.get("source", ""))
    raw = str(item.get("raw", ""))
    real = str(item.get("real", ""))
    if source == "pth_exec_hook" or (src_real and _path_is_within(real, src_real)):
        return {"source": source, "raw": raw, "real": real}, False, 0
    if source == "resolved_file":
        touch = int(bool(inst_real) and _path_is_within(real, inst_real))
        return None, True, touch
    return None, False, 0


def _prove_revdep_python_ir(ir: dict[str, Any]) -> dict[str, Any]:
    ir_canon = dict(ir)
    ir_canon.setdefault("cmd", "prove_revdep")
    input_sha256 = sha256_text(canonical_json(ir_canon))
    src_real = str(ir_canon.get("source_dir_real", ""))
    inst_real = str(ir_canon.get("installed_prefix_real", ""))
    inst_touches = 0
    has_resolved = False
    for item in ir_canon.get("trace_paths", []):
        shadow, is_res, touch = _inspect_trace_item_py(item, src_real, inst_real)
        if shadow is not None:
            return _make_revdep_resp(
                "BLACK", "BLACK_SHADOW_IMPORT", [], shadow, input_sha256=input_sha256
            )
        has_resolved = has_resolved or is_res
        inst_touches += touch
    need_touch = has_resolved or bool(ir_canon.get("require_installed_touch", False))
    if inst_real and need_touch and inst_touches == 0:
        return _make_revdep_resp(
            "BLACK",
            "BLACK_UNTOUCHED_INSTALLED_PREFIX",
            [],
            {"installed_prefix_real": inst_real},
            input_sha256=input_sha256,
        )
    return _evaluate_bisim_py(ir_canon, inst_touches, input_sha256)


def _collect_revdep_breaks_py(
    revdeps: list[Any],
    cand: dict[str, Any],
) -> list[dict[str, str]]:
    out: list[dict[str, str]] = []
    for item in revdeps:
        if isinstance(item, dict):
            cid = str(item.get("consumer_id", ""))
            out.extend(diff_5planes(cid, dict(item.get("demands") or {}), cand))
    return out


def _evaluate_bisim_py(
    ir: dict[str, Any],
    inst_touches: int,
    input_sha256: str,
) -> dict[str, Any]:
    prev = dict(ir.get("prev_surface") or {})
    cand = dict(ir.get("cand_surface") or {})
    bump = str(ir.get("semver_bump") or "minor")
    enforce_major = bool(ir.get("enforce_revdeps_on_major", False))
    revdep_breaks = _collect_revdep_breaks_py(list(ir.get("revdeps", [])), cand)
    if revdep_breaks and (bump != "major" or enforce_major):
        return _make_revdep_resp(
            "BLACK",
            "BLACK_REVDEP_CONTRACT_BREAK",
            revdep_breaks,
            {"semver_bump": bump, "break_count": len(revdep_breaks)},
            input_sha256=input_sha256,
        )
    self_breaks = diff_5planes("self_semver", prev, cand)
    if self_breaks and bump != "major":
        return _make_revdep_resp(
            "BLACK",
            "BLACK_SEMVER_SURFACE_REGRESSION",
            self_breaks,
            {"semver_bump": bump, "break_count": len(self_breaks)},
            input_sha256=input_sha256,
        )
    return _make_revdep_resp(
        "WHITE",
        "WHITE_STERILE_REVDEP_PROVEN",
        [],
        {"installed_touches": inst_touches, "semver_bump": bump},
        input_sha256=input_sha256,
    )


@invariant_contract(
    "source_tree_touch_count == 0 and installed_prefix_touch_count >= 0 and input_bytes <= 4194304",
    max_bytes=MAX_STDIN_BYTES,
)
@rule_contract(
    "WHITE iff sterile_isolation_proven and unsatisfied_revdep_slices == 0 else BLACK(breaks)"
)
def prove_revdep(
    manifest: dict[str, Any],
    *,
    use_rust: bool = True,
) -> dict[str, Any]:
    """Prove sterile installed-prefix isolation and 5-plane reverse-dependency compatibility."""
    if "source_dir_real" in manifest and "trace_paths" in manifest:
        ir = dict(manifest)
        ir["cmd"] = "prove_revdep"
    else:
        src_real, inst_real, traces = _collect_trace_paths(manifest)
        ir = {
            "cmd": "prove_revdep",
            "source_dir_real": src_real,
            "installed_prefix_real": inst_real,
            "trace_paths": traces,
            "require_installed_touch": bool(manifest.get("require_installed_touch", False)),
            "prev_surface": dict(manifest.get("prev_surface") or {}),
            "cand_surface": dict(manifest.get("cand_surface") or {}),
            "revdeps": [dict(r) for r in manifest.get("revdeps", [])],
            "semver_bump": str(manifest.get("semver_bump", "minor")),
            "enforce_revdeps_on_major": bool(manifest.get("enforce_revdeps_on_major", False)),
        }
    return invoke_kernel(ir, _prove_revdep_python_ir, use_rust=use_rust)


register_python_fallback("prove_revdep", _prove_revdep_python_ir)
