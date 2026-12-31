"""Conda-Pip metadata bridge, RECORD integrity, entry-point closure, and CFEP-25 prover."""

from __future__ import annotations

import base64
import contextlib
import lzma
import os
import re
import stat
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
    _strip_dot_slash,
    _write_binary_arena,
)
from pkg_probatio.recipe_galois import ParsedVer, parse_version
from pkg_probatio.rust_bridge import (
    call_rust_worker,
    find_worker_binary,
    invoke_kernel,
    register_python_fallback,
)

_BUILTIN_PYPI_TO_CONDA: dict[str, str] = {
    "attrs": "attrs",
    "beautifulsoup4": "beautifulsoup4",
    "cupy-cuda11x": "cupy",
    "cupy-cuda12x": "cupy",
    "importlib-metadata": "importlib-metadata",
    "msgpack": "msgpack-python",
    "opencv-python": "opencv",
    "opencv-python-headless": "opencv",
    "pillow": "pillow",
    "pkg-resources": "setuptools",
    "psycopg2-binary": "psycopg2",
    "pyyaml": "pyyaml",
    "ruamel-yaml": "ruamel-yaml",
    "scikit-image": "scikit-image",
    "scikit-learn": "scikit-learn",
    "tensorflow-cpu": "tensorflow",
    "tensorflow-gpu": "tensorflow",
    "torch": "pytorch",
    "typing-extensions": "typing-extensions",
}

_RE_PEP503_SEP = re.compile(r"[-_.]+")


def _normalize_pep503(name: str) -> str:
    return _RE_PEP503_SEP.sub("-", name.strip().lower()).strip("-")


def _normalize_aliases(raw: dict[str, str] | None) -> dict[str, str]:
    if not raw:
        return {}
    out: dict[str, str] = {}
    for k, v in raw.items():
        nk = _normalize_pep503(str(k))
        nv = _normalize_pep503(str(v))
        if nk and nv:
            out[nk] = nv
    return dict(sorted(out.items()))


def _resolve_conda_name(pypi_name: str, user_aliases: dict[str, str]) -> str:
    norm = _normalize_pep503(pypi_name)
    if norm in user_aliases:
        return user_aliases[norm]
    if norm in _BUILTIN_PYPI_TO_CONDA:
        return _BUILTIN_PYPI_TO_CONDA[norm]
    return norm


# ---------------------------------------------------------------------------
# Version Interval Algebra (1:1 Rust Parity)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class _Bound:
    ver: ParsedVer
    inclusive: bool


@dataclass(frozen=True)
class _VerInterval:
    low: _Bound | None
    high: _Bound | None
    excluded: tuple[ParsedVer, ...]
    impossible: bool = False


def _bump_wildcard_upper(ver_prefix: str) -> str:
    parts = [p for p in ver_prefix.strip().split(".") if p]
    nums: list[int] = []
    for p in parts:
        digits = ""
        for ch in p:
            if ch.isdigit():
                digits += ch
            else:
                break
        if digits:
            nums.append(int(digits))
        else:
            break
    if not nums:
        return "999999"
    nums[-1] += 1
    return ".".join(str(x) for x in nums)


def _bump_compatible_upper(ver_str: str) -> str:
    parts = [p for p in ver_str.strip().split(".") if p]
    if len(parts) <= 1:
        return _bump_wildcard_upper(ver_str)
    return _bump_wildcard_upper(".".join(parts[:-1]))


def _tighter_low(a: _Bound | None, b: _Bound | None) -> _Bound | None:
    if a is None:
        return b
    if b is None:
        return a
    if b.ver > a.ver:
        return b
    if a.ver > b.ver:
        return a
    return _Bound(a.ver, a.inclusive and b.inclusive)


def _tighter_high(a: _Bound | None, b: _Bound | None) -> _Bound | None:
    if a is None:
        return b
    if b is None:
        return a
    if b.ver < a.ver:
        return b
    if a.ver < b.ver:
        return a
    return _Bound(a.ver, a.inclusive and b.inclusive)


def _parse_version_clauses(spec_str: str) -> _VerInterval:
    s = spec_str.strip()
    if not s or s == "*":
        return _VerInterval(None, None, ())
    low: _Bound | None = None
    high: _Bound | None = None
    excluded: list[ParsedVer] = []
    impossible = False

    # Conda OR ("|") is handled by caller if needed; within an AND-clause split on ','
    for raw_clause in s.split(","):
        c = raw_clause.strip()
        if not c or c == "*":
            continue
        if c.startswith("==="):
            v = parse_version(c[3:].strip())
            low = _tighter_low(low, _Bound(v, True))
            high = _tighter_high(high, _Bound(v, True))
        elif c.startswith("~="):
            v_str = c[2:].strip()
            v = parse_version(v_str)
            up = parse_version(_bump_compatible_upper(v_str))
            low = _tighter_low(low, _Bound(v, True))
            high = _tighter_high(high, _Bound(up, False))
        elif c.startswith("!="):
            v_str = c[2:].strip()
            if v_str.endswith(".*") or v_str.endswith("*"):
                pref = v_str[:-2] if v_str.endswith(".*") else v_str[:-1]
                # Exclude prefix range is approximated only if it equals full range
                v = parse_version(pref or "0")
                excluded.append(v)
            else:
                excluded.append(parse_version(v_str))
        elif c.startswith(">="):
            v = parse_version(c[2:].strip())
            low = _tighter_low(low, _Bound(v, True))
        elif c.startswith("<="):
            v = parse_version(c[2:].strip())
            high = _tighter_high(high, _Bound(v, True))
        elif c.startswith(">"):
            v = parse_version(c[1:].strip())
            low = _tighter_low(low, _Bound(v, False))
        elif c.startswith("<"):
            v = parse_version(c[1:].strip())
            high = _tighter_high(high, _Bound(v, False))
        elif c.startswith("=="):
            v_str = c[2:].strip()
            if v_str.endswith(".*") or v_str.endswith("*"):
                pref = v_str[:-2] if v_str.endswith(".*") else v_str[:-1]
                v = parse_version(pref or "0")
                up = parse_version(_bump_wildcard_upper(pref or "0"))
                low = _tighter_low(low, _Bound(v, True))
                high = _tighter_high(high, _Bound(up, False))
            else:
                v = parse_version(v_str)
                low = _tighter_low(low, _Bound(v, True))
                high = _tighter_high(high, _Bound(v, True))
        elif c.startswith("="):
            v_str = c[1:].strip()
            if v_str.endswith(".*") or v_str.endswith("*"):
                pref = v_str[:-2] if v_str.endswith(".*") else v_str[:-1]
                v = parse_version(pref or "0")
                up = parse_version(_bump_wildcard_upper(pref or "0"))
                low = _tighter_low(low, _Bound(v, True))
                high = _tighter_high(high, _Bound(up, False))
            else:
                v = parse_version(v_str)
                low = _tighter_low(low, _Bound(v, True))
                high = _tighter_high(high, _Bound(v, True))
        else:
            # Bare conda version like "1.2.*" or "1.2.3"
            if c.endswith(".*") or c.endswith("*"):
                pref = c[:-2] if c.endswith(".*") else c[:-1]
                v = parse_version(pref or "0")
                up = parse_version(_bump_wildcard_upper(pref or "0"))
                low = _tighter_low(low, _Bound(v, True))
                high = _tighter_high(high, _Bound(up, False))
            elif c[0].isdigit():
                v = parse_version(c)
                low = _tighter_low(low, _Bound(v, True))
                high = _tighter_high(high, _Bound(v, True))

    return _VerInterval(low, high, tuple(excluded), impossible)


def _interval_non_empty(iv: _VerInterval) -> bool:
    if iv.impossible:
        return False
    if iv.low is not None and iv.high is not None:
        if iv.low.ver > iv.high.ver:
            return False
        if iv.low.ver == iv.high.ver:
            if not (iv.low.inclusive and iv.high.inclusive):
                return False
            if iv.low.ver in iv.excluded:
                return False
    return True


def _intervals_intersect(a: _VerInterval, b: _VerInterval) -> bool:
    if a.impossible or b.impossible:
        return False
    merged = _VerInterval(
        low=_tighter_low(a.low, b.low),
        high=_tighter_high(a.high, b.high),
        excluded=a.excluded + b.excluded,
        impossible=False,
    )
    return _interval_non_empty(merged)


def _parse_conda_spec_intervals(spec: str) -> list[_VerInterval]:
    parts = [p.strip() for p in spec.split("|") if p.strip()]
    if not parts:
        return [_VerInterval(None, None, ())]
    return [_parse_version_clauses(p) for p in parts]


def _parse_conda_dep(dep: str) -> tuple[str, list[_VerInterval]]:
    s = dep.strip()
    if "::" in s:
        s = s.rsplit("::", 1)[-1].strip()
    if not s:
        return "", []
    # Conda dep format: "<name> [<ver_spec> [<build_spec>]]" or "<name><op><ver>"
    toks = s.split()
    first = toks[0]
    for sep in ("<", ">", "=", "!"):
        if sep in first:
            idx = first.index(sep)
            name = first[:idx]
            ver_part = first[idx:] + (" " + toks[1] if len(toks) > 1 else "")
            return _normalize_pep503(name), _parse_conda_spec_intervals(ver_part)
    name = _normalize_pep503(first)
    if len(toks) == 1:
        return name, [_VerInterval(None, None, ())]
    ver_tok = toks[1]
    return name, _parse_conda_spec_intervals(ver_tok)


# ---------------------------------------------------------------------------
# PEP 508 Requires-Dist & Environment Marker Evaluation
# ---------------------------------------------------------------------------


def _subdir_env(subdir: str) -> dict[str, str] | None:
    low = subdir.strip().lower()
    if not low or low == "noarch":
        return None
    if low.startswith("linux"):
        mach = "aarch64" if ("aarch64" in low or "arm64" in low) else "x86_64"
        return {
            "sys_platform": "linux",
            "platform_system": "Linux",
            "os_name": "posix",
            "platform_machine": mach,
        }
    if low.startswith("osx") or low.startswith("macos"):
        mach = "arm64" if ("arm64" in low or "aarch64" in low) else "x86_64"
        return {
            "sys_platform": "darwin",
            "platform_system": "Darwin",
            "os_name": "posix",
            "platform_machine": mach,
        }
    if low.startswith("win"):
        mach = "ARM64" if ("arm64" in low or "aarch64" in low) else "AMD64"
        return {
            "sys_platform": "win32",
            "platform_system": "Windows",
            "os_name": "nt",
            "platform_machine": mach,
        }
    return None


def _tokenize_marker(expr: str) -> list[str]:
    tokens: list[str] = []
    i = 0
    n = len(expr)
    while i < n:
        ch = expr[i]
        if ch.isspace():
            i += 1
            continue
        if ch in ("(", ")"):
            tokens.append(ch)
            i += 1
            continue
        if ch in ("'", '"'):
            q = ch
            i += 1
            start = i
            while i < n and expr[i] != q:
                i += 1
            tokens.append("'" + expr[start:i] + "'")
            if i < n:
                i += 1
            continue
        if expr[i : i + 2] in ("==", "!=", "<=", ">="):
            tokens.append(expr[i : i + 2])
            i += 2
            continue
        if ch in ("<", ">"):
            tokens.append(ch)
            i += 1
            continue
        start = i
        delims = ("(", ")", "'", '"', "=", "!", "<", ">")
        while i < n and not expr[i].isspace() and expr[i] not in delims:
            i += 1
        tokens.append(expr[start:i])
    return tokens


def _eval_marker_for_subdir(marker: str, subdir: str) -> bool:
    """Return False if marker is definitely false (extra or mismatched OS), True otherwise."""
    tokens = _tokenize_marker(marker)
    # Any 'extra' marker is optional and skipped for core Conda depends bisimulation.
    for tok in tokens:
        if tok == "extra":
            return False

    env = _subdir_env(subdir)
    if env is None:
        os_vars = {"sys_platform", "platform_system", "os_name", "platform_machine"}
        return not any(tok in os_vars for tok in tokens)

    pos = 0

    def _strip_quotes(t: str) -> str:
        if len(t) >= 2 and t[0] == "'" and t[-1] == "'":
            return t[1:-1]
        return t

    def _parse_or() -> bool:
        val = _parse_and()
        while pos < len(tokens) and tokens[pos] == "or":
            _advance()
            rhs = _parse_and()
            val = val or rhs
        return val

    def _parse_and() -> bool:
        val = _parse_atom()
        while pos < len(tokens) and tokens[pos] == "and":
            _advance()
            rhs = _parse_atom()
            val = val and rhs
        return val

    def _advance() -> str:
        nonlocal pos
        t = tokens[pos]
        pos += 1
        return t

    def _parse_atom() -> bool:
        nonlocal pos
        if pos >= len(tokens):
            return True
        if tokens[pos] == "(":
            _advance()
            val = _parse_or()
            if pos < len(tokens) and tokens[pos] == ")":
                _advance()
            return val
        lhs = _advance()
        if pos >= len(tokens):
            return True
        op = _advance()
        if op == "not" and pos < len(tokens) and tokens[pos] == "in":
            _advance()
            op = "not in"
        if pos >= len(tokens):
            return True
        rhs = _advance()

        lhs_val = env.get(lhs)
        rhs_str = _strip_quotes(rhs)
        if lhs_val is None:
            # Unknown marker variable (e.g. python_version) -> conservatively True
            return True
        if op == "==":
            return lhs_val == rhs_str
        if op == "!=":
            return lhs_val != rhs_str
        if op == "in":
            return lhs_val in rhs_str
        if op == "not in":
            return lhs_val not in rhs_str
        return True

    return _parse_or()


def _parse_requires_dist(line: str) -> tuple[str, _VerInterval, str]:
    """Return (raw_pkg_name, version_interval, marker)."""
    if ";" in line:
        req_part, marker = line.split(";", 1)
        marker = marker.strip()
    else:
        req_part, marker = line, ""

    s = req_part.strip()
    # Strip extras like pkg[extra1,extra2]
    if "[" in s and "]" in s:
        lb = s.index("[")
        rb = s.index("]", lb)
        s = (s[:lb] + s[rb + 1 :]).strip()

    # Split name from version specifiers
    idx = 0
    while idx < len(s) and (s[idx].isalnum() or s[idx] in ("-", "_", ".")):
        idx += 1
    pkg_name = s[:idx].strip()
    rest = s[idx:].strip()
    if rest.startswith("(") and rest.endswith(")"):
        rest = rest[1:-1].strip()
    iv = _parse_version_clauses(rest)
    return pkg_name, iv, marker


# ---------------------------------------------------------------------------
# Metadata, WHEEL, RECORD, and entry_points.txt Parsers
# ---------------------------------------------------------------------------


def _parse_metadata_headers(data: bytes) -> tuple[str, str, str, list[str]]:
    """Return (name, version, requires_python, requires_dist_list)."""
    text = data.decode("utf-8", errors="replace")
    name = ""
    version = ""
    requires_python = ""
    requires_dist: list[str] = []

    for raw_line in text.splitlines():
        line = raw_line.rstrip("\r")
        if not line.strip():
            # End of RFC 822 header block
            break
        if line[0].isspace():
            continue
        if ":" not in line:
            continue
        key, val = line.split(":", 1)
        k_low = key.strip().lower()
        v = val.strip()
        if k_low == "name" and not name:
            name = v
        elif k_low == "version" and not version:
            version = v
        elif k_low == "requires-python" and not requires_python:
            requires_python = v
        elif k_low == "requires-dist" and v:
            requires_dist.append(v)

    return name, version, requires_python, requires_dist


def _parse_wheel_tags(data: bytes) -> list[str]:
    text = data.decode("utf-8", errors="replace")
    tags: list[str] = []
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or ":" not in line:
            continue
        key, val = line.split(":", 1)
        if key.strip().lower() == "tag":
            t = val.strip()
            if t:
                tags.append(t)
    return tags


def _parse_record_csv_line(line: str) -> tuple[str, str, str] | None:
    s = line.strip()
    if not s:
        return None
    if s.startswith('"'):
        # Quoted first column
        end_q = 1
        path_chars: list[str] = []
        while end_q < len(s):
            if s[end_q] == '"':
                if end_q + 1 < len(s) and s[end_q + 1] == '"':
                    path_chars.append('"')
                    end_q += 2
                else:
                    end_q += 1
                    break
            else:
                path_chars.append(s[end_q])
                end_q += 1
        rest = s[end_q:]
        if not rest.startswith(","):
            return None
        parts = rest[1:].split(",", 1)
        if len(parts) != 2:
            return None
        return "".join(path_chars), parts[0].strip(), parts[1].strip()

    parts = s.split(",", 2)
    if len(parts) != 3:
        return None
    return parts[0].strip(), parts[1].strip(), parts[2].strip()


def _sha256_urlsafe_b64_nopad(data: bytes) -> str:
    import hashlib

    digest = hashlib.sha256(data).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def _parse_entry_points(data: bytes) -> list[tuple[str, str]]:
    """Return list of (cmd, module_path) from [console_scripts] and [gui_scripts]."""
    text = data.decode("utf-8", errors="replace")
    out: list[tuple[str, str]] = []
    in_scripts = False
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or line.startswith(";"):
            continue
        if line.startswith("[") and line.endswith("]"):
            sec = line[1:-1].strip().lower()
            in_scripts = sec in ("console_scripts", "gui_scripts")
            continue
        if not in_scripts or "=" not in line:
            continue
        cmd, target = line.split("=", 1)
        cmd = cmd.strip()
        target = target.strip()
        # Strip trailing extras '[...]'
        if "[" in target:
            target = target.split("[", 1)[0].strip()
        mod_part = target.split(":", 1)[0].strip()
        if cmd and mod_part:
            out.append((cmd, mod_part))
    return out


# ---------------------------------------------------------------------------
# Receipt & Core Prover
# ---------------------------------------------------------------------------


def _compute_pb_pre_ir_sha(
    artifact_sha256: str,
    name_aliases: dict[str, str],
    python_min: str,
    strict_record: bool,
) -> str:
    return sha256_text(
        canonical_json(
            {
                "artifact_sha256": artifact_sha256,
                "cmd": "prove_pip_bridge",
                "name_aliases": name_aliases,
                "python_min": python_min,
                "strict_record": strict_record,
            }
        )
    )


def _compute_pb_malformed_sha(artifact_sha256: str) -> str:
    return sha256_text(
        canonical_json(
            {
                "artifact_sha256": artifact_sha256,
                "cmd": "prove_pip_bridge",
                "error": "malformed_ir",
            }
        )
    )


def _compute_pb_input_sha(
    *,
    artifact_sha256: str,
    conda_subdir: str,
    conda_noarch: str,
    conda_depends: list[str],
    name_aliases: dict[str, str],
    python_min: str,
    strict_record: bool,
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
                "artifact_sha256": artifact_sha256,
                "cmd": "prove_pip_bridge",
                "conda_index": {
                    "depends": conda_depends,
                    "noarch": conda_noarch,
                    "subdir": conda_subdir,
                },
                "members": mem_arr,
                "name_aliases": name_aliases,
                "python_min": python_min,
                "strict_record": strict_record,
            }
        )
    )


def _make_pb_resp(
    *,
    artifact_sha256: str,
    input_sha256: str,
    verdict: str,
    reason_code: str,
    dist_info_checked: int,
    records_checked: int,
    requires_dist_checked: int,
    entry_points_checked: int,
    witness: dict[str, Any],
) -> dict[str, Any]:
    return finalize_receipt(
        {
            "schema_version": RECEIPT_SCHEMA_VERSION,
            "artifact_sha256": artifact_sha256,
            "input_sha256": input_sha256,
            "verdict": verdict,
            "reason_code": reason_code,
            "dist_info_checked": dist_info_checked,
            "records_checked": records_checked,
            "requires_dist_checked": requires_dist_checked,
            "entry_points_checked": entry_points_checked,
            "witness": witness,
        }
    )


def _dist_info_root_of(path: str) -> tuple[str, str] | None:
    """Return (dist_info_dir, site_packages_root) if path is inside a *.dist-info/ dir."""
    parts = path.split("/")
    for idx, seg in enumerate(parts):
        if seg.endswith(".dist-info") and idx + 1 < len(parts):
            di_dir = "/".join(parts[: idx + 1])
            sp_root = "/".join(parts[:idx])
            return di_dir, sp_root
    return None


def _is_compiled_ext(path: str) -> bool:
    low = path.lower()
    return low.endswith((".so", ".pyd", ".dylib", ".dll")) or ".so." in low


def _prove_pip_bridge_resolved(
    *,
    artifact_sha256: str,
    conda_subdir: str,
    conda_noarch: str,
    conda_depends: list[str],
    has_conda_index: bool,
    name_aliases: dict[str, str],
    python_min: str,
    strict_record: bool,
    members: list[_RawMember],
) -> dict[str, Any]:
    member_data_shas = [
        m.precomputed_data_sha256
        if (m.digest_only and m.precomputed_data_sha256)
        else sha256_bytes(m.data)
        for m in members
    ]
    input_sha = _compute_pb_input_sha(
        artifact_sha256=artifact_sha256,
        conda_subdir=conda_subdir,
        conda_noarch=conda_noarch,
        conda_depends=conda_depends,
        name_aliases=name_aliases,
        python_min=python_min,
        strict_record=strict_record,
        members=members,
        member_data_shas=member_data_shas,
    )

    # (1) Archive safety dominance
    file_members: dict[str, bytes] = {}
    all_file_paths: list[str] = []
    dist_info_map: dict[str, str] = {}  # dist_info_dir -> sp_root

    for m in members:
        if _is_unsafe_member_path(m.path):
            return _make_pb_resp(
                artifact_sha256=artifact_sha256,
                input_sha256=input_sha,
                verdict="BLACK",
                reason_code="BLACK_UNSAFE_MEMBER_PATH",
                dist_info_checked=0,
                records_checked=0,
                requires_dist_checked=0,
                entry_points_checked=0,
                witness={"member": m.path},
            )
        if m.kind in ("symlink", "hardlink") and _is_escaping_link(m.path, m.link_target):
            return _make_pb_resp(
                artifact_sha256=artifact_sha256,
                input_sha256=input_sha,
                verdict="BLACK",
                reason_code="BLACK_ESCAPING_LINK",
                dist_info_checked=0,
                records_checked=0,
                requires_dist_checked=0,
                entry_points_checked=0,
                witness={"member": m.path, "link_target": m.link_target},
            )

        norm = _strip_dot_slash(m.path).rstrip("/")
        if m.kind == "dir":
            if norm.endswith(".dist-info"):
                parts = norm.split("/")
                sp_root = "/".join(parts[:-1])
                dist_info_map[norm] = sp_root
        elif m.kind == "file":
            file_members[norm] = m.data
            all_file_paths.append(norm)
            di_info = _dist_info_root_of(norm)
            if di_info is not None:
                dist_info_map[di_info[0]] = di_info[1]

    dist_info_dirs = sorted(dist_info_map)
    dist_info_checked = len(dist_info_dirs)
    records_checked = 0
    requires_dist_checked = 0
    entry_points_checked = 0

    # (2) Orphan / corrupt .dist-info/
    parsed_meta: dict[str, tuple[str, str, str, list[str]]] = {}
    parsed_wheel_tags: dict[str, list[str]] = {}
    for di_dir in dist_info_dirs:
        meta_path = f"{di_dir}/METADATA"
        wheel_path = f"{di_dir}/WHEEL"
        meta_bytes = file_members.get(meta_path)
        wheel_bytes = file_members.get(wheel_path)
        if not meta_bytes:
            return _make_pb_resp(
                artifact_sha256=artifact_sha256,
                input_sha256=input_sha,
                verdict="BLACK",
                reason_code="BLACK_ORPHAN_DIST_INFO",
                dist_info_checked=dist_info_checked,
                records_checked=0,
                requires_dist_checked=0,
                entry_points_checked=0,
                witness={"detail": "missing_or_empty_metadata", "dist_info": di_dir},
            )
        name, version, req_py, req_dists = _parse_metadata_headers(meta_bytes)
        if not name or not version:
            return _make_pb_resp(
                artifact_sha256=artifact_sha256,
                input_sha256=input_sha,
                verdict="BLACK",
                reason_code="BLACK_ORPHAN_DIST_INFO",
                dist_info_checked=dist_info_checked,
                records_checked=0,
                requires_dist_checked=0,
                entry_points_checked=0,
                witness={"detail": "metadata_missing_name_or_version", "dist_info": di_dir},
            )
        if not wheel_bytes:
            return _make_pb_resp(
                artifact_sha256=artifact_sha256,
                input_sha256=input_sha,
                verdict="BLACK",
                reason_code="BLACK_ORPHAN_DIST_INFO",
                dist_info_checked=dist_info_checked,
                records_checked=0,
                requires_dist_checked=0,
                entry_points_checked=0,
                witness={"detail": "missing_or_empty_wheel", "dist_info": di_dir},
            )
        parsed_meta[di_dir] = (name, version, req_py, req_dists)
        parsed_wheel_tags[di_dir] = _parse_wheel_tags(wheel_bytes)

    # (3) .dist-info/RECORD integrity
    if strict_record:
        sp_recorded_files: dict[str, set[str]] = {}
        sp_has_record: dict[str, bool] = {}
        for di_dir in dist_info_dirs:
            sp_root = dist_info_map[di_dir]
            rec_path = f"{di_dir}/RECORD"
            rec_bytes = file_members.get(rec_path)
            if rec_bytes is None:
                continue
            sp_has_record[sp_root] = True
            rec_set = sp_recorded_files.setdefault(sp_root, set())
            base = f"{sp_root}/" if sp_root else ""
            for raw_line in rec_bytes.decode("utf-8", errors="replace").splitlines():
                parsed_line = _parse_record_csv_line(raw_line)
                if parsed_line is None:
                    continue
                rel_p, hash_str, size_str = parsed_line
                rel_p = _strip_dot_slash(rel_p)
                full_p = f"{base}{rel_p}"
                rec_set.add(full_p)
                records_checked += 1

                if full_p not in file_members:
                    return _make_pb_resp(
                        artifact_sha256=artifact_sha256,
                        input_sha256=input_sha,
                        verdict="BLACK",
                        reason_code="BLACK_RECORD_DIGEST_MISMATCH",
                        dist_info_checked=dist_info_checked,
                        records_checked=records_checked,
                        requires_dist_checked=0,
                        entry_points_checked=0,
                        witness={
                            "dist_info": di_dir,
                            "member": full_p,
                            "reason": "missing_file",
                        },
                    )
                actual_bytes = file_members[full_p]
                if size_str and (not size_str.isdigit() or len(actual_bytes) != int(size_str)):
                    return _make_pb_resp(
                        artifact_sha256=artifact_sha256,
                        input_sha256=input_sha,
                        verdict="BLACK",
                        reason_code="BLACK_RECORD_DIGEST_MISMATCH",
                        dist_info_checked=dist_info_checked,
                        records_checked=records_checked,
                        requires_dist_checked=0,
                        entry_points_checked=0,
                        witness={
                            "actual_size": len(actual_bytes),
                            "dist_info": di_dir,
                            "expected_size": size_str,
                            "member": full_p,
                            "reason": "size_mismatch",
                        },
                    )
                if hash_str.startswith("sha256="):
                    expected_b64 = hash_str[7:]
                    actual_b64 = _sha256_urlsafe_b64_nopad(actual_bytes)
                    if actual_b64 != expected_b64:
                        return _make_pb_resp(
                            artifact_sha256=artifact_sha256,
                            input_sha256=input_sha,
                            verdict="BLACK",
                            reason_code="BLACK_RECORD_DIGEST_MISMATCH",
                            dist_info_checked=dist_info_checked,
                            records_checked=records_checked,
                            requires_dist_checked=0,
                            entry_points_checked=0,
                            witness={
                                "dist_info": di_dir,
                                "member": full_p,
                                "reason": "digest_mismatch",
                            },
                        )

        # Flag shipped .py files under the same site-packages/ root missing from RECORD
        for sp_root in sorted(sp_has_record):
            rec_set = sp_recorded_files.get(sp_root, set())
            base = f"{sp_root}/" if sp_root else ""
            for fp in sorted(all_file_paths):
                if base and not fp.startswith(base):
                    continue
                if fp.endswith(".py") and fp not in rec_set:
                    return _make_pb_resp(
                        artifact_sha256=artifact_sha256,
                        input_sha256=input_sha,
                        verdict="BLACK",
                        reason_code="BLACK_RECORD_DIGEST_MISMATCH",
                        dist_info_checked=dist_info_checked,
                        records_checked=records_checked,
                        requires_dist_checked=0,
                        entry_points_checked=0,
                        witness={
                            "member": fp,
                            "reason": "unlisted_py_file",
                            "site_packages_root": sp_root,
                        },
                    )

    # (4) Conda depends <-> PEP 508 Requires-Dist bisimulation
    conda_dep_map: dict[str, list[_VerInterval]] = {}
    conda_raw_map: dict[str, list[str]] = {}
    for dep in conda_depends:
        cname, civs = _parse_conda_dep(dep)
        if cname:
            conda_dep_map.setdefault(cname, []).extend(civs)
            conda_raw_map.setdefault(cname, []).append(dep)

    if has_conda_index:
        for di_dir in dist_info_dirs:
            _, _, _, req_dists = parsed_meta[di_dir]
            for raw_rd in req_dists:
                pkg_name, pip_iv, marker = _parse_requires_dist(raw_rd)
                if marker and not _eval_marker_for_subdir(marker, conda_subdir):
                    continue
                requires_dist_checked += 1
                target_conda = _resolve_conda_name(pkg_name, name_aliases)
                civs = conda_dep_map.get(target_conda, [])
                matched = False
                for civ in civs:
                    if _intervals_intersect(pip_iv, civ):
                        matched = True
                        break
                if not matched:
                    return _make_pb_resp(
                        artifact_sha256=artifact_sha256,
                        input_sha256=input_sha,
                        verdict="BLACK",
                        reason_code="BLACK_PIP_CONDA_DEP_MISMATCH",
                        dist_info_checked=dist_info_checked,
                        records_checked=records_checked,
                        requires_dist_checked=requires_dist_checked,
                        entry_points_checked=0,
                        witness={
                            "conda_matches": conda_raw_map.get(target_conda, []),
                            "dist_info": di_dir,
                            "normalized_name": target_conda,
                            "requires_dist": raw_rd,
                        },
                    )

    # (5) Entry-point target closure
    for di_dir in dist_info_dirs:
        ep_bytes = file_members.get(f"{di_dir}/entry_points.txt")
        if not ep_bytes:
            continue
        sp_root = dist_info_map[di_dir]
        base = f"{sp_root}/" if sp_root else ""
        for cmd, mod_path in _parse_entry_points(ep_bytes):
            entry_points_checked += 1
            rel_mod = mod_path.replace(".", "/")
            py_cand = f"{base}{rel_mod}.py"
            pkg_cand = f"{base}{rel_mod}/__init__.py"
            compiled_prefix = f"{base}{rel_mod}."
            found = (py_cand in file_members) or (pkg_cand in file_members)
            if not found:
                for fp in all_file_paths:
                    if fp.startswith(compiled_prefix) and (
                        _is_compiled_ext(fp) or fp.lower().endswith(".pyc")
                    ):
                        found = True
                        break
            if not found:
                return _make_pb_resp(
                    artifact_sha256=artifact_sha256,
                    input_sha256=input_sha,
                    verdict="BLACK",
                    reason_code="BLACK_BROKEN_ENTRY_POINT",
                    dist_info_checked=dist_info_checked,
                    records_checked=records_checked,
                    requires_dist_checked=requires_dist_checked,
                    entry_points_checked=entry_points_checked,
                    witness={
                        "dist_info": di_dir,
                        "entry_point": cmd,
                        "expected_module": rel_mod,
                    },
                )

    # (6) CFEP-25 noarch: python purity
    is_noarch_py = conda_noarch.strip().lower() == "python"
    if is_noarch_py or python_min:
        for fp in sorted(all_file_paths):
            if _is_compiled_ext(fp):
                return _make_pb_resp(
                    artifact_sha256=artifact_sha256,
                    input_sha256=input_sha,
                    verdict="BLACK",
                    reason_code="BLACK_NOARCH_BINARY_LEAK",
                    dist_info_checked=dist_info_checked,
                    records_checked=records_checked,
                    requires_dist_checked=requires_dist_checked,
                    entry_points_checked=entry_points_checked,
                    witness={"member": fp},
                )

        for di_dir in dist_info_dirs:
            tags = parsed_wheel_tags.get(di_dir, [])
            if not tags or any(not t.lower().endswith("-none-any") for t in tags):
                return _make_pb_resp(
                    artifact_sha256=artifact_sha256,
                    input_sha256=input_sha,
                    verdict="BLACK",
                    reason_code="BLACK_NOARCH_WHEEL_TAG",
                    dist_info_checked=dist_info_checked,
                    records_checked=records_checked,
                    requires_dist_checked=requires_dist_checked,
                    entry_points_checked=entry_points_checked,
                    witness={"dist_info": di_dir, "tags": tags},
                )

        if python_min:
            py_min_ver = parse_version(python_min)
            conda_py_ivs = conda_dep_map.get("python", [])
            conda_py_ok = False
            for civ in conda_py_ivs:
                if (
                    _interval_non_empty(civ)
                    and civ.low is not None
                    and civ.low.ver >= py_min_ver
                ):
                    conda_py_ok = True
                    break

            req_py_ok = True
            req_py_vals: list[str] = []
            min_iv = _VerInterval(_Bound(py_min_ver, True), None, ())
            for di_dir in dist_info_dirs:
                _, _, req_py, _ = parsed_meta[di_dir]
                if req_py:
                    req_py_vals.append(req_py)
                    rp_iv = _parse_version_clauses(req_py)
                    if not _intervals_intersect(rp_iv, min_iv):
                        req_py_ok = False
                    if rp_iv.low is not None and rp_iv.low.ver > py_min_ver:
                        req_py_ok = False

            if not conda_py_ok or not req_py_ok:
                return _make_pb_resp(
                    artifact_sha256=artifact_sha256,
                    input_sha256=input_sha,
                    verdict="BLACK",
                    reason_code="BLACK_CFEP25_PYTHON_MIN_MISMATCH",
                    dist_info_checked=dist_info_checked,
                    records_checked=records_checked,
                    requires_dist_checked=requires_dist_checked,
                    entry_points_checked=entry_points_checked,
                    witness={
                        "conda_python": conda_raw_map.get("python", []),
                        "python_min": python_min,
                        "requires_python": req_py_vals,
                    },
                )

    return _make_pb_resp(
        artifact_sha256=artifact_sha256,
        input_sha256=input_sha,
        verdict="WHITE",
        reason_code="WHITE_PIP_BRIDGE_VERIFIED",
        dist_info_checked=dist_info_checked,
        records_checked=records_checked,
        requires_dist_checked=requires_dist_checked,
        entry_points_checked=entry_points_checked,
        witness={
            "dist_info_checked": dist_info_checked,
            "entry_points_checked": entry_points_checked,
            "records_checked": records_checked,
            "requires_dist_checked": requires_dist_checked,
        },
    )


def _python_prove_pip_bridge(ir: dict[str, Any]) -> dict[str, Any]:
    artifact_sha256 = str(ir.get("artifact_sha256", "") or "")
    raw_aliases = ir.get("name_aliases")
    name_aliases = _normalize_aliases(raw_aliases if isinstance(raw_aliases, dict) else None)
    python_min = str(ir.get("python_min", "") or "")
    strict_record = bool(ir.get("strict_record", True))

    raw_ci = ir.get("conda_index")
    has_conda_index = isinstance(raw_ci, dict) or ("conda_depends" in ir)
    conda_subdir = ""
    conda_noarch = ""
    conda_depends: list[str] = []
    if isinstance(raw_ci, dict):
        conda_subdir = str(raw_ci.get("subdir", "") or "")
        conda_noarch = str(raw_ci.get("noarch", "") or "")
        raw_deps = raw_ci.get("depends", [])
        if isinstance(raw_deps, list):
            conda_depends = [str(x) for x in raw_deps if isinstance(x, str)]
    else:
        conda_subdir = str(ir.get("conda_subdir", "") or "")
        conda_noarch = str(ir.get("conda_noarch", "") or "")
        raw_deps = ir.get("conda_depends", [])
        if isinstance(raw_deps, list):
            conda_depends = [str(x) for x in raw_deps if isinstance(x, str)]

    raw_members = ir.get("members", [])
    if isinstance(raw_members, list) and len(raw_members) > MAX_ARCHIVE_MEMBERS:
        raw_max = int(ir.get("max_archive_bytes", MAX_ARCHIVE_BYTES))
        max_arc = max(1, min(raw_max, MAX_TRUSTED_ARCHIVE_BYTES))
        return _make_pb_resp(
            artifact_sha256=artifact_sha256,
            input_sha256=_compute_pb_pre_ir_sha(
                artifact_sha256, name_aliases, python_min, strict_record
            ),
            verdict="BLACK",
            reason_code="BLACK_DECOMPRESSION_BOMB",
            dist_info_checked=0,
            records_checked=0,
            requires_dist_checked=0,
            entry_points_checked=0,
            witness={
                "detail": "archive_expansion_limit_exceeded",
                "hint": _format_bomb_hint_py(max_arc),
                "max_archive_bytes": max_arc,
            },
        )

    try:
        members = _parse_ir_members_py(ir)
    except ValueError as exc:
        return _make_pb_resp(
            artifact_sha256=artifact_sha256,
            input_sha256=_compute_pb_malformed_sha(artifact_sha256),
            verdict="BLACK",
            reason_code="BLACK_MALFORMED_PAYLOAD_IR",
            dist_info_checked=0,
            records_checked=0,
            requires_dist_checked=0,
            entry_points_checked=0,
            witness={"decode_error": str(exc)},
        )

    return _prove_pip_bridge_resolved(
        artifact_sha256=artifact_sha256,
        conda_subdir=conda_subdir,
        conda_noarch=conda_noarch,
        conda_depends=conda_depends,
        has_conda_index=has_conda_index,
        name_aliases=name_aliases,
        python_min=python_min,
        strict_record=strict_record,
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


def _try_direct_rust_pip_bridge(
    archive_path: Path,
    *,
    name_aliases: dict[str, str],
    python_min: str,
    strict_record: bool,
    max_archive_bytes: int,
    max_expansion_ratio: int,
) -> dict[str, Any] | None:
    if find_worker_binary() is None:
        return None
    magic = _peek_magic(archive_path)
    if magic.startswith((b"BZh", b"\xfd7zXZ\x00")):
        return None
    req: dict[str, Any] = {
        "cmd": "prove_pip_bridge",
        "archive_path": str(archive_path),
        "name_aliases": name_aliases,
        "python_min": python_min,
        "strict_record": strict_record,
        "max_archive_bytes": max_archive_bytes,
        "max_expansion_ratio": max_expansion_ratio,
    }
    try:
        return call_rust_worker(req, timeout=60.0)
    except ValueError as exc:
        msg = str(exc)
        if "UNSUPPORTED_ARCHIVE_COMPRESSION" in msg or "unknown cmd" in msg:
            return None
        raise


def _prove_pip_bridge_archive(
    source: Path | bytes,
    *,
    name_aliases: dict[str, str],
    python_min: str,
    strict_record: bool,
    max_archive_bytes: int,
    max_expansion_ratio: int,
    use_rust: bool,
) -> dict[str, Any]:
    if isinstance(source, Path):
        if value_has_bidi_or_nul(str(source)):
            raise ValueError("REJECTED_BIDI_OR_NUL")
        _assert_regular_if_exists(source)
    if value_has_bidi_or_nul(python_min) or value_has_bidi_or_nul(name_aliases):
        raise ValueError("REJECTED_BIDI_OR_NUL")

    if use_rust:
        if isinstance(source, Path):
            direct = _try_direct_rust_pip_bridge(
                source,
                name_aliases=name_aliases,
                python_min=python_min,
                strict_record=strict_record,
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
                direct = _try_direct_rust_pip_bridge(
                    Path(tmp_arc),
                    name_aliases=name_aliases,
                    python_min=python_min,
                    strict_record=strict_record,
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
        return _make_pb_resp(
            artifact_sha256=pre_art_sha,
            input_sha256=_compute_pb_pre_ir_sha(
                pre_art_sha, name_aliases, python_min, strict_record
            ),
            verdict="BLACK",
            reason_code="BLACK_DECOMPRESSION_BOMB",
            dist_info_checked=0,
            records_checked=0,
            requires_dist_checked=0,
            entry_points_checked=0,
            witness={
                "detail": str(exc),
                "hint": _format_bomb_hint_py(max_archive_bytes),
                "max_archive_bytes": max_archive_bytes,
            },
        )
    except _ArchiveEscapeError as exc:
        rc = "BLACK_ESCAPING_LINK" if exc.link_target else "BLACK_UNSAFE_MEMBER_PATH"
        w: dict[str, Any] = {"member": exc.member}
        if exc.link_target:
            w["link_target"] = exc.link_target
        return _make_pb_resp(
            artifact_sha256=pre_art_sha,
            input_sha256=_compute_pb_pre_ir_sha(
                pre_art_sha, name_aliases, python_min, strict_record
            ),
            verdict="BLACK",
            reason_code=rc,
            dist_info_checked=0,
            records_checked=0,
            requires_dist_checked=0,
            entry_points_checked=0,
            witness=w,
        )
    except (
        tarfile.TarError,
        zipfile.BadZipFile,
        lzma.LZMAError,
        zlib.error,
        EOFError,
        OSError,
    ):
        return _make_pb_resp(
            artifact_sha256=pre_art_sha,
            input_sha256=_compute_pb_pre_ir_sha(
                pre_art_sha, name_aliases, python_min, strict_record
            ),
            verdict="BLACK",
            reason_code="BLACK_MALFORMED_ARCHIVE",
            dist_info_checked=0,
            records_checked=0,
            requires_dist_checked=0,
            entry_points_checked=0,
            witness={"detail": "malformed_archive"},
        )

    index_doc = bundle.conda_meta.get("index") if bundle.is_conda else None
    conda_subdir = ""
    conda_noarch = ""
    conda_depends: list[str] = []
    if isinstance(index_doc, dict):
        conda_subdir = str(index_doc.get("subdir", "") or "")
        conda_noarch = str(index_doc.get("noarch", "") or "")
        raw_deps = index_doc.get("depends", [])
        if isinstance(raw_deps, list):
            conda_depends = [str(d) for d in raw_deps if isinstance(d, str)]

    arena_path, compact_members, arena_bytes_written = _write_binary_arena(bundle.members)
    try:
        arena_cap = min(MAX_TRUSTED_ARCHIVE_BYTES, max(max_archive_bytes, arena_bytes_written))
        ir: dict[str, Any] = {
            "cmd": "prove_pip_bridge",
            "arena_path": arena_path,
            "max_archive_bytes": arena_cap,
            "artifact_sha256": bundle.artifact_sha256,
            "name_aliases": name_aliases,
            "python_min": python_min,
            "strict_record": strict_record,
            "members": compact_members,
        }
        if bundle.is_conda:
            ir["conda_index"] = {
                "subdir": conda_subdir,
                "noarch": conda_noarch,
                "depends": conda_depends,
            }
        wire_size = len(canonical_json(ir).encode("utf-8"))
        effective_rust = use_rust and (wire_size <= MAX_STDIN_BYTES)
        wire_cap = max(MAX_STDIN_BYTES, wire_size + 4096)
        try:
            return invoke_kernel(
                ir,
                _python_prove_pip_bridge,
                use_rust=effective_rust,
                max_wire_bytes=wire_cap,
            )
        except ValueError as exc:
            if "unknown cmd" in str(exc):
                return _python_prove_pip_bridge(ir)
            raise
    finally:
        with contextlib.suppress(OSError):
            os.unlink(arena_path)


@invariant_contract(
    "archive_bytes <= 1073741824 and member_expansion_ratio <= cap and pip_bridge_consistent",
    max_bytes=MAX_TRUSTED_ARCHIVE_BYTES,
)
@rule_contract(
    "WHITE iff dist_info_valid and record_verified and deps_bisimular "
    "and entry_points_closed and cfep25_pure else BLACK",
    max_bytes=MAX_TRUSTED_ARCHIVE_BYTES,
)
def prove_pip_bridge(
    archive_or_manifest: bytes | Path | str | dict[str, Any],
    *,
    name_aliases: dict[str, str] | None = None,
    python_min: str = "",
    strict_record: bool = True,
    max_archive_bytes: int = MAX_ARCHIVE_BYTES,
    max_expansion_ratio: int = MAX_EXPANSION_RATIO,
    use_rust: bool = True,
) -> dict[str, Any]:
    """Prove Conda-Pip metadata bridge, RECORD integrity, entry-point & CFEP-25 purity."""
    if max_archive_bytes < 1 or max_archive_bytes > MAX_TRUSTED_ARCHIVE_BYTES:
        raise ValueError(
            f"max_archive_bytes must be in [1, {MAX_TRUSTED_ARCHIVE_BYTES}], "
            f"got {max_archive_bytes}"
        )
    if max_expansion_ratio < 1:
        raise ValueError(f"max_expansion_ratio must be >= 1, got {max_expansion_ratio}")

    norm_aliases = _normalize_aliases(name_aliases)

    if isinstance(archive_or_manifest, dict):
        if "arena_path" in archive_or_manifest:
            raise ValueError("REJECTED_EXTERNAL_ARENA_PATH")
        if archive_or_manifest.get("archive_path"):
            arc_path = Path(str(archive_or_manifest["archive_path"]))
            merged_aliases = _normalize_aliases(
                archive_or_manifest.get("name_aliases")
                if not norm_aliases
                and isinstance(archive_or_manifest.get("name_aliases"), dict)
                else norm_aliases
            )
            return _prove_pip_bridge_archive(
                arc_path,
                name_aliases=merged_aliases,
                python_min=python_min or str(archive_or_manifest.get("python_min", "") or ""),
                strict_record=bool(
                    archive_or_manifest.get("strict_record", strict_record)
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
        ir["cmd"] = "prove_pip_bridge"
        if norm_aliases:
            ir["name_aliases"] = norm_aliases
        else:
            ir["name_aliases"] = _normalize_aliases(
                ir.get("name_aliases") if isinstance(ir.get("name_aliases"), dict) else None
            )
        if python_min:
            ir["python_min"] = python_min
        else:
            ir.setdefault("python_min", "")
        ir["strict_record"] = bool(ir.get("strict_record", strict_record))
        ir.setdefault("max_archive_bytes", max_archive_bytes)
        ir.setdefault("artifact_sha256", "")
        wire_size = len(canonical_json(ir).encode("utf-8"))
        effective_rust = use_rust and (wire_size <= MAX_STDIN_BYTES)
        wire_cap = max(MAX_STDIN_BYTES, max_archive_bytes * 2 + 1_048_576)
        try:
            return invoke_kernel(
                ir,
                _python_prove_pip_bridge,
                use_rust=effective_rust,
                max_wire_bytes=wire_cap,
            )
        except ValueError as exc:
            if "unknown cmd" in str(exc):
                return _python_prove_pip_bridge(ir)
            raise

    src: Path | bytes = (
        Path(archive_or_manifest) if isinstance(archive_or_manifest, str) else archive_or_manifest
    )
    return _prove_pip_bridge_archive(
        src,
        name_aliases=norm_aliases,
        python_min=python_min,
        strict_record=strict_record,
        max_archive_bytes=max_archive_bytes,
        max_expansion_ratio=max_expansion_ratio,
        use_rust=use_rust,
    )


register_python_fallback("prove_pip_bridge", _python_prove_pip_bridge)
