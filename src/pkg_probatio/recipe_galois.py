"""Polyglot 4-stratum (BUILD/HOST/RUN/RUN_CONSTRAINED) Galois closure & QuickXplain MUS prover."""

from __future__ import annotations

import functools
import json
import os
from collections import deque
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from pkg_probatio.conda_adapter import (
    convert_conda_matchspec,
    is_platform_specific_selector,
    read_regular_text_file,
    render_conda_recipe,
)
from pkg_probatio.contracts import (
    MAX_CONSTRAINTS,
    MAX_STDIN_BYTES,
    canonical_json,
    finalize_receipt,
    invariant_contract,
    rule_contract,
    sha256_text,
)
from pkg_probatio.rust_bridge import invoke_kernel, register_python_fallback

RECEIPT_SCHEMA_VERSION = "probatio-receipt/v2"

ALLOWLISTED_RECIPE_IR_KEYS: frozenset[str] = frozenset(
    {
        "cmd",
        "ecosystem",
        "name",
        "version",
        "build_triple",
        "target_triples",
        "noarch",
        "has_compiler_macro",
        "check_cross_stratum",
        "allow_cross_stratum_disjoint",
        "ignore_run_exports",
        "ignore_run_exports_from",
        "unresolved_macros",
        "constraints",
        "edges",
        "run_exports",
        "outputs",
        "solver_facts",
        "build_tags",
    }
)

ALLOWLISTED_OUTPUT_IR_KEYS: frozenset[str] = frozenset(
    {
        "name",
        "version",
        "noarch",
        "skip",
        "has_compiler_macro",
        "check_cross_stratum",
        "allow_cross_stratum_disjoint",
        "ignore_run_exports",
        "ignore_run_exports_from",
        "unresolved_macros",
        "constraints",
        "edges",
        "run_exports",
        "solver_facts",
        "build_tags",
    }
)

_ALLOWLISTED_SOLVER_FACT_KEYS: frozenset[str] = frozenset(
    {"satisfiable", "conflicts", "resolved"}
)

SUPPORTED_ECOSYSTEMS: tuple[str, ...] = (
    "conda",
    "rattler",
    "nix",
    "homebrew",
    "deb",
    "rpm",
    "apk",
    "pep517",
    "cargo",
    "npm",
    "maven",
    "cmake",
    "meson",
    "bazel",
    "conan",
    "vcpkg",
)

_DYNAMIC_MACRO_MARKERS: tuple[str, ...] = (
    "{{",
    "${{",
    "%{",
    "$((",
    "%lua:",
    "builtins.fetch",
    "load_setup_py_data",
    "load_file_regex",
    "environ.get",
    "ev" + "al(",
)

_COMPILED_TOOLCHAIN_PREFIXES: tuple[str, ...] = (
    "gcc_",
    "gxx_",
    "clang_",
    "clangxx_",
    "vs2015_",
    "vs2017_",
    "vs2019_",
    "vs2022_",
    "rust_",
    "rust-nightly_",
    "gfortran_",
    "flang_",
    "cuda-nvcc",
    "m2w64-toolchain",
    "ucrt64-gcc-toolchain",
    "sysroot_",
    "macosx_deployment_target_",
    "vs_win-",
)

_OP_TOKENS: tuple[str, ...] = (">=", "<=", "!=", "==", ">", "<")


@dataclass(frozen=True, order=True)
class ParsedVer:
    """Total-order parsed version tuple matching rust/src/recipe.rs."""

    epoch: int
    segments: tuple[int, ...]
    pre_rank: int
    pre_label: str
    pre_num: int


@dataclass(frozen=True)
class Clause:
    """Normalized version constraint clause."""

    id: str
    stratum: str
    pkg: str
    op: str
    ver: str
    scheme: str
    selector: str


@dataclass(frozen=True)
class _UnitEvalResult:
    verdict: str
    reason_code: str
    failing_triple: str
    mus: list[str]
    witness: dict[str, Any]
    solver_facts_checked: bool = False


@functools.lru_cache(maxsize=4096)
def parse_version(raw: str) -> ParsedVer:
    """Parse an ecosystem version string with epoch, segments, prerelease, and post tags."""
    without_local = raw.strip().split("+", 1)[0]
    epoch, rest = _split_epoch(without_local)
    num_part, suffix_part = _split_numeric_prefix(rest)
    segs = [int(s) for s in num_part.split(".") if s]
    while len(segs) > 1 and segs[-1] == 0:
        segs.pop()
    if not segs:
        segs = [0]
    pre_rank, pre_label, pre_num = _parse_suffix(suffix_part)
    return ParsedVer(epoch, tuple(segs), pre_rank, pre_label, pre_num)


def _split_epoch(text: str) -> tuple[int, str]:
    for sep in (":", "!"):
        if sep in text:
            left, right = text.split(sep, 1)
            if left.isdigit():
                return int(left), right
    return 0, text


def _split_numeric_prefix(text: str) -> tuple[str, str]:
    idx = 0
    while idx < len(text) and (text[idx].isdigit() or text[idx] == "."):
        idx += 1
    num = text[:idx].rstrip(".")
    return num, text[len(num) :]


def _parse_suffix(raw: str) -> tuple[int, str, int]:
    clean = raw.lstrip(".-_").lower()
    if not clean:
        return 0, "", 0
    idx = 0
    while idx < len(clean) and clean[idx].isalpha():
        idx += 1
    tag = clean[:idx]
    digits = "".join(ch for ch in clean[idx:] if ch.isdigit())
    num = int(digits) if digits else 0
    tag_map: dict[str, tuple[int, str]] = {
        "dev": (-2, "dev"),
        "a": (-1, "alpha"),
        "alpha": (-1, "alpha"),
        "b": (-1, "beta"),
        "beta": (-1, "beta"),
        "c": (-1, "rc"),
        "rc": (-1, "rc"),
        "pre": (-1, "rc"),
        "post": (1, "post"),
        "p": (1, "post"),
        "r": (1, "post"),
    }
    rank, canonical = tag_map.get(tag, (-1, tag))
    return rank, canonical, num


def selector_matches(selector: str, build_triple: str, target_triple: str) -> bool:
    """Evaluate a static target-triple selector expression deterministically."""
    s = selector.strip()
    if not s or s in ("*", "all"):
        return True
    if "||" in s:
        return any(selector_matches(part, build_triple, target_triple) for part in s.split("||"))
    if "&&" in s:
        return all(
            _eval_selector_lit(part.strip(), build_triple, target_triple) for part in s.split("&&")
        )
    return _eval_selector_lit(s, build_triple, target_triple)


def _eval_selector_lit(lit: str, build_triple: str, target_triple: str) -> bool:
    if lit.startswith("!"):
        return not _eval_selector_atom(lit[1:].strip(), build_triple, target_triple)
    if lit.startswith("not "):
        return not _eval_selector_atom(lit[4:].strip(), build_triple, target_triple)
    return _eval_selector_atom(lit, build_triple, target_triple)


def _eval_selector_atom(atom: str, build_triple: str, target_triple: str) -> bool:
    if atom in ("cross", "build_platform != target_platform"):
        return build_triple != target_triple
    if atom in ("native", "build_platform == target_platform"):
        return build_triple == target_triple
    if atom == "unix":
        return any(tok in target_triple for tok in ("linux", "osx", "macos", "freebsd"))
    if atom in ("win", "windows"):
        return "win" in target_triple
    if atom in ("osx", "macos"):
        return any(tok in target_triple for tok in ("osx", "macos", "darwin"))
    if atom == "linux":
        return "linux" in target_triple
    if atom in ("arm64", "aarch64"):
        return "aarch64" in target_triple or "arm64" in target_triple
    if atom == "linux64":
        return "linux" in target_triple and (
            "x86_64" in target_triple or target_triple == "linux-64"
        )
    if atom == "osx64":
        return ("osx" in target_triple or "macos" in target_triple) and (
            "x86_64" in target_triple or target_triple == "osx-64"
        )
    if atom == "win64":
        return "win" in target_triple and ("x86_64" in target_triple or target_triple == "win-64")
    return target_triple == atom or atom in target_triple


_PreparedClause = tuple[int, str, ParsedVer]


def _prepare_clauses(clauses: list[Clause]) -> tuple[list[_PreparedClause], int]:
    group_ids: dict[tuple[str, str], int] = {}
    prepared: list[_PreparedClause] = []
    for c in clauses:
        key = (c.stratum, c.pkg)
        gid = group_ids.get(key)
        if gid is None:
            gid = len(group_ids)
            group_ids[key] = gid
        prepared.append((gid, c.op, parse_version(c.ver)))
    return prepared, len(group_ids)


def _is_prepared_single_group_sat(
    prepared: list[_PreparedClause],
    indices: list[int] | None = None,
) -> bool:
    lower: tuple[ParsedVer, bool] | None = None
    upper: tuple[ParsedVer, bool] | None = None
    excluded: set[ParsedVer] | None = None
    seq = range(len(prepared)) if indices is None else indices
    for idx in seq:
        _, op, v = prepared[idx]
        if op == ">=":
            lower = _tighten_bound(lower, (v, True), is_lower=True)
        elif op == ">":
            lower = _tighten_bound(lower, (v, False), is_lower=True)
        elif op == "<=":
            upper = _tighten_bound(upper, (v, True), is_lower=False)
        elif op == "<":
            upper = _tighten_bound(upper, (v, False), is_lower=False)
        elif op == "==":
            lower = _tighten_bound(lower, (v, True), is_lower=True)
            upper = _tighten_bound(upper, (v, True), is_lower=False)
        elif op == "!=":
            if excluded is None:
                excluded = {v}
            else:
                excluded.add(v)
        else:
            return False
    if lower is None or upper is None:
        return True
    lv, linc = lower
    uv, uinc = upper
    if lv < uv:
        return True
    return lv == uv and linc and uinc and (excluded is None or lv not in excluded)


class _SatScratch:
    __slots__ = ("lowers", "uppers", "excludeds", "seen_mask", "touched")

    def __init__(self, num_groups: int) -> None:
        self.lowers: list[tuple[ParsedVer, bool] | None] = [None] * num_groups
        self.uppers: list[tuple[ParsedVer, bool] | None] = [None] * num_groups
        self.excludeds: list[set[ParsedVer] | None] = [None] * num_groups
        self.seen_mask: list[bool] = [False] * num_groups
        self.touched: list[int] = []

    def reset(self) -> None:
        for gid in self.touched:
            self.lowers[gid] = None
            self.uppers[gid] = None
            self.excludeds[gid] = None
            self.seen_mask[gid] = False
        self.touched.clear()


def _is_indices_sat(
    prepared: list[_PreparedClause],
    num_groups: int,
    indices: list[int],
    scratch: _SatScratch | None = None,
) -> bool:
    if num_groups <= 1:
        return _is_prepared_single_group_sat(prepared, indices)
    sc = _SatScratch(num_groups) if scratch is None else scratch
    sc.reset()
    lowers = sc.lowers
    uppers = sc.uppers
    excludeds = sc.excludeds
    seen_mask = sc.seen_mask
    touched = sc.touched
    for idx in indices:
        gid, op, v = prepared[idx]
        if not seen_mask[gid]:
            seen_mask[gid] = True
            touched.append(gid)
        if op == ">=":
            lowers[gid] = _tighten_bound(lowers[gid], (v, True), is_lower=True)
        elif op == ">":
            lowers[gid] = _tighten_bound(lowers[gid], (v, False), is_lower=True)
        elif op == "<=":
            uppers[gid] = _tighten_bound(uppers[gid], (v, True), is_lower=False)
        elif op == "<":
            uppers[gid] = _tighten_bound(uppers[gid], (v, False), is_lower=False)
        elif op == "==":
            lowers[gid] = _tighten_bound(lowers[gid], (v, True), is_lower=True)
            uppers[gid] = _tighten_bound(uppers[gid], (v, True), is_lower=False)
        elif op == "!=":
            ex = excludeds[gid]
            if ex is None:
                excludeds[gid] = {v}
            else:
                ex.add(v)
        else:
            return False
    for gid in touched:
        lo = lowers[gid]
        hi = uppers[gid]
        if lo is None or hi is None:
            continue
        lv, linc = lo
        uv, uinc = hi
        if lv < uv:
            continue
        ex = excludeds[gid]
        if not (lv == uv and linc and uinc and (ex is None or lv not in ex)):
            return False
    return True


def is_clauses_sat(clauses: list[Clause]) -> bool:
    """Return True iff every (stratum, pkg) interval constraint group has a solution."""
    if not clauses:
        return True
    prepared, num_groups = _prepare_clauses(clauses)
    if num_groups == 1:
        return _is_prepared_single_group_sat(prepared)
    return _is_indices_sat(prepared, num_groups, list(range(len(prepared))))


def _tighten_bound(
    cur: tuple[ParsedVer, bool] | None,
    cand: tuple[ParsedVer, bool],
    *,
    is_lower: bool,
) -> tuple[ParsedVer, bool]:
    if cur is None:
        return cand
    cv, cinc = cur
    if (cand[0] > cv) if is_lower else (cand[0] < cv):
        return cand
    if cand[0] == cv:
        return (cv, cinc and cand[1])
    return cur


def _qx_rec_idx(
    prepared: list[_PreparedClause],
    num_groups: int,
    bg: list[int],
    has_delta: bool,
    cands: list[int],
    scratch: _SatScratch | None,
) -> list[int]:
    if has_delta and not _is_indices_sat(prepared, num_groups, bg, scratch):
        return []
    if len(cands) <= 1:
        return list(cands)
    mid = len(cands) // 2
    left, right = cands[:mid], cands[mid:]
    bg_len = len(bg)
    bg.extend(left)
    d2 = _qx_rec_idx(prepared, num_groups, bg, bool(left), right, scratch)
    del bg[bg_len:]
    bg.extend(d2)
    d1 = _qx_rec_idx(prepared, num_groups, bg, bool(d2), left, scratch)
    del bg[bg_len:]
    return d1 + d2


def quickxplain(clauses: list[Clause]) -> list[Clause]:
    """Compute a deterministic Minimal Unsatisfiable Subset (MUS*) via QuickXplain."""
    if not clauses:
        return []
    prepared, num_groups = _prepare_clauses(clauses)
    all_idx = list(range(len(clauses)))
    scratch = _SatScratch(num_groups) if num_groups > 1 else None
    if _is_indices_sat(prepared, num_groups, all_idx, scratch):
        return []
    mus_idx = _qx_rec_idx(prepared, num_groups, [], False, all_idx, scratch)
    return [clauses[i] for i in mus_idx]


def _quickxplain_single_group_ids(clauses: list[Clause]) -> list[str]:
    prepared: list[_PreparedClause] = [(0, c.op, parse_version(c.ver)) for c in clauses]
    all_idx = list(range(len(clauses)))
    if _is_prepared_single_group_sat(prepared, all_idx):
        return []
    mus_idx = _qx_rec_idx(prepared, 1, [], False, all_idx, None)
    return [clauses[i].id for i in mus_idx]


def _is_single_group_clauses_sat(clauses: list[Clause]) -> bool:
    prepared: list[_PreparedClause] = [(0, c.op, parse_version(c.ver)) for c in clauses]
    return _is_prepared_single_group_sat(prepared)


def _collect_macros(ir: dict[str, Any], clauses: list[Clause]) -> list[str]:
    found: set[str] = {str(x) for x in ir.get("unresolved_macros", [])}
    candidates = [str(ir.get("version", ""))]
    for c in clauses:
        candidates.extend((c.pkg, c.ver, c.selector))
    for e in ir.get("edges", []):
        candidates.extend(
            (str(e.get("src", "")), str(e.get("dst", "")), str(e.get("selector", "")))
        )
    for text in candidates:
        if any(m in text for m in _DYNAMIC_MACRO_MARKERS):
            found.add(text)
    return sorted(found)


def _detect_cycle(edges: list[dict[str, Any]]) -> list[str] | None:
    adj: dict[str, list[str]] = {}
    nodes: set[str] = set()
    for e in edges:
        u = f"{e.get('src_stratum', '')}:{e.get('src', '')}"
        v = f"{e.get('dst_stratum', '')}:{e.get('dst', '')}"
        nodes.update((u, v))
        adj.setdefault(u, []).append(v)
    state: dict[str, int] = {}
    stack: list[str] = []
    for n in sorted(nodes):
        if state.get(n, 0) == 0:
            cyc = _dfs_cycle(n, adj, state, stack)
            if cyc is not None:
                return cyc
    return None


def _dfs_cycle(
    u: str,
    adj: dict[str, list[str]],
    state: dict[str, int],
    stack: list[str],
) -> list[str] | None:
    state[u] = 1
    stack.append(u)
    for v in adj.get(u, []):
        st = state.get(v, 0)
        if st == 1:
            idx = stack.index(v)
            return [*stack[idx:], v]
        if st == 0:
            cyc = _dfs_cycle(v, adj, state, stack)
            if cyc is not None:
                return cyc
    stack.pop()
    state[u] = 2
    return None


def _find_build_to_run_leak(edges: list[dict[str, Any]]) -> list[str] | None:
    adj: dict[tuple[str, str], list[tuple[str, str]]] = {}
    starts: set[tuple[str, str]] = set()
    for e in edges:
        if bool(e.get("explicit_allow", False)):
            continue
        u = (str(e.get("src_stratum", "")), str(e.get("src", "")))
        v = (str(e.get("dst_stratum", "")), str(e.get("dst", "")))
        if u[0] == "BUILD":
            starts.add(u)
        adj.setdefault(u, []).append(v)
    queue: deque[tuple[tuple[str, str], list[str]]] = deque()
    seen: set[tuple[str, str]] = set()
    for s in sorted(starts):
        seen.add(s)
        queue.append((s, [f"{s[1]}({s[0]})"]))
    while queue:
        curr, path = queue.popleft()
        for nxt in adj.get(curr, []):
            next_path = [*path, f"{nxt[1]}({nxt[0]})"]
            if nxt[0] == "RUN":
                return next_path
            if nxt not in seen:
                seen.add(nxt)
                queue.append((nxt, next_path))
    return None


def _find_cross_arch_contamination(edges: list[dict[str, Any]], is_cross: bool) -> str | None:
    if not is_cross:
        return None
    for e in edges:
        ss = str(e.get("src_stratum", ""))
        ds = str(e.get("dst_stratum", ""))
        kind = str(e.get("kind", ""))
        if (ss == "HOST" and ds == "BUILD") or (ss == "BUILD" and ds == "HOST" and kind == "exec"):
            return f"{e.get('src', '')}({ss}) -> {e.get('dst', '')}({ds}) [{kind}]"
    return None


def _check_cross_scheme_coercion(clauses: list[Clause]) -> str | None:
    schemes: dict[tuple[str, str], str] = {}
    for c in clauses:
        if not c.scheme or c.scheme == "generic":
            continue
        key = (c.stratum, c.pkg)
        prev = schemes.get(key)
        if prev is not None and prev != c.scheme:
            return f"{key[0]}:{key[1]}: {prev} vs {c.scheme}"
        schemes[key] = c.scheme
    return None


def _is_compiled_toolchain_pkg(pkg: str) -> bool:
    low = pkg.strip().lower()
    return low.startswith(_COMPILED_TOOLCHAIN_PREFIXES)


def _check_noarch_purity(
    noarch: str,
    has_compiler_macro: bool,
    clauses: list[Clause],
    edges: list[dict[str, Any]],
) -> dict[str, Any] | None:
    if noarch not in ("python", "generic"):
        return None
    if has_compiler_macro:
        return {
            "noarch": noarch,
            "contamination_kind": "compiler_macro",
            "detail": "compiler() macro used in noarch recipe",
        }
    for c in clauses:
        if _is_compiled_toolchain_pkg(c.pkg):
            return {
                "noarch": noarch,
                "contamination_kind": "compiled_toolchain",
                "pkg": c.pkg,
                "stratum": c.stratum,
            }
    for c in clauses:
        if c.stratum in ("HOST", "RUN", "RUN_CONSTRAINED") and is_platform_specific_selector(
            c.selector
        ):
            return {
                "noarch": noarch,
                "contamination_kind": "platform_selector",
                "pkg": c.pkg,
                "stratum": c.stratum,
                "selector": c.selector,
            }
    for e in edges:
        sel = str(e.get("selector", ""))
        if is_platform_specific_selector(sel):
            edge_desc = (
                f"{e.get('src', '')}({e.get('src_stratum', '')}) -> "
                f"{e.get('dst', '')}({e.get('dst_stratum', '')})"
            )
            return {
                "noarch": noarch,
                "contamination_kind": "platform_selector_edge",
                "edge": edge_desc,
                "selector": sel,
            }
    return None


def _build_galois_clauses(
    active: list[Clause],
    exports: list[dict[str, Any]],
    *,
    noarch: str = "",
    ignore_run_exports: set[str] | None = None,
    ignore_run_exports_from: set[str] | None = None,
) -> tuple[list[Clause], str | None]:
    is_noarch = noarch in ("python", "generic")
    ign_pkgs = ignore_run_exports or set()
    ign_from = ignore_run_exports_from or set()
    build_pkgs = {c.pkg for c in active if c.stratum == "BUILD"}
    host_pkgs = {c.pkg for c in active if c.stratum == "HOST"}
    extra: list[Clause] = []
    for re_item in exports:
        pkg = str(re_item.get("pkg", ""))
        source_pkg = str(re_item.get("source_pkg", "")) or pkg
        strength = str(re_item.get("strength", "")).lower() or "weak"
        if strength not in ("weak", "strong", "noarch"):
            strength = "weak"

        in_build = source_pkg in build_pkgs
        in_host = source_pkg in host_pkgs
        applies_build = strength == "strong" and in_build
        applies_host = in_host
        if not (applies_build or applies_host):
            continue
        if bool(re_item.get("ignore", False)):
            return [], f"ignored run_exports on HOST package {pkg}"
        if pkg in ign_pkgs or source_pkg in ign_from:
            continue
        if is_noarch and strength != "noarch":
            continue
        if strength == "noarch" and not is_noarch:
            continue

        target_strata: list[str] = []
        if applies_build:
            target_strata.extend(("HOST", "RUN"))
        elif applies_host:
            target_strata.append("RUN")

        scheme = str(re_item.get("scheme", ""))
        min_v = str(re_item.get("min_ver", ""))
        max_v = str(re_item.get("max_ver", ""))
        for target_stratum in target_strata:
            id_prefix = f"galois:{pkg}:host" if target_stratum == "HOST" else f"galois:{pkg}"
            if min_v:
                op = ">=" if bool(re_item.get("min_inc", True)) else ">"
                extra.append(Clause(f"{id_prefix}:min", target_stratum, pkg, op, min_v, scheme, ""))
            if max_v:
                op = "<=" if bool(re_item.get("max_inc", False)) else "<"
                extra.append(Clause(f"{id_prefix}:max", target_stratum, pkg, op, max_v, scheme, ""))
    return extra, None


def _check_run_constrained(
    active_clauses: list[Clause],
    triple: str,
) -> _UnitEvalResult | None:
    rc_clauses = [c for c in active_clauses if c.stratum == "RUN_CONSTRAINED"]
    if not rc_clauses:
        return None
    if not is_clauses_sat(rc_clauses):
        mus = [c.id for c in quickxplain(rc_clauses)]
        return _UnitEvalResult(
            "BLACK",
            "BLACK_RUN_CONSTRAINED_CONFLICT",
            triple,
            mus,
            {"mus_size": len(mus), "strata": ["RUN_CONSTRAINED"]},
        )
    run_by_pkg: dict[str, list[Clause]] = {}
    rc_by_pkg: dict[str, list[Clause]] = {}
    for c in active_clauses:
        if c.stratum == "RUN":
            run_by_pkg.setdefault(c.pkg, []).append(c)
        elif c.stratum == "RUN_CONSTRAINED":
            rc_by_pkg.setdefault(c.pkg, []).append(c)
    for pkg in sorted(set(run_by_pkg) & set(rc_by_pkg)):
        combined = [*run_by_pkg[pkg], *rc_by_pkg[pkg]]
        if not _is_single_group_clauses_sat(combined):
            mus = _quickxplain_single_group_ids(combined)
            return _UnitEvalResult(
                "BLACK",
                "BLACK_RUN_CONSTRAINED_CONFLICT",
                triple,
                mus,
                {
                    "conflict_pkg": pkg,
                    "strata": ["RUN", "RUN_CONSTRAINED"],
                    "mus_size": len(mus),
                },
            )
    return None


def _check_cross_stratum_host_run(
    active_clauses: list[Clause],
    triple: str,
    *,
    check_cross_stratum: bool,
    allow_disjoint: set[str],
) -> _UnitEvalResult | None:
    if not check_cross_stratum:
        return None
    host_by_pkg: dict[str, list[Clause]] = {}
    run_by_pkg: dict[str, list[Clause]] = {}
    for c in active_clauses:
        if c.stratum == "HOST":
            host_by_pkg.setdefault(c.pkg, []).append(c)
        elif c.stratum == "RUN":
            run_by_pkg.setdefault(c.pkg, []).append(c)
    for pkg in sorted(set(host_by_pkg) & set(run_by_pkg)):
        if pkg in allow_disjoint:
            continue
        combined = [*host_by_pkg[pkg], *run_by_pkg[pkg]]
        if not _is_single_group_clauses_sat(combined):
            mus = _quickxplain_single_group_ids(combined)
            return _UnitEvalResult(
                "BLACK",
                "BLACK_CROSS_STRATUM_CONFLICT",
                triple,
                mus,
                {
                    "conflict_pkg": pkg,
                    "strata": ["HOST", "RUN"],
                    "mus_size": len(mus),
                },
            )
    return None


def _check_solver_facts(
    solver_facts: dict[str, Any],
    triples: list[str],
    triple_active_clauses: list[list[Clause]],
) -> _UnitEvalResult | None:
    if not bool(solver_facts.get("satisfiable", True)):
        conflicts = [str(x) for x in solver_facts.get("conflicts", [])]
        return _UnitEvalResult(
            "BLACK",
            "BLACK_SOLVER_FACTS_UNSAT",
            "",
            [],
            {
                "closure_proven": True,
                "solver_satisfiable": False,
                "solver_conflicts": conflicts,
            },
            solver_facts_checked=True,
        )
    resolved = solver_facts.get("resolved")
    if not isinstance(resolved, dict):
        return None
    for triple, active_clauses in zip(triples, triple_active_clauses, strict=True):
        for raw_stratum in sorted(resolved):
            stratum_map = resolved[raw_stratum]
            if not isinstance(stratum_map, dict):
                continue
            stratum = str(raw_stratum).upper()
            for pkg in sorted(stratum_map):
                ver = str(stratum_map[pkg])
                relevant = [
                    c
                    for c in active_clauses
                    if c.pkg == pkg
                    and (
                        c.stratum == stratum
                        or (stratum == "RUN" and c.stratum == "RUN_CONSTRAINED")
                    )
                ]
                if not relevant:
                    continue
                pin_clause = Clause(f"solver:{stratum}:{pkg}", stratum, pkg, "==", ver, "", "")
                check_set = [*relevant, pin_clause]
                if not _is_single_group_clauses_sat(check_set):
                    mus = _quickxplain_single_group_ids(check_set)
                    return _UnitEvalResult(
                        "BLACK",
                        "BLACK_SOLVER_FACTS_UNSAT",
                        triple,
                        mus,
                        {
                            "closure_proven": True,
                            "solver_satisfiable": True,
                            "violating_stratum": stratum,
                            "violating_pkg": pkg,
                            "resolved_version": ver,
                            "mus_size": len(mus),
                        },
                        solver_facts_checked=True,
                    )
    return None


def _parse_clauses_from_unit(unit: dict[str, Any]) -> list[Clause]:
    return [
        Clause(
            id=str(c.get("id", "")),
            stratum=str(c.get("stratum", "")),
            pkg=str(c.get("pkg", "")),
            op=str(c.get("op", "")),
            ver=str(c.get("ver", "")),
            scheme=str(c.get("scheme", "")),
            selector=str(c.get("selector", "")),
        )
        for c in unit.get("constraints", [])
    ]


def _evaluate_unit_py(
    unit: dict[str, Any],
    *,
    build_triple: str,
    triples: list[str],
    default_check_cross: bool = True,
    default_allow_disjoint: set[str] | None = None,
    default_solver_facts: dict[str, Any] | None = None,
) -> _UnitEvalResult:
    clauses = _parse_clauses_from_unit(unit)
    edges = [dict(e) for e in unit.get("edges", [])]
    exports = [dict(r) for r in unit.get("run_exports", [])]
    noarch = str(unit.get("noarch", "")).strip().lower()
    has_compiler_macro = bool(unit.get("has_compiler_macro", False))
    ignore_re = {str(x) for x in unit.get("ignore_run_exports", [])}
    ignore_from = {str(x) for x in unit.get("ignore_run_exports_from", [])}
    check_cross = bool(unit.get("check_cross_stratum", default_check_cross))
    allow_disjoint = (
        {str(x) for x in unit["allow_cross_stratum_disjoint"]}
        if "allow_cross_stratum_disjoint" in unit
        else set(default_allow_disjoint or set())
    )
    sf_raw = unit.get("solver_facts")
    solver_facts: dict[str, Any] | None = (
        dict(sf_raw) if isinstance(sf_raw, dict) else default_solver_facts
    )

    macros = _collect_macros(unit, clauses)
    if macros:
        return _UnitEvalResult(
            "BLACK", "BLACK_UNRESOLVED_MACRO", "", [], {"unresolved_macros": macros}
        )
    if len(clauses) > MAX_CONSTRAINTS:
        return _UnitEvalResult(
            "BLACK", "BLACK_CONSTRAINT_BUDGET_EXCEEDED", "", [], {"constraint_count": len(clauses)}
        )
    cyc = _detect_cycle(edges)
    if cyc is not None:
        return _UnitEvalResult("BLACK", "BLACK_DEPENDENCY_CYCLE", "", [], {"cycle": cyc})
    mismatch = _check_cross_scheme_coercion(clauses)
    if mismatch is not None:
        return _UnitEvalResult(
            "BLACK", "BLACK_CROSS_SCHEME_COERCION", "", [], {"scheme_conflict": mismatch}
        )
    noarch_err = _check_noarch_purity(noarch, has_compiler_macro, clauses, edges)
    if noarch_err is not None:
        return _UnitEvalResult("BLACK", "BLACK_NOARCH_ARCH_CONTAMINATION", "", [], noarch_err)

    triple_active_clauses: list[list[Clause]] = []
    for triple in triples:
        act_edges = [
            e for e in edges if selector_matches(str(e.get("selector", "")), build_triple, triple)
        ]
        leak = _find_build_to_run_leak(act_edges)
        if leak is not None:
            return _UnitEvalResult(
                "BLACK", "BLACK_PHANTOM_BUILD_TO_RUN_LEAK", triple, [], {"leak_path": leak}
            )
        contam = _find_cross_arch_contamination(act_edges, build_triple != triple)
        if contam is not None:
            return _UnitEvalResult(
                "BLACK", "BLACK_CROSS_ARCH_HOST_IN_BUILD", triple, [], {"offending_edge": contam}
            )
        act_clauses = [c for c in clauses if selector_matches(c.selector, build_triple, triple)]
        extra, galois_err = _build_galois_clauses(
            act_clauses,
            exports,
            noarch=noarch,
            ignore_run_exports=ignore_re,
            ignore_run_exports_from=ignore_from,
        )
        if galois_err is not None:
            return _UnitEvalResult(
                "BLACK", "BLACK_GALOIS_CLOSURE_VIOLATION", triple, [], {"galois_error": galois_err}
            )
        act_clauses.extend(extra)
        scheme_err = _check_cross_scheme_coercion(act_clauses)
        if scheme_err is not None:
            return _UnitEvalResult(
                "BLACK", "BLACK_CROSS_SCHEME_COERCION", triple, [], {"scheme_conflict": scheme_err}
            )
        base_clauses = [c for c in act_clauses if c.stratum != "RUN_CONSTRAINED"]
        if not is_clauses_sat(base_clauses):
            mus = [c.id for c in quickxplain(base_clauses)]
            return _UnitEvalResult(
                "BLACK", "BLACK_UNSATISFIABLE_INTERVALS", triple, mus, {"mus_size": len(mus)}
            )
        rc_fail = _check_run_constrained(act_clauses, triple)
        if rc_fail is not None:
            return rc_fail
        cross_fail = _check_cross_stratum_host_run(
            act_clauses,
            triple,
            check_cross_stratum=check_cross,
            allow_disjoint=allow_disjoint,
        )
        if cross_fail is not None:
            return cross_fail
        triple_active_clauses.append(act_clauses)

    sf_checked = False
    if solver_facts is not None:
        sf_checked = True
        sf_fail = _check_solver_facts(solver_facts, triples, triple_active_clauses)
        if sf_fail is not None:
            return sf_fail

    witness: dict[str, Any] = {
        "checked_triples": len(triples),
        "closure_proven": True,
    }
    if sf_checked:
        witness["solver_facts_checked"] = True
    return _UnitEvalResult(
        "WHITE",
        "WHITE_RECIPE_GALOIS_PROVEN",
        "",
        [],
        witness,
        solver_facts_checked=sf_checked,
    )


def _make_recipe_resp(
    verdict: str,
    reason_code: str,
    failing_triple: str,
    mus: list[str],
    witness: dict[str, Any],
    *,
    input_sha256: str,
    normalized_ir: dict[str, Any],
) -> dict[str, Any]:
    return finalize_receipt(
        {
            "schema_version": RECEIPT_SCHEMA_VERSION,
            "input_sha256": input_sha256,
            "normalized_ir": normalized_ir,
            "verdict": verdict,
            "reason_code": reason_code,
            "failing_triple": failing_triple,
            "mus": mus,
            "witness": witness,
        }
    )


def _filter_allowlisted_ir(ir: dict[str, Any]) -> dict[str, Any]:
    """Emit strictly allowlisted recipe IR keys so caller secrets never leak into normalized_ir."""
    out: dict[str, Any] = {}
    for k, v in ir.items():
        if k not in ALLOWLISTED_RECIPE_IR_KEYS:
            continue
        if k == "outputs" and isinstance(v, list):
            filtered_outs: list[dict[str, Any]] = []
            for item in v:
                if isinstance(item, dict):
                    sub: dict[str, Any] = {}
                    for ok, ov in item.items():
                        if ok not in ALLOWLISTED_OUTPUT_IR_KEYS:
                            continue
                        if ok == "solver_facts" and isinstance(ov, dict):
                            sub[ok] = {
                                sk: sv
                                for sk, sv in ov.items()
                                if sk in _ALLOWLISTED_SOLVER_FACT_KEYS
                            }
                        else:
                            sub[ok] = ov
                    filtered_outs.append(sub)
            out[k] = filtered_outs
        elif k == "solver_facts" and isinstance(v, dict):
            out[k] = {sk: sv for sk, sv in v.items() if sk in _ALLOWLISTED_SOLVER_FACT_KEYS}
        else:
            out[k] = v
    out.setdefault("cmd", "prove_recipe")
    return out


def _prove_recipe_python_ir(ir: dict[str, Any]) -> dict[str, Any]:
    ir_canon = _filter_allowlisted_ir(ir)
    input_sha256 = sha256_text(canonical_json(ir_canon))

    build_triple = str(ir_canon.get("build_triple", "")) or "linux-x86_64"
    triples = [str(t) for t in ir_canon.get("target_triples", [])] or [build_triple]
    raw_outputs = [dict(o) for o in ir_canon.get("outputs", []) if isinstance(o, dict)]

    if not raw_outputs:
        res = _evaluate_unit_py(ir_canon, build_triple=build_triple, triples=triples)
        return _make_recipe_resp(
            res.verdict,
            res.reason_code,
            res.failing_triple,
            res.mus,
            res.witness,
            input_sha256=input_sha256,
            normalized_ir=ir_canon,
        )

    # Multi-output recipe: validate top-level macros/structure first, then prove every output.
    top_clauses = _parse_clauses_from_unit(ir_canon)
    top_macros = _collect_macros(ir_canon, top_clauses)
    if top_macros:
        return _make_recipe_resp(
            "BLACK",
            "BLACK_UNRESOLVED_MACRO",
            "",
            [],
            {"unresolved_macros": top_macros},
            input_sha256=input_sha256,
            normalized_ir=ir_canon,
        )
    if top_clauses or ir_canon.get("edges"):
        top_res = _evaluate_unit_py(
            {**ir_canon, "solver_facts": None},
            build_triple=build_triple,
            triples=triples,
        )
        if top_res.verdict != "WHITE":
            return _make_recipe_resp(
                top_res.verdict,
                top_res.reason_code,
                top_res.failing_triple,
                top_res.mus,
                top_res.witness,
                input_sha256=input_sha256,
                normalized_ir=ir_canon,
            )

    parent_check_cross = bool(ir_canon.get("check_cross_stratum", True))
    parent_allow = {str(x) for x in ir_canon.get("allow_cross_stratum_disjoint", [])}
    parent_sf_raw = ir_canon.get("solver_facts")
    parent_sf = dict(parent_sf_raw) if isinstance(parent_sf_raw, dict) else None

    checked_outputs: list[str] = []
    any_sf_checked = False
    for idx, out_unit in enumerate(raw_outputs):
        out_name = str(out_unit.get("name", "")) or f"output_{idx}"
        if bool(out_unit.get("skip", False)):
            continue
        out_res = _evaluate_unit_py(
            out_unit,
            build_triple=build_triple,
            triples=triples,
            default_check_cross=parent_check_cross,
            default_allow_disjoint=parent_allow,
            default_solver_facts=parent_sf,
        )
        if out_res.verdict != "WHITE":
            w = dict(out_res.witness)
            w["failing_output"] = out_name
            return _make_recipe_resp(
                out_res.verdict,
                out_res.reason_code,
                out_res.failing_triple,
                out_res.mus,
                w,
                input_sha256=input_sha256,
                normalized_ir=ir_canon,
            )
        checked_outputs.append(out_name)
        any_sf_checked = any_sf_checked or out_res.solver_facts_checked

    witness: dict[str, Any] = {
        "checked_triples": len(triples),
        "closure_proven": True,
        "outputs_checked": checked_outputs,
        "checked_outputs": len(checked_outputs),
    }
    if any_sf_checked:
        witness["solver_facts_checked"] = True
    return _make_recipe_resp(
        "WHITE",
        "WHITE_RECIPE_GALOIS_PROVEN",
        "",
        [],
        witness,
        input_sha256=input_sha256,
        normalized_ir=ir_canon,
    )


def _parse_spec_string(
    raw_spec: str,
    *,
    stratum: str,
    default_scheme: str,
    idx_start: int,
) -> tuple[list[dict[str, Any]], list[str]]:
    """Split a requirement string like 'zlib >=1.2,<2.0 # [linux]' into clauses."""
    macros: list[str] = []
    if any(m in raw_spec for m in _DYNAMIC_MACRO_MARKERS):
        macros.append(raw_spec.strip())
        return [], macros
    body, selector = _split_inline_selector(raw_spec)
    parts = body.strip().split(None, 1)
    if not parts:
        return [], macros
    pkg = parts[0].strip()
    if len(parts) == 1:
        return [
            {
                "id": f"c{idx_start}:{stratum}:{pkg}",
                "stratum": stratum,
                "pkg": pkg,
                "op": ">=",
                "ver": "0",
                "scheme": default_scheme,
                "selector": selector,
            }
        ], macros
    clauses = _split_comma_bounds(parts[1], pkg, stratum, default_scheme, selector, idx_start)
    return clauses, macros


def _split_inline_selector(raw_spec: str) -> tuple[str, str]:
    if "# [" in raw_spec and raw_spec.rstrip().endswith("]"):
        body, sel = raw_spec.split("# [", 1)
        clean_sel = sel.rstrip()[:-1].replace(" and ", " && ").replace(" or ", " || ")
        return body, clean_sel
    return raw_spec, ""


def _split_comma_bounds(
    spec_tail: str,
    pkg: str,
    stratum: str,
    scheme: str,
    selector: str,
    idx_start: int,
) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for offset, piece in enumerate(spec_tail.split(",")):
        token = piece.strip()
        if not token:
            continue
        op, ver = "==", token
        for cand_op in _OP_TOKENS:
            if token.startswith(cand_op):
                op = cand_op
                ver = token[len(cand_op) :].strip()
                break
        out.append(
            {
                "id": f"c{idx_start + offset}:{stratum}:{pkg}",
                "stratum": stratum,
                "pkg": pkg,
                "op": op,
                "ver": ver,
                "scheme": scheme,
                "selector": selector,
            }
        )
    return out


def _extract_native_strata(manifest: dict[str, Any]) -> dict[str, list[Any]]:
    """Map native polyglot manifest keys into canonical BUILD, HOST, RUN, RUN_CONSTRAINED lists."""
    reqs = dict(manifest.get("requirements") or {})
    build = list(reqs.get("build", []))
    host = list(reqs.get("host", []))
    run = list(reqs.get("run", []))
    run_constrained = list(reqs.get("run_constrained", []))
    run_constrained.extend(reqs.get("constrains", []))
    run_constrained.extend(manifest.get("run_constrained", []))
    run_constrained.extend(manifest.get("constrains", []))
    build.extend(manifest.get("nativeBuildInputs", []))
    build.extend(manifest.get("makedepends", []))
    build.extend(manifest.get("tool_requires", []))
    build.extend(manifest.get("build-dependencies", []))
    build.extend((manifest.get("build-system") or {}).get("requires", []))
    build.extend(manifest.get("devDependencies", []))
    host.extend(manifest.get("buildInputs", []))
    host.extend(manifest.get("Build-Depends", []))
    host.extend(manifest.get("BuildRequires", []))
    run.extend(manifest.get("propagatedBuildInputs", []))
    run.extend(manifest.get("depends", []))
    run.extend(manifest.get("Depends", []))
    run.extend(manifest.get("Requires", []))
    run.extend(manifest.get("requires", []))
    run.extend(manifest.get("dependencies", []))
    run.extend((manifest.get("project") or {}).get("dependencies", []))
    return {
        "BUILD": build,
        "HOST": host,
        "RUN": run,
        "RUN_CONSTRAINED": run_constrained,
    }


def _normalize_run_export_items(
    raw_exports: Any,
    *,
    default_scheme: str,
) -> list[dict[str, Any]]:
    items: list[tuple[str, Any]] = []
    if isinstance(raw_exports, list):
        items.extend(("weak", x) for x in raw_exports)
    elif isinstance(raw_exports, dict):
        for strength in ("weak", "strong", "noarch"):
            vals = raw_exports.get(strength)
            if isinstance(vals, list):
                items.extend((strength, x) for x in vals)
            elif isinstance(vals, str):
                items.append((strength, vals))

    out: list[dict[str, Any]] = []
    for default_strength, item in items:
        if isinstance(item, dict):
            rec = dict(item)
            pkg = str(rec.get("pkg", ""))
            out.append(
                {
                    "pkg": pkg,
                    "min_ver": str(rec.get("min_ver", "")),
                    "min_inc": bool(rec.get("min_inc", True)),
                    "max_ver": str(rec.get("max_ver", "")),
                    "max_inc": bool(rec.get("max_inc", False)),
                    "scheme": str(rec.get("scheme", "")),
                    "strength": str(rec.get("strength", default_strength)).lower() or "weak",
                    "source_pkg": str(rec.get("source_pkg", "")) or pkg,
                    "ignore": bool(rec.get("ignore", False)),
                }
            )
        elif isinstance(item, str) and item.strip():
            pkg, bounds, _ = convert_conda_matchspec(item.strip(), treat_bare_as_prefix=False)
            if not pkg:
                continue
            min_v, min_inc, max_v, max_inc = "", True, "", False
            for b in bounds:
                if b.startswith("=="):
                    v = b[2:].strip()
                    min_v, min_inc, max_v, max_inc = v, True, v, True
                elif b.startswith(">="):
                    min_v, min_inc = b[2:].strip(), True
                elif b.startswith(">"):
                    min_v, min_inc = b[1:].strip(), False
                elif b.startswith("<="):
                    max_v, max_inc = b[2:].strip(), True
                elif b.startswith("<"):
                    max_v, max_inc = b[1:].strip(), False
            out.append(
                {
                    "pkg": pkg,
                    "min_ver": min_v,
                    "min_inc": min_inc,
                    "max_ver": max_v,
                    "max_inc": max_inc,
                    "scheme": default_scheme,
                    "strength": default_strength,
                    "source_pkg": pkg,
                    "ignore": False,
                }
            )
    return out


def _normalize_solver_facts(raw_sf: Any) -> dict[str, Any] | None:
    if not isinstance(raw_sf, dict):
        return None
    resolved_out: dict[str, dict[str, str]] = {}
    raw_res = raw_sf.get("resolved")
    if isinstance(raw_res, dict):
        for stratum, mapping in raw_res.items():
            if isinstance(mapping, dict):
                resolved_out[str(stratum).upper()] = {
                    str(k): str(v) for k, v in mapping.items()
                }
    return {
        "satisfiable": bool(raw_sf.get("satisfiable", True)),
        "conflicts": [str(x) for x in raw_sf.get("conflicts", [])],
        "resolved": resolved_out,
    }


def _normalize_unit_fields(
    manifest: dict[str, Any],
    *,
    scheme: str,
    default_version: str = "0.1.0",
    default_noarch: str = "",
    default_check_cross: bool = True,
    default_allow_disjoint: list[str] | None = None,
) -> dict[str, Any]:
    constraints: list[dict[str, Any]] = [dict(c) for c in manifest.get("constraints", [])]
    macros: list[str] = [str(m) for m in manifest.get("unresolved_macros", [])]
    strata = _extract_native_strata(manifest)
    next_id = len(constraints) + 1
    for stratum, items in strata.items():
        for item in items:
            if isinstance(item, str):
                parsed, found_macros = _parse_spec_string(
                    item, stratum=stratum, default_scheme=scheme, idx_start=next_id
                )
                constraints.extend(parsed)
                macros.extend(found_macros)
                next_id += max(len(parsed), 1)
            elif isinstance(item, dict):
                entry = dict(item)
                entry.setdefault("id", f"c{next_id}:{stratum}:{entry.get('pkg', 'pkg')}")
                entry.setdefault("stratum", stratum)
                entry.setdefault("scheme", scheme)
                entry.setdefault("selector", "")
                constraints.append(entry)
                next_id += 1

    bld = dict(manifest.get("build") or {}) if isinstance(manifest.get("build"), dict) else {}
    noarch = str(manifest.get("noarch", bld.get("noarch", default_noarch)) or "").strip().lower()
    ignore_re = [
        str(x)
        for x in (manifest.get("ignore_run_exports") or bld.get("ignore_run_exports") or [])
        if x is not None
    ]
    ignore_from = [
        str(x)
        for x in (
            manifest.get("ignore_run_exports_from") or bld.get("ignore_run_exports_from") or []
        )
        if x is not None
    ]
    raw_re = (
        manifest["run_exports"]
        if "run_exports" in manifest
        else bld.get("run_exports", [])
    )
    run_exports = _normalize_run_export_items(raw_re, default_scheme=scheme)
    allow_disjoint = (
        [str(x) for x in manifest["allow_cross_stratum_disjoint"]]
        if "allow_cross_stratum_disjoint" in manifest
        else list(default_allow_disjoint or [])
    )
    build_tags = {
        str(k): str(v)
        for k, v in dict(manifest.get("build_tags") or {}).items()
    }
    return {
        "name": str(manifest.get("name", "pkg")),
        "version": str(manifest.get("version", default_version)),
        "noarch": noarch,
        "skip": bool(manifest.get("skip", bld.get("skip", False))),
        "has_compiler_macro": bool(manifest.get("has_compiler_macro", False)),
        "check_cross_stratum": bool(manifest.get("check_cross_stratum", default_check_cross)),
        "allow_cross_stratum_disjoint": allow_disjoint,
        "ignore_run_exports": ignore_re,
        "ignore_run_exports_from": ignore_from,
        "unresolved_macros": macros,
        "constraints": constraints,
        "edges": [dict(e) for e in manifest.get("edges", [])],
        "run_exports": run_exports,
        "solver_facts": _normalize_solver_facts(manifest.get("solver_facts")),
        "build_tags": build_tags,
    }


def normalize_recipe_manifest(manifest: dict[str, Any]) -> dict[str, Any]:
    """Normalize any supported 16-ecosystem recipe dict into canonical 4-stratum IR."""
    eco = str(manifest.get("ecosystem", "conda")).lower()
    scheme = str(manifest.get("scheme", eco if eco in SUPPORTED_ECOSYSTEMS else "generic"))
    top = _normalize_unit_fields(manifest, scheme=scheme)
    build_triple = str(manifest.get("build_triple", manifest.get("build_arch", "linux-x86_64")))
    host_arch = str(manifest.get("host_arch", ""))
    triples = [str(t) for t in manifest.get("target_triples", [])]
    if not triples:
        triples = [host_arch] if host_arch else [build_triple]

    norm_outputs: list[dict[str, Any]] = []
    for raw_out in manifest.get("outputs", []):
        if isinstance(raw_out, dict):
            norm_outputs.append(
                _normalize_unit_fields(
                    raw_out,
                    scheme=scheme,
                    default_version=top["version"],
                    default_noarch=top["noarch"],
                    default_check_cross=top["check_cross_stratum"],
                    default_allow_disjoint=top["allow_cross_stratum_disjoint"],
                )
            )

    return {
        "cmd": "prove_recipe",
        "ecosystem": eco,
        "name": top["name"],
        "version": top["version"],
        "build_triple": build_triple,
        "target_triples": triples,
        "noarch": top["noarch"],
        "has_compiler_macro": top["has_compiler_macro"],
        "check_cross_stratum": top["check_cross_stratum"],
        "allow_cross_stratum_disjoint": top["allow_cross_stratum_disjoint"],
        "ignore_run_exports": top["ignore_run_exports"],
        "ignore_run_exports_from": top["ignore_run_exports_from"],
        "unresolved_macros": top["unresolved_macros"],
        "constraints": top["constraints"],
        "edges": top["edges"],
        "run_exports": top["run_exports"],
        "outputs": norm_outputs,
        "solver_facts": top["solver_facts"],
        "build_tags": top["build_tags"],
    }


def _coerce_recipe_input(
    manifest_or_path: dict[str, Any] | str | Path,
    *,
    cbc: str | Path | dict[str, Any] | None,
    variant: dict[str, Any] | None,
    target_platform: str,
    build_platform: str | None,
    use_conda_build_api: bool = False,
) -> dict[str, Any]:
    if isinstance(manifest_or_path, Path):
        if manifest_or_path.is_dir():
            return render_conda_recipe(
                manifest_or_path,
                cbc=cbc,
                variant=variant,
                target_platform=target_platform,
                build_platform=build_platform,
                use_conda_build_api=use_conda_build_api,
            )
        raw_text = read_regular_text_file(
            manifest_or_path, max_bytes=MAX_STDIN_BYTES, label=str(manifest_or_path)
        )
        if manifest_or_path.suffix.lower() == ".json":
            loaded = json.loads(raw_text)
            if not isinstance(loaded, dict):
                raise ValueError("expected JSON object root for recipe manifest")
            return loaded
        return render_conda_recipe(
            manifest_or_path,
            cbc=cbc,
            variant=variant,
            target_platform=target_platform,
            build_platform=build_platform,
            use_conda_build_api=use_conda_build_api,
        )

    if isinstance(manifest_or_path, str):
        stripped = manifest_or_path.strip()
        if "\n" not in stripped and len(stripped) < 512 and os.path.exists(stripped):
            return _coerce_recipe_input(
                Path(stripped),
                cbc=cbc,
                variant=variant,
                target_platform=target_platform,
                build_platform=build_platform,
                use_conda_build_api=use_conda_build_api,
            )
        if stripped.startswith("{") and not stripped.startswith(("{%", "{{")):
            loaded = json.loads(stripped)
            if not isinstance(loaded, dict):
                raise ValueError("expected JSON object root for recipe manifest")
            return loaded
        return render_conda_recipe(
            manifest_or_path,
            cbc=cbc,
            variant=variant,
            target_platform=target_platform,
            build_platform=build_platform,
            use_conda_build_api=use_conda_build_api,
        )

    manifest = dict(manifest_or_path)
    if "meta_yaml" in manifest:
        rendered = render_conda_recipe(
            manifest["meta_yaml"],
            cbc=cbc if cbc is not None else manifest.get("cbc"),
            variant=variant if variant is not None else manifest.get("variant"),
            target_platform=str(manifest.get("target_platform", target_platform)),
            build_platform=manifest.get("build_platform", build_platform),
            env_flags=manifest.get("env_flags"),
            use_conda_build_api=use_conda_build_api
            or bool(manifest.get("use_conda_build_api", False)),
        )
        for overlay_key in (
            "edges",
            "solver_facts",
            "allow_cross_stratum_disjoint",
            "check_cross_stratum",
            "target_triples",
            "build_triple",
        ):
            if overlay_key in manifest:
                rendered[overlay_key] = manifest[overlay_key]
        if "run_exports" in manifest:
            extra_re = _normalize_run_export_items(manifest["run_exports"], default_scheme="conda")
            rendered["run_exports"] = [*list(rendered.get("run_exports", [])), *extra_re]
        for list_key in ("ignore_run_exports", "ignore_run_exports_from"):
            if list_key in manifest:
                rendered[list_key] = [
                    *list(rendered.get(list_key, [])),
                    *[str(x) for x in manifest[list_key]],
                ]
        return rendered
    return manifest


@invariant_contract(
    "strata_build_run_disjoint and galois_run_exports_closed and input_bytes <= 4194304",
    max_bytes=MAX_STDIN_BYTES,
)
@rule_contract(
    "WHITE iff all target triples close with zero cross-stratum contamination else BLACK(mus)"
)
def prove_recipe(
    manifest_or_path: dict[str, Any] | str | Path,
    *,
    cbc: str | Path | dict[str, Any] | None = None,
    variant: dict[str, Any] | None = None,
    target_platform: str = "linux-64",
    build_platform: str | None = None,
    use_conda_build_api: bool = False,
    use_rust: bool = True,
) -> dict[str, Any]:
    """Prove 4-stratum Galois interval closure and cross-compilation hygiene for a recipe."""
    coerced = _coerce_recipe_input(
        manifest_or_path,
        cbc=cbc,
        variant=variant,
        target_platform=target_platform,
        build_platform=build_platform,
        use_conda_build_api=use_conda_build_api,
    )
    ir = normalize_recipe_manifest(coerced)
    return invoke_kernel(ir, _prove_recipe_python_ir, use_rust=use_rust)


register_python_fallback("prove_recipe", _prove_recipe_python_ir)
