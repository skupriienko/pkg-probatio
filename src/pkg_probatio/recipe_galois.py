"""Polyglot 3-stratum (BUILD/HOST/RUN) Galois interval-closure & QuickXplain MUS prover."""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass
from typing import Any

from pkg_probatio.contracts import (
    MAX_CONSTRAINTS,
    MAX_STDIN_BYTES,
    finalize_receipt,
    invariant_contract,
    rule_contract,
)
from pkg_probatio.rust_bridge import invoke_kernel, register_python_fallback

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
    "environ.get",
    "ev" + "al(",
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
    if ":" in text:
        left, right = text.split(":", 1)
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
    return target_triple == atom or atom in target_triple


def is_clauses_sat(clauses: list[Clause]) -> bool:
    """Return True iff every (stratum, pkg) interval constraint group has a solution."""
    grouped: dict[tuple[str, str], list[Clause]] = {}
    for c in clauses:
        grouped.setdefault((c.stratum, c.pkg), []).append(c)
    return all(_is_pkg_group_sat(group) for group in grouped.values())


def _apply_clause_to_bounds(
    c: Clause,
    lower: tuple[ParsedVer, bool] | None,
    upper: tuple[ParsedVer, bool] | None,
    excluded: set[ParsedVer],
) -> tuple[bool, tuple[ParsedVer, bool] | None, tuple[ParsedVer, bool] | None]:
    v = parse_version(c.ver)
    if c.op in (">=", ">"):
        return True, _tighten_bound(lower, (v, c.op == ">="), is_lower=True), upper
    if c.op in ("<=", "<"):
        return True, lower, _tighten_bound(upper, (v, c.op == "<="), is_lower=False)
    if c.op == "==":
        new_lo = _tighten_bound(lower, (v, True), is_lower=True)
        new_hi = _tighten_bound(upper, (v, True), is_lower=False)
        return True, new_lo, new_hi
    if c.op == "!=":
        excluded.add(v)
        return True, lower, upper
    return False, lower, upper


def _is_pkg_group_sat(group: list[Clause]) -> bool:
    lower: tuple[ParsedVer, bool] | None = None
    upper: tuple[ParsedVer, bool] | None = None
    excluded: set[ParsedVer] = set()
    for c in group:
        ok, lower, upper = _apply_clause_to_bounds(c, lower, upper, excluded)
        if not ok:
            return False
    if lower is None or upper is None:
        return True
    lv, linc = lower
    uv, uinc = upper
    if lv < uv:
        return True
    return lv == uv and linc and uinc and (lv not in excluded)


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


def quickxplain(clauses: list[Clause]) -> list[Clause]:
    """Compute a deterministic Minimal Unsatisfiable Subset (MUS*) via QuickXplain."""
    if is_clauses_sat(clauses):
        return []
    return _qx_rec([], False, clauses)


def _qx_rec(bg: list[Clause], has_delta: bool, cands: list[Clause]) -> list[Clause]:
    if has_delta and not is_clauses_sat(bg):
        return []
    if len(cands) <= 1:
        return list(cands)
    mid = len(cands) // 2
    left, right = cands[:mid], cands[mid:]
    d2 = _qx_rec(bg + left, bool(left), right)
    d1 = _qx_rec(bg + d2, bool(d2), left)
    return d1 + d2


def _collect_macros(ir: dict[str, Any], clauses: list[Clause]) -> list[str]:
    found: set[str] = set(str(x) for x in ir.get("unresolved_macros", []))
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


def _build_galois_clauses(
    active: list[Clause],
    exports: list[dict[str, Any]],
) -> tuple[list[Clause], str | None]:
    host_pkgs = {c.pkg for c in active if c.stratum == "HOST"}
    extra: list[Clause] = []
    for re_item in exports:
        pkg = str(re_item.get("pkg", ""))
        if pkg not in host_pkgs:
            continue
        if bool(re_item.get("ignore", False)):
            return [], f"ignored run_exports on HOST package {pkg}"
        scheme = str(re_item.get("scheme", ""))
        min_v = str(re_item.get("min_ver", ""))
        max_v = str(re_item.get("max_ver", ""))
        if min_v:
            op = ">=" if bool(re_item.get("min_inc", True)) else ">"
            extra.append(Clause(f"galois:{pkg}:min", "RUN", pkg, op, min_v, scheme, ""))
        if max_v:
            op = "<=" if bool(re_item.get("max_inc", False)) else "<"
            extra.append(Clause(f"galois:{pkg}:max", "RUN", pkg, op, max_v, scheme, ""))
    return extra, None


def _make_recipe_resp(
    verdict: str,
    reason_code: str,
    failing_triple: str,
    mus: list[str],
    witness: dict[str, Any],
) -> dict[str, Any]:
    return finalize_receipt(
        {
            "verdict": verdict,
            "reason_code": reason_code,
            "failing_triple": failing_triple,
            "mus": mus,
            "witness": witness,
        }
    )


def _prove_recipe_python_ir(ir: dict[str, Any]) -> dict[str, Any]:
    build_triple = str(ir.get("build_triple", "")) or "linux-x86_64"
    triples = [str(t) for t in ir.get("target_triples", [])] or [build_triple]
    clauses = [
        Clause(
            id=str(c.get("id", "")),
            stratum=str(c.get("stratum", "")),
            pkg=str(c.get("pkg", "")),
            op=str(c.get("op", "")),
            ver=str(c.get("ver", "")),
            scheme=str(c.get("scheme", "")),
            selector=str(c.get("selector", "")),
        )
        for c in ir.get("constraints", [])
    ]
    edges = [dict(e) for e in ir.get("edges", [])]
    exports = [dict(r) for r in ir.get("run_exports", [])]
    macros = _collect_macros(ir, clauses)
    if macros:
        return _make_recipe_resp(
            "BLACK", "BLACK_UNRESOLVED_MACRO", "", [], {"unresolved_macros": macros}
        )
    if len(clauses) > MAX_CONSTRAINTS:
        return _make_recipe_resp(
            "BLACK", "BLACK_CONSTRAINT_BUDGET_EXCEEDED", "", [], {"constraint_count": len(clauses)}
        )
    cyc = _detect_cycle(edges)
    if cyc is not None:
        return _make_recipe_resp("BLACK", "BLACK_DEPENDENCY_CYCLE", "", [], {"cycle": cyc})
    mismatch = _check_cross_scheme_coercion(clauses)
    if mismatch is not None:
        return _make_recipe_resp(
            "BLACK", "BLACK_CROSS_SCHEME_COERCION", "", [], {"scheme_conflict": mismatch}
        )
    return _evaluate_triples_py(build_triple, triples, clauses, edges, exports)


def _evaluate_triples_py(
    build_triple: str,
    triples: list[str],
    clauses: list[Clause],
    edges: list[dict[str, Any]],
    exports: list[dict[str, Any]],
) -> dict[str, Any]:
    for triple in triples:
        act_edges = [
            e for e in edges if selector_matches(str(e.get("selector", "")), build_triple, triple)
        ]
        leak = _find_build_to_run_leak(act_edges)
        if leak is not None:
            return _make_recipe_resp(
                "BLACK", "BLACK_PHANTOM_BUILD_TO_RUN_LEAK", triple, [], {"leak_path": leak}
            )
        contam = _find_cross_arch_contamination(act_edges, build_triple != triple)
        if contam is not None:
            return _make_recipe_resp(
                "BLACK", "BLACK_CROSS_ARCH_HOST_IN_BUILD", triple, [], {"offending_edge": contam}
            )
        act_clauses = [c for c in clauses if selector_matches(c.selector, build_triple, triple)]
        extra, galois_err = _build_galois_clauses(act_clauses, exports)
        if galois_err is not None:
            return _make_recipe_resp(
                "BLACK", "BLACK_GALOIS_CLOSURE_VIOLATION", triple, [], {"galois_error": galois_err}
            )
        act_clauses.extend(extra)
        scheme_err = _check_cross_scheme_coercion(act_clauses)
        if scheme_err is not None:
            return _make_recipe_resp(
                "BLACK", "BLACK_CROSS_SCHEME_COERCION", triple, [], {"scheme_conflict": scheme_err}
            )
        if not is_clauses_sat(act_clauses):
            mus = [c.id for c in quickxplain(act_clauses)]
            return _make_recipe_resp(
                "BLACK", "BLACK_UNSATISFIABLE_INTERVALS", triple, mus, {"mus_size": len(mus)}
            )
    return _make_recipe_resp(
        "WHITE", "WHITE_RECIPE_GALOIS_PROVEN", "", [], {"checked_triples": len(triples)}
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
    """Map native polyglot manifest keys into canonical BUILD, HOST, and RUN lists."""
    reqs = dict(manifest.get("requirements") or {})
    build = list(reqs.get("build", []))
    host = list(reqs.get("host", []))
    run = list(reqs.get("run", []))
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
    return {"BUILD": build, "HOST": host, "RUN": run}


def normalize_recipe_manifest(manifest: dict[str, Any]) -> dict[str, Any]:
    """Normalize any supported 16-ecosystem recipe dict into canonical 3-stratum IR."""
    eco = str(manifest.get("ecosystem", "conda")).lower()
    scheme = str(manifest.get("scheme", eco if eco in SUPPORTED_ECOSYSTEMS else "generic"))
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
    build_triple = str(manifest.get("build_triple", manifest.get("build_arch", "linux-x86_64")))
    host_arch = str(manifest.get("host_arch", ""))
    triples = [str(t) for t in manifest.get("target_triples", [])]
    if not triples:
        triples = [host_arch] if host_arch else [build_triple]
    return {
        "cmd": "prove_recipe",
        "ecosystem": eco,
        "name": str(manifest.get("name", "pkg")),
        "version": str(manifest.get("version", "0.1.0")),
        "build_triple": build_triple,
        "target_triples": triples,
        "unresolved_macros": macros,
        "constraints": constraints,
        "edges": [dict(e) for e in manifest.get("edges", [])],
        "run_exports": [dict(r) for r in manifest.get("run_exports", [])],
    }


@invariant_contract(
    "strata_build_run_disjoint and galois_run_exports_closed and input_bytes <= 4194304",
    max_bytes=MAX_STDIN_BYTES,
)
@rule_contract(
    "WHITE iff all target triples close with zero cross-stratum contamination else BLACK(mus)"
)
def prove_recipe(
    manifest: dict[str, Any],
    *,
    use_rust: bool = True,
) -> dict[str, Any]:
    """Prove 3-stratum Galois interval closure and cross-compilation hygiene for a recipe."""
    ir = normalize_recipe_manifest(manifest)
    return invoke_kernel(ir, _prove_recipe_python_ir, use_rust=use_rust)


register_python_fallback("prove_recipe", _prove_recipe_python_ir)
