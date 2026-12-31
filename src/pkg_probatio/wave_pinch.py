"""Multi-recipe build-wave stratification and transitive run_exports fixed-point pinch prover."""

from __future__ import annotations

import json
import os
import stat
from collections import deque
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from pkg_probatio.conda_adapter import (
    conda_subdir_to_triple,
    convert_conda_matchspec,
    read_regular_text_file,
    render_conda_recipe,
)
from pkg_probatio.contracts import (
    MAX_STDIN_BYTES,
    RECEIPT_SCHEMA_VERSION,
    canonical_json,
    finalize_receipt,
    invariant_contract,
    rule_contract,
    sha256_text,
)
from pkg_probatio.recipe_galois import (
    Clause,
    is_clauses_sat,
    normalize_recipe_manifest,
    quickxplain,
    selector_matches,
)
from pkg_probatio.rust_bridge import invoke_kernel, register_python_fallback

MAX_BUILDOUT_RECIPES = 1024


@dataclass(frozen=True)
class _RunExportRec:
    pkg: str
    min_ver: str
    min_inc: bool
    max_ver: str
    max_inc: bool
    scheme: str
    strength: str
    source_pkg: str


@dataclass(frozen=True)
class _WaveRecipe:
    id: str
    name: str
    version: str
    outputs: tuple[str, ...]
    noarch: str
    abi_tag: str
    constraints: tuple[Clause, ...]
    run_exports: tuple[_RunExportRec, ...]
    ignore_run_exports: frozenset[str]
    ignore_run_exports_from: frozenset[str]


@dataclass(frozen=True)
class _PropClause:
    clause: Clause
    chain: tuple[str, ...]
    via_host_from: str = ""


# ---------------------------------------------------------------------------
# ABI tag & recipe input normalization
# ---------------------------------------------------------------------------


def _extract_cp_abi_tag(text: str) -> str:
    """Extract canonical CPython ABI tag like 'cp314' or 'cp314t' without regex."""
    low = text.strip().lower()
    n = len(low)
    i = 0
    while i + 4 < n:
        if low[i : i + 3] == "cp3" and (i == 0 or not low[i - 1].isalnum()):
            j = i + 3
            while j < n and low[j].isdigit():
                j += 1
            if j >= i + 5:
                end = j + 1 if (j < n and low[j] == "t") else j
                if end == n or not low[end].isalnum():
                    return low[i:end]
        i += 1
    return ""


def _parse_cp3_minor(abi_tag: str) -> tuple[int, bool] | None:
    """Parse 'cp3XX' or 'cp3XXt' (XX >= 13) into (minor, is_freethreaded)."""
    low = abi_tag.strip().lower()
    if not low.startswith("cp3"):
        return None
    rest = low[3:]
    is_ft = rest.endswith("t")
    digits = rest[:-1] if is_ft else rest
    if not digits or not digits.isdigit():
        return None
    minor = int(digits)
    if minor < 13:
        return None
    return (minor, is_ft)


def _infer_abi_tag(
    raw: dict[str, Any],
    norm: dict[str, Any],
    noarch: str,
) -> str:
    explicit = str(raw.get("abi_tag") or raw.get("python_abi") or "").strip().lower()
    if explicit:
        return explicit
    if noarch in ("python", "generic"):
        return ""

    build_tags = norm.get("build_tags")
    if isinstance(build_tags, dict):
        for k in sorted(build_tags):
            tag = _extract_cp_abi_tag(str(build_tags[k]))
            if tag:
                return tag

    raw_bt = raw.get("build_tags")
    if isinstance(raw_bt, dict):
        for k in sorted(raw_bt):
            tag = _extract_cp_abi_tag(str(raw_bt[k]))
            if tag:
                return tag

    bld = raw.get("build")
    if isinstance(bld, dict):
        bstr = str(bld.get("string") or "")
        tag = _extract_cp_abi_tag(bstr)
        if tag:
            return tag

    variant = raw.get("variant")
    if isinstance(variant, dict):
        py_raw = str(variant.get("python") or "")
        tag = _extract_cp_abi_tag(py_raw)
        if tag:
            return tag
        if "is_freethreading" in variant and py_raw:
            parts = py_raw.split()[0].split(".")
            if len(parts) >= 2 and parts[0] == "3" and parts[1].isdigit():
                minor = int(parts[1])
                if minor >= 13:
                    return f"cp3{minor}t" if bool(variant["is_freethreading"]) else f"cp3{minor}"
    return ""


def _expand_wildcard_reqs(raw_dict: dict[str, Any]) -> dict[str, Any]:
    """Expand conda matchspec wildcards inside requirements lists before normalizing."""
    reqs = raw_dict.get("requirements")
    if not isinstance(reqs, dict):
        return raw_dict
    copied = dict(raw_dict)
    new_reqs: dict[str, Any] = {}
    for stratum_key, items in reqs.items():
        if not isinstance(items, list):
            new_reqs[stratum_key] = items
            continue
        expanded: list[Any] = []
        for item in items:
            if isinstance(item, str) and "*" in item and "# [" not in item:
                pkg, bounds, _ = convert_conda_matchspec(item.strip(), treat_bare_as_prefix=False)
                if pkg and bounds:
                    expanded.append(f"{pkg} {','.join(bounds)}")
                else:
                    expanded.append(item)
            else:
                expanded.append(item)
        new_reqs[stratum_key] = expanded
    copied["requirements"] = new_reqs
    return copied


def _coerce_single_recipe(
    item: Any,
    *,
    idx: int,
    cbc: str | Path | dict[str, Any] | None,
    target_platform: str,
    use_conda_build_api: bool,
) -> dict[str, Any]:
    explicit_id = ""
    explicit_outputs: list[str] = []
    explicit_abi = ""
    raw_source_dict: dict[str, Any] = {}

    if isinstance(item, Path):
        if item.is_dir():
            meta = item / "meta.yaml"
            if meta.exists():
                read_regular_text_file(meta, max_bytes=MAX_STDIN_BYTES, label=str(meta))
            raw_source_dict = render_conda_recipe(
                item,
                cbc=cbc,
                target_platform=target_platform,
                use_conda_build_api=use_conda_build_api,
            )
        else:
            raw_text = read_regular_text_file(item, max_bytes=MAX_STDIN_BYTES, label=str(item))
            if item.suffix.lower() == ".json":
                loaded = json.loads(raw_text)
                if not isinstance(loaded, dict):
                    raise ValueError(f"expected JSON object in recipe file {item}")
                raw_source_dict = loaded
            else:
                raw_source_dict = render_conda_recipe(
                    item,
                    cbc=cbc,
                    target_platform=target_platform,
                    use_conda_build_api=use_conda_build_api,
                )
    elif isinstance(item, str):
        stripped = item.strip()
        if "\n" not in stripped and len(stripped) < 512 and os.path.exists(stripped):
            return _coerce_single_recipe(
                Path(stripped),
                idx=idx,
                cbc=cbc,
                target_platform=target_platform,
                use_conda_build_api=use_conda_build_api,
            )
        if stripped.startswith("{") and not stripped.startswith(("{%", "{{")):
            loaded = json.loads(stripped)
            if not isinstance(loaded, dict):
                raise ValueError("expected JSON object for recipe entry")
            raw_source_dict = loaded
        else:
            raw_source_dict = render_conda_recipe(
                item,
                cbc=cbc,
                target_platform=target_platform,
                use_conda_build_api=use_conda_build_api,
            )
    elif isinstance(item, dict):
        raw_source_dict = dict(item)
        explicit_id = str(raw_source_dict.get("id") or "").strip()
        explicit_abi = str(
            raw_source_dict.get("abi_tag") or raw_source_dict.get("python_abi") or ""
        ).strip()
        if isinstance(raw_source_dict.get("outputs"), list) and all(
            isinstance(x, str) for x in raw_source_dict["outputs"]
        ):
            explicit_outputs = [
                str(x).strip() for x in raw_source_dict["outputs"] if str(x).strip()
            ]
        if "meta_yaml" in raw_source_dict:
            rendered = render_conda_recipe(
                raw_source_dict["meta_yaml"],
                cbc=cbc if cbc is not None else raw_source_dict.get("cbc"),
                variant=raw_source_dict.get("variant"),
                target_platform=str(raw_source_dict.get("target_platform", target_platform)),
                build_platform=raw_source_dict.get("build_platform"),
                env_flags=raw_source_dict.get("env_flags"),
                use_conda_build_api=use_conda_build_api
                or bool(raw_source_dict.get("use_conda_build_api", False)),
            )
            for keep_key in ("ignore_run_exports", "ignore_run_exports_from", "run_exports"):
                if keep_key in raw_source_dict and keep_key not in rendered:
                    rendered[keep_key] = raw_source_dict[keep_key]
            raw_source_dict = rendered
    else:
        raise ValueError(f"unsupported recipe entry type at index {idx}: {type(item).__name__}")

    if not explicit_id:
        explicit_id = str(raw_source_dict.get("id") or "").strip()

    expanded = _expand_wildcard_reqs(raw_source_dict)
    norm = normalize_recipe_manifest(expanded)

    target_triple = conda_subdir_to_triple(target_platform)
    build_triple = str(norm.get("build_triple") or target_triple)
    target_triples = norm.get("target_triples")
    if isinstance(target_triples, list) and target_triples:
        active_triple = str(target_triples[0])
    else:
        active_triple = target_triple

    name = str(norm.get("name") or f"recipe_{idx}").strip() or f"recipe_{idx}"
    version = str(norm.get("version") or "0.1.0")
    noarch = str(norm.get("noarch") or "").strip().lower()
    abi_tag = (
        explicit_abi.lower() if explicit_abi else _infer_abi_tag(raw_source_dict, norm, noarch)
    )

    if explicit_id:
        rec_id = explicit_id
    elif abi_tag and not name.endswith(f"-{abi_tag}"):
        rec_id = f"{name}-{abi_tag}"
    else:
        rec_id = name

    # Merge top-level + non-skipped multi-output units
    merged_constraints: list[dict[str, Any]] = []
    merged_exports: list[dict[str, Any]] = []
    merged_ign_re: list[str] = list(norm.get("ignore_run_exports") or [])
    merged_ign_from: list[str] = list(norm.get("ignore_run_exports_from") or [])
    output_names: list[str] = list(explicit_outputs)

    def _collect_unit(unit: dict[str, Any], prefix: str) -> None:
        for c_idx, c in enumerate(unit.get("constraints") or []):
            if not isinstance(c, dict):
                continue
            sel = str(c.get("selector") or "")
            if sel and not selector_matches(sel, build_triple, active_triple):
                continue
            stratum = str(c.get("stratum") or "RUN").upper()
            pkg = str(c.get("pkg") or "").strip()
            if not pkg:
                continue
            cid = str(c.get("id") or f"{prefix}:{stratum}:{pkg}:{c_idx}")
            if not cid.startswith(f"{rec_id}:"):
                cid = f"{rec_id}:{cid}"
            merged_constraints.append(
                {
                    "id": cid,
                    "op": str(c.get("op") or ">="),
                    "pkg": pkg,
                    "scheme": str(c.get("scheme") or "conda"),
                    "stratum": stratum,
                    "ver": str(c.get("ver") or "0"),
                }
            )
        for re_item in unit.get("run_exports") or []:
            if not isinstance(re_item, dict):
                continue
            rpkg = str(re_item.get("pkg") or "").strip()
            if not rpkg:
                continue
            strength = str(re_item.get("strength") or "weak").strip().lower()
            if strength not in ("weak", "strong", "noarch"):
                strength = "weak"
            merged_exports.append(
                {
                    "max_inc": bool(re_item.get("max_inc", False)),
                    "max_ver": str(re_item.get("max_ver") or ""),
                    "min_inc": bool(re_item.get("min_inc", True)),
                    "min_ver": str(re_item.get("min_ver") or ""),
                    "pkg": rpkg,
                    "scheme": str(re_item.get("scheme") or "conda"),
                    "source_pkg": str(re_item.get("source_pkg") or rpkg),
                    "strength": strength,
                }
            )

    _collect_unit(norm, rec_id)
    for o_idx, out_unit in enumerate(norm.get("outputs") or []):
        if not isinstance(out_unit, dict) or bool(out_unit.get("skip", False)):
            continue
        oname = str(out_unit.get("name") or "").strip()
        if oname and oname not in output_names:
            output_names.append(oname)
        _collect_unit(out_unit, f"{rec_id}:out{o_idx}")
        merged_ign_re.extend(str(x) for x in (out_unit.get("ignore_run_exports") or []) if x)
        merged_ign_from.extend(
            str(x) for x in (out_unit.get("ignore_run_exports_from") or []) if x
        )

    if not output_names:
        output_names = [name]

    return {
        "abi_tag": abi_tag,
        "constraints": merged_constraints,
        "id": rec_id,
        "ignore_run_exports": sorted(set(merged_ign_re)),
        "ignore_run_exports_from": sorted(set(merged_ign_from)),
        "name": name,
        "noarch": noarch,
        "outputs": sorted(set(output_names)),
        "run_exports": merged_exports,
        "version": version,
    }


def _discover_recipe_paths(root: Path) -> list[Path]:
    """Discover recipe meta.yaml/recipe.yaml files inside a buildout directory deterministically."""
    found: list[Path] = []
    entries = sorted(root.iterdir(), key=lambda p: p.name)
    for entry in entries:
        st = os.stat(entry)
        if stat.S_ISDIR(st.st_mode):
            for rel in ("meta.yaml", "recipe.yaml", "recipe/meta.yaml", "recipe/recipe.yaml"):
                cand = entry / rel
                if cand.exists():
                    found.append(cand)
                    break
        elif entry.suffix.lower() in (".yaml", ".yml"):
            found.append(entry)
    return found


def _make_stub_recipe(idx: int) -> dict[str, Any]:
    rid = f"recipe_stub_{idx}"
    return {
        "abi_tag": "",
        "constraints": [],
        "id": rid,
        "ignore_run_exports": [],
        "ignore_run_exports_from": [],
        "name": rid,
        "noarch": "",
        "outputs": [rid],
        "run_exports": [],
        "version": "0.0.0",
    }


def _normalize_buildout_input(
    buildout: dict[str, Any] | list[Any] | Path,
    *,
    cbc: str | Path | dict[str, Any] | None,
    target_platform: str,
    require_freethread_pairs: bool,
    use_conda_build_api: bool,
) -> dict[str, Any]:
    bootstrap_seeds: list[str] = []
    eff_require_ft = bool(require_freethread_pairs)
    eff_cbc = cbc
    eff_target = target_platform
    eff_use_cb = use_conda_build_api
    raw_items: list[Any] = []

    if isinstance(buildout, Path):
        st = os.stat(buildout)
        if stat.S_ISDIR(st.st_mode):
            raw_items = list(_discover_recipe_paths(buildout))
        else:
            raw_text = read_regular_text_file(
                buildout, max_bytes=MAX_STDIN_BYTES, label=str(buildout)
            )
            loaded = json.loads(raw_text)
            return _normalize_buildout_input(
                loaded,
                cbc=cbc,
                target_platform=target_platform,
                require_freethread_pairs=require_freethread_pairs,
                use_conda_build_api=use_conda_build_api,
            )
    elif isinstance(buildout, list):
        raw_items = list(buildout)
    elif isinstance(buildout, dict):
        raw_items = list(buildout.get("recipes") or [])
        bootstrap_seeds = sorted(
            {str(x).strip() for x in (buildout.get("bootstrap_seeds") or []) if str(x).strip()}
        )
        eff_require_ft = bool(
            require_freethread_pairs or buildout.get("require_freethread_pairs", False)
        )
        if eff_cbc is None and "cbc" in buildout:
            eff_cbc = buildout["cbc"]
        if "target_platform" in buildout and target_platform == "linux-64":
            eff_target = str(buildout["target_platform"])
        eff_use_cb = bool(use_conda_build_api or buildout.get("use_conda_build_api", False))
    else:
        raise ValueError(f"unsupported buildout input type: {type(buildout).__name__}")

    if len(raw_items) > MAX_BUILDOUT_RECIPES:
        # Keep deterministic lightweight stubs exceeding the cap so both Python and Rust
        # stay well under MAX_STDIN_BYTES and return BLACK_WAVE_BUDGET_EXCEEDED identically.
        recipes = [_make_stub_recipe(i) for i in range(MAX_BUILDOUT_RECIPES + 1)]
    else:
        recipes = [
            _coerce_single_recipe(
                item,
                idx=idx,
                cbc=eff_cbc,
                target_platform=eff_target,
                use_conda_build_api=eff_use_cb,
            )
            for idx, item in enumerate(raw_items)
        ]

    return {
        "bootstrap_seeds": bootstrap_seeds,
        "cmd": "prove_waves",
        "recipes": recipes,
        "require_freethread_pairs": eff_require_ft,
    }


def _filter_allowlisted_waves_ir(ir: dict[str, Any]) -> dict[str, Any]:
    seeds = sorted(
        {str(x).strip() for x in (ir.get("bootstrap_seeds") or []) if str(x).strip()}
    )
    req_ft = bool(ir.get("require_freethread_pairs", False))
    raw_recipes = ir.get("recipes")
    clean_recipes: list[dict[str, Any]] = []
    if isinstance(raw_recipes, list):
        for idx, raw_r in enumerate(raw_recipes):
            if not isinstance(raw_r, dict):
                continue
            name = str(raw_r.get("name") or f"recipe_{idx}").strip() or f"recipe_{idx}"
            rid = str(raw_r.get("id") or name).strip() or name
            version = str(raw_r.get("version") or "0.1.0")
            noarch = str(raw_r.get("noarch") or "").strip().lower()
            abi_tag = str(raw_r.get("abi_tag") or "").strip().lower()
            raw_outs = raw_r.get("outputs")
            if isinstance(raw_outs, list):
                outs = sorted({str(x).strip() for x in raw_outs if str(x).strip()})
            else:
                outs = []
            if not outs:
                outs = [name]

            clean_constraints: list[dict[str, str]] = []
            for c_idx, c in enumerate(raw_r.get("constraints") or []):
                if not isinstance(c, dict):
                    continue
                pkg = str(c.get("pkg") or "").strip()
                if not pkg:
                    continue
                stratum = str(c.get("stratum") or "RUN").upper()
                cid = str(c.get("id") or f"{rid}:{stratum}:{pkg}:{c_idx}")
                clean_constraints.append(
                    {
                        "id": cid,
                        "op": str(c.get("op") or ">="),
                        "pkg": pkg,
                        "scheme": str(c.get("scheme") or "conda"),
                        "stratum": stratum,
                        "ver": str(c.get("ver") or "0"),
                    }
                )

            clean_exports: list[dict[str, Any]] = []
            for re_item in raw_r.get("run_exports") or []:
                if not isinstance(re_item, dict):
                    continue
                rpkg = str(re_item.get("pkg") or "").strip()
                if not rpkg:
                    continue
                strength = str(re_item.get("strength") or "weak").strip().lower()
                if strength not in ("weak", "strong", "noarch"):
                    strength = "weak"
                clean_exports.append(
                    {
                        "max_inc": bool(re_item.get("max_inc", False)),
                        "max_ver": str(re_item.get("max_ver") or ""),
                        "min_inc": bool(re_item.get("min_inc", True)),
                        "min_ver": str(re_item.get("min_ver") or ""),
                        "pkg": rpkg,
                        "scheme": str(re_item.get("scheme") or "conda"),
                        "source_pkg": str(re_item.get("source_pkg") or rpkg),
                        "strength": strength,
                    }
                )

            ign_re = sorted(
                {str(x).strip() for x in (raw_r.get("ignore_run_exports") or []) if str(x).strip()}
            )
            ign_from = sorted(
                {
                    str(x).strip()
                    for x in (raw_r.get("ignore_run_exports_from") or [])
                    if str(x).strip()
                }
            )
            clean_recipes.append(
                {
                    "abi_tag": abi_tag,
                    "constraints": clean_constraints,
                    "id": rid,
                    "ignore_run_exports": ign_re,
                    "ignore_run_exports_from": ign_from,
                    "name": name,
                    "noarch": noarch,
                    "outputs": outs,
                    "run_exports": clean_exports,
                    "version": version,
                }
            )
    return {
        "bootstrap_seeds": seeds,
        "cmd": "prove_waves",
        "recipes": clean_recipes,
        "require_freethread_pairs": req_ft,
    }


# ---------------------------------------------------------------------------
# Graph stratification, lex-minimal cycle witness, fixed-point pinch prover
# ---------------------------------------------------------------------------


def _reverse_bfs_can_reach(
    start: str,
    rev_adj: dict[str, list[str]],
    forbidden: set[str],
) -> set[str]:
    """Return nodes w > start (not in forbidden) that can reach start avoiding forbidden."""
    reached: set[str] = set()
    q: deque[str] = deque([start])
    while q:
        node = q.popleft()
        for prev in rev_adj.get(node, ()):
            if prev <= start or prev in forbidden or prev in reached:
                continue
            reached.add(prev)
            q.append(prev)
    return reached


def _find_lex_minimal_cycle(
    all_ids: list[str],
    adj: dict[str, list[str]],
) -> list[str]:
    """Find the unique lexicographically smallest elementary cycle in O(V*(V+E))."""
    rev_adj: dict[str, list[str]] = {u: [] for u in all_ids}
    for u in all_ids:
        for v in adj.get(u, ()):
            rev_adj.setdefault(v, []).append(u)
    for v_list in rev_adj.values():
        v_list.sort()

    # 1. Pick globally smallest start node belonging to any cycle
    chosen_start: str | None = None
    for cand in all_ids:
        can_reach = _reverse_bfs_can_reach(cand, rev_adj, {cand})
        for nxt in adj.get(cand, ()):
            if nxt == cand or (nxt > cand and nxt in can_reach):
                chosen_start = cand
                break
        if chosen_start is not None:
            break

    if chosen_start is None:
        return []

    # 2. Construct exact lex-minimal simple cycle starting at chosen_start without backtracking
    path: list[str] = [chosen_start]
    visited: set[str] = {chosen_start}
    curr = chosen_start
    max_steps = len(all_ids) + 1
    for _ in range(max_steps):
        neighbors = adj.get(curr, ())
        if len(path) >= 2 and chosen_start in neighbors:
            path.append(chosen_start)
            return path
        if len(path) == 1 and chosen_start in neighbors:
            path.append(chosen_start)
            return path
        can_reach = _reverse_bfs_can_reach(chosen_start, rev_adj, visited)
        picked: str | None = None
        for nxt in neighbors:
            if nxt > chosen_start and nxt in can_reach:
                picked = nxt
                break
        if picked is None:
            break
        path.append(picked)
        visited.add(picked)
        curr = picked
    return path


def _make_waves_resp(
    verdict: str,
    reason_code: str,
    *,
    input_sha256: str,
    waves: list[list[str]],
    recipe_count: int,
    mus: list[str],
    witness: dict[str, Any],
) -> dict[str, Any]:
    return finalize_receipt(
        {
            "schema_version": RECEIPT_SCHEMA_VERSION,
            "input_sha256": input_sha256,
            "verdict": verdict,
            "reason_code": reason_code,
            "waves": waves,
            "recipe_count": recipe_count,
            "mus": mus,
            "witness": witness,
        }
    )


def _check_group_pinch(
    props: list[_PropClause],
) -> tuple[list[str], list[str]] | None:
    """Return (mus_ids, best_propagation_chain) iff props are unsatisfiable as one pkg group."""
    if len(props) < 2:
        # Still check single invalid-op clause
        if not props:
            return None
        single = [
            Clause(
                props[0].clause.id,
                "PINCH",
                props[0].clause.pkg,
                props[0].clause.op,
                props[0].clause.ver,
                props[0].clause.scheme,
                "",
            )
        ]
        if is_clauses_sat(single):
            return None
        return [props[0].clause.id], list(props[0].chain)

    ordered = sorted(
        props,
        key=lambda p: (p.clause.id, p.clause.op, p.clause.ver),
    )
    norm_clauses = [
        Clause(
            p.clause.id,
            "PINCH",
            p.clause.pkg,
            p.clause.op,
            p.clause.ver,
            p.clause.scheme,
            "",
        )
        for p in ordered
    ]
    if is_clauses_sat(norm_clauses):
        return None
    mus_clauses = quickxplain(norm_clauses)
    mus_ids = [c.id for c in mus_clauses]
    mus_id_set = set(mus_ids)
    chains = [p.chain for p in ordered if p.clause.id in mus_id_set]
    if not chains:
        chains = [p.chain for p in ordered]
    best_chain = min(chains, key=lambda ch: (-len(ch), ch))
    return mus_ids, list(best_chain)


def _python_prove_waves(ir: dict[str, Any]) -> dict[str, Any]:
    canon = _filter_allowlisted_waves_ir(ir)
    input_sha256 = sha256_text(canonical_json(canon))
    raw_recipes: list[dict[str, Any]] = canon["recipes"]
    bootstrap_seeds: set[str] = set(canon["bootstrap_seeds"])
    require_ft: bool = bool(canon["require_freethread_pairs"])
    recipe_count = len(raw_recipes)

    # Stage 0: Budget cap
    if recipe_count > MAX_BUILDOUT_RECIPES:
        return _make_waves_resp(
            "BLACK",
            "BLACK_WAVE_BUDGET_EXCEEDED",
            input_sha256=input_sha256,
            waves=[],
            recipe_count=recipe_count,
            mus=[],
            witness={
                "max_buildout_recipes": MAX_BUILDOUT_RECIPES,
                "recipe_count": recipe_count,
            },
        )

    # Parse into typed records & check duplicate recipe IDs
    parsed_list: list[_WaveRecipe] = []
    seen_ids: set[str] = set()
    for r in raw_recipes:
        rid = str(r["id"])
        abi = str(r["abi_tag"])
        if rid in seen_ids:
            return _make_waves_resp(
                "BLACK",
                "BLACK_DUPLICATE_OUTPUT_PRODUCER",
                input_sha256=input_sha256,
                waves=[],
                recipe_count=recipe_count,
                mus=[],
                witness={
                    "abi_tag": abi,
                    "kind": "duplicate_recipe_id",
                    "package": rid,
                    "producers": [rid, rid],
                },
            )
        seen_ids.add(rid)
        clauses = tuple(
            Clause(
                id=str(c["id"]),
                stratum=str(c["stratum"]),
                pkg=str(c["pkg"]),
                op=str(c["op"]),
                ver=str(c["ver"]),
                scheme=str(c["scheme"]),
                selector="",
            )
            for c in r["constraints"]
        )
        exports = tuple(
            _RunExportRec(
                pkg=str(e["pkg"]),
                min_ver=str(e["min_ver"]),
                min_inc=bool(e["min_inc"]),
                max_ver=str(e["max_ver"]),
                max_inc=bool(e["max_inc"]),
                scheme=str(e["scheme"]),
                strength=str(e["strength"]),
                source_pkg=str(e["source_pkg"]),
            )
            for e in r["run_exports"]
        )
        parsed_list.append(
            _WaveRecipe(
                id=rid,
                name=str(r["name"]),
                version=str(r["version"]),
                outputs=tuple(str(o) for o in r["outputs"]),
                noarch=str(r["noarch"]),
                abi_tag=abi,
                constraints=clauses,
                run_exports=exports,
                ignore_run_exports=frozenset(str(x) for x in r["ignore_run_exports"]),
                ignore_run_exports_from=frozenset(str(x) for x in r["ignore_run_exports_from"]),
            )
        )

    parsed_list.sort(key=lambda r: r.id)
    recipe_map: dict[str, _WaveRecipe] = {r.id: r for r in parsed_list}
    all_ids: list[str] = [r.id for r in parsed_list]

    # Stage 1: Map output packages -> producing recipe IDs
    pkg_owners: dict[str, list[tuple[str, str]]] = {}
    for rec in parsed_list:
        for pkg in rec.outputs:
            existing = pkg_owners.get(pkg, [])
            for other_abi, other_id in existing:
                if other_abi == rec.abi_tag or other_abi == "" or rec.abi_tag == "":
                    return _make_waves_resp(
                        "BLACK",
                        "BLACK_DUPLICATE_OUTPUT_PRODUCER",
                        input_sha256=input_sha256,
                        waves=[],
                        recipe_count=recipe_count,
                        mus=[],
                        witness={
                            "abi_tag": rec.abi_tag,
                            "kind": "duplicate_output_package",
                            "package": pkg,
                            "producers": sorted([other_id, rec.id]),
                        },
                    )
            pkg_owners.setdefault(pkg, []).append((rec.abi_tag, rec.id))

    # Stage 2: Build intra-buildout dependency edges
    adj_sets: dict[str, set[str]] = {rid: set() for rid in all_ids}
    in_degree: dict[str, int] = dict.fromkeys(all_ids, 0)
    dep_edges_sets: dict[str, set[tuple[str, str, str]]] = {rid: set() for rid in all_ids}
    skipped_bootstrap_pairs: set[tuple[str, str]] = set()

    for v_rec in parsed_list:
        req_pairs = sorted({(c.stratum, c.pkg) for c in v_rec.constraints})
        for stratum, dep_pkg in req_pairs:
            owners = pkg_owners.get(dep_pkg)
            if not owners:
                continue
            matched_producers: list[str] = []
            if v_rec.abi_tag:
                exact = [uid for (o_abi, uid) in owners if o_abi == v_rec.abi_tag]
                if exact:
                    matched_producers = sorted(exact)
                else:
                    neutral = [uid for (o_abi, uid) in owners if o_abi == ""]
                    matched_producers = sorted(neutral)
            else:
                neutral = [uid for (o_abi, uid) in owners if o_abi == ""]
                matched_producers = (
                    sorted(neutral) if neutral else sorted(uid for (_, uid) in owners)
                )

            for u_id in matched_producers:
                if u_id == v_rec.id:
                    continue
                if u_id in bootstrap_seeds or dep_pkg in bootstrap_seeds:
                    skipped_bootstrap_pairs.add((u_id, v_rec.id))
                    continue
                if v_rec.id not in adj_sets[u_id]:
                    adj_sets[u_id].add(v_rec.id)
                    in_degree[v_rec.id] += 1
                dep_edges_sets[v_rec.id].add((u_id, dep_pkg, stratum))

    adj: dict[str, list[str]] = {rid: sorted(adj_sets[rid]) for rid in all_ids}
    dep_edges: dict[str, list[tuple[str, str, str]]] = {
        rid: sorted(dep_edges_sets[rid]) for rid in all_ids
    }
    edge_count = sum(len(vs) for vs in adj.values())

    # Stages 3 & 4: Kahn topological wave stratification + lex-minimal cycle witness
    waves: list[list[str]] = []
    wave_index_of: dict[str, int] = {}
    in_deg_work = dict(in_degree)
    current_wave = sorted(rid for rid in all_ids if in_deg_work[rid] == 0)
    visited_count = 0

    while current_wave:
        w_idx = len(waves)
        waves.append(current_wave)
        next_wave: list[str] = []
        for u_id in current_wave:
            wave_index_of[u_id] = w_idx
            visited_count += 1
            for v_id in adj[u_id]:
                in_deg_work[v_id] -= 1
                if in_deg_work[v_id] == 0:
                    next_wave.append(v_id)
        current_wave = sorted(next_wave)

    if visited_count < len(all_ids):
        cycle = _find_lex_minimal_cycle(all_ids, adj)
        return _make_waves_resp(
            "BLACK",
            "BLACK_BUILDOUT_CYCLE",
            input_sha256=input_sha256,
            waves=[],
            recipe_count=recipe_count,
            mus=[],
            witness={
                "cycle": cycle,
                "cycle_length": max(0, len(cycle) - 1),
            },
        )

    # Stage 5: Monotone least-fixed-point propagation of run_exports & shared upstream intervals
    eff_host: dict[str, dict[tuple[str, str, str], _PropClause]] = {rid: {} for rid in all_ids}
    eff_run: dict[str, dict[tuple[str, str, str], _PropClause]] = {rid: {} for rid in all_ids}
    eff_rc: dict[str, dict[tuple[str, str, str], _PropClause]] = {rid: {} for rid in all_ids}
    run_pkgs: dict[str, set[str]] = {rid: set() for rid in all_ids}

    for rec in parsed_list:
        for c in rec.constraints:
            key = (c.pkg, c.op, c.ver)
            prop = _PropClause(clause=c, chain=(rec.id,), via_host_from="")
            if c.stratum == "HOST":
                eff_host[rec.id].setdefault(key, prop)
            elif c.stratum == "RUN":
                eff_run[rec.id].setdefault(key, prop)
                run_pkgs[rec.id].add(c.pkg)
            elif c.stratum == "RUN_CONSTRAINED":
                eff_rc[rec.id].setdefault(key, prop)

    def _insert_prop(
        store: dict[tuple[str, str, str], _PropClause],
        prop: _PropClause,
    ) -> bool:
        k = (prop.clause.pkg, prop.clause.op, prop.clause.ver)
        if k in store:
            return False
        store[k] = prop
        return True

    max_iters = len(all_ids) + 2
    fixed_point_iters = 0
    for _ in range(max_iters):
        fixed_point_iters += 1
        changed = False
        for wave in waves:
            for v_id in wave:
                v_rec = recipe_map[v_id]
                v_is_noarch = v_rec.noarch in ("python", "generic")
                for u_id, dep_pkg, dep_stratum in dep_edges[v_id]:
                    u_rec = recipe_map[u_id]
                    ignored_from_u = (
                        u_id in v_rec.ignore_run_exports_from
                        or u_rec.name in v_rec.ignore_run_exports_from
                        or dep_pkg in v_rec.ignore_run_exports_from
                    )

                    # 5a. Direct strong/weak/noarch run_exports injection from u -> v
                    for re_item in u_rec.run_exports:
                        if (
                            ignored_from_u
                            or re_item.source_pkg in v_rec.ignore_run_exports_from
                            or re_item.pkg in v_rec.ignore_run_exports
                        ):
                            continue
                        if v_is_noarch and re_item.strength != "noarch":
                            continue
                        if re_item.strength == "noarch" and not v_is_noarch:
                            continue

                        target_strata: list[str] = []
                        if re_item.strength == "strong" and dep_stratum == "BUILD":
                            target_strata = ["HOST", "RUN"]
                        elif dep_stratum == "HOST":
                            target_strata = ["RUN"]
                        else:
                            continue

                        for target_s in target_strata:
                            store = eff_host[v_id] if target_s == "HOST" else eff_run[v_id]
                            if target_s == "RUN" and re_item.pkg not in run_pkgs[v_id]:
                                run_pkgs[v_id].add(re_item.pkg)
                                changed = True
                            if re_item.min_ver:
                                op = ">=" if re_item.min_inc else ">"
                                cid = f"wave_re:{u_id}->{v_id}:{target_s}:{re_item.pkg}:min"
                                cl = Clause(
                                    cid,
                                    target_s,
                                    re_item.pkg,
                                    op,
                                    re_item.min_ver,
                                    re_item.scheme,
                                    "",
                                )
                                prop = _PropClause(
                                    clause=cl,
                                    chain=(u_id, v_id),
                                    via_host_from=u_id if target_s == "HOST" else "",
                                )
                                if _insert_prop(store, prop):
                                    changed = True
                            if re_item.max_ver:
                                op = "<=" if re_item.max_inc else "<"
                                cid = f"wave_re:{u_id}->{v_id}:{target_s}:{re_item.pkg}:max"
                                cl = Clause(
                                    cid,
                                    target_s,
                                    re_item.pkg,
                                    op,
                                    re_item.max_ver,
                                    re_item.scheme,
                                    "",
                                )
                                prop = _PropClause(
                                    clause=cl,
                                    chain=(u_id, v_id),
                                    via_host_from=u_id if target_s == "HOST" else "",
                                )
                                if _insert_prop(store, prop):
                                    changed = True

                    # 5b. Propagate u's effective RUN constraints into v's HOST (when u in HOST)
                    if dep_stratum == "HOST":
                        for _, prop_u in sorted(eff_run[u_id].items()):
                            cu = prop_u.clause
                            if cu.op == ">=" and cu.ver == "0":
                                continue
                            new_chain = (*prop_u.chain, v_id)
                            chain_str = "->".join(new_chain)
                            cid = f"wave_prop:{chain_str}:HOST:{cu.pkg}:{cu.op}{cu.ver}"
                            cl = Clause(cid, "HOST", cu.pkg, cu.op, cu.ver, cu.scheme, "")
                            prop_v = _PropClause(
                                clause=cl,
                                chain=new_chain,
                                via_host_from=u_id,
                            )
                            if _insert_prop(eff_host[v_id], prop_v):
                                changed = True

                    # 5c. Propagate u's effective RUN constraints into v's RUN closure
                    u_in_v_run = (dep_stratum == "RUN") or (
                        not ignored_from_u
                        and any(out_pkg in run_pkgs[v_id] for out_pkg in u_rec.outputs)
                    )
                    if u_in_v_run:
                        for _, prop_u in sorted(eff_run[u_id].items()):
                            cu = prop_u.clause
                            if cu.op == ">=" and cu.ver == "0":
                                continue
                            if dep_stratum != "RUN" and (
                                ignored_from_u or cu.pkg in v_rec.ignore_run_exports
                            ):
                                continue
                            new_chain = (*prop_u.chain, v_id)
                            chain_str = "->".join(new_chain)
                            cid = f"wave_prop:{chain_str}:RUN:{cu.pkg}:{cu.op}{cu.ver}"
                            cl = Clause(cid, "RUN", cu.pkg, cu.op, cu.ver, cu.scheme, "")
                            prop_v = _PropClause(clause=cl, chain=new_chain, via_host_from="")
                            if cu.pkg not in run_pkgs[v_id]:
                                run_pkgs[v_id].add(cu.pkg)
                                changed = True
                            if _insert_prop(eff_run[v_id], prop_v):
                                changed = True
        if not changed:
            break

    # Verify pinch-freedom across all waves in deterministic (wave_index, recipe_id, pkg) order
    for w_idx, wave in enumerate(waves):
        for v_id in wave:
            v_rec = recipe_map[v_id]

            host_by_pkg: dict[str, list[_PropClause]] = {}
            for p in eff_host[v_id].values():
                host_by_pkg.setdefault(p.clause.pkg, []).append(p)

            run_by_pkg: dict[str, list[_PropClause]] = {}
            for p in eff_run[v_id].values():
                run_by_pkg.setdefault(p.clause.pkg, []).append(p)

            rc_by_pkg: dict[str, list[_PropClause]] = {}
            for p in eff_rc[v_id].values():
                rc_by_pkg.setdefault(p.clause.pkg, []).append(p)

            # Check 1: HOST stratum self-pinch
            for pkg in sorted(host_by_pkg):
                res = _check_group_pinch(host_by_pkg[pkg])
                if res is not None:
                    mus_ids, chain = res
                    return _make_waves_resp(
                        "BLACK",
                        "BLACK_TRANSITIVE_RUN_EXPORTS_PINCH",
                        input_sha256=input_sha256,
                        waves=waves,
                        recipe_count=recipe_count,
                        mus=mus_ids,
                        witness={
                            "mus_size": len(mus_ids),
                            "pinched_package": pkg,
                            "pinched_recipe": v_id,
                            "propagation_chain": chain,
                            "stratum": "HOST",
                            "wave_index": w_idx,
                        },
                    )

            # Check 2: RUN stratum pinch
            for pkg in sorted(run_by_pkg):
                res = _check_group_pinch(run_by_pkg[pkg])
                if res is not None:
                    mus_ids, chain = res
                    return _make_waves_resp(
                        "BLACK",
                        "BLACK_TRANSITIVE_RUN_EXPORTS_PINCH",
                        input_sha256=input_sha256,
                        waves=waves,
                        recipe_count=recipe_count,
                        mus=mus_ids,
                        witness={
                            "mus_size": len(mus_ids),
                            "pinched_package": pkg,
                            "pinched_recipe": v_id,
                            "propagation_chain": chain,
                            "stratum": "RUN",
                            "wave_index": w_idx,
                        },
                    )

            # Check 3: RUN + RUN_CONSTRAINED pinch
            for pkg in sorted(rc_by_pkg):
                combined = [*run_by_pkg.get(pkg, []), *rc_by_pkg[pkg]]
                res = _check_group_pinch(combined)
                if res is not None:
                    mus_ids, chain = res
                    return _make_waves_resp(
                        "BLACK",
                        "BLACK_TRANSITIVE_RUN_EXPORTS_PINCH",
                        input_sha256=input_sha256,
                        waves=waves,
                        recipe_count=recipe_count,
                        mus=mus_ids,
                        witness={
                            "mus_size": len(mus_ids),
                            "pinched_package": pkg,
                            "pinched_recipe": v_id,
                            "propagation_chain": chain,
                            "stratum": "RUN_CONSTRAINED",
                            "wave_index": w_idx,
                        },
                    )

            # Check 4: Cross-stratum HOST <-> RUN pinch (honoring ignore_run_exports*)
            for pkg in sorted(set(host_by_pkg) & set(run_by_pkg)):
                if pkg in v_rec.ignore_run_exports:
                    continue
                host_kept = [
                    p
                    for p in host_by_pkg[pkg]
                    if not (
                        p.via_host_from
                        and (
                            p.via_host_from in v_rec.ignore_run_exports_from
                            or recipe_map[p.via_host_from].name in v_rec.ignore_run_exports_from
                            or any(
                                o in v_rec.ignore_run_exports_from
                                for o in recipe_map[p.via_host_from].outputs
                            )
                        )
                    )
                ]
                if not host_kept:
                    continue
                combined = [*host_kept, *run_by_pkg[pkg]]
                res = _check_group_pinch(combined)
                if res is not None:
                    mus_ids, chain = res
                    return _make_waves_resp(
                        "BLACK",
                        "BLACK_TRANSITIVE_RUN_EXPORTS_PINCH",
                        input_sha256=input_sha256,
                        waves=waves,
                        recipe_count=recipe_count,
                        mus=mus_ids,
                        witness={
                            "mus_size": len(mus_ids),
                            "pinched_package": pkg,
                            "pinched_recipe": v_id,
                            "propagation_chain": chain,
                            "stratum": "HOST_RUN",
                            "wave_index": w_idx,
                        },
                    )

    # Stage 6: Optional paired cp3XX (XX >= 13) -> cp3XXt freethread wave parity check
    if require_ft:
        gil_present: dict[tuple[str, str], str] = {}
        ft_present: set[tuple[str, str]] = set()
        for rec in parsed_list:
            if rec.noarch in ("python", "generic"):
                continue
            parsed_abi = _parse_cp3_minor(rec.abi_tag)
            if parsed_abi is None:
                continue
            minor, is_ft = parsed_abi
            for pkg in rec.outputs:
                if is_ft:
                    ft_present.add((pkg, f"cp3{minor}t"))
                else:
                    gil_present[(pkg, f"cp3{minor}")] = rec.id

        missing_pairs: list[dict[str, str]] = []
        for (pkg, gil_abi), gil_rec_id in sorted(gil_present.items()):
            expected_ft = f"{gil_abi}t"
            if (pkg, expected_ft) not in ft_present:
                missing_pairs.append(
                    {
                        "expected_freethread_abi": expected_ft,
                        "gil_abi": gil_abi,
                        "gil_recipe": gil_rec_id,
                        "package": pkg,
                    }
                )
        if missing_pairs:
            return _make_waves_resp(
                "BLACK",
                "BLACK_MISSING_FREETHREAD_WAVE_PAIR",
                input_sha256=input_sha256,
                waves=waves,
                recipe_count=recipe_count,
                mus=[],
                witness={
                    "missing_count": len(missing_pairs),
                    "missing_pairs": missing_pairs,
                },
            )

    return _make_waves_resp(
        "WHITE",
        "WHITE_WAVES_PINCH_FREE",
        input_sha256=input_sha256,
        waves=waves,
        recipe_count=recipe_count,
        mus=[],
        witness={
            "bootstrap_edges_skipped": len(skipped_bootstrap_pairs),
            "edge_count": edge_count,
            "fixed_point_iterations": fixed_point_iters,
            "freethread_pairs_checked": require_ft,
            "wave_count": len(waves),
        },
    )


@invariant_contract(
    "recipe_count <= 1024 and dag_acyclic and transitive_run_exports_pinch_free",
    max_bytes=MAX_STDIN_BYTES,
)
@rule_contract(
    "WHITE iff buildout stratifies into acyclic waves with pinch-free run_exports else BLACK"
)
def prove_waves(
    buildout: dict[str, Any] | list[Any] | Path,
    *,
    cbc: str | Path | dict[str, Any] | None = None,
    target_platform: str = "linux-64",
    require_freethread_pairs: bool = False,
    use_conda_build_api: bool = False,
    use_rust: bool = True,
) -> dict[str, Any]:
    """Prove buildout wave acyclicity and transitive run_exports fixed-point consistency."""
    ir = _normalize_buildout_input(
        buildout,
        cbc=cbc,
        target_platform=target_platform,
        require_freethread_pairs=require_freethread_pairs,
        use_conda_build_api=use_conda_build_api,
    )
    return invoke_kernel(ir, _python_prove_waves, use_rust=use_rust)


register_python_fallback("prove_waves", _python_prove_waves)
