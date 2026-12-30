"""Dharmakirti Trairupya CI-matrix build-failure autopsy & causal root-error DAG extractor."""

from __future__ import annotations

from dataclasses import dataclass
from itertools import combinations
from typing import Any

from pkg_probatio.contracts import (
    MAX_STDIN_BYTES,
    finalize_receipt,
    invariant_contract,
    is_bidi_codepoint,
    rule_contract,
)
from pkg_probatio.rust_bridge import invoke_kernel, register_python_fallback


@dataclass(frozen=True)
class ErrNode:
    """Extracted build diagnostic DAG node."""

    id: str
    line_no: int
    target: str
    produced_artifact: str
    produced_all: tuple[str, ...]
    missing_artifacts: tuple[str, ...]
    is_summary_abort: bool
    message: str


def _is_extended_bidi(ch: str) -> bool:
    code = ord(ch)
    return is_bidi_codepoint(code) or code in (0x200E, 0x200F, 0x061C)


def sanitize_build_log(raw: str) -> tuple[str, int, int]:
    """Strip ANSI CSI/OSC escapes and Unicode BiDi controls in linear O(N) time."""
    out: list[str] = []
    ansi_count = 0
    bidi_count = 0
    i = 0
    n = len(raw)
    while i < n:
        ch = raw[i]
        if ch == "\x1b":
            ansi_count += 1
            i = _skip_ansi(raw, i + 1)
            continue
        if _is_extended_bidi(ch) or ch == "\x00":
            if _is_extended_bidi(ch):
                bidi_count += 1
            i += 1
            continue
        if ch != "\r":
            out.append(ch)
        i += 1
    return "".join(out), ansi_count, bidi_count


def _skip_csi(raw: str, i: int) -> int:
    while i < len(raw):
        code = ord(raw[i])
        i += 1
        if 0x40 <= code <= 0x7E:
            break
    return i


def _skip_osc(raw: str, i: int) -> int:
    while i < len(raw):
        if raw[i] == "\x07":
            return i + 1
        if raw[i : i + 2] == "\x1b\\":
            return i + 2
        i += 1
    return i


def _skip_ansi(raw: str, start: int) -> int:
    if start >= len(raw):
        return start
    nxt = raw[start]
    if nxt == "[":
        return _skip_csi(raw, start + 1)
    if nxt == "]":
        return _skip_osc(raw, start + 1)
    return start + 1


def _strip_job_tag(line: str) -> tuple[str, str]:
    trimmed = line.strip()
    if trimmed.startswith("["):
        end = trimmed.find("]")
        if end > 0:
            tag = trimmed[1:end]
            if tag.startswith("job") or all(c.isdigit() or c == "/" for c in tag):
                return tag, trimmed[end + 1 :].strip()
    return "", trimmed


def _is_template_noise(body: str) -> bool:
    return (
        body.startswith("note:")
        or ": note:" in body
        or body.startswith("In instantiation of")
        or body.startswith("in instantiation of")
        or body.startswith("required from")
    )


def _basename_clean(token: str) -> str:
    trimmed = token.strip("'\",;:[]")
    return trimmed.rsplit("/", 1)[-1]


def _detect_building_target(body: str) -> str | None:
    for marker in ("Building CXX object ", "Building C object ", "Compiling "):
        idx = body.find(marker)
        if idx >= 0:
            parts = body[idx + len(marker) :].split()
            if parts:
                return _basename_clean(parts[0])
    idx_o = body.find(" -o ")
    if idx_o >= 0:
        parts = body[idx_o + 4 :].split()
        if parts:
            return _basename_clean(parts[0])
    return None


def _infer_source_object(body: str) -> str:
    first = body.split(":", 1)[0].strip()
    base = _basename_clean(first)
    for ext in (".cpp", ".cxx", ".cc", ".c"):
        if base.endswith(ext):
            return f"{base[: -len(ext)]}.o"
    if base.endswith(".rs"):
        return f"lib{base[:-3]}.rlib"
    return ""


_ERR_MARKERS: tuple[str, ...] = (
    "fatal error:",
    "error:",
    "error[",
    "undefined reference to",
)


def _classify_error_body_py(body: str) -> tuple[bool, bool]:
    is_summary = "build stopped: subcommand failed" in body or (
        "make" in body and "[all] Error" in body
    )
    is_make_err = "*** [" in body and "] Error" in body
    has_marker = any(m in body for m in _ERR_MARKERS)
    is_err = is_summary or is_make_err or body.startswith("FAILED:") or has_marker
    return is_err, is_summary


def _parse_error_line(
    line_no: int,
    node_idx: int,
    job_target: str,
    body: str,
) -> ErrNode | None:
    is_err, is_summary = _classify_error_body_py(body)
    if not is_err:
        return None
    produced = job_target or _infer_source_object(body)
    produced_all: list[str] = []
    missing: list[str] = []
    produced = _extract_artifacts(body, produced, produced_all, missing)
    if produced and produced not in produced_all:
        produced_all.append(produced)
    return ErrNode(
        id=f"E{node_idx:03d}",
        line_no=line_no,
        target=produced or "unknown",
        produced_artifact=produced,
        produced_all=tuple(produced_all),
        missing_artifacts=tuple(missing),
        is_summary_abort=is_summary,
        message=body[:160],
    )


def _parse_failed_tokens_py(body: str, produced: str, produced_all: list[str]) -> str:
    toks = [c for p in body[7:].split() if (c := _basename_clean(p))]
    file_toks = [t for t in toks if "." in t]
    if file_toks:
        produced = file_toks[-1]
    elif toks:
        produced = toks[0]
    for t in toks:
        if t not in produced_all:
            produced_all.append(t)
    return produced


def _extract_artifacts(
    body: str,
    produced: str,
    produced_all: list[str],
    missing: list[str],
) -> str:
    if body.startswith("FAILED:"):
        produced = _parse_failed_tokens_py(body, produced, produced_all)
    if "*** [" in body:
        after = body.split("*** [", 1)[1]
        if "]" in after:
            produced = _basename_clean(after.split("]", 1)[0])
    if "fatal error:" in body:
        after = body.split("fatal error:", 1)[1].strip()
        if ":" in after:
            hdr = _basename_clean(after.split(":", 1)[0])
            if hdr:
                missing.append(hdr)
    return _extract_linker_and_ninja_missing(body, produced, missing)


def _extract_no_such_file_py(body: str, missing: list[str]) -> None:
    if "No such file or directory" not in body:
        return
    prefix = body.split("No such file or directory", 1)[0].rstrip(": ")
    last_tok = prefix.replace("'", " ").replace('"', " ").rsplit(" ", 1)[-1]
    clean = _basename_clean(last_tok)
    if "." in clean and clean not in missing:
        missing.append(clean)


def _extract_linker_and_ninja_missing(body: str, produced: str, missing: list[str]) -> str:
    if "ninja: error:" in body:
        after = body.split("ninja: error:", 1)[1].strip()
        parts = after.split("'")
        if len(parts) >= 4 and "needed by" in after:
            missing.append(_basename_clean(parts[1]))
            produced = _basename_clean(parts[3])
    if "cannot find " in body:
        parts = body.split("cannot find ", 1)[1].split()
        tok = parts[0] if parts else ""
        if tok.startswith("-l"):
            missing.extend((f"lib{tok[2:]}.a", f"lib{tok[2:]}.so"))
        elif tok:
            missing.append(_basename_clean(tok))
    _extract_no_such_file_py(body, missing)
    return produced


def _node_causes_py(src: ErrNode, dst: ErrNode) -> bool:
    direct = any(bool(p) and (p in dst.missing_artifacts) for p in src.produced_all)
    summary = (not src.is_summary_abort) and dst.is_summary_abort
    return direct or summary


def _filter_root_nodes_py(nodes: list[ErrNode]) -> list[ErrNode]:
    total = len(nodes)
    in_deg = [0] * total
    for i, src in enumerate(nodes):
        for j, dst in enumerate(nodes):
            if i != j and _node_causes_py(src, dst):
                in_deg[j] += 1
    return [nodes[k] for k in range(total) if in_deg[k] == 0]


def _extract_dag_roots(clean_log: str) -> tuple[list[ErrNode], int, int]:
    job_targets: dict[str, str] = {}
    nodes: list[ErrNode] = []
    collapsed = 0
    for idx, raw_line in enumerate(clean_log.splitlines()):
        job, body = _strip_job_tag(raw_line)
        if not body:
            continue
        if _is_template_noise(body):
            collapsed += 1
            continue
        btarget = _detect_building_target(body)
        if btarget is not None:
            job_targets[job] = btarget
        node = _parse_error_line(idx + 1, len(nodes) + 1, job_targets.get(job, ""), body)
        if node is not None:
            nodes.append(node)
    return _filter_root_nodes_py(nodes), len(nodes), collapsed


Conj = tuple[tuple[str, str], ...]


def _conj_matches(phi: Conj, coords: dict[str, str]) -> bool:
    return all(coords.get(k) == v for k, v in phi)


def _find_minimal_trairupya(
    fails: list[dict[str, Any]],
    passes: list[dict[str, Any]],
) -> list[Conj]:
    first_coords: dict[str, str] = dict(fails[0]["coords"])
    inv_lits = [
        (k, first_coords[k])
        for k in sorted(first_coords)
        if all(c["coords"].get(k) == first_coords[k] for c in fails)
    ]
    minimal: list[Conj] = []
    for arity in (1, 2, 3):
        if arity > len(inv_lits):
            break
        for cand in combinations(inv_lits, arity):
            vipaksa_empty = all(not _conj_matches(cand, p["coords"]) for p in passes)
            has_sub = any(all(lit in cand for lit in prev) for prev in minimal)
            if vipaksa_empty and not has_sub:
                minimal.append(cand)
    return minimal


def _synthesize_probe_cell(
    cells: list[dict[str, Any]],
    base: dict[str, str],
    tied: list[Conj],
) -> dict[str, str]:
    domains: dict[str, list[str]] = {}
    for c in cells:
        for k, v in c["coords"].items():
            vals = domains.setdefault(k, [])
            if v not in vals:
                vals.append(v)
    for vals in domains.values():
        vals.sort()
    existing = {tuple(sorted(c["coords"].items())) for c in cells}
    candidates = _collect_probe_candidates(base, domains, existing)
    total = len(tied)
    candidates.sort(
        key=lambda cand: (
            abs(2 * sum(1 for phi in tied if _conj_matches(phi, cand)) - total),
            sum(1 for k, v in base.items() if cand.get(k) != v),
            sorted(cand.items()),
        )
    )
    for cand in candidates:
        hits = sum(1 for phi in tied if _conj_matches(phi, cand))
        if 0 < hits < total:
            return cand
    return dict(base)


def _collect_probe_candidates(
    base: dict[str, str],
    domains: dict[str, list[str]],
    existing: set[tuple[tuple[str, str], ...]],
) -> list[dict[str, str]]:
    keys = sorted(domains)
    seen = set(existing)
    out: list[dict[str, str]] = []
    for i, k1 in enumerate(keys):
        for v1 in domains[k1]:
            c1 = dict(base)
            c1[k1] = v1
            t1 = tuple(sorted(c1.items()))
            if t1 not in seen:
                seen.add(t1)
                out.append(c1)
            for k2 in keys[i + 1 :]:
                for v2 in domains[k2]:
                    c2 = dict(c1)
                    c2[k2] = v2
                    t2 = tuple(sorted(c2.items()))
                    if t2 not in seen:
                        seen.add(t2)
                        out.append(c2)
    return out


def _autopsy_build_python_ir(ir: dict[str, Any]) -> dict[str, Any]:
    raw_log = str(ir.get("log_text", ""))
    clean_log, ansi_stripped, bidi_stripped = sanitize_build_log(raw_log)
    roots, total_nodes, collapsed = _extract_dag_roots(clean_log)
    cells = [
        {
            "cell_id": str(c.get("cell_id", "")),
            "coords": {str(k): str(v) for k, v in dict(c.get("coords") or {}).items()},
            "failed": bool(c.get("failed", False)),
        }
        for c in ir.get("matrix_cells", [])
    ]
    out: dict[str, Any] = {
        "ansi_stripped": ansi_stripped,
        "bidi_stripped": bidi_stripped,
        "collapsed_template_notes": collapsed,
        "total_error_nodes": total_nodes,
        "root_errors": [
            {
                "id": r.id,
                "line_no": r.line_no,
                "target": r.target,
                "produced_artifact": r.produced_artifact,
                "message": r.message,
            }
            for r in roots
        ],
    }
    if raw_log.strip() and not roots:
        out.update(
            {
                "verdict": "BLACK",
                "reason_code": "BLACK_EMPTY_ERROR_DAG",
                "tekmerion": {},
                "probe_cell": {},
                "tied_candidates": [],
            }
        )
        return finalize_receipt(out)
    return _evaluate_matrix_trairupya_py(out, cells)


def _finish_trairupya_out(
    out: dict[str, Any],
    verdict: str,
    reason_code: str,
    *,
    tekmerion: dict[str, str] | None = None,
    probe_cell: dict[str, str] | None = None,
    tied: list[dict[str, str]] | None = None,
    flaky_id: str | None = None,
) -> dict[str, Any]:
    out["verdict"] = verdict
    out["reason_code"] = reason_code
    out["tekmerion"] = tekmerion or {}
    out["probe_cell"] = probe_cell or {}
    out["tied_candidates"] = tied or []
    if flaky_id is not None:
        out["flaky_cell_id"] = flaky_id
    return finalize_receipt(out)


def _evaluate_matrix_trairupya_py(
    out: dict[str, Any],
    cells: list[dict[str, Any]],
) -> dict[str, Any]:
    fails = [c for c in cells if c["failed"]]
    passes = [c for c in cells if not c["failed"]]
    if not fails:
        return _finish_trairupya_out(out, "WHITE", "WHITE_AUTOPSY_ROOT_ISOLATED")
    pass_vecs = {tuple(sorted(p["coords"].items())) for p in passes}
    for f in fails:
        if tuple(sorted(f["coords"].items())) in pass_vecs:
            return _finish_trairupya_out(
                out, "BLACK", "BLACK_NON_DETERMINISTIC_CELL", flaky_id=str(f["cell_id"])
            )
    minimal = _find_minimal_trairupya(fails, passes)
    if len(minimal) == 1:
        return _finish_trairupya_out(
            out, "WHITE", "WHITE_TRAIRUPYA_TEKMERION_PROVEN", tekmerion=dict(minimal[0])
        )
    if len(minimal) > 1:
        probe = _synthesize_probe_cell(cells, fails[0]["coords"], minimal)
        return _finish_trairupya_out(
            out,
            "BLACK",
            "BLACK_CONFOUNDED_AXES",
            probe_cell=probe,
            tied=[dict(phi) for phi in minimal],
        )
    return _finish_trairupya_out(out, "BLACK", "BLACK_NO_TRAIRUPYA_CONJUNCTION")


@invariant_contract(
    "log_bytes <= 4194304 and max_conjunction_arity <= 3 and vipaksa_overlap == 0",
    max_bytes=MAX_STDIN_BYTES,
)
@rule_contract(
    "WHITE iff indegree_zero_roots_nonempty and unique_trairupya_proven else BLACK(probe_cell)"
)
def autopsy_build(
    log_or_payload: str | dict[str, Any],
    *,
    matrix_cells: list[dict[str, Any]] | None = None,
    use_rust: bool = True,
) -> dict[str, Any]:
    """Isolate in-degree-0 build root errors and Dharmakirti Trairupya matrix causes."""
    if isinstance(log_or_payload, dict):
        ir = {
            "cmd": "autopsy_build",
            "log_text": str(log_or_payload.get("log_text", "")),
            "matrix_cells": list(log_or_payload.get("matrix_cells", matrix_cells or [])),
        }
    else:
        ir = {
            "cmd": "autopsy_build",
            "log_text": log_or_payload,
            "matrix_cells": list(matrix_cells or []),
        }
    return invoke_kernel(ir, _autopsy_build_python_ir, use_rust=use_rust)


register_python_fallback("autopsy_build", _autopsy_build_python_ir)
