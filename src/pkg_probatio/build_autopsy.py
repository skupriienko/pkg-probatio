"""Dharmakirti Trairupya CI-matrix build-failure autopsy & causal root-error DAG extractor."""

from __future__ import annotations

import json
import os
import stat
from dataclasses import dataclass
from itertools import combinations
from pathlib import Path
from typing import Any

from pkg_probatio.contracts import (
    MAX_ARCHIVE_BYTES,
    MAX_STDIN_BYTES,
    RECEIPT_SCHEMA_VERSION,
    canonical_json,
    check_payload_size,
    finalize_receipt,
    invariant_contract,
    is_bidi_codepoint,
    rule_contract,
    sha256_bytes,
    sha256_text,
)
from pkg_probatio.rust_bridge import invoke_kernel, register_python_fallback

DEFAULT_WIRE_BUDGET_BYTES = 3_145_728

_ASCII_LOWER_TABLE = str.maketrans(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
    "abcdefghijklmnopqrstuvwxyz",
)
_PKG_STOP_CHARS = frozenset(" \t,;:()[]<>=!~'\"`")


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
    tool: str = "compiler"


@dataclass(frozen=True)
class SolverConflict:
    """Structured Libmamba / Conda solver conflict leaf."""

    kind: str
    line_no: int
    package: str
    detail: str


def _ascii_lower(text: str) -> str:
    return text.translate(_ASCII_LOWER_TABLE)


def _split_lines_lf(text: str) -> list[str]:
    """Split text identically to Rust str::lines() (LF / CRLF only, dropping final empty line)."""
    if not text:
        return []
    parts = text.split("\n")
    if parts and parts[-1] == "":
        parts.pop()
    return [p[:-1] if p.endswith("\r") else p for p in parts]


def _is_extended_bidi(ch: str) -> bool:
    code = ord(ch)
    return is_bidi_codepoint(code) or code in (0x200E, 0x200F, 0x061C)


def sanitize_build_log(raw: str) -> tuple[str, int, int]:
    """Strip ANSI CSI/OSC escapes and Unicode BiDi controls in linear O(N) time."""
    if raw.isascii() and "\x1b" not in raw and "\x00" not in raw and "\r" not in raw:
        return raw, 0, 0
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


def _is_box_drawing(ch: str) -> bool:
    code = ord(ch)
    return 0x2500 <= code <= 0x257F


def _strip_tree_prefix(text: str) -> str:
    """Strip UTF-8 box-drawing tree prefixes and solver/pip list bullets cleanly."""
    s = text.strip()
    saw_box = False
    while s:
        if _is_box_drawing(s[0]):
            saw_box = True
            s = s[1:].lstrip()
        elif saw_box and s[0] == ">":
            saw_box = False
            s = s[1:].lstrip()
        elif s.startswith("- ") or s.startswith("\u00d7 "):
            saw_box = False
            s = s[2:].lstrip()
        else:
            break
    return s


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


def _extract_pkg_name(text: str) -> str:
    s = text.strip().lstrip("'\"`")
    end = 0
    while end < len(s) and s[end] not in _PKG_STOP_CHARS:
        end += 1
    tok = s[:end].strip("'\"`")
    if not tok:
        return ""
    parts = tok.rsplit("-", 2)
    if len(parts) == 3 and parts[0] and parts[1] and "0" <= parts[1][0] <= "9":
        return parts[0]
    return tok


def _strip_leading_package_word(text: str) -> str:
    s = text.strip()
    if _ascii_lower(s).startswith("package "):
        return s[8:].strip()
    return s


def _strip_trailing_which(text: str) -> str:
    s = text.strip().rstrip(",").strip()
    low = _ascii_lower(s)
    if low == "which":
        return ""
    if low.endswith("which") and len(s) > 5 and s[-6] in (" ", "\t", ","):
        s = s[:-5].strip().rstrip(",").strip()
    return s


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

_SOLVER_BANNERS: tuple[str, ...] = (
    "LibMambaUnsatisfiableError",
    "ExplainedDependencyNeedsBuildingError",
    "Encountered problems while solving",
    "Could not solve for environment specs",
    "The following packages are incompatible",
)

_CONDA_BUILD_EXACT_MARKERS: tuple[str, ...] = (
    "CondaBuildUserError:",
    "CondaBuildException:",
    "OverLinkingError:",
    "OverDependingError:",
    "BrokenPackageError:",
    "PackagingError:",
    "PaddingError:",
    "PrefixLengthError:",
    "LinkError:",
    "ClobberError:",
)

_CONDA_BUILD_LOWER_MARKERS: tuple[str, ...] = (
    "no files were packaged",
    "empty package",
    "sha256 mismatch:",
    "md5 mismatch:",
)

_PYTHON_EXCEPTION_MARKERS: tuple[str, ...] = (
    "ModuleNotFoundError:",
    "ImportError:",
    "SyntaxError:",
    "CalledProcessError:",
)


def _parse_solver_conflict_py(line_no: int, body: str, lower: str) -> SolverConflict | None:
    idx_np = lower.find("nothing provides ")
    if idx_np >= 0:
        after = body[idx_np + 17 :].strip()
        if _ascii_lower(after).startswith("requested "):
            after = after[10:].strip()
        pkg = _extract_pkg_name(after) or "unknown"
        return SolverConflict("nothing_provides", line_no, pkg, body[:160])

    idx_req = lower.find("requires ")
    if idx_req >= 0 and "but none of the providers can be installed" in lower:
        before = _strip_leading_package_word(body[:idx_req])
        pkg = _extract_pkg_name(before) or "unknown"
        return SolverConflict("incompatible_package", line_no, pkg, body[:160])

    idx_ni = lower.find("is not installable because")
    if idx_ni >= 0:
        before = _strip_leading_package_word(body[:idx_ni])
        pkg = _extract_pkg_name(before) or "unknown"
        return SolverConflict("incompatible_package", line_no, pkg, body[:160])

    idx_vc = lower.find("conflicts with any installable versions")
    if idx_vc >= 0:
        before = _strip_leading_package_word(_strip_trailing_which(body[:idx_vc]))
        pkg = _extract_pkg_name(before) or "unknown"
        return SolverConflict("version_conflict", line_no, pkg, body[:160])

    return None


def _is_pip_summary_abort_py(lower: str) -> bool:
    return (
        "error: subprocess-exited-with-error" in lower
        or ("building wheel for " in lower and "did not run successfully" in lower)
        or "getting requirements to build wheel did not run successfully" in lower
        or ("preparing metadata" in lower and "did not run successfully" in lower)
        or "error: could not build wheels for" in lower
        or "error: failed building wheel for" in lower
    )


def _is_pip_root_error_py(body: str, lower: str) -> bool:
    return (
        "BackendUnavailable:" in body
        or "pip._vendor.pyproject_hooks._impl.BackendUnavailable" in body
        or "error: no matching distribution found for" in lower
        or "error: cannot install" in lower
    )


def _extract_pip_target_py(body: str, lower: str) -> str:
    idx_imp = body.find("Cannot import ")
    if idx_imp >= 0:
        tok = _extract_pkg_name(body[idx_imp + 14 :])
        if tok:
            return tok
    for marker in (
        "no matching distribution found for ",
        "cannot install ",
        "building wheel for ",
        "could not build wheels for ",
        "failed building wheel for ",
    ):
        idx = lower.find(marker)
        if idx >= 0:
            tok = _extract_pkg_name(body[idx + len(marker) :])
            if tok:
                return tok
    return "pip"


def _extract_python_target_py(body: str, job_target: str) -> str:
    idx_mod = body.find("No module named ")
    if idx_mod >= 0:
        tok = _extract_pkg_name(body[idx_mod + 16 :])
        if tok:
            return tok
    return job_target or "python"


def _classify_line_py(
    line_no: int,
    body: str,
) -> tuple[bool, bool, str, SolverConflict | None]:
    if body.startswith("raise "):
        return False, False, "", None
    lower = _ascii_lower(body)
    conflict = _parse_solver_conflict_py(line_no, body, lower)
    if conflict is not None:
        return True, False, "libmamba", conflict
    if any(b in body for b in _SOLVER_BANNERS):
        return True, True, "libmamba", None
    if _is_pip_summary_abort_py(lower):
        return True, True, "pip", None
    if _is_pip_root_error_py(body, lower):
        return True, False, "pip", None
    if any(m in body for m in _CONDA_BUILD_EXACT_MARKERS) or any(
        m in lower for m in _CONDA_BUILD_LOWER_MARKERS
    ):
        return True, False, "conda-build", None
    if any(m in body for m in _PYTHON_EXCEPTION_MARKERS):
        return True, False, "python", None
    if "build stopped: subcommand failed" in body:
        return True, True, "ninja", None
    if "make" in body and "[all] Error" in body:
        return True, True, "make", None
    if "*** [" in body and "] Error" in body:
        return True, False, "make", None
    if body.startswith("FAILED:"):
        return True, False, "ninja", None
    if any(m in body for m in _ERR_MARKERS):
        tool = "ninja" if "ninja: error:" in body else "compiler"
        return True, False, tool, None
    return False, False, "", None


def _parse_error_line(
    line_no: int,
    node_idx: int,
    job_target: str,
    body: str,
) -> tuple[ErrNode | None, SolverConflict | None]:
    is_err, is_summary, tool, conflict = _classify_line_py(line_no, body)
    if not is_err:
        return None, None
    if tool in ("libmamba", "pip", "conda-build", "python"):
        lower = _ascii_lower(body)
        if tool == "libmamba":
            target = conflict.package if conflict is not None else "solver"
        elif tool == "pip":
            target = _extract_pip_target_py(body, lower)
        elif tool == "python":
            target = _extract_python_target_py(body, job_target)
        else:
            target = job_target or "conda-build"
        node = ErrNode(
            id=f"E{node_idx:03d}",
            line_no=line_no,
            target=target,
            produced_artifact="",
            produced_all=(),
            missing_artifacts=(),
            is_summary_abort=is_summary,
            message=body[:160],
            tool=tool,
        )
        return node, conflict

    produced = job_target or _infer_source_object(body)
    produced_all: list[str] = []
    missing: list[str] = []
    produced = _extract_artifacts(body, produced, produced_all, missing)
    if produced and produced not in produced_all:
        produced_all.append(produced)
    node = ErrNode(
        id=f"E{node_idx:03d}",
        line_no=line_no,
        target=produced or "unknown",
        produced_artifact=produced,
        produced_all=tuple(produced_all),
        missing_artifacts=tuple(missing),
        is_summary_abort=is_summary,
        message=body[:160],
        tool=tool,
    )
    return node, None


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


def _filter_root_nodes_py(nodes: list[ErrNode]) -> list[ErrNode]:
    """Filter in-degree == 0 causal root nodes in exact O(V) linear time."""
    non_summary_count = sum(1 for n in nodes if not n.is_summary_abort)
    producers: dict[str, int] = {}
    for i, node in enumerate(nodes):
        for art in node.produced_all:
            if not art:
                continue
            prev = producers.get(art)
            if prev is None:
                producers[art] = i
            elif prev != i:
                producers[art] = -1

    roots: list[ErrNode] = []
    for j, node in enumerate(nodes):
        if node.is_summary_abort and non_summary_count > (0 if node.is_summary_abort else 1):
            continue
        has_cause = False
        for miss in node.missing_artifacts:
            if not miss:
                continue
            prod = producers.get(miss)
            if prod is not None and (prod == -1 or prod != j):
                has_cause = True
                break
        if not has_cause:
            roots.append(node)
    return roots


def _extract_dag_roots(clean_log: str) -> tuple[list[ErrNode], int, int, list[SolverConflict]]:
    job_targets: dict[str, str] = {}
    nodes: list[ErrNode] = []
    conflicts: list[SolverConflict] = []
    collapsed = 0
    for idx, raw_line in enumerate(_split_lines_lf(clean_log)):
        job, raw_body = _strip_job_tag(raw_line)
        body = _strip_tree_prefix(raw_body)
        if not body:
            continue
        if _is_template_noise(body):
            collapsed += 1
            continue
        btarget = _detect_building_target(body)
        if btarget is not None:
            job_targets[job] = btarget
        node, conflict = _parse_error_line(idx + 1, len(nodes) + 1, job_targets.get(job, ""), body)
        if node is not None:
            nodes.append(node)
        if conflict is not None:
            conflicts.append(conflict)
    return _filter_root_nodes_py(nodes), len(nodes), collapsed, conflicts


def _parse_events_py(raw_events: Any) -> list[ErrNode]:
    if not isinstance(raw_events, list):
        return []
    nodes: list[ErrNode] = []
    for item in raw_events:
        if not isinstance(item, dict):
            continue
        idx = len(nodes) + 1
        ev_id = str(item.get("id", "")) if isinstance(item.get("id"), str) else ""
        if not ev_id:
            ev_id = f"E{idx:03d}"
        raw_ln = item.get("line_no")
        if isinstance(raw_ln, int) and not isinstance(raw_ln, bool) and raw_ln >= 0:
            line_no = raw_ln
        else:
            line_no = idx
        ev_tool = str(item.get("tool", "")) if isinstance(item.get("tool"), str) else ""
        if not ev_tool:
            ev_tool = "event"
        produced = (
            str(item.get("produced_artifact", ""))
            if isinstance(item.get("produced_artifact"), str)
            else ""
        )
        raw_target = item.get("target")
        target = str(raw_target) if isinstance(raw_target, str) and raw_target else ""
        if not target:
            target = produced or "unknown"
        raw_prod_all = item.get("produced_all")
        produced_all = (
            [x for x in raw_prod_all if isinstance(x, str) and x]
            if isinstance(raw_prod_all, list)
            else []
        )
        if produced and produced not in produced_all:
            produced_all.append(produced)
        raw_missing = item.get("missing_artifacts")
        missing = (
            [x for x in raw_missing if isinstance(x, str) and x]
            if isinstance(raw_missing, list)
            else []
        )
        is_summary = bool(item.get("is_summary_abort", False))
        raw_msg = item.get("message")
        message = str(raw_msg)[:160] if isinstance(raw_msg, str) else ""
        nodes.append(
            ErrNode(
                id=ev_id,
                line_no=line_no,
                target=target,
                produced_artifact=produced,
                produced_all=tuple(produced_all),
                missing_artifacts=tuple(missing),
                is_summary_abort=is_summary,
                message=message,
                tool=ev_tool,
            )
        )
    return nodes


def _normalize_event_for_ir(item: dict[str, Any], idx: int) -> dict[str, Any]:
    raw_ln = item.get("line_no")
    if isinstance(raw_ln, int) and not isinstance(raw_ln, bool) and raw_ln >= 0:
        line_no = raw_ln
    else:
        line_no = idx
    return {
        "id": str(item.get("id", "")),
        "line_no": line_no,
        "tool": str(item.get("tool", "")),
        "target": str(item.get("target", "")),
        "produced_artifact": str(item.get("produced_artifact", "")),
        "produced_all": [str(x) for x in (item.get("produced_all") or []) if str(x)],
        "missing_artifacts": [str(x) for x in (item.get("missing_artifacts") or []) if str(x)],
        "is_summary_abort": bool(item.get("is_summary_abort", False)),
        "message": str(item.get("message", "")),
    }


def _json_line_cost(line: str) -> int:
    if line.isascii() and line.isprintable() and '"' not in line and "\\" not in line:
        return len(line) + 2
    return len(json.dumps(line, ensure_ascii=True))


def _truncate_line_to_json_budget(line: str, max_json_bytes: int) -> str:
    if max_json_bytes <= 2:
        return ""
    if _json_line_cost(line) <= max_json_bytes:
        return line
    lo = 0
    hi = min(len(line), max_json_bytes)
    while lo < hi:
        mid = (lo + hi + 1) // 2
        if _json_line_cost(line[:mid]) <= max_json_bytes:
            lo = mid
        else:
            hi = mid - 1
    return line[:lo]


def _check_regular_log_file(path: Path) -> int:
    """Verify path refers to a regular file before opening (blocks FIFOs, devices, dirs)."""
    st = os.stat(path)
    if not stat.S_ISREG(st.st_mode):
        raise ValueError("REJECTED_NON_REGULAR_LOG_FILE")
    return st.st_size


def _read_bounded_log(raw_or_path: str | Path, max_log_bytes: int) -> tuple[str, bytes]:
    if max_log_bytes < 0:
        raise ValueError("max_log_bytes must be non-negative")
    if isinstance(raw_or_path, Path):
        st_size = _check_regular_log_file(raw_or_path)
        if st_size > max_log_bytes:
            raise ValueError(
                f"PAYLOAD_TOO_LARGE: build_log ({st_size} bytes > {max_log_bytes} bytes)"
            )
        flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
        fd = os.open(raw_or_path, flags)
        try:
            fst = os.fstat(fd)
            if not stat.S_ISREG(fst.st_mode):
                raise ValueError("REJECTED_NON_REGULAR_LOG_FILE")
            if fst.st_size > max_log_bytes:
                raise ValueError(
                    f"PAYLOAD_TOO_LARGE: build_log ({fst.st_size} bytes > {max_log_bytes} bytes)"
                )
            with os.fdopen(fd, "rb") as fh:
                fd = -1
                raw_bytes = fh.read(max_log_bytes + 1)
        finally:
            if fd >= 0:
                os.close(fd)
        check_payload_size(raw_bytes, max_bytes=max_log_bytes, label="build_log")
        if b"\x00" in raw_bytes:
            raise ValueError("REJECTED_BIDI_OR_NUL")
        return raw_bytes.decode("utf-8", errors="replace"), raw_bytes
    if "\x00" in raw_or_path:
        raise ValueError("REJECTED_BIDI_OR_NUL")
    raw_bytes = raw_or_path.encode("utf-8")
    check_payload_size(raw_bytes, max_bytes=max_log_bytes, label="build_log")
    return raw_or_path, raw_bytes


def _is_window_diagnostic_line(raw_line: str, line_no: int) -> tuple[str, str, bool]:
    if raw_line.isascii() and "\x1b" not in raw_line and "\r" not in raw_line:
        clean_line = raw_line
    else:
        clean_line, _, _ = sanitize_build_log(raw_line)
    job, raw_body = _strip_job_tag(clean_line)
    body = _strip_tree_prefix(raw_body)
    if not body or _is_template_noise(body):
        return job, "", False
    if body.startswith("Traceback (most recent call last):") or body.startswith('File "'):
        return job, body, True
    is_err, _, _, _ = _classify_line_py(line_no, body)
    return job, body, is_err


def _select_window_lines(lines: list[str], budget: int) -> list[str]:
    if len(lines) == 1:
        only = lines[0]
        if budget >= 16:
            half = (budget - 4) // 2
            head_part = _truncate_line_to_json_budget(only, half)
            tail_part = _truncate_line_to_json_budget(only[::-1], half)[::-1]
            return [head_part, tail_part]
        return [_truncate_line_to_json_budget(only, budget)]

    head_reserve = min(budget // 8, 65_536)
    tail_reserve = min(budget // 8, 131_072)
    diag_cap = max(0, budget - head_reserve - tail_reserve)
    selected: dict[int, str] = {}
    used = 0
    last_target_idx: dict[str, int] = {}

    for idx, raw_line in enumerate(lines):
        job, body, is_diag = _is_window_diagnostic_line(raw_line, idx + 1)
        if not body:
            continue
        if _detect_building_target(body) is not None:
            last_target_idx[job] = idx
        if not is_diag:
            continue
        ctx_idx = last_target_idx.get(job)
        if ctx_idx is not None and ctx_idx != idx and ctx_idx not in selected:
            ctx_line = lines[ctx_idx]
            ctx_cost = _json_line_cost(ctx_line)
            if used + ctx_cost <= diag_cap:
                selected[ctx_idx] = ctx_line
                used += ctx_cost
        cost = _json_line_cost(raw_line)
        if used + cost <= diag_cap:
            selected[idx] = raw_line
            used += cost
        elif diag_cap - used >= 64:
            clipped = _truncate_line_to_json_budget(raw_line, min(diag_cap - used, 4096))
            if clipped:
                selected[idx] = clipped
                used += _json_line_cost(clipped)

    head_cap = min((budget - used) // 3, 262_144)
    head_used = 0
    for idx, raw_line in enumerate(lines):
        if idx in selected:
            continue
        cost = _json_line_cost(raw_line)
        if head_used + cost > head_cap or used + cost > budget:
            break
        selected[idx] = raw_line
        head_used += cost
        used += cost

    for idx in range(len(lines) - 1, -1, -1):
        if idx in selected:
            continue
        raw_line = lines[idx]
        cost = _json_line_cost(raw_line)
        if used + cost > budget:
            break
        selected[idx] = raw_line
        used += cost

    if not selected and lines:
        return [_truncate_line_to_json_budget(lines[-1], budget)]
    return [selected[i] for i in sorted(selected)]


def window_build_log(
    raw_or_path: str | Path,
    *,
    max_log_bytes: int = MAX_ARCHIVE_BYTES,
    wire_budget_bytes: int = DEFAULT_WIRE_BUDGET_BYTES,
) -> tuple[str, dict[str, Any]]:
    """Deterministically window large build logs (head + diagnostics + tail) within wire budget."""
    if wire_budget_bytes <= 0 or wire_budget_bytes > MAX_STDIN_BYTES:
        raise ValueError(f"wire_budget_bytes must be in (0, {MAX_STDIN_BYTES}]")
    raw_text, raw_bytes = _read_bounded_log(raw_or_path, max_log_bytes)
    original_bytes = len(raw_bytes)
    original_sha = sha256_bytes(raw_bytes)
    lines = _split_lines_lf(raw_text)
    json_len = len(json.dumps(raw_text, ensure_ascii=True).encode("utf-8"))
    if original_bytes <= wire_budget_bytes and json_len <= wire_budget_bytes:
        return raw_text, {
            "log_windowed": False,
            "original_log_bytes": original_bytes,
            "windowed_log_bytes": original_bytes,
            "original_line_count": len(lines),
            "kept_line_count": len(lines),
            "omitted_line_count": 0,
            "original_log_sha256": original_sha,
        }
    kept = _select_window_lines(lines, wire_budget_bytes)
    windowed = "\n".join(kept)
    return windowed, {
        "log_windowed": True,
        "original_log_bytes": original_bytes,
        "windowed_log_bytes": len(windowed.encode("utf-8")),
        "original_line_count": len(lines),
        "kept_line_count": len(kept),
        "omitted_line_count": max(0, len(lines) - len(kept)),
        "original_log_sha256": original_sha,
    }


def _compute_wire_budget(
    cells: list[Any],
    events: list[Any],
    build_succeeded: bool,
    max_log_bytes: int,
) -> int:
    shell_ir = {
        "cmd": "autopsy_build",
        "build_succeeded": build_succeeded,
        "events": events,
        "log_text": "",
        "log_windowed": True,
        "matrix_cells": cells,
        "original_log_bytes": max(max_log_bytes, 0),
    }
    overhead = len(canonical_json(shell_ir).encode("utf-8"))
    budget = min(DEFAULT_WIRE_BUDGET_BYTES, MAX_STDIN_BYTES - overhead - 256)
    if budget < 1024:
        raise ValueError(
            f"PAYLOAD_TOO_LARGE: metadata overhead ({overhead} bytes) exceeds worker budget"
        )
    return budget


def _exceeds_stdin_budget(
    raw_text: str,
    orig_bytes: int,
    cells: list[Any],
    events: list[Any],
    build_succeeded: bool,
) -> bool:
    if len(raw_text.encode("utf-8")) > MAX_STDIN_BYTES:
        return True
    shell_ir = {
        "cmd": "autopsy_build",
        "build_succeeded": build_succeeded,
        "events": events,
        "log_text": "",
        "log_windowed": False,
        "matrix_cells": cells,
        "original_log_bytes": orig_bytes,
    }
    shell_len = len(canonical_json(shell_ir).encode("utf-8"))
    text_json_len = len(json.dumps(raw_text, ensure_ascii=True).encode("utf-8"))
    return (shell_len - 2 + text_json_len) > MAX_STDIN_BYTES


def _resolve_log_path_py(
    path: Path,
    *,
    max_log_bytes: int,
    wire_budget_bytes: int,
    cells: list[Any],
    events: list[Any],
    build_succeeded: bool,
) -> tuple[str, bool, int]:
    if wire_budget_bytes <= 0 or wire_budget_bytes > MAX_STDIN_BYTES:
        raise ValueError(f"wire_budget_bytes must be in (0, {MAX_STDIN_BYTES}]")
    raw_text, raw_bytes = _read_bounded_log(path, max_log_bytes)
    orig_bytes = len(raw_bytes)
    if _exceeds_stdin_budget(raw_text, orig_bytes, cells, events, build_succeeded):
        lines = _split_lines_lf(raw_text)
        kept = _select_window_lines(lines, wire_budget_bytes)
        return "\n".join(kept), True, orig_bytes
    return raw_text, False, orig_bytes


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
    raw_log_path = str(ir.get("log_path", "")) if isinstance(ir.get("log_path"), str) else ""
    build_succeeded = bool(ir.get("build_succeeded", False))
    events_list = ir["events"] if isinstance(ir.get("events"), list) else []
    cells_list = ir["matrix_cells"] if isinstance(ir.get("matrix_cells"), list) else []

    if raw_log_path and not raw_log:
        raw_max = ir.get("max_log_bytes")
        max_log_bytes = (
            raw_max
            if isinstance(raw_max, int) and not isinstance(raw_max, bool)
            else MAX_ARCHIVE_BYTES
        )
        raw_wb = ir.get("wire_budget_bytes")
        wire_budget = (
            raw_wb
            if isinstance(raw_wb, int) and not isinstance(raw_wb, bool)
            else DEFAULT_WIRE_BUDGET_BYTES
        )
        raw_log, log_windowed, original_log_bytes = _resolve_log_path_py(
            Path(raw_log_path),
            max_log_bytes=max_log_bytes,
            wire_budget_bytes=wire_budget,
            cells=cells_list,
            events=events_list,
            build_succeeded=build_succeeded,
        )
    else:
        log_windowed = bool(ir.get("log_windowed", False))
        raw_orig = ir.get("original_log_bytes")
        if isinstance(raw_orig, int) and not isinstance(raw_orig, bool) and raw_orig >= 0:
            original_log_bytes = raw_orig
        else:
            original_log_bytes = len(raw_log.encode("utf-8"))

    canon_input: dict[str, Any] = {
        "cmd": "autopsy_build",
        "build_succeeded": build_succeeded,
        "events": events_list,
        "log_text": raw_log,
        "log_windowed": log_windowed,
        "matrix_cells": cells_list,
        "original_log_bytes": original_log_bytes,
    }
    input_sha256 = sha256_text(canonical_json(canon_input))

    clean_log, ansi_stripped, bidi_stripped = sanitize_build_log(raw_log)
    event_nodes = _parse_events_py(events_list)
    used_events = len(event_nodes) > 0
    if used_events:
        roots = _filter_root_nodes_py(event_nodes)
        total_nodes = len(event_nodes)
        collapsed = 0
        solver_conflicts: list[SolverConflict] = []
    else:
        roots, total_nodes, collapsed, solver_conflicts = _extract_dag_roots(clean_log)

    if used_events:
        log_status = "STRUCTURED_EVENTS"
    elif total_nodes > 0:
        log_status = "PARSED_ERRORS"
    elif not raw_log.strip():
        log_status = "CLEAN_EMPTY"
    else:
        log_status = "UNPARSED_LOG"

    cells = [
        {
            "cell_id": str(c.get("cell_id", "")),
            "coords": {str(k): str(v) for k, v in dict(c.get("coords") or {}).items()},
            "failed": bool(c.get("failed", False)),
        }
        for c in cells_list
        if isinstance(c, dict)
    ]
    out: dict[str, Any] = {
        "schema_version": RECEIPT_SCHEMA_VERSION,
        "input_sha256": input_sha256,
        "ansi_stripped": ansi_stripped,
        "bidi_stripped": bidi_stripped,
        "collapsed_template_notes": collapsed,
        "total_error_nodes": total_nodes,
        "root_errors": [
            {
                "id": r.id,
                "line_no": r.line_no,
                "tool": r.tool,
                "target": r.target,
                "produced_artifact": r.produced_artifact,
                "message": r.message,
            }
            for r in roots
        ],
        "solver_conflicts": [
            {
                "kind": sc.kind,
                "line_no": sc.line_no,
                "package": sc.package,
                "detail": sc.detail,
            }
            for sc in solver_conflicts
        ],
        "log_status": log_status,
        "unparsed_log": False,
        "log_windowed": log_windowed,
        "original_log_bytes": original_log_bytes,
    }
    if not used_events and raw_log.strip() and not roots:
        if build_succeeded:
            return _finish_trairupya_out(out, "WHITE", "WHITE_CLEAN_BUILD_LOG")
        out["unparsed_log"] = True
        return _finish_trairupya_out(out, "BLACK", "UNPARSED_LOG")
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


def _extract_autopsy_metadata(
    log_or_payload: str | Path | dict[str, Any],
    *,
    matrix_cells: list[dict[str, Any]] | None,
    events: list[dict[str, Any]] | None,
    build_succeeded: bool,
) -> tuple[
    Path | None,
    str,
    list[dict[str, Any]],
    list[dict[str, Any]],
    bool,
    bool,
    int,
]:
    log_path_obj: Path | None = None
    raw_text = ""
    pre_windowed = False
    pre_orig_bytes = -1
    if isinstance(log_or_payload, Path):
        log_path_obj = log_or_payload
        cells = list(matrix_cells or [])
        ev_src = list(events or [])
        build_ok = bool(build_succeeded)
    elif isinstance(log_or_payload, dict):
        cells = list(log_or_payload.get("matrix_cells", matrix_cells or []))
        raw_ev = log_or_payload.get("events")
        ev_src = list(raw_ev) if isinstance(raw_ev, list) else list(events or [])
        build_ok = bool(log_or_payload.get("build_succeeded", build_succeeded))
        if log_or_payload.get("log_path") and not log_or_payload.get("log_text"):
            log_path_obj = Path(str(log_or_payload["log_path"]))
        else:
            raw_text = str(log_or_payload.get("log_text", ""))
        pre_windowed = bool(log_or_payload.get("log_windowed", False))
        raw_ob = log_or_payload.get("original_log_bytes")
        if isinstance(raw_ob, int) and not isinstance(raw_ob, bool) and raw_ob >= 0:
            pre_orig_bytes = raw_ob
    else:
        raw_text = log_or_payload
        cells = list(matrix_cells or [])
        ev_src = list(events or [])
        build_ok = bool(build_succeeded)

    norm_events = [
        _normalize_event_for_ir(item, i)
        for i, item in enumerate((x for x in ev_src if isinstance(x, dict)), start=1)
    ]
    return (
        log_path_obj,
        raw_text,
        cells,
        norm_events,
        build_ok,
        pre_windowed,
        pre_orig_bytes,
    )


@invariant_contract(
    "log_bytes <= 67108864 and max_conjunction_arity <= 3 and vipaksa_overlap == 0",
    max_bytes=MAX_ARCHIVE_BYTES,
)
@rule_contract(
    "WHITE iff indegree_zero_roots_nonempty and unique_trairupya_proven else BLACK(probe_cell)",
    max_bytes=MAX_ARCHIVE_BYTES,
)
def autopsy_build(
    log_or_payload: str | Path | dict[str, Any],
    *,
    matrix_cells: list[dict[str, Any]] | None = None,
    events: list[dict[str, Any]] | None = None,
    build_succeeded: bool = False,
    max_log_bytes: int = MAX_ARCHIVE_BYTES,
    use_rust: bool = True,
) -> dict[str, Any]:
    """Isolate in-degree-0 build root errors and Dharmakirti Trairupya matrix causes."""
    if max_log_bytes < 0:
        raise ValueError("max_log_bytes must be non-negative")
    (
        log_path_obj,
        raw_str,
        cells,
        norm_events,
        build_ok,
        pre_windowed,
        pre_orig_bytes,
    ) = _extract_autopsy_metadata(
        log_or_payload,
        matrix_cells=matrix_cells,
        events=events,
        build_succeeded=build_succeeded,
    )

    if log_path_obj is not None:
        st_size = _check_regular_log_file(log_path_obj)
        if st_size > max_log_bytes:
            raise ValueError(
                f"PAYLOAD_TOO_LARGE: build_log ({st_size} bytes > {max_log_bytes} bytes)"
            )
        wire_budget = _compute_wire_budget(cells, norm_events, build_ok, max_log_bytes)
        ir: dict[str, Any] = {
            "cmd": "autopsy_build",
            "log_path": str(log_path_obj.resolve()),
            "max_log_bytes": max_log_bytes,
            "wire_budget_bytes": wire_budget,
            "matrix_cells": cells,
            "events": norm_events,
            "build_succeeded": build_ok,
        }
        return invoke_kernel(ir, _autopsy_build_python_ir, use_rust=use_rust)

    raw_text, raw_bytes = _read_bounded_log(raw_str, max_log_bytes)
    orig_bytes = pre_orig_bytes if pre_orig_bytes >= 0 else len(raw_bytes)
    log_windowed = pre_windowed

    if _exceeds_stdin_budget(raw_text, orig_bytes, cells, norm_events, build_ok):
        wire_budget = _compute_wire_budget(cells, norm_events, build_ok, max_log_bytes)
        lines = _split_lines_lf(raw_text)
        raw_text = "\n".join(_select_window_lines(lines, wire_budget))
        log_windowed = True

    ir = {
        "cmd": "autopsy_build",
        "log_text": raw_text,
        "matrix_cells": cells,
        "events": norm_events,
        "build_succeeded": build_ok,
        "log_windowed": log_windowed,
        "original_log_bytes": orig_bytes,
    }
    return invoke_kernel(ir, _autopsy_build_python_ir, use_rust=use_rust)


register_python_fallback("autopsy_build", _autopsy_build_python_ir)
