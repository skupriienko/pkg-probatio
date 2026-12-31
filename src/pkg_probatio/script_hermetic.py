"""Build-script hermeticity prover (POSIX shell & Windows batch, O(N) zero-regex)."""

from __future__ import annotations

import os
import stat
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from pkg_probatio.conda_adapter import (
    build_selector_context,
    parse_conda_yaml,
    read_regular_text_file,
)
from pkg_probatio.contracts import (
    MAX_STDIN_BYTES,
    RECEIPT_SCHEMA_VERSION,
    canonical_json,
    check_payload_size,
    finalize_receipt,
    invariant_contract,
    rule_contract,
    sha256_text,
)
from pkg_probatio.rust_bridge import invoke_kernel, register_python_fallback

MAX_SCRIPT_BYTES = 1_048_576
MAX_EMBEDDED_DEPTH = 4

PLANE_CWE78 = "CWE78_AND_SECRET_HYGIENE"
PLANE_NETWORK = "OFFLINE_NETWORK_HERMETICITY"
PLANE_PIPE = "PIPE_DEADLOCK_AND_BUFFERED_RUNNER"
PLANE_PREFIX = "BUILD_PREFIX_QUARANTINE"
PLANE_EXIT = "FAIL_CLOSED_EXIT_DISCIPLINE"

ALL_PLANES: tuple[str, ...] = (
    PLANE_CWE78,
    PLANE_NETWORK,
    PLANE_PIPE,
    PLANE_PREFIX,
    PLANE_EXIT,
)

PLANE_PRIORITY: dict[str, int] = {
    PLANE_CWE78: 1,
    PLANE_NETWORK: 2,
    PLANE_PIPE: 3,
    PLANE_PREFIX: 4,
    PLANE_EXIT: 5,
}

PLANE_REASON_CODE: dict[str, str] = {
    PLANE_CWE78: "BLACK_SCRIPT_UNSAFE_EVAL_OR_SECRET",
    PLANE_NETWORK: "BLACK_SCRIPT_NETWORK_EGRESS",
    PLANE_PIPE: "BLACK_SCRIPT_PIPE_DEADLOCK_RISK",
    PLANE_PREFIX: "BLACK_SCRIPT_BUILD_PREFIX_LEAK",
    PLANE_EXIT: "BLACK_SCRIPT_FAIL_OPEN",
}

_SECRET_SUBSTRINGS: tuple[str, ...] = (
    "SECRET",
    "TOKEN",
    "PASSWORD",
    "API_KEY",
    "PRIVATE_KEY",
)

_POSIX_PRIMARY_BUILD_CMDS: frozenset[str] = frozenset(
    {"cmake", "make", "gmake", "ninja", "cargo", "pip", "pip3", "pytest"}
)

_BAT_PRIMARY_BUILD_CMDS: frozenset[str] = frozenset(
    {
        "cmake",
        "nmake",
        "ninja",
        "msbuild",
        "cargo",
        "pip",
        "pip3",
        "python",
        "python3",
        "%python%",
        "!python!",
    }
)

_POSIX_TRANSFER_CMDS: frozenset[str] = frozenset({"cp", "install", "mv", "ln", "rsync"})
_BAT_TRANSFER_CMDS: frozenset[str] = frozenset({"copy", "xcopy", "robocopy", "move", "mklink"})

_DIRECT_NET_CMDS: frozenset[str] = frozenset(
    {"curl", "wget", "aria2c", "svn", "invoke-webrequest", "iwr", "invoke-restmethod", "irm"}
)

_GIT_NET_SUBCMDS: frozenset[str] = frozenset({"clone", "fetch", "pull"})
_CARGO_NET_SUBCMDS: frozenset[str] = frozenset({"build", "install", "test"})
_NPM_NET_SUBCMDS: frozenset[str] = frozenset({"install", "i", "ci"})
_PNPM_NET_SUBCMDS: frozenset[str] = frozenset({"install", "i", "add"})
_FIFO_IGNORE_CMDS: frozenset[str] = frozenset(
    {"mkfifo", "mknod", "rm", "unlink", "ls", "stat", "chmod", "test", "[", "[["}
)

_RPATH_MARKERS: tuple[str, ...] = (
    "-wl,-rpath",
    "-rpath",
    "install_rpath",
    "cmake_install_rpath",
    "--set-rpath",
    "--add-rpath",
    "-add_rpath",
)

_RPATH_FLAG_ONLY: frozenset[str] = frozenset(
    {"-wl,-rpath", "-rpath", "--set-rpath", "--add-rpath", "-add_rpath"}
)

_JINJA_ENV_POSIX: tuple[tuple[str, str], ...] = (
    ("{{ PYTHON }}", "$PYTHON"),
    ("{{PYTHON}}", "$PYTHON"),
    ("{{ PREFIX }}", "$PREFIX"),
    ("{{PREFIX}}", "$PREFIX"),
    ("{{ BUILD_PREFIX }}", "$BUILD_PREFIX"),
    ("{{BUILD_PREFIX}}", "$BUILD_PREFIX"),
    ("{{ SP_DIR }}", "$SP_DIR"),
    ("{{SP_DIR}}", "$SP_DIR"),
    ("{{ SRC_DIR }}", "$SRC_DIR"),
    ("{{SRC_DIR}}", "$SRC_DIR"),
    ("{{ STDLIB_DIR }}", "$STDLIB_DIR"),
    ("{{STDLIB_DIR}}", "$STDLIB_DIR"),
)

_JINJA_ENV_BAT: tuple[tuple[str, str], ...] = (
    ("{{ PYTHON }}", "%PYTHON%"),
    ("{{PYTHON}}", "%PYTHON%"),
    ("{{ PREFIX }}", "%PREFIX%"),
    ("{{PREFIX}}", "%PREFIX%"),
    ("{{ BUILD_PREFIX }}", "%BUILD_PREFIX%"),
    ("{{BUILD_PREFIX}}", "%BUILD_PREFIX%"),
    ("{{ SP_DIR }}", "%SP_DIR%"),
    ("{{SP_DIR}}", "%SP_DIR%"),
    ("{{ SRC_DIR }}", "%SRC_DIR%"),
    ("{{SRC_DIR}}", "%SRC_DIR%"),
    ("{{ STDLIB_DIR }}", "%STDLIB_DIR%"),
    ("{{STDLIB_DIR}}", "%STDLIB_DIR%"),
)


@dataclass
class _Tok:
    text: str
    expandable: str
    quoted: bool
    single_quoted: bool
    line_no: int


@dataclass
class _Cmd:
    line_no: int
    env_assigns: list[_Tok] = field(default_factory=list)
    words: list[_Tok] = field(default_factory=list)
    redirs: list[tuple[str, str]] = field(default_factory=list)
    heredocs: list[str] = field(default_factory=list)
    in_cond: bool = False
    in_pipeline: bool = False
    negated: bool = False
    backgrounded: bool = False
    sep_before: str = ""
    sep_after: str = ""


@dataclass
class _Violation:
    plane: str
    reason_code: str
    script: str
    line_no: int
    command: str
    detail: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "command": self.command,
            "detail": self.detail,
            "line_no": self.line_no,
            "plane": self.plane,
            "reason_code": self.reason_code,
            "script": self.script,
        }


# ---------------------------------------------------------------------------
# Dialect detection & meta.yaml / recipe-dir extraction
# ---------------------------------------------------------------------------


def _detect_dialect(requested: str, name: str, content: str) -> str:
    req = requested.strip().lower()
    if req in ("posix", "sh", "bash"):
        return "posix"
    if req in ("bat", "cmd", "batch", "windows"):
        return "bat"

    low_name = name.strip().lower()
    if low_name.endswith((".bat", ".cmd")):
        return "bat"
    if low_name.endswith((".sh", ".bash", ".zsh", ".ksh", ".ash")):
        return "posix"

    for raw_line in content.splitlines():
        stripped = raw_line.strip()
        if not stripped:
            continue
        low_line = stripped.lower()
        if stripped.startswith("#!"):
            return "posix"
        if (
            low_line.startswith("@echo")
            or low_line.startswith("rem ")
            or low_line == "rem"
            or stripped.startswith("::")
        ):
            return "bat"
        break

    low_all = content.lower()
    bat_markers = (
        "%prefix%",
        "%build_prefix%",
        "%python%",
        "%sp_dir%",
        "%src_dir%",
        "%errorlevel%",
        "if errorlevel",
        "exit /b",
        "nmake",
        "msbuild",
        "xcopy",
        "robocopy",
    )
    posix_markers = (
        "$prefix",
        "${prefix}",
        "$build_prefix",
        "${build_prefix}",
        "$python",
        "${python}",
        "set -e",
        "set -o pipefail",
        "#!/",
    )
    has_bat = any(m in low_all for m in bat_markers)
    has_posix = any(m in low_all for m in posix_markers)
    if has_bat and not has_posix:
        return "bat"
    return "posix"


def _strip_jinja_directives(raw_yaml: str) -> str:
    out_lines: list[str] = []
    for line in raw_yaml.splitlines():
        s = line.strip()
        if s.startswith(("{%", "{#")) and (s.endswith(("%}", "#}"))):
            continue
        out_lines.append(line)
    return "\n".join(out_lines)


def _normalize_inline_jinja_vars(text: str, dialect: str) -> str:
    repls = _JINJA_ENV_BAT if dialect == "bat" else _JINJA_ENV_POSIX
    cur = text
    for old, new in repls:
        if old in cur:
            cur = cur.replace(old, new)
    return cur


def _coerce_script_field(val: Any) -> str:
    if isinstance(val, str):
        return val
    if isinstance(val, list):
        parts = [str(x) for x in val if x is not None]
        return "\n".join(parts)
    return ""


def _is_script_file_ref(text: str) -> bool:
    s = text.strip()
    if not s or "\n" in s or " " in s or "\t" in s:
        return False
    low = s.lower()
    return low.endswith((".sh", ".bash", ".bat", ".cmd"))


def _resolve_safe_recipe_child(recipe_dir: Path, rel_name: str) -> Path | None:
    if not rel_name or rel_name.startswith(("/", "\\")) or ".." in Path(rel_name).parts:
        return None
    root = recipe_dir.resolve()
    cand = (recipe_dir / rel_name).resolve()
    try:
        cand.relative_to(root)
    except ValueError:
        return None
    if cand.exists():
        return cand
    return None


def _extract_meta_yaml_scripts(
    meta_text: str,
    *,
    meta_label: str,
    recipe_dir: Path | None,
    already_loaded: set[str],
    requested_dialect: str,
) -> list[dict[str, str]]:
    cleaned = _strip_jinja_directives(meta_text)
    parsed_unix = parse_conda_yaml(cleaned, selector_ctx=build_selector_context("linux-64"))
    parsed_win = parse_conda_yaml(cleaned, selector_ctx=build_selector_context("win-64"))
    if not isinstance(parsed_unix, dict):
        parsed_unix = {}
    if not isinstance(parsed_win, dict):
        parsed_win = {}

    extracted: list[dict[str, str]] = []

    def _collect_pair(label: str, unix_val: Any, win_val: Any) -> None:
        u_txt = _coerce_script_field(unix_val).strip()
        w_txt = _coerce_script_field(win_val).strip()
        if not u_txt and not w_txt:
            return
        if u_txt == w_txt:
            if recipe_dir is not None and _is_script_file_ref(u_txt):
                norm_ref = Path(u_txt).name
                if norm_ref in already_loaded:
                    return
                child = _resolve_safe_recipe_child(recipe_dir, u_txt)
                if child is not None:
                    already_loaded.add(norm_ref)
                    body = read_regular_text_file(
                        child, max_bytes=MAX_SCRIPT_BYTES, label=str(child)
                    )
                    dial = _detect_dialect(requested_dialect, norm_ref, body)
                    extracted.append({"name": norm_ref, "dialect": dial, "content": body})
                    return
            dial = _detect_dialect(requested_dialect, label, u_txt)
            body = _normalize_inline_jinja_vars(u_txt, dial)
            check_payload_size(body, max_bytes=MAX_SCRIPT_BYTES, label=label)
            extracted.append({"name": label, "dialect": dial, "content": body})
            return

        for plat_tag, plat_dial, txt in (("posix", "posix", u_txt), ("bat", "bat", w_txt)):
            if not txt:
                continue
            if recipe_dir is not None and _is_script_file_ref(txt):
                norm_ref = Path(txt).name
                if norm_ref in already_loaded:
                    continue
                child = _resolve_safe_recipe_child(recipe_dir, txt)
                if child is not None:
                    already_loaded.add(norm_ref)
                    body = read_regular_text_file(
                        child, max_bytes=MAX_SCRIPT_BYTES, label=str(child)
                    )
                    dial = _detect_dialect(plat_dial, norm_ref, body)
                    extracted.append({"name": norm_ref, "dialect": dial, "content": body})
                    continue
            body = _normalize_inline_jinja_vars(txt, plat_dial)
            item_name = f"{label}[{plat_tag}]"
            check_payload_size(body, max_bytes=MAX_SCRIPT_BYTES, label=item_name)
            extracted.append({"name": item_name, "dialect": plat_dial, "content": body})

    u_bld_raw = parsed_unix.get("build")
    w_bld_raw = parsed_win.get("build")
    u_bld: dict[str, Any] = u_bld_raw if isinstance(u_bld_raw, dict) else {}
    w_bld: dict[str, Any] = w_bld_raw if isinstance(w_bld_raw, dict) else {}
    _collect_pair(f"{meta_label}:build.script", u_bld.get("script"), w_bld.get("script"))

    u_outs_raw = parsed_unix.get("outputs")
    w_outs_raw = parsed_win.get("outputs")
    u_outs: list[Any] = u_outs_raw if isinstance(u_outs_raw, list) else []
    w_outs: list[Any] = w_outs_raw if isinstance(w_outs_raw, list) else []
    u_out_map: dict[str, Any] = {}
    w_out_map: dict[str, Any] = {}
    for idx, item in enumerate(u_outs):
        if isinstance(item, dict):
            key = str(item.get("name") or f"output_{idx}")
            u_out_map[key] = item.get("script")
    for idx, item in enumerate(w_outs):
        if isinstance(item, dict):
            key = str(item.get("name") or f"output_{idx}")
            w_out_map[key] = item.get("script")
    for key in sorted(set(u_out_map) | set(w_out_map)):
        _collect_pair(f"{meta_label}:outputs.{key}.script", u_out_map.get(key), w_out_map.get(key))

    return extracted


def _normalize_script_input(
    source: str | Path | dict[str, Any],
    *,
    dialect: str,
    script_name: str,
    allow_network: bool,
) -> dict[str, Any]:
    scripts: list[dict[str, str]] = []
    eff_allow_network = bool(allow_network)

    if isinstance(source, dict):
        eff_allow_network = bool(allow_network or source.get("allow_network", False))
        raw_scripts = source.get("scripts")
        if isinstance(raw_scripts, list):
            for idx, item in enumerate(raw_scripts):
                if not isinstance(item, dict):
                    continue
                name = str(item.get("name") or script_name or f"script_{idx}")
                content = str(item.get("content", ""))
                check_payload_size(content, max_bytes=MAX_SCRIPT_BYTES, label=name)
                dial = _detect_dialect(str(item.get("dialect") or dialect or "auto"), name, content)
                scripts.append({"name": name, "dialect": dial, "content": content})
        elif "content" in source:
            name = str(source.get("name") or script_name or "script")
            content = str(source.get("content", ""))
            check_payload_size(content, max_bytes=MAX_SCRIPT_BYTES, label=name)
            dial = _detect_dialect(str(source.get("dialect") or dialect or "auto"), name, content)
            scripts.append({"name": name, "dialect": dial, "content": content})
    elif isinstance(source, Path):
        st = os.stat(source)
        if stat.S_ISDIR(st.st_mode):
            loaded_names: set[str] = set()
            for fname, fdial in (("build.sh", "posix"), ("bld.bat", "bat")):
                cand = source / fname
                if cand.exists():
                    body = read_regular_text_file(
                        cand, max_bytes=MAX_SCRIPT_BYTES, label=str(cand)
                    )
                    loaded_names.add(fname)
                    scripts.append({"name": fname, "dialect": fdial, "content": body})
            meta_path = source / "meta.yaml"
            if not meta_path.exists():
                alt = source / "recipe.yaml"
                if alt.exists():
                    meta_path = alt
            if meta_path.exists():
                meta_text = read_regular_text_file(
                    meta_path, max_bytes=MAX_SCRIPT_BYTES, label=str(meta_path)
                )
                scripts.extend(
                    _extract_meta_yaml_scripts(
                        meta_text,
                        meta_label=meta_path.name,
                        recipe_dir=source,
                        already_loaded=loaded_names,
                        requested_dialect=dialect,
                    )
                )
        else:
            body = read_regular_text_file(source, max_bytes=MAX_SCRIPT_BYTES, label=str(source))
            fname = script_name or source.name
            if source.suffix.lower() in (".yaml", ".yml"):
                scripts.extend(
                    _extract_meta_yaml_scripts(
                        body,
                        meta_label=fname,
                        recipe_dir=source.parent if source.parent.is_dir() else None,
                        already_loaded=set(),
                        requested_dialect=dialect,
                    )
                )
            else:
                dial = _detect_dialect(dialect, fname, body)
                scripts.append({"name": fname, "dialect": dial, "content": body})
    else:
        content = str(source)
        name = script_name or ("bld.bat" if dialect.strip().lower() == "bat" else "build.sh")
        check_payload_size(content, max_bytes=MAX_SCRIPT_BYTES, label=name)
        dial = _detect_dialect(dialect, script_name, content)
        scripts.append({"name": name, "dialect": dial, "content": content})

    return {
        "cmd": "prove_script",
        "allow_network": eff_allow_network,
        "scripts": scripts,
    }


def _filter_allowlisted_script_ir(ir: dict[str, Any]) -> dict[str, Any]:
    raw_scripts = ir.get("scripts")
    clean_scripts: list[dict[str, str]] = []
    if isinstance(raw_scripts, list):
        for idx, item in enumerate(raw_scripts):
            if not isinstance(item, dict):
                continue
            name = str(item.get("name") or f"script_{idx}")
            content = str(item.get("content", ""))
            raw_dial = str(item.get("dialect") or "auto")
            dial = _detect_dialect(raw_dial, name, content)
            clean_scripts.append({"name": name, "dialect": dial, "content": content})
    return {
        "cmd": "prove_script",
        "allow_network": bool(ir.get("allow_network", False)),
        "scripts": clean_scripts,
    }


# ---------------------------------------------------------------------------
# Shared lexical helpers (O(N), zero-regex)
# ---------------------------------------------------------------------------


def _is_ident_start(ch: str) -> bool:
    return ch == "_" or ("a" <= ch <= "z") or ("A" <= ch <= "Z")


def _is_ident_char(ch: str) -> bool:
    return _is_ident_start(ch) or ("0" <= ch <= "9")


def _is_env_assign_str(text: str) -> bool:
    eq = text.find("=")
    if eq <= 0:
        return False
    name = text[:eq]
    return _is_ident_start(name[0]) and all(_is_ident_char(c) for c in name[1:])


def _cmd_basename(raw: str, *, is_bat: bool = False) -> str:
    s = raw.strip()
    if is_bat:
        s = s.lstrip("@").strip('"').strip("'")
    slash = max(s.rfind("/"), s.rfind("\\"))
    base = s[slash + 1 :] if slash >= 0 else s
    low = base.lower()
    if is_bat:
        for ext in (".exe", ".bat", ".cmd", ".com"):
            if low.endswith(ext) and len(low) > len(ext):
                low = low[: -len(ext)]
                break
        return low
    return base


def _is_python_invoker(raw: str, *, is_bat: bool) -> bool:
    if is_bat:
        s = raw.strip().lstrip("@").strip('"').strip("'").lower()
        if s in ("%python%", "!python!", "python", "python3", "py"):
            return True
        base = _cmd_basename(s, is_bat=True)
        return base in ("python", "python3") or (
            base.startswith("python3.") and base[8:].replace(".", "").isdigit()
        )
    s = raw.strip()
    if s in ("$PYTHON", "${PYTHON}", "$PYTHON3", "${PYTHON3}"):
        return True
    base = _cmd_basename(s, is_bat=False).lower()
    if base in ("python", "python3"):
        return True
    return base.startswith("python3.") and base[8:].replace(".", "").isdigit()


def _is_pip_invoker(raw: str, *, is_bat: bool) -> bool:
    base = _cmd_basename(raw, is_bat=is_bat).lower()
    if base in ("pip", "pip3"):
        return True
    return base.startswith("pip3.") and base[5:].replace(".", "").isdigit()


def _has_env_var_ref(text: str, var_name: str, *, is_bat: bool) -> bool:
    if not text:
        return False
    if is_bat:
        low = text.lower()
        vlow = var_name.lower()
        if f"%{vlow}%" in low or f"!{vlow}!" in low:
            return True
    n = len(text)
    vlen = len(var_name)
    i = 0
    while i < n:
        if text[i] == "$":
            start = i + 2 if (i + 1 < n and text[i + 1] == "{") else i + 1
            end = start + vlen
            if end <= n and text[start:end] == var_name and (
                end == n or not _is_ident_char(text[end])
            ):
                return True
        i += 1
    return False


def _has_build_prefix(text: str, *, is_bat: bool) -> bool:
    return _has_env_var_ref(text, "BUILD_PREFIX", is_bat=is_bat)


def _has_host_target_prefix(text: str, *, is_bat: bool) -> bool:
    return (
        _has_env_var_ref(text, "PREFIX", is_bat=is_bat)
        or _has_env_var_ref(text, "SP_DIR", is_bat=is_bat)
        or _has_env_var_ref(text, "STDLIB_DIR", is_bat=is_bat)
    )


def _extract_var_names(text: str, *, is_bat: bool) -> list[str]:
    found: list[str] = []
    n = len(text)
    i = 0
    if is_bat:
        while i < n:
            ch = text[i]
            if ch in ("%", "!"):
                close = text.find(ch, i + 1)
                if close > i + 1:
                    inner = text[i + 1 : close]
                    colon = inner.find(":")
                    name = inner[:colon] if colon >= 0 else inner
                    if name and all(_is_ident_char(c) for c in name):
                        found.append(name)
                    i = close + 1
                    continue
            i += 1
        return found

    while i < n:
        if text[i] == "$":
            if i + 1 < n and text[i + 1] == "{":
                j = i + 2
                if j < n and text[j] in ("#", "!"):
                    j += 1
                start = j
                while j < n and _is_ident_char(text[j]):
                    j += 1
                if j > start:
                    found.append(text[start:j])
                i = j
                continue
            j = i + 1
            if j < n and _is_ident_start(text[j]):
                start = j
                while j < n and _is_ident_char(text[j]):
                    j += 1
                found.append(text[start:j])
                i = j
                continue
        i += 1
    return found


def _is_secret_var_name(var_name: str) -> bool:
    up = var_name.upper()
    return any(sub in up for sub in _SECRET_SUBSTRINGS)


def _extract_dollar_paren_snippets(text: str) -> list[str]:
    snippets: list[str] = []
    n = len(text)
    i = 0
    while i + 1 < n:
        if text[i] == "$" and text[i + 1] == "(":
            if i + 2 < n and text[i + 2] == "(":
                i += 3
                continue
            depth = 1
            j = i + 2
            in_sq = False
            in_dq = False
            while j < n and depth > 0:
                ch = text[j]
                if ch == "\\" and not in_sq and j + 1 < n:
                    j += 2
                    continue
                if ch == "'" and not in_dq:
                    in_sq = not in_sq
                elif ch == '"' and not in_sq:
                    in_dq = not in_dq
                elif not in_sq and not in_dq:
                    if ch == "(":
                        depth += 1
                    elif ch == ")":
                        depth -= 1
                j += 1
            if depth == 0:
                inner = text[i + 2 : j - 1].strip()
                if inner:
                    snippets.append(inner)
                i = j
                continue
        i += 1
    return snippets


def _format_cmd_summary(words: list[_Tok], env_assigns: list[_Tok]) -> str:
    parts = [t.text for t in env_assigns] + [t.text for t in words]
    joined = " ".join(parts).replace("\n", " ").strip()
    if len(joined) > 120:
        return joined[:117] + "..."
    return joined


# ---------------------------------------------------------------------------
# Inline Python PIPE + .wait() deadlock detector (O(N), zero-regex)
# ---------------------------------------------------------------------------


def _strip_python_comments_and_find_tokens(code: str) -> str:
    """Strip Python # comments outside quotes in O(N) while preserving code text."""
    out: list[str] = []
    n = len(code)
    i = 0
    while i < n:
        ch = code[i]
        if ch in ("'", '"'):
            if i + 2 < n and code[i + 1] == ch and code[i + 2] == ch:
                q3 = ch * 3
                out.append(q3)
                i += 3
                while i < n:
                    if code[i] == "\\" and i + 1 < n:
                        out.append(code[i : i + 2])
                        i += 2
                        continue
                    if i + 2 < n and code[i : i + 3] == q3:
                        out.append(q3)
                        i += 3
                        break
                    out.append(code[i])
                    i += 1
                continue
            out.append(ch)
            i += 1
            while i < n:
                if code[i] == "\\" and i + 1 < n:
                    out.append(code[i : i + 2])
                    i += 2
                    continue
                out.append(code[i])
                if code[i] == ch or code[i] == "\n":
                    i += 1
                    break
                i += 1
            continue
        if ch == "#":
            while i < n and code[i] != "\n":
                i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _has_pipe_kwarg(compact: str) -> bool:
    for kw in ("stdout=", "stderr="):
        pos = 0
        while True:
            idx = compact.find(kw, pos)
            if idx < 0:
                break
            tail = compact[idx + len(kw) :]
            if tail.startswith(("PIPE", "subprocess.PIPE", "sp.PIPE")):
                return True
            pos = idx + len(kw)
    return False


def _inline_python_has_wait_pipe_deadlock(code: str) -> bool:
    stripped = _strip_python_comments_and_find_tokens(code)
    popen_idx = stripped.find("Popen(")
    if popen_idx < 0:
        return False
    after_popen = stripped[popen_idx:]
    compact = "".join(ch for ch in after_popen if ch not in (" ", "\t", "\r"))
    if not _has_pipe_kwarg(compact):
        return False
    wait_idx = after_popen.find(".wait(")
    if wait_idx < 0:
        return False
    drain_markers = (
        ".communicate(",
        ".stdout.read(",
        ".stderr.read(",
        ".stdout.readline(",
        ".stderr.readline(",
        ".stdout.readlines(",
        ".stderr.readlines(",
        "in ",
    )
    drain_positions: list[int] = []
    for marker in drain_markers:
        pos = after_popen.find(marker)
        if pos >= 0:
            if marker == "in ":
                line_end = after_popen.find("\n", pos)
                seg = after_popen[pos:] if line_end < 0 else after_popen[pos:line_end]
                if ".stdout" in seg or ".stderr" in seg:
                    drain_positions.append(pos)
            else:
                drain_positions.append(pos)
    if not drain_positions:
        return True
    return wait_idx < min(drain_positions)


# ---------------------------------------------------------------------------
# POSIX tokenizer & analyzer (O(N), zero-regex)
# ---------------------------------------------------------------------------


def _parse_shebang_errexit(content: str) -> bool:
    if not content.startswith("#!"):
        return False
    nl = content.find("\n")
    first = content if nl < 0 else content[:nl]
    parts = first[2:].split()
    for part in parts[1:]:
        if part.startswith("-") and not part.startswith("--") and "e" in part[1:]:
            return True
    return False


def _tokenize_posix(content: str) -> list[_Cmd]:
    text = content.replace("\r\n", "\n").replace("\r", "\n")
    n = len(text)
    i = 0
    line_no = 1

    # Raw stream of items: ("WORD", _Tok) or ("OP", op_str, line_no)
    items: list[tuple[str, Any, int]] = []
    pending_heredocs: list[tuple[bool, str, int]] = []
    heredoc_bodies: dict[int, list[str]] = {}
    last_op = ""

    def _consume_heredocs() -> None:
        nonlocal i, line_no
        if not pending_heredocs:
            return
        queue = list(pending_heredocs)
        pending_heredocs.clear()
        for strip_tabs, delim, target_item_idx in queue:
            lines: list[str] = []
            while i < n:
                nl = text.find("\n", i)
                if nl < 0:
                    raw_l = text[i:]
                    i = n
                else:
                    raw_l = text[i:nl]
                    i = nl + 1
                    line_no += 1
                cmp_l = raw_l.lstrip("\t") if strip_tabs else raw_l
                if cmp_l == delim:
                    break
                lines.append(raw_l)
            heredoc_bodies.setdefault(target_item_idx, []).append("\n".join(lines))

    while i < n:
        ch = text[i]
        if ch in (" ", "\t"):
            i += 1
            continue
        if ch == "\n":
            items.append(("OP", "\n", line_no))
            last_op = "\n"
            i += 1
            line_no += 1
            _consume_heredocs()
            continue
        if ch == "\\" and i + 1 < n and text[i + 1] == "\n":
            i += 2
            line_no += 1
            continue
        if ch == "#":
            while i < n and text[i] != "\n":
                i += 1
            continue

        # Two-char and three-char operators
        if text.startswith("<<-", i):
            items.append(("OP", "<<-", line_no))
            last_op = "<<-"
            i += 3
            continue
        if i + 1 < n:
            two = text[i : i + 2]
            if two in ("&&", "||", "|&", ";;", "<<", ">>", "<>", "<&", ">&", "&>"):
                items.append(("OP", two, line_no))
                last_op = two
                i += 2
                continue
        if ch in (";", "|", "&", "<", ">", "(", ")"):
            items.append(("OP", ch, line_no))
            last_op = ch
            i += 1
            continue

        # Read a word token
        tok_line = line_no
        txt_buf: list[str] = []
        exp_buf: list[str] = []
        has_sq = False
        has_dq = False
        has_unquoted = False
        while i < n:
            c = text[i]
            if c in (" ", "\t", "\n", ";", "|", "&", "<", ">", "(", ")"):
                break
            if c == "\\" and i + 1 < n:
                nxt = text[i + 1]
                if nxt == "\n":
                    i += 2
                    line_no += 1
                    continue
                txt_buf.append(nxt)
                if nxt != "$":
                    exp_buf.append(nxt)
                has_unquoted = True
                i += 2
                continue
            if c == "'":
                has_sq = True
                i += 1
                while i < n and text[i] != "'":
                    if text[i] == "\n":
                        line_no += 1
                    txt_buf.append(text[i])
                    i += 1
                if i < n and text[i] == "'":
                    i += 1
                continue
            if c == '"':
                has_dq = True
                i += 1
                while i < n and text[i] != '"':
                    dc = text[i]
                    if dc == "\\" and i + 1 < n:
                        dnxt = text[i + 1]
                        if dnxt == "\n":
                            i += 2
                            line_no += 1
                            continue
                        if dnxt in ('"', "\\", "$", "`"):
                            txt_buf.append(dnxt)
                            if dnxt != "$":
                                exp_buf.append(dnxt)
                            i += 2
                            continue
                    if dc == "\n":
                        line_no += 1
                    txt_buf.append(dc)
                    exp_buf.append(dc)
                    i += 1
                if i < n and text[i] == '"':
                    i += 1
                continue
            if c == "$" and i + 1 < n and text[i + 1] == "(":
                # Keep $(...) intact inside one word token so nested quotes/spaces stay grouped.
                has_unquoted = True
                depth = 1
                txt_buf.append("$(")
                exp_buf.append("$(")
                i += 2
                sub_sq = False
                sub_dq = False
                while i < n and depth > 0:
                    sc = text[i]
                    if sc == "\\" and not sub_sq and i + 1 < n:
                        if text[i + 1] == "\n":
                            line_no += 1
                        txt_buf.append(text[i : i + 2])
                        exp_buf.append(text[i : i + 2])
                        i += 2
                        continue
                    if sc == "'" and not sub_dq:
                        sub_sq = not sub_sq
                    elif sc == '"' and not sub_sq:
                        sub_dq = not sub_dq
                    elif not sub_sq and not sub_dq:
                        if sc == "(":
                            depth += 1
                        elif sc == ")":
                            depth -= 1
                    if sc == "\n":
                        line_no += 1
                    txt_buf.append(sc)
                    exp_buf.append(sc)
                    i += 1
                continue
            has_unquoted = True
            txt_buf.append(c)
            exp_buf.append(c)
            i += 1

        word_text = "".join(txt_buf)
        # Check for FD-prefixed redirection like 2> or 1> or 3<>
        if (
            not has_sq
            and not has_dq
            and word_text.isdigit()
            and len(word_text) == 1
            and i < n
            and text[i] in ("<", ">")
        ):
            if i + 1 < n and text[i : i + 2] in (">>", "<>", "<&", ">&"):
                op = word_text + text[i : i + 2]
                items.append(("OP", op, tok_line))
                last_op = op
                i += 2
                continue
            op = word_text + text[i]
            items.append(("OP", op, tok_line))
            last_op = op
            i += 1
            continue

        tok = _Tok(
            text=word_text,
            expandable="".join(exp_buf),
            quoted=(has_sq or has_dq) and not has_unquoted,
            single_quoted=has_sq and not has_dq and not has_unquoted,
            line_no=tok_line,
        )
        if last_op in ("<<", "<<-") and word_text:
            pending_heredocs.append((last_op == "<<-", word_text, len(items)))
        items.append(("WORD", tok, tok_line))
        last_op = ""

    # Assemble items into _Cmd list
    cmds: list[_Cmd] = []
    cur: _Cmd | None = None
    cond_depth = 0
    subshell_stack: list[int] = []
    pipeline_start: int | None = None
    last_sep = ""
    skip_until_sep = False
    idx = 0
    num_items = len(items)

    def _flush_cmd(sep: str) -> None:
        nonlocal cur, pipeline_start, last_sep, skip_until_sep
        if cur is not None and (cur.words or cur.env_assigns or cur.redirs):
            cur.sep_after = sep
            if sep == "&":
                cur.backgrounded = True
            if sep in ("|", "|&"):
                cur.in_pipeline = True
                if pipeline_start is None:
                    pipeline_start = len(cmds)
            elif pipeline_start is not None:
                cur.in_pipeline = True
                if sep == "&":
                    for k in range(pipeline_start, len(cmds)):
                        cmds[k].backgrounded = True
                pipeline_start = None
            cmds.append(cur)
        elif sep not in ("|", "|&"):
            if pipeline_start is not None and sep == "&":
                for k in range(pipeline_start, len(cmds)):
                    cmds[k].backgrounded = True
            pipeline_start = None
        cur = None
        last_sep = sep
        if sep in ("\n", ";", "&&", "||", "&"):
            skip_until_sep = False

    while idx < num_items:
        kind, payload, ln = items[idx]
        if kind == "OP":
            op_s = str(payload)
            if op_s in ("\n", ";", "&&", "||", "|", "|&", "&", ";;"):
                _flush_cmd(op_s)
                idx += 1
                continue
            if op_s == "(":
                _flush_cmd("(")
                subshell_stack.append(len(cmds))
                idx += 1
                continue
            if op_s == ")":
                _flush_cmd(")")
                start_idx = subshell_stack.pop() if subshell_stack else None
                if (
                    start_idx is not None
                    and idx + 1 < num_items
                    and items[idx + 1][0] == "OP"
                    and items[idx + 1][1] == "&"
                ):
                    for k in range(start_idx, len(cmds)):
                        cmds[k].backgrounded = True
                idx += 1
                continue
            # Redirection operator
            if cur is None:
                cur = _Cmd(line_no=ln, in_cond=cond_depth > 0, sep_before=last_sep)
            target = ""
            if idx + 1 < num_items and items[idx + 1][0] == "WORD":
                next_tok: _Tok = items[idx + 1][1]
                target = next_tok.text
                if (idx + 1) in heredoc_bodies:
                    cur.heredocs.extend(heredoc_bodies[idx + 1])
                idx += 2
            else:
                idx += 1
            cur.redirs.append((op_s, target))
            continue

        # WORD token
        tok_w: _Tok = payload
        if skip_until_sep:
            idx += 1
            continue

        if cur is None or (not cur.words and not cur.env_assigns):
            w = tok_w.text
            if not tok_w.quoted:
                if w in ("if", "elif", "while", "until"):
                    cond_depth += 1
                    idx += 1
                    continue
                if w in ("then", "do"):
                    if cond_depth > 0:
                        cond_depth -= 1
                    idx += 1
                    continue
                if w in ("else", "fi", "done", "esac", "{", "}"):
                    idx += 1
                    continue
                if w in ("for", "case"):
                    skip_until_sep = True
                    idx += 1
                    continue
                if w == "!":
                    if cur is None:
                        cur = _Cmd(line_no=ln, in_cond=cond_depth > 0, sep_before=last_sep)
                    cur.negated = True
                    idx += 1
                    continue
            if cur is None:
                cur = _Cmd(line_no=ln, in_cond=cond_depth > 0, sep_before=last_sep)
            if not tok_w.single_quoted and _is_env_assign_str(tok_w.text):
                cur.env_assigns.append(tok_w)
            else:
                cur.words.append(tok_w)
            idx += 1
            continue

        if not cur.words and not tok_w.single_quoted and _is_env_assign_str(tok_w.text):
            cur.env_assigns.append(tok_w)
        else:
            cur.words.append(tok_w)
        idx += 1

    _flush_cmd("")
    return cmds


def _check_rpath_tokens(
    tokens: list[str],
    *,
    is_bat: bool,
) -> str | None:
    """Return detail if any token or adjacent pair embeds BUILD_PREFIX into an RPATH."""
    # Expand whitespace-separated sub-flags inside assignments or quoted LDFLAGS strings.
    expanded: list[str] = []
    for tok in tokens:
        expanded.extend(tok.split())

    for i, piece in enumerate(expanded):
        low = piece.lower()
        if any(m in low for m in _RPATH_MARKERS) and _has_build_prefix(piece, is_bat=is_bat):
            return f"BUILD_PREFIX embedded in RPATH flag ({piece})"
        if low in _RPATH_FLAG_ONLY and i + 1 < len(expanded):
            nxt = expanded[i + 1]
            if _has_build_prefix(nxt, is_bat=is_bat):
                return f"BUILD_PREFIX embedded in RPATH argument ({piece} {nxt})"
    return None


def _is_destructive_posix_rm_target(tok: _Tok) -> str | None:
    raw = tok.text.strip()
    if raw in ("/", "/*"):
        return "destructive recursive rm targeting root filesystem"
    if tok.quoted or tok.single_quoted:
        return None
    if raw.startswith("$"):
        # Detect unquoted $VAR/, ${VAR}/, $VAR/*, ${VAR}/* (empty var -> / or /*).
        body = raw[1:]
        if body.startswith("{"):
            close = body.find("}")
            if close > 1:
                tail = body[close + 1 :]
                if tail in ("/", "/*"):
                    return f"unquoted destructive variable expansion in rm ({raw})"
        else:
            j = 0
            while j < len(body) and _is_ident_char(body[j]):
                j += 1
            if j > 0:
                tail = body[j:]
                if tail in ("/", "/*"):
                    return f"unquoted destructive variable expansion in rm ({raw})"
    return None


def _check_posix_rm_destructive(words: list[_Tok]) -> str | None:
    recursive = False
    force = False
    after_dd = False
    targets: list[_Tok] = []
    for tok in words[1:]:
        t = tok.text
        if not after_dd and t == "--":
            after_dd = True
            continue
        if not after_dd and t.startswith("--"):
            if t == "--recursive":
                recursive = True
            elif t == "--force":
                force = True
            continue
        if not after_dd and t.startswith("-") and len(t) > 1:
            flags = t[1:]
            if "r" in flags or "R" in flags:
                recursive = True
            if "f" in flags:
                force = True
            continue
        targets.append(tok)
    if not recursive:
        return None
    for target in targets:
        if target.text.strip() in ("/", "/*"):
            return "destructive recursive rm targeting root filesystem"
        if force:
            msg = _is_destructive_posix_rm_target(target)
            if msg is not None:
                return msg
    return None


def _is_bare_posix_env(words: list[_Tok]) -> bool:
    idx = 1
    n = len(words)
    while idx < n:
        arg = words[idx].text
        if arg in ("-i", "-0", "--null", "--ignore-environment"):
            idx += 1
            continue
        if arg in ("-u", "--unset", "-C", "--chdir") and idx + 1 < n:
            idx += 2
            continue
        if arg.startswith("--unset=") or arg.startswith("--chdir="):
            idx += 1
            continue
        if _is_env_assign_str(arg):
            idx += 1
            continue
        return False
    return True


def _check_network_command(
    words: list[_Tok],
    *,
    is_bat: bool,
    goproxy_off: bool,
) -> str | None:
    if not words:
        return None
    head_raw = words[0].text
    head = _cmd_basename(head_raw, is_bat=is_bat)
    head_low = head.lower()
    args = [w.text for w in words[1:]]
    args_low = [a.lower() for a in args]

    if head_low == "call" and is_bat and len(words) > 1:
        return _check_network_command(words[1:], is_bat=is_bat, goproxy_off=goproxy_off)

    if head_low in _DIRECT_NET_CMDS:
        return f"disallowed network command {head_low} during offline build"

    if head_low in ("powershell", "pwsh"):
        joined_low = " ".join(args_low)
        for marker in ("invoke-webrequest", "invoke-restmethod", " iwr ", " irm "):
            if marker in f" {joined_low} ":
                return "disallowed PowerShell network request during offline build"

    if head_low == "certutil" and any(a in ("-urlcache", "/urlcache") for a in args_low):
        return "disallowed certutil -urlcache download during offline build"

    if head_low == "git":
        sub = _git_subcommand(args)
        if sub in _GIT_NET_SUBCMDS:
            return f"disallowed network command git {sub} during offline build"

    # pip install (direct or python -m pip install)
    pip_args: list[str] | None = None
    if _is_pip_invoker(head_raw, is_bat=is_bat):
        pip_args = args_low
    elif _is_python_invoker(head_raw, is_bat=is_bat):
        pip_args = _extract_python_m_pip_args(args_low)

    if pip_args is not None:
        sub = _first_non_flag(pip_args)
        if sub == "install":
            has_no_deps = "--no-deps" in pip_args or "--no-dependencies" in pip_args
            has_isolated = "--no-build-isolation" in pip_args or "--no-index" in pip_args
            if not (has_no_deps and has_isolated):
                return (
                    "pip install requires --no-deps and either --no-build-isolation or --no-index"
                )

    if head_low == "cargo":
        sub = _cargo_subcommand(args_low)
        if sub in _CARGO_NET_SUBCMDS and (
            "--offline" not in args_low and "--frozen" not in args_low
        ):
            return f"cargo {sub} requires --offline or --frozen"

    if head_low == "npm":
        sub = _first_non_flag(args_low)
        if sub in _NPM_NET_SUBCMDS and "--offline" not in args_low:
            return f"npm {sub} requires --offline"

    if head_low == "yarn":
        sub = _first_non_flag(args_low)
        if (
            sub in ("", "install", "add")
            and "--offline" not in args_low
            and not any(a in ("--version", "-v", "--help", "-h") for a in args_low)
        ):
            return "yarn install requires --offline"

    if head_low == "pnpm":
        sub = _first_non_flag(args_low)
        if sub in _PNPM_NET_SUBCMDS and "--offline" not in args_low:
            return f"pnpm {sub} requires --offline"

    if head_low == "go" and not goproxy_off:
        sub = _first_non_flag(args_low)
        if sub == "get":
            return "go get is disallowed unless GOPROXY=off"
        if sub in ("build", "install"):
            has_vendor = "-mod=vendor" in args_low or _has_adjacent_pair(
                args_low, "-mod", "vendor"
            )
            if not has_vendor:
                return f"go {sub} requires -mod=vendor or GOPROXY=off"

    return None


def _git_subcommand(args: list[str]) -> str:
    i = 0
    n = len(args)
    while i < n:
        a = args[i]
        if a in ("-C", "-c", "--git-dir", "--work-tree", "--namespace"):
            i += 2
            continue
        if a.startswith("-"):
            i += 1
            continue
        return a.lower()
    return ""


def _cargo_subcommand(args_low: list[str]) -> str:
    for a in args_low:
        if a.startswith("+") or a.startswith("-"):
            continue
        return a
    return ""


def _first_non_flag(args_low: list[str]) -> str:
    for a in args_low:
        if a.startswith("-"):
            continue
        return a
    return ""


def _has_adjacent_pair(args_low: list[str], first: str, second: str) -> bool:
    return any(
        args_low[i] == first and args_low[i + 1] == second for i in range(len(args_low) - 1)
    )


def _extract_python_m_pip_args(args_low: list[str]) -> list[str] | None:
    i = 0
    n = len(args_low)
    while i < n:
        a = args_low[i]
        if a == "-m":
            if i + 1 < n and args_low[i + 1] == "pip":
                return args_low[i + 2 :]
            return None
        if a in ("-c", "-W", "-X"):
            return None
        if a.startswith("-"):
            i += 1
            continue
        return None
    return None


def _extract_python_m_module(args_low: list[str]) -> str:
    i = 0
    n = len(args_low)
    while i < n:
        a = args_low[i]
        if a == "-m":
            return args_low[i + 1] if i + 1 < n else ""
        if a in ("-c", "-W", "-X"):
            return ""
        if a.startswith("-"):
            i += 1
            continue
        return ""
    return ""


def _extract_python_c_code(words: list[_Tok]) -> str | None:
    i = 1
    n = len(words)
    while i < n:
        a = words[i].text
        if a == "-c" and i + 1 < n:
            return words[i + 1].text
        if a.startswith("-c") and len(a) > 2:
            return a[2:]
        if a == "-m":
            return None
        if a.startswith("-"):
            i += 1
            continue
        return None
    return None


def _check_transfer_prefix_leak(words: list[_Tok], *, is_bat: bool) -> str | None:
    if len(words) < 3:
        return None
    head = _cmd_basename(words[0].text, is_bat=is_bat).lower()
    if is_bat:
        if head not in _BAT_TRANSFER_CMDS:
            return None
        bat_non_flags = [w.text for w in words[1:] if not w.text.startswith("/")]
        if len(bat_non_flags) < 2:
            return None
        if head == "mklink":
            dst, src = bat_non_flags[0], bat_non_flags[1]
            if _has_build_prefix(src, is_bat=True) and _has_host_target_prefix(dst, is_bat=True):
                return "mklink links BUILD_PREFIX artifact into PREFIX/SP_DIR"
            return None
        dst = bat_non_flags[-1]
        srcs = bat_non_flags[:-1]
        if _has_host_target_prefix(dst, is_bat=True) and any(
            _has_build_prefix(s, is_bat=True) for s in srcs
        ):
            return f"{head} copies BUILD_PREFIX artifact into PREFIX/SP_DIR"
        return None

    if head not in _POSIX_TRANSFER_CMDS:
        return None
    target_dir = ""
    non_flags: list[str] = []
    i = 1
    n = len(words)
    while i < n:
        t = words[i].text
        if t in ("-t", "--target-directory") and i + 1 < n:
            target_dir = words[i + 1].text
            i += 2
            continue
        if t.startswith("--target-directory="):
            target_dir = t[len("--target-directory=") :]
            i += 1
            continue
        if t in ("-m", "-o", "-g", "-S") and i + 1 < n:
            i += 2
            continue
        if t.startswith("-") and t != "-":
            i += 1
            continue
        non_flags.append(t)
        i += 1

    if target_dir:
        if _has_host_target_prefix(target_dir, is_bat=False) and any(
            _has_build_prefix(s, is_bat=False) for s in non_flags
        ):
            return f"{head} transfers BUILD_PREFIX artifact into PREFIX/SP_DIR"
        return None
    if len(non_flags) < 2:
        return None
    dst = non_flags[-1]
    srcs = non_flags[:-1]
    if _has_host_target_prefix(dst, is_bat=False) and any(
        _has_build_prefix(s, is_bat=False) for s in srcs
    ):
        return f"{head} transfers BUILD_PREFIX artifact into PREFIX/SP_DIR"
    return None


def _update_posix_set_flags(
    words: list[_Tok],
    errexit_on: bool,
    pipefail_on: bool,
) -> tuple[bool, bool]:
    i = 1
    n = len(words)
    while i < n:
        arg = words[i].text
        if arg == "--":
            break
        if arg == "-o" and i + 1 < n:
            opt = words[i + 1].text
            if opt == "pipefail":
                pipefail_on = True
            elif opt == "errexit":
                errexit_on = True
            i += 2
            continue
        if arg == "+o" and i + 1 < n:
            opt = words[i + 1].text
            if opt == "pipefail":
                pipefail_on = False
            elif opt == "errexit":
                errexit_on = False
            i += 2
            continue
        if arg.startswith("-") and len(arg) > 1 and not arg.startswith("--"):
            flags = arg[1:]
            if "e" in flags:
                errexit_on = True
            if flags.endswith("o") and i + 1 < n:
                opt = words[i + 1].text
                if opt == "pipefail":
                    pipefail_on = True
                elif opt == "errexit":
                    errexit_on = True
                i += 2
                continue
        elif arg.startswith("+") and len(arg) > 1:
            flags = arg[1:]
            if "e" in flags:
                errexit_on = False
            if flags.endswith("o") and i + 1 < n:
                opt = words[i + 1].text
                if opt == "pipefail":
                    pipefail_on = False
                elif opt == "errexit":
                    errexit_on = False
                i += 2
                continue
        i += 1
    return errexit_on, pipefail_on


def _is_posix_primary_build_cmd(words: list[_Tok]) -> bool:
    if not words:
        return False
    head = _cmd_basename(words[0].text, is_bat=False).lower()
    if head in _POSIX_PRIMARY_BUILD_CMDS:
        return True
    if _is_python_invoker(words[0].text, is_bat=False):
        mod = _extract_python_m_module([w.text.lower() for w in words[1:]])
        if mod in ("pip", "pytest"):
            return True
    return False


def _is_pure_infallible_assign(cmd: _Cmd) -> bool:
    """Return True if cmd is a pure VAR=VAL or export VAR=VAL without command substitution."""
    if cmd.redirs:
        return False
    if not cmd.words and cmd.env_assigns:
        return all("$(" not in t.expandable and "`" not in t.expandable for t in cmd.env_assigns)
    if cmd.words and cmd.words[0].text in ("export", "local", "declare", "typeset", "readonly"):
        rest = cmd.words[1:]
        if not rest:
            return False
        for tok in rest:
            if tok.text.startswith("-"):
                continue
            if "$(" in tok.expandable or "`" in tok.expandable:
                return False
        return True
    return False


def _analyze_posix_script(
    script_name: str,
    content: str,
    *,
    allow_network: bool,
    depth: int = 0,
    base_line: int = 0,
) -> list[_Violation]:
    violations: list[_Violation] = []
    cmds = _tokenize_posix(content)
    errexit_on = _parse_shebang_errexit(content) if depth == 0 else True
    pipefail_on = False
    goproxy_off = False
    created_fifos: set[str] = set()
    fifo_bg_seen: set[str] = set()
    fifo_flagged: set[str] = set()

    # For multi-command set -e tracking (top-level only)
    statement_count = 0
    first_unguarded: tuple[int, str] | None = None

    def _add(plane: str, line_no: int, cmd_s: str, detail: str) -> None:
        violations.append(
            _Violation(
                plane=plane,
                reason_code=PLANE_REASON_CODE[plane],
                script=script_name,
                line_no=base_line + line_no,
                command=cmd_s,
                detail=detail,
            )
        )

    num_cmds = len(cmds)
    idx = 0
    while idx < num_cmds:
        cmd = cmds[idx]
        cmd_summary = _format_cmd_summary(cmd.words, cmd.env_assigns)

        # Track GOPROXY=off (inline or script-wide)
        cmd_goproxy_off = goproxy_off
        for asgn in cmd.env_assigns:
            eq = asgn.text.find("=")
            if eq > 0 and asgn.text[:eq] == "GOPROXY":
                val = asgn.text[eq + 1 :].strip().lower()
                if not cmd.words:
                    goproxy_off = val == "off"
                cmd_goproxy_off = val == "off"

        if cmd.words and cmd.words[0].text == "export":
            for tok in cmd.words[1:]:
                eq = tok.text.find("=")
                if eq > 0 and tok.text[:eq] == "GOPROXY":
                    goproxy_off = tok.text[eq + 1 :].strip().lower() == "off"
                    cmd_goproxy_off = goproxy_off

        # Analyze embedded $(...) command substitutions inside expandable text (Planes 1-4)
        if depth < MAX_EMBEDDED_DEPTH:
            for tok in (*cmd.env_assigns, *cmd.words):
                for snippet in _extract_dollar_paren_snippets(tok.expandable):
                    sub_v = _analyze_posix_script(
                        script_name,
                        snippet,
                        allow_network=allow_network,
                        depth=depth + 1,
                        base_line=base_line + tok.line_no - 1,
                    )
                    violations.extend(sub_v)

        # Plane 4b: RPATH leak on assignments or command words
        all_raw_texts = [t.text for t in cmd.env_assigns] + [t.text for t in cmd.words]
        rpath_detail = _check_rpath_tokens(all_raw_texts, is_bat=False)
        if rpath_detail is not None:
            _add(PLANE_PREFIX, cmd.line_no, cmd_summary, rpath_detail)

        # Strip optional POSIX wrapper keywords (exec, command, builtin) for inspection
        eff_words = cmd.words
        while len(eff_words) > 1 and eff_words[0].text in ("exec", "command", "builtin", "time"):
            eff_words = eff_words[1:]

        head_raw = eff_words[0].text if eff_words else ""
        head_base = _cmd_basename(head_raw, is_bat=False) if head_raw else ""

        # Plane 1: CWE-78 and secret hygiene
        if head_base == "eval":
            _add(
                PLANE_CWE78,
                cmd.line_no,
                cmd_summary,
                "posix eval executes dynamic shell code (CWE-78)",
            )
        elif head_base == "rm":
            rm_detail = _check_posix_rm_destructive(eff_words)
            if rm_detail is not None:
                _add(PLANE_CWE78, cmd.line_no, cmd_summary, rm_detail)
        elif head_base == "printenv":
            non_flag_args = [w.text for w in eff_words[1:] if not w.text.startswith("-")]
            if not non_flag_args:
                _add(
                    PLANE_CWE78,
                    cmd.line_no,
                    cmd_summary,
                    "standalone printenv dumps full process environment",
                )
            else:
                for var_arg in non_flag_args:
                    if _is_secret_var_name(var_arg):
                        _add(
                            PLANE_CWE78,
                            cmd.line_no,
                            cmd_summary,
                            f"printenv exposes sensitive environment variable {var_arg}",
                        )
                        break
        elif head_base == "env":
            if _is_bare_posix_env(eff_words):
                _add(
                    PLANE_CWE78,
                    cmd.line_no,
                    cmd_summary,
                    "bare env dumps full process environment",
                )
        elif head_base in ("echo", "printf"):
            for arg_tok in eff_words[1:]:
                secret_hit = None
                for vname in _extract_var_names(arg_tok.expandable, is_bat=False):
                    if _is_secret_var_name(vname):
                        secret_hit = vname
                        break
                if secret_hit is not None:
                    _add(
                        PLANE_CWE78,
                        cmd.line_no,
                        cmd_summary,
                        f"echoing sensitive environment variable {secret_hit}",
                    )
                    break

        # Plane 2: Offline network hermeticity
        if not allow_network and eff_words:
            net_detail = _check_network_command(
                eff_words, is_bat=False, goproxy_off=cmd_goproxy_off
            )
            if net_detail is not None:
                _add(PLANE_NETWORK, cmd.line_no, cmd_summary, net_detail)

        # Plane 3: Pipe deadlock & buffered runner
        if head_base == "conda" and len(eff_words) >= 2:
            sub_args = [w.text for w in eff_words[1:]]
            if (
                _first_non_flag([a.lower() for a in sub_args]) == "run"
                and "--no-capture-output" not in sub_args
            ):
                _add(
                    PLANE_PIPE,
                    cmd.line_no,
                    cmd_summary,
                    "conda run without --no-capture-output risks buffered pipe deadlock",
                )

        # Track mkfifo creations
        if head_base == "mkfifo":
            k = 1
            while k < len(eff_words):
                a = eff_words[k].text
                if a in ("-m", "--mode") and k + 1 < len(eff_words):
                    k += 2
                    continue
                if a.startswith("-"):
                    k += 1
                    continue
                created_fifos.add(a)
                k += 1
        elif created_fifos and head_base not in _FIFO_IGNORE_CMDS:
            for fifo in sorted(created_fifos):
                reads = False
                writes = False
                bidir = False
                used_arg = False
                for rop, rtarget in cmd.redirs:
                    if rtarget == fifo:
                        if "<>" in rop:
                            bidir = True
                        elif "<" in rop:
                            reads = True
                        elif ">" in rop:
                            writes = True
                for wtok in eff_words[1:]:
                    if wtok.text == fifo:
                        used_arg = True
                accessed = bidir or reads or writes or used_arg
                if not accessed:
                    continue
                if (bidir or (reads and writes)) and not cmd.backgrounded:
                    if fifo not in fifo_flagged:
                        fifo_flagged.add(fifo)
                        _add(
                            PLANE_PIPE,
                            cmd.line_no,
                            cmd_summary,
                            f"single-process bidirectional open on FIFO {fifo} without &",
                        )
                elif cmd.backgrounded:
                    fifo_bg_seen.add(fifo)
                elif fifo not in fifo_bg_seen and fifo not in fifo_flagged:
                    fifo_flagged.add(fifo)
                    _add(
                        PLANE_PIPE,
                        cmd.line_no,
                        cmd_summary,
                        f"synchronous FIFO open on {fifo} without background peer (&)",
                    )

        # Inline Python .wait() before reading piped stdout/stderr
        if eff_words and _is_python_invoker(eff_words[0].text, is_bat=False):
            py_snippets: list[str] = []
            c_code = _extract_python_c_code(eff_words)
            if c_code is not None:
                py_snippets.append(c_code)
            py_snippets.extend(cmd.heredocs)
            for py_code in py_snippets:
                if _inline_python_has_wait_pipe_deadlock(py_code):
                    _add(
                        PLANE_PIPE,
                        cmd.line_no,
                        cmd_summary,
                        "inline Python calls .wait() before draining piped stdout/stderr",
                    )
                    break

        # Plane 4a: BUILD_PREFIX transfer leak
        if eff_words:
            xfer_detail = _check_transfer_prefix_leak(eff_words, is_bat=False)
            if xfer_detail is not None:
                _add(PLANE_PREFIX, cmd.line_no, cmd_summary, xfer_detail)

        # Plane 5: Fail-closed exit discipline (top-level script only)
        if depth == 0:
            # 5a: Update set -e / set -o pipefail
            if head_base == "set":
                errexit_on, pipefail_on = _update_posix_set_flags(
                    eff_words, errexit_on, pipefail_on
                )
            else:
                # 5b: Unguarded pipeline without pipefail
                if (
                    cmd.sep_after in ("|", "|&")
                    and cmd.sep_before not in ("|", "|&")
                    and not cmd.in_cond
                    and not pipefail_on
                ):
                    _add(
                        PLANE_EXIT,
                        cmd.line_no,
                        cmd_summary,
                        "unguarded posix pipeline without set -o pipefail",
                    )

                # 5c: || true or || : masking primary build/install command
                if (
                    cmd.sep_after == "||"
                    and _is_posix_primary_build_cmd(eff_words)
                    and idx + 1 < num_cmds
                    and cmds[idx + 1].words
                    and cmds[idx + 1].words[0].text in ("true", ":")
                ):
                    _add(
                        PLANE_EXIT,
                        cmd.line_no,
                        cmd_summary,
                        "primary build/install command masked by || true",
                    )

                # 5d: Multi-command set -e discipline (count statement roots)
                is_stmt_start = cmd.sep_before not in ("&&", "||", "|", "|&")
                if is_stmt_start and not _is_pure_infallible_assign(cmd):
                    statement_count += 1
                    # Find end of this logical statement chain (across |, &&, ||)
                    end_idx = idx
                    while end_idx < num_cmds and cmds[end_idx].sep_after in ("|", "|&", "&&", "||"):
                        end_idx += 1
                    chain_guarded = errexit_on or cmd.in_cond or cmd.negated
                    if not chain_guarded and end_idx > idx:
                        last_in_chain = cmds[end_idx]
                        if (
                            last_in_chain.sep_before == "||"
                            and last_in_chain.words
                            and last_in_chain.words[0].text in ("exit", "return")
                        ):
                            chain_guarded = True
                    if not chain_guarded and first_unguarded is None:
                        first_unguarded = (cmd.line_no, cmd_summary)

        idx += 1

    if depth == 0 and statement_count >= 2 and first_unguarded is not None:
        _add(
            PLANE_EXIT,
            first_unguarded[0],
            first_unguarded[1],
            "multi-command posix script lacks set -e fail-fast discipline",
        )

    return violations


# ---------------------------------------------------------------------------
# Windows BAT tokenizer & analyzer (O(N), zero-regex)
# ---------------------------------------------------------------------------


def _join_bat_continuations(content: str) -> list[tuple[int, str]]:
    text = content.replace("\r\n", "\n").replace("\r", "\n")
    raw_lines = text.split("\n")
    logical: list[tuple[int, str]] = []
    i = 0
    n = len(raw_lines)
    while i < n:
        start_ln = i + 1
        cur = raw_lines[i]
        while cur.rstrip(" \t").endswith("^") and i + 1 < n:
            trimmed = cur.rstrip(" \t")
            # Ensure even number of carets isn't a literal escaped caret
            carets = 0
            k = len(trimmed) - 1
            while k >= 0 and trimmed[k] == "^":
                carets += 1
                k -= 1
            if carets % 2 == 0:
                break
            i += 1
            cur = trimmed[:-1] + raw_lines[i]
        logical.append((start_ln, cur))
        i += 1
    return logical


def _split_bat_line_segments(line: str) -> list[tuple[str, str]]:
    """Split a single BAT line by unquoted &&, ||, &, | into (segment_text, sep_after)."""
    segs: list[tuple[str, str]] = []
    cur: list[str] = []
    in_dq = False
    i = 0
    n = len(line)
    while i < n:
        ch = line[i]
        if ch == "^" and not in_dq and i + 1 < n:
            cur.append(line[i : i + 2])
            i += 2
            continue
        if ch == '"':
            in_dq = not in_dq
            cur.append(ch)
            i += 1
            continue
        if not in_dq:
            if i + 1 < n and line[i : i + 2] in ("&&", "||"):
                op = line[i : i + 2]
                segs.append(("".join(cur), op))
                cur = []
                i += 2
                continue
            if ch in ("&", "|"):
                segs.append(("".join(cur), ch))
                cur = []
                i += 1
                continue
        cur.append(ch)
        i += 1
    tail = "".join(cur)
    if tail.strip() or segs:
        segs.append((tail, ""))
    return segs


def _tokenize_bat_segment(seg: str, line_no: int) -> list[_Tok]:
    words: list[_Tok] = []
    s = seg.strip()
    if s.startswith("@"):
        s = s[1:].lstrip()
    if not s or s.startswith("::"):
        return []
    low_s = s.lower()
    if low_s == "rem" or low_s.startswith(("rem ", "rem\t")):
        return []
    if s.startswith(":"):
        return []

    i = 0
    n = len(s)
    while i < n:
        while i < n and s[i] in (" ", "\t"):
            i += 1
        if i >= n:
            break
        buf: list[str] = []
        has_dq = False
        has_unq = False
        while i < n and s[i] not in (" ", "\t"):
            c = s[i]
            if c == "^" and i + 1 < n:
                buf.append(s[i + 1])
                has_unq = True
                i += 2
                continue
            if c == '"':
                has_dq = True
                i += 1
                while i < n and s[i] != '"':
                    buf.append(s[i])
                    i += 1
                if i < n and s[i] == '"':
                    i += 1
                continue
            has_unq = True
            buf.append(c)
            i += 1
        txt = "".join(buf)
        if txt:
            words.append(
                _Tok(
                    text=txt,
                    expandable=txt,
                    quoted=has_dq and not has_unq,
                    single_quoted=False,
                    line_no=line_no,
                )
            )
    return words


def _tokenize_bat(content: str) -> list[_Cmd]:
    cmds: list[_Cmd] = []
    for ln, raw_line in _join_bat_continuations(content):
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("::"):
            continue
        no_at = stripped[1:].lstrip() if stripped.startswith("@") else stripped
        low = no_at.lower()
        if low == "rem" or low.startswith(("rem ", "rem\t")):
            continue
        if no_at.startswith(":"):
            continue

        segs = _split_bat_line_segments(raw_line)
        prev_sep = ""
        for seg_text, sep_after in segs:
            words = _tokenize_bat_segment(seg_text, ln)
            if not words:
                # Ignore rest of line after REM comment
                seg_clean = seg_text.strip().lstrip("@").lstrip().lower()
                if seg_clean == "rem" or seg_clean.startswith(("rem ", "rem\t")):
                    break
                prev_sep = sep_after
                continue
            cmds.append(
                _Cmd(
                    line_no=ln,
                    words=words,
                    sep_before=prev_sep,
                    sep_after=sep_after,
                )
            )
            prev_sep = sep_after
    return cmds


def _is_bat_errorlevel_exit_guard(cmds: list[_Cmd], idx: int) -> bool:
    """Return True if cmds[idx] checks errorlevel and exits on failure (inline or block)."""
    if idx >= len(cmds):
        return False
    words = cmds[idx].words
    lows = [w.text.lower() for w in words]
    if not lows or lows[0] != "if":
        return False
    if not any("errorlevel" in w for w in lows):
        return False
    # Reject negated checks like `if not errorlevel 1` or `if %errorlevel% == 0` / `equ 0`.
    for pos, w in enumerate(lows):
        if "errorlevel" in w and pos > 0 and lows[pos - 1] == "not":
            return False
    if ("equ" in lows or "==" in lows or "=='0'" in lows or '=="0"' in lows) and "neq" not in lows:
        joined = " ".join(lows)
        if "equ 0" in joined or "== 0" in joined or "==0" in joined:
            return False

    for word_tok in words:
        stripped = word_tok.text.lstrip("(").rstrip(")")
        if stripped and _cmd_basename(stripped, is_bat=True) == "exit":
            return True

    depth = 0
    for tok in words:
        if not tok.quoted:
            depth += tok.text.count("(") - tok.text.count(")")
            if depth < 0:
                return False
    if depth <= 0:
        return False

    for c in cmds[idx + 1 :]:
        cwords = c.words
        if not cwords:
            continue
        head_tok = ""
        depth_at_head = depth
        for tok in cwords:
            if not tok.quoted and all(ch == "(" for ch in tok.text):
                depth_at_head += len(tok.text)
                continue
            raw = tok.text
            if not tok.quoted:
                while raw.startswith("("):
                    depth_at_head += 1
                    raw = raw[1:]
                raw = raw.rstrip(")")
            head_tok = raw
            break

        if head_tok and depth_at_head == 1 and _cmd_basename(head_tok, is_bat=True) == "exit":
            return True

        for tok in cwords:
            if not tok.quoted:
                for ch in tok.text:
                    if ch == "(":
                        depth += 1
                    elif ch == ")":
                        depth -= 1
                        if depth == 0:
                            return False
    return False


def _is_bat_primary_build_cmd(words: list[_Tok]) -> bool:
    if not words:
        return False
    head_raw = words[0].text
    head = _cmd_basename(head_raw, is_bat=True)
    if head == "call" and len(words) > 1:
        return _is_bat_primary_build_cmd(words[1:])
    if head in _BAT_PRIMARY_BUILD_CMDS:
        return True
    return _is_python_invoker(head_raw, is_bat=True) or _is_pip_invoker(head_raw, is_bat=True)


def _analyze_bat_script(
    script_name: str,
    content: str,
    *,
    allow_network: bool,
) -> list[_Violation]:
    violations: list[_Violation] = []
    cmds = _tokenize_bat(content)
    goproxy_off = False

    def _add(plane: str, line_no: int, cmd_s: str, detail: str) -> None:
        violations.append(
            _Violation(
                plane=plane,
                reason_code=PLANE_REASON_CODE[plane],
                script=script_name,
                line_no=line_no,
                command=cmd_s,
                detail=detail,
            )
        )

    num_cmds = len(cmds)
    for idx, cmd in enumerate(cmds):
        words = cmd.words
        if not words:
            continue
        cmd_summary = _format_cmd_summary(words, [])
        head = _cmd_basename(words[0].text, is_bat=True)

        # Track `set GOPROXY=off` and bare `set`
        if head == "set":
            if len(words) == 1:
                _add(
                    PLANE_CWE78,
                    cmd.line_no,
                    cmd_summary,
                    "bare set dumps full process environment",
                )
            else:
                joined_assign = " ".join(w.text for w in words[1:])
                eq = joined_assign.find("=")
                if eq > 0:
                    k = joined_assign[:eq].strip().strip('"').lower()
                    v = joined_assign[eq + 1 :].strip().strip('"').lower()
                    if k == "goproxy":
                        goproxy_off = v == "off"

        # Plane 4b: RPATH leak in any BAT command/set
        rpath_detail = _check_rpath_tokens([w.text for w in words], is_bat=True)
        if rpath_detail is not None:
            _add(PLANE_PREFIX, cmd.line_no, cmd_summary, rpath_detail)

        # Plane 1: Destructive rmdir/rd/del on root, secret echo
        if head in ("rmdir", "rd", "del"):
            lows = [w.text.lower() for w in words[1:]]
            has_rec = "/s" in lows
            if has_rec:
                for tok in words[1:]:
                    t = tok.text.strip()
                    if t.startswith("/"):
                        continue
                    if t.lower() in ("\\", "c:\\", "c:\\*", "\\*"):
                        _add(
                            PLANE_CWE78,
                            cmd.line_no,
                            cmd_summary,
                            f"destructive recursive {head} targeting root filesystem",
                        )
                        break
                    if not tok.quoted and t.startswith("%") and t.endswith("%\\"):
                        _add(
                            PLANE_CWE78,
                            cmd.line_no,
                            cmd_summary,
                            f"unquoted destructive variable expansion in {head} ({t})",
                        )
                        break
        elif head == "echo" or head.startswith(("echo.", "echo:")):
            rest_texts = [w.text for w in words[1:]]
            if head.startswith(("echo.", "echo:")):
                tail = words[0].text.lstrip("@")[5:]
                if tail:
                    rest_texts = [tail, *rest_texts]
            if not (len(rest_texts) == 1 and rest_texts[0].lower() in ("on", "off")):
                for txt in rest_texts:
                    secret_hit = None
                    for vname in _extract_var_names(txt, is_bat=True):
                        if _is_secret_var_name(vname):
                            secret_hit = vname
                            break
                    if secret_hit is not None:
                        _add(
                            PLANE_CWE78,
                            cmd.line_no,
                            cmd_summary,
                            f"echoing sensitive environment variable {secret_hit}",
                        )
                        break

        # Plane 2: Offline network hermeticity
        if not allow_network:
            net_detail = _check_network_command(words, is_bat=True, goproxy_off=goproxy_off)
            if net_detail is not None:
                _add(PLANE_NETWORK, cmd.line_no, cmd_summary, net_detail)

        # Plane 3: conda run / inline Python PIPE + .wait()
        if head == "conda" and len(words) >= 2:
            sub_args = [w.text for w in words[1:]]
            if _first_non_flag([a.lower() for a in sub_args]) == "run" and (
                "--no-capture-output" not in [a.lower() for a in sub_args]
            ):
                _add(
                    PLANE_PIPE,
                    cmd.line_no,
                    cmd_summary,
                    "conda run without --no-capture-output risks buffered pipe deadlock",
                )

        if _is_python_invoker(words[0].text, is_bat=True):
            c_code = _extract_python_c_code(words)
            if c_code is not None and _inline_python_has_wait_pipe_deadlock(c_code):
                _add(
                    PLANE_PIPE,
                    cmd.line_no,
                    cmd_summary,
                    "inline Python calls .wait() before draining piped stdout/stderr",
                )

        # Plane 4a: BUILD_PREFIX transfer leak
        xfer_detail = _check_transfer_prefix_leak(words, is_bat=True)
        if xfer_detail is not None:
            _add(PLANE_PREFIX, cmd.line_no, cmd_summary, xfer_detail)

        # Plane 5: Primary build command must be followed by errorlevel exit guard or || exit
        if _is_bat_primary_build_cmd(words):
            # Walk across any && chain to its terminator
            end_idx = idx
            while end_idx < num_cmds and cmds[end_idx].sep_after == "&&":
                end_idx += 1
            guarded = (
                cmds[end_idx].sep_after == "||"
                and end_idx + 1 < num_cmds
                and bool(cmds[end_idx + 1].words)
                and _cmd_basename(cmds[end_idx + 1].words[0].text, is_bat=True) == "exit"
            ) or _is_bat_errorlevel_exit_guard(cmds, end_idx + 1)
            if not guarded:
                _add(
                    PLANE_EXIT,
                    cmd.line_no,
                    cmd_summary,
                    "bat primary build command not followed by errorlevel exit guard",
                )

    return violations


# ---------------------------------------------------------------------------
# Kernel entry point (1:1 parity with rust/src/script.rs)
# ---------------------------------------------------------------------------


def _python_prove_script(ir: dict[str, Any]) -> dict[str, Any]:
    canon = _filter_allowlisted_script_ir(ir)
    input_sha256 = sha256_text(canonical_json(canon))
    allow_network = bool(canon["allow_network"])
    scripts = canon["scripts"]

    script_names: list[str] = []
    all_violations: list[_Violation] = []
    for entry in scripts:
        name = str(entry["name"])
        dial = str(entry["dialect"])
        content = str(entry["content"])
        script_names.append(name)
        if len(content.encode("utf-8")) > MAX_SCRIPT_BYTES:
            return finalize_receipt(
                {
                    "schema_version": RECEIPT_SCHEMA_VERSION,
                    "input_sha256": input_sha256,
                    "verdict": "BLACK",
                    "reason_code": "BLACK_SCRIPT_SIZE_EXCEEDED",
                    "scripts_checked": len(scripts),
                    "violations": [],
                    "witness": {
                        "allow_network": allow_network,
                        "max_script_bytes": MAX_SCRIPT_BYTES,
                        "oversized_script": name,
                        "scripts": script_names,
                    },
                }
            )
        if dial == "bat":
            all_violations.extend(
                _analyze_bat_script(name, content, allow_network=allow_network)
            )
        else:
            all_violations.extend(
                _analyze_posix_script(name, content, allow_network=allow_network)
            )

    all_violations.sort(
        key=lambda v: (
            PLANE_PRIORITY.get(v.plane, 99),
            v.script,
            v.line_no,
            v.command,
            v.detail,
        )
    )

    # Deduplicate identical violations preserving sorted priority order
    deduped: list[_Violation] = []
    seen_keys: set[tuple[str, str, int, str, str]] = set()
    for v in all_violations:
        k = (v.plane, v.script, v.line_no, v.command, v.detail)
        if k not in seen_keys:
            seen_keys.add(k)
            deduped.append(v)

    planes_checked = [p for p in ALL_PLANES if not (allow_network and p == PLANE_NETWORK)]
    violated_planes: list[str] = []
    for v in deduped:
        if v.plane not in violated_planes:
            violated_planes.append(v.plane)

    if deduped:
        verdict = "BLACK"
        reason_code = deduped[0].reason_code
    else:
        verdict = "WHITE"
        reason_code = "WHITE_SCRIPT_HERMETIC"

    witness = {
        "allow_network": allow_network,
        "planes_checked": planes_checked,
        "scripts": script_names,
        "violated_planes": violated_planes,
        "violation_count": len(deduped),
    }

    return finalize_receipt(
        {
            "schema_version": RECEIPT_SCHEMA_VERSION,
            "input_sha256": input_sha256,
            "verdict": verdict,
            "reason_code": reason_code,
            "scripts_checked": len(scripts),
            "violations": [v.to_dict() for v in deduped],
            "witness": witness,
        }
    )


@invariant_contract(
    "script_bytes <= 1048576 and linear_time_scan and fail_closed_hermeticity",
    max_bytes=MAX_STDIN_BYTES,
)
@rule_contract(
    "WHITE iff all 5 hermeticity planes pass across every build script else BLACK(violations)"
)
def prove_script(
    source: str | Path | dict[str, Any],
    *,
    dialect: str = "auto",
    script_name: str = "",
    allow_network: bool = False,
    use_rust: bool = True,
) -> dict[str, Any]:
    """Prove 5-plane hermeticity of POSIX/BAT build scripts with deterministic receipts."""
    ir = _normalize_script_input(
        source,
        dialect=dialect,
        script_name=script_name,
        allow_network=allow_network,
    )
    return invoke_kernel(ir, _python_prove_script, use_rust=use_rust)


register_python_fallback("prove_script", _python_prove_script)
