"""CEP-13 recipe.yaml (v1) parser, CFEP-25 checker, and v0<->v1 Galois parity prover."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

from pkg_probatio.conda_adapter import (
    read_regular_text_file,
    render_conda_recipe,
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
from pkg_probatio.recipe_galois import ParsedVer, parse_version
from pkg_probatio.rust_bridge import invoke_kernel, register_python_fallback

DEFAULT_PLATFORMS: tuple[str, ...] = (
    "linux-64",
    "linux-aarch64",
    "osx-64",
    "osx-arm64",
    "win-64",
)

ALLOWLISTED_V1_IR_KEYS: frozenset[str] = frozenset(
    {
        "cmd",
        "recipe_yaml",
        "platforms",
        "context_overrides",
        "enforce_cfep25",
        "legacy_rendered",
    }
)

_STRATA_KEYS: tuple[tuple[str, str], ...] = (
    ("BUILD", "build"),
    ("HOST", "host"),
    ("RUN", "run"),
    ("RUN_CONSTRAINED", "run_constraints"),
)

_DEFAULT_COMPILERS: dict[str, dict[str, str]] = {
    "linux": {
        "c": "gcc",
        "cxx": "gxx",
        "fortran": "gfortran",
        "rust": "rust",
        "go": "go-nocgo",
        "cuda": "cuda-nvcc",
    },
    "osx": {
        "c": "clang",
        "cxx": "clangxx",
        "fortran": "gfortran",
        "rust": "rust",
        "go": "go-nocgo",
    },
    "win": {
        "c": "vs2022",
        "cxx": "vs2022",
        "fortran": "flang",
        "rust": "rust",
        "go": "go-nocgo",
        "cuda": "cuda-nvcc",
    },
}

_DEFAULT_STDLIBS: dict[str, str] = {
    "linux": "sysroot",
    "osx": "macosx_deployment_target",
    "win": "vs",
}

_OP_TOKENS: tuple[str, ...] = (">=", "<=", "!=", "==", ">", "<")


# ---------------------------------------------------------------------------
# Zero-dependency indent-aware YAML subset parser (1:1 with Rust)
# ---------------------------------------------------------------------------


class _YamlParseError(Exception):
    """Internal signal for YAML syntax errors."""


def _find_mapping_colon(text: str) -> int | None:
    """Return index of first key: value colon outside quotes, brackets, and ${{ ... }}."""
    in_sq = False
    in_dq = False
    bracket_depth = 0
    brace_depth = 0
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if in_sq:
            if ch == "'":
                if i + 1 < n and text[i + 1] == "'":
                    i += 2
                    continue
                in_sq = False
            i += 1
            continue
        if in_dq:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == '"':
                in_dq = False
            i += 1
            continue
        if ch == "'":
            in_sq = True
        elif ch == '"':
            in_dq = True
        elif ch == "[":
            bracket_depth += 1
        elif ch == "]" and bracket_depth > 0:
            bracket_depth -= 1
        elif ch == "{":
            brace_depth += 1
        elif ch == "}" and brace_depth > 0:
            brace_depth -= 1
        elif (
            ch == ":"
            and bracket_depth == 0
            and brace_depth == 0
            and (i + 1 == n or text[i + 1] == " ")
        ):
            return i
        i += 1
    return None


def _strip_yaml_comment(line: str) -> str:
    """Strip inline # comment outside quotes and ${{ ... }}."""
    in_sq = False
    in_dq = False
    brace_depth = 0
    i = 0
    n = len(line)
    while i < n:
        ch = line[i]
        if in_sq:
            if ch == "'":
                if i + 1 < n and line[i + 1] == "'":
                    i += 2
                    continue
                in_sq = False
            i += 1
            continue
        if in_dq:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == '"':
                in_dq = False
            i += 1
            continue
        if ch == "'":
            in_sq = True
        elif ch == '"':
            in_dq = True
        elif ch == "{":
            brace_depth += 1
        elif ch == "}" and brace_depth > 0:
            brace_depth -= 1
        elif ch == "#" and brace_depth == 0 and (i == 0 or line[i - 1] in (" ", "\t")):
            return line[:i]
        i += 1
    return line


def _preprocess_yaml_lines(text: str) -> list[tuple[int, str]]:
    """Return list of (indent, content) for non-empty YAML lines."""
    norm = text.replace("\r\n", "\n").replace("\r", "\n")
    out: list[tuple[int, str]] = []
    for raw_line in norm.split("\n"):
        stripped_comment = _strip_yaml_comment(raw_line).rstrip(" ")
        if not stripped_comment.strip():
            continue
        indent = 0
        for ch in stripped_comment:
            if ch == " ":
                indent += 1
            elif ch == "\t":
                raise _YamlParseError("tabs are not allowed in YAML indentation")
            else:
                break
        content = stripped_comment[indent:]
        if content in ("---", "..."):
            continue
        out.append((indent, content))
    return out


def _unquote_scalar(s: str) -> str:
    if len(s) >= 2 and s[0] == "'" and s[-1] == "'":
        return s[1:-1].replace("''", "'")
    if len(s) >= 2 and s[0] == '"' and s[-1] == '"':
        inner = s[1:-1]
        res: list[str] = []
        i = 0
        while i < len(inner):
            ch = inner[i]
            if ch == "\\" and i + 1 < len(inner):
                nxt = inner[i + 1]
                if nxt == "n":
                    res.append("\n")
                elif nxt == "t":
                    res.append("\t")
                elif nxt == "r":
                    res.append("\r")
                elif nxt == '"':
                    res.append('"')
                elif nxt == "\\":
                    res.append("\\")
                else:
                    res.append(nxt)
                i += 2
                continue
            res.append(ch)
            i += 1
        return "".join(res)
    return s


def _split_top_level_commas(text: str) -> list[str]:
    parts: list[str] = []
    in_sq = False
    in_dq = False
    depth = 0
    start = 0
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if in_sq:
            if ch == "'":
                if i + 1 < n and text[i + 1] == "'":
                    i += 2
                    continue
                in_sq = False
        elif in_dq:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == '"':
                in_dq = False
        else:
            if ch == "'":
                in_sq = True
            elif ch == '"':
                in_dq = True
            elif ch in ("[", "{"):
                depth += 1
            elif ch in ("]", "}") and depth > 0:
                depth -= 1
            elif ch == "," and depth == 0:
                parts.append(text[start:i].strip())
                start = i + 1
        i += 1
    tail = text[start:].strip()
    if tail:
        parts.append(tail)
    return parts


def _parse_inline_yaml_val(raw: str) -> Any:
    s = raw.strip()
    if not s:
        return None
    if s.startswith("[") and s.endswith("]"):
        inner = s[1:-1].strip()
        if not inner:
            return []
        return [_parse_inline_yaml_val(p) for p in _split_top_level_commas(inner)]
    if s.startswith("{") and s.endswith("}"):
        inner = s[1:-1].strip()
        if not inner:
            return {}
        out: dict[str, Any] = {}
        for item in _split_top_level_commas(inner):
            cidx = _find_mapping_colon(item)
            if cidx is None:
                raise _YamlParseError(f"invalid flow mapping entry: {item}")
            k = _unquote_scalar(item[:cidx].strip())
            v = _parse_inline_yaml_val(item[cidx + 1 :].strip())
            out[k] = v
        return out
    if (len(s) >= 2 and s[0] == "'" and s[-1] == "'") or (
        len(s) >= 2 and s[0] == '"' and s[-1] == '"'
    ):
        return _unquote_scalar(s)
    if s in ("null", "~"):
        return None
    if s in ("true", "True", "TRUE"):
        return True
    if s in ("false", "False", "FALSE"):
        return False
    if _is_ascii_int(s):
        return int(s)
    return s


def _is_ascii_int(s: str) -> bool:
    if not s:
        return False
    digits = s[1:] if s[0] == "-" else s
    if not digits or not digits.isdigit():
        return False
    return not (len(digits) > 1 and digits[0] == "0")


class _YamlParser:
    def __init__(self, lines: list[tuple[int, str]]) -> None:
        self.lines = lines
        self.pos = 0

    def parse(self) -> Any:
        if not self.lines:
            return {}
        return self._parse_block(self.lines[0][0])

    def _parse_block(self, min_indent: int) -> Any:
        if self.pos >= len(self.lines):
            return None
        indent, content = self.lines[self.pos]
        if indent < min_indent:
            return None
        if content == "-" or content.startswith("- "):
            return self._parse_seq(indent)
        if _find_mapping_colon(content) is not None and not content.startswith(("{", "[")):
            return self._parse_map(indent)
        self.pos += 1
        return _parse_inline_yaml_val(content)

    def _parse_seq(self, seq_indent: int) -> list[Any]:
        items: list[Any] = []
        while self.pos < len(self.lines):
            indent, content = self.lines[self.pos]
            if indent != seq_indent or not (content == "-" or content.startswith("- ")):
                break
            rest = content[1:].lstrip(" ")
            self.pos += 1
            if not rest:
                if self.pos < len(self.lines) and self.lines[self.pos][0] > seq_indent:
                    items.append(self._parse_block(self.lines[self.pos][0]))
                else:
                    items.append(None)
                continue
            cidx = _find_mapping_colon(rest)
            if cidx is not None and not rest.startswith(("{", "[")):
                k = _unquote_scalar(rest[:cidx].strip())
                v_raw = rest[cidx + 1 :].strip()
                if v_raw:
                    v = _parse_inline_yaml_val(v_raw)
                elif self.pos < len(self.lines) and self.lines[self.pos][0] > seq_indent:
                    v = self._parse_block(self.lines[self.pos][0])
                else:
                    v = None
                obj: dict[str, Any] = {k: v}
                if self.pos < len(self.lines) and self.lines[self.pos][0] > seq_indent:
                    sub_indent = self.lines[self.pos][0]
                    while self.pos < len(self.lines):
                        s_indent, s_content = self.lines[self.pos]
                        if s_indent != sub_indent or s_content == "-" or s_content.startswith("- "):
                            break
                        scidx = _find_mapping_colon(s_content)
                        if scidx is None:
                            break
                        sk = _unquote_scalar(s_content[:scidx].strip())
                        sv_raw = s_content[scidx + 1 :].strip()
                        self.pos += 1
                        if sv_raw:
                            sv = _parse_inline_yaml_val(sv_raw)
                        elif self.pos < len(self.lines) and self.lines[self.pos][0] > sub_indent:
                            sv = self._parse_block(self.lines[self.pos][0])
                        else:
                            sv = None
                        obj[sk] = sv
                items.append(obj)
            else:
                items.append(_parse_inline_yaml_val(rest))
        return items

    def _parse_map(self, map_indent: int) -> dict[str, Any]:
        mapping: dict[str, Any] = {}
        while self.pos < len(self.lines):
            indent, content = self.lines[self.pos]
            if indent != map_indent or content == "-" or content.startswith("- "):
                break
            cidx = _find_mapping_colon(content)
            if cidx is None:
                raise _YamlParseError(f"expected mapping key: {content}")
            k = _unquote_scalar(content[:cidx].strip())
            v_raw = content[cidx + 1 :].strip()
            self.pos += 1
            if v_raw:
                v = _parse_inline_yaml_val(v_raw)
            elif self.pos < len(self.lines) and self.lines[self.pos][0] > map_indent:
                v = self._parse_block(self.lines[self.pos][0])
            else:
                v = None
            mapping[k] = v
        return mapping


def parse_yaml_subset(text: str) -> Any:
    """Parse a deterministic CEP-13 YAML subset."""
    lines = _preprocess_yaml_lines(text)
    return _YamlParser(lines).parse()


# ---------------------------------------------------------------------------
# Context resolution, ${{ ... }} interpolation, and if/then/else selectors
# ---------------------------------------------------------------------------


class _ContextError(Exception):
    def __init__(self, message: str, *, undefined_vars: list[str], cycle: list[str]) -> None:
        super().__init__(message)
        self.undefined_vars = undefined_vars
        self.cycle = cycle


def _platform_base_vars(platform: str) -> tuple[dict[str, str], dict[str, Any]]:
    p = platform.strip().lower()
    is_linux = p.startswith("linux")
    is_osx = p.startswith("osx") or p.startswith("macos")
    is_win = p.startswith("win")
    is_unix = is_linux or is_osx
    is_x86_64 = p.endswith("-64")
    is_aarch64 = "aarch64" in p or "arm64" in p
    str_vars: dict[str, str] = {
        "target_platform": p,
        "build_platform": p,
        "linux": "true" if is_linux else "false",
        "osx": "true" if is_osx else "false",
        "win": "true" if is_win else "false",
        "unix": "true" if is_unix else "false",
        "x86_64": "true" if is_x86_64 else "false",
        "aarch64": "true" if is_aarch64 else "false",
        "arm64": "true" if is_aarch64 else "false",
        "python_min": "3.10",
    }
    typed_vars: dict[str, Any] = {
        "target_platform": p,
        "build_platform": p,
        "linux": is_linux,
        "osx": is_osx,
        "win": is_win,
        "unix": is_unix,
        "x86_64": is_x86_64,
        "aarch64": is_aarch64,
        "arm64": is_aarch64,
        "python_min": "3.10",
    }
    return str_vars, typed_vars


def _scalar_to_str(val: Any) -> str:
    if isinstance(val, bool):
        return "true" if val else "false"
    if val is None:
        return ""
    return str(val)


def _eval_builtin_expr(expr: str, platform: str) -> str | None:
    os_fam = (
        "osx"
        if platform.startswith("osx")
        else ("win" if platform.startswith("win") else "linux")
    )
    for fn_name in ("compiler", "stdlib"):
        prefix = fn_name + "("
        if expr.startswith(prefix) and expr.endswith(")"):
            arg = expr[len(prefix) : -1].strip()
            quoted_sq = arg.startswith("'") and arg.endswith("'")
            quoted_dq = arg.startswith('"') and arg.endswith('"')
            if len(arg) >= 2 and (quoted_sq or quoted_dq):
                lang = arg[1:-1].strip().lower()
                if fn_name == "compiler":
                    comp = _DEFAULT_COMPILERS.get(os_fam, {}).get(lang)
                    if comp:
                        return f"{comp}_{platform}"
                else:
                    std = _DEFAULT_STDLIBS.get(os_fam)
                    if std and lang in ("c", "cxx"):
                        return f"{std}_{platform}"
    return None


def _is_ident(s: str) -> bool:
    if not s:
        return False
    if not (s[0].isalpha() or s[0] == "_"):
        return False
    return all(ch.isalnum() or ch == "_" for ch in s[1:])


def _resolve_context_for_platform(
    raw_ctx: dict[str, Any],
    overrides: dict[str, str],
    platform: str,
) -> tuple[dict[str, str], dict[str, Any]]:
    base_str, base_typed = _platform_base_vars(platform)
    resolved: dict[str, str] = {}
    visiting: list[str] = []

    def _interp_str(text: str) -> str:
        out: list[str] = []
        i = 0
        n = len(text)
        while i < n:
            idx = text.find("${{", i)
            if idx == -1:
                out.append(text[i:])
                break
            out.append(text[i:idx])
            end = text.find("}}", idx + 3)
            if end == -1:
                raise _ContextError(
                    "unclosed ${{ expression",
                    undefined_vars=[text[idx:]],
                    cycle=[],
                )
            expr = text[idx + 3 : end].strip()
            builtin = _eval_builtin_expr(expr, platform)
            if builtin is not None:
                out.append(builtin)
            elif _is_ident(expr):
                out.append(_lookup_var(expr))
            else:
                raise _ContextError(
                    f"unsupported expression: {expr}",
                    undefined_vars=[expr],
                    cycle=[],
                )
            i = end + 2
        return "".join(out)

    def _lookup_var(name: str) -> str:
        if name in overrides:
            return overrides[name]
        if name in resolved:
            return resolved[name]
        if name in raw_ctx:
            if name in visiting:
                start = visiting.index(name)
                cycle = [*visiting[start:], name]
                raise _ContextError(
                    f"cyclic context: {' -> '.join(cycle)}",
                    undefined_vars=[],
                    cycle=cycle,
                )
            visiting.append(name)
            val_str = _interp_str(_scalar_to_str(raw_ctx[name]))
            visiting.pop()
            resolved[name] = val_str
            return val_str
        if name in base_str:
            return base_str[name]
        raise _ContextError(
            f"undefined context variable: {name}",
            undefined_vars=[name],
            cycle=[],
        )

    for k in raw_ctx:
        _lookup_var(k)

    merged_str = dict(base_str)
    merged_str.update(resolved)
    merged_str.update(overrides)

    merged_typed: dict[str, Any] = dict(base_typed)
    for k, v in merged_str.items():
        if k not in base_typed or k in resolved or k in overrides:
            if v == "true":
                merged_typed[k] = True
            elif v == "false":
                merged_typed[k] = False
            else:
                merged_typed[k] = v
    return merged_str, merged_typed


def _interpolate_string(
    text: str,
    ctx_str: dict[str, str],
    platform: str,
) -> str:
    if "${{" not in text:
        return text
    out: list[str] = []
    i = 0
    n = len(text)
    while i < n:
        idx = text.find("${{", i)
        if idx == -1:
            out.append(text[i:])
            break
        out.append(text[i:idx])
        end = text.find("}}", idx + 3)
        if end == -1:
            raise _ContextError(
                "unclosed ${{ expression",
                undefined_vars=[text[idx:]],
                cycle=[],
            )
        expr = text[idx + 3 : end].strip()
        builtin = _eval_builtin_expr(expr, platform)
        if builtin is not None:
            out.append(builtin)
        elif _is_ident(expr) and expr in ctx_str:
            out.append(ctx_str[expr])
        else:
            raise _ContextError(
                f"undefined context variable: {expr}",
                undefined_vars=[expr],
                cycle=[],
            )
        i = end + 2
    return "".join(out)


def _tokenize_selector(expr: str) -> list[tuple[str, str]]:
    tokens: list[tuple[str, str]] = []
    i = 0
    n = len(expr)
    while i < n:
        ch = expr[i]
        if ch.isspace():
            i += 1
            continue
        if ch in ("(", ")"):
            tokens.append((ch, ch))
            i += 1
            continue
        if expr[i : i + 2] in ("==", "!="):
            tokens.append((expr[i : i + 2], expr[i : i + 2]))
            i += 2
            continue
        if ch in ("'", '"'):
            quote = ch
            i += 1
            buf: list[str] = []
            while i < n and expr[i] != quote:
                if expr[i] == "\\" and i + 1 < n and quote == '"':
                    buf.append(expr[i + 1])
                    i += 2
                else:
                    buf.append(expr[i])
                    i += 1
            if i < n:
                i += 1
            tokens.append(("STR", "".join(buf)))
            continue
        if ch.isalnum() or ch in ("_", "-", "."):
            start = i
            while i < n and (expr[i].isalnum() or expr[i] in ("_", "-", ".")):
                i += 1
            word = expr[start:i]
            if word in ("and", "or", "not"):
                tokens.append((word.upper(), word))
            elif word in ("true", "True"):
                tokens.append(("BOOL", "true"))
            elif word in ("false", "False"):
                tokens.append(("BOOL", "false"))
            else:
                tokens.append(("IDENT", word))
            continue
        i += 1
    return tokens


class _SelectorParser:
    def __init__(self, tokens: list[tuple[str, str]], typed_ctx: dict[str, Any]) -> None:
        self.tokens = tokens
        self.pos = 0
        self.ctx = typed_ctx

    def parse(self) -> bool:
        if not self.tokens:
            return False
        val = self._parse_or()
        return bool(val)

    def _peek(self) -> tuple[str, str] | None:
        return self.tokens[self.pos] if self.pos < len(self.tokens) else None

    def _parse_or(self) -> Any:
        left = self._parse_and()
        while (tok := self._peek()) is not None and tok[0] == "OR":
            self.pos += 1
            right = self._parse_and()
            left = bool(left) or bool(right)
        return left

    def _parse_and(self) -> Any:
        left = self._parse_not()
        while (tok := self._peek()) is not None and tok[0] == "AND":
            self.pos += 1
            right = self._parse_not()
            left = bool(left) and bool(right)
        return left

    def _parse_not(self) -> Any:
        tok = self._peek()
        if tok is not None and tok[0] == "NOT":
            self.pos += 1
            return not bool(self._parse_not())
        return self._parse_cmp()

    def _parse_cmp(self) -> Any:
        left = self._parse_primary()
        tok = self._peek()
        if tok is not None and tok[0] in ("==", "!="):
            op = tok[0]
            self.pos += 1
            right = self._parse_primary()
            eq = _scalar_to_str(left) == _scalar_to_str(right)
            return eq if op == "==" else (not eq)
        return left

    def _parse_primary(self) -> Any:
        tok = self._peek()
        if tok is None:
            return False
        kind, val = tok
        if kind == "(":
            self.pos += 1
            inner = self._parse_or()
            nxt = self._peek()
            if nxt is not None and nxt[0] == ")":
                self.pos += 1
            return inner
        self.pos += 1
        if kind == "STR":
            return val
        if kind == "BOOL":
            return val == "true"
        if kind == "IDENT":
            return self.ctx.get(val, False)
        return False


def _eval_selector_expr(
    expr: str, ctx_str: dict[str, str], ctx_typed: dict[str, Any], platform: str
) -> bool:
    interp = _interpolate_string(expr, ctx_str, platform)
    tokens = _tokenize_selector(interp)
    return _SelectorParser(tokens, ctx_typed).parse()


def _eval_node(node: Any, ctx_str: dict[str, str], ctx_typed: dict[str, Any], platform: str) -> Any:
    """Recursively interpolate ${{ ... }} and expand if/then/else blocks."""
    if isinstance(node, str):
        return _interpolate_string(node, ctx_str, platform)
    if isinstance(node, list):
        out: list[Any] = []
        for item in node:
            if isinstance(item, dict) and "if" in item:
                cond_raw = item.get("if")
                cond_ok = (
                    bool(cond_raw)
                    if isinstance(cond_raw, bool)
                    else _eval_selector_expr(_scalar_to_str(cond_raw), ctx_str, ctx_typed, platform)
                )
                branch = item.get("then") if cond_ok else item.get("else")
                if branch is None:
                    continue
                evaluated_branch = _eval_node(branch, ctx_str, ctx_typed, platform)
                if isinstance(evaluated_branch, list):
                    out.extend(evaluated_branch)
                elif evaluated_branch is not None:
                    out.append(evaluated_branch)
            else:
                out.append(_eval_node(item, ctx_str, ctx_typed, platform))
        return out
    if isinstance(node, dict):
        if "if" in node:
            cond_raw = node.get("if")
            cond_ok = (
                bool(cond_raw)
                if isinstance(cond_raw, bool)
                else _eval_selector_expr(_scalar_to_str(cond_raw), ctx_str, ctx_typed, platform)
            )
            branch = node.get("then") if cond_ok else node.get("else")
            return _eval_node(branch, ctx_str, ctx_typed, platform)
        return {k: _eval_node(v, ctx_str, ctx_typed, platform) for k, v in node.items()}
    return node


def _eval_skip(
    raw_skip: Any, ctx_str: dict[str, str], ctx_typed: dict[str, Any], platform: str
) -> bool:
    evaluated = _eval_node(raw_skip, ctx_str, ctx_typed, platform)
    if isinstance(evaluated, bool):
        return evaluated
    if evaluated is None:
        return False
    if isinstance(evaluated, str):
        s = evaluated.strip()
        if not s or s.lower() == "false":
            return False
        if s.lower() == "true":
            return True
        return _eval_selector_expr(s, ctx_str, ctx_typed, platform)
    if isinstance(evaluated, list):
        return any(_eval_skip(item, ctx_str, ctx_typed, platform) for item in evaluated)
    return bool(evaluated)


# ---------------------------------------------------------------------------
# MatchSpec & Galois 4-stratum interval helpers (1:1 with Rust)
# ---------------------------------------------------------------------------


def _next_prefix_upper(ver_prefix: str) -> str:
    clean = ver_prefix.rstrip("*.")
    if not clean:
        return ""
    epoch_prefix = ""
    rest = clean
    for sep in (":", "!"):
        if sep in rest:
            left, right = rest.split(sep, 1)
            if left.isdigit():
                epoch_prefix = f"{left}{sep}"
                rest = right
                break
    segs: list[int] = []
    for part in rest.split("."):
        digits = ""
        for ch in part:
            if ch.isdigit():
                digits += ch
            else:
                break
        if digits:
            segs.append(int(digits))
        else:
            break
    if not segs:
        return ""
    segs[-1] += 1
    return epoch_prefix + ".".join(str(x) for x in segs)


def _parse_single_clause(token: str) -> list[tuple[str, str]]:
    tok = token.strip()
    if not tok or tok == "*":
        return [(">=", "0")]
    if tok.startswith("~="):
        ver = tok[2:].strip()
        parts = [p for p in ver.split(".") if p]
        prefix = ".".join(parts[:-1]) if len(parts) > 1 else ver
        hi = _next_prefix_upper(prefix)
        out = [(">=", ver)]
        if hi:
            out.append(("<", hi))
        return out
    for op in _OP_TOKENS:
        if tok.startswith(op):
            ver = tok[len(op) :].strip()
            if op == "==" and ver.endswith("*"):
                base = ver.rstrip("*.") or "0"
                hi = _next_prefix_upper(ver)
                out = [(">=", base)]
                if hi:
                    out.append(("<", hi))
                return out
            return [(op, ver)]
    if tok.endswith("*"):
        base = tok.rstrip("*.") or "0"
        hi = _next_prefix_upper(tok)
        out = [(">=", base)]
        if hi:
            out.append(("<", hi))
        return out
    return [("==", tok)]


def _parse_matchspec_bounds(spec: str) -> tuple[str, list[tuple[str, str]]]:
    cleaned = spec.strip()
    if not cleaned:
        return "", []
    parts = cleaned.split(None, 1)
    pkg = parts[0].strip().lower()
    if len(parts) == 1:
        return pkg, [(">=", "0")]
    compact = parts[1].strip()
    for op in _OP_TOKENS:
        compact = compact.replace(f"{op} ", op)
    compact = compact.replace(", ", ",").replace(" ,", ",")
    ver_expr = compact.split()[0] if compact else ""
    if not ver_expr:
        return pkg, [(">=", "0")]
    primary = ver_expr.split("|", 1)[0]
    bounds: list[tuple[str, str]] = []
    for piece in primary.split(","):
        bounds.extend(_parse_single_clause(piece))
    return pkg, bounds or [(">=", "0")]


def _tighten_lower(
    cur: tuple[ParsedVer, bool, str] | None,
    cand: tuple[ParsedVer, bool, str],
) -> tuple[ParsedVer, bool, str]:
    if cur is None:
        return cand
    if cand[0] > cur[0]:
        return cand
    if cand[0] == cur[0]:
        return (cur[0], cur[1] and cand[1], cur[2] if not (cur[1] and not cand[1]) else cand[2])
    return cur


def _tighten_upper(
    cur: tuple[ParsedVer, bool, str] | None,
    cand: tuple[ParsedVer, bool, str],
) -> tuple[ParsedVer, bool, str]:
    if cur is None:
        return cand
    if cand[0] < cur[0]:
        return cand
    if cand[0] == cur[0]:
        return (cur[0], cur[1] and cand[1], cur[2] if not (cur[1] and not cand[1]) else cand[2])
    return cur


def _format_parsed_ver(pv: ParsedVer) -> str:
    segs = ".".join(str(x) for x in pv.segments)
    base = f"{pv.epoch}:{segs}" if pv.epoch > 0 else segs
    if pv.pre_rank != 0 and pv.pre_label:
        return f"{base}{pv.pre_label}{pv.pre_num}" if pv.pre_num > 0 else f"{base}{pv.pre_label}"
    return base


def _compute_pkg_interval(
    bounds: list[tuple[str, str]],
) -> tuple[bool, tuple[str, bool, str, bool, list[str]]]:
    """Return (is_sat, (lower_str, lower_inc, upper_str, upper_inc, excluded_strs))."""
    lower: tuple[ParsedVer, bool, str] | None = None
    upper: tuple[ParsedVer, bool, str] | None = None
    excluded: list[ParsedVer] = []
    for op, ver in bounds:
        pv = parse_version(ver)
        if op == ">=":
            lower = _tighten_lower(lower, (pv, True, ver))
        elif op == ">":
            lower = _tighten_lower(lower, (pv, False, ver))
        elif op == "<=":
            upper = _tighten_upper(upper, (pv, True, ver))
        elif op == "<":
            upper = _tighten_upper(upper, (pv, False, ver))
        elif op == "==":
            lower = _tighten_lower(lower, (pv, True, ver))
            upper = _tighten_upper(upper, (pv, True, ver))
        elif op == "!=":
            if pv not in excluded:
                excluded.append(pv)
        else:
            return False, ("", False, "", False, [])

    if lower is not None and upper is not None:
        lv, linc, _ = lower
        uv, uinc, _ = upper
        if lv > uv or (lv == uv and (not linc or not uinc or lv in excluded)):
            return False, ("", False, "", False, [])

    lo_str = _format_parsed_ver(lower[0]) if lower is not None else "0"
    lo_inc = lower[1] if lower is not None else True
    hi_str = _format_parsed_ver(upper[0]) if upper is not None else ""
    hi_inc = upper[1] if upper is not None else False
    excl_strs = sorted(_format_parsed_ver(x) for x in excluded)
    return True, (lo_str, lo_inc, hi_str, hi_inc, excl_strs)


def _format_interval_repr(iv: tuple[str, bool, str, bool, list[str]]) -> str:
    lo_str, lo_inc, hi_str, hi_inc, excl_strs = iv
    lo_br = "[" if lo_inc else "("
    hi_br = "]" if hi_inc else ")"
    hi_part = hi_str if hi_str else "inf"
    base = f"{lo_br}{lo_str}, {hi_part}{hi_br}"
    if excl_strs:
        return f"{base} != {','.join(excl_strs)}"
    return base


# ---------------------------------------------------------------------------
# CFEP-25 & 4-stratum unit evaluation
# ---------------------------------------------------------------------------


def _check_cfep25_unit(
    reqs: dict[str, list[str]],
    python_min: str,
    platform: str,
    output_name: str,
) -> dict[str, Any] | None:
    pv_min = parse_version(python_min)
    host_py = [s for s in reqs["HOST"] if _parse_matchspec_bounds(s)[0] == "python"]
    run_py = [s for s in reqs["RUN"] if _parse_matchspec_bounds(s)[0] == "python"]

    host_ok = False
    for spec in host_py:
        _, bounds = _parse_matchspec_bounds(spec)
        has_min = False
        for op, ver in bounds:
            if op in ("==", ">=") and parse_version(ver) >= pv_min:
                has_min = True
        if has_min:
            host_ok = True
            break

    if not host_ok:
        return {
            "host_python_specs": host_py,
            "missing": "host_python_pin",
            "output": output_name,
            "platform": platform,
            "python_min": python_min,
            "run_python_specs": run_py,
        }

    run_ok = False
    for spec in run_py:
        _, bounds = _parse_matchspec_bounds(spec)
        for op, ver in bounds:
            if op in (">=", "==") and parse_version(ver) >= pv_min:
                run_ok = True
                break
        if run_ok:
            break

    if not run_ok:
        return {
            "host_python_specs": host_py,
            "missing": "run_python_lower_bound",
            "output": output_name,
            "platform": platform,
            "python_min": python_min,
            "run_python_specs": run_py,
        }
    return None


def _collect_unit_strata(req_map: dict[str, Any]) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {k: [] for k, _ in _STRATA_KEYS}
    for stratum_upper, key in _STRATA_KEYS:
        raw_list = req_map.get(key)
        if key == "run_constraints" and raw_list is None:
            raw_list = req_map.get("run_constrained")
        if isinstance(raw_list, list):
            for item in raw_list:
                if item is not None:
                    s = _scalar_to_str(item).strip()
                    if s:
                        out[stratum_upper].append(s)
    return out


def _group_bounds_by_stratum(
    strata_specs: dict[str, list[str]],
) -> dict[tuple[str, str], tuple[list[tuple[str, str]], list[str]]]:
    grouped: dict[tuple[str, str], tuple[list[tuple[str, str]], list[str]]] = {}
    for stratum_upper, _ in _STRATA_KEYS:
        for spec in strata_specs.get(stratum_upper, []):
            pkg, bounds = _parse_matchspec_bounds(spec)
            if not pkg:
                continue
            key = (stratum_upper, pkg)
            if key not in grouped:
                grouped[key] = ([], [])
            grouped[key][0].extend(bounds)
            grouped[key][1].append(spec)
    return grouped


def _make_v1_response(
    verdict: str,
    reason_code: str,
    witness: dict[str, Any],
    input_sha256: str,
) -> dict[str, Any]:
    return finalize_receipt(
        {
            "schema_version": RECEIPT_SCHEMA_VERSION,
            "input_sha256": input_sha256,
            "verdict": verdict,
            "reason_code": reason_code,
            "witness": witness,
        }
    )


def _python_prove_recipe_v1(ir: dict[str, Any]) -> dict[str, Any]:
    """Pure-Python 1:1 fallback for prove_recipe_v1 matching Rust handle_prove_recipe_v1."""
    filtered = {k: v for k, v in ir.items() if k in ALLOWLISTED_V1_IR_KEYS}
    filtered.setdefault("cmd", "prove_recipe_v1")
    input_sha256 = sha256_text(canonical_json(filtered))

    recipe_yaml = str(filtered.get("recipe_yaml") or "")
    platforms_raw = filtered.get("platforms")
    platforms = (
        [str(p) for p in platforms_raw]
        if isinstance(platforms_raw, list) and platforms_raw
        else list(DEFAULT_PLATFORMS)
    )
    raw_overrides = filtered.get("context_overrides")
    overrides: dict[str, str] = {}
    if isinstance(raw_overrides, dict):
        overrides = {str(k): _scalar_to_str(v) for k, v in raw_overrides.items()}
    enforce_cfep25 = bool(filtered.get("enforce_cfep25", True))
    legacy_rendered = filtered.get("legacy_rendered")

    # (1) Parse & Schema Check
    try:
        parsed = parse_yaml_subset(recipe_yaml)
    except _YamlParseError as exc:
        return _make_v1_response(
            "BLACK",
            "BLACK_RECIPE_V1_SCHEMA_INVALID",
            {"error": str(exc)},
            input_sha256,
        )

    if not isinstance(parsed, dict):
        return _make_v1_response(
            "BLACK",
            "BLACK_RECIPE_V1_SCHEMA_INVALID",
            {"error": "root must be a YAML mapping"},
            input_sha256,
        )

    schema_ver = parsed.get("schema_version")
    if schema_ver != 1 or isinstance(schema_ver, bool):
        return _make_v1_response(
            "BLACK",
            "BLACK_RECIPE_V1_SCHEMA_INVALID",
            {"error": "schema_version must be 1"},
            input_sha256,
        )

    pkg_sec = parsed.get("package")
    if not isinstance(pkg_sec, dict):
        return _make_v1_response(
            "BLACK",
            "BLACK_RECIPE_V1_SCHEMA_INVALID",
            {"error": "missing package mapping"},
            input_sha256,
        )

    raw_name = _scalar_to_str(pkg_sec.get("name")).strip()
    raw_version = _scalar_to_str(pkg_sec.get("version")).strip()
    if not raw_name or not raw_version:
        return _make_v1_response(
            "BLACK",
            "BLACK_RECIPE_V1_SCHEMA_INVALID",
            {"error": "package.name and package.version are required"},
            input_sha256,
        )

    raw_ctx = parsed.get("context")
    if raw_ctx is not None and not isinstance(raw_ctx, dict):
        return _make_v1_response(
            "BLACK",
            "BLACK_RECIPE_V1_SCHEMA_INVALID",
            {"error": "context must be a mapping"},
            input_sha256,
        )
    ctx_map: dict[str, Any] = dict(raw_ctx) if isinstance(raw_ctx, dict) else {}

    # (2) Context resolution & ${{ ... }} interpolation across all platforms
    evaluated_per_plat: dict[str, dict[str, Any]] = {}
    ctx_per_plat: dict[str, dict[str, str]] = {}
    for plat in platforms:
        try:
            ctx_str, ctx_typed = _resolve_context_for_platform(ctx_map, overrides, plat)
            eval_doc = _eval_node(parsed, ctx_str, ctx_typed, plat)
        except _ContextError as exc:
            return _make_v1_response(
                "BLACK",
                "BLACK_RECIPE_V1_UNDEFINED_CONTEXT",
                {
                    "cycle": exc.cycle,
                    "error": str(exc),
                    "platform": plat,
                    "undefined_vars": exc.undefined_vars,
                },
                input_sha256,
            )
        ctx_per_plat[plat] = ctx_str
        evaluated_per_plat[plat] = eval_doc

    first_eval = evaluated_per_plat[platforms[0]]
    pkg_name = _scalar_to_str(first_eval.get("package", {}).get("name")).strip() or raw_name
    pkg_version = (
        _scalar_to_str(first_eval.get("package", {}).get("version")).strip() or raw_version
    )

    # Build per-platform units and check (3) CFEP-25 & (4) 4-stratum Galois SAT
    skipped_platforms: list[str] = []
    checked_platforms: list[str] = []
    v1_platform_summary: dict[str, tuple[bool, dict[str, list[str]]]] = {}

    for plat in platforms:
        doc = evaluated_per_plat[plat]
        ctx_str = ctx_per_plat[plat]
        ctx_typed = _platform_base_vars(plat)[1]
        for k, v in ctx_str.items():
            if v == "true":
                ctx_typed[k] = True
            elif v == "false":
                ctx_typed[k] = False
            else:
                ctx_typed[k] = v

        raw_bld_val = parsed.get("build")
        raw_doc_bld: dict[str, Any] = raw_bld_val if isinstance(raw_bld_val, dict) else {}
        doc_bld_val = doc.get("build")
        doc_bld: dict[str, Any] = doc_bld_val if isinstance(doc_bld_val, dict) else {}
        top_skip = _eval_skip(raw_doc_bld.get("skip"), ctx_str, ctx_typed, plat)
        top_noarch = _scalar_to_str(doc_bld.get("noarch")).strip().lower()
        top_reqs_val = doc.get("requirements")
        top_reqs_raw: dict[str, Any] = top_reqs_val if isinstance(top_reqs_val, dict) else {}
        top_strata = _collect_unit_strata(top_reqs_raw)

        v1_platform_summary[plat] = (top_skip, top_strata)

        if top_skip:
            skipped_platforms.append(plat)
            continue
        checked_platforms.append(plat)

        units: list[tuple[str, str, dict[str, list[str]]]] = [(pkg_name, top_noarch, top_strata)]
        raw_outputs = doc.get("outputs")
        if isinstance(raw_outputs, list) and raw_outputs:
            for idx, out_obj in enumerate(raw_outputs):
                if not isinstance(out_obj, dict):
                    continue
                out_bld_val = out_obj.get("build")
                out_bld: dict[str, Any] = out_bld_val if isinstance(out_bld_val, dict) else {}
                out_skip = _eval_skip(
                    out_bld.get("skip", out_obj.get("skip")), ctx_str, ctx_typed, plat
                )
                if out_skip:
                    continue
                out_name = _scalar_to_str(out_obj.get("name")).strip() or f"output_{idx}"
                out_noarch = (
                    _scalar_to_str(out_bld.get("noarch") or out_obj.get("noarch") or top_noarch)
                    .strip()
                    .lower()
                )
                out_reqs_val = out_obj.get("requirements")
                out_reqs: dict[str, Any] = out_reqs_val if isinstance(out_reqs_val, dict) else {}
                units.append((out_name, out_noarch, _collect_unit_strata(out_reqs)))

        python_min = ctx_str.get("python_min", "3.10")
        for unit_name, unit_noarch, unit_strata in units:
            # (3) CFEP-25
            if enforce_cfep25 and unit_noarch == "python":
                cfep_err = _check_cfep25_unit(unit_strata, python_min, plat, unit_name)
                if cfep_err is not None:
                    return _make_v1_response(
                        "BLACK",
                        "BLACK_RECIPE_V1_CFEP25_VIOLATION",
                        cfep_err,
                        input_sha256,
                    )

            # (4) 4-stratum Galois interval SAT
            grouped = _group_bounds_by_stratum(unit_strata)
            for (stratum, pkg) in sorted(grouped.keys()):
                bounds, clauses = grouped[(stratum, pkg)]
                is_sat, _ = _compute_pkg_interval(bounds)
                if not is_sat:
                    return _make_v1_response(
                        "BLACK",
                        "BLACK_RECIPE_V1_UNSAT_CONSTRAINTS",
                        {
                            "clauses": clauses,
                            "output": unit_name,
                            "pkg": pkg,
                            "platform": plat,
                            "stratum": stratum,
                        },
                        input_sha256,
                    )

    # (5) v0 <-> v1 migration equivalence
    migration_checked = isinstance(legacy_rendered, dict)
    if isinstance(legacy_rendered, dict):
        for plat in platforms:
            v0_plat = legacy_rendered.get(plat)
            if not isinstance(v0_plat, dict):
                continue
            v0_skip = bool(v0_plat.get("skip", False))
            v1_skip, v1_strata = v1_platform_summary[plat]
            if v0_skip != v1_skip:
                return _make_v1_response(
                    "BLACK",
                    "BLACK_RECIPE_V1_MIGRATION_DRIFT",
                    {
                        "platform": plat,
                        "reason": "skip_mismatch",
                        "v0_skip": v0_skip,
                        "v1_skip": v1_skip,
                    },
                    input_sha256,
                )
            if v0_skip:
                continue

            v0_strata = {
                "BUILD": [str(x) for x in v0_plat.get("build", [])],
                "HOST": [str(x) for x in v0_plat.get("host", [])],
                "RUN": [str(x) for x in v0_plat.get("run", [])],
                "RUN_CONSTRAINED": [str(x) for x in v0_plat.get("run_constrained", [])],
            }
            v0_grouped = _group_bounds_by_stratum(v0_strata)
            v1_grouped = _group_bounds_by_stratum(v1_strata)

            v0_ivs = {k: _compute_pkg_interval(v[0])[1] for k, v in v0_grouped.items()}
            v1_ivs = {k: _compute_pkg_interval(v[0])[1] for k, v in v1_grouped.items()}

            diffs: list[dict[str, str]] = []
            for key in sorted(set(v0_ivs.keys()) | set(v1_ivs.keys())):
                iv0 = v0_ivs.get(key)
                iv1 = v1_ivs.get(key)
                if iv0 != iv1:
                    diffs.append(
                        {
                            "pkg": key[1],
                            "stratum": key[0],
                            "v0": _format_interval_repr(iv0) if iv0 is not None else "absent",
                            "v1": _format_interval_repr(iv1) if iv1 is not None else "absent",
                        }
                    )
            if diffs:
                return _make_v1_response(
                    "BLACK",
                    "BLACK_RECIPE_V1_MIGRATION_DRIFT",
                    {
                        "diffs": diffs,
                        "platform": plat,
                        "reason": "interval_drift",
                    },
                    input_sha256,
                )

    # (6) WHITE
    return _make_v1_response(
        "WHITE",
        "WHITE_RECIPE_V1_VERIFIED",
        {
            "cfep25_checked": enforce_cfep25,
            "migration_checked": migration_checked,
            "package_name": pkg_name,
            "package_version": pkg_version,
            "platforms_checked": checked_platforms,
            "skipped_platforms": skipped_platforms,
        },
        input_sha256,
    )


# ---------------------------------------------------------------------------
# Public API & input coercion
# ---------------------------------------------------------------------------


def _dict_to_yaml_lines(obj: Any, indent: int = 0) -> list[str]:
    pad = " " * indent
    if isinstance(obj, dict):
        lines: list[str] = []
        for k, v in obj.items():
            if isinstance(v, dict | list):
                lines.append(f"{pad}{k}:")
                lines.extend(_dict_to_yaml_lines(v, indent + 2))
            elif isinstance(v, bool):
                lines.append(f"{pad}{k}: {'true' if v else 'false'}")
            elif v is None:
                lines.append(f"{pad}{k}: null")
            elif isinstance(v, int):
                lines.append(f"{pad}{k}: {v}")
            else:
                lines.append(f"{pad}{k}: {json.dumps(str(v), ensure_ascii=True)}")
        return lines
    if isinstance(obj, list):
        lines = []
        for item in obj:
            if isinstance(item, dict):
                first = True
                for k, v in item.items():
                    prefix = f"{pad}- " if first else f"{pad}  "
                    first = False
                    if isinstance(v, dict | list):
                        lines.append(f"{prefix}{k}:")
                        lines.extend(_dict_to_yaml_lines(v, indent + 4))
                    elif isinstance(v, bool):
                        lines.append(f"{prefix}{k}: {'true' if v else 'false'}")
                    elif v is None:
                        lines.append(f"{prefix}{k}: null")
                    elif isinstance(v, int):
                        lines.append(f"{prefix}{k}: {v}")
                    else:
                        lines.append(f"{prefix}{k}: {json.dumps(str(v), ensure_ascii=True)}")
                if first:
                    lines.append(f"{pad}- {{}}")
            elif isinstance(item, bool):
                lines.append(f"{pad}- {'true' if item else 'false'}")
            elif item is None:
                lines.append(f"{pad}- null")
            elif isinstance(item, int):
                lines.append(f"{pad}- {item}")
            else:
                lines.append(f"{pad}- {json.dumps(str(item), ensure_ascii=True)}")
        return lines
    return [f"{pad}{json.dumps(obj, ensure_ascii=True)}"]


def _coerce_v1_yaml_text(
    recipe_v1_or_manifest: dict[str, Any] | str | Path,
) -> tuple[str, dict[str, Any]]:
    """Return (recipe_yaml_text, extra_manifest_options)."""
    if isinstance(recipe_v1_or_manifest, Path):
        target = (
            recipe_v1_or_manifest / "recipe.yaml"
            if recipe_v1_or_manifest.is_dir()
            else recipe_v1_or_manifest
        )
        raw = read_regular_text_file(target, max_bytes=MAX_STDIN_BYTES, label=str(target))
        if target.suffix.lower() == ".json":
            loaded = json.loads(raw)
            if not isinstance(loaded, dict):
                raise ValueError("expected JSON object root for recipe_v1 manifest")
            return _coerce_v1_yaml_text(loaded)
        return raw, {}

    if isinstance(recipe_v1_or_manifest, str):
        stripped = recipe_v1_or_manifest.strip()
        if "\n" not in stripped and len(stripped) < 512 and os.path.exists(stripped):
            return _coerce_v1_yaml_text(Path(stripped))
        check_payload_size(recipe_v1_or_manifest, max_bytes=MAX_STDIN_BYTES, label="recipe_yaml")
        if stripped.startswith("{"):
            loaded = json.loads(stripped)
            if not isinstance(loaded, dict):
                raise ValueError("expected JSON object root for recipe_v1 manifest")
            return _coerce_v1_yaml_text(loaded)
        return recipe_v1_or_manifest, {}

    manifest = dict(recipe_v1_or_manifest)
    if "recipe_yaml" in manifest or "recipe_v1" in manifest:
        yaml_val = manifest.get("recipe_yaml", manifest.get("recipe_v1", ""))
        if isinstance(yaml_val, Path):
            yaml_text, _ = _coerce_v1_yaml_text(yaml_val)
        else:
            yaml_text = str(yaml_val)
        check_payload_size(yaml_text, max_bytes=MAX_STDIN_BYTES, label="recipe_yaml")
        return yaml_text, manifest

    yaml_text = "\n".join(_dict_to_yaml_lines(manifest))
    return yaml_text, {}


@invariant_contract(
    "schema_version == 1 and cfep25_closed and input_bytes <= 4194304",
    max_bytes=MAX_STDIN_BYTES,
)
@rule_contract(
    "WHITE iff CEP-13 schema, context, CFEP-25, 4-stratum SAT, and v0<->v1 parity all hold"
)
def prove_recipe_v1(
    recipe_v1_or_manifest: dict[str, Any] | str | Path,
    *,
    legacy_meta_yaml: str | Path | None = None,
    platforms: list[str] | tuple[str, ...] | None = None,
    context_overrides: dict[str, Any] | None = None,
    enforce_cfep25: bool = True,
    use_rust: bool = True,
) -> dict[str, Any]:
    """Prove CEP-13 recipe.yaml validity, CFEP-25, Galois SAT, and v0<->v1 parity."""
    recipe_yaml, extra = _coerce_v1_yaml_text(recipe_v1_or_manifest)

    eff_platforms_raw = platforms if platforms is not None else extra.get("platforms")
    eff_platforms = (
        [str(p) for p in eff_platforms_raw]
        if eff_platforms_raw
        else list(DEFAULT_PLATFORMS)
    )

    eff_ctx_raw = (
        context_overrides if context_overrides is not None else extra.get("context_overrides")
    )
    eff_ctx: dict[str, str] = {}
    if isinstance(eff_ctx_raw, dict):
        eff_ctx = {str(k): _scalar_to_str(v) for k, v in eff_ctx_raw.items()}

    eff_cfep25 = (
        bool(enforce_cfep25)
        if "enforce_cfep25" not in extra
        else bool(extra["enforce_cfep25"])
    )

    eff_legacy = legacy_meta_yaml if legacy_meta_yaml is not None else extra.get("legacy_meta_yaml")
    legacy_rendered: dict[str, Any] | None = None
    if eff_legacy is not None:
        legacy_rendered = {}
        for plat in eff_platforms:
            rendered = render_conda_recipe(eff_legacy, target_platform=plat)
            reqs = rendered.get("requirements", {})
            bld = rendered.get("build", {})
            legacy_rendered[plat] = {
                "skip": bool(bld.get("skip", False)),
                "build": [str(x) for x in reqs.get("build", [])],
                "host": [str(x) for x in reqs.get("host", [])],
                "run": [str(x) for x in reqs.get("run", [])],
                "run_constrained": [str(x) for x in reqs.get("run_constrained", [])],
            }

    ir: dict[str, Any] = {
        "cmd": "prove_recipe_v1",
        "recipe_yaml": recipe_yaml,
        "platforms": eff_platforms,
        "context_overrides": eff_ctx,
        "enforce_cfep25": eff_cfep25,
        "legacy_rendered": legacy_rendered,
    }
    return invoke_kernel(ir, _python_prove_recipe_v1, use_rust=use_rust)


register_python_fallback("prove_recipe_v1", _python_prove_recipe_v1)
