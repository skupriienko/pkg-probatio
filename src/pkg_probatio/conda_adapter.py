"""Zero-dependency Conda build config (CBC), selector, and meta.yaml recipe adapter."""

from __future__ import annotations

import functools
import importlib
import io
import itertools
import logging
import os
import shutil
import stat
import tempfile
from collections.abc import Sequence
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from typing import Any

from pkg_probatio.contracts import MAX_STDIN_BYTES, check_payload_size

MAX_YAML_DEPTH = 32
MAX_EXPR_DEPTH = 48
MAX_JINJA_LOOP_ITERS = 256
MAX_RENDERED_BYTES = MAX_STDIN_BYTES
MAX_VARIANT_COMBINATIONS = 1024

CONDA_SUBDIR_TO_TRIPLE: dict[str, str] = {
    "linux-64": "linux-x86_64",
    "linux-aarch64": "linux-aarch64",
    "linux-ppc64le": "linux-ppc64le",
    "linux-s390x": "linux-s390x",
    "linux-32": "linux-x86",
    "osx-64": "macos-x86_64",
    "osx-arm64": "macos-aarch64",
    "win-64": "windows-x86_64",
    "win-arm64": "windows-aarch64",
    "win-32": "windows-x86",
    "noarch": "noarch",
}

TRIPLE_TO_CONDA_SUBDIR: dict[str, str] = {
    "linux-x86_64": "linux-64",
    "linux-aarch64": "linux-aarch64",
    "linux-ppc64le": "linux-ppc64le",
    "linux-s390x": "linux-s390x",
    "linux-x86": "linux-32",
    "macos-x86_64": "osx-64",
    "macos-aarch64": "osx-arm64",
    "macos-arm64": "osx-arm64",
    "osx-x86_64": "osx-64",
    "darwin-x86_64": "osx-64",
    "darwin-arm64": "osx-arm64",
    "windows-x86_64": "win-64",
    "windows-aarch64": "win-arm64",
    "windows-arm64": "win-arm64",
    "windows-x86": "win-32",
    "win-x86_64": "win-64",
    "win-aarch64": "win-arm64",
    "noarch": "noarch",
}

_SUBDIR_TO_CDT_ARCH: dict[str, str] = {
    "linux-64": "x86_64",
    "linux-aarch64": "aarch64",
    "linux-ppc64le": "ppc64le",
    "linux-s390x": "s390x",
    "linux-32": "i686",
}

_DEFAULT_COMPILERS: dict[str, dict[str, str]] = {
    "linux": {
        "c": "gcc",
        "cxx": "gxx",
        "fortran": "gfortran",
        "rust": "rust",
        "rust_nightly": "rust-nightly",
        "go": "go-nocgo",
        "cgo": "go-cgo",
        "cuda": "cuda-nvcc",
    },
    "osx": {
        "c": "clang",
        "cxx": "clangxx",
        "fortran": "gfortran",
        "rust": "rust",
        "rust_nightly": "rust-nightly",
        "go": "go-nocgo",
        "cgo": "go-cgo",
    },
    "win": {
        "c": "vs2022",
        "cxx": "vs2022",
        "fortran": "flang",
        "m2w64_c": "m2w64-toolchain",
        "m2w64_cxx": "m2w64-toolchain",
        "m2w64_fortran": "m2w64-toolchain",
        "ucrt64_c": "ucrt64-gcc-toolchain",
        "ucrt64_cxx": "ucrt64-gcc-toolchain",
        "ucrt64_fortran": "ucrt64-gcc-toolchain",
        "rust": "rust",
        "rust_nightly": "rust-nightly",
        "go": "go-nocgo",
        "cgo": "go-cgo",
        "cuda": "cuda-nvcc",
    },
}

_DEFAULT_STDLIBS: dict[str, str] = {
    "linux": "sysroot",
    "osx": "macosx_deployment_target",
    "win": "vs",
}

_PLATFORM_SELECTOR_TOKENS: frozenset[str] = frozenset(
    {
        "linux",
        "osx",
        "macos",
        "darwin",
        "win",
        "windows",
        "unix",
        "freebsd",
        "x86",
        "x86_64",
        "amd64",
        "arm64",
        "aarch64",
        "ppc64le",
        "s390x",
        "linux64",
        "linux32",
        "osx64",
        "win64",
        "win32",
        "cross",
        "native",
        "build_platform",
        "target_platform",
    }
)

_CBC_META_KEYS: frozenset[str] = frozenset(
    {
        "zip_keys",
        "pin_run_as_build",
        "extend_keys",
        "ignore_version",
        "ignore_build_only_deps",
        "cran_mirror",
        "channel_targets",
        "VERBOSE_AT",
        "VERBOSE_CM",
    }
)

_DYNAMIC_UNRENDERABLE_FUNCS: frozenset[str] = frozenset(
    {
        "load_setup_py_data",
        "load_file_regex",
        "load_file_data",
        "load_str_data",
    }
)

_OP_TOKENS: tuple[str, ...] = (">=", "<=", "!=", "==", "~=", ">", "<")


def _assert_regular_file(path: Path, *, label: str) -> os.stat_result:
    """Fail closed on FIFOs, sockets, device nodes, or non-regular paths (CWE-400/CWE-61)."""
    st = os.stat(path)
    if not stat.S_ISREG(st.st_mode):
        raise ValueError(f"REJECTED_NON_REGULAR_FILE: {label}")
    return st


def read_regular_text_file(
    path: Path,
    *,
    max_bytes: int = MAX_STDIN_BYTES,
    label: str = "input",
) -> str:
    """Read a UTF-8 regular file with pre-open & post-open S_ISREG checks and byte cap."""
    st = _assert_regular_file(path, label=label)
    if st.st_size > max_bytes:
        raise ValueError(f"PAYLOAD_TOO_LARGE: {label} ({st.st_size} bytes > {max_bytes} bytes)")
    with path.open("rb") as fh:
        fst = os.fstat(fh.fileno())
        if not stat.S_ISREG(fst.st_mode):
            raise ValueError(f"REJECTED_NON_REGULAR_FILE: {label}")
        raw = fh.read(max_bytes + 1)
    check_payload_size(raw, max_bytes=max_bytes, label=label)
    return raw.decode("utf-8")


def _write_private_text_file(path: Path, text: str) -> None:
    """Create or overwrite a temp file with strict 0o600 permissions."""
    fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.chmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fd = -1
            fh.write(text)
    finally:
        if fd >= 0:
            os.close(fd)


class _UnresolvedMacroError(Exception):
    """Internal signal that a Jinja2 expression cannot be statically resolved."""


def conda_subdir_to_triple(subdir: str) -> str:
    """Convert a conda subdir (e.g. linux-64, osx-arm64) into a canonical target triple."""
    cleaned = subdir.strip().lower()
    if cleaned in CONDA_SUBDIR_TO_TRIPLE:
        return CONDA_SUBDIR_TO_TRIPLE[cleaned]
    if cleaned in TRIPLE_TO_CONDA_SUBDIR:
        return CONDA_SUBDIR_TO_TRIPLE.get(TRIPLE_TO_CONDA_SUBDIR[cleaned], cleaned)
    return cleaned or "linux-x86_64"


def triple_to_conda_subdir(triple: str) -> str:
    """Convert a canonical target triple (e.g. macos-aarch64) into a conda subdir (osx-arm64)."""
    cleaned = triple.strip().lower()
    if cleaned in CONDA_SUBDIR_TO_TRIPLE:
        return cleaned
    if cleaned in TRIPLE_TO_CONDA_SUBDIR:
        return TRIPLE_TO_CONDA_SUBDIR[cleaned]
    return cleaned or "linux-64"


def is_platform_specific_selector(selector: str) -> bool:
    """Return True if selector references OS, architecture, or cross/native platform predicates."""
    s = selector.strip()
    if not s or s in ("*", "all"):
        return False
    tokens: list[str] = []
    cur: list[str] = []
    for ch in s:
        if ch.isalnum() or ch in ("_", "-"):
            cur.append(ch.lower())
        else:
            if cur:
                tokens.append("".join(cur))
                cur = []
    if cur:
        tokens.append("".join(cur))
    for tok in tokens:
        if tok in _PLATFORM_SELECTOR_TOKENS:
            return True
        if tok.startswith(("linux-", "osx-", "macos-", "win-", "windows-")):
            return True
    return False


def _extract_major_minor_int(raw_ver: Any, default: int) -> int:
    """Extract conda integer version like '3.12' -> 312, '3.14.* *_cp314t' -> 314, '2.3' -> 23."""
    if isinstance(raw_ver, int) and not isinstance(raw_ver, bool):
        return raw_ver
    text = str(raw_ver or "").strip().split()[0] if str(raw_ver or "").strip() else ""
    if not text:
        return default
    parts: list[str] = []
    for seg in text.split("."):
        digits = "".join(ch for ch in seg if ch.isdigit())
        if digits:
            parts.append(digits)
        if len(parts) == 2:
            break
    if len(parts) >= 2:
        return int(f"{parts[0]}{parts[1]}")
    if len(parts) == 1:
        return int(parts[0])
    return default


def _os_family(subdir: str) -> str:
    if subdir.startswith("osx"):
        return "osx"
    if subdir.startswith("win"):
        return "win"
    return "linux"


def normalize_variant_override(variant: dict[str, Any] | None) -> dict[str, Any] | None:
    """Normalize single-element list variant overrides to scalars and reject multi-value/dict."""
    if variant is None:
        return None
    if not isinstance(variant, dict):
        raise ValueError("INVALID_VARIANT_OVERRIDE: variant must be a mapping")
    out: dict[str, Any] = {}
    for raw_k, val in variant.items():
        key = str(raw_k)
        if isinstance(val, dict):
            raise ValueError(
                f"INVALID_VARIANT_OVERRIDE: variant override for {key!r} must be a scalar "
                "or 1-element list, got dict"
            )
        if isinstance(val, list | tuple):
            if len(val) != 1:
                raise ValueError(
                    f"INVALID_VARIANT_OVERRIDE: variant override for {key!r} must contain "
                    f"exactly 1 value for single-variant render, got {len(val)}"
                )
            val = val[0]
            if isinstance(val, list | tuple | dict):
                raise ValueError(
                    f"INVALID_VARIANT_OVERRIDE: variant override for {key!r} must contain "
                    f"a scalar value, got {type(val).__name__}"
                )
        out[key] = val
    return out


def build_selector_context(
    target_platform: str = "linux-64",
    build_platform: str | None = None,
    variant: dict[str, Any] | None = None,
    env_flags: dict[str, bool] | None = None,
) -> dict[str, Any]:
    """Build deterministic Conda selector evaluation namespace for platform + variant."""
    t_sub = triple_to_conda_subdir(target_platform)
    b_sub = triple_to_conda_subdir(build_platform) if build_platform else t_sub

    is_linux = t_sub.startswith("linux")
    is_osx = t_sub.startswith("osx")
    is_win = t_sub.startswith("win")
    is_unix = is_linux or is_osx
    is_x86_64 = t_sub in ("linux-64", "osx-64", "win-64")
    is_x86_32 = t_sub in ("linux-32", "win-32")
    is_x86 = is_x86_64 or is_x86_32
    is_aarch64 = t_sub == "linux-aarch64"
    is_arm64 = t_sub in ("osx-arm64", "win-arm64")
    is_ppc64le = t_sub == "linux-ppc64le"
    is_s390x = t_sub == "linux-s390x"

    var_map = normalize_variant_override(variant) or {}
    py_val = _extract_major_minor_int(var_map.get("python"), 312)
    np_val = _extract_major_minor_int(var_map.get("numpy"), 23)

    ctx: dict[str, Any] = {
        "linux": is_linux,
        "osx": is_osx,
        "macos": is_osx,
        "win": is_win,
        "unix": is_unix,
        "x86": is_x86,
        "x86_64": is_x86_64,
        "aarch64": is_aarch64,
        "arm64": is_arm64,
        "ppc64le": is_ppc64le,
        "s390x": is_s390x,
        "linux64": is_linux and is_x86_64,
        "linux32": is_linux and is_x86_32,
        "osx64": is_osx and is_x86_64,
        "win64": is_win and is_x86_64,
        "win32": is_win and is_x86_32,
        "target_platform": t_sub,
        "build_platform": b_sub,
        "py": py_val,
        "py3k": py_val >= 30,
        "py2k": py_val < 30,
        "np": np_val,
        "vc": 14 if is_win else 0,
        "is_freethreading": bool(var_map.get("is_freethreading", False)),
        "is_python_min": bool(var_map.get("is_python_min", False)),
    }
    for minor in (8, 9, 10, 11, 12, 13, 14, 15):
        ctx[f"py3{minor}"] = py_val == int(f"3{minor}")
    for k, v in var_map.items():
        ctx[k] = v
        norm_k = k.replace("-", "_")
        if norm_k not in ctx:
            ctx[norm_k] = v
    for k, v in dict(env_flags or {}).items():
        ctx[k] = bool(v)
    return ctx


# ---------------------------------------------------------------------------
# Safe zero-eval recursive-descent expression parser (selectors + Jinja2)
# ---------------------------------------------------------------------------

_Token = tuple[str, Any]

_TWO_CHAR_OPS = {"==", "!=", "<=", ">=", "&&", "||"}
_ONE_CHAR_OPS = set("()[]{},.:|~+-<>!=")
_KEYWORDS = {"and", "or", "not", "in", "is", "if", "else", "True", "False", "None", "true", "false"}


@functools.lru_cache(maxsize=1024)
def _tokenize_expr(expr: str) -> tuple[_Token, ...]:
    tokens: list[_Token] = []
    i = 0
    n = len(expr)
    while i < n:
        ch = expr[i]
        if ch.isspace():
            i += 1
            continue
        if ch in ("'", '"'):
            quote = ch
            i += 1
            buf: list[str] = []
            while i < n and expr[i] != quote:
                if expr[i] == "\\" and i + 1 < n:
                    nxt = expr[i + 1]
                    esc_map = {"n": "\n", "t": "\t", "r": "\r", "\\": "\\", "'": "'", '"': '"'}
                    buf.append(esc_map.get(nxt, nxt))
                    i += 2
                else:
                    buf.append(expr[i])
                    i += 1
            if i >= n:
                raise ValueError(f"unterminated string literal in expression: {expr!r}")
            i += 1
            tokens.append(("STR", "".join(buf)))
            continue
        if ch.isdigit():
            start = i
            while i < n and expr[i].isdigit():
                i += 1
            if i + 1 < n and expr[i] == "." and expr[i + 1].isdigit():
                i += 1
                while i < n and expr[i].isdigit():
                    i += 1
                tokens.append(("FLOAT", float(expr[start:i])))
            else:
                tokens.append(("INT", int(expr[start:i])))
            continue
        if ch.isalpha() or ch == "_":
            start = i
            while i < n and (expr[i].isalnum() or expr[i] == "_"):
                i += 1
            word = expr[start:i]
            if word in _KEYWORDS:
                tokens.append(("KW", word))
            else:
                tokens.append(("IDENT", word))
            continue
        if i + 1 < n and expr[i : i + 2] in _TWO_CHAR_OPS:
            op2 = expr[i : i + 2]
            if op2 == "&&":
                tokens.append(("KW", "and"))
            elif op2 == "||":
                tokens.append(("KW", "or"))
            else:
                tokens.append(("OP", op2))
            i += 2
            continue
        if ch in _ONE_CHAR_OPS:
            if ch == "!":
                tokens.append(("KW", "not"))
            else:
                tokens.append(("OP", ch))
            i += 1
            continue
        raise ValueError(f"unexpected character {ch!r} in expression: {expr!r}")
    tokens.append(("EOF", None))
    return tuple(tokens)


class _SafeExprEvaluator:
    """Zero-eval recursive-descent evaluator for Conda selectors and Jinja2 expressions."""

    def __init__(
        self,
        tokens: Sequence[_Token],
        ctx: dict[str, Any],
        *,
        strict_undefined: bool = False,
        functions: dict[str, Any] | None = None,
        env_flags: dict[str, bool] | None = None,
    ) -> None:
        self._tokens = tokens
        self._pos = 0
        self._depth = 0
        self._ctx = ctx
        self._strict = strict_undefined
        self._funcs = functions or {}
        self._env_flags = env_flags or {}

    def _enter_depth(self) -> None:
        self._depth += 1
        if self._depth > MAX_EXPR_DEPTH:
            raise ValueError(f"EXPR_DEPTH_EXCEEDED: expression nesting > {MAX_EXPR_DEPTH}")

    def _leave_depth(self) -> None:
        self._depth -= 1

    def _peek(self, offset: int = 0) -> _Token:
        idx = self._pos + offset
        if idx < len(self._tokens):
            return self._tokens[idx]
        return ("EOF", None)

    def _advance(self) -> _Token:
        tok = self._peek()
        self._pos += 1
        return tok

    def _expect(self, kind: str, val: Any = None) -> _Token:
        tok = self._advance()
        if tok[0] != kind or (val is not None and tok[1] != val):
            raise ValueError(f"expected ({kind}, {val!r}), got {tok!r}")
        return tok

    def parse(self) -> Any:
        val = self._parse_ternary()
        if self._peek()[0] != "EOF":
            raise ValueError(f"unexpected trailing token {self._peek()!r}")
        return val

    def _parse_ternary(self) -> Any:
        self._enter_depth()
        try:
            val = self._parse_or()
            if self._peek() == ("KW", "if"):
                self._advance()
                cond = self._parse_or()
                self._expect("KW", "else")
                alt = self._parse_ternary()
                return val if bool(cond) else alt
            return val
        finally:
            self._leave_depth()

    def _parse_or(self) -> Any:
        left = self._parse_and()
        while self._peek() == ("KW", "or"):
            self._advance()
            right = self._parse_and()
            left = bool(left) or bool(right)
        return left

    def _parse_and(self) -> Any:
        left = self._parse_not()
        while self._peek() == ("KW", "and"):
            self._advance()
            right = self._parse_not()
            left = bool(left) and bool(right)
        return left

    def _parse_not(self) -> Any:
        if self._peek() == ("KW", "not"):
            self._enter_depth()
            try:
                self._advance()
                return not bool(self._parse_not())
            finally:
                self._leave_depth()
        return self._parse_comparison()

    def _parse_comparison(self) -> Any:
        left = self._parse_filter()
        res: Any = left
        is_cmp = False
        cur = left
        while True:
            tok = self._peek()
            op: str | None = None
            if tok[0] == "OP" and tok[1] in ("==", "!=", "<=", ">=", "<", ">"):
                op = str(self._advance()[1])
            elif tok == ("KW", "in"):
                self._advance()
                op = "in"
            elif tok == ("KW", "not") and self._peek(1) == ("KW", "in"):
                self._advance()
                self._advance()
                op = "not in"
            elif tok == ("KW", "is"):
                self._advance()
                if self._peek() == ("KW", "not"):
                    self._advance()
                    op = "is not"
                else:
                    op = "is"
            if op is None:
                break
            rhs = self._parse_filter()
            cmp_ok = _apply_cmp(op, cur, rhs)
            res = cmp_ok if not is_cmp else (bool(res) and cmp_ok)
            is_cmp = True
            cur = rhs
        return res

    def _parse_filter(self) -> Any:
        val = self._parse_add()
        while self._peek() == ("OP", "|"):
            self._advance()
            fname = str(self._expect("IDENT")[1])
            args: list[Any] = []
            if self._peek() == ("OP", "("):
                args, _ = self._parse_call_args()
            val = _apply_jinja_filter(fname, val, args)
        return val

    def _parse_add(self) -> Any:
        left = self._parse_unary()
        while self._peek()[0] == "OP" and self._peek()[1] in ("+", "-", "~"):
            op = str(self._advance()[1])
            right = self._parse_unary()
            if op == "~":
                combined = _check_rendered_str_cap(f"{left}{right}")
                left = combined
            elif op == "+":
                if isinstance(left, list) and isinstance(right, list):
                    if len(left) + len(right) > MAX_JINJA_LOOP_ITERS * 16:
                        raise ValueError("RENDERED_RECIPE_TOO_LARGE: list concatenation limit")
                    left = [*left, *right]
                elif isinstance(left, int | float) and isinstance(right, int | float):
                    left = left + right
                else:
                    combined = f"{left}{right}"
                    if len(combined.encode("utf-8")) > MAX_RENDERED_BYTES:
                        raise ValueError(
                            "RENDERED_RECIPE_TOO_LARGE: expression expansion limit exceeded"
                        )
                    left = combined
            elif isinstance(left, int | float) and isinstance(right, int | float):
                left = left - right
            else:
                raise ValueError(f"unsupported '-' operands: {left!r} - {right!r}")
        return left

    def _parse_unary(self) -> Any:
        if self._peek() == ("OP", "-"):
            self._enter_depth()
            try:
                self._advance()
                v = self._parse_unary()
                if isinstance(v, int | float):
                    return -v
                raise ValueError(f"cannot negate {v!r}")
            finally:
                self._leave_depth()
        return self._parse_postfix()

    def _parse_postfix(self) -> Any:
        val = self._parse_atom()
        while True:
            tok = self._peek()
            if tok == ("OP", "."):
                self._advance()
                attr = str(self._expect("IDENT")[1])
                if self._peek() == ("OP", "("):
                    args, kwargs = self._parse_call_args()
                    val = self._call_method(val, attr, args, kwargs)
                elif isinstance(val, dict):
                    if attr in val:
                        val = val[attr]
                    elif self._strict:
                        raise _UnresolvedMacroError(f"missing attr {attr}")
                    else:
                        val = ""
                else:
                    raise _UnresolvedMacroError(f"unsupported attribute access .{attr}")
            elif tok == ("OP", "["):
                val = self._parse_subscript(val)
            elif tok == ("OP", "("):
                args, kwargs = self._parse_call_args()
                if callable(val):
                    val = val(*args, **kwargs)
                else:
                    raise _UnresolvedMacroError(f"non-callable expression {val!r}")
            else:
                break
        return val

    def _parse_subscript(self, obj: Any) -> Any:
        self._expect("OP", "[")
        start: Any = None
        stop: Any = None
        is_slice = False
        if self._peek() != ("OP", ":"):
            start = self._parse_ternary()
        if self._peek() == ("OP", ":"):
            is_slice = True
            self._advance()
            if self._peek() != ("OP", "]"):
                stop = self._parse_ternary()
        self._expect("OP", "]")
        if is_slice:
            return obj[start:stop]
        if isinstance(obj, dict):
            return obj.get(start, "")
        return obj[start]

    def _parse_call_args(self) -> tuple[list[Any], dict[str, Any]]:
        self._expect("OP", "(")
        args: list[Any] = []
        kwargs: dict[str, Any] = {}
        while self._peek() != ("OP", ")"):
            if (
                self._peek()[0] == "IDENT"
                and self._peek(1) == ("OP", "=")
                and self._peek(2) != ("OP", "=")
            ):
                kname = str(self._advance()[1])
                self._advance()  # '='
                kwargs[kname] = self._parse_ternary()
            else:
                args.append(self._parse_ternary())
            if self._peek() == ("OP", ","):
                self._advance()
            else:
                break
        self._expect("OP", ")")
        return args, kwargs

    def _call_method(
        self,
        obj: Any,
        method: str,
        args: list[Any],
        kwargs: dict[str, Any],
    ) -> Any:
        if obj == "__ENVIRON__" and method == "get":
            if not args:
                raise _UnresolvedMacroError("environ.get()")
            key = str(args[0])
            if key in self._env_flags:
                return str(self._env_flags[key])
            if key in self._ctx:
                return self._ctx[key]
            raise _UnresolvedMacroError(f"unset environ.get({key!r})")
        if isinstance(obj, str):
            return _call_str_method(obj, method, args)
        if isinstance(obj, dict) and method == "get":
            if not args:
                return kwargs.get("default")
            default = args[1] if len(args) > 1 else kwargs.get("default")
            return obj.get(args[0], default)
        raise _UnresolvedMacroError(f"unsupported method .{method}()")

    def _parse_atom(self) -> Any:
        tok = self._peek()
        if tok[0] in ("STR", "INT", "FLOAT"):
            self._advance()
            return tok[1]
        if tok == ("KW", "True") or tok == ("KW", "true"):
            self._advance()
            return True
        if tok == ("KW", "False") or tok == ("KW", "false"):
            self._advance()
            return False
        if tok == ("KW", "None"):
            self._advance()
            return None
        if tok == ("OP", "("):
            self._advance()
            val = self._parse_ternary()
            self._expect("OP", ")")
            return val
        if tok == ("OP", "["):
            self._advance()
            items: list[Any] = []
            while self._peek() != ("OP", "]"):
                items.append(self._parse_ternary())
                if self._peek() == ("OP", ","):
                    self._advance()
                else:
                    break
            self._expect("OP", "]")
            return items
        if tok[0] == "IDENT":
            name = str(self._advance()[1])
            if name in _DYNAMIC_UNRENDERABLE_FUNCS:
                raise _UnresolvedMacroError(f"dynamic macro {name}")
            if name == "environ":
                return "__ENVIRON__"
            if (
                name == "os"
                and self._peek() == ("OP", ".")
                and self._peek(1) == ("IDENT", "environ")
            ):
                self._advance()
                self._advance()
                return "__ENVIRON__"
            if name in self._funcs:
                return self._funcs[name]
            if name in self._ctx:
                return self._ctx[name]
            norm = name.replace("-", "_")
            if norm in self._ctx:
                return self._ctx[norm]
            if self._strict:
                raise _UnresolvedMacroError(f"undefined variable {name}")
            return ""
        raise ValueError(f"unexpected token in expression: {tok!r}")


def _apply_cmp(op: str, left: Any, right: Any) -> bool:
    if op == "==":
        return bool(left == right)
    if op == "!=":
        return bool(left != right)
    if op == "is":
        return left is right
    if op == "is not":
        return left is not right
    if op == "in":
        return bool(left in right) if isinstance(right, str | list | tuple | set | dict) else False
    if op == "not in":
        return (
            bool(left not in right)
            if isinstance(right, str | list | tuple | set | dict)
            else True
        )
    try:
        if isinstance(left, str) and left == "" and isinstance(right, int | float):
            left = 0
        if isinstance(right, str) and right == "" and isinstance(left, int | float):
            right = 0
        if op == "<":
            return bool(left < right)
        if op == "<=":
            return bool(left <= right)
        if op == ">":
            return bool(left > right)
        if op == ">=":
            return bool(left >= right)
    except TypeError:
        return False
    return False


def _check_rendered_str_cap(text: str) -> str:
    if len(text.encode("utf-8")) > MAX_RENDERED_BYTES:
        raise ValueError(f"RENDERED_RECIPE_TOO_LARGE: value > {MAX_RENDERED_BYTES} bytes")
    return text


def _call_str_method(text: str, method: str, args: list[Any]) -> Any:
    if method == "replace" and len(args) >= 2:
        if len(args) >= 3:
            return _check_rendered_str_cap(text.replace(str(args[0]), str(args[1]), int(args[2])))
        return _check_rendered_str_cap(text.replace(str(args[0]), str(args[1])))
    if method == "split":
        if not args:
            return text.split()
        if len(args) == 1:
            return text.split(str(args[0]))
        return text.split(str(args[0]), int(args[1]))
    if method == "rsplit":
        if not args:
            return text.rsplit()
        if len(args) == 1:
            return text.rsplit(str(args[0]))
        return text.rsplit(str(args[0]), int(args[1]))
    if method == "lower":
        return text.lower()
    if method == "upper":
        return text.upper()
    if method == "strip":
        return text.strip(str(args[0])) if args else text.strip()
    if method == "lstrip":
        return text.lstrip(str(args[0])) if args else text.lstrip()
    if method == "rstrip":
        return text.rstrip(str(args[0])) if args else text.rstrip()
    if method == "startswith" and args:
        return text.startswith(str(args[0]))
    if method == "endswith" and args:
        return text.endswith(str(args[0]))
    if method == "join" and args and isinstance(args[0], list | tuple):
        return _check_rendered_str_cap(text.join(str(x) for x in args[0]))
    raise _UnresolvedMacroError(f"unsupported str method .{method}()")


def _apply_jinja_filter(name: str, val: Any, args: list[Any]) -> Any:
    if name == "lower":
        return str(val).lower()
    if name == "upper":
        return str(val).upper()
    if name == "string":
        return str(val)
    if name == "int":
        return int(val)
    if name == "trim" or name == "strip":
        return str(val).strip()
    if name == "length":
        return len(val)
    if name == "replace" and len(args) >= 2:
        return _check_rendered_str_cap(str(val).replace(str(args[0]), str(args[1])))
    if name == "join":
        sep = str(args[0]) if args else ""
        if isinstance(val, list | tuple):
            return _check_rendered_str_cap(sep.join(str(x) for x in val))
        return str(val)
    if name == "default":
        fallback = args[0] if args else ""
        return fallback if (val is None or val == "") else val
    if name == "first" and isinstance(val, list | tuple | str) and val:
        return val[0]
    if name == "last" and isinstance(val, list | tuple | str) and val:
        return val[-1]
    raise _UnresolvedMacroError(f"unsupported Jinja2 filter |{name}")


def eval_conda_selector(expr: str, ctx: dict[str, Any]) -> bool:
    """Safely evaluate a Conda `# [selector]` boolean expression with ZERO eval/exec."""
    cleaned = expr.strip()
    if not cleaned or cleaned in ("*", "all"):
        return True
    tokens = _tokenize_expr(cleaned)
    ev = _SafeExprEvaluator(tokens, ctx, strict_undefined=False)
    return bool(ev.parse())


# ---------------------------------------------------------------------------
# Indentation-aware zero-dep Conda YAML subset parser
# ---------------------------------------------------------------------------


def _split_yaml_comment_and_selector(line: str) -> tuple[str, str | None]:
    """Split line into (code_before_comment, optional_selector) respecting quotes."""
    if "#" not in line:
        return line.rstrip(), None
    in_sq = False
    in_dq = False
    i = 0
    n = len(line)
    while i < n:
        ch = line[i]
        if ch == "\\" and in_dq and i + 1 < n:
            i += 2
            continue
        if ch == "'" and not in_dq:
            in_sq = not in_sq
        elif ch == '"' and not in_sq:
            in_dq = not in_dq
        elif ch == "#" and not in_sq and not in_dq and (i == 0 or line[i - 1] in (" ", "\t")):
            before = line[:i]
            if not before.strip():
                return "", None
            comment = line[i + 1 :].lstrip()
            if comment.startswith("["):
                close = _find_matching_bracket(comment)
                if close > 0:
                    tail = comment[close + 1 :].strip()
                    if not tail or tail.startswith("#"):
                        return before.rstrip(), comment[1:close].strip()
            return before.rstrip(), None
        i += 1
    return line.rstrip(), None


def _find_matching_bracket(text: str) -> int:
    depth = 0
    in_sq = False
    in_dq = False
    i = 0
    while i < len(text):
        ch = text[i]
        if ch == "\\" and in_dq:
            i += 2
            continue
        if ch == "'" and not in_dq:
            in_sq = not in_sq
        elif ch == '"' and not in_sq:
            in_dq = not in_dq
        elif not in_sq and not in_dq:
            if ch == "[":
                depth += 1
            elif ch == "]":
                depth -= 1
                if depth == 0:
                    return i
        i += 1
    return -1


def _strip_leading_indent(line: str) -> tuple[int, str]:
    expanded = line.replace("\t", "  ")
    stripped = expanded.lstrip(" ")
    return len(expanded) - len(stripped), stripped


def _is_block_header_code(code: str) -> bool:
    s = code.strip()
    return s == "-" or s.endswith((":", ": |", ": |-", ": |+", ": >", ": >-", ": >+"))


def _filter_conda_lines(
    raw_text: str,
    selector_ctx: dict[str, Any] | None,
    *,
    preserve_platform_selectors: bool = False,
) -> list[str]:
    """Filter `# [selector]` lines while tracking YAML block headers and block scalars."""
    out: list[str] = []
    skip_until_indent: int | None = None
    in_block_scalar_indent: int | None = None
    in_requirements = False
    req_indent = -1
    req_sub = ""
    req_sub_indent = -1

    for raw_line in raw_text.splitlines():
        indent, stripped = _strip_leading_indent(raw_line)
        if in_block_scalar_indent is not None:
            if stripped == "" or indent > in_block_scalar_indent:
                out.append(raw_line)
                continue
            in_block_scalar_indent = None

        if skip_until_indent is not None:
            if stripped == "" or stripped.startswith("#") or indent > skip_until_indent:
                continue
            skip_until_indent = None

        if not stripped or stripped.startswith("#"):
            continue

        code, sel = _split_yaml_comment_and_selector(raw_line)
        if not code.strip():
            continue

        code_indent, code_stripped = _strip_leading_indent(code)
        # Track requirements section for optional noarch platform-selector preservation.
        if code_stripped == "requirements:":
            in_requirements = True
            req_indent = code_indent
            req_sub = ""
            req_sub_indent = -1
        elif in_requirements and code_indent <= req_indent and not code_stripped.startswith("-"):
            in_requirements = False
            req_sub = ""
            req_sub_indent = -1
        elif in_requirements:
            if code_stripped in ("build:", "host:", "run:", "run_constrained:", "constrains:"):
                req_sub = code_stripped[:-1]
                req_sub_indent = code_indent
            elif req_sub and code_indent <= req_sub_indent and not code_stripped.startswith("-"):
                req_sub = ""

        if sel is not None and selector_ctx is not None:
            keep_for_noarch = (
                preserve_platform_selectors
                and in_requirements
                and req_sub in ("host", "run", "run_constrained", "constrains")
                and code_stripped.startswith("- ")
                and is_platform_specific_selector(sel)
            )
            if keep_for_noarch:
                item_body = _unquote_scalar_if_quoted(code_stripped[2:].strip())
                esc_item = f"{item_body} # [{sel}]".replace("\\", "\\\\").replace('"', '\\"')
                out.append(f'{" " * code_indent}- "{esc_item}"')
                continue
            if not eval_conda_selector(sel, selector_ctx):
                if _is_block_header_code(code):
                    skip_until_indent = code_indent
                continue

        # Detect YAML block scalar intro (`key: |`, `key: >`, etc.)
        k_split = _split_mapping_kv(code_stripped)
        if k_split is not None and k_split[1].strip() in ("|", "|-", "|+", ">", ">-", ">+"):
            in_block_scalar_indent = code_indent

        out.append(code)
    return out


def _unquote_scalar_if_quoted(text: str) -> str:
    if len(text) >= 2 and text[0] == text[-1] and text[0] in ("'", '"'):
        return text[1:-1]
    return text


def _split_mapping_kv(stripped: str) -> tuple[str, str] | None:
    """Split 'key: value' respecting quotes; return None if not a YAML mapping entry."""
    if ":" not in stripped or stripped.startswith("- "):
        return None
    in_sq = False
    in_dq = False
    i = 0
    n = len(stripped)
    while i < n:
        ch = stripped[i]
        if ch == "\\" and in_dq and i + 1 < n:
            i += 2
            continue
        if ch == "'" and not in_dq:
            in_sq = not in_sq
        elif ch == '"' and not in_sq:
            in_dq = not in_dq
        elif (
            ch == ":"
            and not in_sq
            and not in_dq
            and (i + 1 == n or stripped[i + 1] in (" ", "\t"))
        ):
            key = _unquote_scalar_if_quoted(stripped[:i].strip())
            val = stripped[i + 1 :].strip()
            if key:
                return key, val
            return None
        i += 1
    return None


def _parse_yaml_scalar(raw: str, *, depth: int = 0) -> Any:
    if depth > MAX_YAML_DEPTH:
        raise ValueError(f"YAML_DEPTH_EXCEEDED: nesting > {MAX_YAML_DEPTH}")
    text = raw.strip()
    if not text:
        return None
    if len(text) >= 2 and text[0] == "'" and text[-1] == "'":
        return text[1:-1].replace("''", "'")
    if len(text) >= 2 and text[0] == '"' and text[-1] == '"':
        inner = text[1:-1]
        out: list[str] = []
        i = 0
        while i < len(inner):
            if inner[i] == "\\" and i + 1 < len(inner):
                nxt = inner[i + 1]
                esc_map = {"n": "\n", "t": "\t", "r": "\r", "\\": "\\", '"': '"'}
                out.append(esc_map.get(nxt, nxt))
                i += 2
            else:
                out.append(inner[i])
                i += 1
        return "".join(out)
    if text.startswith("{{") or text.startswith("${{"):
        return text
    if text.startswith("[") and text.endswith("]"):
        return _parse_flow_list(text[1:-1], depth=depth + 1)
    if text.startswith("{") and text.endswith("}"):
        return _parse_flow_dict(text[1:-1], depth=depth + 1)
    low = text.lower()
    if low == "true":
        return True
    if low == "false":
        return False
    if low in ("null", "none", "~"):
        return None
    if _is_int_literal(text):
        return int(text)
    return text


def _is_int_literal(text: str) -> bool:
    if not text:
        return False
    body = text[1:] if text[0] in ("-", "+") else text
    return bool(body) and body.isdigit() and (len(body) == 1 or not body.startswith("0"))


def _split_flow_items(inner: str) -> list[str]:
    items: list[str] = []
    cur: list[str] = []
    depth = 0
    in_sq = False
    in_dq = False
    i = 0
    while i < len(inner):
        ch = inner[i]
        if ch == "\\" and in_dq and i + 1 < len(inner):
            cur.append(inner[i : i + 2])
            i += 2
            continue
        if ch == "'" and not in_dq:
            in_sq = not in_sq
        elif ch == '"' and not in_sq:
            in_dq = not in_dq
        elif not in_sq and not in_dq:
            if ch in ("[", "{"):
                depth += 1
            elif ch in ("]", "}"):
                depth -= 1
            elif ch == "," and depth == 0:
                piece = "".join(cur).strip()
                if piece:
                    items.append(piece)
                cur = []
                i += 1
                continue
        cur.append(ch)
        i += 1
    piece = "".join(cur).strip()
    if piece:
        items.append(piece)
    return items


def _parse_flow_list(inner: str, *, depth: int = 1) -> list[Any]:
    if depth > MAX_YAML_DEPTH:
        raise ValueError(f"YAML_DEPTH_EXCEEDED: nesting > {MAX_YAML_DEPTH}")
    return [_parse_yaml_scalar(p, depth=depth) for p in _split_flow_items(inner)]


def _parse_flow_dict(inner: str, *, depth: int = 1) -> dict[str, Any]:
    if depth > MAX_YAML_DEPTH:
        raise ValueError(f"YAML_DEPTH_EXCEEDED: nesting > {MAX_YAML_DEPTH}")
    out: dict[str, Any] = {}
    for piece in _split_flow_items(inner):
        kv = _split_mapping_kv(piece)
        if kv is not None:
            out[kv[0]] = _parse_yaml_scalar(kv[1], depth=depth)
    return out


class _CondaYamlParser:
    """Indentation-aware zero-dep parser for Conda YAML subset with nesting cap."""

    def __init__(self, lines: list[str]) -> None:
        self._lines: list[tuple[int, str]] = []
        for ln in lines:
            indent, stripped = _strip_leading_indent(ln)
            if stripped and not stripped.startswith("#"):
                self._lines.append((indent, stripped))
        self._pos = 0

    def parse(self) -> Any:
        if not self._lines:
            return {}
        return self._parse_block(self._lines[0][0], depth=1)

    def _peek(self) -> tuple[int, str] | None:
        if self._pos < len(self._lines):
            return self._lines[self._pos]
        return None

    def _parse_block(self, min_indent: int, *, depth: int) -> Any:
        if depth > MAX_YAML_DEPTH:
            raise ValueError(f"YAML_DEPTH_EXCEEDED: nesting > {MAX_YAML_DEPTH}")
        nxt = self._peek()
        if nxt is None or nxt[0] < min_indent:
            return None
        if nxt[1] == "-" or nxt[1].startswith("- "):
            return self._parse_sequence(nxt[0], depth=depth)
        return self._parse_mapping(nxt[0], depth=depth)

    def _parse_sequence(self, seq_indent: int, *, depth: int) -> list[Any]:
        if depth > MAX_YAML_DEPTH:
            raise ValueError(f"YAML_DEPTH_EXCEEDED: nesting > {MAX_YAML_DEPTH}")
        items: list[Any] = []
        while True:
            nxt = self._peek()
            if nxt is None or nxt[0] != seq_indent:
                break
            indent, text = nxt
            if text == "-":
                self._pos += 1
                child = self._peek()
                if child is not None and child[0] > indent:
                    items.append(self._parse_block(child[0], depth=depth + 1))
                else:
                    items.append(None)
                continue
            if not text.startswith("- "):
                break
            self._pos += 1
            after_dash = text[2:].lstrip()
            item_col = indent + (len(text) - len(after_dash))
            if after_dash == "-" or after_dash.startswith("- "):
                # Compact nested sequence: `- - python`
                nested = self._parse_inline_nested_seq(after_dash, item_col, depth=depth + 1)
                items.append(nested)
                continue
            kv = _split_mapping_kv(after_dash)
            if kv is not None:
                entry = self._parse_seq_mapping_item(kv, item_col, depth=depth + 1)
                items.append(entry)
                continue
            items.append(_parse_yaml_scalar(after_dash, depth=depth))
        return items

    def _parse_inline_nested_seq(self, first_text: str, col: int, *, depth: int) -> list[Any]:
        if depth > MAX_YAML_DEPTH:
            raise ValueError(f"YAML_DEPTH_EXCEEDED: nesting > {MAX_YAML_DEPTH}")
        sub: list[Any] = []
        if first_text == "-":
            child = self._peek()
            if child is not None and child[0] > col:
                sub.append(self._parse_block(child[0], depth=depth + 1))
            else:
                sub.append(None)
        else:
            sub.append(_parse_yaml_scalar(first_text[2:].strip(), depth=depth))
        while True:
            nxt = self._peek()
            if nxt is None or nxt[0] != col:
                break
            if nxt[1] == "-" or nxt[1].startswith("- "):
                sub.extend(self._parse_sequence(col, depth=depth))
                break
            break
        return sub

    def _parse_seq_mapping_item(
        self, first_kv: tuple[str, str], map_indent: int, *, depth: int
    ) -> dict[str, Any]:
        if depth > MAX_YAML_DEPTH:
            raise ValueError(f"YAML_DEPTH_EXCEEDED: nesting > {MAX_YAML_DEPTH}")
        key, val_str = first_kv
        mapping: dict[str, Any] = {}
        mapping[key] = self._resolve_mapping_value(val_str, map_indent, depth=depth)
        while True:
            nxt = self._peek()
            if nxt is None or nxt[0] < map_indent:
                break
            if nxt[0] > map_indent:
                # Skip stray deeper lines that cannot belong to this mapping level.
                self._pos += 1
                continue
            kv = _split_mapping_kv(nxt[1])
            if kv is None:
                break
            self._pos += 1
            mapping[kv[0]] = self._resolve_mapping_value(kv[1], map_indent, depth=depth)
        return mapping

    def _parse_mapping(self, map_indent: int, *, depth: int) -> dict[str, Any]:
        if depth > MAX_YAML_DEPTH:
            raise ValueError(f"YAML_DEPTH_EXCEEDED: nesting > {MAX_YAML_DEPTH}")
        mapping: dict[str, Any] = {}
        while True:
            nxt = self._peek()
            if nxt is None or nxt[0] < map_indent:
                break
            if nxt[0] > map_indent:
                self._pos += 1
                continue
            kv = _split_mapping_kv(nxt[1])
            if kv is None:
                break
            self._pos += 1
            mapping[kv[0]] = self._resolve_mapping_value(kv[1], map_indent, depth=depth)
        return mapping

    def _resolve_mapping_value(self, val_str: str, key_indent: int, *, depth: int) -> Any:
        if val_str in ("|", "|-", "|+", ">", ">-", ">+"):
            return self._consume_block_scalar(key_indent, fold=val_str.startswith(">"))
        if val_str:
            return _parse_yaml_scalar(val_str, depth=depth)
        child = self._peek()
        if child is None:
            return None
        if child[0] > key_indent:
            return self._parse_block(child[0], depth=depth + 1)
        if child[0] == key_indent and (child[1] == "-" or child[1].startswith("- ")):
            return self._parse_sequence(child[0], depth=depth + 1)
        return None

    def _consume_block_scalar(self, parent_indent: int, *, fold: bool) -> str:
        collected: list[str] = []
        while True:
            nxt = self._peek()
            if nxt is None or nxt[0] <= parent_indent:
                break
            collected.append(nxt[1])
            self._pos += 1
        return (" " if fold else "\n").join(collected)


def parse_conda_yaml(
    text: str,
    *,
    selector_ctx: dict[str, Any] | None = None,
    preserve_platform_selectors: bool = False,
) -> Any:
    """Parse a Conda YAML document after optional `# [selector]` filtering."""
    filtered = _filter_conda_lines(
        text,
        selector_ctx,
        preserve_platform_selectors=preserve_platform_selectors,
    )
    return _CondaYamlParser(filtered).parse()


# ---------------------------------------------------------------------------
# CBC Loader & Variant Expander
# ---------------------------------------------------------------------------


def _normalize_zip_keys(raw_zip_keys: Any) -> list[list[str]]:
    if not raw_zip_keys:
        return []
    if isinstance(raw_zip_keys, list):
        if all(isinstance(x, str) for x in raw_zip_keys):
            return [[str(x) for x in raw_zip_keys]]
        groups: list[list[str]] = []
        for grp in raw_zip_keys:
            if isinstance(grp, list):
                groups.append([str(x) for x in grp if x is not None])
            elif isinstance(grp, str):
                groups.append([grp])
        return [g for g in groups if g]
    raise ValueError(f"invalid zip_keys format: {raw_zip_keys!r}")


def _validate_zip_keys(cbc: dict[str, Any], zip_groups: list[list[str]]) -> None:
    for group in zip_groups:
        lengths: dict[str, int] = {}
        for key in group:
            if key not in cbc:
                continue
            val = cbc[key]
            if not isinstance(val, list):
                raise ValueError(
                    f"zip_keys member {key!r} must be a list, got {type(val).__name__}"
                )
            lengths[key] = len(val)
        if not lengths:
            continue
        unique_lens = set(lengths.values())
        if len(unique_lens) > 1:
            detail = ", ".join(f"{k}={v}" for k, v in lengths.items())
            raise ValueError(f"zip_keys length mismatch in group {group}: {detail}")


def _normalize_pin_run_as_build(raw_prab: Any) -> dict[str, dict[str, str]]:
    if not isinstance(raw_prab, dict):
        return {}
    out: dict[str, dict[str, str]] = {}
    for pkg, spec in raw_prab.items():
        if isinstance(spec, dict):
            entry: dict[str, str] = {}
            if spec.get("min_pin") is not None:
                entry["min_pin"] = str(spec["min_pin"])
            if spec.get("max_pin") is not None:
                entry["max_pin"] = str(spec["max_pin"])
            out[str(pkg)] = entry
        elif isinstance(spec, str):
            out[str(pkg)] = {"max_pin": spec}
    return out


def _normalize_cbc_scalar(val: Any) -> Any:
    if isinstance(val, bool) or val is None:
        return val
    if isinstance(val, int | float):
        return str(val)
    return str(val)


def load_conda_build_config(
    cbc_source: str | Path | dict[str, Any],
    *,
    target_platform: str = "linux-64",
    build_platform: str | None = None,
    env_flags: dict[str, bool] | None = None,
) -> dict[str, Any]:
    """Load and evaluate a conda_build_config.yaml file, string, or dict."""
    if isinstance(cbc_source, dict):
        raw_map = dict(cbc_source)
    else:
        if isinstance(cbc_source, Path):
            raw_text = read_regular_text_file(
                cbc_source, max_bytes=MAX_STDIN_BYTES, label="conda_build_config"
            )
        elif "\n" not in cbc_source and len(cbc_source) < 512 and os.path.exists(cbc_source):
            raw_text = read_regular_text_file(
                Path(cbc_source), max_bytes=MAX_STDIN_BYTES, label="conda_build_config"
            )
        else:
            raw_text = cbc_source
            check_payload_size(raw_text, max_bytes=MAX_STDIN_BYTES, label="conda_build_config")
        sel_ctx = build_selector_context(
            target_platform=target_platform,
            build_platform=build_platform,
            env_flags=env_flags,
        )
        parsed = parse_conda_yaml(raw_text, selector_ctx=sel_ctx)
        if not isinstance(parsed, dict):
            raise ValueError("conda_build_config must parse to a YAML mapping")
        raw_map = parsed

    out: dict[str, Any] = {}
    zip_groups = _normalize_zip_keys(raw_map.get("zip_keys"))
    pin_run_as_build = _normalize_pin_run_as_build(raw_map.get("pin_run_as_build"))

    for key, val in raw_map.items():
        if key in ("zip_keys", "pin_run_as_build"):
            continue
        if isinstance(val, list):
            out[str(key)] = [_normalize_cbc_scalar(x) for x in val]
        elif isinstance(val, dict):
            out[str(key)] = dict(val)
        elif val is None:
            continue
        else:
            out[str(key)] = [_normalize_cbc_scalar(val)]

    _validate_zip_keys(out, zip_groups)
    out["zip_keys"] = zip_groups
    out["pin_run_as_build"] = pin_run_as_build
    return out


def expand_conda_variants(
    cbc: dict[str, Any],
    *,
    used_keys: Sequence[str] | None = None,
    target_platform: str | None = None,
    max_variants: int = MAX_VARIANT_COMBINATIONS,
) -> list[dict[str, Any]]:
    """Deterministically expand a loaded CBC mapping (honoring zip_keys) into variant dicts."""
    zip_groups = _normalize_zip_keys(cbc.get("zip_keys"))
    _validate_zip_keys(cbc, zip_groups)

    used_set = {k.replace("-", "_") for k in used_keys} if used_keys is not None else None
    key_to_group: dict[str, int] = {}
    for g_idx, group in enumerate(zip_groups):
        for k in group:
            key_to_group[k] = g_idx

    base_variant: dict[str, Any] = {}
    if target_platform:
        base_variant["target_platform"] = triple_to_conda_subdir(target_platform)

    # Collect multi-valued axes (zipped groups or standalone multi-value keys) and singletons.
    axes: list[tuple[str, list[dict[str, Any]]]] = []
    handled_groups: set[int] = set()

    for key in sorted(cbc):
        if key in _CBC_META_KEYS:
            continue
        val = cbc[key]
        if not isinstance(val, list) or not val:
            continue
        if key in key_to_group:
            g_idx = key_to_group[key]
            if g_idx in handled_groups:
                continue
            handled_groups.add(g_idx)
            grp = [k for k in zip_groups[g_idx] if isinstance(cbc.get(k), list) and cbc[k]]
            if not grp:
                continue
            grp_len = len(cbc[grp[0]])
            active_for_used = used_set is None or any(
                k in used_set or k.replace("-", "_") in used_set for k in grp
            )
            if grp_len == 1 or not active_for_used:
                for k in grp:
                    base_variant[k] = cbc[k][0]
            else:
                slices = [{k: cbc[k][idx] for k in grp} for idx in range(grp_len)]
                axes.append((grp[0], slices))
        else:
            active_for_used = (
                used_set is None or key in used_set or key.replace("-", "_") in used_set
            )
            if len(val) == 1 or not active_for_used:
                base_variant[key] = val[0]
            else:
                axes.append((key, [{key: item} for item in val]))

    axes.sort(key=lambda pair: pair[0])
    if not axes:
        return [dict(base_variant)]

    total_combos = 1
    for _, axis_vals in axes:
        total_combos *= len(axis_vals)
        if total_combos > MAX_VARIANT_COMBINATIONS:
            raise ValueError(
                f"VARIANT_BUDGET_EXCEEDED: {total_combos} > {MAX_VARIANT_COMBINATIONS}"
            )

    cap = min(max(max_variants, 1), MAX_VARIANT_COMBINATIONS)
    variants: list[dict[str, Any]] = []
    for combo in itertools.product(*(axis_vals for _, axis_vals in axes)):
        merged = dict(base_variant)
        for part in combo:
            merged.update(part)
        variants.append(merged)
        if len(variants) >= cap:
            break
    return variants


# ---------------------------------------------------------------------------
# Conda MatchSpec & Pinning Expressions
# ---------------------------------------------------------------------------


def _normalize_conda_epoch(ver: str) -> str:
    if "!" in ver:
        left, right = ver.split("!", 1)
        if left.isdigit():
            return f"{left}:{right}"
    return ver


def _split_numeric_segments(ver: str) -> tuple[str, list[int]]:
    clean = _normalize_conda_epoch(ver.strip())
    epoch_prefix = ""
    rest = clean
    if ":" in clean:
        ep, tail = clean.split(":", 1)
        if ep.isdigit():
            epoch_prefix = f"{ep}:"
            rest = tail
    segs: list[int] = []
    for raw_seg in rest.split("."):
        digits = ""
        for ch in raw_seg:
            if ch.isdigit():
                digits += ch
            else:
                break
        if digits:
            segs.append(int(digits))
        else:
            break
    return epoch_prefix, segs


def _prefix_wildcard_bounds(ver_prefix: str) -> list[str]:
    base = _normalize_conda_epoch(ver_prefix.rstrip(".*").strip())
    if not base or base == "*":
        return [">=0"]
    epoch_prefix, segs = _split_numeric_segments(base)
    if not segs:
        return [f"=={base}"]
    upper_segs = list(segs)
    upper_segs[-1] += 1
    upper_str = epoch_prefix + ".".join(str(x) for x in upper_segs)
    return [f">={base}", f"<{upper_str}"]


def apply_pin_expressions(
    version: str,
    *,
    min_pin: str | None = "x.x",
    max_pin: str | None = "x",
    lower_bound: str | None = None,
    upper_bound: str | None = None,
    exact: bool = False,
) -> list[str]:
    """Compute concrete interval bounds from base version and conda min_pin/max_pin strings."""
    norm_ver = _normalize_conda_epoch(version.strip().split()[0])
    if exact:
        return [f"=={norm_ver}"]

    epoch_prefix, segs = _split_numeric_segments(norm_ver)
    bounds: list[str] = []

    if lower_bound is not None and str(lower_bound).strip():
        lb = _normalize_conda_epoch(str(lower_bound).strip())
        bounds.append(lb if lb.startswith((">=", ">")) else f">={lb}")
    elif min_pin is not None and str(min_pin).strip():
        pin_count = len([p for p in str(min_pin).strip().split(".") if p])
        if segs:
            lo_segs = segs[:pin_count] if pin_count < len(segs) else list(segs)
            lo_str = epoch_prefix + ".".join(str(x) for x in lo_segs)
            bounds.append(f">={lo_str}")
        else:
            bounds.append(f">={norm_ver}")

    if upper_bound is not None and str(upper_bound).strip():
        ub = _normalize_conda_epoch(str(upper_bound).strip())
        bounds.append(ub if ub.startswith(("<=", "<")) else f"<{ub}")
    elif max_pin is not None and str(max_pin).strip():
        pin_count = len([p for p in str(max_pin).strip().split(".") if p])
        if segs:
            hi_segs = list(segs[:pin_count])
            while len(hi_segs) < pin_count:
                hi_segs.append(0)
            hi_segs[-1] += 1
            hi_str = epoch_prefix + ".".join(str(x) for x in hi_segs)
            bounds.append(f"<{hi_str}")

    return bounds or [">=0"]


def _split_spec_and_build_tag(tail: str) -> tuple[str, str]:
    """Split a Conda matchspec tail like '3.14.* *_cp314t' into (version_expr, build_tag)."""
    # Normalize spaces immediately following comparison operators (`>= 1.2` -> `>=1.2`)
    # and around commas (`, <2` -> `,<2`).
    compact = tail.strip()
    for op in _OP_TOKENS:
        compact = compact.replace(f"{op} ", op)
    compact = compact.replace(", ", ",").replace(" ,", ",")
    parts = compact.split()
    if not parts:
        return "", ""
    if len(parts) == 1:
        return parts[0], ""
    return parts[0], " ".join(parts[1:])


def _convert_single_version_clause(token: str, *, treat_bare_as_prefix: bool) -> list[str]:
    tok = token.strip()
    if not tok or tok == "*":
        return [">=0"]
    if tok.startswith("~="):
        ver = _normalize_conda_epoch(tok[2:].strip())
        _, segs = _split_numeric_segments(ver)
        max_pin = ".".join(["x"] * max(len(segs) - 1, 1))
        return apply_pin_expressions(ver, min_pin="x.x.x.x.x.x", max_pin=max_pin)
    for op in (">=", "<=", "!=", "==", ">", "<"):
        if tok.startswith(op):
            ver = _normalize_conda_epoch(tok[len(op) :].strip())
            if op == "==" and ver.endswith("*"):
                return _prefix_wildcard_bounds(ver)
            return [f"{op}{ver}"]
    if tok.endswith("*"):
        return _prefix_wildcard_bounds(tok)
    if treat_bare_as_prefix:
        return _prefix_wildcard_bounds(tok)
    return [f"=={_normalize_conda_epoch(tok)}"]


def convert_conda_matchspec(
    spec: str,
    *,
    treat_bare_as_prefix: bool = False,
) -> tuple[str, list[str], str]:
    """Convert a Conda MatchSpec string into (pkg, concrete_bounds, build_tag)."""
    cleaned = spec.strip()
    if not cleaned:
        return "", [], ""
    parts = cleaned.split(None, 1)
    pkg = parts[0].strip()
    if len(parts) == 1:
        return pkg, [">=0"], ""
    ver_expr, build_tag = _split_spec_and_build_tag(parts[1])
    if not ver_expr:
        return pkg, [">=0"], build_tag
    # If OR-ed version branches appear (`>=1.0,<2|>=3.0`), keep the first branch cleanly.
    primary_branch = ver_expr.split("|", 1)[0]
    bounds: list[str] = []
    for piece in primary_branch.split(","):
        bounds.extend(
            _convert_single_version_clause(piece, treat_bare_as_prefix=treat_bare_as_prefix)
        )
    return pkg, bounds or [">=0"], build_tag


def _extract_base_version_from_bounds(bounds: list[str]) -> str:
    for b in bounds:
        for op in ("==", ">=", ">"):
            if b.startswith(op):
                ver = b[len(op) :].strip()
                if ver and ver != "0":
                    return ver
    return ""


# ---------------------------------------------------------------------------
# Safe Deterministic Jinja2 Subset Renderer
# ---------------------------------------------------------------------------


def _join_multiline_jinja_tags(text: str) -> str:
    """Collapse multiline `{% ... %}` tags onto single lines for clean line-by-line rendering."""
    if "{%" not in text:
        return text
    out: list[str] = []
    i = 0
    n = len(text)
    while i < n:
        if text[i : i + 2] == "{%":
            end = text.find("%}", i + 2)
            if end != -1:
                tag_body = " ".join(text[i : end + 2].splitlines())
                out.append(tag_body)
                i = end + 2
                continue
        out.append(text[i])
        i += 1
    return "".join(out)


def _find_jinja_block_tag(line: str) -> tuple[str, str] | None:
    stripped = line.strip()
    if stripped.startswith("{%") and stripped.endswith("%}"):
        inner = stripped[2:-2].strip()
        if inner.startswith("-"):
            inner = inner[1:].strip()
        if inner.endswith("-"):
            inner = inner[:-1].strip()
        parts = inner.split(None, 1)
        if parts:
            return parts[0], (parts[1] if len(parts) > 1 else "")
    return None


def _expand_inline_for_loops(line: str, env: dict[str, Any], funcs: dict[str, Any]) -> str:
    """Expand inline `{% for var in expr %}...{% endfor %}` constructs with bounded iterations."""
    if "{% for " not in line:
        return line
    cur = line
    loop_count = 0
    while "{% for " in cur and "{% endfor %}" in cur:
        loop_count += 1
        if loop_count > MAX_JINJA_LOOP_ITERS:
            raise ValueError(
                f"JINJA_LOOP_LIMIT_EXCEEDED: loop iterations > {MAX_JINJA_LOOP_ITERS}"
            )
        start = cur.find("{% for ")
        hdr_end = cur.find("%}", start)
        end_tag = cur.find("{% endfor %}", hdr_end)
        if hdr_end == -1 or end_tag == -1:
            break
        hdr = cur[start + 7 : hdr_end].strip()
        if " in " not in hdr:
            break
        var_name, iter_expr = hdr.split(" in ", 1)
        var_name = var_name.strip()
        body = cur[hdr_end + 2 : end_tag]
        try:
            iterable = _SafeExprEvaluator(
                _tokenize_expr(iter_expr), env, strict_undefined=False, functions=funcs
            ).parse()
        except _UnresolvedMacroError:
            break
        except ValueError as exc:
            if any(
                tag in str(exc) for tag in ("DEPTH_EXCEEDED", "TOO_LARGE", "LIMIT_EXCEEDED")
            ):
                raise
            break
        if not isinstance(iterable, list | tuple):
            break
        if len(iterable) > MAX_JINJA_LOOP_ITERS:
            raise ValueError(
                f"JINJA_LOOP_LIMIT_EXCEEDED: {len(iterable)} > {MAX_JINJA_LOOP_ITERS}"
            )
        rendered_parts: list[str] = []
        acc_bytes = 0
        for item in iterable:
            sub_env = dict(env)
            sub_env[var_name] = item
            part = _interpolate_jinja_line(body, sub_env, funcs, {})
            acc_bytes += len(part.encode("utf-8"))
            if acc_bytes > MAX_RENDERED_BYTES:
                raise ValueError(
                    f"RENDERED_RECIPE_TOO_LARGE: rendered loop > {MAX_RENDERED_BYTES} bytes"
                )
            rendered_parts.append(part)
        cur = cur[:start] + "".join(rendered_parts) + cur[end_tag + 12 :]
        if len(cur.encode("utf-8")) > MAX_RENDERED_BYTES:
            raise ValueError(
                f"RENDERED_RECIPE_TOO_LARGE: rendered line > {MAX_RENDERED_BYTES} bytes"
            )
    return cur


def _interpolate_jinja_line(
    line: str,
    env: dict[str, Any],
    funcs: dict[str, Any],
    env_flags: dict[str, bool],
) -> str:
    """Replace all `{{ expr }}` occurrences on a line, preserving unrenderable macros."""
    if "{{" not in line:
        return line
    out: list[str] = []
    i = 0
    n = len(line)
    while i < n:
        pos = line.find("{{", i)
        if pos == -1:
            out.append(line[i:])
            break
        out.append(line[i:pos])
        end = line.find("}}", pos + 2)
        if end == -1:
            out.append(line[pos:])
            break
        expr_text = line[pos + 2 : end].strip()
        try:
            val = _SafeExprEvaluator(
                _tokenize_expr(expr_text),
                env,
                strict_undefined=True,
                functions=funcs,
                env_flags=env_flags,
            ).parse()
            out.append("" if val is None else str(val))
        except _UnresolvedMacroError:
            out.append(line[pos : end + 2])
        except ValueError as exc:
            if any(
                tag in str(exc) for tag in ("DEPTH_EXCEEDED", "TOO_LARGE", "LIMIT_EXCEEDED")
            ):
                raise
            out.append(line[pos : end + 2])
        i = end + 2
    joined = "".join(out)
    return _check_rendered_str_cap(joined)


class _DeferredPin:
    """Deferred pin_subpackage / pin_compatible macro resolved once YAML sections are parsed."""

    def __init__(
        self,
        raw_expr: str,
        kind: str,
        args: tuple[Any, ...],
        kwargs: dict[str, Any],
    ) -> None:
        self.raw_expr = raw_expr
        self.kind = kind
        self.args = args
        self.kwargs = kwargs


def _make_jinja_functions(
    *,
    target_subdir: str,
    variant: dict[str, Any],
    compiler_pkgs: set[str],
    deferred_pins: dict[str, _DeferredPin],
) -> dict[str, Any]:
    os_fam = _os_family(target_subdir)

    def _compiler(lang: str) -> str:
        norm_lang = str(lang).strip().replace("-", "_")
        comp = variant.get(f"{norm_lang}_compiler")
        if comp is None:
            comp = _DEFAULT_COMPILERS.get(os_fam, {}).get(norm_lang, norm_lang)
        if comp is None or str(comp).strip() in ("", "None"):
            return ""
        ver = variant.get(f"{norm_lang}_compiler_version")
        pkg = f"{comp}_{target_subdir}"
        compiler_pkgs.add(pkg.lower())
        if ver is not None and str(ver).strip() not in ("", "None"):
            return f"{pkg} {ver}.*"
        return pkg

    def _stdlib(lang: str) -> str:
        norm_lang = str(lang).strip().replace("-", "_")
        std = variant.get(f"{norm_lang}_stdlib")
        if std is None:
            std = _DEFAULT_STDLIBS.get(os_fam, "sysroot")
        if std is None or str(std).strip() in ("", "None"):
            return ""
        ver = variant.get(f"{norm_lang}_stdlib_version")
        pkg = f"{std}_{target_subdir}"
        if ver is not None and str(ver).strip() not in ("", "None"):
            return f"{pkg} {ver}.*"
        return pkg

    def _cdt(pkg_name: str) -> str:
        cdt_name = str(variant.get("cdt_name") or "el8")
        cdt_arch = str(variant.get("cdt_arch") or _SUBDIR_TO_CDT_ARCH.get(target_subdir, "x86_64"))
        return f"{pkg_name}-{cdt_name}-{cdt_arch}"

    def _pin_subpackage(*args: Any, **kwargs: Any) -> str:
        token = f"__PROBATIO_PIN_{len(deferred_pins)}__"
        raw = f"{{{{ pin_subpackage({', '.join(repr(a) for a in args)}) }}}}"
        deferred_pins[token] = _DeferredPin(raw, "pin_subpackage", args, kwargs)
        return token

    def _pin_compatible(*args: Any, **kwargs: Any) -> str:
        token = f"__PROBATIO_PIN_{len(deferred_pins)}__"
        raw = f"{{{{ pin_compatible({', '.join(repr(a) for a in args)}) }}}}"
        deferred_pins[token] = _DeferredPin(raw, "pin_compatible", args, kwargs)
        return token

    return {
        "compiler": _compiler,
        "stdlib": _stdlib,
        "cdt": _cdt,
        "pin_subpackage": _pin_subpackage,
        "pin_compatible": _pin_compatible,
        "str": str,
        "int": int,
        "len": len,
        "bool": bool,
    }


def _render_jinja_lines(
    lines: list[str],
    *,
    env: dict[str, Any],
    funcs: dict[str, Any],
    env_flags: dict[str, bool],
) -> list[str]:
    rendered: list[str] = []
    total_rendered_bytes = 0
    # Stack entries: [parent_active, any_branch_taken, currently_active]
    if_stack: list[list[bool]] = []

    def _is_active() -> bool:
        return all(frame[2] for frame in if_stack)

    for line in lines:
        tag = _find_jinja_block_tag(line)
        if tag is not None:
            kw, rest = tag
            if kw == "if":
                parent_act = _is_active()
                cond = False
                if parent_act:
                    try:
                        cond = bool(
                            _SafeExprEvaluator(
                                _tokenize_expr(rest), env, strict_undefined=False, functions=funcs
                            ).parse()
                        )
                    except _UnresolvedMacroError:
                        cond = False
                    except ValueError as exc:
                        if "DEPTH_EXCEEDED" in str(exc) or "TOO_LARGE" in str(exc):
                            raise
                        cond = False
                if_stack.append([parent_act, cond, parent_act and cond])
                continue
            if kw == "elif":
                if if_stack:
                    parent_act, taken, _ = if_stack[-1]
                    cond = False
                    if parent_act and not taken:
                        try:
                            cond = bool(
                                _SafeExprEvaluator(
                                    _tokenize_expr(rest),
                                    env,
                                    strict_undefined=False,
                                    functions=funcs,
                                ).parse()
                            )
                        except _UnresolvedMacroError:
                            cond = False
                        except ValueError as exc:
                            if "DEPTH_EXCEEDED" in str(exc) or "TOO_LARGE" in str(exc):
                                raise
                            cond = False
                    if_stack[-1] = [parent_act, taken or cond, parent_act and (not taken) and cond]
                continue
            if kw == "else":
                if if_stack:
                    parent_act, taken, _ = if_stack[-1]
                    if_stack[-1] = [parent_act, True, parent_act and not taken]
                continue
            if kw == "endif":
                if if_stack:
                    if_stack.pop()
                continue
            if kw == "set":
                if _is_active() and "=" in rest:
                    lhs, rhs = rest.split("=", 1)
                    var_name = lhs.strip()
                    try:
                        val = _SafeExprEvaluator(
                            _tokenize_expr(rhs.strip()),
                            env,
                            strict_undefined=False,
                            functions=funcs,
                            env_flags=env_flags,
                        ).parse()
                        env[var_name] = val
                    except _UnresolvedMacroError:
                        pass
                    except ValueError as exc:
                        if "DEPTH_EXCEEDED" in str(exc) or "TOO_LARGE" in str(exc):
                            raise
                continue
        if not _is_active():
            continue
        expanded = _expand_inline_for_loops(line, env, funcs)
        out_line = _interpolate_jinja_line(expanded, env, funcs, env_flags)
        total_rendered_bytes += len(out_line.encode("utf-8")) + 1
        if total_rendered_bytes > MAX_RENDERED_BYTES:
            raise ValueError(
                f"RENDERED_RECIPE_TOO_LARGE: {total_rendered_bytes} > {MAX_RENDERED_BYTES} bytes"
            )
        rendered.append(out_line)
    return rendered


# ---------------------------------------------------------------------------
# Requirement, Run-Export, and Multi-Output Resolution
# ---------------------------------------------------------------------------


def _resolve_deferred_pin(
    pin: _DeferredPin,
    *,
    pkg_version: str,
    output_versions: dict[str, str],
    host_versions: dict[str, str],
    build_versions: dict[str, str],
    variant: dict[str, Any],
) -> tuple[str, bool]:
    if not pin.args:
        return pin.raw_expr, False
    name = str(pin.args[0]).strip()
    kw = dict(pin.kwargs)
    if pin.kind == "pin_subpackage":
        min_pin = kw.get("min_pin", pin.args[1] if len(pin.args) > 1 else "x.x.x")
        max_pin = kw.get("max_pin", pin.args[2] if len(pin.args) > 2 else "x.x.x")
        exact = bool(kw.get("exact", pin.args[3] if len(pin.args) > 3 else False))
        lower_bound = kw.get("lower_bound")
        upper_bound = kw.get("upper_bound")
        base_ver = output_versions.get(name) or pkg_version
        if not base_ver:
            return pin.raw_expr, False
        bounds = apply_pin_expressions(
            base_ver,
            min_pin=min_pin,
            max_pin=max_pin,
            lower_bound=lower_bound,
            upper_bound=upper_bound,
            exact=exact,
        )
        return f"{name} {','.join(bounds)}", True

    # pin_compatible(name, min_pin='x.x', max_pin='x', lower_bound=None, upper_bound=None)
    min_pin = kw.get("min_pin", pin.args[1] if len(pin.args) > 1 else "x.x")
    max_pin = kw.get("max_pin", pin.args[2] if len(pin.args) > 2 else "x")
    lower_bound = kw.get("lower_bound", pin.args[3] if len(pin.args) > 3 else None)
    upper_bound = kw.get("upper_bound", pin.args[4] if len(pin.args) > 4 else None)
    exact = bool(kw.get("exact", False))

    base_ver = (
        host_versions.get(name)
        or build_versions.get(name)
        or _variant_version(variant, name)
    )
    if not base_ver:
        if lower_bound is not None or upper_bound is not None:
            bounds = apply_pin_expressions(
                "0",
                min_pin=None,
                max_pin=None,
                lower_bound=lower_bound,
                upper_bound=upper_bound,
                exact=False,
            )
            return f"{name} {','.join(bounds)}", True
        return pin.raw_expr, False
    bounds = apply_pin_expressions(
        base_ver,
        min_pin=min_pin,
        max_pin=max_pin,
        lower_bound=lower_bound,
        upper_bound=upper_bound,
        exact=exact,
    )
    return f"{name} {','.join(bounds)}", True


def _variant_version(variant: dict[str, Any], pkg: str) -> str:
    for key in (pkg, pkg.replace("-", "_")):
        val = variant.get(key)
        if isinstance(val, dict):
            raise ValueError(
                f"INVALID_VARIANT_OVERRIDE: variant override for {pkg!r} must be scalar, got dict"
            )
        if isinstance(val, list | tuple):
            if len(val) != 1:
                raise ValueError(
                    f"INVALID_VARIANT_OVERRIDE: variant override for {pkg!r} must contain "
                    f"exactly 1 value for single-variant render, got {len(val)}"
                )
            val = val[0]
            if isinstance(val, list | tuple | dict):
                raise ValueError(
                    f"INVALID_VARIANT_OVERRIDE: variant override for {pkg!r} must contain "
                    f"a scalar value, got {type(val).__name__}"
                )
        if val is not None and not isinstance(val, bool) and str(val).strip() not in ("", "None"):
            return str(val).strip()
    return ""


def _split_preserved_selector(raw_spec: str) -> tuple[str, str]:
    if "# [" in raw_spec and raw_spec.rstrip().endswith("]"):
        body, sel = raw_spec.split("# [", 1)
        return body.strip(), sel.rstrip()[:-1].strip()
    return raw_spec.strip(), ""


def _has_dynamic_macro(text: str) -> bool:
    markers = ("{{", "${{", "%{", "$((", "load_setup_py_data", "load_file_regex", "environ.get")
    return any(m in text for m in markers)


def _normalize_run_exports_block(
    raw_re: Any,
    *,
    source_pkg: str,
    pkg_version: str,
    output_versions: dict[str, str],
    host_versions: dict[str, str],
    build_versions: dict[str, str],
    variant: dict[str, Any],
    deferred_pins: dict[str, _DeferredPin],
    unresolved: list[str],
) -> tuple[dict[str, list[str]], list[dict[str, Any]]]:
    raw_struct: dict[str, list[str]] = {"weak": [], "strong": [], "noarch": []}
    if isinstance(raw_re, list):
        raw_struct["weak"] = [str(x) for x in raw_re if x is not None]
    elif isinstance(raw_re, str):
        raw_struct["weak"] = [raw_re]
    elif isinstance(raw_re, dict):
        for strength in ("weak", "strong", "noarch"):
            val = raw_re.get(strength)
            if isinstance(val, list):
                raw_struct[strength] = [str(x) for x in val if x is not None]
            elif isinstance(val, str):
                raw_struct[strength] = [val]

    normalized: list[dict[str, Any]] = []
    for strength in ("weak", "strong", "noarch"):
        resolved_strings: list[str] = []
        for raw_item in raw_struct[strength]:
            spec = raw_item.strip()
            if spec in deferred_pins:
                spec, ok = _resolve_deferred_pin(
                    deferred_pins[spec],
                    pkg_version=pkg_version,
                    output_versions=output_versions,
                    host_versions=host_versions,
                    build_versions=build_versions,
                    variant=variant,
                )
                if not ok:
                    unresolved.append(spec)
                    resolved_strings.append(spec)
                    continue
            if _has_dynamic_macro(spec):
                unresolved.append(spec)
                resolved_strings.append(spec)
                continue
            resolved_strings.append(spec)
            pkg, bounds, _ = convert_conda_matchspec(spec, treat_bare_as_prefix=False)
            if not pkg:
                continue
            normalized.append(_bounds_to_run_export(pkg, bounds, strength, source_pkg))
        raw_struct[strength] = resolved_strings
    return raw_struct, normalized


def _bounds_to_run_export(
    pkg: str,
    bounds: list[str],
    strength: str,
    source_pkg: str,
) -> dict[str, Any]:
    min_ver = ""
    min_inc = True
    max_ver = ""
    max_inc = False
    for b in bounds:
        if b.startswith("=="):
            v = b[2:].strip()
            min_ver, min_inc = v, True
            max_ver, max_inc = v, True
        elif b.startswith(">="):
            min_ver, min_inc = b[2:].strip(), True
        elif b.startswith(">"):
            min_ver, min_inc = b[1:].strip(), False
        elif b.startswith("<="):
            max_ver, max_inc = b[2:].strip(), True
        elif b.startswith("<"):
            max_ver, max_inc = b[1:].strip(), False
    return {
        "pkg": pkg,
        "min_ver": min_ver,
        "min_inc": min_inc,
        "max_ver": max_ver,
        "max_inc": max_inc,
        "scheme": "conda",
        "strength": strength,
        "source_pkg": source_pkg,
        "ignore": False,
    }


def _resolve_requirements_section(
    raw_reqs: dict[str, Any],
    *,
    noarch: str,
    pkg_version: str,
    output_versions: dict[str, str],
    variant: dict[str, Any],
    pin_run_as_build: dict[str, dict[str, str]],
    deferred_pins: dict[str, _DeferredPin],
    unresolved: list[str],
) -> tuple[dict[str, list[str]], dict[str, str], dict[str, str], dict[str, str]]:
    """Resolve build, host, run, run_constrained specs with CBC pinnings and pin_* macros."""
    build_tags: dict[str, str] = {}
    build_versions: dict[str, str] = {}
    host_versions: dict[str, str] = {}
    out_reqs: dict[str, list[str]] = {
        "build": [],
        "host": [],
        "run": [],
        "run_constrained": [],
    }

    def _expand_pin_tokens(text: str) -> tuple[str, bool]:
        if not deferred_pins or "__PROBATIO_PIN_" not in text:
            return text, True
        cur = text
        ok_all = True
        for tok, pin_obj in deferred_pins.items():
            if tok in cur:
                repl, ok = _resolve_deferred_pin(
                    pin_obj,
                    pkg_version=pkg_version,
                    output_versions=output_versions,
                    host_versions=host_versions,
                    build_versions=build_versions,
                    variant=variant,
                )
                cur = cur.replace(tok, repl)
                ok_all = ok_all and ok
        return cur, ok_all

    # Pass A: BUILD and HOST (apply CBC global pinnings to unpinned package names).
    for stratum_key, stratum_upper, ver_store in (
        ("build", "BUILD", build_versions),
        ("host", "HOST", host_versions),
    ):
        for raw_item in list(raw_reqs.get(stratum_key) or []):
            if raw_item is None:
                continue
            raw_str = str(raw_item).strip()
            if not raw_str:
                continue
            body, sel = _split_preserved_selector(raw_str)
            body, pin_ok = _expand_pin_tokens(body)
            if not pin_ok or _has_dynamic_macro(body):
                unresolved.append(body)
                out_reqs[stratum_key].append(f"{body} # [{sel}]" if sel else body)
                continue
            parts = body.split(None, 1)
            if len(parts) == 1:
                pkg = parts[0]
                cbc_ver = _variant_version(variant, pkg)
                if cbc_ver:
                    _, bounds, btag = convert_conda_matchspec(
                        f"{pkg} {cbc_ver}", treat_bare_as_prefix=True
                    )
                    if btag:
                        build_tags[f"{stratum_upper}:{pkg}"] = btag
                    base_v = _extract_base_version_from_bounds(bounds)
                    if base_v:
                        ver_store[pkg] = base_v
                    rendered = f"{pkg} {','.join(bounds)}"
                else:
                    rendered = pkg
            else:
                pkg, bounds, btag = convert_conda_matchspec(body, treat_bare_as_prefix=False)
                if btag:
                    build_tags[f"{stratum_upper}:{pkg}"] = btag
                base_v = _extract_base_version_from_bounds(bounds)
                if base_v:
                    ver_store[pkg] = base_v
                rendered = f"{pkg} {','.join(bounds)}"
            out_reqs[stratum_key].append(f"{rendered} # [{sel}]" if sel else rendered)

    # Pass B: RUN and RUN_CONSTRAINED (resolve pin_compatible/pin_subpackage & pin_run_as_build).
    prab_effective = dict(pin_run_as_build)
    prab_effective.setdefault("python", {"min_pin": "x.x", "max_pin": "x.x"})

    run_raw_list = list(raw_reqs.get("run") or [])
    rc_raw_list = list(raw_reqs.get("run_constrained") or []) + list(
        raw_reqs.get("constrains") or []
    )

    for stratum_key, stratum_upper, raw_list in (
        ("run", "RUN", run_raw_list),
        ("run_constrained", "RUN_CONSTRAINED", rc_raw_list),
    ):
        for raw_item in raw_list:
            if raw_item is None:
                continue
            raw_str = str(raw_item).strip()
            if not raw_str:
                continue
            body, sel = _split_preserved_selector(raw_str)
            body, pin_ok = _expand_pin_tokens(body)
            if not pin_ok or _has_dynamic_macro(body):
                unresolved.append(body)
                out_reqs[stratum_key].append(f"{body} # [{sel}]" if sel else body)
                continue
            parts = body.split(None, 1)
            if len(parts) == 1:
                pkg = parts[0]
                prab_rule = prab_effective.get(pkg) or prab_effective.get(pkg.replace("-", "_"))
                if (
                    stratum_key == "run"
                    and prab_rule is not None
                    and pkg in host_versions
                    and noarch not in ("python", "generic")
                ):
                    bounds = apply_pin_expressions(
                        host_versions[pkg],
                        min_pin=prab_rule.get("min_pin", "x.x.x.x.x.x"),
                        max_pin=prab_rule.get("max_pin", "x"),
                    )
                    rendered = f"{pkg} {','.join(bounds)}"
                else:
                    rendered = pkg
            else:
                pkg, bounds, btag = convert_conda_matchspec(body, treat_bare_as_prefix=False)
                if btag:
                    build_tags[f"{stratum_upper}:{pkg}"] = btag
                rendered = f"{pkg} {','.join(bounds)}"
            out_reqs[stratum_key].append(f"{rendered} # [{sel}]" if sel else rendered)

    return out_reqs, build_tags, build_versions, host_versions


def _detect_noarch_in_raw(raw_text: str) -> bool:
    for ln in raw_text.splitlines():
        code, _ = _split_yaml_comment_and_selector(ln)
        stripped = code.strip()
        if stripped.startswith("noarch:"):
            val = stripped.split(":", 1)[1].strip().strip("'\"").lower()
            if val in ("python", "generic"):
                return True
    return False


def _has_compiler_in_req_specs(
    reqs: dict[str, list[str]],
    compiler_pkgs: set[str] | None = None,
) -> bool:
    prefixes = (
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
        "go-nocgo_",
        "go-cgo_",
        "m2w64-toolchain",
        "ucrt64-gcc-toolchain",
    )
    extra = compiler_pkgs or set()
    for items in reqs.values():
        for spec in items:
            pkg = spec.split(None, 1)[0].strip().lower() if spec.strip() else ""
            if pkg in extra or pkg.startswith(prefixes):
                return True
    return False


_SUBDIR_TO_CB_PLATFORM_ARCH: dict[str, tuple[str, str]] = {
    "linux-64": ("linux", "64"),
    "linux-aarch64": ("linux", "aarch64"),
    "linux-ppc64le": ("linux", "ppc64le"),
    "linux-s390x": ("linux", "s390x"),
    "linux-32": ("linux", "32"),
    "osx-64": ("osx", "64"),
    "osx-arm64": ("osx", "arm64"),
    "win-64": ("win", "64"),
    "win-arm64": ("win", "arm64"),
    "win-32": ("win", "32"),
}


def _conda_subdir_to_platform_arch(subdir: str) -> tuple[str, str]:
    sub = triple_to_conda_subdir(subdir)
    if sub in _SUBDIR_TO_CB_PLATFORM_ARCH:
        return _SUBDIR_TO_CB_PLATFORM_ARCH[sub]
    if "-" in sub:
        plat, arch = sub.split("-", 1)
        return plat, arch
    return "linux", "64"


def _yaml_quote_scalar(val: Any) -> str:
    if val is None:
        return "null"
    if isinstance(val, bool):
        return "true" if val else "false"
    text = str(val).replace("'", "''")
    return f"'{text}'"


def _serialize_cbc_dict_to_yaml(cbc_dict: dict[str, Any]) -> str:
    """Serialize a Python CBC dictionary into deterministic YAML for conda-build."""
    lines: list[str] = []
    for key in sorted(cbc_dict):
        val = cbc_dict[key]
        if key == "zip_keys":
            groups = _normalize_zip_keys(val)
            if groups:
                lines.append("zip_keys:")
                for grp in groups:
                    lines.append("  -")
                    for member in grp:
                        lines.append(f"    - {member}")
            continue
        if key == "pin_run_as_build" and isinstance(val, dict):
            if val:
                lines.append("pin_run_as_build:")
                for pkg, pins in sorted(val.items()):
                    if isinstance(pins, dict):
                        lines.append(f"  {pkg}:")
                        for pk, pv in sorted(pins.items()):
                            lines.append(f"    {pk}: {_yaml_quote_scalar(pv)}")
            continue
        if isinstance(val, list):
            if not val:
                continue
            lines.append(f"{key}:")
            for item in val:
                lines.append(f"  - {_yaml_quote_scalar(item)}")
        elif isinstance(val, dict):
            if not val:
                continue
            lines.append(f"{key}:")
            for sub_k, sub_v in sorted(val.items()):
                lines.append(f"  {sub_k}: {_yaml_quote_scalar(sub_v)}")
        elif val is not None:
            lines.append(f"{key}:")
            lines.append(f"  - {_yaml_quote_scalar(val)}")
    return "\n".join(lines) + "\n"


def _extract_noarch_platform_selectors(raw_text: str) -> dict[str, list[tuple[str, str]]]:
    """Extract (pkg_name, 'body # [sel]') pairs with platform selectors from raw meta.yaml."""
    found: dict[str, list[tuple[str, str]]] = {
        "host": [],
        "run": [],
        "run_constrained": [],
    }
    in_req = False
    req_indent = -1
    req_sub = ""
    req_sub_indent = -1
    for raw_line in raw_text.splitlines():
        code, sel = _split_yaml_comment_and_selector(raw_line)
        if not code.strip():
            continue
        indent, stripped = _strip_leading_indent(code)
        if stripped == "requirements:":
            in_req = True
            req_indent = indent
            req_sub = ""
            req_sub_indent = -1
            continue
        if in_req and indent <= req_indent and not stripped.startswith("-"):
            in_req = False
            req_sub = ""
            req_sub_indent = -1
            continue
        if in_req:
            if stripped in ("build:", "host:", "run:", "run_constrained:", "constrains:"):
                sub = stripped[:-1]
                req_sub = "run_constrained" if sub == "constrains" else sub
                req_sub_indent = indent
                continue
            if req_sub and indent <= req_sub_indent and not stripped.startswith("-"):
                req_sub = ""
                continue
            if (
                sel is not None
                and req_sub in found
                and stripped.startswith("- ")
                and is_platform_specific_selector(sel)
            ):
                body = _unquote_scalar_if_quoted(stripped[2:].strip())
                pkg = body.split(None, 1)[0].strip() if body else ""
                if pkg:
                    found[req_sub].append((pkg, f"{body} # [{sel}]"))
    return found


def _as_str_list(val: Any) -> list[str]:
    if val is None:
        return []
    if isinstance(val, str):
        return [val]
    if isinstance(val, list | tuple):
        return [str(x) for x in val if x is not None]
    return [str(val)]


def _extract_cb_noarch(bld_sec: dict[str, Any]) -> str:
    raw = bld_sec.get("noarch")
    if isinstance(raw, str) and raw.strip():
        return raw.strip().lower()
    if bool(bld_sec.get("noarch_python", False)):
        return "python"
    return ""


def _sanitize_cb_variant(raw_variant: Any) -> dict[str, Any]:
    if not isinstance(raw_variant, dict):
        return {}
    clean: dict[str, Any] = {}
    for k, v in raw_variant.items():
        if isinstance(v, str | bool | int) or v is None:
            clean[str(k)] = v
    return clean


def _convert_cb_single_meta(
    meta_obj: Any,
    *,
    raw_text: str,
    raw_platform_selectors: dict[str, list[tuple[str, str]]],
) -> dict[str, Any]:
    """Convert one conda-build MetaData object into our normalized recipe/output schema."""
    m_dict = dict(meta_obj.meta) if isinstance(getattr(meta_obj, "meta", None), dict) else {}
    pkg_sec = dict(m_dict.get("package") or {}) if isinstance(m_dict.get("package"), dict) else {}
    bld_sec = dict(m_dict.get("build") or {}) if isinstance(m_dict.get("build"), dict) else {}
    req_sec = (
        dict(m_dict.get("requirements") or {})
        if isinstance(m_dict.get("requirements"), dict)
        else {}
    )
    name = str(meta_obj.name() if hasattr(meta_obj, "name") else pkg_sec.get("name", "pkg"))
    version = str(
        meta_obj.version() if hasattr(meta_obj, "version") else pkg_sec.get("version", "0.1.0")
    )
    noarch = _extract_cb_noarch(bld_sec)
    skip = bool(meta_obj.skip()) if hasattr(meta_obj, "skip") else bool(bld_sec.get("skip", False))
    ignore_re = _as_str_list(bld_sec.get("ignore_run_exports"))
    ignore_from = _as_str_list(bld_sec.get("ignore_run_exports_from"))

    cb_variant = _sanitize_cb_variant(getattr(getattr(meta_obj, "config", None), "variant", None))
    prab_raw = getattr(getattr(meta_obj, "config", None), "variant", {})
    prab = _normalize_pin_run_as_build(
        prab_raw.get("pin_run_as_build") if isinstance(prab_raw, dict) else {}
    )
    prab.setdefault("python", {"min_pin": "x.x", "max_pin": "x.x"})

    build_tags: dict[str, str] = {}
    host_versions: dict[str, str] = {}
    reqs: dict[str, list[str]] = {"build": [], "host": [], "run": [], "run_constrained": []}
    unresolved: list[str] = []

    if version == "None" and (
        "load_setup_py_data" in raw_text or "load_file_regex" in raw_text
    ):
        unresolved.append("{{ load_setup_py_data() }}")

    for stratum_key, stratum_upper in (("build", "BUILD"), ("host", "HOST")):
        for raw_spec in _as_str_list(req_sec.get(stratum_key)):
            s = raw_spec.strip()
            if not s:
                continue
            if _has_dynamic_macro(s):
                unresolved.append(s)
                reqs[stratum_key].append(s)
                continue
            if s.endswith(" None") and "environ.get" in raw_text:
                unresolved.append(s)
                reqs[stratum_key].append(s)
                continue
            pkg, bounds, btag = convert_conda_matchspec(s, treat_bare_as_prefix=False)
            if not pkg:
                continue
            if btag:
                build_tags[f"{stratum_upper}:{pkg}"] = btag
            if stratum_key == "host":
                base_v = _extract_base_version_from_bounds(bounds)
                if base_v:
                    host_versions[pkg] = base_v
            rendered = pkg if bounds == [">=0"] and " " not in s else f"{pkg} {','.join(bounds)}"
            reqs[stratum_key].append(rendered)

    rc_raw = _as_str_list(req_sec.get("run_constrained")) + _as_str_list(req_sec.get("constrains"))
    for stratum_key, stratum_upper, raw_list in (
        ("run", "RUN", _as_str_list(req_sec.get("run"))),
        ("run_constrained", "RUN_CONSTRAINED", rc_raw),
    ):
        for raw_spec in raw_list:
            s = raw_spec.strip()
            if not s:
                continue
            if _has_dynamic_macro(s):
                unresolved.append(s)
                reqs[stratum_key].append(s)
                continue
            if s.endswith(" None") and "environ.get" in raw_text:
                unresolved.append(s)
                reqs[stratum_key].append(s)
                continue
            parts = s.split(None, 1)
            if len(parts) == 1:
                pkg = parts[0]
                prab_rule = prab.get(pkg) or prab.get(pkg.replace("-", "_"))
                if (
                    stratum_key == "run"
                    and prab_rule is not None
                    and pkg in host_versions
                    and noarch not in ("python", "generic")
                ):
                    bounds = apply_pin_expressions(
                        host_versions[pkg],
                        min_pin=prab_rule.get("min_pin", "x.x.x.x.x.x"),
                        max_pin=prab_rule.get("max_pin", "x"),
                    )
                    rendered = f"{pkg} {','.join(bounds)}"
                else:
                    rendered = pkg
            else:
                pkg, bounds, btag = convert_conda_matchspec(s, treat_bare_as_prefix=False)
                if btag:
                    build_tags[f"{stratum_upper}:{pkg}"] = btag
                rendered = f"{pkg} {','.join(bounds)}"
            reqs[stratum_key].append(rendered)

    if noarch in ("python", "generic"):
        for skey, entries in raw_platform_selectors.items():
            for pkg_sel, full_sel_spec in entries:
                replaced = False
                for idx, existing in enumerate(reqs[skey]):
                    if existing.split(None, 1)[0] == pkg_sel and "# [" not in existing:
                        _, sel = _split_preserved_selector(full_sel_spec)
                        reqs[skey][idx] = f"{existing} # [{sel}]"
                        replaced = True
                        break
                if not replaced:
                    reqs[skey].append(full_sel_spec)

    re_raw = bld_sec.get("run_exports")
    re_struct, re_norm = _normalize_run_exports_block(
        re_raw,
        source_pkg=name,
        pkg_version=version,
        output_versions={name: version},
        host_versions=host_versions,
        build_versions={},
        variant=cb_variant,
        deferred_pins={},
        unresolved=unresolved,
    )
    has_compiler = _has_compiler_in_req_specs(reqs)
    build_num_raw = bld_sec.get("number", 0)
    try:
        build_num = int(build_num_raw) if build_num_raw is not None else 0
    except (ValueError, TypeError):
        build_num = 0

    return {
        "name": name,
        "version": version,
        "noarch": noarch,
        "skip": skip,
        "has_compiler_macro": has_compiler,
        "variant": cb_variant,
        "build": {
            "number": build_num,
            "noarch": noarch,
            "skip": skip,
            "run_exports": re_struct,
            "ignore_run_exports": ignore_re,
            "ignore_run_exports_from": ignore_from,
        },
        "ignore_run_exports": ignore_re,
        "ignore_run_exports_from": ignore_from,
        "requirements": reqs,
        "build_tags": build_tags,
        "run_exports": re_norm,
        "unresolved_macros": sorted(set(unresolved)),
    }


def _prepare_cb_temp_inputs(
    meta_yaml: str | Path,
    cbc: str | Path | dict[str, Any] | None,
) -> tuple[str, str, list[str], str | None]:
    """Resolve recipe_dir, raw_text, variant_config_files, and optional 0700/0600 temp_dir."""
    temp_dir: str | None = None

    def _ensure_temp_dir() -> str:
        nonlocal temp_dir
        if temp_dir is None:
            temp_dir = tempfile.mkdtemp(prefix="probatio_cb_")
            os.chmod(temp_dir, 0o700)
        return temp_dir

    recipe_dir: str
    raw_text: str
    if isinstance(meta_yaml, Path):
        if meta_yaml.is_dir():
            recipe_dir = str(meta_yaml)
            raw_text = read_regular_text_file(
                meta_yaml / "meta.yaml", max_bytes=MAX_STDIN_BYTES, label="meta_yaml"
            )
        else:
            raw_text = read_regular_text_file(
                meta_yaml, max_bytes=MAX_STDIN_BYTES, label="meta_yaml"
            )
            if meta_yaml.name == "meta.yaml":
                recipe_dir = str(meta_yaml.parent)
            else:
                td = _ensure_temp_dir()
                _write_private_text_file(Path(td, "meta.yaml"), raw_text)
                recipe_dir = td
    else:
        meta_s = str(meta_yaml)
        maybe_path = Path(meta_s) if ("\n" not in meta_s and len(meta_s) < 512) else None
        if maybe_path is not None and maybe_path.is_dir():
            recipe_dir = str(maybe_path)
            raw_text = read_regular_text_file(
                maybe_path / "meta.yaml", max_bytes=MAX_STDIN_BYTES, label="meta_yaml"
            )
        elif maybe_path is not None and os.path.exists(meta_s):
            raw_text = read_regular_text_file(
                maybe_path, max_bytes=MAX_STDIN_BYTES, label="meta_yaml"
            )
            if maybe_path.name == "meta.yaml":
                recipe_dir = str(maybe_path.parent)
            else:
                td = _ensure_temp_dir()
                _write_private_text_file(Path(td, "meta.yaml"), raw_text)
                recipe_dir = td
        else:
            raw_text = meta_s
            check_payload_size(raw_text, max_bytes=MAX_STDIN_BYTES, label="meta_yaml")
            td = _ensure_temp_dir()
            _write_private_text_file(Path(td, "meta.yaml"), raw_text)
            recipe_dir = td

    variant_files: list[str] = []
    if cbc is not None:
        if isinstance(cbc, Path):
            _assert_regular_file(cbc, label="conda_build_config")
            variant_files.append(str(cbc))
        elif isinstance(cbc, dict):
            td = _ensure_temp_dir()
            cbc_file = Path(td, "conda_build_config.yaml")
            _write_private_text_file(cbc_file, _serialize_cbc_dict_to_yaml(cbc))
            variant_files.append(str(cbc_file))
        else:
            cbc_s = str(cbc)
            maybe_cbc = Path(cbc_s) if ("\n" not in cbc_s and len(cbc_s) < 512) else None
            if maybe_cbc is not None and os.path.exists(cbc_s):
                _assert_regular_file(maybe_cbc, label="conda_build_config")
                variant_files.append(str(maybe_cbc))
            else:
                check_payload_size(cbc_s, max_bytes=MAX_STDIN_BYTES, label="conda_build_config")
                td = _ensure_temp_dir()
                cbc_file = Path(td, "conda_build_config.yaml")
                _write_private_text_file(cbc_file, cbc_s)
                variant_files.append(str(cbc_file))

    return recipe_dir, raw_text, variant_files, temp_dir


def _try_conda_build_api_render(
    meta_yaml: str | Path,
    *,
    cbc: str | Path | dict[str, Any] | None,
    variant: dict[str, Any] | None,
    target_platform: str,
    build_platform: str | None,
) -> dict[str, Any] | None:
    """Offline conda_build.api.render hook when use_conda_build_api=True and installed."""
    try:
        cb_api: Any = importlib.import_module("conda_build.api")
        cb_config_cls: Any = importlib.import_module("conda_build.config").Config
    except ImportError:
        return None

    t_sub = triple_to_conda_subdir(target_platform)
    b_sub = triple_to_conda_subdir(build_platform) if build_platform else t_sub
    plat, arch = _conda_subdir_to_platform_arch(t_sub)

    recipe_dir, raw_text, variant_files, temp_dir = _prepare_cb_temp_inputs(meta_yaml, cbc)
    cb_variants: dict[str, Any] | None = None
    if variant is not None:
        cb_variants = {
            str(k): (list(v) if isinstance(v, list | tuple) else [v])
            for k, v in variant.items()
        }

    logger_names = (
        "conda_build",
        "conda_build.config",
        "conda_build.metadata",
        "conda_build.variants",
        "conda_build.render",
        "conda",
    )
    loggers = [logging.getLogger(n) for n in logger_names]
    prev_log_state = [(lg.level, lg.disabled) for lg in loggers]

    try:
        for lg in loggers:
            lg.disabled = True
            lg.setLevel(logging.CRITICAL + 10)
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            cfg = cb_config_cls(platform=plat, arch=arch, verbose=False, debug=False)
            render_kwargs: dict[str, Any] = {
                "config": cfg,
                "bypass_env_check": True,
                "finalize": False,
            }
            if variant_files:
                render_kwargs["variant_config_files"] = variant_files
            if cb_variants is not None:
                render_kwargs["variants"] = cb_variants
            rendered_list = cb_api.render(recipe_dir, **render_kwargs)
    except Exception:
        return None
    finally:
        for lg, (lvl, dis) in zip(loggers, prev_log_state, strict=True):
            lg.level = lvl
            lg.disabled = dis
        if temp_dir is not None:
            shutil.rmtree(temp_dir, ignore_errors=True)

    if not rendered_list:
        return None

    raw_platform_selectors = (
        _extract_noarch_platform_selectors(raw_text) if _detect_noarch_in_raw(raw_text) else {}
    )
    is_multi = any(
        bool(getattr(m, "meta", {}).get("outputs")) for m, _, _ in rendered_list
    )

    if not is_multi:
        chosen = next((m for m, _, _ in rendered_list if not m.skip()), rendered_list[0][0])
        conv = _convert_cb_single_meta(
            chosen, raw_text=raw_text, raw_platform_selectors=raw_platform_selectors
        )
        return {
            "ecosystem": "conda",
            "name": conv["name"],
            "version": conv["version"],
            "package": {"name": conv["name"], "version": conv["version"]},
            "build_triple": conda_subdir_to_triple(b_sub),
            "target_triples": [conda_subdir_to_triple(t_sub)],
            "target_platform": t_sub,
            "build_platform": b_sub,
            "variant": conv["variant"],
            "build": conv["build"],
            "noarch": conv["noarch"],
            "has_compiler_macro": conv["has_compiler_macro"],
            "ignore_run_exports": conv["ignore_run_exports"],
            "ignore_run_exports_from": conv["ignore_run_exports_from"],
            "requirements": conv["requirements"],
            "build_tags": conv["build_tags"],
            "run_exports": conv["run_exports"],
            "outputs": [],
            "unresolved_macros": conv["unresolved_macros"],
            "renderer": "conda_build_api",
        }

    # Multi-output recipe: collect the first variant slice of distinct output names in order.
    seen_names: set[str] = set()
    outputs: list[dict[str, Any]] = []
    first_meta = rendered_list[0][0]
    first_variant = _sanitize_cb_variant(
        getattr(getattr(first_meta, "config", None), "variant", None)
    )
    for m, _, _ in rendered_list:
        m_name = str(m.name())
        if m_name in seen_names:
            continue
        seen_names.add(m_name)
        conv = _convert_cb_single_meta(
            m, raw_text=raw_text, raw_platform_selectors=raw_platform_selectors
        )
        conv.pop("variant", None)
        outputs.append(conv)

    parent_info = (
        dict(first_meta.meta.get("extra", {}).get("parent_recipe") or {})
        if isinstance(getattr(first_meta, "meta", None), dict)
        else {}
    )
    top_name = str(parent_info.get("name") or (outputs[0]["name"] if outputs else "pkg"))
    top_version = str(parent_info.get("version") or (outputs[0]["version"] if outputs else "0.1.0"))
    return {
        "ecosystem": "conda",
        "name": top_name,
        "version": top_version,
        "package": {"name": top_name, "version": top_version},
        "build_triple": conda_subdir_to_triple(b_sub),
        "target_triples": [conda_subdir_to_triple(t_sub)],
        "target_platform": t_sub,
        "build_platform": b_sub,
        "variant": first_variant,
        "build": {
            "number": 0,
            "noarch": "",
            "skip": False,
            "run_exports": {"weak": [], "strong": [], "noarch": []},
            "ignore_run_exports": [],
            "ignore_run_exports_from": [],
        },
        "noarch": "",
        "has_compiler_macro": False,
        "ignore_run_exports": [],
        "ignore_run_exports_from": [],
        "requirements": {"build": [], "host": [], "run": [], "run_constrained": []},
        "build_tags": {},
        "run_exports": [],
        "outputs": outputs,
        "unresolved_macros": [],
        "renderer": "conda_build_api",
    }


def _select_variant_and_prab(
    cbc: str | Path | dict[str, Any] | None,
    variant: dict[str, Any] | None,
    target_subdir: str,
    build_subdir: str,
    env_flags: dict[str, bool] | None = None,
) -> tuple[dict[str, Any], dict[str, dict[str, str]]]:
    selected_variant: dict[str, Any] = {}
    pin_run_as_build: dict[str, dict[str, str]] = {}
    if cbc is not None:
        loaded_cbc = load_conda_build_config(
            cbc,
            target_platform=target_subdir,
            build_platform=build_subdir,
            env_flags=env_flags,
        )
        pin_run_as_build = dict(loaded_cbc.get("pin_run_as_build") or {})
        variants = expand_conda_variants(loaded_cbc, target_platform=target_subdir)
        if variants:
            selected_variant = dict(variants[0])
    if variant is not None:
        selected_variant.update(variant)
    return selected_variant, pin_run_as_build


def render_conda_recipe(
    meta_yaml: str | Path,
    *,
    cbc: str | Path | dict[str, Any] | None = None,
    variant: dict[str, Any] | None = None,
    target_platform: str = "linux-64",
    build_platform: str | None = None,
    env_flags: dict[str, bool] | None = None,
    use_conda_build_api: bool = False,
) -> dict[str, Any]:
    """Render a Conda meta.yaml recipe using a safe zero-eval Jinja2 & selector subset."""
    variant = normalize_variant_override(variant)
    if use_conda_build_api:
        api_res = _try_conda_build_api_render(
            meta_yaml,
            cbc=cbc,
            variant=variant,
            target_platform=target_platform,
            build_platform=build_platform,
        )
        if api_res is not None:
            return api_res

    if isinstance(meta_yaml, Path):
        target_p = meta_yaml / "meta.yaml" if meta_yaml.is_dir() else meta_yaml
        raw_text = read_regular_text_file(target_p, max_bytes=MAX_STDIN_BYTES, label="meta_yaml")
    elif "\n" not in meta_yaml and len(meta_yaml) < 512 and os.path.exists(meta_yaml):
        maybe_p = Path(meta_yaml)
        target_p = maybe_p / "meta.yaml" if maybe_p.is_dir() else maybe_p
        raw_text = read_regular_text_file(target_p, max_bytes=MAX_STDIN_BYTES, label="meta_yaml")
    else:
        raw_text = meta_yaml
        check_payload_size(raw_text, max_bytes=MAX_STDIN_BYTES, label="meta_yaml")

    t_sub = triple_to_conda_subdir(target_platform)
    b_sub = triple_to_conda_subdir(build_platform) if build_platform else t_sub
    selected_variant, pin_run_as_build = _select_variant_and_prab(
        cbc, variant, t_sub, b_sub, env_flags=env_flags
    )

    merged_env_flags: dict[str, bool] = {
        k: v for k, v in selected_variant.items() if isinstance(v, bool)
    }
    if env_flags:
        merged_env_flags.update({k: bool(v) for k, v in env_flags.items()})
    sel_ctx = build_selector_context(
        target_platform=t_sub,
        build_platform=b_sub,
        variant=selected_variant,
        env_flags=merged_env_flags,
    )
    os_fam = _os_family(t_sub)
    jinja_env: dict[str, Any] = dict(sel_ctx)
    jinja_env.setdefault("PYTHON", "python")
    jinja_env.setdefault("PREFIX", "$PREFIX")
    jinja_env.setdefault(
        "SHLIB_EXT", ".dylib" if os_fam == "osx" else (".dll" if os_fam == "win" else ".so")
    )
    jinja_env.setdefault("SP_DIR", "site-packages")
    jinja_env.setdefault("CONDA_PY", str(sel_ctx["py"]))

    has_noarch_hint = _detect_noarch_in_raw(raw_text)
    joined_text = _join_multiline_jinja_tags(raw_text)
    filtered_lines = _filter_conda_lines(
        joined_text,
        sel_ctx,
        preserve_platform_selectors=has_noarch_hint,
    )

    compiler_pkgs: set[str] = set()
    deferred_pins: dict[str, _DeferredPin] = {}
    funcs = _make_jinja_functions(
        target_subdir=t_sub,
        variant=selected_variant,
        compiler_pkgs=compiler_pkgs,
        deferred_pins=deferred_pins,
    )
    rendered_lines = _render_jinja_lines(
        filtered_lines, env=jinja_env, funcs=funcs, env_flags=merged_env_flags
    )
    parsed = _CondaYamlParser(rendered_lines).parse()
    if not isinstance(parsed, dict):
        parsed = {}

    return _assemble_rendered_recipe(
        parsed,
        t_sub=t_sub,
        b_sub=b_sub,
        selected_variant=selected_variant,
        pin_run_as_build=pin_run_as_build,
        compiler_pkgs=compiler_pkgs,
        deferred_pins=deferred_pins,
    )


def _assemble_rendered_recipe(
    parsed: dict[str, Any],
    *,
    t_sub: str,
    b_sub: str,
    selected_variant: dict[str, Any],
    pin_run_as_build: dict[str, dict[str, str]],
    compiler_pkgs: set[str],
    deferred_pins: dict[str, _DeferredPin],
) -> dict[str, Any]:
    pkg_sec = dict(parsed.get("package") or {}) if isinstance(parsed.get("package"), dict) else {}
    bld_sec = dict(parsed.get("build") or {}) if isinstance(parsed.get("build"), dict) else {}
    req_sec = (
        dict(parsed.get("requirements") or {})
        if isinstance(parsed.get("requirements"), dict)
        else {}
    )
    raw_outputs = (
        list(parsed.get("outputs") or []) if isinstance(parsed.get("outputs"), list) else []
    )

    pkg_name = str(pkg_sec.get("name") or "pkg")
    pkg_version = str(pkg_sec.get("version") or "0.1.0")
    top_noarch = str(bld_sec.get("noarch") or "").strip().lower()
    top_skip = bool(bld_sec.get("skip", False))
    top_ignore_re = [str(x) for x in (bld_sec.get("ignore_run_exports") or []) if x is not None]
    top_ignore_from = [
        str(x) for x in (bld_sec.get("ignore_run_exports_from") or []) if x is not None
    ]

    output_versions: dict[str, str] = {pkg_name: pkg_version}
    for out_raw in raw_outputs:
        if isinstance(out_raw, dict) and out_raw.get("name"):
            out_name = str(out_raw["name"])
            out_ver = str(out_raw.get("version") or pkg_version)
            output_versions[out_name] = out_ver

    top_unresolved: list[str] = []
    if _has_dynamic_macro(pkg_name):
        top_unresolved.append(pkg_name)
    if _has_dynamic_macro(pkg_version):
        top_unresolved.append(pkg_version)

    top_reqs, top_build_tags, top_bvers, top_hvers = _resolve_requirements_section(
        req_sec,
        noarch=top_noarch,
        pkg_version=pkg_version,
        output_versions=output_versions,
        variant=selected_variant,
        pin_run_as_build=pin_run_as_build,
        deferred_pins=deferred_pins,
        unresolved=top_unresolved,
    )
    top_re_raw = bld_sec.get("run_exports") or parsed.get("run_exports")
    top_re_struct, top_re_norm = _normalize_run_exports_block(
        top_re_raw,
        source_pkg=pkg_name,
        pkg_version=pkg_version,
        output_versions=output_versions,
        host_versions=top_hvers,
        build_versions=top_bvers,
        variant=selected_variant,
        deferred_pins=deferred_pins,
        unresolved=top_unresolved,
    )

    rendered_outputs: list[dict[str, Any]] = []
    for out_raw in raw_outputs:
        if not isinstance(out_raw, dict):
            continue
        rendered_outputs.append(
            _assemble_single_output(
                out_raw,
                pkg_version=pkg_version,
                top_noarch=top_noarch,
                output_versions=output_versions,
                selected_variant=selected_variant,
                pin_run_as_build=pin_run_as_build,
                compiler_pkgs=compiler_pkgs,
                deferred_pins=deferred_pins,
            )
        )

    top_has_compiler = _has_compiler_in_req_specs(top_reqs, compiler_pkgs)

    build_num_raw = bld_sec.get("number", 0)
    build_num = int(build_num_raw) if isinstance(build_num_raw, int) else 0

    return {
        "ecosystem": "conda",
        "name": pkg_name,
        "version": pkg_version,
        "package": {"name": pkg_name, "version": pkg_version},
        "build_triple": conda_subdir_to_triple(b_sub),
        "target_triples": [conda_subdir_to_triple(t_sub)],
        "target_platform": t_sub,
        "build_platform": b_sub,
        "variant": dict(selected_variant),
        "build": {
            "number": build_num,
            "noarch": top_noarch,
            "skip": top_skip,
            "run_exports": top_re_struct,
            "ignore_run_exports": top_ignore_re,
            "ignore_run_exports_from": top_ignore_from,
        },
        "noarch": top_noarch,
        "has_compiler_macro": top_has_compiler,
        "ignore_run_exports": top_ignore_re,
        "ignore_run_exports_from": top_ignore_from,
        "requirements": top_reqs,
        "build_tags": top_build_tags,
        "run_exports": top_re_norm,
        "outputs": rendered_outputs,
        "unresolved_macros": sorted(set(top_unresolved)),
        "renderer": "native_zero_dep",
    }


def _assemble_single_output(
    out_raw: dict[str, Any],
    *,
    pkg_version: str,
    top_noarch: str,
    output_versions: dict[str, str],
    selected_variant: dict[str, Any],
    pin_run_as_build: dict[str, dict[str, str]],
    compiler_pkgs: set[str],
    deferred_pins: dict[str, _DeferredPin],
) -> dict[str, Any]:
    out_name = str(out_raw.get("name") or "output")
    out_ver = str(out_raw.get("version") or pkg_version)
    out_bld = dict(out_raw.get("build") or {}) if isinstance(out_raw.get("build"), dict) else {}
    out_req_raw = (
        dict(out_raw.get("requirements") or {})
        if isinstance(out_raw.get("requirements"), dict)
        else {}
    )
    out_noarch = str(out_bld.get("noarch") or out_raw.get("noarch") or top_noarch).strip().lower()
    out_skip = bool(out_bld.get("skip", out_raw.get("skip", False)))
    out_ignore_re = [str(x) for x in (out_bld.get("ignore_run_exports") or []) if x is not None]
    out_ignore_from = [
        str(x) for x in (out_bld.get("ignore_run_exports_from") or []) if x is not None
    ]

    out_unresolved: list[str] = []
    if _has_dynamic_macro(out_name):
        out_unresolved.append(out_name)
    if _has_dynamic_macro(out_ver):
        out_unresolved.append(out_ver)

    out_reqs, out_build_tags, out_bvers, out_hvers = _resolve_requirements_section(
        out_req_raw,
        noarch=out_noarch,
        pkg_version=out_ver,
        output_versions=output_versions,
        variant=selected_variant,
        pin_run_as_build=pin_run_as_build,
        deferred_pins=deferred_pins,
        unresolved=out_unresolved,
    )
    out_re_raw = out_bld.get("run_exports") or out_raw.get("run_exports")
    out_re_struct, out_re_norm = _normalize_run_exports_block(
        out_re_raw,
        source_pkg=out_name,
        pkg_version=out_ver,
        output_versions=output_versions,
        host_versions=out_hvers,
        build_versions=out_bvers,
        variant=selected_variant,
        deferred_pins=deferred_pins,
        unresolved=out_unresolved,
    )
    return {
        "name": out_name,
        "version": out_ver,
        "noarch": out_noarch,
        "skip": out_skip,
        "has_compiler_macro": _has_compiler_in_req_specs(out_reqs, compiler_pkgs),
        "build": {
            "noarch": out_noarch,
            "skip": out_skip,
            "run_exports": out_re_struct,
            "ignore_run_exports": out_ignore_re,
            "ignore_run_exports_from": out_ignore_from,
        },
        "ignore_run_exports": out_ignore_re,
        "ignore_run_exports_from": out_ignore_from,
        "requirements": out_reqs,
        "build_tags": out_build_tags,
        "run_exports": out_re_norm,
        "unresolved_macros": sorted(set(out_unresolved)),
    }
