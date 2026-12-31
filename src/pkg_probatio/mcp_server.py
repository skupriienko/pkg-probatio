"""Stdio JSON-RPC 2.0 MCP server for pkg-probatio (17 tools, <= 4 MiB guard, <= 8,000 chars)."""

from __future__ import annotations

import argparse
import json
import os
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from pkg_probatio.build_autopsy import autopsy_build
from pkg_probatio.contracts import (
    MAX_ARCHIVE_BYTES,
    MAX_EXPANSION_RATIO,
    MAX_LOG_BYTES,
    MAX_STDIN_BYTES,
    MAX_WIRE_CHARS,
    check_payload_size,
    is_bidi_codepoint,
    value_has_bidi_or_nul,
)
from pkg_probatio.dlopen_lattice import prove_dlopen
from pkg_probatio.freethread_abi import prove_freethread
from pkg_probatio.payload_closure import prove_payload
from pkg_probatio.pip_bridge import prove_pip_bridge
from pkg_probatio.pipeline import certify_lifecycle
from pkg_probatio.provenance_audit import prove_provenance
from pkg_probatio.quotient_bisect import bisect_builds
from pkg_probatio.recipe_galois import prove_recipe
from pkg_probatio.recipe_v1_parity import prove_recipe_v1
from pkg_probatio.release_notary import (
    build_stage_chain,
    key_fingerprint,
    notarize_release,
    sign_approval_token,
)
from pkg_probatio.revdep_regress import prove_revdep
from pkg_probatio.rust_bridge import doctor_status
from pkg_probatio.script_hermetic import prove_script
from pkg_probatio.split_clobber import prove_clobber
from pkg_probatio.sysroot_floor import prove_sysroot
from pkg_probatio.wave_pinch import prove_waves

TOOLS: list[dict[str, Any]] = [
    {
        "name": "pkg_probatio_prove_recipe",
        "description": (
            "Prove 4-stratum BUILD/HOST/RUN/RUN_CONSTRAINED Galois closure, "
            "Conda meta.yaml/CBC recipes, and QuickXplain MUS*."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "manifest": {"type": "object"},
                "meta_yaml": {"type": "string"},
                "meta_yaml_path": {"type": "string"},
                "cbc": {"type": ["string", "object"]},
                "cbc_path": {"type": "string"},
                "variant": {"type": "object"},
                "target_platform": {"type": "string"},
                "build_platform": {"type": "string"},
                "use_conda_build_api": {"type": "boolean"},
                "use_rust": {"type": "boolean"},
            },
        },
    },
    {
        "name": "pkg_probatio_prove_payload",
        "description": "Audit package archive relocation, dynamic closure, and normal form.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "archive_path": {"type": "string"},
                "payload": {"type": "object"},
                "forbidden_prefixes": {"type": "array", "items": {"type": "string"}},
                "declared_run_exports": {"type": "array", "items": {"type": "string"}},
                "source_date_epoch": {"type": "integer"},
                "profile": {"type": "string", "enum": ["auto", "strict", "conda"]},
                "max_archive_bytes": {"type": "integer"},
                "max_expansion_ratio": {"type": "integer"},
                "verify_variant": {"type": "boolean"},
                "use_rust": {"type": "boolean"},
            },
        },
    },
    {
        "name": "pkg_probatio_autopsy_build",
        "description": "Isolate in-degree-0 build errors and Dharmakirti Trairupya causes.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "log_text": {"type": "string"},
                "log_path": {"type": "string"},
                "matrix_cells": {"type": "array", "items": {"type": "object"}},
                "events": {"type": "array", "items": {"type": "object"}},
                "build_succeeded": {"type": "boolean"},
                "max_log_bytes": {"type": "integer"},
                "use_rust": {"type": "boolean"},
            },
        },
    },
    {
        "name": "pkg_probatio_prove_revdep",
        "description": "Prove sterile-install isolation and 5-plane revdep SemVer bisimulation.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "manifest": {"type": "object"},
                "use_rust": {"type": "boolean"},
            },
            "required": ["manifest"],
        },
    },
    {
        "name": "pkg_probatio_notarize_release",
        "description": "Verify anti-XZ VCS-vs-tarball Merkle parity and 8-stage Probatio Plena.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "manifest": {"type": "object"},
                "use_rust": {"type": "boolean"},
            },
            "required": ["manifest"],
        },
    },
    {
        "name": "pkg_probatio_certify_lifecycle",
        "description": "Run unified package-building lifecycle certification across stages.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "bundle": {"type": "object"},
                "use_rust": {"type": "boolean"},
            },
            "required": ["bundle"],
        },
    },
    {
        "name": "pkg_probatio_doctor",
        "description": "Report Python runtime and Pure Safe Rust worker health.",
        "inputSchema": {
            "type": "object",
            "properties": {"use_rust": {"type": "boolean"}},
        },
    },
    {
        "name": "pkg_probatio_prove_dlopen",
        "description": (
            "Prove dynamic-loader (dlopen/ctypes/LoadLibrary) and RPATH-lattice closure."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "archive_path": {"type": "string"},
                "payload": {"type": "object"},
                "declared_run_exports": {"type": "array", "items": {"type": "string"}},
                "dlopen_allowlist": {"type": "array", "items": {"type": "string"}},
                "allow_top_patterns": {"type": "array", "items": {"type": "string"}},
                "exclude_tests": {"type": "boolean"},
                "max_archive_bytes": {"type": "integer"},
                "max_expansion_ratio": {"type": "integer"},
                "use_rust": {"type": "boolean"},
            },
        },
    },
    {
        "name": "pkg_probatio_prove_freethread",
        "description": (
            "Prove Python free-threaded (cp313t/cp314t/cp315t) ABI and lock-order safety."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "archive_path": {"type": "string"},
                "payload": {"type": "object"},
                "target_abi": {"type": "string"},
                "allow_pep803_abi3t": {"type": "boolean"},
                "allow_borrowed_ref_apis": {"type": "boolean"},
                "max_archive_bytes": {"type": "integer"},
                "max_expansion_ratio": {"type": "integer"},
                "use_rust": {"type": "boolean"},
            },
        },
    },
    {
        "name": "pkg_probatio_prove_waves",
        "description": (
            "Prove multi-recipe build-wave acyclicity and transitive run_exports pinch-freedom."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "buildout": {"type": ["object", "array"]},
                "buildout_path": {"type": "string"},
                "cbc": {"type": ["string", "object"]},
                "cbc_path": {"type": "string"},
                "target_platform": {"type": "string"},
                "require_freethread_pairs": {"type": "boolean"},
                "use_conda_build_api": {"type": "boolean"},
                "use_rust": {"type": "boolean"},
            },
        },
    },
    {
        "name": "pkg_probatio_prove_script",
        "description": "Prove 5-plane hermeticity of POSIX/BAT build scripts and recipe scripts.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "script_text": {"type": "string"},
                "script_path": {"type": "string"},
                "manifest": {"type": "object"},
                "dialect": {"type": "string", "enum": ["auto", "posix", "bat"]},
                "script_name": {"type": "string"},
                "allow_network": {"type": "boolean"},
                "use_rust": {"type": "boolean"},
            },
        },
    },
    {
        "name": "pkg_probatio_bisect_builds",
        "description": "Bisect two builds across Q0..Q3 quotient strata via SHA-256 Merkle trees.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "left_path": {"type": "string"},
                "right_path": {"type": "string"},
                "left": {"type": "object"},
                "right": {"type": "object"},
                "manifest": {"type": "object"},
                "policy": {
                    "type": "string",
                    "enum": ["strict_q0", "allow_q1", "allow_q2", "semantic_q3"],
                },
                "build_prefixes": {"type": "array", "items": {"type": "string"}},
                "ignore_code_signatures": {"type": "boolean"},
                "max_archive_bytes": {"type": "integer"},
                "max_expansion_ratio": {"type": "integer"},
                "use_rust": {"type": "boolean"},
            },
        },
    },
    {
        "name": "pkg_probatio_prove_sysroot",
        "description": "Prove binary sysroot floors, arch alignment, and stack safety.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "archive_path": {"type": "string"},
                "payload": {"type": "object"},
                "declared_glibc": {"type": "string"},
                "declared_osx": {"type": "string"},
                "declared_cuda": {"type": "string"},
                "target_subdir": {"type": "string"},
                "use_rust": {"type": "boolean"},
            },
        },
    },
    {
        "name": "pkg_probatio_prove_pip_bridge",
        "description": "Prove Conda-Pip metadata bridge, RECORD integrity, and CFEP-25.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "archive_path": {"type": "string"},
                "payload": {"type": "object"},
                "python_min": {"type": "string"},
                "strict_record": {"type": "boolean"},
                "use_rust": {"type": "boolean"},
            },
        },
    },
    {
        "name": "pkg_probatio_prove_recipe_v1",
        "description": "Prove CEP-13 recipe.yaml CFEP-25, Galois SAT, and v0<->v1 parity.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "recipe_yaml": {"type": "string"},
                "recipe_path": {"type": "string"},
                "manifest": {"type": "object"},
                "legacy_meta_yaml": {"type": "string"},
                "platforms": {"type": "array", "items": {"type": "string"}},
                "use_rust": {"type": "boolean"},
            },
        },
    },
    {
        "name": "pkg_probatio_prove_clobber",
        "description": "Prove split-output disjointness, prefix coverage, and symlinks.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "outputs": {"type": "array", "items": {"type": "string"}},
                "manifest": {"type": "object"},
                "prefix_files": {"type": "array", "items": {"type": "string"}},
                "ignore_globs": {"type": "array", "items": {"type": "string"}},
                "use_rust": {"type": "boolean"},
            },
        },
    },
    {
        "name": "pkg_probatio_prove_provenance",
        "description": "Prove archive safety, zero-fuzz patch anchoring, and licenses.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "archive_path": {"type": "string"},
                "manifest": {"type": "object"},
                "declared_license": {"type": "string"},
                "use_rust": {"type": "boolean"},
            },
        },
    },
]


def _compact_wire_payload(data: dict[str, Any]) -> str:
    """Serialize response compactly and guarantee <= 8,000 characters."""
    encoded = json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    if len(encoded) <= MAX_WIRE_CHARS:
        return encoded
    summary: dict[str, Any] = {
        "ok": data.get("ok", True),
        "verdict": data.get("verdict"),
        "reason_code": data.get("reason_code"),
        "receipt_sha256": data.get("receipt_sha256"),
        "truncated": True,
    }
    for key in (
        "schema_version",
        "input_sha256",
        "log_status",
        "unparsed_log",
        "equivalent_at_stratum",
        "divergence_stratum",
        "cause_class",
        "member_path",
        "bisection_steps",
        "target_abi",
    ):
        if key in data:
            summary[key] = data[key]
    if "mus" in data:
        summary["mus"] = list(data["mus"])[:32]
    if "root_errors" in data:
        summary["root_errors"] = list(data["root_errors"])[:10]
    if "solver_conflicts" in data:
        summary["solver_conflicts"] = list(data["solver_conflicts"])[:10]
    if "violations" in data:
        summary["violations"] = list(data["violations"])[:10]
    if "hazards" in data:
        summary["hazards"] = list(data["hazards"])[:10]
    if "failing_stages" in data:
        summary["failing_stages"] = data["failing_stages"]
    out = json.dumps(summary, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    if len(out) <= MAX_WIRE_CHARS:
        return out
    for key in ("root_errors", "solver_conflicts", "violations", "hazards", "mus"):
        if key in summary and isinstance(summary[key], list):
            while summary[key] and len(out) > MAX_WIRE_CHARS:
                summary[key] = summary[key][:-1]
                out = json.dumps(summary, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return out[:MAX_WIRE_CHARS]


def _sanitize_error_message(msg: str) -> str:
    """Strip ASCII control and BiDi characters from error messages and cap at 256 chars."""
    cleaned = "".join(
        ch
        for ch in msg
        if ord(ch) >= 0x20
        and ord(ch) != 0x7F
        and not is_bidi_codepoint(ord(ch))
        and ord(ch) not in (0x200E, 0x200F, 0x061C)
    )
    return cleaned[:256]


def _has_nul_in_log_text(val: Any) -> bool:
    """Recursively check any 'log_text' field in nested dicts/lists for NUL bytes."""
    if isinstance(val, dict):
        for k, v in val.items():
            if k == "log_text" and isinstance(v, str) and "\x00" in v:
                return True
            if _has_nul_in_log_text(v):
                return True
    elif isinstance(val, list | tuple):
        return any(_has_nul_in_log_text(item) for item in val)
    return False


def _confine_path(raw_path: str) -> Path:
    """Enforce optional PKG_PROBATIO_ALLOWED_ROOT directory confinement against CWE-22."""
    path = Path(raw_path)
    allowed_env = os.environ.get("PKG_PROBATIO_ALLOWED_ROOT", "").strip()
    if not allowed_env:
        return path
    allowed_root = Path(allowed_env).resolve()
    resolved = path.resolve()
    if not resolved.is_relative_to(allowed_root):
        raise ValueError("PATH_OUTSIDE_ALLOWED_ROOT")
    return resolved


def _confine_optional_inline_path(raw: str) -> str:
    """If PKG_PROBATIO_ALLOWED_ROOT is set and raw looks like an existing path, confine it."""
    if not os.environ.get("PKG_PROBATIO_ALLOWED_ROOT", "").strip():
        return raw
    stripped = raw.strip()
    if "\n" not in stripped and len(stripped) < 512 and Path(stripped).exists():
        return str(_confine_path(stripped))
    return raw


def _tool_prove_recipe(args: dict[str, Any], use_rust: bool) -> dict[str, Any]:
    cbc_val: str | Path | dict[str, Any] | None = None
    if args.get("cbc_path"):
        cbc_val = _confine_path(str(args["cbc_path"]))
    elif args.get("cbc") is not None:
        raw_cbc = args["cbc"]
        cbc_val = (
            dict(raw_cbc)
            if isinstance(raw_cbc, dict)
            else _confine_optional_inline_path(str(raw_cbc))
        )
    raw_variant = args.get("variant")
    variant_val = dict(raw_variant) if isinstance(raw_variant, dict) else None
    target_platform = str(args.get("target_platform") or "linux-64")
    raw_bp = args.get("build_platform")
    build_platform = str(raw_bp) if raw_bp else None

    if "manifest" in args and isinstance(args["manifest"], dict):
        manifest_obj = dict(args["manifest"])
        if manifest_obj.get("meta_yaml_path"):
            _confine_path(str(manifest_obj["meta_yaml_path"]))
        if manifest_obj.get("cbc_path"):
            _confine_path(str(manifest_obj["cbc_path"]))
        if isinstance(manifest_obj.get("meta_yaml"), str):
            manifest_obj["meta_yaml"] = _confine_optional_inline_path(manifest_obj["meta_yaml"])
        if isinstance(manifest_obj.get("cbc"), str):
            manifest_obj["cbc"] = _confine_optional_inline_path(manifest_obj["cbc"])
        source: dict[str, Any] | str | Path = manifest_obj
    elif args.get("meta_yaml_path"):
        path = _confine_path(str(args["meta_yaml_path"]))
        if path.is_dir() and (path / "meta.yaml").is_file():
            path = _confine_path(str(path / "meta.yaml"))
        source = path
    elif args.get("meta_yaml") is not None:
        source = _confine_optional_inline_path(str(args["meta_yaml"]))
    else:
        raise ValueError("prove_recipe requires 'manifest', 'meta_yaml', or 'meta_yaml_path'")

    return prove_recipe(
        source,
        cbc=cbc_val,
        variant=variant_val,
        target_platform=target_platform,
        build_platform=build_platform,
        use_conda_build_api=bool(args.get("use_conda_build_api", False)),
        use_rust=use_rust,
    )


def _tool_prove_payload(args: dict[str, Any], use_rust: bool) -> dict[str, Any]:
    if "arena_path" in args:
        raise ValueError("REJECTED_EXTERNAL_ARENA_PATH")
    profile = str(args.get("profile") or "auto")
    raw_max = args.get("max_archive_bytes")
    max_archive_bytes = int(raw_max) if raw_max is not None else MAX_ARCHIVE_BYTES
    raw_ratio = args.get("max_expansion_ratio")
    max_expansion_ratio = int(raw_ratio) if raw_ratio is not None else MAX_EXPANSION_RATIO
    verify_variant = bool(args.get("verify_variant", False))

    if "payload" in args and isinstance(args["payload"], dict):
        payload_obj = dict(args["payload"])
        if "arena_path" in payload_obj:
            raise ValueError("REJECTED_EXTERNAL_ARENA_PATH")
        if payload_obj.get("archive_path"):
            payload_obj["archive_path"] = str(_confine_path(str(payload_obj["archive_path"])))
        return prove_payload(
            payload_obj,
            profile=profile,
            max_archive_bytes=max_archive_bytes,
            max_expansion_ratio=max_expansion_ratio,
            verify_variant=verify_variant,
            use_rust=use_rust,
        )
    if not args.get("archive_path"):
        raise ValueError("prove_payload requires 'payload' or 'archive_path'")
    return prove_payload(
        _confine_path(str(args["archive_path"])),
        forbidden_prefixes=[str(x) for x in args.get("forbidden_prefixes", [])],
        declared_run_exports=[str(x) for x in args.get("declared_run_exports", [])],
        source_date_epoch=int(args.get("source_date_epoch", -1)),
        profile=profile,
        max_archive_bytes=max_archive_bytes,
        max_expansion_ratio=max_expansion_ratio,
        verify_variant=verify_variant,
        use_rust=use_rust,
    )


def _tool_autopsy_build(args: dict[str, Any], use_rust: bool) -> dict[str, Any]:
    matrix_cells = [dict(c) for c in args.get("matrix_cells", [])]
    raw_events = args.get("events")
    events = [dict(e) for e in raw_events] if isinstance(raw_events, list) else None
    build_succeeded = bool(args.get("build_succeeded", False))
    raw_max = args.get("max_log_bytes")
    max_log_bytes = int(raw_max) if raw_max is not None else MAX_LOG_BYTES
    if args.get("log_path") and not args.get("log_text"):
        source: str | Path = _confine_path(str(args["log_path"]))
    else:
        source = str(args.get("log_text", ""))
    return autopsy_build(
        source,
        matrix_cells=matrix_cells,
        events=events,
        build_succeeded=build_succeeded,
        max_log_bytes=max_log_bytes,
        use_rust=use_rust,
    )


def _tool_prove_revdep(args: dict[str, Any], use_rust: bool) -> dict[str, Any]:
    return prove_revdep(dict(args["manifest"]), use_rust=use_rust)


def _tool_notarize_release(args: dict[str, Any], use_rust: bool) -> dict[str, Any]:
    return notarize_release(dict(args["manifest"]), use_rust=use_rust)


def _confine_bisect_side(side: Any) -> Any:
    if isinstance(side, dict):
        if "arena_path" in side:
            raise ValueError("REJECTED_EXTERNAL_ARENA_PATH")
        side_copy = dict(side)
        if side_copy.get("archive_path"):
            side_copy["archive_path"] = str(_confine_path(str(side_copy["archive_path"])))
        return side_copy
    if isinstance(side, str):
        return str(_confine_path(side))
    return side


def _confine_waves_items(items: list[Any]) -> list[Any]:
    out: list[Any] = []
    for item in items:
        if isinstance(item, str):
            out.append(str(_confine_path(item)))
        elif isinstance(item, dict):
            d = dict(item)
            if isinstance(d.get("meta_yaml"), str):
                d["meta_yaml"] = _confine_optional_inline_path(d["meta_yaml"])
            if isinstance(d.get("cbc"), str):
                d["cbc"] = _confine_optional_inline_path(d["cbc"])
            out.append(d)
        else:
            out.append(item)
    return out


def _tool_prove_dlopen(args: dict[str, Any], use_rust: bool) -> dict[str, Any]:
    if "arena_path" in args:
        raise ValueError("REJECTED_EXTERNAL_ARENA_PATH")
    raw_exp = args.get("declared_run_exports")
    exports = [str(x) for x in raw_exp] if isinstance(raw_exp, list) else None
    raw_allow = args.get("dlopen_allowlist")
    allowlist = [str(x) for x in raw_allow] if isinstance(raw_allow, list) else None
    raw_top = args.get("allow_top_patterns")
    top_pats = [str(x) for x in raw_top] if isinstance(raw_top, list) else None
    exclude_tests = bool(args.get("exclude_tests", False))
    raw_max = args.get("max_archive_bytes")
    max_arc = int(raw_max) if raw_max is not None else MAX_ARCHIVE_BYTES
    raw_rat = args.get("max_expansion_ratio")
    max_rat = int(raw_rat) if raw_rat is not None else MAX_EXPANSION_RATIO

    if "payload" in args and isinstance(args["payload"], dict):
        payload_obj = dict(args["payload"])
        if "arena_path" in payload_obj:
            raise ValueError("REJECTED_EXTERNAL_ARENA_PATH")
        if payload_obj.get("archive_path"):
            payload_obj["archive_path"] = str(_confine_path(str(payload_obj["archive_path"])))
        return prove_dlopen(
            payload_obj,
            declared_run_exports=exports,
            dlopen_allowlist=allowlist,
            allow_top_patterns=top_pats,
            exclude_tests=exclude_tests,
            max_archive_bytes=max_arc,
            max_expansion_ratio=max_rat,
            use_rust=use_rust,
        )
    if not args.get("archive_path"):
        raise ValueError("prove_dlopen requires 'payload' or 'archive_path'")
    return prove_dlopen(
        _confine_path(str(args["archive_path"])),
        declared_run_exports=exports,
        dlopen_allowlist=allowlist,
        allow_top_patterns=top_pats,
        exclude_tests=exclude_tests,
        max_archive_bytes=max_arc,
        max_expansion_ratio=max_rat,
        use_rust=use_rust,
    )


def _tool_prove_freethread(args: dict[str, Any], use_rust: bool) -> dict[str, Any]:
    if "arena_path" in args:
        raise ValueError("REJECTED_EXTERNAL_ARENA_PATH")
    target_abi = str(args.get("target_abi") or "auto")
    allow_abi3t = bool(args.get("allow_pep803_abi3t", False))
    allow_borrowed = bool(args.get("allow_borrowed_ref_apis", False))
    raw_max = args.get("max_archive_bytes")
    max_arc = int(raw_max) if raw_max is not None else MAX_ARCHIVE_BYTES
    raw_rat = args.get("max_expansion_ratio")
    max_rat = int(raw_rat) if raw_rat is not None else MAX_EXPANSION_RATIO

    if "payload" in args and isinstance(args["payload"], dict):
        payload_obj = dict(args["payload"])
        if "arena_path" in payload_obj:
            raise ValueError("REJECTED_EXTERNAL_ARENA_PATH")
        if payload_obj.get("archive_path"):
            payload_obj["archive_path"] = str(_confine_path(str(payload_obj["archive_path"])))
        return prove_freethread(
            payload_obj,
            target_abi=target_abi,
            allow_pep803_abi3t=allow_abi3t,
            allow_borrowed_ref_apis=allow_borrowed,
            max_archive_bytes=max_arc,
            max_expansion_ratio=max_rat,
            use_rust=use_rust,
        )
    if not args.get("archive_path"):
        raise ValueError("prove_freethread requires 'payload' or 'archive_path'")
    return prove_freethread(
        _confine_path(str(args["archive_path"])),
        target_abi=target_abi,
        allow_pep803_abi3t=allow_abi3t,
        allow_borrowed_ref_apis=allow_borrowed,
        max_archive_bytes=max_arc,
        max_expansion_ratio=max_rat,
        use_rust=use_rust,
    )


def _tool_prove_waves(args: dict[str, Any], use_rust: bool) -> dict[str, Any]:
    cbc_val: str | Path | dict[str, Any] | None = None
    if args.get("cbc_path"):
        cbc_val = _confine_path(str(args["cbc_path"]))
    elif args.get("cbc") is not None:
        raw_cbc = args["cbc"]
        cbc_val = (
            dict(raw_cbc)
            if isinstance(raw_cbc, dict)
            else _confine_optional_inline_path(str(raw_cbc))
        )
    target_platform = str(args.get("target_platform") or "linux-64")
    req_ft = bool(args.get("require_freethread_pairs", False))
    use_cb = bool(args.get("use_conda_build_api", False))

    if args.get("buildout_path"):
        source: dict[str, Any] | list[Any] | Path = _confine_path(str(args["buildout_path"]))
    elif isinstance(args.get("buildout"), dict):
        b_copy = dict(args["buildout"])
        if isinstance(b_copy.get("recipes"), list):
            b_copy["recipes"] = _confine_waves_items(b_copy["recipes"])
        if isinstance(b_copy.get("cbc"), str):
            b_copy["cbc"] = _confine_optional_inline_path(b_copy["cbc"])
        source = b_copy
    elif isinstance(args.get("buildout"), list):
        source = _confine_waves_items(args["buildout"])
    else:
        raise ValueError("prove_waves requires 'buildout' or 'buildout_path'")

    return prove_waves(
        source,
        cbc=cbc_val,
        target_platform=target_platform,
        require_freethread_pairs=req_ft,
        use_conda_build_api=use_cb,
        use_rust=use_rust,
    )


def _tool_prove_script(args: dict[str, Any], use_rust: bool) -> dict[str, Any]:
    dialect = str(args.get("dialect") or "auto")
    script_name = str(args.get("script_name") or "")
    allow_net = bool(args.get("allow_network", False))
    if isinstance(args.get("manifest"), dict):
        source: str | Path | dict[str, Any] = dict(args["manifest"])
    elif args.get("script_path"):
        source = _confine_path(str(args["script_path"]))
    elif args.get("script_text") is not None:
        source = str(args["script_text"])
    else:
        raise ValueError("prove_script requires 'manifest', 'script_path', or 'script_text'")
    return prove_script(
        source,
        dialect=dialect,
        script_name=script_name,
        allow_network=allow_net,
        use_rust=use_rust,
    )


def _tool_bisect_builds(args: dict[str, Any], use_rust: bool) -> dict[str, Any]:
    if "arena_path" in args:
        raise ValueError("REJECTED_EXTERNAL_ARENA_PATH")
    policy = str(args.get("policy") or "allow_q1")
    raw_pfx = args.get("build_prefixes")
    prefixes = [str(p) for p in raw_pfx] if isinstance(raw_pfx, list) else None
    ignore_sig = bool(args.get("ignore_code_signatures", False))
    raw_max = args.get("max_archive_bytes")
    max_arc = int(raw_max) if raw_max is not None else MAX_ARCHIVE_BYTES
    raw_rat = args.get("max_expansion_ratio")
    max_rat = int(raw_rat) if raw_rat is not None else MAX_EXPANSION_RATIO

    if isinstance(args.get("manifest"), dict):
        m_obj = dict(args["manifest"])
        if "arena_path" in m_obj:
            raise ValueError("REJECTED_EXTERNAL_ARENA_PATH")
        if "left" in m_obj:
            m_obj["left"] = _confine_bisect_side(m_obj["left"])
        if "right" in m_obj:
            m_obj["right"] = _confine_bisect_side(m_obj["right"])
        return bisect_builds(
            m_obj,
            policy=policy,
            build_prefixes=prefixes,
            ignore_code_signatures=ignore_sig,
            max_archive_bytes=max_arc,
            max_expansion_ratio=max_rat,
            use_rust=use_rust,
        )
    left_src: Path | dict[str, Any]
    right_src: Path | dict[str, Any]
    if args.get("left_path"):
        left_src = _confine_path(str(args["left_path"]))
    elif isinstance(args.get("left"), dict):
        left_src = _confine_bisect_side(args["left"])
    else:
        raise ValueError("bisect_builds requires 'manifest', or 'left'/'left_path'")

    if args.get("right_path"):
        right_src = _confine_path(str(args["right_path"]))
    elif isinstance(args.get("right"), dict):
        right_src = _confine_bisect_side(args["right"])
    else:
        raise ValueError("bisect_builds requires 'manifest', or 'right'/'right_path'")

    return bisect_builds(
        left_src,
        right_src,
        policy=policy,
        build_prefixes=prefixes,
        ignore_code_signatures=ignore_sig,
        max_archive_bytes=max_arc,
        max_expansion_ratio=max_rat,
        use_rust=use_rust,
    )


def _tool_certify_lifecycle(args: dict[str, Any], use_rust: bool) -> dict[str, Any]:
    bundle = dict(args["bundle"])
    rec = bundle.get("recipe")
    if isinstance(rec, dict):
        rec_copy = dict(rec)
        if rec_copy.get("meta_yaml_path"):
            rec_copy["meta_yaml_path"] = str(_confine_path(str(rec_copy["meta_yaml_path"])))
        if rec_copy.get("cbc_path"):
            rec_copy["cbc_path"] = str(_confine_path(str(rec_copy["cbc_path"])))
        if isinstance(rec_copy.get("meta_yaml"), str):
            rec_copy["meta_yaml"] = _confine_optional_inline_path(rec_copy["meta_yaml"])
        if isinstance(rec_copy.get("cbc"), str):
            rec_copy["cbc"] = _confine_optional_inline_path(rec_copy["cbc"])
        bundle["recipe"] = rec_copy
    pay = bundle.get("payload")
    if isinstance(pay, dict):
        pay_copy = dict(pay)
        if "arena_path" in pay_copy:
            raise ValueError("REJECTED_EXTERNAL_ARENA_PATH")
        if pay_copy.get("archive_path"):
            pay_copy["archive_path"] = str(_confine_path(str(pay_copy["archive_path"])))
        bundle["payload"] = pay_copy
    aut = bundle.get("autopsy")
    if isinstance(aut, dict):
        aut_copy = dict(aut)
        if aut_copy.get("log_path"):
            aut_copy["log_path"] = str(_confine_path(str(aut_copy["log_path"])))
        bundle["autopsy"] = aut_copy
    for opt_arc_key in ("dlopen", "freethread", "sysroot", "pip_bridge", "provenance"):
        opt_val = bundle.get(opt_arc_key)
        if isinstance(opt_val, str):
            bundle[opt_arc_key] = str(_confine_path(opt_val))
        elif isinstance(opt_val, dict):
            opt_copy = dict(opt_val)
            if "arena_path" in opt_copy:
                raise ValueError("REJECTED_EXTERNAL_ARENA_PATH")
            if opt_copy.get("archive_path"):
                opt_copy["archive_path"] = str(_confine_path(str(opt_copy["archive_path"])))
            bundle[opt_arc_key] = opt_copy
    rv1 = bundle.get("recipe_v1")
    if isinstance(rv1, str):
        bundle["recipe_v1"] = _confine_optional_inline_path(rv1)
    elif isinstance(rv1, dict):
        rv1_copy = dict(rv1)
        if isinstance(rv1_copy.get("recipe_yaml"), str):
            rv1_copy["recipe_yaml"] = _confine_optional_inline_path(rv1_copy["recipe_yaml"])
        bundle["recipe_v1"] = rv1_copy
    clb = bundle.get("clobber")
    if isinstance(clb, list):
        bundle["clobber"] = [str(_confine_path(str(x))) for x in clb]
    elif isinstance(clb, dict):
        clb_copy = dict(clb)
        if "arena_path" in clb_copy:
            raise ValueError("REJECTED_EXTERNAL_ARENA_PATH")
        if isinstance(clb_copy.get("outputs"), list):
            clb_copy["outputs"] = [
                str(_confine_path(str(x))) if isinstance(x, str) else x
                for x in clb_copy["outputs"]
            ]
        bundle["clobber"] = clb_copy
    wav = bundle.get("waves")
    if isinstance(wav, str):
        bundle["waves"] = str(_confine_path(wav))
    elif isinstance(wav, list):
        bundle["waves"] = _confine_waves_items(wav)
    elif isinstance(wav, dict):
        wav_copy = dict(wav)
        if wav_copy.get("buildout_path"):
            wav_copy["buildout_path"] = str(_confine_path(str(wav_copy["buildout_path"])))
        if wav_copy.get("cbc_path"):
            wav_copy["cbc_path"] = str(_confine_path(str(wav_copy["cbc_path"])))
        if isinstance(wav_copy.get("cbc"), str):
            wav_copy["cbc"] = _confine_optional_inline_path(wav_copy["cbc"])
        if isinstance(wav_copy.get("recipes"), list):
            wav_copy["recipes"] = _confine_waves_items(wav_copy["recipes"])
        bundle["waves"] = wav_copy
    scr = bundle.get("script")
    if isinstance(scr, str):
        bundle["script"] = _confine_optional_inline_path(scr)
    elif isinstance(scr, dict):
        scr_copy = dict(scr)
        if scr_copy.get("script_path"):
            scr_copy["script_path"] = str(_confine_path(str(scr_copy["script_path"])))
        bundle["script"] = scr_copy
    bis = bundle.get("bisect")
    if isinstance(bis, dict):
        bis_copy = dict(bis)
        if "arena_path" in bis_copy:
            raise ValueError("REJECTED_EXTERNAL_ARENA_PATH")
        if bis_copy.get("left_path"):
            bis_copy["left_path"] = str(_confine_path(str(bis_copy["left_path"])))
        if bis_copy.get("right_path"):
            bis_copy["right_path"] = str(_confine_path(str(bis_copy["right_path"])))
        if "left" in bis_copy:
            bis_copy["left"] = _confine_bisect_side(bis_copy["left"])
        if "right" in bis_copy:
            bis_copy["right"] = _confine_bisect_side(bis_copy["right"])
        bundle["bisect"] = bis_copy
    return certify_lifecycle(bundle, use_rust=use_rust)


def _tool_prove_sysroot(args: dict[str, Any], use_rust: bool) -> dict[str, Any]:
    if "arena_path" in args:
        raise ValueError("REJECTED_EXTERNAL_ARENA_PATH")
    declared_glibc = str(args.get("declared_glibc") or "")
    declared_osx = str(args.get("declared_osx") or "")
    declared_cuda = str(args.get("declared_cuda") or "")
    target_subdir = str(args.get("target_subdir") or "")
    if "payload" in args and isinstance(args["payload"], dict):
        payload_obj = dict(args["payload"])
        if "arena_path" in payload_obj:
            raise ValueError("REJECTED_EXTERNAL_ARENA_PATH")
        if payload_obj.get("archive_path"):
            payload_obj["archive_path"] = str(_confine_path(str(payload_obj["archive_path"])))
        return prove_sysroot(
            payload_obj,
            declared_glibc=declared_glibc,
            declared_osx=declared_osx,
            declared_cuda=declared_cuda,
            target_subdir=target_subdir,
            use_rust=use_rust,
        )
    if not args.get("archive_path"):
        raise ValueError("prove_sysroot requires 'payload' or 'archive_path'")
    return prove_sysroot(
        _confine_path(str(args["archive_path"])),
        declared_glibc=declared_glibc,
        declared_osx=declared_osx,
        declared_cuda=declared_cuda,
        target_subdir=target_subdir,
        use_rust=use_rust,
    )


def _tool_prove_pip_bridge(args: dict[str, Any], use_rust: bool) -> dict[str, Any]:
    if "arena_path" in args:
        raise ValueError("REJECTED_EXTERNAL_ARENA_PATH")
    python_min = str(args.get("python_min") or "")
    strict_record = bool(args.get("strict_record", True))
    if "payload" in args and isinstance(args["payload"], dict):
        payload_obj = dict(args["payload"])
        if "arena_path" in payload_obj:
            raise ValueError("REJECTED_EXTERNAL_ARENA_PATH")
        if payload_obj.get("archive_path"):
            payload_obj["archive_path"] = str(_confine_path(str(payload_obj["archive_path"])))
        return prove_pip_bridge(
            payload_obj,
            python_min=python_min,
            strict_record=strict_record,
            use_rust=use_rust,
        )
    if not args.get("archive_path"):
        raise ValueError("prove_pip_bridge requires 'payload' or 'archive_path'")
    return prove_pip_bridge(
        _confine_path(str(args["archive_path"])),
        python_min=python_min,
        strict_record=strict_record,
        use_rust=use_rust,
    )


def _tool_prove_recipe_v1(args: dict[str, Any], use_rust: bool) -> dict[str, Any]:
    raw_plats = args.get("platforms")
    plats = [str(p) for p in raw_plats] if isinstance(raw_plats, list) else None
    legacy = args.get("legacy_meta_yaml")
    if isinstance(legacy, str):
        legacy = _confine_optional_inline_path(legacy)
    if isinstance(args.get("manifest"), dict):
        source: dict[str, Any] | str | Path = dict(args["manifest"])
    elif args.get("recipe_path"):
        source = _confine_path(str(args["recipe_path"]))
    elif args.get("recipe_yaml") is not None:
        source = _confine_optional_inline_path(str(args["recipe_yaml"]))
    else:
        raise ValueError("prove_recipe_v1 requires 'manifest', 'recipe_path', or 'recipe_yaml'")
    return prove_recipe_v1(
        source,
        legacy_meta_yaml=legacy,
        platforms=plats,
        use_rust=use_rust,
    )


def _tool_prove_clobber(args: dict[str, Any], use_rust: bool) -> dict[str, Any]:
    if "arena_path" in args:
        raise ValueError("REJECTED_EXTERNAL_ARENA_PATH")
    raw_pfx = args.get("prefix_files")
    pfx = [str(x) for x in raw_pfx] if isinstance(raw_pfx, list) else None
    raw_globs = args.get("ignore_globs")
    globs = [str(x) for x in raw_globs] if isinstance(raw_globs, list) else None
    if isinstance(args.get("manifest"), dict):
        m_obj = dict(args["manifest"])
        if "arena_path" in m_obj:
            raise ValueError("REJECTED_EXTERNAL_ARENA_PATH")
        if isinstance(m_obj.get("outputs"), list):
            m_obj["outputs"] = [
                str(_confine_path(str(x))) if isinstance(x, str) else x
                for x in m_obj["outputs"]
            ]
        return prove_clobber(m_obj, prefix_files=pfx, ignore_globs=globs, use_rust=use_rust)
    if isinstance(args.get("outputs"), list):
        outs: list[Path | str] = [_confine_path(str(x)) for x in args["outputs"]]
        return prove_clobber(outs, prefix_files=pfx, ignore_globs=globs, use_rust=use_rust)
    raise ValueError("prove_clobber requires 'manifest' or 'outputs'")


def _tool_prove_provenance(args: dict[str, Any], use_rust: bool) -> dict[str, Any]:
    if "arena_path" in args:
        raise ValueError("REJECTED_EXTERNAL_ARENA_PATH")
    declared_license = str(args.get("declared_license") or "")
    if isinstance(args.get("manifest"), dict):
        m_obj = dict(args["manifest"])
        if "arena_path" in m_obj:
            raise ValueError("REJECTED_EXTERNAL_ARENA_PATH")
        if m_obj.get("archive_path"):
            m_obj["archive_path"] = str(_confine_path(str(m_obj["archive_path"])))
        return prove_provenance(m_obj, declared_license=declared_license, use_rust=use_rust)
    if not args.get("archive_path"):
        raise ValueError("prove_provenance requires 'manifest' or 'archive_path'")
    return prove_provenance(
        _confine_path(str(args["archive_path"])),
        declared_license=declared_license,
        use_rust=use_rust,
    )


def _tool_doctor(_args: dict[str, Any], use_rust: bool) -> dict[str, Any]:
    return doctor_status(use_rust=use_rust)


_TOOL_HANDLERS = {
    "pkg_probatio_prove_recipe": _tool_prove_recipe,
    "pkg_probatio_prove_payload": _tool_prove_payload,
    "pkg_probatio_autopsy_build": _tool_autopsy_build,
    "pkg_probatio_prove_revdep": _tool_prove_revdep,
    "pkg_probatio_notarize_release": _tool_notarize_release,
    "pkg_probatio_certify_lifecycle": _tool_certify_lifecycle,
    "pkg_probatio_doctor": _tool_doctor,
    "pkg_probatio_prove_dlopen": _tool_prove_dlopen,
    "pkg_probatio_prove_freethread": _tool_prove_freethread,
    "pkg_probatio_prove_waves": _tool_prove_waves,
    "pkg_probatio_prove_script": _tool_prove_script,
    "pkg_probatio_bisect_builds": _tool_bisect_builds,
    "pkg_probatio_prove_sysroot": _tool_prove_sysroot,
    "pkg_probatio_prove_pip_bridge": _tool_prove_pip_bridge,
    "pkg_probatio_prove_recipe_v1": _tool_prove_recipe_v1,
    "pkg_probatio_prove_clobber": _tool_prove_clobber,
    "pkg_probatio_prove_provenance": _tool_prove_provenance,
}


def handle_request(req: dict[str, Any]) -> dict[str, Any]:
    """Dispatch a single JSON-RPC 2.0 MCP request."""
    req_id = req.get("id")
    if req.get("jsonrpc") != "2.0":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32600, "message": "Invalid Request: jsonrpc must be '2.0'"},
        }
    method = str(req.get("method", ""))
    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": "2024-11-05",
                "serverInfo": {"name": "pkg-probatio", "version": "0.3.0"},
                "capabilities": {"tools": {}},
            },
        }
    if method == "notifications/initialized":
        return {"jsonrpc": "2.0", "id": req_id, "result": {}}
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS}}
    if method == "tools/call":
        params = dict(req.get("params") or {})
        tool_name = str(params.get("name", ""))
        raw_args = params.get("arguments") or {}
        if not isinstance(raw_args, dict):
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32602, "message": "Invalid params: arguments must be an object"},
            }
        tool_args = dict(raw_args)
        handler = _TOOL_HANDLERS.get(tool_name)
        if handler is None:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {
                    "code": -32602,
                    "message": _sanitize_error_message(f"Unknown tool: {tool_name}"),
                },
            }
        if _has_nul_in_log_text(tool_args) or value_has_bidi_or_nul(
            tool_args, skip_key="log_text"
        ):
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32000, "message": "REJECTED_BIDI_OR_NUL"},
            }
        try:
            res = handler(tool_args, bool(tool_args.get("use_rust", True)))
            wire = _compact_wire_payload(res)
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"content": [{"type": "text", "text": wire}]},
            }
        except (ValueError, KeyError, FileNotFoundError, OSError) as exc:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32000, "message": _sanitize_error_message(str(exc))},
            }
    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {
            "code": -32601,
            "message": _sanitize_error_message(f"Method not found: {method}"),
        },
    }


def _self_test_notary_fixture() -> dict[str, Any]:
    receipts = {
        stage: f"{idx + 1:064x}"
        for idx, stage in enumerate(
            (
                "RECIPE_SOLVED",
                "ENV_ISOLATED",
                "BUILD_CLEAN",
                "PAYLOAD_RELOCATED",
                "STERILE_REVDEP_GREEN",
                "VCS_TARBALL_PARITY",
                "REVIEW_APPROVED",
                "CHANNEL_DISTRIBUTED",
            )
        )
    }
    links = build_stage_chain(receipts)
    a_fp = key_fingerprint("approver-pub-1")
    b_fp = key_fingerprint("builder-pub-1")
    art_sha = "a" * 64
    ephemeral_key = os.urandom(16).hex()
    sig = sign_approval_token(
        secret_key=ephemeral_key,
        pkg_name="demo",
        version="1.0.0",
        artifact_sha256=art_sha,
        chain_head_h7=links[6]["chain_hash"],
        src_channel="staging",
        dst_channel="stable",
        expiry_epoch=2000,
        approver_id="release-mgr",
        approver_key_fp=a_fp,
    )
    return {
        "pkg_name": "demo",
        "version": "1.0.0",
        "artifact_sha256": art_sha,
        "vcs_tree": {"src/lib.py": "x = 1\n"},
        "tarball_tree": {"src/lib.py": "x = 1\n", "PKG-INFO": "Name: demo\n"},
        "stage_links": links,
        "approval": {
            "builder_id": "ci-builder",
            "builder_key_fp": b_fp,
            "approver_id": "release-mgr",
            "approver_key_fp": a_fp,
            "secret_key": ephemeral_key,
            "src_channel": "staging",
            "dst_channel": "stable",
            "expiry_epoch": 2000,
            "now_epoch": 1500,
            "signature": sig,
        },
    }


def _self_test_calls(notary_manifest: dict[str, Any]) -> list[tuple[str, dict[str, Any]]]:
    sample_member = {
        "path": "pkg/mod.py",
        "kind": "file",
        "mode": 0o644,
        "uid": 0,
        "gid": 0,
        "mtime": 0,
        "data_hex": b"x = 1\n".hex(),
        "extra_scan_hex": "",
    }
    recipe_m = {"name": "demo", "requirements": {"run": ["zlib >=1.2,<2.0"]}}
    return [
        ("pkg_probatio_prove_recipe", {"manifest": recipe_m}),
        (
            "pkg_probatio_prove_payload",
            {"payload": {"members": [sample_member], "forbidden_prefixes": ["/opt/bld/slot"]}},
        ),
        (
            "pkg_probatio_autopsy_build",
            {
                "log_text": "src/a.c:2:10: fatal error: a.h: No such file or directory\n",
                "matrix_cells": [
                    {"cell_id": "f1", "coords": {"os": "linux"}, "failed": True},
                    {"cell_id": "p1", "coords": {"os": "macos"}, "failed": False},
                ],
            },
        ),
        (
            "pkg_probatio_prove_revdep",
            {
                "manifest": {
                    "prev_surface": {"api": {"exports": {"run": "()->int"}}},
                    "cand_surface": {"api": {"exports": {"run": "()->int"}}},
                    "revdeps": [
                        {"consumer_id": "app", "demands": {"api": {"exports": {"run": "()->int"}}}}
                    ],
                }
            },
        ),
        ("pkg_probatio_notarize_release", {"manifest": notary_manifest}),
        (
            "pkg_probatio_certify_lifecycle",
            {
                "bundle": {
                    "pkg_name": "demo",
                    "version": "1.0.0",
                    "recipe": recipe_m,
                    "autopsy": {"log_text": "", "matrix_cells": []},
                    "payload": {"members": [sample_member]},
                    "revdep": {},
                    "notary": notary_manifest,
                }
            },
        ),
        ("pkg_probatio_doctor", {}),
        ("pkg_probatio_prove_dlopen", {"payload": {"members": [sample_member]}}),
        ("pkg_probatio_prove_freethread", {"payload": {"members": [sample_member]}}),
        (
            "pkg_probatio_prove_waves",
            {
                "buildout": {
                    "recipes": [
                        {"name": "base", "version": "1.0.0"},
                        {
                            "name": "app",
                            "version": "1.0.0",
                            "requirements": {"run": ["base >=1.0"]},
                        },
                    ]
                }
            },
        ),
        (
            "pkg_probatio_prove_script",
            {"script_text": "#!/usr/bin/env bash\nset -euo pipefail\necho ok\n"},
        ),
        (
            "pkg_probatio_bisect_builds",
            {
                "left": {"members": [sample_member]},
                "right": {"members": [sample_member]},
                "policy": "allow_q1",
            },
        ),
        ("pkg_probatio_prove_sysroot", {"payload": {"members": [sample_member]}}),
        (
            "pkg_probatio_prove_pip_bridge",
            {
                "payload": {
                    "members": [
                        {
                            "path": "site-packages/demo/__init__.py",
                            "kind": "file",
                            "mode": 0o644,
                            "data_hex": b"x = 1\n".hex(),
                        },
                        {
                            "path": "site-packages/demo-1.0.0.dist-info/METADATA",
                            "kind": "file",
                            "mode": 0o644,
                            "data_hex": (
                                b"Metadata-Version: 2.1\nName: demo\nVersion: 1.0.0\n".hex()
                            ),
                        },
                        {
                            "path": "site-packages/demo-1.0.0.dist-info/WHEEL",
                            "kind": "file",
                            "mode": 0o644,
                            "data_hex": (
                                b"Wheel-Version: 1.0\nRoot-Is-Purelib: true\nTag: py3-none-any\n"
                            ).hex(),
                        },
                        {
                            "path": "site-packages/demo-1.0.0.dist-info/RECORD",
                            "kind": "file",
                            "mode": 0o644,
                            "data_hex": b"".hex(),
                        },
                    ],
                    "conda_name": "demo",
                    "conda_subdir": "noarch",
                    "conda_noarch": "python",
                    "conda_depends": ["python >=3.10"],
                },
                "strict_record": False,
            },
        ),
        (
            "pkg_probatio_prove_recipe_v1",
            {
                "recipe_yaml": (
                    "schema_version: 1\npackage:\n  name: demo\n  version: 1.0.0\n"
                    "requirements:\n  run:\n    - zlib >=1.2\n"
                )
            },
        ),
        (
            "pkg_probatio_prove_clobber",
            {"manifest": {"outputs": [{"name": "demo", "members": [sample_member]}]}},
        ),
        (
            "pkg_probatio_prove_provenance",
            {
                "manifest": {
                    "declared_license": "MIT",
                    "members": [
                        sample_member,
                        {
                            "path": "info/licenses/LICENSE",
                            "kind": "file",
                            "mode": 0o644,
                            "data_hex": (
                                b"MIT License\n\n"
                                b"Permission is hereby granted, free of charge, to any person "
                                b"obtaining a copy of this software.\n"
                            ).hex(),
                        },
                    ],
                }
            },
        ),
    ]


def run_self_test() -> int:
    """Exercise initialize, tools/list, and all 17 MCP tools within <= 8,000 chars."""
    init_r = handle_request({"jsonrpc": "2.0", "id": 1, "method": "initialize"})
    list_r = handle_request({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
    tools = list_r["result"]["tools"]
    tools_wire = json.dumps(list_r, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    calls = _self_test_calls(_self_test_notary_fixture())
    all_ok = (
        init_r["result"]["serverInfo"]["name"] == "pkg-probatio"
        and len(tools) == 17
        and len(tools_wire) <= MAX_WIRE_CHARS
    )
    for idx, (tname, targs) in enumerate(calls, start=3):
        resp = handle_request(
            {
                "jsonrpc": "2.0",
                "id": idx,
                "method": "tools/call",
                "params": {"name": tname, "arguments": targs},
            }
        )
        text = resp["result"]["content"][0]["text"]
        decoded = json.loads(text)
        is_white = tname == "pkg_probatio_doctor" or decoded.get("verdict") == "WHITE"
        if len(text) > MAX_WIRE_CHARS or not decoded.get("ok") or not is_white:
            all_ok = False
    print(json.dumps({"ok": all_ok, "tools": len(tools)}, sort_keys=True))
    return 0 if all_ok else 1


def serve_stdio() -> int:
    """Serve newline-delimited JSON-RPC 2.0 requests on stdin with 4 MiB guard."""
    while True:
        raw_line = sys.stdin.buffer.readline(MAX_STDIN_BYTES + 1)
        if not raw_line:
            break
        try:
            check_payload_size(raw_line, max_bytes=MAX_STDIN_BYTES, label="mcp_stdin")
            text = raw_line.decode("utf-8").strip()
            if not text:
                continue
            if "\x00" in text:
                raise ValueError("REJECTED_BIDI_OR_NUL")
            parsed_req = json.loads(text)
            if not isinstance(parsed_req, dict):
                resp = {
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {"code": -32600, "message": "Invalid Request: expected JSON object"},
                }
            else:
                resp = handle_request(parsed_req)
        except (ValueError, json.JSONDecodeError) as exc:
            resp = {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32001, "message": _sanitize_error_message(str(exc))},
            }
        sys.stdout.write(json.dumps(resp, sort_keys=True) + "\n")
        sys.stdout.flush()
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    """Entrypoint for pkg-probatio-mcp."""
    parser = argparse.ArgumentParser(prog="pkg-probatio-mcp")
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args(list(argv) if argv is not None else None)
    if args.self_test:
        return run_self_test()
    return serve_stdio()


if __name__ == "__main__":
    raise SystemExit(main())
