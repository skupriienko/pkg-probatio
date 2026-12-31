"""Command-line interface for pkg-probatio."""

from __future__ import annotations

import argparse
import json
import os
import stat
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from pkg_probatio.build_autopsy import autopsy_build, window_build_log
from pkg_probatio.conda_adapter import normalize_variant_override, render_conda_recipe
from pkg_probatio.contracts import (
    MAX_ARCHIVE_BYTES,
    MAX_EXPANSION_RATIO,
    MAX_LOG_BYTES,
    MAX_STDIN_BYTES,
    check_payload_size,
    sanitize_text_fail_closed,
)
from pkg_probatio.dlopen_lattice import prove_dlopen
from pkg_probatio.freethread_abi import prove_freethread
from pkg_probatio.payload_closure import prove_payload
from pkg_probatio.pip_bridge import prove_pip_bridge
from pkg_probatio.pipeline import certify_lifecycle
from pkg_probatio.provenance_audit import prove_provenance
from pkg_probatio.quotient_bisect import bisect_builds
from pkg_probatio.recipe_galois import normalize_recipe_manifest, prove_recipe
from pkg_probatio.recipe_v1_parity import prove_recipe_v1
from pkg_probatio.release_notary import notarize_release
from pkg_probatio.report import render_ascii_dossier, render_html_dossier, render_svg_dossier
from pkg_probatio.revdep_regress import prove_revdep
from pkg_probatio.rust_bridge import doctor_status
from pkg_probatio.script_hermetic import prove_script
from pkg_probatio.split_clobber import prove_clobber
from pkg_probatio.sysroot_floor import prove_sysroot
from pkg_probatio.wave_pinch import prove_waves


def _require_regular_file(path: Path) -> os.stat_result:
    st = path.stat()
    if not stat.S_ISREG(st.st_mode):
        raise ValueError(f"REJECTED_NON_REGULAR_FILE: {path}")
    return st


def _read_text_source(
    target: str,
    *,
    allow_bidi: bool = False,
    max_bytes: int = MAX_STDIN_BYTES,
) -> str:
    if target == "-":
        raw_bytes = sys.stdin.buffer.read(max_bytes + 1)
        check_payload_size(raw_bytes, max_bytes=max_bytes, label="stdin")
    else:
        path = Path(target)
        st = _require_regular_file(path)
        st_size = st.st_size
        if st_size > max_bytes:
            raise ValueError(
                f"PAYLOAD_TOO_LARGE: {path} ({st_size} bytes > {max_bytes} bytes)"
            )
        raw_bytes = path.read_bytes()
        check_payload_size(raw_bytes, max_bytes=max_bytes, label=str(path))
    if allow_bidi:
        if b"\x00" in raw_bytes:
            raise ValueError("REJECTED_BIDI_OR_NUL in log input")
        return raw_bytes.decode("utf-8", errors="replace")
    raw = raw_bytes.decode("utf-8")
    return sanitize_text_fail_closed(raw, max_bytes=max_bytes, label=target)


def _read_json_source(
    target: str,
    *,
    allow_bidi: bool = False,
    max_bytes: int = MAX_STDIN_BYTES,
) -> dict[str, Any]:
    text = _read_text_source(target, allow_bidi=allow_bidi, max_bytes=max_bytes)
    parsed = json.loads(text)
    if not isinstance(parsed, dict):
        raise ValueError("expected JSON object root")
    return parsed


def _read_json_or_list_source(
    target: str,
    *,
    allow_bidi: bool = False,
    max_bytes: int = MAX_STDIN_BYTES,
) -> dict[str, Any] | list[Any]:
    text = _read_text_source(target, allow_bidi=allow_bidi, max_bytes=max_bytes)
    parsed = json.loads(text)
    if not isinstance(parsed, dict | list):
        raise ValueError("expected JSON object or array root")
    return parsed


def _resolve_recipe_path(target: str) -> Path:
    path = Path(target)
    st = path.stat()
    if stat.S_ISDIR(st.st_mode):
        meta = path / "meta.yaml"
        if not meta.exists():
            raise FileNotFoundError(f"meta.yaml not found in recipe directory: {target}")
        _require_regular_file(meta)
        return meta
    _require_regular_file(path)
    return path


def _resolve_cbc_arg(raw: str) -> Path | dict[str, Any] | None:
    if not raw:
        return None
    path = Path(raw)
    _require_regular_file(path)
    if path.suffix.lower() == ".json":
        return _read_json_source(raw)
    return path


def _parse_variant_arg(raw: str) -> dict[str, Any] | None:
    if not raw:
        return None
    stripped = raw.strip()
    if stripped.startswith("{"):
        clean = sanitize_text_fail_closed(stripped, label="variant")
        parsed = json.loads(clean)
        if not isinstance(parsed, dict):
            raise ValueError("expected JSON object for --variant")
        return normalize_variant_override(parsed)
    return normalize_variant_override(_read_json_source(raw))


def _add_conda_recipe_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--cbc", default="", help="Optional conda_build_config.yaml path.")
    parser.add_argument(
        "--target-platform",
        default="linux-64",
        help="Target Conda subdir or triple (default: linux-64).",
    )
    parser.add_argument(
        "--build-platform",
        default="",
        help="Optional build platform Conda subdir or triple.",
    )
    parser.add_argument(
        "--variant",
        default="",
        help="Optional variant override as JSON string or path to JSON file.",
    )
    parser.add_argument(
        "--conda-build-api",
        action="store_true",
        help="Render Conda recipe via optional conda-build API when installed.",
    )


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="pkg-probatio",
        description="Universal polyglot package-building formal prover and release notary.",
    )
    sub = parser.add_subparsers(dest="subcmd", required=True)

    p_rec = sub.add_parser(
        "prove-recipe",
        help="Prove 4-stratum BUILD/HOST/RUN/RUN_CONSTRAINED Galois closure and QuickXplain MUS.",
    )
    p_rec.add_argument(
        "input",
        help="Path to JSON manifest, meta.yaml, recipe directory, or '-' for stdin.",
    )
    _add_conda_recipe_args(p_rec)
    p_rec.add_argument("--json", action="store_true", help="Emit canonical JSON output.")
    p_rec.add_argument("--no-rust", action="store_true", help="Use pure Python 1:1 fallback.")

    p_ren = sub.add_parser(
        "render-conda",
        help="Render a Conda meta.yaml (or recipe dir) with optional CBC to normalized JSON IR.",
    )
    p_ren.add_argument("input", help="Path to meta.yaml, recipe directory, or '-' for stdin.")
    _add_conda_recipe_args(p_ren)
    p_ren.add_argument("--json", action="store_true", help="Emit canonical JSON output.")

    for name, help_msg in (
        ("prove-revdep", "Prove sterile-install isolation and 5-plane revdep compatibility."),
        ("notarize-release", "Verify anti-XZ VCS-vs-tarball parity and 8-stage Probatio Plena."),
    ):
        p = sub.add_parser(name, help=help_msg)
        p.add_argument("input", help="Path to JSON manifest or '-' for stdin.")
        p.add_argument("--json", action="store_true", help="Emit canonical JSON output.")
        p.add_argument("--no-rust", action="store_true", help="Use pure Python 1:1 fallback.")

    p_pay = sub.add_parser("prove-payload", help="Audit package archive relocation and closure.")
    p_pay.add_argument(
        "input",
        help=(
            "Archive path (.conda/.tar.zst/.tar.bz2/.whl/.tar.gz/.tgz/.tar/.deb) "
            "or JSON manifest."
        ),
    )
    p_pay.add_argument("--prefix", action="append", default=[], help="Forbidden build prefix.")
    p_pay.add_argument("--run-export", action="append", default=[], help="Declared RUN library.")
    p_pay.add_argument("--source-date-epoch", type=int, default=-1)
    p_pay.add_argument(
        "--profile",
        choices=("auto", "strict", "conda"),
        default="auto",
        help="Normal-form verification profile (default: auto).",
    )
    p_pay.add_argument(
        "--max-archive-bytes",
        type=int,
        default=MAX_ARCHIVE_BYTES,
        help=f"Maximum archive byte cap (default: {MAX_ARCHIVE_BYTES}).",
    )
    p_pay.add_argument(
        "--max-expansion-ratio",
        type=int,
        default=MAX_EXPANSION_RATIO,
        help=f"Maximum decompression expansion ratio (default: {MAX_EXPANSION_RATIO}).",
    )
    p_pay.add_argument(
        "--verify-variant",
        action="store_true",
        help="Verify Conda package variant layout (noarch/cp3XX/cp3XXt alignment).",
    )
    p_pay.add_argument("--json", action="store_true")
    p_pay.add_argument("--no-rust", action="store_true")

    p_aut = sub.add_parser("autopsy-build", help="Extract root build errors and Trairupya cause.")
    p_aut.add_argument("input", help="Build log file, JSON bundle, or '-' for stdin.")
    p_aut.add_argument("--matrix", default="", help="Optional CI matrix cells JSON file.")
    p_aut.add_argument("--events", default="", help="Optional structured build events JSON file.")
    p_aut.add_argument(
        "--build-succeeded",
        action="store_true",
        help="Treat clean non-empty log with zero errors as WHITE.",
    )
    p_aut.add_argument(
        "--max-log-bytes",
        type=int,
        default=MAX_LOG_BYTES,
        help=f"Maximum build log size in bytes (default: {MAX_LOG_BYTES}).",
    )
    p_aut.add_argument("--json", action="store_true")
    p_aut.add_argument("--no-rust", action="store_true")

    p_cert = sub.add_parser("certify-lifecycle", help="Run full lifecycle certification.")
    p_cert.add_argument("input", help="Lifecycle bundle JSON path or '-' for stdin.")
    p_cert.add_argument("--format", choices=("json", "ascii", "svg", "html"), default="ascii")
    p_cert.add_argument("--json", action="store_true")
    p_cert.add_argument("--no-rust", action="store_true")

    p_dlo = sub.add_parser(
        "prove-dlopen",
        help="Prove dynamic-loader (dlopen/ctypes/LoadLibrary) and RPATH-lattice closure.",
    )
    p_dlo.add_argument("input", help="Archive file path, JSON manifest, or '-' for stdin.")
    p_dlo.add_argument("--run-export", action="append", default=[], help="Declared RUN library.")
    p_dlo.add_argument("--allowlist", action="append", default=[], help="Allowed dlopen library.")
    p_dlo.add_argument(
        "--allow-top",
        action="append",
        default=[],
        help="Allowed pattern for dynamic Top candidates.",
    )
    p_dlo.add_argument(
        "--exclude-tests",
        action="store_true",
        help="Skip shipped test files and test directories during dynamic-loader scanning.",
    )
    p_dlo.add_argument(
        "--max-archive-bytes",
        type=int,
        default=MAX_ARCHIVE_BYTES,
        help=f"Maximum archive byte cap (default: {MAX_ARCHIVE_BYTES}).",
    )
    p_dlo.add_argument(
        "--max-expansion-ratio",
        type=int,
        default=MAX_EXPANSION_RATIO,
        help=f"Maximum decompression expansion ratio (default: {MAX_EXPANSION_RATIO}).",
    )
    p_dlo.add_argument("--json", action="store_true")
    p_dlo.add_argument("--no-rust", action="store_true")

    p_ft = sub.add_parser(
        "prove-freethread",
        help="Prove Python free-threaded (cp313t/cp314t/cp315t) ABI and lock-order safety.",
    )
    p_ft.add_argument("input", help="Archive file path, JSON manifest, or '-' for stdin.")
    p_ft.add_argument(
        "--target-abi",
        default="auto",
        help="Target Python ABI (default: auto).",
    )
    p_ft.add_argument(
        "--allow-pep803-abi3t",
        action="store_true",
        help="Permit PEP 803 abi3t extensions on free-threaded Python.",
    )
    p_ft.add_argument(
        "--allow-borrowed-ref",
        action="store_true",
        help="Permit legacy borrowed-reference C-API symbols.",
    )
    p_ft.add_argument(
        "--max-archive-bytes",
        type=int,
        default=MAX_ARCHIVE_BYTES,
        help=f"Maximum archive byte cap (default: {MAX_ARCHIVE_BYTES}).",
    )
    p_ft.add_argument(
        "--max-expansion-ratio",
        type=int,
        default=MAX_EXPANSION_RATIO,
        help=f"Maximum decompression expansion ratio (default: {MAX_EXPANSION_RATIO}).",
    )
    p_ft.add_argument("--json", action="store_true")
    p_ft.add_argument("--no-rust", action="store_true")

    p_wav = sub.add_parser(
        "prove-waves",
        help="Prove multi-recipe build-wave acyclicity and transitive run_exports pinch-freedom.",
    )
    p_wav.add_argument("input", help="Buildout directory, JSON manifest, or '-' for stdin.")
    p_wav.add_argument("--cbc", default="", help="Optional conda_build_config.yaml path.")
    p_wav.add_argument(
        "--target-platform",
        default="linux-64",
        help="Target Conda subdir or triple (default: linux-64).",
    )
    p_wav.add_argument(
        "--require-freethread-pairs",
        action="store_true",
        help="Require paired cp3XXt recipes for cp3XX (XX >= 13).",
    )
    p_wav.add_argument(
        "--conda-build-api",
        action="store_true",
        help="Render Conda recipes via optional conda-build API when installed.",
    )
    p_wav.add_argument("--json", action="store_true")
    p_wav.add_argument("--no-rust", action="store_true")

    p_scr = sub.add_parser(
        "prove-script",
        help="Prove 5-plane hermeticity of POSIX/BAT build scripts and recipe build commands.",
    )
    p_scr.add_argument(
        "input",
        help="Path to build.sh, bld.bat, meta.yaml, recipe dir, JSON manifest, or '-' for stdin.",
    )
    p_scr.add_argument(
        "--dialect",
        choices=("auto", "posix", "bat"),
        default="auto",
        help="Script dialect (default: auto).",
    )
    p_scr.add_argument(
        "--allow-network",
        action="store_true",
        help="Allow network download commands.",
    )
    p_scr.add_argument("--json", action="store_true")
    p_scr.add_argument("--no-rust", action="store_true")

    p_bis = sub.add_parser(
        "bisect-builds",
        help="Bisect two builds across Q0..Q3 quotient strata via SHA-256 Merkle trees.",
    )
    p_bis.add_argument("left", help="Left archive path, JSON manifest, or '-' for stdin.")
    p_bis.add_argument(
        "right",
        nargs="?",
        default="",
        help="Optional right archive path (omit when left is a JSON manifest).",
    )
    p_bis.add_argument(
        "--policy",
        choices=("strict_q0", "allow_q1", "allow_q2", "semantic_q3"),
        default="allow_q1",
        help="Reproducibility equivalence policy (default: allow_q1).",
    )
    p_bis.add_argument("--prefix", action="append", default=[], help="Build prefix to normalize.")
    p_bis.add_argument(
        "--ignore-code-signatures",
        action="store_true",
        help="Normalize Mach-O LC_CODE_SIGNATURE at Q2.",
    )
    p_bis.add_argument(
        "--max-archive-bytes",
        type=int,
        default=MAX_ARCHIVE_BYTES,
        help=f"Maximum archive byte cap (default: {MAX_ARCHIVE_BYTES}).",
    )
    p_bis.add_argument(
        "--max-expansion-ratio",
        type=int,
        default=MAX_EXPANSION_RATIO,
        help=f"Maximum decompression expansion ratio (default: {MAX_EXPANSION_RATIO}).",
    )
    p_bis.add_argument("--json", action="store_true")
    p_bis.add_argument("--no-rust", action="store_true")

    p_sys = sub.add_parser(
        "prove-sysroot",
        help="Prove binary sysroot floors, target subdir arch alignment, and stack safety.",
    )
    p_sys.add_argument("input", help="Archive path, JSON manifest, or '-' for stdin.")
    p_sys.add_argument("--declared-glibc", default="")
    p_sys.add_argument("--declared-osx", default="")
    p_sys.add_argument("--declared-cuda", default="")
    p_sys.add_argument("--declared-cxxabi", default="")
    p_sys.add_argument("--target-subdir", default="")
    p_sys.add_argument("--allow-executable-stack", action="store_true")
    p_sys.add_argument("--max-archive-bytes", type=int, default=MAX_ARCHIVE_BYTES)
    p_sys.add_argument("--max-expansion-ratio", type=int, default=MAX_EXPANSION_RATIO)
    p_sys.add_argument("--json", action="store_true")
    p_sys.add_argument("--no-rust", action="store_true")

    p_pip = sub.add_parser(
        "prove-pip-bridge",
        help="Prove Conda-Pip metadata bridge, RECORD integrity, and CFEP-25 purity.",
    )
    p_pip.add_argument("input", help="Archive path, JSON manifest, or '-' for stdin.")
    p_pip.add_argument("--python-min", default="")
    p_pip.add_argument("--no-strict-record", action="store_true")
    p_pip.add_argument("--max-archive-bytes", type=int, default=MAX_ARCHIVE_BYTES)
    p_pip.add_argument("--max-expansion-ratio", type=int, default=MAX_EXPANSION_RATIO)
    p_pip.add_argument("--json", action="store_true")
    p_pip.add_argument("--no-rust", action="store_true")

    p_rv1 = sub.add_parser(
        "prove-recipe-v1",
        help="Prove CEP-13 recipe.yaml (v1) CFEP-25, Galois SAT, and v0<->v1 parity.",
    )
    p_rv1.add_argument("input", help="Path to recipe.yaml, JSON manifest, or '-' for stdin.")
    p_rv1.add_argument("--legacy-meta-yaml", default="")
    p_rv1.add_argument("--platform", action="append", default=[])
    p_rv1.add_argument("--no-cfep25", action="store_true")
    p_rv1.add_argument("--json", action="store_true")
    p_rv1.add_argument("--no-rust", action="store_true")

    p_clb = sub.add_parser(
        "prove-clobber",
        help="Prove split-output package partition disjointness and symlink closure.",
    )
    p_clb.add_argument("inputs", nargs="+", help="Archive paths, JSON manifest, or '-' for stdin.")
    p_clb.add_argument("--prefix-file", action="append", default=[])
    p_clb.add_argument("--ignore-glob", action="append", default=[])
    p_clb.add_argument("--no-case-collisions", action="store_true")
    p_clb.add_argument("--no-symlinks", action="store_true")
    p_clb.add_argument("--max-archive-bytes", type=int, default=MAX_ARCHIVE_BYTES)
    p_clb.add_argument("--max-expansion-ratio", type=int, default=MAX_EXPANSION_RATIO)
    p_clb.add_argument("--json", action="store_true")
    p_clb.add_argument("--no-rust", action="store_true")

    p_prv = sub.add_parser(
        "prove-provenance",
        help="Prove archive safety, zero-fuzz patch anchoring, and license attribution.",
    )
    p_prv.add_argument("input", help="Archive path, JSON manifest, or '-' for stdin.")
    p_prv.add_argument("--declared-license", default="")
    p_prv.add_argument("--no-thirdparty-on-static", action="store_true")
    p_prv.add_argument("--max-archive-bytes", type=int, default=MAX_ARCHIVE_BYTES)
    p_prv.add_argument("--max-expansion-ratio", type=int, default=MAX_EXPANSION_RATIO)
    p_prv.add_argument("--json", action="store_true")
    p_prv.add_argument("--no-rust", action="store_true")

    p_doc = sub.add_parser("doctor", help="Report Python and Pure Safe Rust worker health.")
    p_doc.add_argument("--json", action="store_true")
    p_doc.add_argument("--no-rust", action="store_true")
    return parser


def _dispatch_subcommand(args: argparse.Namespace) -> dict[str, Any]:
    use_rust = not bool(getattr(args, "no_rust", False))
    cmd = str(args.subcmd)
    if cmd == "doctor":
        return doctor_status(use_rust=use_rust)
    if cmd == "prove-recipe":
        return _run_cli_recipe(args, use_rust=use_rust)
    if cmd == "render-conda":
        return _run_cli_render_conda(args)
    if cmd == "prove-revdep":
        return prove_revdep(_read_json_source(args.input), use_rust=use_rust)
    if cmd == "notarize-release":
        return notarize_release(_read_json_source(args.input), use_rust=use_rust)
    if cmd == "prove-payload":
        return _run_cli_payload(args, use_rust=use_rust)
    if cmd == "autopsy-build":
        return _run_cli_autopsy(args, use_rust=use_rust)
    if cmd == "prove-dlopen":
        return _run_cli_dlopen(args, use_rust=use_rust)
    if cmd == "prove-freethread":
        return _run_cli_freethread(args, use_rust=use_rust)
    if cmd == "prove-waves":
        return _run_cli_waves(args, use_rust=use_rust)
    if cmd == "prove-script":
        return _run_cli_script(args, use_rust=use_rust)
    if cmd == "bisect-builds":
        return _run_cli_bisect(args, use_rust=use_rust)
    if cmd == "prove-sysroot":
        return _run_cli_sysroot(args, use_rust=use_rust)
    if cmd == "prove-pip-bridge":
        return _run_cli_pip_bridge(args, use_rust=use_rust)
    if cmd == "prove-recipe-v1":
        return _run_cli_recipe_v1(args, use_rust=use_rust)
    if cmd == "prove-clobber":
        return _run_cli_clobber(args, use_rust=use_rust)
    if cmd == "prove-provenance":
        return _run_cli_provenance(args, use_rust=use_rust)
    return certify_lifecycle(_read_json_source(args.input, allow_bidi=True), use_rust=use_rust)


def _run_cli_recipe(args: argparse.Namespace, *, use_rust: bool) -> dict[str, Any]:
    cbc_val = _resolve_cbc_arg(str(args.cbc))
    variant_val = _parse_variant_arg(str(args.variant))
    target_plat = str(args.target_platform or "linux-64")
    build_plat = str(args.build_platform) if args.build_platform else None
    target = str(args.input)

    if target == "-":
        raw = _read_text_source("-")
        stripped = raw.lstrip()
        if stripped.startswith("{") and not stripped.startswith(("{%", "{{")):
            parsed = json.loads(raw)
            if not isinstance(parsed, dict):
                raise ValueError("expected JSON object root")
            source: dict[str, Any] | str | Path = parsed
        else:
            source = raw
    else:
        path = _resolve_recipe_path(target)
        if path.suffix.lower() == ".json":
            source = _read_json_source(str(path))
        else:
            _read_text_source(str(path))
            source = path

    return prove_recipe(
        source,
        cbc=cbc_val,
        variant=variant_val,
        target_platform=target_plat,
        build_platform=build_plat,
        use_conda_build_api=bool(args.conda_build_api),
        use_rust=use_rust,
    )


def _run_cli_render_conda(args: argparse.Namespace) -> dict[str, Any]:
    cbc_val = _resolve_cbc_arg(str(args.cbc))
    variant_val = _parse_variant_arg(str(args.variant))
    target_plat = str(args.target_platform or "linux-64")
    build_plat = str(args.build_platform) if args.build_platform else None
    target = str(args.input)

    if target == "-":
        source: str | Path = _read_text_source("-")
    else:
        path = _resolve_recipe_path(target)
        _read_text_source(str(path))
        source = path

    rendered = render_conda_recipe(
        source,
        cbc=cbc_val,
        variant=variant_val,
        target_platform=target_plat,
        build_platform=build_plat,
        use_conda_build_api=bool(args.conda_build_api),
    )
    norm = normalize_recipe_manifest(rendered)
    return {
        "ok": True,
        "target_platform": rendered.get("target_platform", target_plat),
        "build_platform": rendered.get("build_platform", build_plat or target_plat),
        "variant": rendered.get("variant", {}),
        "renderer": rendered.get("renderer", "native_zero_dep"),
        **norm,
    }


def _run_cli_payload(args: argparse.Namespace, *, use_rust: bool) -> dict[str, Any]:
    target = str(args.input)
    profile = str(args.profile)
    max_archive_bytes = int(args.max_archive_bytes)
    max_expansion_ratio = int(args.max_expansion_ratio)
    verify_variant = bool(args.verify_variant)

    if target == "-" or target.endswith(".json"):
        payload_obj = _read_json_source(target)
        if args.prefix:
            payload_obj["forbidden_prefixes"] = [
                *list(payload_obj.get("forbidden_prefixes", [])),
                *list(args.prefix),
            ]
        if args.run_export:
            payload_obj["declared_run_exports"] = [
                *list(payload_obj.get("declared_run_exports", [])),
                *list(args.run_export),
            ]
        if int(args.source_date_epoch) != -1:
            payload_obj["source_date_epoch"] = int(args.source_date_epoch)
        return prove_payload(
            payload_obj,
            profile=profile,
            max_archive_bytes=max_archive_bytes,
            max_expansion_ratio=max_expansion_ratio,
            verify_variant=verify_variant,
            use_rust=use_rust,
        )
    archive_path = Path(target)
    _require_regular_file(archive_path)
    return prove_payload(
        archive_path,
        forbidden_prefixes=list(args.prefix),
        declared_run_exports=list(args.run_export),
        source_date_epoch=int(args.source_date_epoch),
        profile=profile,
        max_archive_bytes=max_archive_bytes,
        max_expansion_ratio=max_expansion_ratio,
        verify_variant=verify_variant,
        use_rust=use_rust,
    )


def _apply_autopsy_json_overrides(
    parsed: dict[str, Any],
    *,
    cells: list[dict[str, Any]],
    events: list[dict[str, Any]] | None,
    build_succeeded: bool,
) -> dict[str, Any]:
    out = dict(parsed)
    if cells:
        out["matrix_cells"] = cells
    if events is not None:
        out["events"] = events
    if build_succeeded:
        out["build_succeeded"] = True
    return out


def _run_windowed_autopsy_payload(
    source: str | Path,
    *,
    cells: list[dict[str, Any]],
    events: list[dict[str, Any]] | None,
    build_succeeded: bool,
    max_log_bytes: int,
    use_rust: bool,
) -> dict[str, Any]:
    windowed, meta = window_build_log(source, max_log_bytes=max_log_bytes)
    payload: dict[str, Any] = {
        "log_text": windowed,
        "matrix_cells": cells,
        "events": list(events or []),
        "build_succeeded": build_succeeded,
        "log_windowed": bool(meta["log_windowed"]),
        "original_log_bytes": int(meta["original_log_bytes"]),
        "original_log_sha256": str(meta["original_log_sha256"]),
    }
    return autopsy_build(payload, max_log_bytes=max_log_bytes, use_rust=use_rust)


def _run_cli_autopsy(args: argparse.Namespace, *, use_rust: bool) -> dict[str, Any]:
    max_log_bytes = int(args.max_log_bytes)
    if max_log_bytes < 0:
        raise ValueError("max_log_bytes must be non-negative")

    cells: list[dict[str, Any]] = []
    if args.matrix:
        mdata = json.loads(_read_text_source(str(args.matrix)))
        cells = list(mdata["matrix_cells"] if isinstance(mdata, dict) else mdata)

    events: list[dict[str, Any]] | None = None
    if args.events:
        edata = json.loads(_read_text_source(str(args.events)))
        if isinstance(edata, dict):
            events = list(edata.get("events", []))
        elif isinstance(edata, list):
            events = list(edata)
        else:
            raise ValueError("expected JSON array or object with 'events' key for --events")

    build_succeeded = bool(args.build_succeeded)
    target = str(args.input)

    if target == "-":
        raw = _read_text_source("-", allow_bidi=True, max_bytes=max_log_bytes)
        if raw.lstrip().startswith("{"):
            try:
                parsed = json.loads(raw)
            except json.JSONDecodeError:
                parsed = None
            if isinstance(parsed, dict):
                merged = _apply_autopsy_json_overrides(
                    parsed, cells=cells, events=events, build_succeeded=build_succeeded
                )
                return autopsy_build(merged, max_log_bytes=max_log_bytes, use_rust=use_rust)
        if len(raw.encode("utf-8")) > MAX_LOG_BYTES:
            return _run_windowed_autopsy_payload(
                raw,
                cells=cells,
                events=events,
                build_succeeded=build_succeeded,
                max_log_bytes=max_log_bytes,
                use_rust=use_rust,
            )
        return autopsy_build(
            raw,
            matrix_cells=cells,
            events=events,
            build_succeeded=build_succeeded,
            max_log_bytes=max_log_bytes,
            use_rust=use_rust,
        )

    path = Path(target)
    st = _require_regular_file(path)
    st_size = st.st_size
    if st_size > max_log_bytes:
        raise ValueError(f"PAYLOAD_TOO_LARGE: {path} ({st_size} bytes > {max_log_bytes} bytes)")

    if path.suffix.lower() == ".json":
        parsed = _read_json_source(target, allow_bidi=True, max_bytes=max_log_bytes)
        merged = _apply_autopsy_json_overrides(
            parsed, cells=cells, events=events, build_succeeded=build_succeeded
        )
        return autopsy_build(merged, max_log_bytes=max_log_bytes, use_rust=use_rust)

    if st_size <= MAX_STDIN_BYTES:
        with path.open("rb") as fh:
            head = fh.read(256)
        if head.lstrip().startswith(b"{"):
            raw = _read_text_source(target, allow_bidi=True, max_bytes=max_log_bytes)
            try:
                parsed_opt = json.loads(raw)
            except json.JSONDecodeError:
                parsed_opt = None
            if isinstance(parsed_opt, dict):
                merged = _apply_autopsy_json_overrides(
                    parsed_opt, cells=cells, events=events, build_succeeded=build_succeeded
                )
                return autopsy_build(merged, max_log_bytes=max_log_bytes, use_rust=use_rust)

    return autopsy_build(
        path,
        matrix_cells=cells,
        events=events,
        build_succeeded=build_succeeded,
        max_log_bytes=max_log_bytes,
        use_rust=use_rust,
    )


def _run_cli_dlopen(args: argparse.Namespace, *, use_rust: bool) -> dict[str, Any]:
    target = str(args.input)
    max_arc = int(args.max_archive_bytes)
    max_rat = int(args.max_expansion_ratio)
    exclude_tests = bool(args.exclude_tests)
    if target == "-" or target.endswith(".json"):
        obj = _read_json_source(target)
        exports = (
            [*list(obj.get("declared_run_exports", [])), *list(args.run_export)]
            if args.run_export
            else None
        )
        allowlist = (
            [*list(obj.get("dlopen_allowlist", [])), *list(args.allowlist)]
            if args.allowlist
            else None
        )
        top_pats = (
            [*list(obj.get("allow_top_patterns", [])), *list(args.allow_top)]
            if args.allow_top
            else None
        )
        eff_exclude = bool(exclude_tests or obj.get("exclude_tests", False))
        return prove_dlopen(
            obj,
            declared_run_exports=exports,
            dlopen_allowlist=allowlist,
            allow_top_patterns=top_pats,
            exclude_tests=eff_exclude,
            max_archive_bytes=max_arc,
            max_expansion_ratio=max_rat,
            use_rust=use_rust,
        )
    archive_path = Path(target)
    _require_regular_file(archive_path)
    return prove_dlopen(
        archive_path,
        declared_run_exports=list(args.run_export),
        dlopen_allowlist=list(args.allowlist),
        allow_top_patterns=list(args.allow_top),
        exclude_tests=exclude_tests,
        max_archive_bytes=max_arc,
        max_expansion_ratio=max_rat,
        use_rust=use_rust,
    )


def _run_cli_freethread(args: argparse.Namespace, *, use_rust: bool) -> dict[str, Any]:
    target = str(args.input)
    target_abi = str(args.target_abi or "auto")
    allow_abi3t = bool(args.allow_pep803_abi3t)
    allow_borrowed = bool(args.allow_borrowed_ref)
    max_arc = int(args.max_archive_bytes)
    max_rat = int(args.max_expansion_ratio)
    if target == "-" or target.endswith(".json"):
        obj = _read_json_source(target)
        return prove_freethread(
            obj,
            target_abi=target_abi,
            allow_pep803_abi3t=allow_abi3t,
            allow_borrowed_ref_apis=allow_borrowed,
            max_archive_bytes=max_arc,
            max_expansion_ratio=max_rat,
            use_rust=use_rust,
        )
    archive_path = Path(target)
    _require_regular_file(archive_path)
    return prove_freethread(
        archive_path,
        target_abi=target_abi,
        allow_pep803_abi3t=allow_abi3t,
        allow_borrowed_ref_apis=allow_borrowed,
        max_archive_bytes=max_arc,
        max_expansion_ratio=max_rat,
        use_rust=use_rust,
    )


def _run_cli_waves(args: argparse.Namespace, *, use_rust: bool) -> dict[str, Any]:
    cbc_val = _resolve_cbc_arg(str(args.cbc))
    target_plat = str(args.target_platform or "linux-64")
    req_ft = bool(args.require_freethread_pairs)
    use_cb = bool(args.conda_build_api)
    target = str(args.input)
    if target == "-":
        source: dict[str, Any] | list[Any] | Path = _read_json_or_list_source("-")
    else:
        path = Path(target)
        st = path.stat()
        if stat.S_ISDIR(st.st_mode):
            source = path
        else:
            _require_regular_file(path)
            source = _read_json_or_list_source(target)
    return prove_waves(
        source,
        cbc=cbc_val,
        target_platform=target_plat,
        require_freethread_pairs=req_ft,
        use_conda_build_api=use_cb,
        use_rust=use_rust,
    )


def _run_cli_script(args: argparse.Namespace, *, use_rust: bool) -> dict[str, Any]:
    dialect = str(args.dialect or "auto")
    allow_net = bool(args.allow_network)
    target = str(args.input)
    if target == "-":
        raw = _read_text_source("-")
        if raw.lstrip().startswith("{"):
            try:
                parsed = json.loads(raw)
            except json.JSONDecodeError:
                parsed = None
            if isinstance(parsed, dict) and ("scripts" in parsed or "content" in parsed):
                return prove_script(
                    parsed,
                    dialect=dialect,
                    allow_network=allow_net,
                    use_rust=use_rust,
                )
        return prove_script(raw, dialect=dialect, allow_network=allow_net, use_rust=use_rust)
    path = Path(target)
    st = path.stat()
    if stat.S_ISDIR(st.st_mode):
        return prove_script(path, dialect=dialect, allow_network=allow_net, use_rust=use_rust)
    _require_regular_file(path)
    if path.suffix.lower() == ".json":
        parsed_obj = _read_json_source(target)
        return prove_script(
            parsed_obj,
            dialect=dialect,
            allow_network=allow_net,
            use_rust=use_rust,
        )
    _read_text_source(target)
    return prove_script(path, dialect=dialect, allow_network=allow_net, use_rust=use_rust)


def _run_cli_bisect(args: argparse.Namespace, *, use_rust: bool) -> dict[str, Any]:
    left_arg = str(args.left)
    right_arg = str(args.right or "")
    policy = str(args.policy)
    prefixes = list(args.prefix)
    ignore_sig = bool(args.ignore_code_signatures)
    max_arc = int(args.max_archive_bytes)
    max_rat = int(args.max_expansion_ratio)
    if not right_arg:
        manifest = _read_json_source(left_arg)
        merged_pfx: list[str] | None = None
        if prefixes:
            existing = manifest.get("build_prefixes")
            merged_pfx = (
                [*[str(p) for p in existing], *prefixes] if isinstance(existing, list) else prefixes
            )
        return bisect_builds(
            manifest,
            policy=policy,
            build_prefixes=merged_pfx,
            ignore_code_signatures=ignore_sig,
            max_archive_bytes=max_arc,
            max_expansion_ratio=max_rat,
            use_rust=use_rust,
        )
    left_p = Path(left_arg)
    right_p = Path(right_arg)
    _require_regular_file(left_p)
    _require_regular_file(right_p)
    return bisect_builds(
        left_p,
        right_p,
        policy=policy,
        build_prefixes=prefixes,
        ignore_code_signatures=ignore_sig,
        max_archive_bytes=max_arc,
        max_expansion_ratio=max_rat,
        use_rust=use_rust,
    )


def _run_cli_sysroot(args: argparse.Namespace, *, use_rust: bool) -> dict[str, Any]:
    target = str(args.input)
    source: dict[str, Any] | Path
    if target == "-" or target.endswith(".json"):
        source = _read_json_source(target)
    else:
        source = Path(target)
        _require_regular_file(source)
    return prove_sysroot(
        source,
        declared_glibc=str(args.declared_glibc or ""),
        declared_osx=str(args.declared_osx or ""),
        declared_cuda=str(args.declared_cuda or ""),
        declared_cxxabi=str(args.declared_cxxabi or ""),
        target_subdir=str(args.target_subdir or ""),
        allow_executable_stack=bool(args.allow_executable_stack),
        max_archive_bytes=int(args.max_archive_bytes),
        max_expansion_ratio=int(args.max_expansion_ratio),
        use_rust=use_rust,
    )


def _run_cli_pip_bridge(args: argparse.Namespace, *, use_rust: bool) -> dict[str, Any]:
    target = str(args.input)
    source: dict[str, Any] | Path
    if target == "-" or target.endswith(".json"):
        source = _read_json_source(target)
    else:
        source = Path(target)
        _require_regular_file(source)
    return prove_pip_bridge(
        source,
        python_min=str(args.python_min or ""),
        strict_record=not bool(args.no_strict_record),
        max_archive_bytes=int(args.max_archive_bytes),
        max_expansion_ratio=int(args.max_expansion_ratio),
        use_rust=use_rust,
    )


def _run_cli_recipe_v1(args: argparse.Namespace, *, use_rust: bool) -> dict[str, Any]:
    target = str(args.input)
    source: dict[str, Any] | str | Path
    if target == "-":
        raw = _read_text_source("-")
        if raw.lstrip().startswith("{"):
            parsed = json.loads(raw)
            if not isinstance(parsed, dict):
                raise ValueError("expected JSON object root")
            source = parsed
        else:
            source = raw
    else:
        p = Path(target)
        _require_regular_file(p)
        if p.suffix.lower() == ".json":
            source = _read_json_source(target)
        else:
            _read_text_source(target)
            source = p
    legacy = Path(str(args.legacy_meta_yaml)) if args.legacy_meta_yaml else None
    if legacy is not None:
        _require_regular_file(legacy)
    plats = list(args.platform) if args.platform else None
    return prove_recipe_v1(
        source,
        legacy_meta_yaml=legacy,
        platforms=plats,
        enforce_cfep25=not bool(args.no_cfep25),
        use_rust=use_rust,
    )


def _run_cli_clobber(args: argparse.Namespace, *, use_rust: bool) -> dict[str, Any]:
    inputs = [str(x) for x in args.inputs]
    pfx = list(args.prefix_file) if args.prefix_file else None
    globs = list(args.ignore_glob) if args.ignore_glob else None
    if len(inputs) == 1 and (inputs[0] == "-" or inputs[0].endswith(".json")):
        source: dict[str, Any] | list[Path | str] = _read_json_source(inputs[0])
    else:
        paths: list[Path | str] = []
        for item in inputs:
            p = Path(item)
            _require_regular_file(p)
            paths.append(p)
        source = paths
    return prove_clobber(
        source,
        prefix_files=pfx,
        ignore_globs=globs,
        check_case_collisions=not bool(args.no_case_collisions),
        check_symlinks=not bool(args.no_symlinks),
        max_archive_bytes=int(args.max_archive_bytes),
        max_expansion_ratio=int(args.max_expansion_ratio),
        use_rust=use_rust,
    )


def _run_cli_provenance(args: argparse.Namespace, *, use_rust: bool) -> dict[str, Any]:
    target = str(args.input)
    source: dict[str, Any] | Path
    if target == "-" or target.endswith(".json"):
        source = _read_json_source(target)
    else:
        source = Path(target)
        _require_regular_file(source)
    return prove_provenance(
        source,
        declared_license=str(args.declared_license or ""),
        require_thirdparty_on_static=not bool(args.no_thirdparty_on_static),
        max_archive_bytes=int(args.max_archive_bytes),
        max_expansion_ratio=int(args.max_expansion_ratio),
        use_rust=use_rust,
    )


def _emit_output(args: argparse.Namespace, res: dict[str, Any]) -> None:
    fmt = "json" if getattr(args, "json", False) else str(getattr(args, "format", "json"))
    if args.subcmd != "certify-lifecycle" and not getattr(args, "json", False):
        fmt = "json"
    if fmt == "ascii":
        print(render_ascii_dossier(res))
    elif fmt == "svg":
        print(render_svg_dossier(res))
    elif fmt == "html":
        print(render_html_dossier(res))
    else:
        print(json.dumps(res, sort_keys=True))


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entrypoint for pkg-probatio."""
    parser = _build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)
    try:
        res = _dispatch_subcommand(args)
    except (ValueError, KeyError, OSError, json.JSONDecodeError) as exc:
        err = {"ok": False, "error": str(exc)}
        print(json.dumps(err, sort_keys=True), file=sys.stderr)
        return 2
    _emit_output(args, res)
    if args.subcmd == "doctor":
        return 0 if res.get("ok") else 1
    if args.subcmd == "render-conda":
        return 0 if res.get("ok", True) else 1
    return 0 if res.get("verdict") == "WHITE" else 1


if __name__ == "__main__":
    raise SystemExit(main())
