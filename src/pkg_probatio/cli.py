"""Command-line interface for pkg-probatio."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from pkg_probatio.build_autopsy import autopsy_build
from pkg_probatio.contracts import MAX_STDIN_BYTES, check_payload_size, sanitize_text_fail_closed
from pkg_probatio.payload_closure import prove_payload
from pkg_probatio.pipeline import certify_lifecycle
from pkg_probatio.recipe_galois import prove_recipe
from pkg_probatio.release_notary import notarize_release
from pkg_probatio.report import render_ascii_dossier, render_html_dossier, render_svg_dossier
from pkg_probatio.revdep_regress import prove_revdep
from pkg_probatio.rust_bridge import doctor_status


def _read_text_source(target: str, *, allow_bidi: bool = False) -> str:
    if target == "-":
        raw_bytes = sys.stdin.buffer.read(MAX_STDIN_BYTES + 1)
        check_payload_size(raw_bytes, max_bytes=MAX_STDIN_BYTES, label="stdin")
        raw = raw_bytes.decode("utf-8")
    else:
        path = Path(target)
        raw_bytes = path.read_bytes()
        check_payload_size(raw_bytes, max_bytes=MAX_STDIN_BYTES, label=str(path))
        raw = raw_bytes.decode("utf-8")
    if allow_bidi:
        if "\x00" in raw:
            raise ValueError("REJECTED_BIDI_OR_NUL in log input")
        return raw
    return sanitize_text_fail_closed(raw, max_bytes=MAX_STDIN_BYTES, label=target)


def _read_json_source(target: str, *, allow_bidi: bool = False) -> dict[str, Any]:
    text = _read_text_source(target, allow_bidi=allow_bidi)
    parsed = json.loads(text)
    if not isinstance(parsed, dict):
        raise ValueError("expected JSON object root")
    return parsed


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="pkg-probatio",
        description="Universal polyglot package-building formal prover and release notary.",
    )
    sub = parser.add_subparsers(dest="subcmd", required=True)
    for name, help_msg in (
        ("prove-recipe", "Prove 3-stratum BUILD/HOST/RUN Galois closure and QuickXplain MUS."),
        ("prove-revdep", "Prove sterile-install isolation and 5-plane revdep compatibility."),
        ("notarize-release", "Verify anti-XZ VCS-vs-tarball parity and 8-stage Probatio Plena."),
    ):
        p = sub.add_parser(name, help=help_msg)
        p.add_argument("input", help="Path to JSON manifest or '-' for stdin.")
        p.add_argument("--json", action="store_true", help="Emit canonical JSON output.")
        p.add_argument("--no-rust", action="store_true", help="Use pure Python 1:1 fallback.")

    p_pay = sub.add_parser("prove-payload", help="Audit package archive relocation and closure.")
    p_pay.add_argument("input", help="Archive file path (.whl/.tar.gz/.deb) or JSON manifest.")
    p_pay.add_argument("--prefix", action="append", default=[], help="Forbidden build prefix.")
    p_pay.add_argument("--run-export", action="append", default=[], help="Declared RUN library.")
    p_pay.add_argument("--source-date-epoch", type=int, default=-1)
    p_pay.add_argument("--json", action="store_true")
    p_pay.add_argument("--no-rust", action="store_true")

    p_aut = sub.add_parser("autopsy-build", help="Extract root build errors and Trairupya cause.")
    p_aut.add_argument("input", help="Build log file, JSON bundle, or '-' for stdin.")
    p_aut.add_argument("--matrix", default="", help="Optional CI matrix cells JSON file.")
    p_aut.add_argument("--json", action="store_true")
    p_aut.add_argument("--no-rust", action="store_true")

    p_cert = sub.add_parser("certify-lifecycle", help="Run full 5-module lifecycle certification.")
    p_cert.add_argument("input", help="Lifecycle bundle JSON path or '-' for stdin.")
    p_cert.add_argument("--format", choices=("json", "ascii", "svg", "html"), default="ascii")
    p_cert.add_argument("--json", action="store_true")
    p_cert.add_argument("--no-rust", action="store_true")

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
        return prove_recipe(_read_json_source(args.input), use_rust=use_rust)
    if cmd == "prove-revdep":
        return prove_revdep(_read_json_source(args.input), use_rust=use_rust)
    if cmd == "notarize-release":
        return notarize_release(_read_json_source(args.input), use_rust=use_rust)
    if cmd == "prove-payload":
        return _run_cli_payload(args, use_rust=use_rust)
    if cmd == "autopsy-build":
        return _run_cli_autopsy(args, use_rust=use_rust)
    return certify_lifecycle(_read_json_source(args.input, allow_bidi=True), use_rust=use_rust)


def _run_cli_payload(args: argparse.Namespace, *, use_rust: bool) -> dict[str, Any]:
    target = str(args.input)
    if target == "-" or target.endswith(".json"):
        return prove_payload(_read_json_source(target), use_rust=use_rust)
    return prove_payload(
        Path(target),
        forbidden_prefixes=list(args.prefix),
        declared_run_exports=list(args.run_export),
        source_date_epoch=int(args.source_date_epoch),
        use_rust=use_rust,
    )


def _run_cli_autopsy(args: argparse.Namespace, *, use_rust: bool) -> dict[str, Any]:
    raw = _read_text_source(str(args.input), allow_bidi=True)
    stripped = raw.lstrip()
    if stripped.startswith("{"):
        return autopsy_build(json.loads(raw), use_rust=use_rust)
    cells: list[dict[str, Any]] = []
    if args.matrix:
        mdata = json.loads(_read_text_source(str(args.matrix)))
        cells = list(mdata["matrix_cells"] if isinstance(mdata, dict) else mdata)
    return autopsy_build(raw, matrix_cells=cells, use_rust=use_rust)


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
    return 0 if res.get("verdict") == "WHITE" else 1


if __name__ == "__main__":
    raise SystemExit(main())
