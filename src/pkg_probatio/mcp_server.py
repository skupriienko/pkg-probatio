"""Stdio JSON-RPC 2.0 MCP server for pkg-probatio (7 tools, <= 4 MiB guard, <= 8,000 chars)."""

from __future__ import annotations

import argparse
import json
import os
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from pkg_probatio.build_autopsy import autopsy_build
from pkg_probatio.contracts import MAX_STDIN_BYTES, MAX_WIRE_CHARS, check_payload_size
from pkg_probatio.payload_closure import prove_payload
from pkg_probatio.pipeline import certify_lifecycle
from pkg_probatio.recipe_galois import prove_recipe
from pkg_probatio.release_notary import (
    build_stage_chain,
    key_fingerprint,
    notarize_release,
    sign_approval_token,
)
from pkg_probatio.revdep_regress import prove_revdep
from pkg_probatio.rust_bridge import doctor_status

TOOLS: list[dict[str, Any]] = [
    {
        "name": "pkg_probatio_prove_recipe",
        "description": "Prove 3-stratum BUILD/HOST/RUN Galois closure and QuickXplain MUS*.",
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
                "matrix_cells": {"type": "array", "items": {"type": "object"}},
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
        "description": "Run unified 5-module package-building lifecycle certification.",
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
    if "mus" in data:
        summary["mus"] = list(data["mus"])[:32]
    if "root_errors" in data:
        summary["root_errors"] = list(data["root_errors"])[:10]
    if "failing_stages" in data:
        summary["failing_stages"] = data["failing_stages"]
    return json.dumps(summary, sort_keys=True, separators=(",", ":"), ensure_ascii=True)[
        :MAX_WIRE_CHARS
    ]


def _tool_prove_recipe(args: dict[str, Any], use_rust: bool) -> dict[str, Any]:
    return prove_recipe(dict(args["manifest"]), use_rust=use_rust)


def _tool_prove_payload(args: dict[str, Any], use_rust: bool) -> dict[str, Any]:
    if "payload" in args and isinstance(args["payload"], dict):
        return prove_payload(dict(args["payload"]), use_rust=use_rust)
    return prove_payload(
        Path(str(args["archive_path"])),
        forbidden_prefixes=[str(x) for x in args.get("forbidden_prefixes", [])],
        declared_run_exports=[str(x) for x in args.get("declared_run_exports", [])],
        source_date_epoch=int(args.get("source_date_epoch", -1)),
        use_rust=use_rust,
    )


def _tool_autopsy_build(args: dict[str, Any], use_rust: bool) -> dict[str, Any]:
    return autopsy_build(
        str(args.get("log_text", "")),
        matrix_cells=[dict(c) for c in args.get("matrix_cells", [])],
        use_rust=use_rust,
    )


def _tool_prove_revdep(args: dict[str, Any], use_rust: bool) -> dict[str, Any]:
    return prove_revdep(dict(args["manifest"]), use_rust=use_rust)


def _tool_notarize_release(args: dict[str, Any], use_rust: bool) -> dict[str, Any]:
    return notarize_release(dict(args["manifest"]), use_rust=use_rust)


def _tool_certify_lifecycle(args: dict[str, Any], use_rust: bool) -> dict[str, Any]:
    return certify_lifecycle(dict(args["bundle"]), use_rust=use_rust)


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
}


def handle_request(req: dict[str, Any]) -> dict[str, Any]:
    """Dispatch a single JSON-RPC 2.0 MCP request."""
    req_id = req.get("id")
    method = str(req.get("method", ""))
    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": "2024-11-05",
                "serverInfo": {"name": "pkg-probatio", "version": "0.1.0"},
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
        tool_args = dict(params.get("arguments") or {})
        handler = _TOOL_HANDLERS.get(tool_name)
        if handler is None:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32602, "message": f"Unknown tool: {tool_name}"},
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
                "error": {"code": -32000, "message": str(exc)},
            }
    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {"code": -32601, "message": f"Method not found: {method}"},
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
    ]


def run_self_test() -> int:
    """Exercise initialize, tools/list, and all 7 MCP tools within <= 8,000 chars."""
    init_r = handle_request({"jsonrpc": "2.0", "id": 1, "method": "initialize"})
    list_r = handle_request({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
    tools = list_r["result"]["tools"]
    calls = _self_test_calls(_self_test_notary_fixture())
    all_ok = init_r["result"]["serverInfo"]["name"] == "pkg-probatio" and len(tools) == 7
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
            resp = handle_request(json.loads(text))
        except (ValueError, json.JSONDecodeError) as exc:
            resp = {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32001, "message": str(exc)},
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
