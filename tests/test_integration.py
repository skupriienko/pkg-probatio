"""Tier 2: Integration tests for certify_lifecycle, CLI subcommands, and MCP server."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from pkg_probatio.cli import main as cli_main
from pkg_probatio.contracts import MAX_WIRE_CHARS
from pkg_probatio.mcp_server import handle_request, run_self_test
from pkg_probatio.pipeline import certify_lifecycle


def _make_valid_lifecycle_bundle() -> dict[str, Any]:
    return {
        "pkg_name": "poly-lib",
        "version": "2.1.0",
        "recipe": {
            "ecosystem": "rattler",
            "name": "poly-lib",
            "version": "2.1.0",
            "build_triple": "linux-x86_64",
            "target_triples": ["linux-x86_64", "linux-aarch64"],
            "requirements": {
                "build": ["cmake >=3.25"],
                "host": ["zlib >=1.2.13,<1.3.0"],
                "run": ["zlib >=1.2.13,<2.0.0"],
            },
            "run_exports": [
                {
                    "pkg": "zlib",
                    "min_ver": "1.2.13",
                    "min_inc": True,
                    "max_ver": "2.0.0",
                    "max_inc": False,
                }
            ],
        },
        "autopsy": {"log_text": "", "matrix_cells": []},
        "payload": {
            "members": [
                {
                    "path": "lib/mod.py",
                    "kind": "file",
                    "mode": 0o644,
                    "uid": 0,
                    "gid": 0,
                    "mtime": 100,
                    "data_hex": b"VALUE = 42\n".hex(),
                    "extra_scan_hex": "",
                }
            ],
            "forbidden_prefixes": ["/opt/bld/slot_99"],
            "source_date_epoch": 200,
        },
        "revdep": {
            "prev_surface": {"api": {"exports": {"VALUE": "int"}}},
            "cand_surface": {"api": {"exports": {"VALUE": "int", "EXTRA": "str"}}},
            "revdeps": [
                {"consumer_id": "client-a", "demands": {"api": {"exports": {"VALUE": "int"}}}}
            ],
            "semver_bump": "minor",
        },
        "notary": {
            "vcs_tree": {"lib/mod.py": "VALUE = 42\n"},
            "tarball_tree": {"lib/mod.py": "VALUE = 42\n", "PKG-INFO": "Name: poly-lib\n"},
            "approval": {
                "auto_sign": True,
                "builder_id": "ci-bot",
                "builder_key": "builder-secret-material",
                "approver_id": "rel-lead",
                "approver_key": "approver-secret-material",
                "secret_key": "hmac-shared-gate-secret",
                "src_channel": "staging",
                "dst_channel": "stable",
                "expiry_epoch": 2_000_000_000,
                "now_epoch": 1_750_000_000,
            },
        },
    }


def test_certify_lifecycle_white_and_black_propagation() -> None:
    bundle = _make_valid_lifecycle_bundle()
    r_rust = certify_lifecycle(bundle, use_rust=True)
    r_py = certify_lifecycle(bundle, use_rust=False)
    assert r_rust["verdict"] == "WHITE"
    assert r_rust == r_py

    bad_bundle = _make_valid_lifecycle_bundle()
    bad_bundle["notary"]["tarball_tree"]["m4/backdoor.m4"] = "AC_DEFUN([INJECT], [evil])\n"
    r_bad = certify_lifecycle(bad_bundle, use_rust=True)
    assert r_bad["verdict"] == "BLACK"
    assert "release_notary" in r_bad["failing_stages"]


def test_cli_all_7_subcommands_rust_and_no_rust(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    bundle = _make_valid_lifecycle_bundle()
    recipe_f = tmp_path / "recipe.json"
    payload_f = tmp_path / "payload.json"
    autopsy_f = tmp_path / "build.log"
    matrix_f = tmp_path / "matrix.json"
    revdep_f = tmp_path / "revdep.json"
    bundle_f = tmp_path / "bundle.json"

    recipe_f.write_text(json.dumps(bundle["recipe"]), encoding="utf-8")
    payload_f.write_text(json.dumps(bundle["payload"]), encoding="utf-8")
    autopsy_f.write_text(
        "src/x.c:3:10: fatal error: missing.h: No such file or directory\n", encoding="utf-8"
    )
    matrix_f.write_text(
        json.dumps(
            [
                {"cell_id": "f1", "coords": {"os": "linux"}, "failed": True},
                {"cell_id": "p1", "coords": {"os": "macos"}, "failed": False},
            ]
        ),
        encoding="utf-8",
    )
    revdep_f.write_text(json.dumps(bundle["revdep"]), encoding="utf-8")
    bundle_f.write_text(json.dumps(bundle), encoding="utf-8")

    assert cli_main(["doctor", "--json"]) == 0
    doc_out = json.loads(capsys.readouterr().out)
    assert doc_out["rust_worker_healthy"] is True

    assert cli_main(["doctor", "--json", "--no-rust"]) == 0
    doc_py = json.loads(capsys.readouterr().out)
    assert doc_py["backend"] == "python-fallback"

    for flag in ([], ["--no-rust"]):
        assert cli_main(["prove-recipe", str(recipe_f), "--json", *flag]) == 0
        capsys.readouterr()
        assert cli_main(["prove-payload", str(payload_f), "--json", *flag]) == 0
        capsys.readouterr()
        assert (
            cli_main(["autopsy-build", str(autopsy_f), "--matrix", str(matrix_f), "--json", *flag])
            == 0
        )
        capsys.readouterr()
        assert cli_main(["prove-revdep", str(revdep_f), "--json", *flag]) == 0
        capsys.readouterr()
        assert cli_main(["certify-lifecycle", str(bundle_f), "--format", "svg", *flag]) == 0
        svg_txt = capsys.readouterr().out
        assert svg_txt.startswith("<svg ")


def test_mcp_server_12_tools_and_8k_wire_compaction(
    capsys: pytest.CaptureFixture[str],
) -> None:
    assert run_self_test() == 0
    self_out = json.loads(capsys.readouterr().out)
    assert self_out == {"ok": True, "tools": 17}

    list_resp = handle_request({"jsonrpc": "2.0", "id": 10, "method": "tools/list"})
    names = [t["name"] for t in list_resp["result"]["tools"]]
    assert names == [
        "pkg_probatio_prove_recipe",
        "pkg_probatio_prove_payload",
        "pkg_probatio_autopsy_build",
        "pkg_probatio_prove_revdep",
        "pkg_probatio_notarize_release",
        "pkg_probatio_certify_lifecycle",
        "pkg_probatio_doctor",
        "pkg_probatio_prove_dlopen",
        "pkg_probatio_prove_freethread",
        "pkg_probatio_prove_waves",
        "pkg_probatio_prove_script",
        "pkg_probatio_bisect_builds",
        "pkg_probatio_prove_sysroot",
        "pkg_probatio_prove_pip_bridge",
        "pkg_probatio_prove_recipe_v1",
        "pkg_probatio_prove_clobber",
        "pkg_probatio_prove_provenance",
    ]

    # Force a huge autopsy response (> 8,000 chars raw) to verify <= 8,000 char wire compaction.
    many_errors = "\n".join(
        f"src/f{i}.c:1:10: error: distinct failure message padding {'x' * 90}" for i in range(120)
    )
    big_resp = handle_request(
        {
            "jsonrpc": "2.0",
            "id": 11,
            "method": "tools/call",
            "params": {
                "name": "pkg_probatio_autopsy_build",
                "arguments": {"log_text": many_errors},
            },
        }
    )
    wire_text = big_resp["result"]["content"][0]["text"]
    assert len(wire_text) <= MAX_WIRE_CHARS
    parsed = json.loads(wire_text)
    assert parsed["truncated"] is True
    assert len(parsed["receipt_sha256"]) == 64
