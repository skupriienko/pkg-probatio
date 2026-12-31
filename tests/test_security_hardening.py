"""Wave 2D security hardening regression tests (CWE-22/61/78/79/88/150/200/209/400/526/674)."""

from __future__ import annotations

import json
import os
import re
import struct
import sys
import tarfile
import time
import zipfile
from pathlib import Path
from typing import Any

import pytest

from pkg_probatio import (
    autopsy_build,
    build_stage_chain,
    close_persistent_worker,
    decompress_zstd,
    decompress_zstd_pure,
    doctor_status,
    expand_conda_variants,
    key_fingerprint,
    load_conda_build_config,
    notarize_release,
    probe_cli_surface,
    prove_payload,
    render_ascii_dossier,
    render_conda_recipe,
    render_html_dossier,
    render_svg_dossier,
    sign_approval_token,
)
from pkg_probatio import rust_bridge as bridge_mod
from pkg_probatio import zstd_codec as zstd_mod
from pkg_probatio.cli import main as cli_main
from pkg_probatio.conda_adapter import eval_conda_selector, parse_conda_yaml
from pkg_probatio.mcp_server import handle_request
from pkg_probatio.zstd_codec import ZSTD_MAGIC, ZstdDecompressionBombError, ZstdFormatError


def test_sec_01_external_arena_path_rejected_fail_closed(tmp_path: Path) -> None:
    """Caller-supplied arena_path is rejected in prove_payload(dict) and MCP prove_payload."""
    canary = tmp_path / "host_secret.txt"
    canary.write_bytes(b"TOP_SECRET_CANARY_TOKEN\n")

    malicious_ir: dict[str, Any] = {
        "arena_path": str(canary),
        "members": [
            {"path": "leak.bin", "kind": "file", "mode": 0o644, "data_off": 0, "data_len": 16}
        ],
        "forbidden_prefixes": ["TOP_SECRET"],
    }
    for use_rust in (True, False):
        with pytest.raises(ValueError, match="REJECTED_EXTERNAL_ARENA_PATH"):
            prove_payload(malicious_ir, use_rust=use_rust)

    # MCP top-level and nested payload dict both reject external arena_path.
    for tool_args in (
        {"arena_path": str(canary), "payload": {"members": []}},
        {"payload": malicious_ir},
    ):
        resp = handle_request(
            {
                "jsonrpc": "2.0",
                "id": 101,
                "method": "tools/call",
                "params": {"name": "pkg_probatio_prove_payload", "arguments": tool_args},
            }
        )
        assert "error" in resp
        assert "REJECTED_EXTERNAL_ARENA_PATH" in resp["error"]["message"]


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="POSIX mkfifo required")
def test_sec_02_posix_fifo_named_pipe_rejected_without_hanging(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """POSIX FIFO named pipes fail closed fast (< 1s) across payload, autopsy, recipe, and CLI."""
    fifo = tmp_path / "blocked.fifo"
    os.mkfifo(fifo)

    t0 = time.perf_counter()
    r_pay_rust = prove_payload(fifo, use_rust=True)
    r_pay_py = prove_payload(fifo, use_rust=False)
    assert time.perf_counter() - t0 < 1.0
    assert r_pay_rust == r_pay_py
    assert r_pay_rust["verdict"] == "BLACK"
    assert r_pay_rust["reason_code"] == "BLACK_MALFORMED_ARCHIVE"

    t1 = time.perf_counter()
    for use_rust in (True, False):
        with pytest.raises(ValueError, match="REJECTED_NON_REGULAR_LOG_FILE"):
            autopsy_build(fifo, use_rust=use_rust)
    assert time.perf_counter() - t1 < 1.0

    t2 = time.perf_counter()
    with pytest.raises(ValueError, match="REJECTED_NON_REGULAR_FILE"):
        load_conda_build_config(fifo)
    with pytest.raises(ValueError, match="REJECTED_NON_REGULAR_FILE"):
        render_conda_recipe(fifo)
    assert time.perf_counter() - t2 < 1.0

    t3 = time.perf_counter()
    assert cli_main(["autopsy-build", str(fifo), "--json"]) == 2
    assert cli_main(["prove-payload", str(fifo), "--json"]) == 2
    assert time.perf_counter() - t3 < 1.0
    capsys.readouterr()


def test_sec_03_archive_member_count_bomb_rejected_parity(tmp_path: Path) -> None:
    """Archives exceeding 32,768 members fail closed as BLACK_DECOMPRESSION_BOMB (Rust == Py)."""
    member_count = 32_775

    # 1. TAR member-count bomb
    tar_path = tmp_path / "member_bomb.tar"
    tar_chunks = [tarfile.TarInfo(f"m{i:05d}.txt").tobuf() for i in range(member_count)]
    tar_chunks.append(b"\x00" * 1024)
    tar_path.write_bytes(b"".join(tar_chunks))

    rt_rust = prove_payload(tar_path, use_rust=True)
    rt_py = prove_payload(tar_path, use_rust=False)
    assert rt_rust == rt_py
    assert rt_rust["verdict"] == "BLACK"
    assert rt_rust["reason_code"] == "BLACK_DECOMPRESSION_BOMB"

    # 2. ZIP member-count bomb
    zip_path = tmp_path / "member_bomb.zip"
    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_STORED) as zf:
        for i in range(member_count):
            zf.writestr(f"z{i:05d}.txt", b"")

    rz_rust = prove_payload(zip_path, use_rust=True)
    rz_py = prove_payload(zip_path, use_rust=False)
    assert rz_rust == rz_py
    assert rz_rust["verdict"] == "BLACK"
    assert rz_rust["reason_code"] == "BLACK_DECOMPRESSION_BOMB"


def test_sec_04_oversized_zstd_fcs_and_window_descriptor_rejected(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Oversized Zstd Frame_Content_Size and 3.75 GiB Window_Descriptor reject before allocation."""
    # Frame A: single_segment=1, fcs_flag=2 (4B), declaring 1 GiB output in 12 bytes.
    fcs_bomb = ZSTD_MAGIC + bytes([0xA0]) + struct.pack("<I", 1_000_000_000) + b"\x01\x00\x00"
    with pytest.raises(ZstdDecompressionBombError):
        decompress_zstd_pure(fcs_bomb, max_output_bytes=1_048_576)

    # Frame B: single_segment=0, Window_Descriptor=0xFF (exponent=31, mantissa=7 -> 3.75 GiB).
    win_bomb = ZSTD_MAGIC + bytes([0x00, 0xFF]) + b"\x01\x00\x00"
    with pytest.raises((ZstdDecompressionBombError, ZstdFormatError)):
        decompress_zstd_pure(win_bomb, max_output_bytes=1_048_576)

    # Verify Rust zstd fast path rejects both identically.
    monkeypatch.setattr(zstd_mod, "_STDLIB_ZSTD", None)
    with pytest.raises(ZstdDecompressionBombError):
        decompress_zstd(fcs_bomb, max_output_bytes=1_048_576, use_rust=True)
    with pytest.raises((ZstdDecompressionBombError, ZstdFormatError)):
        decompress_zstd(win_bomb, max_output_bytes=1_048_576, use_rust=True)

    # Verify prove_payload returns BLACK_DECOMPRESSION_BOMB identically across Rust and Python.
    fcs_path = tmp_path / "fcs_bomb.tar.zst"
    fcs_path.write_bytes(fcs_bomb)
    rf_rust = prove_payload(fcs_path, max_archive_bytes=1_048_576, use_rust=True)
    rf_py = prove_payload(fcs_path, max_archive_bytes=1_048_576, use_rust=False)
    assert rf_rust == rf_py
    assert rf_rust["verdict"] == "BLACK"
    assert rf_rust["reason_code"] == "BLACK_DECOMPRESSION_BOMB"

    win_path = tmp_path / "win_bomb.tar.zst"
    win_path.write_bytes(win_bomb)
    rw_rust = prove_payload(win_path, max_archive_bytes=1_048_576, use_rust=True)
    rw_py = prove_payload(win_path, max_archive_bytes=1_048_576, use_rust=False)
    assert rw_rust == rw_py
    assert rw_rust["verdict"] == "BLACK"
    assert rw_rust["reason_code"] in ("BLACK_DECOMPRESSION_BOMB", "BLACK_MALFORMED_ARCHIVE")


def test_sec_05_cbc_cartesian_explosion_yaml_depth_expr_depth_and_jinja_loop_caps() -> None:
    """CBC > 1,024 variants, deep YAML (> 32), deep expr (> 48), and Jinja loops (> 256) fail."""
    huge_cbc: dict[str, Any] = {f"axis_{i:02d}": ["a", "b"] for i in range(11)}  # 2^11 = 2048
    with pytest.raises(ValueError, match="VARIANT_BUDGET_EXCEEDED"):
        expand_conda_variants(huge_cbc)

    deep_yaml = "\n".join(f"{'  ' * i}k{i}:" for i in range(40)) + f"\n{'  ' * 40}leaf: 1\n"
    with pytest.raises(ValueError, match="YAML_DEPTH_EXCEEDED"):
        parse_conda_yaml(deep_yaml)

    deep_expr = "(" * 60 + "True" + ")" * 60
    with pytest.raises(ValueError, match="EXPR_DEPTH_EXCEEDED"):
        eval_conda_selector(deep_expr, {"linux": True})

    big_list = ", ".join(str(i) for i in range(300))
    loop_recipe = (
        f"{{% set items = [{big_list}] %}}\n"
        "package:\n"
        "  name: loop-bomb\n"
        "  version: 1.0.0\n"
        "requirements:\n"
        "  run:\n"
        "    - {% for x in items %}a{% endfor %}\n"
    )
    with pytest.raises(ValueError, match="JINJA_LOOP_LIMIT_EXCEEDED"):
        render_conda_recipe(loop_recipe)


def test_sec_06_persistent_worker_env_isolation_and_restart(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Persistent Rust worker receives scrubbed sterile env and restarts cleanly."""
    monkeypatch.setenv("PROBATIO_TEST_SECRET", "canary-secret-token-777")
    close_persistent_worker()
    assert bridge_mod._WORKER_PROC is None

    status = doctor_status(use_rust=True)
    assert status["rust_worker_healthy"] is True
    proc = bridge_mod._WORKER_PROC
    assert proc is not None
    pid = proc.pid

    proc_env_path = Path(f"/proc/{pid}/environ")
    if sys.platform.startswith("linux") and proc_env_path.is_file():
        try:
            raw_env = proc_env_path.read_bytes()
        except OSError:
            raw_env = b""
        if raw_env:
            assert b"PROBATIO_TEST_SECRET" not in raw_env
            assert b"canary-secret-token-777" not in raw_env

    close_persistent_worker()
    assert bridge_mod._WORKER_PROC is None
    status2 = doctor_status(use_rust=True)
    assert status2["rust_worker_healthy"] is True
    assert bridge_mod._WORKER_PROC is not None
    assert bridge_mod._WORKER_PROC.pid != pid


def test_sec_07_report_xss_escaping_csp_monochrome_and_ascii_control_stripping() -> None:
    """HTML/SVG escape XSS payloads, emit strict CSP, keep #000000/#FFFFFF, strip ANSI/BiDi."""
    xss_pkg = '<script>alert(1)</script>"onload=1\x1b[31m\u202e'
    xss_reason = 'BLACK_<img src=x onerror="pwn()">\u2066'
    sample_res: dict[str, Any] = {
        "pkg_name": xss_pkg,
        "version": '1.0.0"<svg/onload=1>',
        "verdict": "BLACK",
        "reason_code": xss_reason,
        "receipt_sha256": "a" * 64,
    }

    html_doc = render_html_dossier(sample_res)
    svg_doc = render_svg_dossier(sample_res)
    ascii_doc = render_ascii_dossier(sample_res)

    assert "<script>" not in html_doc
    assert "<script>" not in svg_doc
    assert "&lt;script&gt;alert(1)&lt;/script&gt;&quot;onload=1" in html_doc
    assert "&lt;script&gt;alert(1)&lt;/script&gt;&quot;onload=1" in svg_doc
    assert '<meta http-equiv="Content-Security-Policy"' in html_doc
    assert '<meta name="referrer" content="no-referrer">' in html_doc

    hex_colors = {c.upper() for c in re.findall(r"#[0-9a-fA-F]{6}", html_doc + svg_doc)}
    assert hex_colors <= {"#000000", "#FFFFFF"}

    assert "\x1b" not in ascii_doc
    assert "\u202e" not in ascii_doc
    assert "\u2066" not in ascii_doc
    assert "\u202e" not in html_doc
    assert "\u202e" not in svg_doc


def test_sec_08_mcp_jsonrpc_version_bidi_nul_and_allowed_root_confinement(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """MCP enforces jsonrpc=='2.0', BiDi/NUL pre-gate, and PKG_PROBATIO_ALLOWED_ROOT."""
    # 1. Invalid JSON-RPC version -> -32600
    bad_ver = handle_request({"jsonrpc": "1.0", "id": 1, "method": "tools/list"})
    assert bad_ver["error"]["code"] == -32600

    # 2. BiDi in tool arguments -> rejected before dispatch
    bidi_resp = handle_request(
        {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "pkg_probatio_prove_recipe",
                "arguments": {"meta_yaml": "package:\n  name: bad\u202epkg\n  version: 1.0\n"},
            },
        }
    )
    assert "error" in bidi_resp

    # 3. NUL byte in log_text -> rejected before dispatch
    nul_resp = handle_request(
        {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "pkg_probatio_autopsy_build",
                "arguments": {"log_text": "ok\x00evil\n"},
            },
        }
    )
    assert "error" in nul_resp

    # 4. PKG_PROBATIO_ALLOWED_ROOT blocks ../ traversal while allowing inside root
    allowed_root = tmp_path / "sandbox_root"
    allowed_root.mkdir()
    inside_log = allowed_root / "ok.log"
    inside_log.write_text("clean build output\n", encoding="utf-8")
    outside_log = tmp_path / "outside.log"
    outside_log.write_text("outside secret\n", encoding="utf-8")

    monkeypatch.setenv("PKG_PROBATIO_ALLOWED_ROOT", str(allowed_root))

    ok_resp = handle_request(
        {
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "pkg_probatio_autopsy_build",
                "arguments": {"log_path": str(inside_log), "build_succeeded": True},
            },
        }
    )
    assert "result" in ok_resp
    assert json.loads(ok_resp["result"]["content"][0]["text"])["verdict"] == "WHITE"

    traversal_path = str(allowed_root / ".." / "outside.log")
    blocked_resp = handle_request(
        {
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {
                "name": "pkg_probatio_autopsy_build",
                "arguments": {"log_path": traversal_path, "build_succeeded": True},
            },
        }
    )
    assert "error" in blocked_resp
    assert "PATH_OUTSIDE_ALLOWED_ROOT" in blocked_resp["error"]["message"]


def test_sec_09_probe_cli_surface_blocks_shells_wrappers_and_python_eval_flags(
    tmp_path: Path,
) -> None:
    """probe_cli_surface blocks leading '-', env, xargs, perl, and python -c/-m; allows script."""
    for bad_cmd in (
        ["-flag-exe", "--help"],
        ["env", "id"],
        ["xargs", "echo"],
        ["perl", "-e", "print 1"],
        [sys.executable, "-c", "print(1)"],
        [sys.executable, "-m", "json.tool"],
    ):
        res = probe_cli_surface(bad_cmd)
        assert res["ok"] is False
        assert res["reason_code"] == "BLACK_UNSAFE_CLI_PROBE"

    safe_script = tmp_path / "safe_cli.py"
    safe_script.write_text("print('--json --strict')\n", encoding="utf-8")
    ok_res = probe_cli_surface([sys.executable, str(safe_script)], timeout=2.0)
    assert ok_res["ok"] is True
    assert "--json" in ok_res["flags"]


def test_sec_10_notarize_release_never_leaks_secret_key_in_white_or_black() -> None:
    """secret_key, builder_key, and approver_key never appear in serialized WHITE/BLACK output."""
    secret_canary = "SUPER_SECRET_HMAC_KEY_CANARY_987654"
    builder_canary = "BUILDER_PRIVATE_KEY_CANARY_111111"
    approver_canary = "APPROVER_PRIVATE_KEY_CANARY_222222"

    receipts = {
        st_name: f"{i + 1:064x}"
        for i, st_name in enumerate(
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
    a_fp = key_fingerprint(approver_canary)
    b_fp = key_fingerprint(builder_canary)
    art_sha = "e" * 64
    sig = sign_approval_token(
        secret_key=secret_canary,
        pkg_name="sec-pkg",
        version="1.0.0",
        artifact_sha256=art_sha,
        chain_head_h7=links[6]["chain_hash"],
        src_channel="staging",
        dst_channel="stable",
        expiry_epoch=2_000_000_000,
        approver_id="rel-approver",
        approver_key_fp=a_fp,
    )
    white_manifest: dict[str, Any] = {
        "pkg_name": "sec-pkg",
        "version": "1.0.0",
        "artifact_sha256": art_sha,
        "vcs_tree": {"a.py": "X=1\n"},
        "tarball_tree": {"a.py": "X=1\n"},
        "stage_links": links,
        "approval": {
            "builder_id": "ci-bot",
            "builder_key": builder_canary,
            "builder_key_fp": b_fp,
            "approver_id": "rel-approver",
            "approver_key": approver_canary,
            "approver_key_fp": a_fp,
            "secret_key": secret_canary,
            "src_channel": "staging",
            "dst_channel": "stable",
            "expiry_epoch": 2_000_000_000,
            "now_epoch": 1_750_000_000,
            "signature": sig,
        },
    }
    black_manifest: dict[str, Any] = {
        **white_manifest,
        "approval": {**white_manifest["approval"], "signature": "0" * 64},
    }

    for manifest, expected_verdict in ((white_manifest, "WHITE"), (black_manifest, "BLACK")):
        r_rust = notarize_release(manifest, use_rust=True)
        r_py = notarize_release(manifest, use_rust=False)
        assert r_rust == r_py
        assert r_rust["verdict"] == expected_verdict
        serialized = json.dumps(r_rust, sort_keys=True)
        for secret in (secret_canary, builder_canary, approver_canary):
            assert secret not in serialized
