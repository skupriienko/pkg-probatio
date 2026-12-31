"""Regression tests for Conda variants, large archives, BAT guards, and dlopen filters."""

from __future__ import annotations

import hashlib
import io
import json
import struct
import tarfile
import zipfile
from pathlib import Path
from typing import Any

import pytest

from pkg_probatio import (
    MAX_ARCHIVE_BYTES,
    MAX_LOG_BYTES,
    prove_dlopen,
    prove_freethread,
    prove_payload,
    prove_recipe,
    prove_script,
    render_conda_recipe,
    verify_conda_artifact_variant,
)
from pkg_probatio.cli import main as cli_main
from pkg_probatio.mcp_server import handle_request
from pkg_probatio.zstd_codec import ZSTD_MAGIC_U32


def _encode_zstd_raw_frame(payload: bytes) -> bytes:
    """Encode an uncompressed RFC 8878 Zstd frame (4B magic + FHD + blocks + XXH64)."""
    out = bytearray()
    out.extend(struct.pack("<I", ZSTD_MAGIC_U32))
    # single_segment=1, fcs_flag=2 (4-byte FCS), no checksum -> 0xA0
    out.append(0xA0)
    out.extend(struct.pack("<I", len(payload)))
    if not payload:
        out.extend(struct.pack("<I", 1)[:3])
        return bytes(out)
    chunk_sz = 131_072
    offset = 0
    total = len(payload)
    while offset < total:
        end = min(offset + chunk_sz, total)
        is_last = 1 if end == total else 0
        blk = payload[offset:end]
        bh = (len(blk) << 3) | is_last
        out.extend(struct.pack("<I", bh)[:3])
        out.extend(blk)
        offset = end
    return bytes(out)


def _encode_zstd_rle_frame(byte_val: int, count: int) -> bytes:
    """Encode an RLE Zstd frame for decompression-bomb regression testing."""
    out = bytearray()
    out.extend(struct.pack("<I", ZSTD_MAGIC_U32))
    out.append(0xA0)
    out.extend(struct.pack("<I", count))
    rem = count
    while rem > 0:
        step = min(rem, 131_072)
        rem -= step
        is_last = 1 if rem == 0 else 0
        bh = (step << 3) | (1 << 1) | is_last
        out.extend(struct.pack("<I", bh)[:3])
        out.append(byte_val)
    return bytes(out)


def _build_tar_bytes(entries: list[dict[str, Any]]) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        for ent in entries:
            data = bytes(ent.get("data", b""))
            ti = tarfile.TarInfo(name=str(ent["path"]))
            ti.mode = int(ent.get("mode", 0o644))
            ti.uid = 0
            ti.gid = 0
            ti.mtime = 1_700_000_000
            ti.size = len(data)
            tf.addfile(ti, io.BytesIO(data))
    return buf.getvalue()


def _build_conda_v2_file(
    dest: Path,
    *,
    pkg_name: str,
    version: str,
    build_str: str,
    index_json: dict[str, Any],
    pkg_entries: list[dict[str, Any]],
    compress_zstd: bool = False,
) -> Path:
    info_tar = _build_tar_bytes(
        [
            {"path": "info/index.json", "data": json.dumps(index_json, sort_keys=True).encode()},
            {
                "path": "info/paths.json",
                "data": json.dumps(
                    {
                        "paths": [
                            {
                                "_path": ent["path"],
                                "path_type": "hardlink",
                                "sha256": hashlib.sha256(bytes(ent.get("data", b""))).hexdigest(),
                                "size_in_bytes": len(bytes(ent.get("data", b""))),
                            }
                            for ent in pkg_entries
                        ],
                        "paths_version": 1,
                    },
                    sort_keys=True,
                ).encode(),
            },
        ]
    )
    pkg_tar = _build_tar_bytes(pkg_entries)
    stem = f"{pkg_name}-{version}-{build_str}"
    with zipfile.ZipFile(dest, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("metadata.json", json.dumps({"conda_pkg_format_version": 2}))
        if compress_zstd:
            zf.writestr(f"info-{stem}.tar.zst", _encode_zstd_raw_frame(info_tar))
            zf.writestr(f"pkg-{stem}.tar.zst", _encode_zstd_raw_frame(pkg_tar))
        else:
            zf.writestr(f"info-{stem}.tar", info_tar)
            zf.writestr(f"pkg-{stem}.tar", pkg_tar)
    return dest


def _build_elf64_ft_ext(has_gil_not_used: bool) -> bytes:
    """Minimal valid ELF64 shared library exporting PyInit_kern with Py_mod_gil=1 slot."""
    strtab = b"\x00PyInit_kern\x00"
    shstrtab = b"\x00.dynsym\x00.dynstr\x00.rodata\x00.shstrtab\x00"
    rodata = struct.pack("<IIQIIQ", 4, 0, 1 if has_gil_not_used else 0, 0, 0, 0)
    dynsym = struct.pack("<IBBHQQ", 0, 0, 0, 0, 0, 0) + struct.pack(
        "<IBBHQQ", 1, 0x12, 0, 3, 0x1000, 16
    )

    ehdr_sz = 64
    shdr_sz = 64
    dynsym_off = ehdr_sz
    dynstr_off = dynsym_off + len(dynsym)
    rodata_off = dynstr_off + len(strtab)
    shstr_off = rodata_off + len(rodata)
    shoff = shstr_off + len(shstrtab)

    ehdr = (
        b"\x7fELF"
        + bytes([2, 1, 1, 0])
        + b"\x00" * 8
        + struct.pack(
            "<HHIQQQIHHHHHH",
            3,
            0x3E,
            1,
            0,
            0,
            shoff,
            0,
            ehdr_sz,
            0,
            0,
            shdr_sz,
            5,
            4,
        )
    )
    sh_null = struct.pack("<IIQQQQIIQQ", 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
    sh_dynsym = struct.pack(
        "<IIQQQQIIQQ", 1, 11, 2, 0, dynsym_off, len(dynsym), 2, 1, 8, 24
    )
    sh_dynstr = struct.pack(
        "<IIQQQQIIQQ", 9, 3, 2, 0, dynstr_off, len(strtab), 0, 0, 1, 0
    )
    sh_rodata = struct.pack(
        "<IIQQQQIIQQ", 17, 1, 2, 0, rodata_off, len(rodata), 0, 0, 8, 0
    )
    sh_shstr = struct.pack(
        "<IIQQQQIIQQ", 25, 3, 0, 0, shstr_off, len(shstrtab), 0, 0, 1, 0
    )
    return (
        ehdr
        + dynsym
        + strtab
        + rodata
        + shstrtab
        + sh_null
        + sh_dynsym
        + sh_dynstr
        + sh_rodata
        + sh_shstr
    )


def _assert_parity(a: dict[str, Any], b: dict[str, Any]) -> None:
    assert a == b
    assert a["schema_version"] == "probatio-receipt/v2"
    assert len(str(a["receipt_sha256"])) == 64


def test_p0_1_conda_variant_prefers_python_abi_over_py314h_build_tag(tmp_path: Path) -> None:
    """Ambiguous py314h... build string with python_abi *_cp314t validates cp314t layouts."""
    index_ft = {
        "name": "numcore",
        "version": "1.2.0",
        "build": "py314h5748e39_1",
        "subdir": "linux-64",
        "depends": ["python >=3.14,<3.15.0a0", "python_abi 3.14.* *_cp314t"],
    }
    ext_ft = _build_elf64_ft_ext(has_gil_not_used=True)
    ft_good = _build_conda_v2_file(
        tmp_path / "numcore-1.2.0-py314h5748e39_1.conda",
        pkg_name="numcore",
        version="1.2.0",
        build_str="py314h5748e39_1",
        index_json=index_ft,
        pkg_entries=[
            {
                "path": (
                    "lib/python3.14t/site-packages/numcore/"
                    "_kern.cpython-314t-x86_64-linux-gnu.so"
                ),
                "mode": 0o755,
                "data": ext_ft,
            },
            {
                "path": "lib/python3.14t/site-packages/numcore/__init__.py",
                "mode": 0o644,
                "data": b"__version__ = '1.2.0'\n",
            },
        ],
    )

    r_pay_r = prove_payload(ft_good, profile="conda", verify_variant=True, use_rust=True)
    r_pay_p = prove_payload(ft_good, profile="conda", verify_variant=True, use_rust=False)
    _assert_parity(r_pay_r, r_pay_p)
    assert r_pay_r["verdict"] == "WHITE"
    assert r_pay_r["reason_code"] == "WHITE_PAYLOAD_CLOSURE_PROVEN"

    v_ok = verify_conda_artifact_variant(
        index_ft,
        [
            {
                "path": (
                    "lib/python3.14t/site-packages/numcore/"
                    "_kern.cpython-314t-x86_64-linux-gnu.so"
                ),
                "kind": "file",
            }
        ],
    )
    assert v_ok["verdict"] == "WHITE"
    assert v_ok["detected_python"] == "3.14"
    assert v_ok["is_freethreaded"] is True

    # Wrong GIL layout under FT python_abi still fails closed
    ft_bad = _build_conda_v2_file(
        tmp_path / "numcore-bad-1.2.0-py314h5748e39_1.conda",
        pkg_name="numcore",
        version="1.2.0",
        build_str="py314h5748e39_1",
        index_json=index_ft,
        pkg_entries=[
            {
                "path": (
                    "lib/python3.14/site-packages/numcore/"
                    "_kern.cpython-314-x86_64-linux-gnu.so"
                ),
                "mode": 0o755,
                "data": ext_ft,
            }
        ],
    )
    r_bad_r = prove_payload(ft_bad, profile="conda", verify_variant=True, use_rust=True)
    r_bad_p = prove_payload(ft_bad, profile="conda", verify_variant=True, use_rust=False)
    _assert_parity(r_bad_r, r_bad_p)
    assert r_bad_r["verdict"] == "BLACK"
    assert r_bad_r["reason_code"] == "BLACK_CONDA_VARIANT_LAYOUT_MISMATCH"

    # GIL python_abi *_cp314 with FT lib/python3.14t layout fails closed
    index_gil = {
        "name": "numcore",
        "version": "1.2.0",
        "build": "py314h5748e39_1",
        "subdir": "linux-64",
        "depends": ["python >=3.14,<3.15.0a0", "python_abi 3.14.* *_cp314"],
    }
    v_gil_bad = verify_conda_artifact_variant(
        index_gil,
        [{"path": "lib/python3.14t/site-packages/numcore/__init__.py", "kind": "file"}],
    )
    assert v_gil_bad["verdict"] == "BLACK"
    assert v_gil_bad["reason_code"] == "BLACK_CONDA_VARIANT_LAYOUT_MISMATCH"


def test_p0_2_freethread_ignores_pyc_cache_tags_and_catches_gil_so(tmp_path: Path) -> None:
    """__pycache__/*.cpython-314.pyc files are valid in cp314t; *.cpython-314-*.so is BLACK."""
    ext_ft = _build_elf64_ft_ext(has_gil_not_used=True)
    index_ft = {
        "name": "numcore",
        "version": "1.2.0",
        "build": "py314h5748e39_1",
        "subdir": "linux-64",
        "depends": ["python >=3.14,<3.15.0a0", "python_abi 3.14.* *_cp314t"],
    }
    good_arc = _build_conda_v2_file(
        tmp_path / "numcore-pyc-1.2.0-py314h5748e39_1.conda",
        pkg_name="numcore",
        version="1.2.0",
        build_str="py314h5748e39_1",
        index_json=index_ft,
        pkg_entries=[
            {
                "path": (
                    "lib/python3.14t/site-packages/numcore/"
                    "_kern.cpython-314t-x86_64-linux-gnu.so"
                ),
                "mode": 0o755,
                "data": ext_ft,
            },
            {
                "path": (
                    "lib/python3.14t/site-packages/numcore/__pycache__/"
                    "__config__.cpython-314.pyc"
                ),
                "mode": 0o644,
                "data": b"\xcb\r\r\n" + b"\x00" * 12,
            },
            {
                "path": (
                    "lib/python3.14t/site-packages/numcore/__pycache__/"
                    "__init__.cpython-314.opt-1.pyc"
                ),
                "mode": 0o644,
                "data": b"\xcb\r\r\n" + b"\x00" * 12,
            },
        ],
    )
    for req_abi in ("auto", "cp314t"):
        r_r = prove_freethread(good_arc, target_abi=req_abi, use_rust=True)
        r_p = prove_freethread(good_arc, target_abi=req_abi, use_rust=False)
        _assert_parity(r_r, r_p)
        assert r_r["verdict"] == "WHITE"
        assert r_r["reason_code"] == "WHITE_FREETHREAD_SAFE"
        assert r_r["target_abi"] == "cp314t"

    bad_so_arc = _build_conda_v2_file(
        tmp_path / "numcore-badso-1.2.0-py314h5748e39_1.conda",
        pkg_name="numcore",
        version="1.2.0",
        build_str="py314h5748e39_1",
        index_json=index_ft,
        pkg_entries=[
            {
                "path": (
                    "lib/python3.14t/site-packages/numcore/"
                    "_kern.cpython-314-x86_64-linux-gnu.so"
                ),
                "mode": 0o755,
                "data": ext_ft,
            }
        ],
    )
    rb_r = prove_freethread(bad_so_arc, target_abi="cp314t", use_rust=True)
    rb_p = prove_freethread(bad_so_arc, target_abi="cp314t", use_rust=False)
    _assert_parity(rb_r, rb_p)
    assert rb_r["verdict"] == "BLACK"
    assert rb_r["reason_code"] == "BLACK_FREETHREAD_LAYOUT_MISMATCH"


def test_p0_3_variant_list_normalization_and_invalid_rejection(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """1-element list variant matches scalar; multi-value/empty/dict variants fail closed."""
    meta = (
        "package:\n"
        "  name: randcore\n"
        "  version: 1.0.0\n"
        "requirements:\n"
        "  host:\n"
        "    - python\n"
        "  run:\n"
        "    - python\n"
    )
    cbc = "python:\n  - 3.13.* *_cp313\n"
    scalar_var = {"python": "3.14.* *_cp314t", "blas_impl": "openblas"}
    list_var = {"python": ["3.14.* *_cp314t"], "blas_impl": "openblas"}

    ren_scalar = render_conda_recipe(meta, cbc=cbc, variant=scalar_var)
    ren_list = render_conda_recipe(meta, cbc=cbc, variant=list_var)
    assert ren_scalar["build_tags"] == {"HOST:python": "*_cp314t"}
    assert ren_list["build_tags"] == ren_scalar["build_tags"]
    assert ren_list["requirements"] == ren_scalar["requirements"]

    pr_scalar = prove_recipe(meta, cbc=cbc, variant=scalar_var, use_rust=True)
    pr_list = prove_recipe(meta, cbc=cbc, variant=list_var, use_rust=True)
    _assert_parity(pr_scalar, pr_list)
    assert pr_list["verdict"] == "WHITE"

    meta_file = tmp_path / "meta.yaml"
    meta_file.write_text(meta, encoding="utf-8")
    assert (
        cli_main(
            [
                "render-conda",
                str(meta_file),
                "--variant",
                '{"python":["3.14.* *_cp314t"],"blas_impl":"openblas"}',
                "--json",
            ]
        )
        == 0
    )
    cli_out = json.loads(capsys.readouterr().out)
    assert cli_out["build_tags"] == {"HOST:python": "*_cp314t"}

    for bad_var in (
        {"python": ["3.13.* *_cp313", "3.14.* *_cp314t"]},
        {"python": []},
        {"python": {"ver": "3.14"}},
    ):
        with pytest.raises(ValueError, match="INVALID_VARIANT_OVERRIDE"):
            render_conda_recipe(meta, variant=bad_var)

    assert (
        cli_main(
            [
                "prove-recipe",
                str(meta_file),
                "--variant",
                '{"python":["3.13","3.14"]}',
                "--json",
            ]
        )
        == 2
    )
    capsys.readouterr()


def test_p1_4_large_conda_archive_passes_at_512mib_default_and_bomb_hints(
    tmp_path: Path,
) -> None:
    """Valid >64 MiB .conda artifact passes at 512 MiB default; bomb emits CLI hint."""
    assert MAX_ARCHIVE_BYTES == 536_870_912
    assert MAX_LOG_BYTES == 67_108_864

    # 68 MiB deterministic payload (~16:1 zip deflate ratio < 32:1, ~4.2 MiB outer file)
    unique_4mib = hashlib.shake_128(b"pkg-probatio-large-conda-fixture").digest(4 * 1024 * 1024)
    large_blob = unique_4mib * 17  # 68 MiB
    large_conda = _build_conda_v2_file(
        tmp_path / "largepkg-1.0.0-py314h5748e39_0.conda",
        pkg_name="largepkg",
        version="1.0.0",
        build_str="py314h5748e39_0",
        index_json={
            "name": "largepkg",
            "version": "1.0.0",
            "build": "py314h5748e39_0",
            "subdir": "linux-64",
            "depends": ["python >=3.14,<3.15.0a0", "python_abi 3.14.* *_cp314t"],
        },
        pkg_entries=[
            {
                "path": "lib/python3.14t/site-packages/largepkg/data.bin",
                "mode": 0o644,
                "data": large_blob,
            }
        ],
    )

    for fn in (
        lambda rust: prove_payload(
            large_conda, profile="conda", verify_variant=True, use_rust=rust
        ),
        lambda rust: prove_freethread(large_conda, target_abi="cp314t", use_rust=rust),
        lambda rust: prove_dlopen(large_conda, use_rust=rust),
    ):
        rr = fn(True)
        rp = fn(False)
        _assert_parity(rr, rp)
        assert rr["verdict"] == "WHITE"

    # Explicit tight cap triggers BLACK_DECOMPRESSION_BOMB with deterministic CLI hint
    tight_r = prove_payload(large_conda, max_archive_bytes=16_777_216, use_rust=True)
    tight_p = prove_payload(large_conda, max_archive_bytes=16_777_216, use_rust=False)
    _assert_parity(tight_r, tight_p)
    assert tight_r["verdict"] == "BLACK"
    assert tight_r["reason_code"] == "BLACK_DECOMPRESSION_BOMB"
    assert "pass --max-archive-bytes >= 33554432" in tight_r["witness"]["hint"]
    assert tight_r["witness"]["max_archive_bytes"] == 16_777_216

    # True > 32:1 RLE bomb still fails closed at default 512 MiB
    bomb_zst = tmp_path / "true_bomb.tar.zst"
    bomb_zst.write_bytes(_encode_zstd_rle_frame(0x00, 524_288))
    br = prove_payload(bomb_zst, use_rust=True)
    bp = prove_payload(bomb_zst, use_rust=False)
    _assert_parity(br, bp)
    assert br["verdict"] == "BLACK"
    assert br["reason_code"] == "BLACK_DECOMPRESSION_BOMB"


def test_p1_5_bat_parenthesized_errorlevel_block_and_independent_pip_check() -> None:
    """Multi-command parenthesized `if errorlevel 1 (... exit /b 1)` passes Plane 5."""
    bat_clean = (
        "@echo off\n"
        '"%PYTHON%" -m build --wheel --no-isolation --skip-dependency-check ^\n'
        "    -Cbuilddir=builddir ^\n"
        "    -Ccompile-args=-j4\n"
        "if errorlevel 1 (\n"
        "  type builddir\\meson-logs\\meson-log.txt\n"
        "  exit /b 1\n"
        ")\n"
        '"%PYTHON%" -m pip install --no-deps --no-build-isolation .\n'
        "if errorlevel 1 exit /b 1\n"
    )
    rc_r = prove_script(bat_clean, dialect="bat", script_name="bld.bat", use_rust=True)
    rc_p = prove_script(bat_clean, dialect="bat", script_name="bld.bat", use_rust=False)
    _assert_parity(rc_r, rc_p)
    assert rc_r["verdict"] == "WHITE"
    assert rc_r["reason_code"] == "WHITE_SCRIPT_HERMETIC"

    # Independent pip offline-flag violation still reported, without false BLACK_SCRIPT_FAIL_OPEN
    bat_pip = (
        "@echo off\n"
        '"%PYTHON%" -m build --wheel --no-isolation ^\n'
        "    -Cbuilddir=builddir\n"
        "if errorlevel 1 (\n"
        "  type builddir\\meson-logs\\meson-log.txt\n"
        "  exit /b 1\n"
        ")\n"
        "for /f %%f in ('dir /b dist\\*.whl') do (\n"
        "  \"%PYTHON%\" -m pip install %%f\n"
        "  if errorlevel 1 exit /b 1\n"
        ")\n"
    )
    rp_r = prove_script(bat_pip, dialect="bat", script_name="bld.bat", use_rust=True)
    rp_p = prove_script(bat_pip, dialect="bat", script_name="bld.bat", use_rust=False)
    _assert_parity(rp_r, rp_p)
    assert rp_r["verdict"] == "BLACK"
    assert rp_r["reason_code"] == "BLACK_SCRIPT_NETWORK_EGRESS"
    assert all(v["reason_code"] != "BLACK_SCRIPT_FAIL_OPEN" for v in rp_r["violations"])

    # Unclosed or else-only errorlevel blocks must still fail closed
    for bad_bat in (
        "@echo off\ncmake --build build\nif errorlevel 1 (\n  type build.log\n)\n",
        "@echo off\ncmake --build build\nif errorlevel 1 (\n  echo bad\n) else (\n  exit /b 1\n)\n",
    ):
        rb_r = prove_script(bad_bat, dialect="bat", script_name="bld.bat", use_rust=True)
        rb_p = prove_script(bad_bat, dialect="bat", script_name="bld.bat", use_rust=False)
        _assert_parity(rb_r, rb_p)
        assert rb_r["verdict"] == "BLACK"
        assert rb_r["reason_code"] == "BLACK_SCRIPT_FAIL_OPEN"


def test_p2_6_dlopen_os_sys_allowlist_and_exclude_tests_flag(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """OS system libraries pass by default; --exclude-tests skips test files only."""
    os_branch_py = (
        "import ctypes, sys\n"
        "if sys.platform == 'win32':\n"
        "    files = ['api-ms-win-crt-math-l1-1-0.dll']\n"
        "elif sys.platform == 'darwin':\n"
        "    files = ['libm.dylib']\n"
        "else:\n"
        "    files = ['libm.so', 'libm.so.6']\n"
        "for f in files:\n"
        "    ctypes.CDLL(f)\n"
    )
    test_only_py = "import ctypes\nctypes.CDLL('libtestonly_fixture.so.1')\n"
    arc_path = tmp_path / "pkg_with_tests.tar"
    arc_path.write_bytes(
        _build_tar_bytes(
            [
                {"path": "pkg/sub/core.py", "data": os_branch_py.encode()},
                {"path": "pkg/sub/tests/test_custom.py", "data": test_only_py.encode()},
                {
                    "path": "pkg/sub/tests/__pycache__/test_custom.cpython-314.pyc",
                    "data": b"\xcb\r\r\n" + b"\x00" * 12,
                },
            ]
        )
    )

    # Default mode flags shipped test file
    r_def_r = prove_dlopen(arc_path, use_rust=True)
    r_def_p = prove_dlopen(arc_path, use_rust=False)
    _assert_parity(r_def_r, r_def_p)
    assert r_def_r["verdict"] == "BLACK"
    assert r_def_r["reason_code"] == "BLACK_SHADOW_DEP_UNDECLARED"
    assert r_def_r["witness"]["candidate"] == "libtestonly_fixture.so.1"

    # exclude_tests=True skips test files while passing OS system libs in core.py
    r_ex_r = prove_dlopen(arc_path, exclude_tests=True, use_rust=True)
    r_ex_p = prove_dlopen(arc_path, exclude_tests=True, use_rust=False)
    _assert_parity(r_ex_r, r_ex_p)
    assert r_ex_r["verdict"] == "WHITE"
    assert r_ex_r["reason_code"] == "WHITE_DLOPEN_CLOSED"
    assert r_ex_r["witness"]["excluded_test_members"] == 2
    assert r_ex_r["witness"]["members_scanned"] == 1

    # CLI & MCP wiring
    assert cli_main(["prove-dlopen", str(arc_path), "--exclude-tests", "--json"]) == 0
    cli_res = json.loads(capsys.readouterr().out)
    assert cli_res["verdict"] == "WHITE"

    mcp_res = handle_request(
        {
            "jsonrpc": "2.0",
            "id": 91,
            "method": "tools/call",
            "params": {
                "name": "pkg_probatio_prove_dlopen",
                "arguments": {"archive_path": str(arc_path), "exclude_tests": True},
            },
        }
    )
    assert json.loads(mcp_res["result"]["content"][0]["text"])["verdict"] == "WHITE"

    # Non-test undeclared runtime dependency still fails closed even with exclude_tests=True
    bad_core_arc = tmp_path / "bad_core.tar"
    bad_core_arc.write_bytes(
        _build_tar_bytes(
            [
                {
                    "path": "pkg/sub/core.py",
                    "data": b"import ctypes\nctypes.CDLL('libundeclared_runtime.so.1')\n",
                },
                {"path": "pkg/sub/tests/test_custom.py", "data": test_only_py.encode()},
            ]
        )
    )
    rcore_r = prove_dlopen(bad_core_arc, exclude_tests=True, use_rust=True)
    rcore_p = prove_dlopen(bad_core_arc, exclude_tests=True, use_rust=False)
    _assert_parity(rcore_r, rcore_p)
    assert rcore_r["verdict"] == "BLACK"
    assert rcore_r["reason_code"] == "BLACK_SHADOW_DEP_UNDECLARED"
    assert rcore_r["witness"]["candidate"] == "libundeclared_runtime.so.1"

    # Hard security gate (path escape) inside tests/ still fails closed with exclude_tests=True
    esc_arc = tmp_path / "test_escape.tar"
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        ti = tarfile.TarInfo(name="pkg/sub/tests/bad_link")
        ti.type = tarfile.SYMTYPE
        ti.linkname = "../../../../etc/passwd"
        tf.addfile(ti)
    esc_arc.write_bytes(buf.getvalue())
    resc_r = prove_dlopen(esc_arc, exclude_tests=True, use_rust=True)
    resc_p = prove_dlopen(esc_arc, exclude_tests=True, use_rust=False)
    _assert_parity(resc_r, resc_p)
    assert resc_r["verdict"] == "BLACK"
    assert resc_r["reason_code"] == "BLACK_ARCHIVE_LINK_OR_PATH_ESCAPE"
