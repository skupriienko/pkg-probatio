"""Wave 2C tests: persistent worker daemon, direct-Rust archive/log paths, and live conda-build."""

from __future__ import annotations

import base64
import concurrent.futures
import contextlib
import hashlib
import io
import json
import struct
import tarfile
import tempfile
import time
import zipfile
import zlib
from pathlib import Path
from typing import Any

import pytest

from pkg_probatio import (
    autopsy_build,
    build_stage_chain,
    certify_lifecycle,
    close_persistent_worker,
    decompress_zstd,
    decompress_zstd_pure,
    doctor_status,
    key_fingerprint,
    notarize_release,
    prove_payload,
    prove_recipe,
    prove_revdep,
    render_conda_recipe,
    sha256_bytes,
    sign_approval_token,
)
from pkg_probatio import payload_closure as payload_mod
from pkg_probatio import rust_bridge as bridge_mod
from pkg_probatio import zstd_codec as zstd_mod
from pkg_probatio.cli import main as cli_main
from pkg_probatio.mcp_server import handle_request
from pkg_probatio.zstd_codec import (
    ZSTD_MAGIC,
    ZstdDecompressionBombError,
    ZstdFormatError,
    xxh64,
)

# ---------------------------------------------------------------------------
# Deterministic Pre-Built RFC 8878 Compressed Zstd Golden Frames (3.10-3.14)
# ---------------------------------------------------------------------------

_GOLDEN_PLAIN_1 = (
    b"pkg-probatio conda v0.2.0 formal proof receipt witness mus galois closure\n" * 16
)
_GOLDEN_ZSTD_1 = base64.b64decode(
    "KLUv/WSgA1UCAKIEEBaQF7gBILNhQ3t7akHSzMzBJsfr/XwCgNO1P8SLP2a8C3n3ksKDVeKR"
    "U5df08eQvngIgRgGGyGd+KhscM2AKWQBAMoUzR+ilJkCeQ=="
)

_GOLDEN_PLAIN_2 = (
    b'{"name":"pkg-probatio","version":"0.2.0","subdir":"linux-64",'
    b'"depends":["python >=3.14,<3.15","zlib >=1.2.13,<2.0a0"]}\n' * 10
    + bytes(range(32, 127)) * 4
)
_GOLDEN_ZSTD_2 = base64.b64decode(
    "KLUv/WQiBb0GAEJMLh6QsB0AXaMwAt0xAAAAgAbiDfxlll4AAAAAEAAA4AFJ5NFYJA6FQeBt"
    "1z96ln1xj9d3uhz84tz2ZqvRZrIY7OVqsVaqFOpkKpFGohDo4+lwNpoM5mKpUNjJKolAHg41"
    "baAnwyz5QpFAHAwFwuAFAQCS9mfL8hRF3R4Xn7+D5SpqppRKQJ53N5F+2fr2K8M0/D5/9VEO"
    "gXKP6/66QPv5n2bDPOW52zUcfP5zv1t3rulS16N/fdjXym8MCACfhhhqZEGPvzQB0BGAexPg"
    "TQEemoCagekEaFBUaQ=="
)

_GOLDEN_PLAIN_3 = b"".join(
    b"entry="
    + hashlib.sha256(f"block-{i}".encode()).hexdigest().encode("ascii")
    + b" status=WHITE mode=0664\n"
    for i in range(40)
)
_GOLDEN_ZSTD_3 = base64.b64decode(
    "KLUv/WSwDXUuADqWyBMagCclHcCQWYG0ksRcWYCvULYkScK+jkA1lRM+ATEBMQGWzxvWJ65L"
    "GP+YUc+lBVdaAp7nvN//aA/yW1WEBD+/YOJ6ZXMzS48eLozaY1I9ZAXG3paFm/8MX71qtOvD"
    "n+3KFWG/Ulx4cyUXXih04oU3JRq358zcZvaJuo8mUDtU1+1CVQeZcuDOfL3qmyILW9sEQ6bw"
    "djp9FbneOQ98c50jUYzZ2t0Kt1wUN+Wu5hwxYSrBMU293J/DmtdNditkY6WIl9NVK8XjmZIj"
    "KNpSOyYlne6FTS7CCvIfyPFqKRzxSePqc3xHnTV4jBLjkGYbm97a8XIEj6BBbvGkG1hJqtKm"
    "KKRbss8Rvp/8XviWeXFMPf0bZTX27hgt3YQz/YxzTBVNJEBmUeBNgAAEBQA4YCCAAgMDDvTA"
    "gCCWexTzg6zSYLhiYHlKGw0hWXke7MnSi+8ypgNPfuaNcQsOKOBgAA+MWkjJ7b/YUoRX/x2C"
    "0T4fR3Pkx39VJskxabf/czhS13Kv4GNwdgU87FChpioImUNkr8vdfC3kOtK+59dM2wv25NGT"
    "Ukhk0zzjoxLz8JxclsGX5fk8OD3Fofwaw/6scsOb1lo8Ha6Oho4/TNfOIoGcklbrqQMW9Wgh"
    "p3V9ohmR7oRhsUkJz1543bFtg3HByZu4DzEbKTrJ4sVChoSal866unDsly08OieO5GNc6G7t"
    "L69juLb356fAvqnAbRN7Klk8aDUc2P7ixJPZsbIvUOiOdxvMGNckCapzsnHtFR/S6+vn0jNY"
    "UXdwt4cIuRH8Hj9lKy7R8umCUIW7I2Wg4roNVdw8m80Bhx/TO0OEEuyLFH67RFq3IKnnvnl2"
    "eB3jTSvxE4SkbWtzyENfeKquof+1pBv2ewY1YLhcTxTKV3W/t6wJHVKJkRIPlI0V6aRvxDoL"
    "O5tR3g/4TyWFVk3odRZYsei3WvPZfMFHuac+RMi3sb09j+Oqr2hgRoSmDTyho173cTk5TWOk"
    "m4J8OGtKnVL3c3o7T320HNdZXVGsraUzzHxCQh1ajTiWqOR2uE+LDzdMktJvTEww7xX5LNb7"
    "Zj5xXeeHPkHvDp1/G7Y/I7jG/l9OkGChwqNKQ0EqVKWPxV3L2k0hrDgfLgdtSCZJJZ3qHLE6"
    "FD1Jidvaj04aXd/gMjW16mQ/+TsU8CljKtjbvX85LaVZy6Gk1cdKVBA7NhXuqW7KRLfRysVY"
    "CvHrMjzSk3OJL9HfomQWLCjN/3q4cCPclVoeemS9SNOpOcy5CV1tk6li0J79rotz7bO6nMAb"
    "Ys8OV4YXQ2HKgmYIvFQ/cuZh1J2R95a5y/an59KawJd+mBa2FEP8uOEf233uxUMtsbWFonRl"
    "DFIc7KIowogKcxjKXyuSF5pbcPdX2+B1YU7TrdO0u818t93FmN/MM/mQjaKFQkw50Ujo9TBE"
    "bTFmxIjJ6tVVONRd/BjZNebwwyA1V01tfBjHNFauL0fUwFHhbCntHO5fNm2s3kvVKRnUaEhw"
    "AvIPe1zoY7XTcFH8aeSAoWrtzD9VXosdmlHr5JPBUC0gC8pwZCyNNKFpqHilIxxUjAojO1cn"
    "dlLzXxwsRdJ5GyRpJ30lN4S+YR5iHvVQIZFZE6PRooJL4FYoPjtR8Nszzp8o/cWfv6XruiMr"
    "eaXIG4r3crIYcadeGqti7KCrIXU0fGnqdOgFGameDSaLGArpVDRRqDEMghhiBIYQhATEMGOI"
    "UcjoAXBipEylBxEADhH+V4SZfHVIEJa7NDi9l10zFEXzAADZacPoYCtJgAmFxzwmeRYiiFqm"
    "WylOKjSxGEDHtHnfOUHAw3tMKmRo6TUiV3nUIg6wgJa8/nfHQ3mv5kmnGqo8VMBxvf36ICh5"
    "Iz8dEKAibJBjyS9QAVuFy2hYqBO2z0cV0pGtzIuubjIJ8wCAAhQqjLvIWYIhAzUOq3RdKkwf"
    "pviR7QHL7PBKHkYESGbhM0Po32hBHQuzgSzAABrQA3SgYrxwCVE/Mqav"
)

_CBC_YAML_MIN = """\
c_compiler:
  - gcc        # [linux]
  - clang      # [osx]
  - vs2022     # [win]
c_compiler_version:
  - 11.2.0     # [linux]
  - 14.0.6     # [osx]
c_stdlib:
  - sysroot    # [linux]
  - macosx_deployment_target  # [osx]
  - vs         # [win]
c_stdlib_version:
  - 2.17       # [linux]
  - 11.0       # [osx]
python:
  - 3.12.* *_cpython
pin_run_as_build:
  python:
    min_pin: x.x
    max_pin: x.x
"""


# ---------------------------------------------------------------------------
# Pure-Python Helpers (RFC 8878 Frames, ELF64, Tar/Conda/Deb Builders)
# ---------------------------------------------------------------------------


def _encode_zstd_raw_frame(payload: bytes, *, with_checksum: bool = True) -> bytes:
    fhd = 0xA0 | (0x04 if with_checksum else 0)
    out = bytearray(ZSTD_MAGIC)
    out.append(fhd)
    out.extend(struct.pack("<I", len(payload)))
    max_blk = 131_072
    if not payload:
        out.extend(b"\x01\x00\x00")
    else:
        pos = 0
        total = len(payload)
        while pos < total:
            chunk = payload[pos : pos + max_blk]
            pos += len(chunk)
            last_flag = 1 if pos >= total else 0
            bh = (len(chunk) << 3) | (0 << 1) | last_flag
            out.extend(bh.to_bytes(3, "little"))
            out.extend(chunk)
    if with_checksum:
        out.extend(struct.pack("<I", xxh64(payload, seed=0) & 0xFFFFFFFF))
    return bytes(out)


def _encode_zstd_rle_frame(byte_val: int, count: int, *, with_checksum: bool = True) -> bytes:
    fhd = 0xA0 | (0x04 if with_checksum else 0)
    out = bytearray(ZSTD_MAGIC)
    out.append(fhd)
    out.extend(struct.pack("<I", count))
    max_blk = 131_072
    remaining = count
    if remaining == 0:
        out.extend(b"\x01\x00\x00")
    else:
        while remaining > 0:
            blk = min(remaining, max_blk)
            remaining -= blk
            last_flag = 1 if remaining == 0 else 0
            bh = (blk << 3) | (1 << 1) | last_flag
            out.extend(bh.to_bytes(3, "little"))
            out.append(byte_val & 0xFF)
    if with_checksum:
        out.extend(struct.pack("<I", xxh64(bytes([byte_val & 0xFF]) * count, seed=0) & 0xFFFFFFFF))
    return bytes(out)


def _encode_zstd_skippable(payload: bytes, magic_idx: int = 0) -> bytes:
    magic = 0x184D2A50 + (magic_idx & 0x0F)
    return struct.pack("<II", magic, len(payload)) + payload


def _build_elf64(*, needed: list[str] | None = None, soname: str = "") -> bytes:
    strtab = bytearray(b"\x00")
    dyn_entries: list[tuple[int, int]] = []
    for lib in needed or []:
        off = len(strtab)
        strtab.extend(lib.encode("utf-8") + b"\x00")
        dyn_entries.append((1, off))
    if soname:
        off = len(strtab)
        strtab.extend(soname.encode("utf-8") + b"\x00")
        dyn_entries.append((14, off))
    dyn_entries.append((5, 0x200))
    dyn_entries.append((10, len(strtab)))
    dyn_entries.append((0, 0))
    dyn_bytes = b"".join(struct.pack("<QQ", tag, val) for tag, val in dyn_entries)

    ehdr_sz = 64
    phent_sz = 56
    phnum = 2
    body_off = 0x200
    dyn_off = body_off + len(strtab)
    e_ident = b"\x7fELF" + bytes([2, 1, 1, 0]) + b"\x00" * 8
    ehdr = e_ident + struct.pack(
        "<HHIQQQIHHHHHH", 3, 0x3E, 1, 0, ehdr_sz, 0, 0, ehdr_sz, phent_sz, phnum, 0, 0, 0
    )
    ph_load = struct.pack(
        "<IIQQQQQQ", 1, 5, body_off, 0x200, 0x200, len(strtab) + len(dyn_bytes), 0x1000, 0x1000
    )
    ph_dyn = struct.pack(
        "<IIQQQQQQ", 2, 6, dyn_off, 0x200 + len(strtab), 0, len(dyn_bytes), len(dyn_bytes), 8
    )
    pad = b"\x00" * (body_off - (ehdr_sz + phent_sz * phnum))
    return ehdr + ph_load + ph_dyn + pad + bytes(strtab) + dyn_bytes


def _build_tar_bytes(
    entries: list[dict[str, Any]],
    *,
    mode: str = "w",
    tar_format: int = tarfile.USTAR_FORMAT,
) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode=mode, format=tar_format) as tf:  # type: ignore[call-overload]
        for ent in entries:
            ti = tarfile.TarInfo(name=str(ent["path"]))
            ti.mode = int(ent.get("mode", 0o644))
            ti.uid = int(ent.get("uid", 0))
            ti.gid = int(ent.get("gid", 0))
            ti.mtime = int(ent.get("mtime", 100))
            kind = str(ent.get("kind", "file"))
            if kind == "symlink":
                ti.type = tarfile.SYMTYPE
                ti.linkname = str(ent["link_target"])
                tf.addfile(ti)
            else:
                data = bytes(ent.get("data", b""))
                ti.size = len(data)
                tf.addfile(ti, io.BytesIO(data))
    return buf.getvalue()


def _build_conda_v2_file(
    out_path: Path,
    *,
    pkg_name: str,
    version: str,
    build_str: str,
    pkg_entries: list[dict[str, Any]],
    index_json: dict[str, Any],
    paths_json: dict[str, Any] | None = None,
    has_prefix: str = "",
    extra_info_entries: list[dict[str, Any]] | None = None,
) -> Path:
    pkg_tar = _build_tar_bytes(pkg_entries)
    pkg_zst = _encode_zstd_raw_frame(pkg_tar, with_checksum=True)
    info_entries: list[dict[str, Any]] = [
        {
            "path": "info/index.json",
            "mode": 0o664,
            "data": json.dumps(index_json, sort_keys=True).encode("utf-8"),
        }
    ]
    if paths_json is not None:
        info_entries.append(
            {
                "path": "info/paths.json",
                "mode": 0o664,
                "data": json.dumps(paths_json, sort_keys=True).encode("utf-8"),
            }
        )
    if has_prefix:
        info_entries.append(
            {"path": "info/has_prefix", "mode": 0o664, "data": has_prefix.encode("utf-8")}
        )
    if extra_info_entries:
        info_entries.extend(extra_info_entries)
    info_zst = _encode_zstd_raw_frame(_build_tar_bytes(info_entries), with_checksum=True)
    stem = f"{pkg_name}-{version}-{build_str}"
    with zipfile.ZipFile(out_path, "w", compression=zipfile.ZIP_STORED) as zf:
        zi_meta = zipfile.ZipInfo("metadata.json")
        zi_meta.external_attr = (0o100600) << 16
        zf.writestr(zi_meta, json.dumps({"conda_pkg_format_version": 2}).encode("utf-8"))
        zi_info = zipfile.ZipInfo(f"info-{stem}.tar.zst")
        zi_info.external_attr = (0o100644) << 16
        zf.writestr(zi_info, info_zst)
        zi_pkg = zipfile.ZipInfo(f"pkg-{stem}.tar.zst")
        zi_pkg.external_attr = (0o100644) << 16
        zf.writestr(zi_pkg, pkg_zst)
    return out_path


def _make_notary_fixture() -> dict[str, Any]:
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
    a_fp = key_fingerprint("approver-daemon-k1")
    b_fp = key_fingerprint("builder-daemon-k1")
    art_sha = sha256_bytes(b"mod=1\n")
    sig = sign_approval_token(
        secret_key="daemon-secret",
        pkg_name="daemon-pkg",
        version="1.0.0",
        artifact_sha256=art_sha,
        chain_head_h7=links[6]["chain_hash"],
        src_channel="staging",
        dst_channel="stable",
        expiry_epoch=2_000_000_000,
        approver_id="rel-mgr",
        approver_key_fp=a_fp,
    )
    return {
        "pkg_name": "daemon-pkg",
        "version": "1.0.0",
        "artifact_sha256": art_sha,
        "vcs_tree": {"mod.py": "mod=1\n"},
        "tarball_tree": {"mod.py": "mod=1\n", "PKG-INFO": "Name: daemon-pkg\n"},
        "stage_links": links,
        "approval": {
            "builder_id": "ci-bot",
            "builder_key_fp": b_fp,
            "approver_id": "rel-mgr",
            "approver_key_fp": a_fp,
            "secret_key": "daemon-secret",
            "src_channel": "staging",
            "dst_channel": "stable",
            "expiry_epoch": 2_000_000_000,
            "now_epoch": 1_750_000_000,
            "signature": sig,
        },
    }


def _arena_temp_files() -> set[str]:
    tmp_dir = Path(tempfile.gettempdir())
    return {
        p.name
        for p in tmp_dir.iterdir()
        if p.name.startswith(("probatio-arena-", "probatio_arena_"))
    }


# ===========================================================================
# 1. Persistent --worker-loop Daemon Tests
# ===========================================================================


def test_persistent_worker_loop_sequential_parity_and_clean_restart() -> None:
    """Persistent --worker-loop reuses one PID across all 5 engines and restarts cleanly."""
    close_persistent_worker()
    assert bridge_mod._WORKER_PROC is None

    doc1 = doctor_status(use_rust=True)
    assert doc1["rust_worker_healthy"] is True
    proc1 = bridge_mod._WORKER_PROC
    assert proc1 is not None
    pid1 = proc1.pid

    recipe_in: dict[str, Any] = {
        "ecosystem": "conda",
        "name": "loop-demo",
        "requirements": {"host": ["zlib >=1.2.13,<2.0"], "run": ["zlib >=1.2.13,<2.0"]},
    }
    payload_in: dict[str, Any] = {
        "members": [{"path": "a.py", "kind": "file", "mode": 0o644, "data_hex": b"x=1\n".hex()}],
        "source_date_epoch": 100,
    }
    autopsy_in = "src/main.c:4:2: error: undeclared identifier 'foo'\n"
    revdep_in: dict[str, Any] = {
        "prev_surface": {"api": {"exports": {"run": "()->int"}}},
        "cand_surface": {"api": {"exports": {"run": "()->int"}}},
        "revdeps": [{"consumer_id": "app", "demands": {"api": {"exports": {"run": "()->int"}}}}],
    }
    notary_in = _make_notary_fixture()

    assert prove_recipe(recipe_in, use_rust=True) == prove_recipe(recipe_in, use_rust=False)
    assert prove_payload(payload_in, use_rust=True) == prove_payload(payload_in, use_rust=False)
    assert autopsy_build(autopsy_in, use_rust=True) == autopsy_build(autopsy_in, use_rust=False)
    assert prove_revdep(revdep_in, use_rust=True) == prove_revdep(revdep_in, use_rust=False)
    assert notarize_release(notary_in, use_rust=True) == notarize_release(notary_in, use_rust=False)

    # Same persistent daemon process served all sequential requests without respawning.
    assert bridge_mod._WORKER_PROC is not None
    assert bridge_mod._WORKER_PROC.pid == pid1

    # Explicit shutdown followed by clean automatic respawn.
    close_persistent_worker()
    assert bridge_mod._WORKER_PROC is None

    doc2 = doctor_status(use_rust=True)
    assert doc2["rust_worker_healthy"] is True
    assert bridge_mod._WORKER_PROC is not None
    assert bridge_mod._WORKER_PROC.pid != pid1
    assert prove_recipe(recipe_in, use_rust=True) == prove_recipe(recipe_in, use_rust=False)


def test_persistent_worker_loop_thread_safety_under_executor() -> None:
    """ThreadPoolExecutor concurrent calls across all engines stay thread-safe with 1:1 parity."""
    recipe_in: dict[str, Any] = {
        "ecosystem": "conda",
        "name": "thread-demo",
        "requirements": {"host": ["python >=3.12,<3.13"], "run": ["python >=3.12,<3.13"]},
    }
    payload_in: dict[str, Any] = {
        "members": [{"path": "t.py", "kind": "file", "mode": 0o644, "data_hex": b"ok=1\n".hex()}],
        "source_date_epoch": 100,
    }
    autopsy_in = "src/t.c:9:1: error: bad token\n"
    revdep_in: dict[str, Any] = {
        "prev_surface": {"api": {"exports": {"f": "()->None"}}},
        "cand_surface": {"api": {"exports": {"f": "()->None"}}},
        "revdeps": [{"consumer_id": "c", "demands": {"api": {"exports": {"f": "()->None"}}}}],
    }
    notary_in = _make_notary_fixture()

    expected = {
        "recipe": prove_recipe(recipe_in, use_rust=False),
        "payload": prove_payload(payload_in, use_rust=False),
        "autopsy": autopsy_build(autopsy_in, use_rust=False),
        "revdep": prove_revdep(revdep_in, use_rust=False),
        "notary": notarize_release(notary_in, use_rust=False),
    }

    def _worker_task(idx: int) -> tuple[str, dict[str, Any]]:
        kind = idx % 6
        if kind == 0:
            return "doctor", doctor_status(use_rust=True)
        if kind == 1:
            return "recipe", prove_recipe(recipe_in, use_rust=True)
        if kind == 2:
            return "payload", prove_payload(payload_in, use_rust=True)
        if kind == 3:
            return "autopsy", autopsy_build(autopsy_in, use_rust=True)
        if kind == 4:
            return "revdep", prove_revdep(revdep_in, use_rust=True)
        return "notary", notarize_release(notary_in, use_rust=True)

    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(_worker_task, range(24)))

    for label, res in results:
        if label == "doctor":
            assert res["rust_worker_healthy"] is True
        else:
            assert res == expected[label]


# ===========================================================================
# 2. Direct Pure Safe Rust archive_path 1:1 Parity & Rust Zstd Fast-Path
# ===========================================================================


def test_direct_rust_archive_path_all_formats_zero_arena_and_parity(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Direct Rust archive_path matches Python 1:1 across all archive formats with 0 arena files."""
    arena_before = _arena_temp_files()
    orig_write_arena = payload_mod._write_binary_arena

    def _forbid_arena(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError("Direct Rust archive_path must not invoke Python binary arena")

    def _check_direct_parity(arc_path: Path, **kwargs: Any) -> dict[str, Any]:
        monkeypatch.setattr(payload_mod, "_write_binary_arena", _forbid_arena)
        r_rust: dict[str, Any] = prove_payload(arc_path, use_rust=True, **kwargs)
        monkeypatch.setattr(payload_mod, "_write_binary_arena", orig_write_arena)
        r_py = prove_payload(arc_path, use_rust=False, **kwargs)
        assert r_rust == r_py
        return r_rust

    # 1. Native .conda v2 (Zstd + index.json + paths.json + has_prefix + ELF + 0o664)
    placeholder = "/opt/bld/direct_rust_placeholder_slot"
    cli_body = f"#!{placeholder}/bin/python\nprint('hi')\n".encode()
    elf_body = _build_elf64(needed=["libz.so.1", "libc.so.6"])
    conda_p = _build_conda_v2_file(
        tmp_path / "direct-1.0.0-py314th000_0.conda",
        pkg_name="direct",
        version="1.0.0",
        build_str="py314th000_0",
        index_json={
            "name": "direct",
            "version": "1.0.0",
            "build": "py314th000_0",
            "subdir": "linux-64",
            "depends": ["python >=3.14,<3.15", "python-freethreading 3.14.*", "zlib >=1.2.13"],
        },
        paths_json={
            "paths_version": 1,
            "paths": [
                {
                    "_path": "bin/direct-cli",
                    "path_type": "hardlink",
                    "sha256": sha256_bytes(cli_body),
                    "prefix_placeholder": placeholder,
                },
                {
                    "_path": "bin/direct-elf",
                    "path_type": "hardlink",
                    "sha256": sha256_bytes(elf_body),
                },
                {
                    "_path": "lib/python3.14t/site-packages/direct/__init__.py",
                    "path_type": "hardlink",
                    "sha256": sha256_bytes(b"OK = 1\n"),
                },
            ],
        },
        has_prefix=f"{placeholder} text bin/direct-cli\n",
        pkg_entries=[
            {
                "path": "lib/python3.14t/site-packages/direct/__init__.py",
                "mode": 0o664,
                "data": b"OK = 1\n",
            },
            {"path": "bin/direct-cli", "mode": 0o775, "data": cli_body},
            {"path": "bin/direct-elf", "mode": 0o775, "data": elf_body},
        ],
    )
    res_conda = _check_direct_parity(
        conda_p,
        forbidden_prefixes=[placeholder],
        source_date_epoch=1_750_000_000,
        verify_variant=True,
    )
    assert res_conda["verdict"] == "WHITE"
    assert res_conda["profile"] == "conda"

    # 2. .conda cp314t variant layout mismatch via direct Rust verify_variant=True
    bad_ft_p = _build_conda_v2_file(
        tmp_path / "badft-1.0.0-py314th000_0.conda",
        pkg_name="badft",
        version="1.0.0",
        build_str="py314th000_0",
        index_json={
            "name": "badft",
            "version": "1.0.0",
            "build": "py314th000_0",
            "subdir": "linux-64",
            "depends": ["python >=3.14,<3.15", "python-freethreading 3.14.*"],
        },
        pkg_entries=[
            {
                "path": "lib/python3.14/site-packages/badft/__init__.py",
                "mode": 0o664,
                "data": b"BAD = 1\n",
            }
        ],
    )
    res_bad_ft = _check_direct_parity(bad_ft_p, verify_variant=True)
    assert res_bad_ft["verdict"] == "BLACK"
    assert res_bad_ft["reason_code"] == "BLACK_CONDA_VARIANT_LAYOUT_MISMATCH"

    # 3. .tar.zst on disk
    tar_zst_p = tmp_path / "pkg.tar.zst"
    tar_zst_p.write_bytes(
        _encode_zstd_raw_frame(
            _build_tar_bytes([{"path": "share/data.txt", "mode": 0o644, "data": b"zstd ok\n"}]),
            with_checksum=True,
        )
    )
    assert _check_direct_parity(tar_zst_p, source_date_epoch=200)["verdict"] == "WHITE"

    # 4. .tar.gz (DEFLATE/Gzip) on disk
    tar_gz_p = tmp_path / "pkg.tar.gz"
    tar_gz_p.write_bytes(
        _build_tar_bytes(
            [{"path": "share/gz.txt", "mode": 0o644, "data": b"gzip payload\n" * 40}],
            mode="w:gz",
        )
    )
    assert _check_direct_parity(tar_gz_p, source_date_epoch=200)["verdict"] == "WHITE"

    # 5. .whl / .zip (DEFLATE + STORED + RECORD sha256)
    whl_p = tmp_path / "demo-1.0.0-py3-none-any.whl"
    mod_data = b"VALUE = 123\n" * 20
    rec_data = f"demo/mod.py,sha256={sha256_bytes(mod_data)},{len(mod_data)}\n".encode()
    with zipfile.ZipFile(whl_p, "w") as zf:
        zi_rec = zipfile.ZipInfo("demo-1.0.0.dist-info/RECORD")
        zi_rec.external_attr = (0o100644) << 16
        zf.writestr(zi_rec, rec_data, compress_type=zipfile.ZIP_STORED)
        zi_mod = zipfile.ZipInfo("demo/mod.py")
        zi_mod.external_attr = (0o100644) << 16
        zf.writestr(zi_mod, mod_data, compress_type=zipfile.ZIP_DEFLATED)
    assert _check_direct_parity(whl_p)["verdict"] == "WHITE"

    # 6. .tar with PAX long path > 100 chars
    long_path = "share/" + ("deep_segment_" * 9) + "module.py"
    assert len(long_path) > 120
    pax_tar_p = tmp_path / "pax_long.tar"
    pax_tar_p.write_bytes(
        _build_tar_bytes(
            [{"path": long_path, "mode": 0o644, "data": b"LONG = True\n"}],
            tar_format=tarfile.PAX_FORMAT,
        )
    )
    assert _check_direct_parity(pax_tar_p, source_date_epoch=200)["verdict"] == "WHITE"

    # 7. .deb (!<arch>\n data.tar.gz)
    deb_p = tmp_path / "demo_1.0.0_amd64.deb"
    data_tgz = _build_tar_bytes(
        [{"path": "usr/share/deb.txt", "mode": 0o644, "data": b"deb clean\n"}],
        mode="w:gz",
    )
    ar_hdr = (
        f"{'data.tar.gz':<16}{'0':<12}{'0':<6}{'0':<6}{'100644':<8}{len(data_tgz):<10}`\n".encode(
            "ascii"
        )
    )
    deb_p.write_bytes(b"!<arch>\n" + ar_hdr + data_tgz + (b"\n" if len(data_tgz) % 2 else b""))
    assert _check_direct_parity(deb_p, source_date_epoch=200)["verdict"] == "WHITE"

    # 8. .pyc inner-zlib prefix leak inside .whl
    pyc_whl_p = tmp_path / "pyc_leak.whl"
    pyc_blob = b"\xcb\r\r\n" + b"\x00" * 12 + zlib.compress(b"const:/opt/bld/pyc_direct/m.py")
    with zipfile.ZipFile(pyc_whl_p, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("pkg/__pycache__/m.cpython-314.pyc", pyc_blob)
    res_pyc = _check_direct_parity(pyc_whl_p, forbidden_prefixes=["/opt/bld/pyc_direct"])
    assert res_pyc["verdict"] == "BLACK"
    assert res_pyc["reason_code"] == "BLACK_BUILD_PREFIX_LEAK"

    # 9. Decompression bombs (.zip deflate bomb + .tar.zst RLE bomb)
    zip_bomb_p = tmp_path / "bomb.zip"
    with zipfile.ZipFile(zip_bomb_p, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("bomb.bin", b"\x00" * 512_000)
    res_zbomb = _check_direct_parity(zip_bomb_p)
    assert res_zbomb["verdict"] == "BLACK"
    assert res_zbomb["reason_code"] == "BLACK_DECOMPRESSION_BOMB"

    zst_bomb_p = tmp_path / "bomb.tar.zst"
    zst_bomb_p.write_bytes(_encode_zstd_rle_frame(0x00, 524_288, with_checksum=True))
    res_tbomb = _check_direct_parity(zst_bomb_p)
    assert res_tbomb["verdict"] == "BLACK"
    assert res_tbomb["reason_code"] == "BLACK_DECOMPRESSION_BOMB"

    # 10. Link escape (.tar symlink + .conda info/ symlink)
    esc_tar_p = tmp_path / "escape.tar"
    esc_tar_p.write_bytes(
        _build_tar_bytes(
            [{"path": "bin/escape", "kind": "symlink", "link_target": "../../../etc/passwd"}]
        )
    )
    res_esc = _check_direct_parity(esc_tar_p)
    assert res_esc["verdict"] == "BLACK"
    assert res_esc["reason_code"] == "BLACK_ARCHIVE_LINK_OR_PATH_ESCAPE"

    esc_conda_p = _build_conda_v2_file(
        tmp_path / "escape_info.conda",
        pkg_name="esc",
        version="1.0.0",
        build_str="h000_0",
        index_json={"name": "esc", "version": "1.0.0", "subdir": "linux-64"},
        pkg_entries=[{"path": "a.txt", "mode": 0o664, "data": b"x"}],
        extra_info_entries=[
            {"path": "info/bad_link", "kind": "symlink", "link_target": "../../../etc/hosts"}
        ],
    )
    res_esc_conda = _check_direct_parity(esc_conda_p)
    assert res_esc_conda["verdict"] == "BLACK"
    assert res_esc_conda["reason_code"] == "BLACK_ARCHIVE_LINK_OR_PATH_ESCAPE"

    # Zero /tmp/probatio-arena-* files leaked across all direct Rust proofs.
    assert _arena_temp_files() - arena_before == set()


def test_zstd_rust_fast_path_parity_and_errors(monkeypatch: pytest.MonkeyPatch) -> None:
    """Rust RFC 8878 decompress_zstd fast path matches decompress_zstd_pure on all frame types."""
    # Force decompress_zstd(..., use_rust=True) through _decompress_zstd_rust even on Python 3.14.
    monkeypatch.setattr(zstd_mod, "_STDLIB_ZSTD", None)

    raw_frame = _encode_zstd_raw_frame(b"rust-zstd-raw-block-check" * 20, with_checksum=True)
    rle_frame = _encode_zstd_rle_frame(ord("R"), 4_096, with_checksum=True)
    multi_frame = (
        _encode_zstd_skippable(b"meta", magic_idx=3)
        + _GOLDEN_ZSTD_1
        + _encode_zstd_raw_frame(b"::END", with_checksum=True)
    )

    for blob in (_GOLDEN_ZSTD_1, _GOLDEN_ZSTD_2, _GOLDEN_ZSTD_3, raw_frame, multi_frame):
        assert decompress_zstd(blob, use_rust=True) == decompress_zstd_pure(blob)
    assert decompress_zstd(rle_frame, max_ratio=2048, use_rust=True) == decompress_zstd_pure(
        rle_frame, max_ratio=2048
    )

    corrupted = bytearray(_GOLDEN_ZSTD_1)
    corrupted[-1] ^= 0x01
    with pytest.raises(ZstdFormatError):
        decompress_zstd(bytes(corrupted), use_rust=True)

    bomb = _encode_zstd_rle_frame(0x00, 524_288, with_checksum=True)
    with pytest.raises(ZstdDecompressionBombError):
        decompress_zstd(bomb, use_rust=True)


# ===========================================================================
# 3. Direct Pure Safe Rust log_path & O(V) Linear DAG Tests
# ===========================================================================


def test_direct_rust_log_path_small_windowed_5mib_and_2500_node_cascade(tmp_path: Path) -> None:
    """Direct Rust log_path matches Python 1:1 on small, >5 MiB, and 2,500-node cascades."""
    # 1. Small log via Path vs dict(log_path) vs str
    small_text = (
        "[1/2] Building C object core.o\n"
        "src/core.c:12:10: fatal error: missing_hdr.h: No such file or directory\n"
        "ninja: build stopped: subcommand failed\n"
    )
    small_p = tmp_path / "small.log"
    small_p.write_text(small_text, encoding="utf-8")

    r_path_rust = autopsy_build(small_p, use_rust=True)
    r_path_py = autopsy_build(small_p, use_rust=False)
    r_dict_rust = autopsy_build({"log_path": str(small_p)}, use_rust=True)
    r_str_py = autopsy_build(small_text, use_rust=False)
    assert r_path_rust == r_path_py == r_dict_rust == r_str_py
    assert r_path_rust["verdict"] == "WHITE"
    assert len(r_path_rust["root_errors"]) == 1

    # 2. > 5 MiB windowed log file via direct Rust log_path
    filler_line = "INFO [step] compiling auxiliary translation unit cleanly padding_0123456789\n"
    filler = filler_line * 38_000
    big_text = (
        filler
        + "src/avx.c:77:10: fatal error: avx512_missing.h: No such file or directory\n"
        + filler
        + "ninja: build stopped: subcommand failed\n"
    )
    assert len(big_text.encode("utf-8")) > 5 * 1024 * 1024
    big_p = tmp_path / "large_5mib.log"
    big_p.write_text(big_text, encoding="utf-8")

    rb_rust = autopsy_build(big_p, use_rust=True)
    rb_py = autopsy_build(big_p, use_rust=False)
    assert rb_rust == rb_py
    assert rb_rust["verdict"] == "WHITE"
    assert rb_rust["log_windowed"] is True
    assert rb_rust["original_log_bytes"] == len(big_text.encode("utf-8"))
    assert len(rb_rust["root_errors"]) == 1
    assert "avx512_missing.h" in rb_rust["root_errors"][0]["message"]

    # 3. 2,500-node causal cascade completes in < 0.5s in O(V) Rust with 1:1 parity
    cascade_lines = ["FAILED: node_0000.o"]
    cascade_lines.extend(
        f"ninja: error: 'node_{i - 1:04d}.o', needed by 'node_{i:04d}.o', missing"
        for i in range(1, 2500)
    )
    cascade_p = tmp_path / "cascade_2500.log"
    cascade_p.write_text("\n".join(cascade_lines) + "\n", encoding="utf-8")

    # Warm worker once so timing measures the O(V) autopsy kernel, not cold spawn.
    _ = doctor_status(use_rust=True)
    t0 = time.perf_counter()
    rc_rust = autopsy_build(cascade_p, use_rust=True)
    elapsed_rust = time.perf_counter() - t0
    rc_py = autopsy_build(cascade_p, use_rust=False)

    assert rc_rust == rc_py
    assert rc_rust["verdict"] == "WHITE"
    assert rc_rust["total_error_nodes"] == 2500
    assert len(rc_rust["root_errors"]) == 1
    assert rc_rust["root_errors"][0]["produced_artifact"] == "node_0000.o"
    assert elapsed_rust < 0.5, f"2,500-node cascade took {elapsed_rust:.3f}s (>= 0.5s)"


# ===========================================================================
# 4. Live conda-build 26.11.0 Integration & Real .conda Artifact Tests
# ===========================================================================


def test_live_conda_build_api_render_and_prove_parity(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Live conda_build.api.render covers single/compiler/noarch/cross-stratum/multi-output."""
    pytest.importorskip("conda_build")

    # 1. Single-output recipe with compiler('c') and stdlib('c')
    compiled_yaml = """\
{% set name = "cb-compiled" %}
{% set version = "1.2.3" %}
package:
  name: {{ name }}
  version: {{ version }}
requirements:
  build:
    - {{ compiler('c') }}
    - {{ stdlib('c') }}
  host:
    - python
    - zlib >=1.2.13,<2.0
  run:
    - python
    - zlib >=1.2.13,<2.0
"""
    capsys.readouterr()
    rendered = render_conda_recipe(
        compiled_yaml,
        cbc=_CBC_YAML_MIN,
        target_platform="linux-64",
        use_conda_build_api=True,
    )
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err == ""
    assert rendered["renderer"] == "conda_build_api"
    assert rendered["name"] == "cb-compiled"
    assert any("gcc" in s for s in rendered["requirements"]["build"])
    assert any("sysroot" in s for s in rendered["requirements"]["build"])

    r_rust = prove_recipe(
        compiled_yaml,
        cbc=_CBC_YAML_MIN,
        target_platform="linux-64",
        use_conda_build_api=True,
        use_rust=True,
    )
    r_py = prove_recipe(
        compiled_yaml,
        cbc=_CBC_YAML_MIN,
        target_platform="linux-64",
        use_conda_build_api=True,
        use_rust=False,
    )
    captured2 = capsys.readouterr()
    assert captured2.out == ""
    assert captured2.err == ""
    assert r_rust == r_py
    assert r_rust["verdict"] == "WHITE"

    # 2. noarch: python clean (WHITE) vs contaminated selector (BLACK_NOARCH_ARCH_CONTAMINATION)
    clean_noarch = """\
package:
  name: cb-noarch-ok
  version: 0.9.0
build:
  noarch: python
requirements:
  host:
    - python >=3.10
  run:
    - python >=3.10
"""
    r_nok_r = prove_recipe(
        clean_noarch, target_platform="linux-64", use_conda_build_api=True, use_rust=True
    )
    r_nok_p = prove_recipe(
        clean_noarch, target_platform="linux-64", use_conda_build_api=True, use_rust=False
    )
    assert r_nok_r == r_nok_p
    assert r_nok_r["verdict"] == "WHITE"

    bad_noarch = """\
package:
  name: cb-noarch-bad
  version: 0.9.0
build:
  noarch: python
requirements:
  host:
    - python >=3.10
  run:
    - python >=3.10
    - pywin32 >=300  # [win]
"""
    r_nbad_r = prove_recipe(
        bad_noarch, target_platform="linux-64", use_conda_build_api=True, use_rust=True
    )
    r_nbad_p = prove_recipe(
        bad_noarch, target_platform="linux-64", use_conda_build_api=True, use_rust=False
    )
    assert r_nbad_r == r_nbad_p
    assert r_nbad_r["verdict"] == "BLACK"
    assert r_nbad_r["reason_code"] == "BLACK_NOARCH_ARCH_CONTAMINATION"

    # 3. Cross-stratum HOST vs RUN conflict
    cross_yaml = """\
package:
  name: cb-cross-bad
  version: 1.0.0
requirements:
  host:
    - python >=3.12
  run:
    - python <3.11
"""
    r_cr_r = prove_recipe(
        cross_yaml, target_platform="linux-64", use_conda_build_api=True, use_rust=True
    )
    r_cr_p = prove_recipe(
        cross_yaml, target_platform="linux-64", use_conda_build_api=True, use_rust=False
    )
    assert r_cr_r == r_cr_p
    assert r_cr_r["verdict"] == "BLACK"
    assert r_cr_r["reason_code"] == "BLACK_CROSS_STRATUM_CONFLICT"
    assert len(r_cr_r["mus"]) == 2

    # 4. Multi-output recipe with pin_subpackage
    multi_yaml = """\
{% set version = "2.5.0" %}
package:
  name: cb-multi-split
  version: {{ version }}
outputs:
  - name: libcbdemo
    requirements:
      build:
        - {{ compiler('c') }}
        - {{ stdlib('c') }}
      host:
        - zlib >=1.2.13,<2.0
      run:
        - zlib >=1.2.13,<2.0
  - name: py-cbdemo
    requirements:
      host:
        - python
        - {{ pin_subpackage('libcbdemo', exact=True) }}
      run:
        - python
        - {{ pin_subpackage('libcbdemo', max_pin='x.x') }}
"""
    r_mo_r = prove_recipe(
        multi_yaml,
        cbc=_CBC_YAML_MIN,
        target_platform="linux-64",
        use_conda_build_api=True,
        use_rust=True,
    )
    r_mo_p = prove_recipe(
        multi_yaml,
        cbc=_CBC_YAML_MIN,
        target_platform="linux-64",
        use_conda_build_api=True,
        use_rust=False,
    )
    assert r_mo_r == r_mo_p
    assert r_mo_r["verdict"] == "WHITE"
    assert r_mo_r["witness"]["outputs_checked"] == ["libcbdemo", "py-cbdemo"]
    assert capsys.readouterr() == ("", "")


def test_live_conda_build_cli_mcp_and_lifecycle_integration(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """CLI --conda-build-api, MCP use_conda_build_api=True, and certify_lifecycle emit pure JSON."""
    pytest.importorskip("conda_build")

    cbc_path = tmp_path / "conda_build_config.yaml"
    cbc_path.write_text(_CBC_YAML_MIN, encoding="utf-8")
    meta_path = tmp_path / "meta.yaml"
    meta_text = """\
package:
  name: cb-cli-mcp
  version: 1.0.0
requirements:
  build:
    - {{ compiler('c') }}
    - {{ stdlib('c') }}
  host:
    - python
  run:
    - python
"""
    meta_path.write_text(meta_text, encoding="utf-8")

    # CLI render-conda --conda-build-api
    capsys.readouterr()
    assert (
        cli_main(
            [
                "render-conda",
                str(meta_path),
                "--cbc",
                str(cbc_path),
                "--target-platform",
                "linux-64",
                "--conda-build-api",
                "--json",
            ]
        )
        == 0
    )
    ren_cap = capsys.readouterr()
    assert ren_cap.err == ""
    ren_doc = json.loads(ren_cap.out)
    assert ren_doc["ok"] is True
    assert ren_doc["renderer"] == "conda_build_api"

    # CLI prove-recipe --conda-build-api (Rust vs --no-rust parity)
    assert (
        cli_main(
            [
                "prove-recipe",
                str(meta_path),
                "--cbc",
                str(cbc_path),
                "--target-platform",
                "linux-64",
                "--conda-build-api",
                "--json",
            ]
        )
        == 0
    )
    cli_rust = json.loads(capsys.readouterr().out)
    assert (
        cli_main(
            [
                "prove-recipe",
                str(meta_path),
                "--cbc",
                str(cbc_path),
                "--target-platform",
                "linux-64",
                "--conda-build-api",
                "--json",
                "--no-rust",
            ]
        )
        == 0
    )
    cli_py = json.loads(capsys.readouterr().out)
    assert cli_rust == cli_py
    assert cli_rust["verdict"] == "WHITE"

    # MCP pkg_probatio_prove_recipe with use_conda_build_api=True
    mcp_resp = handle_request(
        {
            "jsonrpc": "2.0",
            "id": 99,
            "method": "tools/call",
            "params": {
                "name": "pkg_probatio_prove_recipe",
                "arguments": {
                    "meta_yaml": meta_text,
                    "cbc_path": str(cbc_path),
                    "target_platform": "linux-64",
                    "use_conda_build_api": True,
                },
            },
        }
    )
    mcp_doc = json.loads(mcp_resp["result"]["content"][0]["text"])
    assert mcp_doc["verdict"] == "WHITE"
    assert mcp_doc["schema_version"] == "probatio-receipt/v2"

    # certify_lifecycle forwarding use_conda_build_api=True
    bundle: dict[str, Any] = {
        "recipe": {
            "meta_yaml_path": str(meta_path),
            "cbc_path": str(cbc_path),
            "target_platform": "linux-64",
            "use_conda_build_api": True,
        },
        "autopsy": {"log_text": "clean build\n", "build_succeeded": True},
        "payload": {
            "members": [
                {"path": "a.py", "kind": "file", "mode": 0o644, "data_hex": b"A=1\n".hex()}
            ],
            "source_date_epoch": 100,
        },
        "revdep": {},
        "notary": {
            "vcs_tree": {"a.py": "A=1\n"},
            "tarball_tree": {"a.py": "A=1\n"},
            "approval": {
                "auto_sign": True,
                "builder_id": "ci",
                "builder_key": "bk",
                "approver_id": "rel",
                "approver_key": "ak",
                "secret_key": "sk",
                "src_channel": "staging",
                "dst_channel": "stable",
                "expiry_epoch": 2_000_000_000,
                "now_epoch": 1_750_000_000,
            },
        },
    }
    lc_rust = certify_lifecycle(bundle, use_rust=True)
    lc_py = certify_lifecycle(bundle, use_rust=False)
    assert lc_rust == lc_py
    assert lc_rust["verdict"] == "WHITE"


def test_live_real_conda_package_handling_artifact_proof(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Build a real offline .conda v2 artifact with conda-package-handling and prove 1:1 parity."""
    pytest.importorskip("conda_build")
    cph_api = pytest.importorskip("conda_package_handling.api")

    stage_dir = tmp_path / "stage_real_conda"
    info_dir = stage_dir / "info"
    sp_dir = stage_dir / "lib" / "python3.14t" / "site-packages" / "real_demo"
    bin_dir = stage_dir / "bin"
    lib_dir = stage_dir / "lib"
    for d in (info_dir, sp_dir, bin_dir, lib_dir):
        d.mkdir(parents=True, exist_ok=True)

    placeholder = "/opt/conda_bld/real_cph_placeholder_prefix"
    mod_bytes = b"REAL_CONDA = True\n"
    cli_bytes = f"#!{placeholder}/bin/python\nprint('real')\n".encode()
    lib_elf = _build_elf64(needed=["libc.so.6"], soname="libreal.so.1")
    app_elf = _build_elf64(needed=["libreal.so.1", "libz.so.1", "libc.so.6"])

    (sp_dir / "__init__.py").write_bytes(mod_bytes)
    (sp_dir / "__init__.py").chmod(0o664)
    (bin_dir / "real-cli").write_bytes(cli_bytes)
    (bin_dir / "real-cli").chmod(0o775)
    (lib_dir / "libreal.so.1.2.0").write_bytes(lib_elf)
    (lib_dir / "libreal.so.1.2.0").chmod(0o775)
    (lib_dir / "libreal.so.1").symlink_to("libreal.so.1.2.0")
    (bin_dir / "real-app").write_bytes(app_elf)
    (bin_dir / "real-app").chmod(0o775)

    index_doc = {
        "name": "real-demo",
        "version": "1.0.0",
        "build": "py314th987654_0",
        "subdir": "linux-64",
        "depends": ["python >=3.14,<3.15", "python-freethreading 3.14.*", "zlib >=1.2.13,<2.0a0"],
    }
    paths_doc = {
        "paths_version": 1,
        "paths": [
            {
                "_path": "lib/python3.14t/site-packages/real_demo/__init__.py",
                "path_type": "hardlink",
                "sha256": sha256_bytes(mod_bytes),
            },
            {
                "_path": "bin/real-cli",
                "path_type": "hardlink",
                "sha256": sha256_bytes(cli_bytes),
                "prefix_placeholder": placeholder,
            },
            {
                "_path": "lib/libreal.so.1.2.0",
                "path_type": "hardlink",
                "sha256": sha256_bytes(lib_elf),
            },
            {
                "_path": "lib/libreal.so.1",
                "path_type": "softlink",
                "sha256": sha256_bytes(lib_elf),
            },
            {
                "_path": "bin/real-app",
                "path_type": "hardlink",
                "sha256": sha256_bytes(app_elf),
            },
        ],
    }
    (info_dir / "index.json").write_text(json.dumps(index_doc, sort_keys=True), encoding="utf-8")
    (info_dir / "paths.json").write_text(json.dumps(paths_doc, sort_keys=True), encoding="utf-8")
    (info_dir / "has_prefix").write_text(f"{placeholder} text bin/real-cli\n", encoding="utf-8")

    out_conda = tmp_path / "real-demo-1.0.0-py314th987654_0.conda"
    cph_api.create(str(stage_dir), None, str(out_conda))
    assert out_conda.is_file()

    # Prove the real conda-package-handling .conda archive via direct Rust path (no arena!).
    orig_write_arena = payload_mod._write_binary_arena

    def _forbid_arena(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError("Real .conda proof must use direct Rust archive_path without arena")

    monkeypatch.setattr(payload_mod, "_write_binary_arena", _forbid_arena)
    with contextlib.ExitStack():
        r_rust = prove_payload(
            out_conda,
            forbidden_prefixes=[placeholder],
            verify_variant=True,
            use_rust=True,
        )
    monkeypatch.setattr(payload_mod, "_write_binary_arena", orig_write_arena)
    r_py = prove_payload(
        out_conda,
        forbidden_prefixes=[placeholder],
        verify_variant=True,
        use_rust=False,
    )
    assert r_rust == r_py
    assert r_rust["verdict"] == "WHITE"
    assert r_rust["profile"] == "conda"
    assert r_rust["schema_version"] == "probatio-receipt/v2"
    assert r_rust["witness"]["member_count"] == 5
