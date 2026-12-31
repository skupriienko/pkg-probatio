"""Comprehensive v0.2.0 5-tier test suite (unit, integration, property, fuzz, poka-yoke).

Covers:
1. Input-bound probatio-receipt/v2 receipts across all 5 engines and certify_lifecycle.
2. Conda-build meta.yaml & AnacondaRecipes/aggregate CBC adapter with 4-stratum Galois prover.
3. RFC 8878 Zstandard codec (pure Python + 3.14+ stdlib cross-check), native .conda v2 /
   .tar.zst / .tar.bz2 payload closure, ELF DT_SONAME + symlink closure, binary arena (>10 MiB),
   canonicalization receipts, and variant layout verification.
4. Build autopsy regression fixtures (meson-python pip PEP 517, mkl_fft/cp314t libmamba tree,
   conda-build errors, UNPARSED_LOG / WHITE_CLEAN_BUILD_LOG, structured events, >5 MiB logs).
5. CLI, 7-tool MCP server (<= 8,000 char compaction), and end-to-end Conda certify_lifecycle.
6. Hypothesis property tests and deterministic SplitMix64 fuzzing with 100% Rust == Python parity.
"""

from __future__ import annotations

import base64
import bz2
import contextlib
import hashlib
import importlib
import io
import json
import struct
import tarfile
import tempfile
import zipfile
from pathlib import Path
from typing import Any

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from pkg_probatio import (
    MAX_WIRE_CHARS,
    RECEIPT_SCHEMA_VERSION,
    autopsy_build,
    build_stage_chain,
    canonicalize_archive_with_receipt,
    certify_lifecycle,
    decompress_zstd,
    decompress_zstd_pure,
    expand_conda_variants,
    key_fingerprint,
    load_conda_build_config,
    notarize_release,
    prove_payload,
    prove_recipe,
    prove_revdep,
    render_conda_recipe,
    sha256_bytes,
    sign_approval_token,
    verify_conda_artifact_variant,
    window_build_log,
)
from pkg_probatio.cli import main as cli_main
from pkg_probatio.mcp_server import handle_request
from pkg_probatio.zstd_codec import (
    ZSTD_MAGIC,
    ZstdDecompressionBombError,
    ZstdFormatError,
    is_zstd_frame,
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

# ---------------------------------------------------------------------------
# Realistic AnacondaRecipes/aggregate CBC Fixture
# ---------------------------------------------------------------------------

_REALISTIC_CBC_YAML = """\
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
  - 3.11.* *_cpython
  - 3.12.* *_cpython
  - 3.13.* *_cpython
  - 3.14.* *_cpython
  - 3.14.* *_cp314t  # [ANACONDA_ROCKET_ENABLE_FREETHREADING]
numpy:
  - 1.26
  - 2.0
  - 2.1
  - 2.3
  - 2.3  # [ANACONDA_ROCKET_ENABLE_FREETHREADING]
is_freethreading:
  - false
  - false
  - false
  - false
  - true  # [ANACONDA_ROCKET_ENABLE_FREETHREADING]
is_python_min:
  - true
  - false
  - false
  - false
  - false  # [ANACONDA_ROCKET_ENABLE_FREETHREADING]
zip_keys:
  - - python
    - numpy
    - is_freethreading
    - is_python_min
pin_run_as_build:
  python:
    min_pin: x.x
    max_pin: x.x
"""


# ---------------------------------------------------------------------------
# Pure-Python Deterministic Builders (Zstd RFC 8878, ELF64, Conda v2, PRNG)
# ---------------------------------------------------------------------------


class _SplitMix64:
    """Deterministic 64-bit PRNG for reproducible fuzzing across Python versions."""

    def __init__(self, seed: int) -> None:
        self._state = seed & 0xFFFFFFFFFFFFFFFF

    def next_u64(self) -> int:
        self._state = (self._state + 0x9E3779B97F4A7C15) & 0xFFFFFFFFFFFFFFFF
        z = self._state
        z = ((z ^ (z >> 30)) * 0xBF58476D1CE4E5B9) & 0xFFFFFFFFFFFFFFFF
        z = ((z ^ (z >> 27)) * 0x94D049BB133111EB) & 0xFFFFFFFFFFFFFFFF
        return (z ^ (z >> 31)) & 0xFFFFFFFFFFFFFFFF

    def next_bytes(self, length: int) -> bytes:
        out = bytearray()
        while len(out) < length:
            out.extend(self.next_u64().to_bytes(8, "little"))
        return bytes(out[:length])


def _encode_zstd_raw_frame(payload: bytes, *, with_checksum: bool = True) -> bytes:
    """Encode payload into a valid RFC 8878 Zstandard frame using Raw_Block(s)."""
    fhd = 0xA0 | (0x04 if with_checksum else 0)  # fcs_flag=2 (4B), single_segment=1
    out = bytearray(ZSTD_MAGIC)
    out.append(fhd)
    out.extend(struct.pack("<I", len(payload)))
    max_blk = 131_072
    if not payload:
        # Empty last Raw_Block: block_size=0, block_type=0, last_block=1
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


def _encode_zstd_rle_frame(
    byte_val: int,
    count: int,
    *,
    with_checksum: bool = True,
) -> bytes:
    """Encode count repetitions of byte_val into a valid RFC 8878 RLE Zstandard frame."""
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
            bh = (blk << 3) | (1 << 1) | last_flag  # block_type = 1 (RLE_Block)
            out.extend(bh.to_bytes(3, "little"))
            out.append(byte_val & 0xFF)
    if with_checksum:
        out.extend(struct.pack("<I", xxh64(bytes([byte_val & 0xFF]) * count, seed=0) & 0xFFFFFFFF))
    return bytes(out)


def _encode_zstd_skippable(payload: bytes, magic_idx: int = 0) -> bytes:
    """Encode an RFC 8878 skippable frame (magic 0x184D2A50..0x184D2A5F)."""
    magic = 0x184D2A50 + (magic_idx & 0x0F)
    return struct.pack("<II", magic, len(payload)) + payload


def _build_elf64(
    *,
    needed: list[str] | None = None,
    soname: str = "",
    rpath: str = "",
) -> bytes:
    """Construct a bounds-safe 64-bit little-endian ELF with PT_LOAD and PT_DYNAMIC."""
    strtab = bytearray(b"\x00")
    dyn_entries: list[tuple[int, int]] = []
    for lib in needed or []:
        off = len(strtab)
        strtab.extend(lib.encode("utf-8") + b"\x00")
        dyn_entries.append((1, off))  # DT_NEEDED
    if soname:
        off = len(strtab)
        strtab.extend(soname.encode("utf-8") + b"\x00")
        dyn_entries.append((14, off))  # DT_SONAME
    if rpath:
        off = len(strtab)
        strtab.extend(rpath.encode("utf-8") + b"\x00")
        dyn_entries.append((15, off))  # DT_RPATH
    dyn_entries.append((5, 0x200))  # DT_STRTAB -> vaddr 0x200
    dyn_entries.append((10, len(strtab)))  # DT_STRSZ
    dyn_entries.append((0, 0))  # DT_NULL
    dyn_bytes = b"".join(struct.pack("<QQ", tag, val) for tag, val in dyn_entries)

    ehdr_sz = 64
    phent_sz = 56
    phnum = 2
    body_off = 0x200
    dyn_off = body_off + len(strtab)

    e_ident = b"\x7fELF" + bytes([2, 1, 1, 0]) + b"\x00" * 8
    ehdr = e_ident + struct.pack(
        "<HHIQQQIHHHHHH",
        3,
        0x3E,
        1,
        0,
        ehdr_sz,
        0,
        0,
        ehdr_sz,
        phent_sz,
        phnum,
        0,
        0,
        0,
    )
    ph_load = struct.pack(
        "<IIQQQQQQ", 1, 5, body_off, 0x200, 0x200, len(strtab) + len(dyn_bytes), 0x1000, 0x1000
    )
    ph_dyn = struct.pack(
        "<IIQQQQQQ", 2, 6, dyn_off, 0x200 + len(strtab), 0, len(dyn_bytes), len(dyn_bytes), 8
    )
    pad = b"\x00" * (body_off - (ehdr_sz + phent_sz * phnum))
    return ehdr + ph_load + ph_dyn + pad + bytes(strtab) + dyn_bytes


def _build_tar_bytes(entries: list[dict[str, Any]]) -> bytes:
    """Build an uncompressed tar byte stream from descriptor dicts."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        for ent in entries:
            ti = tarfile.TarInfo(name=str(ent["path"]))
            ti.mode = int(ent.get("mode", 0o664))
            ti.uid = int(ent.get("uid", 1000))
            ti.gid = int(ent.get("gid", 1000))
            ti.mtime = int(ent.get("mtime", 1_700_000_000))
            kind = str(ent.get("kind", "file"))
            if kind == "symlink":
                ti.type = tarfile.SYMTYPE
                ti.linkname = str(ent["link_target"])
                ti.mode = int(ent.get("mode", 0o777))
                tf.addfile(ti)
            elif kind == "hardlink":
                ti.type = tarfile.LNKTYPE
                ti.linkname = str(ent["link_target"])
                tf.addfile(ti)
            else:
                data = bytes(ent.get("data", b""))
                ti.size = len(data)
                tf.addfile(ti, io.BytesIO(data))
    return buf.getvalue()


def _build_conda_v2_bytes(
    *,
    pkg_name: str,
    version: str,
    build_str: str,
    pkg_entries: list[dict[str, Any]],
    index_json: dict[str, Any],
    paths_json: dict[str, Any] | None = None,
    has_prefix: str = "",
    extra_info_entries: list[dict[str, Any]] | None = None,
    metadata_mode: int = 0o600,
) -> bytes:
    """Construct a realistic native .conda v2 outer ZIP archive with .tar.zst inner tars."""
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
            {
                "path": "info/has_prefix",
                "mode": 0o664,
                "data": has_prefix.encode("utf-8"),
            }
        )
    if extra_info_entries:
        info_entries.extend(extra_info_entries)

    info_tar = _build_tar_bytes(info_entries)
    info_zst = _encode_zstd_raw_frame(info_tar, with_checksum=True)

    stem = f"{pkg_name}-{version}-{build_str}"
    zbuf = io.BytesIO()
    with zipfile.ZipFile(zbuf, "w", compression=zipfile.ZIP_STORED) as zf:
        zi_meta = zipfile.ZipInfo("metadata.json")
        zi_meta.external_attr = (0o100000 | metadata_mode) << 16
        zf.writestr(zi_meta, json.dumps({"conda_pkg_format_version": 2}).encode("utf-8"))

        zi_info = zipfile.ZipInfo(f"info-{stem}.tar.zst")
        zi_info.external_attr = (0o100644) << 16
        zf.writestr(zi_info, info_zst)

        zi_pkg = zipfile.ZipInfo(f"pkg-{stem}.tar.zst")
        zi_pkg.external_attr = (0o100644) << 16
        zf.writestr(zi_pkg, pkg_zst)
    return zbuf.getvalue()


def _make_notary_manifest(pkg_name: str, version: str, body: str) -> dict[str, Any]:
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
    a_fp = key_fingerprint("approver-v2-key")
    b_fp = key_fingerprint("builder-v2-key")
    art_sha = sha256_bytes(body.encode("utf-8"))
    sig = sign_approval_token(
        secret_key="v2-hmac-secret",
        pkg_name=pkg_name,
        version=version,
        artifact_sha256=art_sha,
        chain_head_h7=links[6]["chain_hash"],
        src_channel="staging",
        dst_channel="stable",
        expiry_epoch=2_000_000_000,
        approver_id="rel-approver",
        approver_key_fp=a_fp,
    )
    return {
        "pkg_name": pkg_name,
        "version": version,
        "artifact_sha256": art_sha,
        "vcs_tree": {"pkg/mod.py": body},
        "tarball_tree": {"pkg/mod.py": body, "PKG-INFO": f"Name: {pkg_name}\n"},
        "stage_links": links,
        "approval": {
            "builder_id": "ci-builder",
            "builder_key_fp": b_fp,
            "approver_id": "rel-approver",
            "approver_key_fp": a_fp,
            "secret_key": "v2-hmac-secret",
            "src_channel": "staging",
            "dst_channel": "stable",
            "expiry_epoch": 2_000_000_000,
            "now_epoch": 1_750_000_000,
            "signature": sig,
        },
    }


# ===========================================================================
# 1. Input-Bound probatio-receipt/v2 Receipts Across All 5 Engines + Pipeline
# ===========================================================================


def test_v2_receipts_distinct_for_four_white_conda_manifests() -> None:
    """packaging, flit-core, mkl-service, and psutil yield 4 distinct v2 input/receipt digests."""
    manifests = [
        {
            "ecosystem": "conda",
            "name": "packaging",
            "version": "24.2",
            "noarch": "python",
            "requirements": {"host": ["python >=3.9", "flit-core"], "run": ["python >=3.9"]},
        },
        {
            "ecosystem": "conda",
            "name": "flit-core",
            "version": "3.10.1",
            "noarch": "python",
            "requirements": {"host": ["python >=3.9"], "run": ["python >=3.9"]},
        },
        {
            "ecosystem": "conda",
            "name": "mkl-service",
            "version": "2.4.2",
            "requirements": {
                "build": ["gcc_linux-64 >=11.2"],
                "host": ["python >=3.12,<3.13", "mkl-devel >=2024.0,<2025.0"],
                "run": ["python >=3.12,<3.13", "mkl >=2024.0,<2025.0"],
            },
        },
        {
            "ecosystem": "conda",
            "name": "psutil",
            "version": "6.1.1",
            "requirements": {
                "build": ["gcc_linux-64 >=11.2"],
                "host": ["python >=3.12,<3.13", "setuptools"],
                "run": ["python >=3.12,<3.13"],
            },
        },
    ]

    input_shas: set[str] = set()
    receipt_shas: set[str] = set()
    for m in manifests:
        r_rust = prove_recipe(m, use_rust=True)
        r_py = prove_recipe(m, use_rust=False)
        assert r_rust == r_py
        assert r_rust["verdict"] == "WHITE"
        assert r_rust["schema_version"] == RECEIPT_SCHEMA_VERSION == "probatio-receipt/v2"
        assert len(r_rust["input_sha256"]) == 64
        assert len(r_rust["receipt_sha256"]) == 64
        assert r_rust["normalized_ir"]["name"] == m["name"]
        input_shas.add(r_rust["input_sha256"])
        receipt_shas.add(r_rust["receipt_sha256"])

    assert len(input_shas) == 4
    assert len(receipt_shas) == 4


def test_v2_receipts_input_bound_across_all_engines_and_lifecycle() -> None:
    """prove_payload, autopsy_build, prove_revdep, notarize_release, certify_lifecycle emit v2."""
    # prove_payload
    p1 = {
        "members": [{"path": "a.py", "kind": "file", "mode": 0o644, "data_hex": b"x=1\n".hex()}],
        "source_date_epoch": 100,
    }
    p2 = {
        "members": [{"path": "a.py", "kind": "file", "mode": 0o644, "data_hex": b"x=2\n".hex()}],
        "source_date_epoch": 100,
    }
    rp1_r, rp1_p = prove_payload(p1, use_rust=True), prove_payload(p1, use_rust=False)
    rp2_r, rp2_p = prove_payload(p2, use_rust=True), prove_payload(p2, use_rust=False)
    assert rp1_r == rp1_p
    assert rp2_r == rp2_p
    assert rp1_r["schema_version"] == "probatio-receipt/v2"
    assert rp2_r["schema_version"] == "probatio-receipt/v2"
    assert rp1_r["input_sha256"] != rp2_r["input_sha256"]
    assert rp1_r["receipt_sha256"] != rp2_r["receipt_sha256"]

    # autopsy_build
    log1 = "src/a.c:10:5: error: undeclared identifier 'alpha'\n"
    log2 = "src/a.c:10:5: error: undeclared identifier 'beta'\n"
    ra1_r, ra1_p = autopsy_build(log1, use_rust=True), autopsy_build(log1, use_rust=False)
    ra2_r, ra2_p = autopsy_build(log2, use_rust=True), autopsy_build(log2, use_rust=False)
    assert ra1_r == ra1_p
    assert ra2_r == ra2_p
    assert ra1_r["schema_version"] == "probatio-receipt/v2"
    assert ra1_r["input_sha256"] != ra2_r["input_sha256"]
    assert ra1_r["receipt_sha256"] != ra2_r["receipt_sha256"]

    # prove_revdep
    rd1 = {
        "prev_surface": {"api": {"exports": {"run": "()->int"}}},
        "cand_surface": {"api": {"exports": {"run": "()->int"}}},
        "revdeps": [{"consumer_id": "c1", "demands": {"api": {"exports": {"run": "()->int"}}}}],
    }
    rd2 = {
        "prev_surface": {"api": {"exports": {"run": "()->int"}}},
        "cand_surface": {"api": {"exports": {"run": "()->int", "extra": "()->str"}}},
        "revdeps": [{"consumer_id": "c1", "demands": {"api": {"exports": {"run": "()->int"}}}}],
    }
    rr1_r, rr1_p = prove_revdep(rd1, use_rust=True), prove_revdep(rd1, use_rust=False)
    rr2_r, rr2_p = prove_revdep(rd2, use_rust=True), prove_revdep(rd2, use_rust=False)
    assert rr1_r == rr1_p
    assert rr2_r == rr2_p
    assert rr1_r["schema_version"] == "probatio-receipt/v2"
    assert rr1_r["input_sha256"] != rr2_r["input_sha256"]
    assert rr1_r["receipt_sha256"] != rr2_r["receipt_sha256"]

    # notarize_release
    n1 = _make_notary_manifest("demo-a", "1.0.0", "VAL = 1\n")
    n2 = _make_notary_manifest("demo-a", "1.0.1", "VAL = 2\n")
    rn1_r, rn1_p = notarize_release(n1, use_rust=True), notarize_release(n1, use_rust=False)
    rn2_r, rn2_p = notarize_release(n2, use_rust=True), notarize_release(n2, use_rust=False)
    assert rn1_r == rn1_p
    assert rn2_r == rn2_p
    assert rn1_r["schema_version"] == "probatio-receipt/v2"
    assert rn1_r["input_sha256"] != rn2_r["input_sha256"]
    assert rn1_r["receipt_sha256"] != rn2_r["receipt_sha256"]

    # certify_lifecycle
    b1: dict[str, Any] = {
        "pkg_name": "demo-a",
        "version": "1.0.0",
        "recipe": {"ecosystem": "conda", "name": "demo-a", "requirements": {"run": ["zlib >=1.2"]}},
        "autopsy": {"log_text": ""},
        "payload": p1,
        "revdep": rd1,
        "notary": {
            "vcs_tree": {"a.py": "x=1\n"},
            "tarball_tree": {"a.py": "x=1\n"},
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
    b2 = {**b1, "version": "1.0.1", "payload": p2}
    rc1_r, rc1_p = certify_lifecycle(b1, use_rust=True), certify_lifecycle(b1, use_rust=False)
    rc2_r, rc2_p = certify_lifecycle(b2, use_rust=True), certify_lifecycle(b2, use_rust=False)
    assert rc1_r == rc1_p
    assert rc2_r == rc2_p
    assert rc1_r["verdict"] == "WHITE"
    assert rc2_r["verdict"] == "WHITE"
    assert rc1_r["schema_version"] == "probatio-receipt/v2"
    assert rc1_r["input_sha256"] != rc2_r["input_sha256"]
    assert rc1_r["receipt_sha256"] != rc2_r["receipt_sha256"]


# ===========================================================================
# 2. Conda-Build Recipe & AnacondaRecipes/aggregate CBC Adapter
# ===========================================================================


def test_cbc_loader_freethreading_variants_and_zip_keys_mismatch() -> None:
    """Realistic aggregate CBC expands zipped 3.11..3.14 + cp314t and rejects zip_keys drift."""
    cbc_no_ft = load_conda_build_config(
        _REALISTIC_CBC_YAML,
        target_platform="linux-64",
        env_flags={"ANACONDA_ROCKET_ENABLE_FREETHREADING": False},
    )
    assert cbc_no_ft["c_compiler"] == ["gcc"]
    assert cbc_no_ft["c_compiler_version"] == ["11.2.0"]
    assert cbc_no_ft["c_stdlib"] == ["sysroot"]
    assert cbc_no_ft["c_stdlib_version"] == ["2.17"]
    assert cbc_no_ft["pin_run_as_build"]["python"] == {"min_pin": "x.x", "max_pin": "x.x"}
    variants_no_ft = expand_conda_variants(cbc_no_ft, target_platform="linux-64")
    assert len(variants_no_ft) == 4
    assert all(not v["is_freethreading"] for v in variants_no_ft)
    assert variants_no_ft[0]["is_python_min"] is True
    assert variants_no_ft[0]["python"] == "3.11.* *_cpython"

    cbc_ft = load_conda_build_config(
        _REALISTIC_CBC_YAML,
        target_platform="linux-64",
        env_flags={"ANACONDA_ROCKET_ENABLE_FREETHREADING": True},
    )
    variants_ft = expand_conda_variants(cbc_ft, target_platform="linux-64")
    assert len(variants_ft) == 5
    ft_entry = variants_ft[-1]
    assert ft_entry["python"] == "3.14.* *_cp314t"
    assert ft_entry["numpy"] == "2.3"
    assert ft_entry["is_freethreading"] is True
    assert ft_entry["is_python_min"] is False

    bad_zip_cbc = """\
python:
  - 3.12
  - 3.13
numpy:
  - 2.0
zip_keys:
  - - python
    - numpy
"""
    with pytest.raises(ValueError, match="zip_keys length mismatch"):
        load_conda_build_config(bad_zip_cbc, target_platform="linux-64")


def test_raw_meta_yaml_jinja_macros_pins_multi_output_and_run_exports() -> None:
    """Render and prove meta.yaml with Jinja, compiler/stdlib, pin_*, outputs, and run_exports."""
    meta_yaml = """\
{% set name = "demo-multi" %}
{% set version = "1.4.2" %}
{% set enable_extra = True %}

package:
  name: {{ name }}
  version: {{ version }}

build:
  number: 0

outputs:
  - name: libdemo
    build:
      run_exports:
        weak:
          - {{ pin_subpackage('libdemo', max_pin='x.x') }}
    requirements:
      build:
        - {{ compiler('c') }}
        - {{ stdlib('c') }}
      host:
        - zlib >=1.2.13,<2.0.0
      run:
        - zlib >=1.2.13,<2.0.0
  - name: py-demo
    requirements:
      build:
        - {{ compiler('c') }}
        - {{ stdlib('c') }}
      host:
        - python
        - numpy
        - {{ pin_subpackage('libdemo', exact=True) }}
      run:
        - python
        - {{ pin_compatible('numpy') }}
        - {{ pin_subpackage('libdemo', max_pin='x.x') }}
{% if enable_extra %}
      run_constrained:
        - scipy >=1.11,<2.0
{% endif %}
"""
    cbc = load_conda_build_config(
        _REALISTIC_CBC_YAML,
        target_platform="linux-64",
        env_flags={"ANACONDA_ROCKET_ENABLE_FREETHREADING": True},
    )
    ft_variant = expand_conda_variants(cbc, target_platform="linux-64")[-1]

    rendered = render_conda_recipe(
        meta_yaml,
        cbc=cbc,
        variant=ft_variant,
        target_platform="linux-64",
    )
    assert rendered["name"] == "demo-multi"
    assert rendered["version"] == "1.4.2"
    assert len(rendered["outputs"]) == 2
    out_lib, out_py = rendered["outputs"]
    assert any(s.startswith("gcc_linux-64") for s in out_lib["requirements"]["build"])
    assert any(s.startswith("sysroot_linux-64") for s in out_lib["requirements"]["build"])
    assert any(s.startswith("libdemo >=1.4.2,<1.5") for s in out_py["requirements"]["run"])
    assert any(s.startswith("numpy >=2.3,<3") for s in out_py["requirements"]["run"])
    assert any(s.startswith("scipy >=1.11,<2.0") for s in out_py["requirements"]["run_constrained"])

    r_rust = prove_recipe(
        meta_yaml, cbc=cbc, variant=ft_variant, target_platform="linux-64", use_rust=True
    )
    r_py = prove_recipe(
        meta_yaml, cbc=cbc, variant=ft_variant, target_platform="linux-64", use_rust=False
    )
    assert r_rust == r_py
    assert r_rust["verdict"] == "WHITE"
    assert r_rust["witness"]["outputs_checked"] == ["libdemo", "py-demo"]
    assert r_rust["witness"]["checked_outputs"] == 2
    assert r_rust["normalized_ir"]["name"] == "demo-multi"
    assert len(r_rust["normalized_ir"]["outputs"]) == 2

    # Failing second output reports failing_output identically in Rust and Python.
    bad_multi = meta_yaml.replace("scipy >=1.11,<2.0", "numpy <2.0")
    rb_rust = prove_recipe(
        bad_multi, cbc=cbc, variant=ft_variant, target_platform="linux-64", use_rust=True
    )
    rb_py = prove_recipe(
        bad_multi, cbc=cbc, variant=ft_variant, target_platform="linux-64", use_rust=False
    )
    assert rb_rust == rb_py
    assert rb_rust["verdict"] == "BLACK"
    assert rb_rust["reason_code"] == "BLACK_RUN_CONSTRAINED_CONFLICT"
    assert rb_rust["witness"]["failing_output"] == "py-demo"


def test_recipe_strong_weak_and_ignore_run_exports_parity() -> None:
    """Strong BUILD exports inject into HOST/RUN; weak only from HOST; ignore_* suppresses."""
    strong_export: dict[str, Any] = {
        "pkg": "libabi",
        "source_pkg": "libabi",
        "strength": "strong",
        "min_ver": "2.0",
        "min_inc": True,
        "max_ver": "3.0",
        "max_inc": False,
    }
    strong_conflict: dict[str, Any] = {
        "ecosystem": "conda",
        "name": "strong-test",
        "requirements": {
            "build": ["libabi >=2.0"],
            "run": ["libabi <2.0"],
        },
        "run_exports": [strong_export],
    }
    rs_r = prove_recipe(strong_conflict, use_rust=True)
    rs_p = prove_recipe(strong_conflict, use_rust=False)
    assert rs_r == rs_p
    assert rs_r["verdict"] == "BLACK"
    assert rs_r["reason_code"] == "BLACK_UNSATISFIABLE_INTERVALS"

    # Weak run_export on BUILD-only package does NOT inject into RUN -> WHITE.
    weak_build_only: dict[str, Any] = {
        **strong_conflict,
        "run_exports": [{**strong_export, "strength": "weak"}],
    }
    rw_r = prove_recipe(weak_build_only, use_rust=True)
    rw_p = prove_recipe(weak_build_only, use_rust=False)
    assert rw_r == rw_p
    assert rw_r["verdict"] == "WHITE"

    # ignore_run_exports and ignore_run_exports_from suppress conflicting HOST export cleanly.
    host_export = {
        "ecosystem": "conda",
        "name": "ignore-test",
        "requirements": {
            "host": ["libprovider >=2.0"],
            "run": ["libconsumer <2.0"],
        },
        "run_exports": [
            {
                "pkg": "libconsumer",
                "source_pkg": "libprovider",
                "strength": "weak",
                "min_ver": "2.0",
                "min_inc": True,
                "max_ver": "3.0",
                "max_inc": False,
            }
        ],
    }
    assert prove_recipe(host_export, use_rust=True)["verdict"] == "BLACK"
    for ignore_patch in (
        {"ignore_run_exports": ["libconsumer"]},
        {"ignore_run_exports_from": ["libprovider"]},
    ):
        patched = {**host_export, **ignore_patch}
        ri_r = prove_recipe(patched, use_rust=True)
        ri_p = prove_recipe(patched, use_rust=False)
        assert ri_r == ri_p
        assert ri_r["verdict"] == "WHITE"


def test_recipe_cross_stratum_run_constrained_noarch_solver_facts_and_macros() -> None:
    """Verify all new v0.2.0 BLACK/WHITE gates with 1:1 Rust == Python parity."""
    # 1. Cross-stratum HOST vs RUN conflict
    cross_manifest = {
        "ecosystem": "conda",
        "name": "cross-py",
        "requirements": {"host": ["python >=3.12"], "run": ["python <3.11"]},
    }
    rc_r = prove_recipe(cross_manifest, use_rust=True)
    rc_p = prove_recipe(cross_manifest, use_rust=False)
    assert rc_r == rc_p
    assert rc_r["verdict"] == "BLACK"
    assert rc_r["reason_code"] == "BLACK_CROSS_STRATUM_CONFLICT"
    assert rc_r["witness"]["conflict_pkg"] == "python"
    assert len(rc_r["mus"]) == 2

    # Disjoint override permits intentional cross-stratum split
    allow_cross = {**cross_manifest, "allow_cross_stratum_disjoint": ["python"]}
    assert prove_recipe(allow_cross, use_rust=True) == prove_recipe(allow_cross, use_rust=False)
    assert prove_recipe(allow_cross, use_rust=True)["verdict"] == "WHITE"

    # 2. RUN_CONSTRAINED conflict with MUS*
    rc_conflict = {
        "ecosystem": "conda",
        "name": "rc-bad",
        "requirements": {
            "run": ["numpy >=2.0,<3.0"],
            "run_constrained": ["numpy <1.26"],
        },
    }
    rrc_r = prove_recipe(rc_conflict, use_rust=True)
    rrc_p = prove_recipe(rc_conflict, use_rust=False)
    assert rrc_r == rrc_p
    assert rrc_r["verdict"] == "BLACK"
    assert rrc_r["reason_code"] == "BLACK_RUN_CONSTRAINED_CONFLICT"
    assert len(rrc_r["mus"]) >= 2

    # 3. noarch: python / generic purity checks
    noarch_sel_yaml = """\
package:
  name: bad-noarch-sel
  version: 1.0.0
build:
  noarch: python
requirements:
  host:
    - python >=3.10
  run:
    - python >=3.10
    - pywin32 >=300  # [win]
"""
    rns_r = prove_recipe(noarch_sel_yaml, target_platform="linux-64", use_rust=True)
    rns_p = prove_recipe(noarch_sel_yaml, target_platform="linux-64", use_rust=False)
    assert rns_r == rns_p
    assert rns_r["verdict"] == "BLACK"
    assert rns_r["reason_code"] == "BLACK_NOARCH_ARCH_CONTAMINATION"

    noarch_comp_yaml = """\
package:
  name: bad-noarch-comp
  version: 1.0.0
build:
  noarch: generic
requirements:
  build:
    - {{ compiler('c') }}
  run:
    - python >=3.10
"""
    rnc_r = prove_recipe(noarch_comp_yaml, target_platform="linux-64", use_rust=True)
    rnc_p = prove_recipe(noarch_comp_yaml, target_platform="linux-64", use_rust=False)
    assert rnc_r == rnc_p
    assert rnc_r["verdict"] == "BLACK"
    assert rnc_r["reason_code"] == "BLACK_NOARCH_ARCH_CONTAMINATION"

    valid_noarch_yaml = """\
package:
  name: clean-noarch
  version: 1.0.0
build:
  noarch: python
requirements:
  host:
    - python >=3.10
    - pip
  run:
    - python >=3.10
"""
    rnv_r = prove_recipe(valid_noarch_yaml, target_platform="linux-64", use_rust=True)
    rnv_p = prove_recipe(valid_noarch_yaml, target_platform="linux-64", use_rust=False)
    assert rnv_r == rnv_p
    assert rnv_r["verdict"] == "WHITE"

    # 4. solver_facts keeps closure_proven separate from solver compatibility
    sf_unsat = {
        "ecosystem": "conda",
        "name": "sf-pkg",
        "requirements": {"host": ["python >=3.12,<3.13"], "run": ["python >=3.12,<3.13"]},
        "solver_facts": {
            "satisfiable": False,
            "conflicts": ["nothing provides requested mkl_fft 2.0.*"],
        },
    }
    rsf_r = prove_recipe(sf_unsat, use_rust=True)
    rsf_p = prove_recipe(sf_unsat, use_rust=False)
    assert rsf_r == rsf_p
    assert rsf_r["verdict"] == "BLACK"
    assert rsf_r["reason_code"] == "BLACK_SOLVER_FACTS_UNSAT"
    assert rsf_r["witness"]["closure_proven"] is True
    assert rsf_r["witness"]["solver_satisfiable"] is False

    sf_resolved_bad = {
        "ecosystem": "conda",
        "name": "sf-pkg",
        "requirements": {"host": ["python >=3.12,<3.13"], "run": ["python >=3.12,<3.13"]},
        "solver_facts": {
            "satisfiable": True,
            "resolved": {"RUN": {"python": "3.11.9"}},
        },
    }
    rsfr_r = prove_recipe(sf_resolved_bad, use_rust=True)
    rsfr_p = prove_recipe(sf_resolved_bad, use_rust=False)
    assert rsfr_r == rsfr_p
    assert rsfr_r["verdict"] == "BLACK"
    assert rsfr_r["reason_code"] == "BLACK_SOLVER_FACTS_UNSAT"
    assert rsfr_r["witness"]["closure_proven"] is True
    assert len(rsfr_r["mus"]) >= 2

    sf_resolved_ok = {
        "ecosystem": "conda",
        "name": "sf-pkg",
        "requirements": {"host": ["python >=3.12,<3.13"], "run": ["python >=3.12,<3.13"]},
        "solver_facts": {
            "satisfiable": True,
            "resolved": {"HOST": {"python": "3.12.8"}, "RUN": {"python": "3.12.8"}},
        },
    }
    rsfo_r = prove_recipe(sf_resolved_ok, use_rust=True)
    rsfo_p = prove_recipe(sf_resolved_ok, use_rust=False)
    assert rsfo_r == rsfo_p
    assert rsfo_r["verdict"] == "WHITE"
    assert rsfo_r["witness"]["closure_proven"] is True
    assert rsfo_r["witness"]["solver_facts_checked"] is True

    # 5. Unrenderable dynamic macros fail closed
    for raw_dyn in (
        """\
package:
  name: dyn-setup
  version: {{ load_setup_py_data().version }}
requirements:
  run:
    - python >=3.11
""",
        """\
package:
  name: dyn-env
  version: 1.0.0
requirements:
  host:
    - openssl {{ environ.get('UNSET_OPENSSL_VER') }}
  run:
    - python >=3.11
""",
    ):
        rd_r = prove_recipe(raw_dyn, use_rust=True)
        rd_p = prove_recipe(raw_dyn, use_rust=False)
        assert rd_r == rd_p
        assert rd_r["verdict"] == "BLACK"
        assert rd_r["reason_code"] == "BLACK_UNRESOLVED_MACRO"


# ===========================================================================
# 3. Zstd RFC 8878 + Native .conda v2 / .tar.zst / .tar.bz2 + Arena Streaming
# ===========================================================================


def test_zstd_rfc8878_raw_rle_fse_huffman_multiframe_xxh64_and_bomb() -> None:
    """Pure-Python RFC 8878 decoder handles all block types, checksums, skippable, and bombs."""
    # Raw blocks (empty, small, >128 KiB multi-block)
    for plain in (b"", b"hello conda v0.2.0", bytes(range(256)) * 600):
        frame = _encode_zstd_raw_frame(plain, with_checksum=True)
        assert is_zstd_frame(frame)
        assert decompress_zstd_pure(frame) == plain
        assert decompress_zstd(frame) == plain

    # RLE block
    rle_plain = b"Z" * 16_384
    rle_frame = _encode_zstd_rle_frame(ord("Z"), len(rle_plain), with_checksum=True)
    assert decompress_zstd_pure(rle_frame, max_ratio=2048) == rle_plain
    assert decompress_zstd(rle_frame, max_ratio=2048) == rle_plain

    # Pre-built FSE + Huffman compressed golden frames (executes on Python 3.10-3.14!)
    for golden_zst, golden_plain in (
        (_GOLDEN_ZSTD_1, _GOLDEN_PLAIN_1),
        (_GOLDEN_ZSTD_2, _GOLDEN_PLAIN_2),
        (_GOLDEN_ZSTD_3, _GOLDEN_PLAIN_3),
    ):
        assert is_zstd_frame(golden_zst)
        assert decompress_zstd_pure(golden_zst) == golden_plain
        assert decompress_zstd(golden_zst) == golden_plain

    # Multi-frame + skippable frames
    multi = (
        _encode_zstd_skippable(b"conda-skip-meta-0", magic_idx=0)
        + _GOLDEN_ZSTD_1
        + _encode_zstd_skippable(b"skip-middle", magic_idx=15)
        + _encode_zstd_raw_frame(b"::TAIL::", with_checksum=True)
    )
    assert is_zstd_frame(multi)
    assert decompress_zstd_pure(multi) == _GOLDEN_PLAIN_1 + b"::TAIL::"
    assert decompress_zstd(multi) == _GOLDEN_PLAIN_1 + b"::TAIL::"

    # XXH64 checksum corruption fails closed
    corrupted = bytearray(_GOLDEN_ZSTD_1)
    corrupted[-1] ^= 0x01
    with pytest.raises(ZstdFormatError, match="checksum"):
        decompress_zstd_pure(bytes(corrupted))

    # Decompression bomb (4 x 128 KiB RLE = 512 KiB from ~25 compressed bytes)
    bomb_zst = _encode_zstd_rle_frame(0x00, 524_288, with_checksum=True)
    assert len(bomb_zst) < 64
    with pytest.raises(ZstdDecompressionBombError):
        decompress_zstd_pure(bomb_zst)
    with pytest.raises(ZstdDecompressionBombError):
        decompress_zstd(bomb_zst)

    # Bomb wrapped in prove_payload yields BLACK_DECOMPRESSION_BOMB identically
    rb_r = prove_payload(bomb_zst, use_rust=True)
    rb_p = prove_payload(bomb_zst, use_rust=False)
    assert rb_r == rb_p
    assert rb_r["verdict"] == "BLACK"
    assert rb_r["reason_code"] == "BLACK_DECOMPRESSION_BOMB"

    # On Python 3.14+, also cross-check decompress_zstd_pure directly against compression.zstd
    try:
        stdlib_zstd = importlib.import_module("compression.zstd")
    except ImportError:
        stdlib_zstd = None
    if stdlib_zstd is not None:
        sample = (b"alpha beta gamma delta epsilon 0123456789\n" * 120) + bytes(range(128))
        for lvl in (1, 3, 9, 19):
            comp = stdlib_zstd.compress(
                sample,
                options={
                    stdlib_zstd.CompressionParameter.compression_level: lvl,
                    stdlib_zstd.CompressionParameter.checksum_flag: 1,
                },
            )
            assert decompress_zstd_pure(comp) == sample


def test_native_conda_v2_tar_zst_tar_bz2_and_tamper_guards() -> None:
    """Native .conda v2 proves WHITE in auto/conda profile and catches digest/prefix/info bugs."""
    placeholder = "/opt/conda_bld/demo_placehold_placehold_placehold"
    script_bytes = f"#!{placeholder}/bin/python\nprint('ok')\n".encode()
    mod_bytes = b"def answer() -> int:\n    return 42\n"
    index_doc = {
        "name": "demo-pkg",
        "version": "1.0.0",
        "build": "py314h1234567_0",
        "subdir": "linux-64",
        "depends": ["python >=3.14,<3.15", "zlib >=1.2.13,<2.0a0"],
    }
    elf_uses_zlib = _build_elf64(needed=["libz.so.1", "libc.so.6"])
    paths_doc: dict[str, Any] = {
        "paths_version": 1,
        "paths": [
            {
                "_path": "lib/python3.14/site-packages/demo/__init__.py",
                "path_type": "hardlink",
                "sha256": sha256_bytes(mod_bytes),
            },
            {
                "_path": "bin/demo-cli",
                "path_type": "hardlink",
                "sha256": sha256_bytes(script_bytes),
                "prefix_placeholder": placeholder,
            },
            {
                "_path": "bin/demo-native",
                "path_type": "hardlink",
                "sha256": sha256_bytes(elf_uses_zlib),
            },
        ],
    }
    # Deliberately unsorted + 0o664 mode + metadata.json 0o600 (real conda-build emission)
    pkg_entries = [
        {"path": "lib/python3.14/site-packages/demo/__init__.py", "mode": 0o664, "data": mod_bytes},
        {"path": "bin/demo-cli", "mode": 0o775, "data": script_bytes},
        {"path": "bin/demo-native", "mode": 0o775, "data": elf_uses_zlib},
    ]
    conda_bytes = _build_conda_v2_bytes(
        pkg_name="demo-pkg",
        version="1.0.0",
        build_str="py314h1234567_0",
        pkg_entries=pkg_entries,
        index_json=index_doc,
        paths_json=paths_doc,
        has_prefix=f"{placeholder} text bin/demo-cli\n",
        metadata_mode=0o600,
    )

    r_rust = prove_payload(
        conda_bytes,
        forbidden_prefixes=[placeholder],
        source_date_epoch=1_750_000_000,
        profile="auto",
        use_rust=True,
    )
    r_py = prove_payload(
        conda_bytes,
        forbidden_prefixes=[placeholder],
        source_date_epoch=1_750_000_000,
        profile="auto",
        use_rust=False,
    )
    assert r_rust == r_py
    assert r_rust["verdict"] == "WHITE"
    assert r_rust["profile"] == "conda"
    assert r_rust["schema_version"] == "probatio-receipt/v2"
    assert len(r_rust["artifact_sha256"]) == 64
    assert len(r_rust["normal_form_sha256"]) == 64
    assert r_rust["artifact_sha256"] != r_rust["normal_form_sha256"]

    # Strict profile rejects 0o664 / unsorted conda-build members
    rs_r = prove_payload(conda_bytes, profile="strict", use_rust=True)
    rs_p = prove_payload(conda_bytes, profile="strict", use_rust=False)
    assert rs_r == rs_p
    assert rs_r["verdict"] == "BLACK"
    assert rs_r["reason_code"] == "BLACK_NON_CANONICAL_NORMAL_FORM"

    # Tampered paths.json sha256 digest caught fail-closed
    bad_paths = json.loads(json.dumps(paths_doc))
    bad_paths["paths"][0]["sha256"] = "0" * 64
    tampered_conda = _build_conda_v2_bytes(
        pkg_name="demo-pkg",
        version="1.0.0",
        build_str="py314h1234567_0",
        pkg_entries=pkg_entries,
        index_json=index_doc,
        paths_json=bad_paths,
    )
    rt_r = prove_payload(tampered_conda, use_rust=True)
    rt_p = prove_payload(tampered_conda, use_rust=False)
    assert rt_r == rt_p
    assert rt_r["verdict"] == "BLACK"
    assert rt_r["reason_code"] == "BLACK_NON_CANONICAL_NORMAL_FORM"
    assert rt_r["witness"]["field"] == "manifest_digest"

    # Unplaceholdered build prefix leak in another file caught fail-closed
    leaked_entries = [
        *pkg_entries,
        {
            "path": "lib/python3.14/site-packages/demo/leak.py",
            "mode": 0o664,
            "data": f"ROOT = '{placeholder}'\n".encode(),
        },
    ]
    leaked_conda = _build_conda_v2_bytes(
        pkg_name="demo-pkg",
        version="1.0.0",
        build_str="py314h1234567_0",
        pkg_entries=leaked_entries,
        index_json=index_doc,
        paths_json=paths_doc,
    )
    rl_r = prove_payload(leaked_conda, forbidden_prefixes=[placeholder], use_rust=True)
    rl_p = prove_payload(leaked_conda, forbidden_prefixes=[placeholder], use_rust=False)
    assert rl_r == rl_p
    assert rl_r["verdict"] == "BLACK"
    assert rl_r["reason_code"] == "BLACK_BUILD_PREFIX_LEAK"

    # info/ symlink escape inside info-*.tar.zst caught fail-closed
    esc_conda = _build_conda_v2_bytes(
        pkg_name="demo-pkg",
        version="1.0.0",
        build_str="py314h1234567_0",
        pkg_entries=pkg_entries,
        index_json=index_doc,
        extra_info_entries=[
            {"path": "info/evil_link", "kind": "symlink", "link_target": "../../../etc/passwd"}
        ],
    )
    re_r = prove_payload(esc_conda, use_rust=True)
    re_p = prove_payload(esc_conda, use_rust=False)
    assert re_r == re_p
    assert re_r["verdict"] == "BLACK"
    assert re_r["reason_code"] == "BLACK_ARCHIVE_LINK_OR_PATH_ESCAPE"

    # Standalone .tar.zst and legacy conda .tar.bz2 parity
    plain_tar = _build_tar_bytes(
        [{"path": "share/ok.txt", "mode": 0o644, "uid": 0, "gid": 0, "mtime": 10, "data": b"ok\n"}]
    )
    tar_zst = _encode_zstd_raw_frame(plain_tar, with_checksum=True)
    rz_r = prove_payload(tar_zst, source_date_epoch=100, use_rust=True)
    rz_p = prove_payload(tar_zst, source_date_epoch=100, use_rust=False)
    assert rz_r == rz_p
    assert rz_r["verdict"] == "WHITE"

    legacy_tar = _build_tar_bytes(
        [
            {"path": "info/index.json", "mode": 0o664, "data": json.dumps(index_doc).encode()},
            {
                "path": "lib/python3.14/site-packages/demo/__init__.py",
                "mode": 0o664,
                "data": b"A=1",
            },
        ]
    )
    legacy_bz2 = bz2.compress(legacy_tar)
    rbz_r = prove_payload(legacy_bz2, use_rust=True)
    rbz_p = prove_payload(legacy_bz2, use_rust=False)
    assert rbz_r == rbz_p
    assert rbz_r["verdict"] == "WHITE"
    assert rbz_r["profile"] == "conda"


def test_payload_elf_dt_soname_and_intra_archive_symlink_closure() -> None:
    """Binary needing libdemo.so.1 closes via libdemo.so.1.2.3 (DT_SONAME) + intra-archive link."""
    app_elf = _build_elf64(needed=["libdemo.so.1"])
    lib_elf = _build_elf64(needed=["libc.so.6"], soname="libdemo.so.1")
    conda_bytes = _build_conda_v2_bytes(
        pkg_name="soname-demo",
        version="1.2.3",
        build_str="h1234567_0",
        index_json={"name": "soname-demo", "version": "1.2.3", "subdir": "linux-64", "depends": []},
        pkg_entries=[
            {"path": "bin/demo-app", "mode": 0o775, "data": app_elf},
            {"path": "lib/libdemo.so.1.2.3", "mode": 0o775, "data": lib_elf},
            {
                "path": "lib/libdemo.so.1",
                "kind": "symlink",
                "link_target": "libdemo.so.1.2.3",
                "mode": 0o777,
            },
        ],
    )
    r_rust = prove_payload(conda_bytes, declared_run_exports=[], use_rust=True)
    r_py = prove_payload(conda_bytes, declared_run_exports=[], use_rust=False)
    assert r_rust == r_py
    assert r_rust["verdict"] == "WHITE"


def test_payload_large_over_10mib_binary_arena_zero_leaked_temps() -> None:
    """Archive > 10 MiB proves identically via binary arena with zero leaked temp arena files."""
    tmp_dir = Path(tempfile.gettempdir())
    before = {
        p.name
        for p in tmp_dir.iterdir()
        if p.name.startswith(("probatio-arena-", "probatio_arena_"))
    }

    big_blob = (b"0123456789ABCDEF" * 64) * 10_752  # 11,010,048 bytes (~10.5 MiB)
    assert len(big_blob) > 10 * 1024 * 1024
    conda_big = _build_conda_v2_bytes(
        pkg_name="big-wheel-conda",
        version="1.0.0",
        build_str="h0000000_0",
        index_json={"name": "big-wheel-conda", "version": "1.0.0", "subdir": "linux-64"},
        pkg_entries=[{"path": "share/big_weights.bin", "mode": 0o664, "data": big_blob}],
    )
    assert len(conda_big) > 10 * 1024 * 1024

    r_rust = prove_payload(conda_big, profile="conda", use_rust=True)
    r_py = prove_payload(conda_big, profile="conda", use_rust=False)
    assert r_rust == r_py
    assert r_rust["verdict"] == "WHITE"
    assert r_rust["witness"]["member_count"] == 1

    after = {
        p.name
        for p in tmp_dir.iterdir()
        if p.name.startswith(("probatio-arena-", "probatio_arena_"))
    }
    assert after - before == set()


def test_canonicalize_archive_with_receipt_and_conda_variant_verifier() -> None:
    """Verify transformation receipt and cp314t / noarch / empty variant layout checks."""
    raw_conda = _build_conda_v2_bytes(
        pkg_name="canon-demo",
        version="0.5.0",
        build_str="py314h000_0",
        index_json={"name": "canon-demo", "version": "0.5.0", "subdir": "linux-64"},
        pkg_entries=[
            {"path": "z_mod.py", "mode": 0o664, "data": b"Z = 1\n"},
            {"path": "a_mod.py", "mode": 0o664, "data": b"A = 1\n"},
        ],
    )
    canon_tar, tx_receipt = canonicalize_archive_with_receipt(
        raw_conda, source_date_epoch=1_700_000_000
    )
    assert tx_receipt["schema_version"] == "probatio-receipt/v2"
    assert tx_receipt["original_artifact_sha256"] == sha256_bytes(raw_conda)
    assert tx_receipt["canonical_tar_sha256"] == sha256_bytes(canon_tar)
    assert len(tx_receipt["rewritten_modes"]) == 2
    assert set(tx_receipt["reordered_members"]) == {"a_mod.py", "z_mod.py"}
    assert len(tx_receipt["receipt_sha256"]) == 64

    rc_r = prove_payload(
        canon_tar, profile="strict", source_date_epoch=1_700_000_000, use_rust=True
    )
    rc_p = prove_payload(
        canon_tar, profile="strict", source_date_epoch=1_700_000_000, use_rust=False
    )
    assert rc_r == rc_p
    assert rc_r["verdict"] == "WHITE"
    assert rc_r["normal_form_sha256"] == tx_receipt["normal_form_sha256"]

    # 1. Empty package rejected by verify_conda_artifact_variant & verify_variant=True
    empty_conda = _build_conda_v2_bytes(
        pkg_name="empty-pkg",
        version="0.1.0",
        build_str="h000_0",
        index_json={"name": "empty-pkg", "version": "0.1.0", "subdir": "linux-64"},
        pkg_entries=[],
    )
    v_empty = verify_conda_artifact_variant({"name": "empty-pkg"}, [])
    assert v_empty["verdict"] == "BLACK"
    assert v_empty["reason_code"] == "BLACK_CONDA_VARIANT_LAYOUT_MISMATCH"
    re_r = prove_payload(empty_conda, verify_variant=True, use_rust=True)
    re_p = prove_payload(empty_conda, verify_variant=True, use_rust=False)
    assert re_r == re_p
    assert re_r["verdict"] == "BLACK"
    assert re_r["reason_code"] == "BLACK_CONDA_VARIANT_LAYOUT_MISMATCH"

    # 2. noarch: python containing .so rejected
    bad_noarch_conda = _build_conda_v2_bytes(
        pkg_name="bad-noarch",
        version="0.1.0",
        build_str="pyhd8ed1ab_0",
        index_json={
            "name": "bad-noarch",
            "version": "0.1.0",
            "noarch": "python",
            "subdir": "noarch",
        },
        pkg_entries=[
            {"path": "site-packages/pkg/_fast.cpython-314-x86_64-linux-gnu.so", "data": b"stub"}
        ],
    )
    rn_r = prove_payload(bad_noarch_conda, verify_variant=True, use_rust=True)
    rn_p = prove_payload(bad_noarch_conda, verify_variant=True, use_rust=False)
    assert rn_r == rn_p
    assert rn_r["verdict"] == "BLACK"
    assert rn_r["reason_code"] == "BLACK_CONDA_VARIANT_LAYOUT_MISMATCH"

    # 3. cp314t placing files under lib/python3.14/ instead of lib/python3.14t/ rejected
    bad_ft_conda = _build_conda_v2_bytes(
        pkg_name="ft-pkg",
        version="1.0.0",
        build_str="py314th123456_0",
        index_json={
            "name": "ft-pkg",
            "version": "1.0.0",
            "build": "py314th123456_0",
            "subdir": "linux-64",
            "depends": ["python >=3.14,<3.15", "python-freethreading 3.14.*"],
        },
        pkg_entries=[
            {
                "path": "lib/python3.14/site-packages/ft_pkg/__init__.py",
                "mode": 0o664,
                "data": b"FT = False\n",
            }
        ],
    )
    rft_r = prove_payload(bad_ft_conda, verify_variant=True, use_rust=True)
    rft_p = prove_payload(bad_ft_conda, verify_variant=True, use_rust=False)
    assert rft_r == rft_p
    assert rft_r["verdict"] == "BLACK"
    assert rft_r["reason_code"] == "BLACK_CONDA_VARIANT_LAYOUT_MISMATCH"
    assert any(
        v["check"] == "freethreaded_site_packages_mismatch" for v in rft_r["witness"]["violations"]
    )

    # Valid cp314t layout under lib/python3.14t/site-packages/ passes WHITE
    good_ft_conda = _build_conda_v2_bytes(
        pkg_name="ft-pkg",
        version="1.0.0",
        build_str="py314th123456_0",
        index_json={
            "name": "ft-pkg",
            "version": "1.0.0",
            "build": "py314th123456_0",
            "subdir": "linux-64",
            "depends": ["python >=3.14,<3.15", "python-freethreading 3.14.*"],
        },
        pkg_entries=[
            {
                "path": "lib/python3.14t/site-packages/ft_pkg/__init__.py",
                "mode": 0o664,
                "data": b"FT = True\n",
            }
        ],
    )
    rg_r = prove_payload(good_ft_conda, verify_variant=True, use_rust=True)
    rg_p = prove_payload(good_ft_conda, verify_variant=True, use_rust=False)
    assert rg_r == rg_p
    assert rg_r["verdict"] == "WHITE"


# ===========================================================================
# 4. Build Autopsy Regression Fixtures (Pip, Libmamba, Conda-Build, >5 MiB)
# ===========================================================================


def test_autopsy_meson_python_pip_pep517_backend_unavailable() -> None:
    """meson-python pip PEP 517 failure isolates BackendUnavailable as in-degree-0 root."""
    log = (
        "Processing /tmp/work/demo_pkg\n"
        "  Installing build dependencies: started\n"
        "  Getting requirements to build wheel: started\n"
        "  Getting requirements to build wheel: finished with status 'error'\n"
        "  error: subprocess-exited-with-error\n"
        "  \u00d7 Getting requirements to build wheel did not run successfully.\n"
        "  \u2502 exit code: 1\n"
        "  \u2570\u2500> [4 lines of output]\n"
        "      Traceback (most recent call last):\n"
        "        File \"/opt/env/pyproject_hooks.py\", line 210, in _import_backend\n"
        "          raise BackendUnavailable(f\"Cannot import {backend!r}\")\n"
        "      pip._vendor.pyproject_hooks._impl.BackendUnavailable: Cannot import 'mesonpy'\n"
        "ERROR: Failed building wheel for demo_pkg\n"
    )
    r_rust = autopsy_build(log, use_rust=True)
    r_py = autopsy_build(log, use_rust=False)
    assert r_rust == r_py
    assert r_rust["verdict"] == "WHITE"
    assert r_rust["reason_code"] == "WHITE_AUTOPSY_ROOT_ISOLATED"
    assert r_rust["log_status"] == "PARSED_ERRORS"
    assert len(r_rust["root_errors"]) == 1
    assert "BackendUnavailable" in r_rust["root_errors"][0]["message"]
    assert r_rust["root_errors"][0]["tool"] == "pip"
    assert r_rust["root_errors"][0]["target"] == "mesonpy"


def test_autopsy_mkl_fft_cp314t_libmamba_box_drawing_solver_tree() -> None:
    """LibMambaUnsatisfiableError UTF-8 box-drawing tree populates solver_conflicts & roots."""
    log = (
        "conda_libmamba_solver.conda_build_exceptions.ExplainedDependencyNeedsBuildingError:\n"
        "LibMambaUnsatisfiableError: Encountered problems while solving:\n"
        "Could not solve for environment specs\n"
        "The following packages are incompatible\n"
        "\u251c\u2500 mkl_fft 1.3.11 is not installable because there are no viable options\n"
        "\u2502  \u251c\u2500 mkl_fft 1.3.11 would require\n"
        "\u2502  \u2502  \u2514\u2500 nothing provides requested python_abi 3.14.* *_cp314t\n"
        "\u2514\u2500 numpy 2.3.0 conflicts with any installable versions previously reported.\n"
    )
    r_rust = autopsy_build(log, use_rust=True)
    r_py = autopsy_build(log, use_rust=False)
    assert r_rust == r_py
    assert r_rust["verdict"] == "WHITE"
    assert r_rust["reason_code"] == "WHITE_AUTOPSY_ROOT_ISOLATED"
    assert r_rust["log_status"] == "PARSED_ERRORS"
    kinds = {sc["kind"] for sc in r_rust["solver_conflicts"]}
    assert kinds == {"incompatible_package", "nothing_provides", "version_conflict"}
    pkgs = {sc["package"] for sc in r_rust["solver_conflicts"]}
    assert {"mkl_fft", "python_abi", "numpy"} <= pkgs
    assert len(r_rust["root_errors"]) == 3
    assert all(n["tool"] == "libmamba" for n in r_rust["root_errors"])


def test_autopsy_conda_build_errors_unparsed_log_and_build_succeeded() -> None:
    """Conda-build diagnostics parse cleanly; unknown logs return UNPARSED_LOG unless succeeded."""
    for sample in (
        "CondaBuildUserError: Failed to render recipe variant\n",
        "OverLinkingError: libfoo.so.1 found in binary without run requirement\n",
        "WARNING: No files were packaged for output demo-pkg\n",
        "Empty package detected during packaging stage\n",
    ):
        rc_r = autopsy_build(sample, use_rust=True)
        rc_p = autopsy_build(sample, use_rust=False)
        assert rc_r == rc_p
        assert rc_r["verdict"] == "WHITE"
        assert rc_r["root_errors"][0]["tool"] == "conda-build"

    unknown_log = (
        "Step 1/3: downloading archive\nStep 2/3: configuring\nBuild aborted unexpectedly\n"
    )
    ru_r = autopsy_build(unknown_log, use_rust=True)
    ru_p = autopsy_build(unknown_log, use_rust=False)
    assert ru_r == ru_p
    assert ru_r["verdict"] == "BLACK"
    assert ru_r["reason_code"] == "UNPARSED_LOG"
    assert ru_r["log_status"] == "UNPARSED_LOG"
    assert ru_r["unparsed_log"] is True

    rok_r = autopsy_build(unknown_log, build_succeeded=True, use_rust=True)
    rok_p = autopsy_build(unknown_log, build_succeeded=True, use_rust=False)
    assert rok_r == rok_p
    assert rok_r["verdict"] == "WHITE"
    assert rok_r["reason_code"] == "WHITE_CLEAN_BUILD_LOG"
    assert rok_r["unparsed_log"] is False


def test_autopsy_structured_events_trairupya_and_large_5mib_windowed_log(tmp_path: Path) -> None:
    """Structured JSON events + Trairupya matrix AND >5 MiB windowed log match Rust == Python."""
    events = [
        {
            "id": "EV1",
            "line_no": 10,
            "tool": "meson",
            "target": "config.h",
            "produced_artifact": "config.h",
            "message": "meson configure failed to generate config.h",
        },
        {
            "id": "EV2",
            "line_no": 25,
            "tool": "gcc",
            "target": "core.o",
            "produced_artifact": "core.o",
            "missing_artifacts": ["config.h"],
            "message": "fatal error: config.h: No such file or directory",
        },
        {
            "id": "EV3",
            "line_no": 30,
            "tool": "ninja",
            "target": "all",
            "is_summary_abort": True,
            "message": "ninja: build stopped: subcommand failed",
        },
    ]
    cells = [
        {"cell_id": "c1", "coords": {"python": "3.14t", "os": "linux"}, "failed": True},
        {"cell_id": "c2", "coords": {"python": "3.14t", "os": "osx"}, "failed": True},
        {"cell_id": "c3", "coords": {"python": "3.14", "os": "linux"}, "failed": False},
        {"cell_id": "c4", "coords": {"python": "3.14", "os": "osx"}, "failed": False},
    ]
    rev_r = autopsy_build("", matrix_cells=cells, events=events, use_rust=True)
    rev_p = autopsy_build("", matrix_cells=cells, events=events, use_rust=False)
    assert rev_r == rev_p
    assert rev_r["verdict"] == "WHITE"
    assert rev_r["reason_code"] == "WHITE_TRAIRUPYA_TEKMERION_PROVEN"
    assert rev_r["log_status"] == "STRUCTURED_EVENTS"
    assert rev_r["tekmerion"] == {"python": "3.14t"}
    assert [n["id"] for n in rev_r["root_errors"]] == ["EV1"]

    # Large > 5 MiB build log (both str and Path)
    filler_line = "INFO [build-step] compiling auxiliary object file cleanly padding_0123456789\n"
    half_filler = filler_line * 36_000  # ~2.77 MiB
    big_log = (
        half_filler
        + "src/simd_kernel.c:42:10: fatal error: immintrin_missing.h: No such file or directory\n"
        + half_filler
        + "ninja: build stopped: subcommand failed\n"
    )
    big_bytes = len(big_log.encode("utf-8"))
    assert big_bytes > 5 * 1024 * 1024

    win_text, win_meta = window_build_log(big_log)
    assert win_meta["log_windowed"] is True
    assert win_meta["original_log_bytes"] == big_bytes
    assert "immintrin_missing.h" in win_text

    r_big_rust = autopsy_build(big_log, use_rust=True)
    r_big_py = autopsy_build(big_log, use_rust=False)
    assert r_big_rust == r_big_py
    assert r_big_rust["verdict"] == "WHITE"
    assert r_big_rust["log_windowed"] is True
    assert r_big_rust["original_log_bytes"] == big_bytes
    assert len(r_big_rust["root_errors"]) == 1
    assert "immintrin_missing.h" in r_big_rust["root_errors"][0]["message"]

    log_file = tmp_path / "huge_build.log"
    log_file.write_text(big_log, encoding="utf-8")
    assert autopsy_build(log_file, use_rust=True) == r_big_rust


# ===========================================================================
# 5. CLI, 7-Tool MCP Server (<= 8,000 Chars), and End-to-End Conda Lifecycle
# ===========================================================================


def test_cli_v020_conda_subcommands_and_flags(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Exercise render-conda, prove-recipe --cbc, prove-payload .conda, and autopsy-build flags."""
    cbc_file = tmp_path / "conda_build_config.yaml"
    cbc_file.write_text(_REALISTIC_CBC_YAML, encoding="utf-8")

    meta_file = tmp_path / "meta.yaml"
    meta_file.write_text(
        """\
{% set name = "cli-conda-demo" %}
{% set version = "2.0.0" %}
package:
  name: {{ name }}
  version: {{ version }}
requirements:
  build:
    - {{ compiler('c') }}
    - {{ stdlib('c') }}
  host:
    - python
  run:
    - python
""",
        encoding="utf-8",
    )

    # render-conda
    assert (
        cli_main(
            [
                "render-conda",
                str(meta_file),
                "--cbc",
                str(cbc_file),
                "--target-platform",
                "linux-64",
                "--json",
            ]
        )
        == 0
    )
    rendered_out = json.loads(capsys.readouterr().out)
    assert rendered_out["ok"] is True
    assert rendered_out["name"] == "cli-conda-demo"
    assert rendered_out["version"] == "2.0.0"

    # prove-recipe meta.yaml --cbc (Rust vs --no-rust parity)
    assert (
        cli_main(
            [
                "prove-recipe",
                str(meta_file),
                "--cbc",
                str(cbc_file),
                "--target-platform",
                "linux-64",
                "--json",
            ]
        )
        == 0
    )
    rec_rust = json.loads(capsys.readouterr().out)
    assert (
        cli_main(
            [
                "prove-recipe",
                str(meta_file),
                "--cbc",
                str(cbc_file),
                "--target-platform",
                "linux-64",
                "--json",
                "--no-rust",
            ]
        )
        == 0
    )
    rec_py = json.loads(capsys.readouterr().out)
    assert rec_rust == rec_py
    assert rec_rust["verdict"] == "WHITE"
    assert rec_rust["schema_version"] == "probatio-receipt/v2"

    # prove-payload foo.conda --profile conda --max-archive-bytes --verify-variant
    conda_file = tmp_path / "demo-2.0.0-py314th000_0.conda"
    conda_file.write_bytes(
        _build_conda_v2_bytes(
            pkg_name="cli-conda-demo",
            version="2.0.0",
            build_str="py314th000_0",
            index_json={
                "name": "cli-conda-demo",
                "version": "2.0.0",
                "build": "py314th000_0",
                "subdir": "linux-64",
                "depends": ["python >=3.14,<3.15", "python-freethreading 3.14.*"],
            },
            pkg_entries=[
                {
                    "path": "lib/python3.14t/site-packages/cli_conda_demo/__init__.py",
                    "mode": 0o664,
                    "data": b"VERSION = '2.0.0'\n",
                }
            ],
        )
    )
    assert (
        cli_main(
            [
                "prove-payload",
                str(conda_file),
                "--profile",
                "conda",
                "--max-archive-bytes",
                "16777216",
                "--verify-variant",
                "--json",
            ]
        )
        == 0
    )
    pay_rust = json.loads(capsys.readouterr().out)
    assert (
        cli_main(
            [
                "prove-payload",
                str(conda_file),
                "--profile",
                "conda",
                "--max-archive-bytes",
                "16777216",
                "--verify-variant",
                "--json",
                "--no-rust",
            ]
        )
        == 0
    )
    pay_py = json.loads(capsys.readouterr().out)
    assert pay_rust == pay_py
    assert pay_rust["verdict"] == "WHITE"

    # autopsy-build --events and --build-succeeded
    clean_log = tmp_path / "clean.log"
    clean_log.write_text("Build finished with 0 warnings\n", encoding="utf-8")
    assert cli_main(["autopsy-build", str(clean_log), "--build-succeeded", "--json"]) == 0
    aut_ok = json.loads(capsys.readouterr().out)
    assert aut_ok["reason_code"] == "WHITE_CLEAN_BUILD_LOG"

    events_file = tmp_path / "events.json"
    events_file.write_text(
        json.dumps([{"id": "E1", "tool": "pip", "target": "mesonpy", "message": "missing"}]),
        encoding="utf-8",
    )
    assert cli_main(["autopsy-build", str(clean_log), "--events", str(events_file), "--json"]) == 0
    aut_ev = json.loads(capsys.readouterr().out)
    assert aut_ev["log_status"] == "STRUCTURED_EVENTS"


def test_mcp_server_v020_tools_and_8k_compaction_preserves_v2_fields(tmp_path: Path) -> None:
    """12-tool MCP server stays v0.2.0 and compacts huge solver responses within <= 8,000 chars."""
    init_resp = handle_request({"jsonrpc": "2.0", "id": 1, "method": "initialize"})
    assert init_resp["result"]["serverInfo"]["version"] == "0.2.0"

    list_resp = handle_request({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
    tool_names = [t["name"] for t in list_resp["result"]["tools"]]
    assert len(tool_names) == 12
    assert {
        "pkg_probatio_prove_dlopen",
        "pkg_probatio_prove_freethread",
        "pkg_probatio_prove_waves",
        "pkg_probatio_prove_script",
        "pkg_probatio_bisect_builds",
    } <= set(tool_names)

    # Conda meta_yaml + cbc via MCP prove_recipe
    rec_resp = handle_request(
        {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "pkg_probatio_prove_recipe",
                "arguments": {
                    "meta_yaml": (
                        "package:\n  name: mcp-pkg\n  version: 1.0.0\n"
                        "build:\n  noarch: python\n"
                        "requirements:\n  host:\n    - python >=3.11\n  run:\n    - python >=3.11\n"
                    ),
                    "target_platform": "linux-64",
                },
            },
        }
    )
    rec_wire = rec_resp["result"]["content"][0]["text"]
    assert len(rec_wire) <= MAX_WIRE_CHARS
    rec_doc = json.loads(rec_wire)
    assert rec_doc["verdict"] == "WHITE"
    assert rec_doc["schema_version"] == "probatio-receipt/v2"

    # Native .conda via MCP prove_payload
    conda_path = tmp_path / "mcp-1.0.0-py314h000_0.conda"
    conda_path.write_bytes(
        _build_conda_v2_bytes(
            pkg_name="mcp-pkg",
            version="1.0.0",
            build_str="py314h000_0",
            index_json={"name": "mcp-pkg", "version": "1.0.0", "subdir": "linux-64"},
            pkg_entries=[
                {"path": "lib/python3.14/site-packages/mcp_pkg/__init__.py", "data": b"OK=1\n"}
            ],
        )
    )
    pay_resp = handle_request(
        {
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "pkg_probatio_prove_payload",
                "arguments": {
                    "archive_path": str(conda_path),
                    "profile": "conda",
                    "verify_variant": True,
                },
            },
        }
    )
    pay_doc = json.loads(pay_resp["result"]["content"][0]["text"])
    assert pay_doc["verdict"] == "WHITE"
    assert pay_doc["schema_version"] == "probatio-receipt/v2"

    # Force > 8,000 char solver conflict response to test v0.2.0 compaction fields
    huge_solver_log = (
        "LibMambaUnsatisfiableError: Encountered problems while solving:\n"
        + "\n".join(
            f"\u251c\u2500 nothing provides requested pkg_{i:03d} >={i}.0 {'pad' * 30}"
            for i in range(90)
        )
    )
    aut_resp = handle_request(
        {
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {
                "name": "pkg_probatio_autopsy_build",
                "arguments": {"log_text": huge_solver_log},
            },
        }
    )
    wire_text = aut_resp["result"]["content"][0]["text"]
    assert len(wire_text) <= MAX_WIRE_CHARS
    compacted = json.loads(wire_text)
    assert compacted["truncated"] is True
    assert compacted["schema_version"] == "probatio-receipt/v2"
    assert len(compacted["input_sha256"]) == 64
    assert compacted["log_status"] == "PARSED_ERRORS"
    assert compacted["unparsed_log"] is False
    assert 1 <= len(compacted["solver_conflicts"]) <= 10


def test_certify_lifecycle_end_to_end_with_conda_inputs(tmp_path: Path) -> None:
    """End-to-end certify_lifecycle with raw meta.yaml, CBC, native .conda, and clean build log."""
    cbc_path = tmp_path / "conda_build_config.yaml"
    cbc_path.write_text(_REALISTIC_CBC_YAML, encoding="utf-8")

    meta_path = tmp_path / "meta.yaml"
    meta_path.write_text(
        """\
{% set name = "e2e-conda" %}
{% set version = "3.1.0" %}
package:
  name: {{ name }}
  version: {{ version }}
requirements:
  build:
    - {{ compiler('c') }}
    - {{ stdlib('c') }}
  host:
    - python
  run:
    - python
""",
        encoding="utf-8",
    )

    conda_path = tmp_path / "e2e-conda-3.1.0-py314th000_0.conda"
    conda_path.write_bytes(
        _build_conda_v2_bytes(
            pkg_name="e2e-conda",
            version="3.1.0",
            build_str="py314th000_0",
            index_json={
                "name": "e2e-conda",
                "version": "3.1.0",
                "build": "py314th000_0",
                "subdir": "linux-64",
                "depends": ["python >=3.14,<3.15", "python-freethreading 3.14.*"],
            },
            pkg_entries=[
                {
                    "path": "lib/python3.14t/site-packages/e2e_conda/__init__.py",
                    "mode": 0o664,
                    "data": b"VERSION = '3.1.0'\n",
                }
            ],
        )
    )

    bundle: dict[str, Any] = {
        "recipe": {
            "meta_yaml_path": str(meta_path),
            "cbc_path": str(cbc_path),
            "target_platform": "linux-64",
        },
        "autopsy": {
            "log_text": "All build steps succeeded without diagnostics\n",
            "build_succeeded": True,
        },
        "payload": {
            "archive_path": str(conda_path),
            "profile": "conda",
            "verify_variant": True,
        },
        "revdep": {
            "prev_surface": {"api": {"exports": {"VERSION": "str"}}},
            "cand_surface": {"api": {"exports": {"VERSION": "str"}}},
            "revdeps": [
                {"consumer_id": "downstream", "demands": {"api": {"exports": {"VERSION": "str"}}}}
            ],
        },
        "notary": {
            "vcs_tree": {"e2e_conda/__init__.py": "VERSION = '3.1.0'\n"},
            "tarball_tree": {"e2e_conda/__init__.py": "VERSION = '3.1.0'\n"},
            "approval": {
                "auto_sign": True,
                "builder_id": "ci-worker",
                "builder_key": "ci-key-material",
                "approver_id": "maintainer",
                "approver_key": "maint-key-material",
                "secret_key": "e2e-hmac-secret",
                "src_channel": "staging",
                "dst_channel": "stable",
                "expiry_epoch": 2_000_000_000,
                "now_epoch": 1_750_000_000,
            },
        },
    }

    r_rust = certify_lifecycle(bundle, use_rust=True)
    r_py = certify_lifecycle(bundle, use_rust=False)
    assert r_rust == r_py
    assert r_rust["verdict"] == "WHITE"
    assert r_rust["pkg_name"] == "e2e-conda"
    assert r_rust["version"] == "3.1.0"
    assert r_rust["schema_version"] == "probatio-receipt/v2"
    assert len(r_rust["input_sha256"]) == 64
    for stage_res in r_rust["stages"].values():
        assert stage_res["verdict"] == "WHITE"
        assert stage_res["schema_version"] == "probatio-receipt/v2"


# ===========================================================================
# 6. Property & Deterministic Fuzz Tests (Conda Variants, Zstd, Autopsy)
# ===========================================================================


@settings(max_examples=30, deadline=None, database=None)
@given(
    py_minor=st.sampled_from(["3.11", "3.12", "3.13", "3.14"]),
    is_ft=st.booleans(),
    target_plat=st.sampled_from(["linux-64", "osx-arm64", "win-64"]),
    extra_run_upper=st.sampled_from(["3.15", "3.10", "3.14"]),
)
def test_property_conda_variant_recipe_rust_python_parity(
    py_minor: str,
    is_ft: bool,
    target_plat: str,
    extra_run_upper: str,
) -> None:
    """Any rendered Conda variant produces identical WHITE/BLACK verdicts across Rust & Python."""
    py_tag = f"{py_minor}.* *_cp{py_minor.replace('.', '')}{'t' if is_ft else ''}"
    cbc = {
        "python": [py_tag],
        "is_freethreading": [is_ft],
        "c_compiler": ["gcc" if target_plat.startswith("linux") else "clang"],
        "c_compiler_version": ["12.0"],
        "pin_run_as_build": {"python": {"min_pin": "x.x", "max_pin": "x.x"}},
    }
    meta_yaml = f"""\
package:
  name: prop-conda
  version: 1.0.0
requirements:
  build:
    - {{{{ compiler('c') }}}}
  host:
    - python
  run:
    - python <{extra_run_upper}
"""
    r_rust = prove_recipe(meta_yaml, cbc=cbc, target_platform=target_plat, use_rust=True)
    r_py = prove_recipe(meta_yaml, cbc=cbc, target_platform=target_plat, use_rust=False)
    assert r_rust == r_py
    assert r_rust["schema_version"] == "probatio-receipt/v2"
    assert r_rust["verdict"] in ("WHITE", "BLACK")


@settings(max_examples=35, deadline=None, database=None)
@given(
    chunks=st.lists(
        st.one_of(
            st.binary(min_size=0, max_size=512),
            st.tuples(
                st.integers(min_value=0, max_value=255),
                st.integers(min_value=1, max_value=256),
            ),
        ),
        min_size=1,
        max_size=5,
    ),
    add_skippable=st.booleans(),
)
def test_property_zstd_multiframe_roundtrip_pure_and_dispatch(
    chunks: list[bytes | tuple[int, int]],
    add_skippable: bool,
) -> None:
    """Multi-frame Raw/RLE/skippable Zstd streams round-trip identically via pure & dispatch."""
    frames: list[bytes] = []
    expected = bytearray()
    for idx, item in enumerate(chunks):
        if add_skippable and idx % 2 == 0:
            frames.append(_encode_zstd_skippable(f"skip-{idx}".encode(), magic_idx=idx))
        if isinstance(item, bytes):
            frames.append(_encode_zstd_raw_frame(item, with_checksum=True))
            expected.extend(item)
        else:
            bval, cnt = item
            frames.append(_encode_zstd_rle_frame(bval, cnt, with_checksum=True))
            expected.extend(bytes([bval]) * cnt)
    stream = b"".join(frames)
    assert decompress_zstd_pure(stream, max_ratio=4096) == bytes(expected)
    assert decompress_zstd(stream, max_ratio=4096) == bytes(expected)


def test_fuzz_zstd_decoder_and_conda_autopsy_parity() -> None:
    """Deterministic SplitMix64 fuzzing of malformed Zstd frames and solver/pip build logs."""
    rng = _SplitMix64(0xC0DDA0205A5D7777)

    # 1. Malformed/mutated Zstd streams never raise unexpected exceptions; prove_payload parity
    for i in range(40):
        base = bytearray(_GOLDEN_ZSTD_1 if i % 2 == 0 else _encode_zstd_raw_frame(b"seed" * 8))
        if i % 3 == 0:
            cut = int(rng.next_u64() % max(len(base), 1))
            blob = bytes(base[:cut])
        else:
            pos = int(rng.next_u64() % len(base))
            base[pos] ^= 1 + int(rng.next_u64() % 255)
            blob = bytes(base)
        with contextlib.suppress(ZstdFormatError, ZstdDecompressionBombError):
            _ = decompress_zstd_pure(blob, max_output_bytes=262_144, max_ratio=32)
        r_rust = prove_payload(blob, use_rust=True)
        r_py = prove_payload(blob, use_rust=False)
        assert r_rust == r_py
        assert r_rust["verdict"] in ("WHITE", "BLACK")

    # 2. Interleaved Conda/Pip/Libmamba/Box-Drawing build logs maintain 1:1 Rust == Python parity
    tokens = (
        "LibMambaUnsatisfiableError: Encountered problems while solving:\n",
        "\u251c\u2500 nothing provides requested libfoo 1.2.*\n",
        "\u2514\u2500 pkgA 2.0 is not installable because missing dep\n",
        "\u2502  \u2514\u2500 pkgB 3.1 conflicts with any installable versions\n",
        "pip._vendor.pyproject_hooks._impl.BackendUnavailable: Cannot import 'mesonpy'\n",
        "error: subprocess-exited-with-error\n",
        "CondaBuildUserError: variant expansion failed\n",
        "OverLinkingError: undeclared shared lib\n",
        "src/x.c:12:4: error: undeclared symbol\n",
        "plain informational line without error markers\n",
    )
    for _ in range(40):
        count = 1 + int(rng.next_u64() % 10)
        log = "".join(tokens[int(rng.next_u64() % len(tokens))] for _ in range(count))
        r_rust = autopsy_build(log, use_rust=True)
        r_py = autopsy_build(log, use_rust=False)
        assert r_rust == r_py
        assert r_rust["schema_version"] == "probatio-receipt/v2"
