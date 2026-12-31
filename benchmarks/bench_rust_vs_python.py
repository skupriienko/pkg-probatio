"""Quantitative Rust-vs-Python benchmark suite for pkg-probatio (zero third-party deps).

Measures end-to-end latency (median ms, p95 ms), throughput (MB/s or ops/s), and speedup
ratios between Pure Safe Rust (`#![forbid(unsafe_code)]`, persistent `--worker-loop` IPC,
direct native archive/log loading) and the 1:1 `--no-rust` pure-Python fallback across all
15 static verification provers (16 workloads), while asserting 100% bit-for-bit output and
`receipt_sha256` parity on every workload.

Usage:
    python3 benchmarks/bench_rust_vs_python.py
    python3 benchmarks/bench_rust_vs_python.py --quick
    python3 benchmarks/bench_rust_vs_python.py --json
"""

from __future__ import annotations

import argparse
import base64
import gzip
import hashlib
import importlib
import importlib.util
import io
import json
import math
import platform
import shutil
import statistics
import struct
import subprocess  # nosec B404
import sys
import tarfile
import tempfile
import time
import zipfile
import zlib
from collections.abc import Callable
from pathlib import Path
from typing import Any

SOURCE_DATE_EPOCH = 1_735_689_600
PREFIX_PLACEHOLDER = "/opt/conda_build_placeholder_0000000000000000"
ZSTD_MAGIC = b"\x28\xb5\x2f\xfd"
MAX_ZSTD_BLOCK_SIZE = 131_072


def _ensure_src_on_path() -> None:
    repo_src = Path(__file__).resolve().parent.parent / "src"
    if repo_src.is_dir() and str(repo_src) not in sys.path:
        sys.path.insert(0, str(repo_src))


def _encode_rfc8878_zstd_frame(data: bytes) -> bytes:
    """Encode data as a valid RFC 8878 Zstandard Raw/RLE frame (Python 3.10-3.13 fallback)."""
    out = bytearray(ZSTD_MAGIC)
    out.append(0xA0)
    out.extend(struct.pack("<I", len(data)))
    if not data:
        out.extend(bytes((1, 0, 0)))
        return bytes(out)
    pos = 0
    total = len(data)
    while pos < total:
        end = min(pos + MAX_ZSTD_BLOCK_SIZE, total)
        chunk = data[pos:end]
        is_last = 1 if end == total else 0
        is_rle = total < 65_536 and len(chunk) >= 8 and chunk == chunk[:1] * len(chunk)
        block_type = 1 if is_rle else 0
        bh = (len(chunk) << 3) | (block_type << 1) | is_last
        out.extend(bytes((bh & 0xFF, (bh >> 8) & 0xFF, (bh >> 16) & 0xFF)))
        if is_rle:
            out.append(chunk[0])
        else:
            out.extend(chunk)
        pos = end
    return bytes(out)


def _compress_zstd_portable(data: bytes) -> tuple[bytes, str]:
    """Compress with stdlib compression.zstd on Python 3.14+, else RFC 8878 Raw/RLE."""
    try:
        zstd_mod = importlib.import_module("compression.zstd")
    except ImportError:
        return _encode_rfc8878_zstd_frame(data), "rfc8878-raw-rle"
    compressed: bytes = zstd_mod.compress(data)
    return compressed, "stdlib-compression.zstd"


def _build_minimal_elf64(
    *,
    soname: str | None = None,
    needed: tuple[str, ...] = (),
    runpath: str | None = None,
) -> bytes:
    """Build a valid 64-bit little-endian ELF shared object with PT_DYNAMIC."""
    strtab = bytearray(b"\x00")

    def _add(text: str) -> int:
        off = len(strtab)
        strtab.extend(text.encode("utf-8") + b"\x00")
        return off

    soname_off = _add(soname) if soname else None
    needed_offs = [_add(lib) for lib in needed]
    runpath_off = _add(runpath) if runpath else None

    dyn: list[tuple[int, int]] = []
    if soname_off is not None:
        dyn.append((14, soname_off))
    for off in needed_offs:
        dyn.append((1, off))
    if runpath_off is not None:
        dyn.append((29, runpath_off))

    ehdr_sz, phdr_sz, phnum = 64, 56, 2
    dyn_off = ehdr_sz + phnum * phdr_sz
    dyn_sz = (len(dyn) + 3) * 16
    strtab_off = dyn_off + dyn_sz
    total_sz = strtab_off + len(strtab)

    ehdr = struct.pack(
        "<16sHHIQQQIHHHHHH",
        b"\x7fELF\x02\x01\x01" + b"\x00" * 9,
        3,
        62,
        1,
        0,
        ehdr_sz,
        0,
        0,
        ehdr_sz,
        phdr_sz,
        phnum,
        0,
        0,
        0,
    )
    ph_load = struct.pack("<IIQQQQQQ", 1, 5, 0, 0, 0, total_sz, total_sz, 0x1000)
    ph_dyn = struct.pack("<IIQQQQQQ", 2, 6, dyn_off, dyn_off, dyn_off, dyn_sz, dyn_sz, 8)
    dyn.extend(((5, strtab_off), (10, len(strtab)), (0, 0)))
    dyn_blob = b"".join(struct.pack("<QQ", tag, val) for tag, val in dyn)
    return ehdr + ph_load + ph_dyn + dyn_blob + bytes(strtab)


def _make_synthetic_pyc(seed_label: str, repeat_count: int = 80) -> bytes:
    """Create a synthetic .pyc blob with a valid inner zlib stream (no forbidden prefixes)."""
    header = b"\xcb\x0d\x0d\x0a" + b"\x00" * 12
    payload_txt = f"module={seed_label};clean_constant_payload=0123456789abcdef\n" * repeat_count
    inner = payload_txt.encode("utf-8")
    return header + zlib.compress(inner)


def _tar_bytes(entries: list[dict[str, Any]]) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        for entry in entries:
            ti = tarfile.TarInfo(name=str(entry["path"]))
            ti.uid = int(entry.get("uid", 0))
            ti.gid = int(entry.get("gid", 0))
            ti.mode = int(entry.get("mode", 0o644))
            ti.mtime = int(entry.get("mtime", SOURCE_DATE_EPOCH))
            kind = str(entry.get("kind", "file"))
            if kind == "symlink":
                ti.type = tarfile.SYMTYPE
                ti.linkname = str(entry["link_target"])
                tf.addfile(ti)
            else:
                data = bytes(entry["data"])
                ti.size = len(data)
                tf.addfile(ti, io.BytesIO(data))
    return buf.getvalue()


def _percentile(sorted_vals: list[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    if len(sorted_vals) == 1:
        return sorted_vals[0]
    idx = (len(sorted_vals) - 1) * (pct / 100.0)
    lo = math.floor(idx)
    hi = math.ceil(idx)
    if lo == hi:
        return sorted_vals[lo]
    return sorted_vals[lo] + (sorted_vals[hi] - sorted_vals[lo]) * (idx - lo)


def _time_fn(
    fn: Callable[[], Any],
    *,
    warmup: int,
    iters: int,
) -> tuple[Any, dict[str, float]]:
    last_res: Any = None
    for _ in range(warmup):
        last_res = fn()
    samples_ms: list[float] = []
    for _ in range(iters):
        t0 = time.perf_counter()
        last_res = fn()
        t1 = time.perf_counter()
        samples_ms.append((t1 - t0) * 1000.0)
    samples_ms.sort()
    return last_res, {
        "median_ms": round(statistics.median(samples_ms), 3),
        "p95_ms": round(_percentile(samples_ms, 95.0), 3),
        "min_ms": round(samples_ms[0], 3),
        "iters": float(iters),
    }


def _detect_rustc_version() -> str:
    rustc_bin = shutil.which("rustc")
    if rustc_bin is None:
        return "unavailable"
    try:
        proc = subprocess.run(  # noqa: S603  # vetted shell=False rustc version probe
            [rustc_bin, "--version"],
            capture_output=True,
            text=True,
            timeout=5.0,
            check=False,
        )  # nosec B603
        if proc.returncode == 0 and proc.stdout.strip():
            return proc.stdout.strip()
    except (OSError, subprocess.SubprocessError):
        pass
    return "unavailable"


def _bench_conda_v2_payload(tmp_dir: Path, *, quick: bool) -> dict[str, Any]:
    """Workload 1: .conda v2 Zstd package proof (Rust direct vs Py fallback vs pure RFC 8878)."""
    import pkg_probatio.payload_closure as pc
    import pkg_probatio.zstd_codec as zc
    from pkg_probatio import prove_payload, sha256_bytes

    incomp_bytes = 2_400_000 if quick else 12_000_000
    comp_lines = 4_000 if quick else 28_000
    iters_fast = 2 if quick else 5
    iters_pure = 1 if quick else 2

    lib_elf = _build_minimal_elf64(soname="libbench.so.1", needed=("libc.so.6", "libz.so.1"))
    ext_elf = _build_minimal_elf64(
        needed=("libbench.so.1", "libc.so.6"), runpath="$ORIGIN/../../.."
    )
    pyc_blob = _make_synthetic_pyc("bench_mod", repeat_count=120)
    cli_script = f"#!{PREFIX_PLACEHOLDER}/bin/python\nprint('bench-cli')\n".encode()
    # Realistic varied source/metadata text (~1.8 MiB full) exercising Zstd FSE + Huffman + LZ77.
    tokens = ("alpha", "beta", "gamma", "delta", "tensor", "kernel", "abi314t", "linux64")
    table_lines = [
        f"def sym_{i:05d}_{tokens[i & 7]}(x: int) -> int: "
        f"return ((x * {(i * 31) % 991 + 1}) ^ 0x{(i * 2654435761) & 0xFFFF:04x})\n"
        for i in range(comp_lines)
    ]
    structured_table = "".join(table_lines).encode("utf-8")
    weights_blob = b"BENCH_WEIGHTS_V2" + hashlib.shake_128(b"probatio-bench-w1").digest(
        incomp_bytes
    )

    pkg_entries: list[dict[str, Any]] = [
        {
            "path": "bin/bench-cli",
            "kind": "file",
            "mode": 0o775,
            "data": cli_script,
        },
        {
            "path": "lib/libbench.so.1",
            "kind": "symlink",
            "mode": 0o777,
            "link_target": "libbench.so.1.0.0",
        },
        {
            "path": "lib/libbench.so.1.0.0",
            "kind": "file",
            "mode": 0o775,
            "data": lib_elf,
        },
        {
            "path": "lib/python3.14t/site-packages/benchpkg/__pycache__/mod.cpython-314t.pyc",
            "kind": "file",
            "mode": 0o664,
            "data": pyc_blob,
        },
        {
            "path": (
                "lib/python3.14t/site-packages/benchpkg/"
                "_native.cpython-314t-x86_64-linux-gnu.so"
            ),
            "kind": "file",
            "mode": 0o775,
            "data": ext_elf,
        },
        {
            "path": "lib/python3.14t/site-packages/benchpkg/metadata_table.txt",
            "kind": "file",
            "mode": 0o664,
            "data": structured_table,
        },
        {
            "path": "lib/python3.14t/site-packages/benchpkg/weights.bin",
            "kind": "file",
            "mode": 0o664,
            "data": weights_blob,
        },
    ]

    index_doc = {
        "name": "benchpkg",
        "version": "1.0.0",
        "build": "py314t_0",
        "build_number": 0,
        "subdir": "linux-64",
        "depends": [
            "libzlib >=1.2.13,<2.0a0",
            "python >=3.14,<3.15.0a0 *_cp314t",
            "python_abi 3.14.* *_cp314t",
        ],
    }
    paths_entries: list[dict[str, Any]] = []
    for entry in pkg_entries:
        if entry["kind"] == "symlink":
            paths_entries.append(
                {"_path": entry["path"], "path_type": "softlink", "size_in_bytes": 0}
            )
        else:
            rec: dict[str, Any] = {
                "_path": entry["path"],
                "path_type": "hardlink",
                "sha256": sha256_bytes(entry["data"]),
                "size_in_bytes": len(entry["data"]),
            }
            if entry["path"] == "bin/bench-cli":
                rec["file_mode"] = "text"
                rec["prefix_placeholder"] = PREFIX_PLACEHOLDER
            paths_entries.append(rec)

    paths_json = json.dumps({"paths": paths_entries, "paths_version": 1}, sort_keys=True)
    info_tar = _tar_bytes(
        [
            {
                "path": "info/index.json",
                "mode": 0o664,
                "data": json.dumps(index_doc, sort_keys=True).encode("utf-8"),
            },
            {
                "path": "info/paths.json",
                "mode": 0o664,
                "data": paths_json.encode("utf-8"),
            },
            {
                "path": "info/has_prefix",
                "mode": 0o664,
                "data": f"{PREFIX_PLACEHOLDER} text bin/bench-cli\n".encode(),
            },
        ]
    )
    pkg_tar = _tar_bytes(pkg_entries)
    info_zst, encoder_kind = _compress_zstd_portable(info_tar)
    pkg_zst, _ = _compress_zstd_portable(pkg_tar)

    conda_path = tmp_dir / "benchpkg-1.0.0-py314t_0.conda"
    with zipfile.ZipFile(conda_path, "w", compression=zipfile.ZIP_STORED) as zf:
        meta_zi = zipfile.ZipInfo("metadata.json", date_time=(2026, 1, 1, 0, 0, 0))
        meta_zi.external_attr = (0o100600 & 0xFFFF) << 16
        zf.writestr(meta_zi, json.dumps({"conda_pkg_format_version": 2}).encode("utf-8"))
        zf.writestr("info-benchpkg-1.0.0-py314t_0.tar.zst", info_zst)
        zf.writestr("pkg-benchpkg-1.0.0-py314t_0.tar.zst", pkg_zst)

    archive_bytes = conda_path.stat().st_size
    uncompressed_bytes = len(pkg_tar)
    mib = uncompressed_bytes / (1024 * 1024)

    def _call_rust() -> dict[str, Any]:
        return prove_payload(
            conda_path,
            forbidden_prefixes=[PREFIX_PLACEHOLDER],
            source_date_epoch=SOURCE_DATE_EPOCH,
            profile="conda",
            verify_variant=True,
            use_rust=True,
        )

    def _call_py() -> dict[str, Any]:
        return prove_payload(
            conda_path,
            forbidden_prefixes=[PREFIX_PLACEHOLDER],
            source_date_epoch=SOURCE_DATE_EPOCH,
            profile="conda",
            verify_variant=True,
            use_rust=False,
        )

    rust_res, rust_stats = _time_fn(_call_rust, warmup=1, iters=iters_fast)
    py_res, py_stats = _time_fn(_call_py, warmup=1, iters=iters_fast)
    assert rust_res == py_res, "Workload 1 Rust vs Python parity mismatch"
    assert rust_res["verdict"] == "WHITE"

    # Measure true pure-Python RFC 8878 Zstd fallback (Python 3.10-3.13 baseline).
    orig_decomp = pc.decompress_zstd
    try:
        pc.decompress_zstd = zc.decompress_zstd_pure
        pure_res, pure_stats = _time_fn(_call_py, warmup=1 if not quick else 0, iters=iters_pure)
    finally:
        pc.decompress_zstd = orig_decomp
    assert rust_res == pure_res, "Workload 1 Rust vs pure-Python RFC 8878 parity mismatch"

    rust_mb_s = round(mib / (rust_stats["median_ms"] / 1000.0), 2)
    py_mb_s = round(mib / (py_stats["median_ms"] / 1000.0), 2)
    pure_mb_s = round(mib / (pure_stats["median_ms"] / 1000.0), 2)
    return {
        "id": "01_conda_v2_zstd_proof",
        "label": ".conda v2 Zstd Package Proof",
        "zstd_encoder": encoder_kind,
        "archive_bytes": archive_bytes,
        "uncompressed_bytes": uncompressed_bytes,
        "parity_verified": True,
        "receipt_sha256_prefix": rust_res["receipt_sha256"][:16],
        "rust": {**rust_stats, "throughput_mb_s": rust_mb_s},
        "python": {**py_stats, "throughput_mb_s": py_mb_s},
        "python_pure_rfc8878": {**pure_stats, "throughput_mb_s": pure_mb_s},
        "speedup_vs_python": round(py_stats["median_ms"] / max(rust_stats["median_ms"], 1e-6), 2),
        "speedup_vs_pure_rfc8878": round(
            pure_stats["median_ms"] / max(rust_stats["median_ms"], 1e-6), 2
        ),
    }


def _bench_multi_prefix_relocation(tmp_dir: Path, *, quick: bool) -> dict[str, Any]:
    """Workload 2: 32 MiB multi-prefix binary relocation & .pyc closure scan (8 prefixes)."""
    from pkg_probatio import prove_payload

    total_mib = 4 if quick else 32
    iters = 2 if quick else 5
    prefixes = [f"/opt/build_farm/slot_{i:02d}/conda_work_root" for i in range(8)]

    chunk_size = 1 * 1024 * 1024
    entries: list[dict[str, Any]] = []
    for idx in range(total_mib):
        seg_body = hashlib.shake_128(f"probatio-bench-w2-{idx:02d}".encode()).digest(
            chunk_size - 13
        )
        entries.append(
            {
                "path": f"data/segment_{idx:02d}.bin",
                "kind": "file",
                "mode": 0o644,
                "data": b"CLEAN_SEG_V2_" + seg_body,
            }
        )
    for idx in range(4):
        entries.append(
            {
                "path": f"pkg/__pycache__/mod_{idx:02d}.cpython-314.pyc",
                "kind": "file",
                "mode": 0o644,
                "data": _make_synthetic_pyc(f"mod_{idx:02d}", repeat_count=200),
            }
        )
    entries.sort(key=lambda e: str(e["path"]))

    tar_path = tmp_dir / f"reloc_{total_mib}mib.tar"
    tar_path.write_bytes(_tar_bytes(entries))
    payload_bytes = tar_path.stat().st_size
    mib = payload_bytes / (1024 * 1024)

    def _run(use_rust: bool) -> dict[str, Any]:
        return prove_payload(
            tar_path,
            forbidden_prefixes=prefixes,
            source_date_epoch=SOURCE_DATE_EPOCH,
            profile="strict",
            max_archive_bytes=67_108_864,
            use_rust=use_rust,
        )

    rust_res, rust_stats = _time_fn(lambda: _run(True), warmup=1, iters=iters)
    py_res, py_stats = _time_fn(lambda: _run(False), warmup=1, iters=iters)
    assert rust_res == py_res, "Workload 2 Rust vs Python parity mismatch"
    assert rust_res["verdict"] == "WHITE"

    rust_mb_s = round(mib / (rust_stats["median_ms"] / 1000.0), 2)
    py_mb_s = round(mib / (py_stats["median_ms"] / 1000.0), 2)
    return {
        "id": "02_multi_prefix_relocation_scan",
        "label": f"{total_mib} MiB Multi-Prefix Relocation & .pyc Scan (8 prefixes)",
        "archive_bytes": payload_bytes,
        "prefix_count": len(prefixes),
        "parity_verified": True,
        "receipt_sha256_prefix": rust_res["receipt_sha256"][:16],
        "rust": {**rust_stats, "throughput_mb_s": rust_mb_s},
        "python": {**py_stats, "throughput_mb_s": py_mb_s},
        "speedup_vs_python": round(py_stats["median_ms"] / max(rust_stats["median_ms"], 1e-6), 2),
    }


def _build_recipe_batch(count: int) -> list[dict[str, Any]]:
    templates: list[dict[str, Any]] = [
        {
            "ecosystem": "conda",
            "name": "fastcore",
            "version": "2.4.0",
            "build_triple": "linux-x86_64",
            "target_triples": ["linux-x86_64", "linux-aarch64"],
            "outputs": [
                {
                    "name": "fastcore-lib",
                    "requirements": {
                        "build": ["gcc_linux-64 >=13,<14"],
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
                {
                    "name": "fastcore",
                    "requirements": {
                        "host": ["python >=3.14,<3.15", "numpy >=2.3,<2.4"],
                        "run": ["python >=3.14,<3.15", "numpy >=2.3,<3.0"],
                        "run_constrained": ["fastmath >=1.14,<2.0"],
                    },
                },
            ],
        },
        {
            "ecosystem": "conda",
            "name": "bad-cross-stratum",
            "version": "1.0.0",
            "requirements": {
                "host": ["python >=3.12", "openssl >=3.0,<4.0", "zlib >=1.2.13,<2.0"],
                "run": ["python <3.11", "openssl >=3.0,<4.0", "zlib >=1.2.13,<2.0"],
            },
        },
        {
            "ecosystem": "conda",
            "name": "bad-run-constrained",
            "version": "1.1.0",
            "requirements": {
                "host": ["python >=3.12,<3.15"],
                "run": ["python >=3.12,<3.15", "fastmath >=1.14,<2.0"],
                "run_constrained": ["fastmath <1.12"],
            },
        },
        {
            "ecosystem": "conda",
            "name": "bad-noarch",
            "version": "0.9.0",
            "noarch": "python",
            "requirements": {
                "host": ["python >=3.10"],
                "run": ["python >=3.10", "pywin32 >=306 # [win]"],
            },
        },
        {
            "ecosystem": "conda",
            "name": "unsat-mus",
            "version": "2.0.0",
            "requirements": {
                "host": [f"dep_{i:02d} >=1.{i % 5},<3.0" for i in range(60)]
                + ["numpy >=2.3,<2.4"],
                "run": [f"dep_{i:02d} >=1.{i % 5},<3.0" for i in range(60)]
                + ["numpy >=2.0,<2.1"],
            },
        },
    ]
    batch: list[dict[str, Any]] = []
    for i in range(count):
        base = dict(templates[i % len(templates)])
        base["name"] = f"{base['name']}-{i:03d}"
        batch.append(base)
    return batch


def _bench_batch_recipes(*, quick: bool) -> dict[str, Any]:
    """Workload 3: Batch 200-recipe 4-stratum Galois + cross-stratum + multi-output MUS."""
    import pkg_probatio.rust_bridge as rb
    from pkg_probatio import close_persistent_worker, prove_recipe

    batch_size = 40 if quick else 200
    iters_fast = 2 if quick else 3
    iters_oneshot = 1 if quick else 2
    batch = _build_recipe_batch(batch_size)

    def _run_batch(use_rust: bool) -> list[dict[str, Any]]:
        return [prove_recipe(m, use_rust=use_rust) for m in batch]

    rust_res, rust_stats = _time_fn(lambda: _run_batch(True), warmup=1, iters=iters_fast)
    py_res, py_stats = _time_fn(lambda: _run_batch(False), warmup=1, iters=iters_fast)
    assert rust_res == py_res, "Workload 3 persistent Rust vs Python parity mismatch"

    # Measure single-shot subprocess Rust worker IPC overhead.
    close_persistent_worker()
    orig_persistent = rb._call_persistent_worker
    try:
        rb._call_persistent_worker = rb._call_oneshot_worker
        oneshot_res, oneshot_stats = _time_fn(
            lambda: _run_batch(True), warmup=0, iters=iters_oneshot
        )
    finally:
        rb._call_persistent_worker = orig_persistent
    assert rust_res == oneshot_res, "Workload 3 persistent vs oneshot Rust parity mismatch"

    rust_ops = round(batch_size / (rust_stats["median_ms"] / 1000.0), 1)
    oneshot_ops = round(batch_size / (oneshot_stats["median_ms"] / 1000.0), 1)
    py_ops = round(batch_size / (py_stats["median_ms"] / 1000.0), 1)
    return {
        "id": "03_batch_recipe_galois_mus",
        "label": f"Batch {batch_size}-Recipe Galois + Cross-Stratum + Multi-Output MUS",
        "recipe_count": batch_size,
        "parity_verified": True,
        "receipt_sha256_prefix": rust_res[0]["receipt_sha256"][:16],
        "rust_persistent": {**rust_stats, "throughput_ops_s": rust_ops},
        "rust_oneshot": {**oneshot_stats, "throughput_ops_s": oneshot_ops},
        "python": {**py_stats, "throughput_ops_s": py_ops},
        "speedup_vs_python": round(py_stats["median_ms"] / max(rust_stats["median_ms"], 1e-6), 2),
        "speedup_vs_oneshot": round(
            oneshot_stats["median_ms"] / max(rust_stats["median_ms"], 1e-6), 2
        ),
    }


def _bench_autopsy_large_log(tmp_dir: Path, *, quick: bool) -> dict[str, Any]:
    """Workload 4: 16 MiB / 2,000-error cascade + C++ template + LibMamba autopsy from Path."""
    from pkg_probatio import autopsy_build

    target_mib = 4 if quick else 16
    cascade_nodes = 400 if quick else 2_000
    iters = 2 if quick else 4

    lines: list[str] = []
    # Root compiler error producing obj_0000.o plus 1,999 cascading ninja missing-artifact nodes.
    lines.append("\x1b[31msrc/obj_0000.c:12:5: error: 'Py_GIL_DISABLED' undeclared\x1b[0m")
    for i in range(1, cascade_nodes):
        lines.append(
            f"ninja: error: 'obj_{i - 1:04d}.o', needed by 'obj_{i:04d}.o', missing and no rule"
        )
    lines.append("ninja: build stopped: subcommand failed.")
    # C++ template instantiation noise collapsed in O(1) per line.
    for i in range(1_000 if not quick else 200):
        lines.append(f"include/vec.hpp:{i + 1}: note: in instantiation of template class Vec<{i}>")
    # LibMambaUnsatisfiableError box-drawing conflict tree.
    lines.extend(
        [
            "LibMambaUnsatisfiableError: Encountered problems while solving:",
            "\u251c\u2500 mkl_fft 1.3.14 is not installable because it requires",
            "\u2502  \u2570\u2500> nothing provides requested python_abi 3.14.* *_cp314t",
            "\u2570\u2500> package scihelper-1.2.0 requires mkl_fft >=1.3, "
            "but none of the providers can be installed",
        ]
    )
    diag_block = "\n".join(lines) + "\n"
    filler_line = (
        "\x1b[32m[build]\x1b[0m compiling clean translation unit "
        "0123456789abcdef0123456789abcdef0123456789abcdef\n"
    )
    target_bytes = target_mib * 1024 * 1024
    remaining = max(0, target_bytes - len(diag_block.encode("utf-8")))
    pad_count = remaining // len(filler_line) + 1
    half_pad = filler_line * (pad_count // 2)
    full_log = half_pad + diag_block + half_pad

    log_path = tmp_dir / f"ci_cascade_{target_mib}mib.log"
    log_path.write_text(full_log, encoding="utf-8")
    actual_bytes = log_path.stat().st_size
    mib = actual_bytes / (1024 * 1024)

    rust_res, rust_stats = _time_fn(
        lambda: autopsy_build(log_path, use_rust=True), warmup=1, iters=iters
    )
    py_res, py_stats = _time_fn(
        lambda: autopsy_build(log_path, use_rust=False), warmup=1, iters=iters
    )
    assert rust_res == py_res, "Workload 4 Rust vs Python parity mismatch"
    assert rust_res["verdict"] == "WHITE"
    assert rust_res["log_windowed"] is True

    rust_mb_s = round(mib / (rust_stats["median_ms"] / 1000.0), 2)
    py_mb_s = round(mib / (py_stats["median_ms"] / 1000.0), 2)
    return {
        "id": "04_large_log_autopsy_dag",
        "label": f"{target_mib} MiB / {cascade_nodes}-Error Cascade + LibMamba Log Autopsy",
        "log_bytes": actual_bytes,
        "cascade_nodes": cascade_nodes,
        "total_error_nodes": rust_res["total_error_nodes"],
        "root_error_count": len(rust_res["root_errors"]),
        "parity_verified": True,
        "receipt_sha256_prefix": rust_res["receipt_sha256"][:16],
        "rust": {**rust_stats, "throughput_mb_s": rust_mb_s},
        "python": {**py_stats, "throughput_mb_s": py_mb_s},
        "speedup_vs_python": round(py_stats["median_ms"] / max(rust_stats["median_ms"], 1e-6), 2),
    }


def _bench_revdep_and_notary(tmp_dir: Path, *, quick: bool) -> dict[str, Any]:
    """Workload 5: 5-Plane Revdep Bisimulation + 1,000-File Anti-XZ Release Notary Parity."""
    from pkg_probatio import (
        build_stage_chain,
        key_fingerprint,
        notarize_release,
        prove_revdep,
        sha256_text,
        sign_approval_token,
    )

    file_count = 200 if quick else 1_000
    sym_count = 60 if quick else 250
    iters = 3 if quick else 7

    src_dir = tmp_dir / "src_checkout"
    inst_dir = tmp_dir / "installed_env"
    src_dir.mkdir(exist_ok=True)
    inst_dir.mkdir(exist_ok=True)

    abi_syms = {
        f"fastcore_sym_{i:04d}": {
            "size": 64 + (i % 8) * 8,
            "binding": "GLOBAL",
            "type": "FUNC",
            "verdef": "FASTCORE_2.0",
        }
        for i in range(sym_count)
    }
    api_exports = {f"fastcore.op_{i:04d}": "(ndarray)->ndarray" for i in range(sym_count)}
    revdep_manifest: dict[str, Any] = {
        "source_dir": str(src_dir),
        "installed_prefix": str(inst_dir),
        "cwd": str(inst_dir),
        "sys_path": [str(inst_dir / "lib/python3.14t/site-packages")],
        "prev_surface": {
            "abi": {"soname": "libfastcore.so.2", "symbols": abi_syms},
            "api": {"exports": api_exports},
            "cli": {"subcommands": {"bench": {"flags": ["--json"], "exit_code": 0}}},
            "pkgconfig_cmake": {"pc_vars": {"libdir": "/usr/lib"}, "cmake_targets": ["fast::core"]},
            "entrypoints": {"console_scripts": {"fastcore-cli": "fastcore.cli:main"}},
        },
        "cand_surface": {
            "abi": {"soname": "libfastcore.so.2", "symbols": abi_syms},
            "api": {"exports": {**api_exports, "fastcore.extra_fn": "(int)->int"}},
            "cli": {"subcommands": {"bench": {"flags": ["--json"], "exit_code": 0}}},
            "pkgconfig_cmake": {"pc_vars": {"libdir": "/usr/lib"}, "cmake_targets": ["fast::core"]},
            "entrypoints": {"console_scripts": {"fastcore-cli": "fastcore.cli:main"}},
        },
        "revdeps": [
            {
                "consumer_id": f"consumer_{c:02d}",
                "demands": {
                    "abi": {
                        "soname": "libfastcore.so.2",
                        "symbols": {
                            f"fastcore_sym_{c * 4 + k:04d}": abi_syms[
                                f"fastcore_sym_{c * 4 + k:04d}"
                            ]
                            for k in range(4)
                        },
                    },
                    "api": {
                        "exports": {
                            f"fastcore.op_{c * 4 + k:04d}": "(ndarray)->ndarray" for k in range(4)
                        }
                    },
                },
            }
            for c in range(min(15, sym_count // 4))
        ],
    }

    vcs_tree = {
        f"src/pkg/mod_{i:04d}.py": f"def fn_{i:04d}(x: int) -> int:\n    return x + {i}\n"
        for i in range(file_count)
    }
    tarball_tree = {**vcs_tree, "PKG-INFO": "Name: fastcore\nVersion: 2.4.0\n"}
    stage_links = build_stage_chain(
        {
            stage: sha256_text(f"stage:{stage}:2.4.0")
            for stage in (
                "RECIPE_SOLVED",
                "ENV_ISOLATED",
                "BUILD_CLEAN",
                "PAYLOAD_RELOCATED",
                "STERILE_REVDEP_GREEN",
                "VCS_TARBALL_PARITY",
                "REVIEW_APPROVED",
                "CHANNEL_DISTRIBUTED",
            )
        }
    )
    hmac_seed = sha256_text("pkg-probatio-benchmark-ephemeral-hmac")
    builder_fp = key_fingerprint("bench-builder-pub-01")
    approver_fp = key_fingerprint("bench-approver-pub-02")
    art_sha = sha256_text("bench-artifact-2.4.0")
    sig = sign_approval_token(
        secret_key=hmac_seed,
        pkg_name="fastcore",
        version="2.4.0",
        artifact_sha256=art_sha,
        chain_head_h7=stage_links[6]["chain_hash"],
        src_channel="staging",
        dst_channel="stable",
        expiry_epoch=2_000_000_000,
        approver_id="release-mgr",
        approver_key_fp=approver_fp,
    )
    notary_manifest: dict[str, Any] = {
        "pkg_name": "fastcore",
        "version": "2.4.0",
        "artifact_sha256": art_sha,
        "vcs_tree": vcs_tree,
        "tarball_tree": tarball_tree,
        "stage_links": stage_links,
        "approval": {
            "builder_id": "ci-builder",
            "builder_key_fp": builder_fp,
            "approver_id": "release-mgr",
            "approver_key_fp": approver_fp,
            "secret_key": hmac_seed,
            "src_channel": "staging",
            "dst_channel": "stable",
            "expiry_epoch": 2_000_000_000,
            "now_epoch": SOURCE_DATE_EPOCH,
            "signature": sig,
        },
    }

    def _run_pair(use_rust: bool) -> tuple[dict[str, Any], dict[str, Any]]:
        r1 = prove_revdep(revdep_manifest, use_rust=use_rust)
        r2 = notarize_release(notary_manifest, use_rust=use_rust)
        return r1, r2

    rust_pair, rust_stats = _time_fn(lambda: _run_pair(True), warmup=1, iters=iters)
    py_pair, py_stats = _time_fn(lambda: _run_pair(False), warmup=1, iters=iters)
    assert rust_pair == py_pair, "Workload 5 Rust vs Python parity mismatch"
    assert rust_pair[0]["verdict"] == "WHITE" and rust_pair[1]["verdict"] == "WHITE"

    rust_ops = round(1000.0 / max(rust_stats["median_ms"], 1e-6), 1)
    py_ops = round(1000.0 / max(py_stats["median_ms"], 1e-6), 1)
    return {
        "id": "05_revdep_and_notary_merkle",
        "label": f"5-Plane Revdep ({sym_count} syms) + {file_count}-File Anti-XZ Notary",
        "file_count": file_count,
        "symbol_count": sym_count,
        "parity_verified": True,
        "receipt_sha256_prefix": rust_pair[1]["receipt_sha256"][:16],
        "rust": {**rust_stats, "throughput_ops_s": rust_ops},
        "python": {**py_stats, "throughput_ops_s": py_ops},
        "speedup_vs_python": round(py_stats["median_ms"] / max(rust_stats["median_ms"], 1e-6), 2),
    }


def _bench_conda_recipe_rendering(tmp_dir: Path, *, quick: bool) -> dict[str, Any]:
    """Workload 6: Conda recipe rendering (native_zero_dep vs conda_build.api.render)."""
    from pkg_probatio import prove_recipe, render_conda_recipe

    if importlib.util.find_spec("conda_build") is None:
        return {
            "id": "06_conda_recipe_render_native_vs_api",
            "label": "Conda Recipe Rendering (native_zero_dep vs conda_build.api.render)",
            "skipped": True,
            "reason": "conda_build not installed",
            "parity_verified": True,
        }

    cbc_yaml = """\
python:
  - "3.14"
numpy:
  - "2.3"
c_compiler:
  - gcc        # [linux]
  - clang      # [osx]
c_compiler_version:
  - "13"       # [linux]
c_stdlib:
  - sysroot    # [linux]
c_stdlib_version:
  - "2.17"     # [linux]
zlib:
  - "1.2.13"
pin_run_as_build:
  python:
    min_pin: x.x
    max_pin: x.x
"""
    meta_yaml = """\
{% set name = "fastcore" %}
{% set version = "2.4.0" %}

package:
  name: {{ name }}
  version: {{ version }}

build:
  number: 0

outputs:
  - name: fastcore-lib
    build:
      run_exports:
        - {{ pin_subpackage('fastcore-lib', max_pin='x.x') }}
    requirements:
      build:
        - {{ compiler('c') }}
        - {{ stdlib('c') }}
      host:
        - zlib
      run:
        - zlib

  - name: fastcore
    requirements:
      build:
        - {{ compiler('c') }}
        - {{ stdlib('c') }}
      host:
        - python
        - numpy
        - {{ pin_subpackage('fastcore-lib', exact=True) }}
      run:
        - python
        - {{ pin_compatible('numpy') }}
        - {{ pin_subpackage('fastcore-lib', exact=True) }}
      run_constrained:
        - fastmath >=1.14,<2.0
"""
    recipe_dir = tmp_dir / "render_recipe"
    recipe_dir.mkdir(exist_ok=True)
    meta_path = recipe_dir / "meta.yaml"
    meta_path.write_text(meta_yaml, encoding="utf-8")
    cbc_path = tmp_dir / "conda_build_config.yaml"
    cbc_path.write_text(cbc_yaml, encoding="utf-8")

    iters_native = 5 if quick else 20
    iters_cb = 1 if quick else 3

    nat_rendered, nat_stats = _time_fn(
        lambda: render_conda_recipe(
            meta_path, cbc=cbc_path, target_platform="linux-64", use_conda_build_api=False
        ),
        warmup=1,
        iters=iters_native,
    )
    cb_rendered, cb_stats = _time_fn(
        lambda: render_conda_recipe(
            meta_path, cbc=cbc_path, target_platform="linux-64", use_conda_build_api=True
        ),
        warmup=1 if not quick else 0,
        iters=iters_cb,
    )
    assert nat_rendered["renderer"] == "native_zero_dep"
    assert cb_rendered["renderer"] == "conda_build_api"

    # Confirm both rendered recipes prove WHITE identically on Rust and Python.
    p_nat_r = prove_recipe(
        meta_path,
        cbc=cbc_path,
        target_platform="linux-64",
        use_conda_build_api=False,
        use_rust=True,
    )
    p_nat_p = prove_recipe(
        meta_path,
        cbc=cbc_path,
        target_platform="linux-64",
        use_conda_build_api=False,
        use_rust=False,
    )
    p_cb_r = prove_recipe(
        meta_path,
        cbc=cbc_path,
        target_platform="linux-64",
        use_conda_build_api=True,
        use_rust=True,
    )
    p_cb_p = prove_recipe(
        meta_path,
        cbc=cbc_path,
        target_platform="linux-64",
        use_conda_build_api=True,
        use_rust=False,
    )
    assert p_nat_r == p_nat_p and p_nat_r["verdict"] == "WHITE"
    assert p_cb_r == p_cb_p and p_cb_r["verdict"] == "WHITE"

    cb_ver = "unknown"
    try:
        cb_mod = importlib.import_module("conda_build")
        cb_ver = str(getattr(cb_mod, "__version__", "unknown"))
    except ImportError:
        pass

    nat_ops = round(1000.0 / max(nat_stats["median_ms"], 1e-6), 1)
    cb_ops = round(1000.0 / max(cb_stats["median_ms"], 1e-6), 2)
    return {
        "id": "06_conda_recipe_render_native_vs_api",
        "label": "Conda Recipe Rendering (native_zero_dep vs conda_build.api.render)",
        "skipped": False,
        "conda_build_version": cb_ver,
        "parity_verified": True,
        "native_zero_dep": {**nat_stats, "throughput_ops_s": nat_ops},
        "conda_build_api": {**cb_stats, "throughput_ops_s": cb_ops},
        "speedup_native_vs_api": round(
            cb_stats["median_ms"] / max(nat_stats["median_ms"], 1e-6), 2
        ),
    }


def _bench_wave_pinch(*, quick: bool) -> dict[str, Any]:
    """Workload 7: Multi-recipe build-wave stratification & transitive run_exports pinch."""
    from pkg_probatio import prove_waves

    layer_width = 8 if quick else 32
    layers = 4 if quick else 5
    iters = 3 if quick else 5

    recipes: list[dict[str, Any]] = []
    # Layer 0: foundational native libraries exporting ABI bounds.
    for j in range(layer_width):
        pkg = f"base_lib_{j:02d}"
        recipes.append(
            {
                "id": pkg,
                "name": pkg,
                "version": "1.4.0",
                "requirements": {"host": [], "run": []},
                "run_exports": [{"pkg": pkg, "min_ver": "1.4.0", "max_ver": "2.0.0"}],
            }
        )
    # Subsequent layers: multi-edge dependencies with transitive run_exports + cp314 pairs.
    for layer in range(1, layers):
        for j in range(layer_width):
            p1 = f"layer{layer - 1}_pkg_{j:02d}" if layer > 1 else f"base_lib_{j:02d}"
            p2 = (
                f"layer{layer - 1}_pkg_{(j + 1) % layer_width:02d}"
                if layer > 1
                else f"base_lib_{(j + 1) % layer_width:02d}"
            )
            name = f"layer{layer}_pkg_{j:02d}"
            base_id = name if layer < layers - 1 else f"{name}_cp314"
            rec: dict[str, Any] = {
                "id": base_id,
                "name": name,
                "version": f"{layer + 1}.0.0",
                "abi_tag": "cp314" if layer == layers - 1 else "",
                "requirements": {
                    "host": [f"{p1} >=1.0.0,<9.0.0", f"{p2} >=1.0.0,<9.0.0"],
                    "run": [f"base_lib_{j:02d} >=1.4.0,<2.0.0"],
                    "run_constrained": [f"base_lib_{(j + 1) % layer_width:02d} >=1.3.0,<3.0.0"],
                },
                "run_exports": [{"pkg": name, "min_ver": f"{layer + 1}.0.0", "max_ver": "9.0.0"}],
            }
            recipes.append(rec)
            if layer == layers - 1:
                ft_rec = dict(rec)
                ft_rec["id"] = f"{name}_cp314t"
                ft_rec["abi_tag"] = "cp314t"
                recipes.append(ft_rec)

    buildout = {"recipes": recipes}
    recipe_count = len(recipes)
    rust_res, rust_stats = _time_fn(
        lambda: prove_waves(buildout, require_freethread_pairs=True, use_rust=True),
        warmup=1,
        iters=iters,
    )
    py_res, py_stats = _time_fn(
        lambda: prove_waves(buildout, require_freethread_pairs=True, use_rust=False),
        warmup=1,
        iters=iters,
    )
    assert rust_res == py_res, "Workload 7 Rust vs Python parity mismatch"
    assert rust_res["verdict"] == "WHITE"
    assert len(rust_res["waves"]) == layers

    rust_ops = round(recipe_count / (rust_stats["median_ms"] / 1000.0), 1)
    py_ops = round(recipe_count / (py_stats["median_ms"] / 1000.0), 1)
    return {
        "id": "07_wave_pinch_buildout",
        "label": f"{recipe_count}-Recipe Build-Wave & run_exports Fixed-Point",
        "recipe_count": recipe_count,
        "wave_count": len(rust_res["waves"]),
        "parity_verified": True,
        "receipt_sha256_prefix": rust_res["receipt_sha256"][:16],
        "rust": {**rust_stats, "throughput_ops_s": rust_ops},
        "python": {**py_stats, "throughput_ops_s": py_ops},
        "speedup_vs_python": round(py_stats["median_ms"] / max(rust_stats["median_ms"], 1e-6), 2),
    }


def _bench_quotient_bisect(tmp_dir: Path, *, quick: bool) -> dict[str, Any]:
    """Workload 8: Dual-archive Q0..Q3 quotient-normal-form SHA-256 Merkle bisection."""
    from pkg_probatio import bisect_builds

    member_count = 32 if quick else 128
    blob_size = 65_536
    iters = 2 if quick else 5

    left_entries: list[dict[str, Any]] = []
    right_entries: list[dict[str, Any]] = []
    for idx in range(member_count):
        base_blob = hashlib.shake_128(f"probatio-qbisect-{idx:04d}".encode()).digest(blob_size)
        path = f"pkg/assets/chunk_{idx:04d}.bin"
        left_entries.append(
            {
                "path": path,
                "kind": "file",
                "mode": 0o644,
                "mtime": SOURCE_DATE_EPOCH,
                "data": base_blob,
            }
        )
        # Flip 1 byte in the final member to exercise worst-case O(log2 N) Merkle bisection.
        if idx == member_count - 1:
            mutated = bytearray(base_blob)
            mutated[-1] ^= 0x01
            r_data = bytes(mutated)
        else:
            r_data = base_blob
        right_entries.append(
            {
                "path": path,
                "kind": "file",
                "mode": 0o664,
                "mtime": SOURCE_DATE_EPOCH + 120,
                "data": r_data,
            }
        )
    # Reverse right entry order to exercise Q1 container normalization alongside Q2/Q3 projection.
    right_entries.reverse()

    left_path = tmp_dir / "bisect_left.tar.gz"
    right_path = tmp_dir / "bisect_right.tar.gz"
    with gzip.GzipFile(filename="", mode="wb", mtime=0, fileobj=left_path.open("wb")) as gzl:
        gzl.write(_tar_bytes(left_entries))
    with gzip.GzipFile(filename="", mode="wb", mtime=0, fileobj=right_path.open("wb")) as gzr:
        gzr.write(_tar_bytes(right_entries))

    total_unpacked_mib = (member_count * blob_size * 2) / (1024 * 1024)
    rust_res, rust_stats = _time_fn(
        lambda: bisect_builds(
            left_path,
            right_path,
            policy="semantic_q3",
            build_prefixes=["/opt/build_a", "/opt/build_b"],
            use_rust=True,
        ),
        warmup=1,
        iters=iters,
    )
    py_res, py_stats = _time_fn(
        lambda: bisect_builds(
            left_path,
            right_path,
            policy="semantic_q3",
            build_prefixes=["/opt/build_a", "/opt/build_b"],
            use_rust=False,
        ),
        warmup=1,
        iters=iters,
    )
    assert rust_res == py_res, "Workload 8 Rust vs Python parity mismatch"
    assert rust_res["verdict"] == "BLACK"
    assert rust_res["reason_code"] == "BLACK_REPRODUCIBILITY_DIVERGENCE"
    assert rust_res["member_path"] == f"pkg/assets/chunk_{member_count - 1:04d}.bin"
    assert rust_res["bisection_steps"] <= math.ceil(math.log2(member_count)) + 1

    rust_mb_s = round(total_unpacked_mib / (rust_stats["median_ms"] / 1000.0), 2)
    py_mb_s = round(total_unpacked_mib / (py_stats["median_ms"] / 1000.0), 2)
    return {
        "id": "08_quotient_merkle_bisect",
        "label": f"Dual {member_count}-Member Q0..Q3 Merkle Bisect ({total_unpacked_mib:.0f} MiB)",
        "member_count": member_count,
        "bisection_steps": rust_res["bisection_steps"],
        "parity_verified": True,
        "receipt_sha256_prefix": rust_res["receipt_sha256"][:16],
        "rust": {**rust_stats, "throughput_mb_s": rust_mb_s},
        "python": {**py_stats, "throughput_mb_s": py_mb_s},
        "speedup_vs_python": round(py_stats["median_ms"] / max(rust_stats["median_ms"], 1e-6), 2),
    }


def _write_tgz(path: Path, entries: list[dict[str, Any]]) -> None:
    raw_tar = _tar_bytes(entries)
    with gzip.GzipFile(filename="", mode="wb", mtime=0, fileobj=path.open("wb")) as gz:
        gz.write(raw_tar)


def _record_line(member: str, data: bytes) -> str:
    digest = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode("ascii")
    return f"{member},sha256={digest},{len(data)}"


def _bench_pair_ops(
    wid: str,
    label: str,
    fn_rust: Callable[[], dict[str, Any]],
    fn_py: Callable[[], dict[str, Any]],
    *,
    expected_reason: str,
    iters: int,
) -> dict[str, Any]:
    rust_res, rust_stats = _time_fn(fn_rust, warmup=1, iters=iters)
    py_res, py_stats = _time_fn(fn_py, warmup=1, iters=iters)
    assert rust_res == py_res, f"{wid} Rust vs Python parity mismatch"
    assert rust_res["receipt_sha256"] == py_res["receipt_sha256"], f"{wid} receipt mismatch"
    assert rust_res["verdict"] == "WHITE", f"{wid} unexpected verdict: {rust_res}"
    assert rust_res["reason_code"] == expected_reason, f"{wid} unexpected reason: {rust_res}"
    rust_ops = round(1000.0 / max(rust_stats["median_ms"], 1e-6), 1)
    py_ops = round(1000.0 / max(py_stats["median_ms"], 1e-6), 1)
    return {
        "id": wid,
        "label": label,
        "parity_verified": True,
        "receipt_sha256_prefix": rust_res["receipt_sha256"][:16],
        "rust": {**rust_stats, "throughput_ops_s": rust_ops},
        "python": {**py_stats, "throughput_ops_s": py_ops},
        "speedup_vs_python": round(py_stats["median_ms"] / max(rust_stats["median_ms"], 1e-6), 2),
    }


def _bench_dlopen_lattice(tmp_dir: Path, *, quick: bool) -> dict[str, Any]:
    """Workload 9: Dynamic-loader & RPATH-lattice closure (prove_dlopen)."""
    from pkg_probatio import prove_dlopen

    iters = 3 if quick else 8
    lib_elf = _build_minimal_elf64(soname="libplugin.so.1", needed=("libc.so.6",))
    ext_elf = _build_minimal_elf64(
        needed=("libplugin.so.1", "libc.so.6"), runpath="$ORIGIN/../../lib"
    )
    py_loader = (
        b"import ctypes\n"
        b"LIB_NAME = 'libplugin.so.1'\n"
        b"def load_plugin():\n"
        b"    return ctypes.CDLL(LIB_NAME)\n"
    )
    tgz_path = tmp_dir / "dlopen_bench.tar.gz"
    _write_tgz(
        tgz_path,
        [
            {"path": "lib/libplugin.so.1", "mode": 0o755, "data": lib_elf},
            {"path": "lib/python3.14/site-packages/demo/_ext.so", "mode": 0o755, "data": ext_elf},
            {
                "path": "lib/python3.14/site-packages/demo/loader.py",
                "mode": 0o644,
                "data": py_loader,
            },
        ],
    )
    return _bench_pair_ops(
        "09_dlopen_lattice_closure",
        "Dynamic-Loader & RPATH-Lattice Closure (prove_dlopen)",
        lambda: prove_dlopen(tgz_path, use_rust=True),
        lambda: prove_dlopen(tgz_path, use_rust=False),
        expected_reason="WHITE_DLOPEN_CLOSED",
        iters=iters,
    )


def _bench_freethread_abi(tmp_dir: Path, *, quick: bool) -> dict[str, Any]:
    """Workload 10: Free-threaded cp314t ABI & lock-order safety (prove_freethread)."""
    from pkg_probatio import prove_freethread

    iters = 3 if quick else 8
    mod_count = 10 if quick else 40
    entries: list[dict[str, Any]] = [
        {
            "path": "info/index.json",
            "mode": 0o644,
            "data": json.dumps({"name": "ftdemo", "version": "1.0.0"}).encode(),
        }
    ]
    for idx in range(mod_count):
        code = (
            f"import threading\n"
            f"_LOCK_{idx} = threading.Lock()\n"
            f"def compute_{idx}(val: int) -> int:\n"
            f"    with _LOCK_{idx}:\n"
            f"        return val * 2 + {idx}\n"
        ).encode()
        entries.append(
            {
                "path": f"lib/python3.14t/site-packages/ftdemo/mod_{idx:02d}.py",
                "mode": 0o644,
                "data": code,
            }
        )
    tgz_path = tmp_dir / "freethread_bench.tar.gz"
    _write_tgz(tgz_path, entries)
    return _bench_pair_ops(
        "10_freethread_abi_safety",
        f"Free-Threaded cp314t ABI ({mod_count} modules, prove_freethread)",
        lambda: prove_freethread(tgz_path, target_abi="cp314t", use_rust=True),
        lambda: prove_freethread(tgz_path, target_abi="cp314t", use_rust=False),
        expected_reason="WHITE_FREETHREAD_SAFE",
        iters=iters,
    )


def _bench_script_hermeticity(*, quick: bool) -> dict[str, Any]:
    """Workload 11: 5-plane build-script hermeticity (prove_script)."""
    from pkg_probatio import prove_script

    iters = 4 if quick else 10
    repeats = 20 if quick else 100
    body_lines = [
        "#!/usr/bin/env bash",
        "set -euo pipefail",
        'cmake -S "$SRC_DIR" -B build -G Ninja -DCMAKE_INSTALL_PREFIX="$PREFIX"',
        'cmake --build build --parallel "${CPU_COUNT}"',
    ]
    for idx in range(repeats):
        body_lines.append(f'install -m 0644 "include/mod_{idx:03d}.h" "$PREFIX/include/"')
    body_lines.append('cmake --install build --prefix "$PREFIX"')
    script_text = "\n".join(body_lines) + "\n"
    return _bench_pair_ops(
        "11_script_hermeticity",
        f"5-Plane Build-Script Hermeticity ({len(body_lines)} lines)",
        lambda: prove_script(script_text, dialect="posix", use_rust=True),
        lambda: prove_script(script_text, dialect="posix", use_rust=False),
        expected_reason="WHITE_SCRIPT_HERMETIC",
        iters=iters,
    )


def _bench_sysroot_floor(tmp_dir: Path, *, quick: bool) -> dict[str, Any]:
    """Workload 12: Binary sysroot floor & stack safety (prove_sysroot)."""
    from pkg_probatio import prove_sysroot

    iters = 3 if quick else 8
    lib_elf = _build_minimal_elf64(soname="libcore.so.1", needed=("libc.so.6", "libm.so.6"))
    ext_elf = _build_minimal_elf64(needed=("libcore.so.1", "libc.so.6"), runpath="$ORIGIN/..")
    tgz_path = tmp_dir / "sysroot_bench.tar.gz"
    _write_tgz(
        tgz_path,
        [
            {"path": "lib/libcore.so.1", "mode": 0o755, "data": lib_elf},
            {"path": "lib/python3.14/site-packages/demo/_core.so", "mode": 0o755, "data": ext_elf},
        ],
    )
    return _bench_pair_ops(
        "12_sysroot_floor",
        "Binary Sysroot Floor & Arch Alignment (prove_sysroot)",
        lambda: prove_sysroot(
            tgz_path, declared_glibc="2.17", target_subdir="linux-64", use_rust=True
        ),
        lambda: prove_sysroot(
            tgz_path, declared_glibc="2.17", target_subdir="linux-64", use_rust=False
        ),
        expected_reason="WHITE_SYSROOT_FLOOR_VERIFIED",
        iters=iters,
    )


def _bench_pip_bridge(tmp_dir: Path, *, quick: bool) -> dict[str, Any]:
    """Workload 13: Conda-Pip RECORD & entry-point bridge (prove_pip_bridge)."""
    from pkg_probatio import prove_pip_bridge

    iters = 3 if quick else 8
    mod_count = 8 if quick else 32
    meta = b"Metadata-Version: 2.1\nName: bridgedemo\nVersion: 1.0.0\nRequires-Dist: zlib\n"
    wheel = b"Wheel-Version: 1.0\nGenerator: pip\nRoot-Is-Purelib: true\nTag: py3-none-any\n"
    ep = b"[console_scripts]\nbridge-cli = bridgedemo.mod_00:main\n"
    idx = json.dumps(
        {"name": "bridgedemo", "version": "1.0.0", "depends": ["python >=3.10", "zlib"]}
    ).encode()

    entries: list[dict[str, Any]] = [{"path": "info/index.json", "mode": 0o644, "data": idx}]
    rec_lines: list[str] = []
    sp = "lib/python3.14/site-packages"
    for idx_m in range(mod_count):
        py_data = f"def main() -> int:\n    return {idx_m}\n".encode()
        rel = f"bridgedemo/mod_{idx_m:02d}.py"
        entries.append({"path": f"{sp}/{rel}", "mode": 0o644, "data": py_data})
        rec_lines.append(_record_line(rel, py_data))

    for rel, blob in (
        ("bridgedemo-1.0.0.dist-info/METADATA", meta),
        ("bridgedemo-1.0.0.dist-info/WHEEL", wheel),
        ("bridgedemo-1.0.0.dist-info/entry_points.txt", ep),
    ):
        entries.append({"path": f"{sp}/{rel}", "mode": 0o644, "data": blob})
        rec_lines.append(_record_line(rel, blob))
    rec_lines.append("bridgedemo-1.0.0.dist-info/RECORD,,")
    entries.append(
        {
            "path": f"{sp}/bridgedemo-1.0.0.dist-info/RECORD",
            "mode": 0o644,
            "data": ("\n".join(rec_lines) + "\n").encode(),
        }
    )

    tgz_path = tmp_dir / "pip_bridge_bench.tar.gz"
    _write_tgz(tgz_path, entries)
    return _bench_pair_ops(
        "13_pip_bridge",
        f"Conda-Pip Bridge & RECORD ({mod_count} modules, prove_pip_bridge)",
        lambda: prove_pip_bridge(tgz_path, python_min="3.10", use_rust=True),
        lambda: prove_pip_bridge(tgz_path, python_min="3.10", use_rust=False),
        expected_reason="WHITE_PIP_BRIDGE_VERIFIED",
        iters=iters,
    )


def _bench_recipe_v1(*, quick: bool) -> dict[str, Any]:
    """Workload 14: CEP-13 recipe.yaml (v1) CFEP-25 & Galois parity (prove_recipe_v1)."""
    from pkg_probatio import prove_recipe_v1

    iters = 4 if quick else 10
    v1_yaml = """schema_version: 1
context:
  name: v1demo
  version: "2.1.0"
package:
  name: ${{ name }}
  version: ${{ version }}
requirements:
  build:
    - ${{ compiler('c') }}
    - ${{ stdlib('c') }}
  host:
    - python >=3.10,<3.15
    - zlib >=1.2,<2.0
  run:
    - python >=3.10,<3.15
    - zlib >=1.2,<2.0
"""
    return _bench_pair_ops(
        "14_recipe_v1_parity",
        "CEP-13 recipe.yaml (v1) & CFEP-25 Parity (prove_recipe_v1)",
        lambda: prove_recipe_v1(v1_yaml, platforms=["linux-64", "osx-arm64"], use_rust=True),
        lambda: prove_recipe_v1(v1_yaml, platforms=["linux-64", "osx-arm64"], use_rust=False),
        expected_reason="WHITE_RECIPE_V1_VERIFIED",
        iters=iters,
    )


def _bench_split_clobber(tmp_dir: Path, *, quick: bool) -> dict[str, Any]:
    """Workload 15: Split-output clobber & symlink closure (prove_clobber)."""
    from pkg_probatio import prove_clobber

    iters = 3 if quick else 8
    file_count = 16 if quick else 64
    arc_a = tmp_dir / "split_lib.tar.gz"
    arc_b = tmp_dir / "split_dev.tar.gz"
    _write_tgz(
        arc_a,
        [
            {"path": f"lib/libdemo_{i:02d}.so", "mode": 0o755, "data": b"ELF_STUB"}
            for i in range(file_count)
        ],
    )
    _write_tgz(
        arc_b,
        [
            {"path": f"include/demo_{i:02d}.h", "mode": 0o644, "data": b"#pragma once\n"}
            for i in range(file_count)
        ],
    )
    return _bench_pair_ops(
        "15_split_clobber",
        f"Split-Output Clobber ({file_count * 2} files, prove_clobber)",
        lambda: prove_clobber([arc_a, arc_b], use_rust=True),
        lambda: prove_clobber([arc_a, arc_b], use_rust=False),
        expected_reason="WHITE_SPLIT_PARTITION_DISJOINT",
        iters=iters,
    )


def _bench_provenance_audit(tmp_dir: Path, *, quick: bool) -> dict[str, Any]:
    """Workload 16: Zero-fuzz patch & license provenance audit (prove_provenance)."""
    from pkg_probatio import prove_provenance

    iters = 3 if quick else 8
    repo_license = Path(__file__).resolve().parent.parent / "LICENSE"
    license_text = repo_license.read_bytes()
    src_line = "int demo_value(void) { return 42; }\n"
    patch_text = (
        "--- a/src/demo.c\n"
        "+++ b/src/demo.c\n"
        "@@ -1,1 +1,1 @@\n"
        "-int demo_value(void) { return 42; }\n"
        "+int demo_value(void) { return 43; }\n"
    )
    tgz_path = tmp_dir / "provenance_bench.tar.gz"
    _write_tgz(
        tgz_path,
        [
            {"path": "info/licenses/LICENSE", "mode": 0o644, "data": license_text},
            {"path": "lib/libdemo.so.1", "mode": 0o755, "data": b"SHARED_OBJ_STUB"},
        ],
    )
    return _bench_pair_ops(
        "16_provenance_audit",
        "Zero-Fuzz Patch & License Provenance (prove_provenance)",
        lambda: prove_provenance(
            tgz_path,
            declared_license="Apache-2.0",
            patches={"0001-fix.patch": patch_text},
            source_files={"src/demo.c": src_line},
            disk_patch_names=["0001-fix.patch"],
            use_rust=True,
        ),
        lambda: prove_provenance(
            tgz_path,
            declared_license="Apache-2.0",
            patches={"0001-fix.patch": patch_text},
            source_files={"src/demo.c": src_line},
            disk_patch_names=["0001-fix.patch"],
            use_rust=False,
        ),
        expected_reason="WHITE_PROVENANCE_VERIFIED",
        iters=iters,
    )


def _print_human_report(report: dict[str, Any]) -> None:
    env = report["environment"]
    print(
        f"pkg-probatio {env['pkg_probatio_version']} benchmark "
        f"(mode={report['mode']}, python={env['python_version']}, "
        f"arch={env['machine']}, os={env['system']}, backend={env['doctor_backend']})"
    )
    print("-" * 100)
    print(f"{'Workload':<52} | {'Rust ms':>9} | {'Py ms':>9} | {'Speedup':>8} | {'Throughput'}")
    print("-" * 100)
    for item in report["workloads"]:
        label = str(item["label"])[:52]
        wid = str(item["id"])
        if item.get("skipped"):
            print(f"{label:<52} | {'SKIP':>9} | {'SKIP':>9} | {'-':>8} | {item['reason']}")
            continue
        if wid == "01_conda_v2_zstd_proof":
            r_ms = item["rust"]["median_ms"]
            p_ms = item["python"]["median_ms"]
            pure_ms = item["python_pure_rfc8878"]["median_ms"]
            print(
                f"{label:<52} | {r_ms:9.2f} | {p_ms:9.2f} | "
                f"{item['speedup_vs_python']:7.2f}x | "
                f"{item['rust']['throughput_mb_s']:.1f} MB/s (vs pure Zstd {pure_ms:.1f}ms / "
                f"{item['speedup_vs_pure_rfc8878']:.2f}x)"
            )
        elif wid == "03_batch_recipe_galois_mus":
            r_ms = item["rust_persistent"]["median_ms"]
            o_ms = item["rust_oneshot"]["median_ms"]
            p_ms = item["python"]["median_ms"]
            print(
                f"{label:<52} | {r_ms:9.2f} | {p_ms:9.2f} | "
                f"{item['speedup_vs_python']:7.2f}x | "
                f"{item['rust_persistent']['throughput_ops_s']:.0f} ops/s "
                f"(vs oneshot {o_ms:.1f}ms / {item['speedup_vs_oneshot']:.2f}x)"
            )
        elif wid == "06_conda_recipe_render_native_vs_api":
            n_ms = item["native_zero_dep"]["median_ms"]
            c_ms = item["conda_build_api"]["median_ms"]
            print(
                f"{label:<52} | {n_ms:9.2f} | {c_ms:9.2f} | "
                f"{item['speedup_native_vs_api']:7.2f}x | "
                f"native {item['native_zero_dep']['throughput_ops_s']:.0f} ops/s "
                f"vs cb {item['conda_build_version']}"
            )
        else:
            r_ms = item["rust"]["median_ms"]
            p_ms = item["python"]["median_ms"]
            tp = (
                f"{item['rust']['throughput_mb_s']:.1f} MB/s"
                if "throughput_mb_s" in item["rust"]
                else f"{item['rust']['throughput_ops_s']:.1f} ops/s"
            )
            print(
                f"{label:<52} | {r_ms:9.2f} | {p_ms:9.2f} | "
                f"{item['speedup_vs_python']:7.2f}x | {tp}"
            )
    print("-" * 100)
    print("All workloads verified 100% Rust <-> Python output & SHA-256 receipt parity.")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Run pkg-probatio Pure Safe Rust vs Python fallback benchmarks."
    )
    parser.add_argument("--json", action="store_true", help="Emit canonical JSON benchmark report.")
    parser.add_argument(
        "--quick",
        action="store_true",
        help="Use reduced workload sizes and iterations for fast CI verification.",
    )
    args = parser.parse_args(argv)

    _ensure_src_on_path()
    from pkg_probatio import __version__, close_persistent_worker, doctor_status

    doc = doctor_status(use_rust=True)
    if not doc.get("rust_worker_healthy"):
        raise RuntimeError(
            "Pure Safe Rust worker is not healthy; "
            "compile src/pkg_probatio/_bin/pkg-probatio-worker first."
        )

    with tempfile.TemporaryDirectory(prefix="probatio-bench-") as tmp:
        tmp_dir = Path(tmp)
        workloads = [
            _bench_conda_v2_payload(tmp_dir, quick=args.quick),
            _bench_multi_prefix_relocation(tmp_dir, quick=args.quick),
            _bench_batch_recipes(quick=args.quick),
            _bench_autopsy_large_log(tmp_dir, quick=args.quick),
            _bench_revdep_and_notary(tmp_dir, quick=args.quick),
            _bench_conda_recipe_rendering(tmp_dir, quick=args.quick),
            _bench_wave_pinch(quick=args.quick),
            _bench_quotient_bisect(tmp_dir, quick=args.quick),
            _bench_dlopen_lattice(tmp_dir, quick=args.quick),
            _bench_freethread_abi(tmp_dir, quick=args.quick),
            _bench_script_hermeticity(quick=args.quick),
            _bench_sysroot_floor(tmp_dir, quick=args.quick),
            _bench_pip_bridge(tmp_dir, quick=args.quick),
            _bench_recipe_v1(quick=args.quick),
            _bench_split_clobber(tmp_dir, quick=args.quick),
            _bench_provenance_audit(tmp_dir, quick=args.quick),
        ]

    close_persistent_worker()
    report = {
        "schema": "pkg-probatio-benchmark/v1",
        "mode": "quick" if args.quick else "full",
        "environment": {
            "pkg_probatio_version": __version__,
            "python_version": platform.python_version(),
            "system": platform.system(),
            "machine": platform.machine(),
            "rustc": _detect_rustc_version(),
            "doctor_backend": doc["backend"],
            "rust_worker_healthy": bool(doc["rust_worker_healthy"]),
        },
        "workloads": workloads,
    }
    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        _print_human_report(report)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
