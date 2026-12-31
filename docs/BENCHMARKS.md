# Performance Benchmarks

`pkg-probatio` ships a reproducible zero-dependency benchmark harness at [`benchmarks/bench_rust_vs_python.py`](../benchmarks/bench_rust_vs_python.py). Every workload runs deterministic warmup and timed iterations with `time.perf_counter()`, computes median latency, p95 latency, throughput (`MB/s` or `ops/s`), and speedup ratios, and asserts **100% bit-for-bit output and `probatio-receipt/v2` SHA-256 parity** between the Pure Safe Rust worker (`#![forbid(unsafe_code)]`, 0 external crates, 0 `.unwrap()`/`.expect()`) and the `--no-rust` Python fallback.

## Reproducing the Benchmarks

```bash
# Full 8-workload benchmark suite (human-readable table or canonical JSON)
python3 benchmarks/bench_rust_vs_python.py
python3 benchmarks/bench_rust_vs_python.py --json

# Fast CI verification mode (reduced payload sizes and iteration counts)
python3 benchmarks/bench_rust_vs_python.py --quick
```

## Measured Reference Environment

- **Package Version**: `pkg-probatio 0.2.0` (hardened thin-LTO release worker `6218c0d254f0940d...`: `opt-level = 3`, `lto = "thin"`, `codegen-units = 1`)
- **Platform**: `Linux x86_64`
- **Python**: `3.14.10` (`compression.zstd` C stdlib available; pure-Python RFC 8878 fallback also benchmarked directly to reflect Python 3.10-3.13)
- **Rust Compiler**: `rustc 1.101.0 (4fe83d837 2026-12-22)`
- **Optional `conda-build`**: `26.11.0` (Workload 6 skips cleanly when `conda_build` is absent)

## Full-Mode Results (`bench_rust_vs_python.py --json`, 8 Workloads)

| # | Workload | Pure Safe Rust (Median / p95) | Baseline (Median / p95) | Speedup | Throughput | Parity |
| :--- | :--- | ---: | ---: | ---: | ---: | :---: |
| 1a | `.conda` v2 Zstd Proof (11.7 MiB / 13.2 MiB unpacked) vs Pure-Python RFC 8878 (Py 3.10-3.13) | 947.75 ms / 1,536.97 ms | 1,752.55 ms / 2,006.62 ms | **1.85x** | 13.90 MB/s | 100% |
| 1b | `.conda` v2 Zstd Proof (11.7 MiB / 13.2 MiB unpacked) vs Py 3.14 C `compression.zstd` + SHA-NI | 947.75 ms / 1,536.97 ms | 754.71 ms / 889.38 ms | 0.80x | 13.90 MB/s | 100% |
| 2 | 32 MiB Multi-Prefix Relocation & `.pyc` Scan (8 prefixes, 32 UTF-8/UTF-16LE needles) | 1,606.32 ms / 3,410.01 ms | 1,027.07 ms / 2,853.42 ms | 0.64x | 19.93 MB/s | 100% |
| 3a | Batch 200-Recipe Galois + Cross-Stratum + Multi-Output MUS (Persistent vs Single-Shot Rust IPC) | 646.34 ms / 736.66 ms | 1,025.12 ms / 1,048.36 ms (oneshot) | **1.59x** | 309.4 ops/s | 100% |
| 3b | Batch 200-Recipe Galois + Cross-Stratum + Multi-Output MUS (Persistent Rust vs In-Process Python) | 646.34 ms / 736.66 ms | 424.91 ms / 474.99 ms | 0.66x | 309.4 ops/s | 100% |
| 4 | 16 MiB / 2,000-Error Cascade + C++ Template + LibMamba Log Autopsy (`Path`) | 362.14 ms / 408.99 ms | 12,267.07 ms / 12,302.90 ms | **33.87x** | 44.18 MB/s | 100% |
| 5 | 5-Plane Revdep (250 ABI syms) + 1,000-File Anti-XZ Notary Merkle Parity | 241.21 ms / 299.85 ms | 180.02 ms / 219.77 ms | 0.75x | 4.1 ops/s | 100% |
| 6 | Conda Multi-Output Recipe Rendering (`native_zero_dep` vs `conda_build.api.render` 26.11.0) | 2.12 ms / 2.40 ms (native) | 623.12 ms / 700.81 ms (cb API) | **294.48x** | 472.6 ops/s | 100% |
| 7 | 192-Recipe Build-Wave & `run_exports` Fixed-Point (`prove_waves`, 5 waves + `cp314t` pairs) | 138.78 ms / 178.89 ms | 205.85 ms / 293.38 ms | **1.48x** | 1,383.4 rec/s | 100% |
| 8 | Dual 128-Member `Q0..Q3` Quotient Merkle Bisection (`bisect_builds`, 16 MiB unpacked, 8 steps) | 2,271.12 ms / 3,171.65 ms | 615.72 ms / 769.11 ms | 0.27x | 7.04 MB/s | 100% |

## Engineering Analysis of Measured Trade-Offs

1. **Direct Rust `log_path` + `O(V)` Autopsy DAG (`33.87x` faster)**: Passing the file path directly to Rust eliminates Python UTF-8 decoding, line-by-line ANSI/BiDi scanning, and multi-megabyte JSON serialization across the wire. A 16 MiB build log with 2,000 chained Ninja/compiler errors, 1,000 C++ template notes, and a `LibMambaUnsatisfiableError` conflict tree finishes in **362.1 ms** in Rust versus **12.27 s** in Python.
2. **Zero-Dependency Conda Recipe Renderer (`294.48x` faster than `conda_build.api.render`)**: `render_conda_recipe(..., use_conda_build_api=False)` renders multi-output `meta.yaml` + `conda_build_config.yaml` in **2.12 ms** (`472.6 ops/s`) compared to **623.12 ms** for offline `conda_build.api.render`. Use `--conda-build-api` (`use_conda_build_api=True`) only when a feedstock relies on legacy `conda-build` Jinja edge cases outside the zero-`eval` static subset.
3. **Whole-Buildout Wave Stratification & `run_exports` Fixed-Point (`1.48x` faster)**: `prove_waves` stratifies a 192-recipe diamond DAG into 5 Kahn parallel waves, propagates transitive `strong`/`weak` `run_exports` to fixed point, and verifies paired `cp314`/`cp314t` variants in **138.78 ms** (`1,383.4 recipes/s`) in Pure Safe Rust versus **205.85 ms** in Python.
4. **Persistent `--worker-loop` IPC (`1.59x` faster than single-shot subprocesses)**: Keeping the Rust worker resident over newline-delimited stdio cuts 200-recipe batch runtime from **1,025.12 ms** to **646.34 ms** (`309.4 ops/s`). For small in-memory JSON payloads (hundreds of tiny recipes or 1,000-file JSON notary trees), per-request JSON IPC serialization accounts for most Rust wall time, so `--no-rust` in-process Python can finish faster in tight Python loops while preserving 100% identical `probatio-receipt/v2` receipts.
5. **Pure Safe `#![forbid(unsafe_code)]` Scalar Codecs vs C/SHA-NI Extensions**: On Python 3.10-3.13 (where stdlib `compression.zstd` does not exist), Pure Safe Rust `zstd.rs` outperforms `decompress_zstd_pure` by **1.85x** on mixed raw/compressed `.conda` archives and scales higher on heavily compressed FSE+Huffman packages. On Python 3.14 workloads dominated by raw DEFLATE, Gzip, `bytes.find`, and multi-stratum SHA-256 (`bisect_builds` over 16 MiB of `.tar.gz`, 32 MiB raw tar prefix scan), CPython delegates to native C `zlib`, `libzstd`, `memchr`, and hardware OpenSSL SHA-NI, whereas `pkg-probatio-worker` deliberately executes zero-crate `#![forbid(unsafe_code)]` scalar Rust with zero external C libraries and zero temporary `/tmp/probatio_arena_*` writes.
