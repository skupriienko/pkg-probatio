# Performance Benchmarks

`pkg-probatio` ships a reproducible zero-dependency benchmark harness at [`benchmarks/bench_rust_vs_python.py`](../benchmarks/bench_rust_vs_python.py). Every workload runs deterministic warmup and timed iterations with `time.perf_counter()`, computes median latency, p95 latency, throughput (`MB/s` or `ops/s`), and speedup ratios, and asserts **100% bit-for-bit output and `probatio-receipt/v2` `receipt_sha256` parity** between the Pure Safe Rust worker (`#![forbid(unsafe_code)]`, 0 external crates, 0 `.unwrap()`/`.expect()`) and the `--no-rust` Python fallback across all 15 static provers (16 workloads).

## Reproducing the Benchmarks

```bash
# Full 16-workload benchmark suite (human-readable table or canonical JSON)
python3 benchmarks/bench_rust_vs_python.py
python3 benchmarks/bench_rust_vs_python.py --json

# Fast CI verification mode (reduced payload sizes and iteration counts)
python3 benchmarks/bench_rust_vs_python.py --quick
```

## Measured Reference Environment (`v0.3.0`, `--quick`)

- **Package Version**: `pkg-probatio 0.3.0` (hardened thin-LTO release worker `391f23502d85a2ea`: `opt-level = 3`, `lto = "thin"`, `codegen-units = 1`)
- **Platform**: `Linux x86_64`
- **Python**: `3.14.10` (`compression.zstd` C stdlib available; pure-Python RFC 8878 fallback also benchmarked directly to reflect Python 3.10-3.13)
- **Rust Compiler**: `rustc 1.101.0 (4fe83d837 2026-12-22)`
- **Optional `conda-build`**: `26.11.0` (Workload 6 skips cleanly when `conda_build` is absent)

## Quick-Mode Results (`bench_rust_vs_python.py --quick --json`, 16 Workloads)

### Group A: Archive, Relocation, and Log Autopsy

| Workload | Rust (Median / p95) | Baseline (Median / p95) | Speedup | Throughput |
| :--- | ---: | ---: | ---: | ---: |
| 01a `.conda` v2 Zstd vs Pure RFC 8878 | 32.59 ms / 32.87 ms | 57.73 ms / 57.73 ms (pure) | **1.77x** | 78.22 MB/s |
| 01b `.conda` v2 Zstd vs Py 3.14 `libzstd` | 32.59 ms / 32.87 ms | 30.71 ms / 31.12 ms (C zstd) | 0.94x | 78.22 MB/s |
| 02 4 MiB Multi-Prefix & `.pyc` Scan | 49.18 ms / 49.66 ms | 52.73 ms / 55.52 ms (Python) | **1.07x** | 81.62 MB/s |
| 04 4 MiB / 400-Error Log Autopsy (`Path`) | 107.73 ms / 107.92 ms | 2,138.27 ms / 2,388.99 ms | **19.85x** | 37.13 MB/s |

### Group B: Recipe Rendering, Batch Galois, Waves, and Revdep/Notary

| Workload | Rust (Median / p95) | Baseline (Median / p95) | Speedup | Throughput |
| :--- | ---: | ---: | ---: | ---: |
| 03a 40-Recipe Galois (Persistent vs Oneshot) | 75.24 ms / 76.55 ms | 109.71 ms / 109.71 ms (oneshot) | **1.46x** | 531.7 ops/s |
| 03b 40-Recipe Galois (Rust vs Python) | 75.24 ms / 76.55 ms | 49.20 ms / 49.38 ms (Python) | 0.65x | 531.7 ops/s |
| 05 5-Plane Revdep + 200-File Notary | 17.26 ms / 17.59 ms | 15.63 ms / 16.81 ms (Python) | 0.91x | 57.9 ops/s |
| 06 Conda Render (`native` vs `conda-build`) | 0.72 ms / 0.76 ms | 1,187.87 ms / 1,187.87 ms | **1,640.70x** | 1,381.2 ops/s |
| 07 40-Recipe Build-Wave (`prove_waves`) | 15.09 ms / 18.12 ms | 15.35 ms / 15.85 ms (Python) | **1.02x** | 2,650.9 rec/s |

### Group C: Dual-Build Bisect, `dlopen`, Free-Thread ABI, and Script Hermeticity

| Workload | Rust (Median / p95) | Python (Median / p95) | Speedup | Throughput |
| :--- | ---: | ---: | ---: | ---: |
| 08 Dual 32-Member `Q0..Q3` Merkle Bisect | 280.37 ms / 282.01 ms | 87.18 ms / 87.51 ms | 0.31x | 14.27 MB/s |
| 09 Dynamic-Loader Lattice (`prove_dlopen`) | 0.59 ms / 0.74 ms | 0.99 ms / 1.08 ms | **1.68x** | 1,689.2 ops/s |
| 10 Free-Threaded ABI (`prove_freethread`) | 0.56 ms / 0.67 ms | 1.92 ms / 1.95 ms | **3.41x** | 1,776.2 ops/s |
| 11 Script Hermeticity (`prove_script`) | 0.51 ms / 0.53 ms | 0.90 ms / 0.94 ms | **1.78x** | 1,980.2 ops/s |

### Group D: v0.3.0 Provers (Sysroot, Pip Bridge, Recipe v1, Clobber, Provenance)

| Workload | Rust (Median / p95) | Python (Median / p95) | Speedup | Throughput |
| :--- | ---: | ---: | ---: | ---: |
| 12 Binary Sysroot Floor (`prove_sysroot`) | 0.46 ms / 0.48 ms | 0.70 ms / 0.72 ms | **1.54x** | 2,197.8 ops/s |
| 13 Conda-Pip Bridge (`prove_pip_bridge`) | 0.59 ms / 0.69 ms | 1.31 ms / 1.38 ms | **2.23x** | 1,709.4 ops/s |
| 14 CEP-13 `recipe.yaml` (`prove_recipe_v1`) | 0.43 ms / 0.47 ms | 0.30 ms / 0.31 ms | 0.69x | 2,304.1 ops/s |
| 15 Split-Output Clobber (`prove_clobber`) | 0.60 ms / 0.62 ms | 1.50 ms / 1.51 ms | **2.49x** | 1,663.9 ops/s |
| 16 Patch & License Audit (`prove_provenance`) | 0.78 ms / 0.82 ms | 0.89 ms / 0.90 ms | **1.14x** | 1,282.1 ops/s |

## Engineering Analysis of Measured Trade-Offs

1. **Direct Rust `log_path` + `O(V)` Autopsy DAG (`19.85x` quick, `33.87x` full)**: Passing the file path directly to Rust eliminates Python UTF-8 decoding, line-by-line ANSI/BiDi scanning, and multi-megabyte JSON serialization across the wire.
2. **Zero-Dependency Conda Recipe Renderer (`1,640.70x` quick vs `conda_build.api.render`)**: `render_conda_recipe(..., use_conda_build_api=False)` renders multi-output `meta.yaml` + `conda_build_config.yaml` in **0.72 ms** (`1,381.2 ops/s`) compared to **1,187.87 ms** for offline `conda_build.api.render`. Use `--conda-build-api` (`use_conda_build_api=True`) only when a feedstock relies on legacy `conda-build` Jinja edge cases outside the zero-`eval` static subset.
3. **Archive & Binary Static Provers (`1.14x` to `3.41x` faster in Rust)**: `prove_freethread` (`3.41x`), `prove_clobber` (`2.49x`), `prove_pip_bridge` (`2.23x`), `prove_script` (`1.78x`), `prove_dlopen` (`1.68x`), `prove_sysroot` (`1.54x`), and `prove_provenance` (`1.14x`) all execute under `0.8 ms` per call in persistent Pure Safe Rust with 100% `receipt_sha256` parity.
4. **Persistent `--worker-loop` IPC (`1.46x` quick, `1.59x` full vs single-shot)**: Keeping the Rust worker resident over newline-delimited stdio cuts 40-recipe batch runtime from **109.71 ms** to **75.24 ms**. For tiny in-memory JSON payloads like `prove_recipe_v1` (`0.30 ms` Python vs `0.43 ms` Rust), stdio JSON IPC accounts for most Rust wall time, so `--no-rust` in-process Python can finish faster in tight loops while preserving 100% identical `probatio-receipt/v2` receipts.
5. **Pure Safe `#![forbid(unsafe_code)]` Scalar Codecs vs C/SHA-NI Extensions**: On Python 3.10-3.13 (where stdlib `compression.zstd` does not exist), Pure Safe Rust `zstd.rs` outperforms `decompress_zstd_pure` by **1.77x** (`--quick`) / **1.85x** (full). On Python 3.14 workloads dominated by raw DEFLATE, Gzip, and multi-stratum SHA-256 (`bisect_builds`), CPython delegates to native C `zlib`, `libzstd`, and hardware OpenSSL SHA-NI, whereas `pkg-probatio-worker` deliberately executes zero-crate `#![forbid(unsafe_code)]` scalar Rust with zero external C libraries.
