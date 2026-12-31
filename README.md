# pkg-probatio

[![Python 3.10-3.14](https://img.shields.io/badge/python-3.10--3.14-black.svg)](https://www.python.org/downloads/)
[![Rust: Safe](https://img.shields.io/badge/rust-%23!%5Bforbid(unsafe__code)%5D-black.svg)](https://doc.rust-lang.org/rustc/lints/levels.html)
[![Dependencies: Zero](https://img.shields.io/badge/dependencies-zero-black.svg)](pyproject.toml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-black.svg)](LICENSE)

## About

`pkg-probatio` verifies polyglot and Conda package builds across **15 static verification engines** implemented in zero-dependency Python 3.10-3.14 and Pure Safe Rust (`#![forbid(unsafe_code)]`, zero external crates, zero `.unwrap()`/`.expect()` in production code). Every engine emits bit-for-bit identical deterministic `WHITE` pass or `BLACK` fail-closed verdicts with minimal counterexample witnesses and input-bound `probatio-receipt/v2` SHA-256 receipts (`schema_version`, `input_sha256`, `receipt_sha256`).

### Fifteen Verification Engines

1. **Recipe Algebra & Conda Adapter** (`pkg_probatio.conda_adapter`, `pkg_probatio.recipe_galois`): Renders Conda `meta.yaml` and `conda_build_config.yaml` (`zip_keys`, `compiler()`, `stdlib()`, `pin_subpackage`, `pin_compatible`, `pin_run_as_build`, `run_constrained`, multi-output, plus optional offline `--conda-build-api`) without `eval`, then proves 4-stratum (`BUILD`, `HOST`, `RUN`, `RUN_CONSTRAINED`) Galois interval closure, `HOST <-> RUN` overlap, `noarch` purity, optional `solver_facts`, and QuickXplain `MUS*` across 16 grammars.
2. **Archive Relocation, Binary Closure & Normal Form** (`pkg_probatio.zstd_codec`, `pkg_probatio.payload_closure`): Decompresses RFC 8878 Zstandard and RFC 1951/1950/1952 DEFLATE/Zlib/Gzip streams natively with zero dependencies, audits `.conda` v2, `.tar.zst`, `.tar.bz2`, `.whl`, `.tar.gz`, and `.deb` archives up to 1 GiB directly in Rust, derives Conda `info/` metadata, closes ELF `DT_SONAME` / Mach-O `LC_ID_DYLIB` / symlinks, supports `"conda"` and `"strict"` normal-form profiles, and verifies `cp3XX`/`cp3XXt` variant layouts.
3. **Build-Log Causal DAG & CI-Matrix Autopsy** (`pkg_probatio.build_autopsy`): Strips ANSI and BiDi controls, windows logs up to 64 MiB directly in Rust, parses compiler/Make/Ninja, pip PEP 517, Python, Conda-Build, and `LibMambaUnsatisfiableError` box-drawing conflict trees (plus structured JSON events), filters `in_degree == 0` roots in `O(V)` time, distinguishes `UNPARSED_LOG` from `WHITE_CLEAN_BUILD_LOG`, and synthesizes Taguchi matrix probes.
4. **Sterile-Install Isolation & 5-Plane Revdep Bisimulation** (`pkg_probatio.revdep_regress`): Blocks `.pth` and `realpath` shadow imports and bisimulates 5-plane SemVer surfaces (`abi`, `cli`, `api`, `pkgconfig_cmake`, `entrypoints`) against downstream consumer demand slices.
5. **Anti-XZ VCS-vs-Tarball Parity & Release Notary** (`pkg_probatio.release_notary`): Blocks path/NFC/case collisions and unattested tarball `.m4`/script/binary divergences, validates an 8-stage SHA-256 hash chain, and enforces two-principal HMAC-SHA256 release quorum.
6. **Dynamic-Loader & RPATH-Lattice Closure** (`pkg_probatio.dlopen_lattice`): Evaluates a 4-level constant-folding lattice (`Bottom`, `Const`, `PrefixSet`, `Top`) across Python (`ctypes`/`ffi.dlopen`), C/C++/Rust (`dlopen`/`dlmopen`/`LoadLibrary*`/`Library::new`), ELF/Mach-O/PE binaries, and `.pyc` payloads while enforcing unbypassable `BLACK_RPATH_ESCAPE` hard-gate dominance.
7. **Python Free-Threaded (`cp313t`/`cp314t`/`cp315t`) ABI & Lock-Order Safety** (`pkg_probatio.freethread_abi`): Verifies free-threaded layout alignment, `abi3`/`abi3t` compatibility, PEP 489/703 `PyModuleDef_Slot` `{slot=4 (Py_mod_gil), value=1}`, legacy GIL API absence, borrowed-reference C-API mitigation, and deterministic lock-across-import disjointness.
8. **Multi-Recipe Build-Wave & `run_exports` Fixed-Point Pinch** (`pkg_probatio.wave_pinch`): Stratifies buildouts (up to 1,024 recipes) into sorted Kahn parallel waves, breaks bootstrap cycles with `bootstrap_seeds`, propagates transitive `strong`/`weak`/`noarch` `run_exports` to fixed point with QuickXplain `MUS*`, and verifies paired `cp3XX` -> `cp3XXt` wave coverage.
9. **Build-Script Hermeticity** (`pkg_probatio.script_hermetic`): Zero-regex `O(N)` analyzer across POSIX `build.sh`, Windows `bld.bat`, and inline `meta.yaml` scripts checking CWE-78/secret hygiene, offline network hermeticity, buffered runner / pipe deadlocks, `$BUILD_PREFIX` quarantine, and fail-closed exit discipline.
10. **4-Stratum Quotient-Normal-Form Dual-Build Bisector** (`pkg_probatio.quotient_bisect`): Projects dual builds through an idempotent `Q0..Q3` quotient tower (`project_quotient_stratum`) and runs `O(log2 N)` SHA-256 Merkle bisection (`bisect_builds`) with 0% semantic tamper leakage on `.text`/`.rodata`/`.data`/`.pyc` bytecode mutations.
11. **Binary Sysroot Floor & Stack Safety** (`pkg_probatio.sysroot_floor`): Verifies ELF glibc/CXXABI symbol floors, Mach-O `LC_BUILD_VERSION` macOS SDK floors, CUDA SM arch alignment, `target_subdir` architecture matching, and non-executable `PT_GNU_STACK` (`prove_sysroot`).
12. **Conda-Pip Metadata Bridge** (`pkg_probatio.pip_bridge`): Audits `.dist-info/RECORD` SHA-256 digests, `METADATA`/`WHEEL` presence, console/GUI `entry_points.txt` closure, `Requires-Dist` vs Conda `depends`, and CFEP-25 `python_min` alignment (`prove_pip_bridge`).
13. **CEP-13 `recipe.yaml` (v1) & CFEP-25 Parity** (`pkg_probatio.recipe_v1_parity`): Parses CEP-13 `recipe.yaml` (`context`, `${{ ... }}` expressions, `if/then/else`), enforces CFEP-25 `python_min` hygiene, runs Galois SAT closure, and proves v0 `meta.yaml` <-> v1 parity (`prove_recipe_v1`).
14. **Split-Output Clobber & Symlink Closure** (`pkg_probatio.split_clobber`): Proves multi-output package partition disjointness, case-fold collision freedom, prefix-file coverage, and symlink target closure (`prove_clobber`).
15. **Zero-Fuzz Patch & License Provenance** (`pkg_probatio.provenance_audit`): Enforces archive safety, zero-fuzz unified diff patch anchoring, license file completeness and reciprocity, and static-bundle attribution (`prove_provenance`).

- **Topics**: `build-systems`, `ci-cd`, `conda`, `cross-compilation`, `deterministic`, `formal-verification`, `freethreading`, `mcp`, `model-context-protocol`, `package-management`, `polyglot`, `python`, `reproducible-builds`, `rust`, `software-supply-chain`, `zero-dependency`.

## Lifecycle Verification Pipeline

```text
  [1. Recipe / Scripts / Buildout] --> render-conda / prove-recipe / prove-script / prove-waves
          |
          v
  [2. CI Matrix Build Logs]        --> autopsy-build (Compiler/Pip/Conda/Libmamba + O(V) DAG)
          |
          v
  [3. Built Archive & ABI]         --> prove-payload / prove-dlopen / prove-freethread
          |
          v
  [4. Dual-Build & Revdep]         --> bisect-builds (Q0..Q3 Merkle) / prove-revdep (5-Plane)
          |
          v
  [5. Release Notarization]        --> notarize-release / certify-lifecycle (ASCII/SVG/HTML5)
```

## Installation

Install the Python package and compile the Pure Safe Rust worker binary:

```bash
pip install -e .
cargo build --release --manifest-path rust/Cargo.toml
cp rust/target/release/pkg-probatio-worker src/pkg_probatio/_bin/pkg-probatio-worker
chmod 755 src/pkg_probatio/_bin/pkg-probatio-worker
```

Install optional development linters and property-testing tools:

```bash
pip install -e ".[dev]"
```

Every CLI subcommand and Python function also supports `--no-rust` (`use_rust=False`). That fallback path maintains 100% output and `probatio-receipt/v2` SHA-256 parity with `pkg-probatio-worker`.

## Quickstart

### Python API (Conda CBC Adapter, Static Provers, and Contract Decorators)

```python
from pathlib import Path

from pkg_probatio import (
    RECEIPT_SCHEMA_VERSION,
    bisect_builds,
    expand_conda_variants,
    invariant_contract,
    load_conda_build_config,
    prove_clobber,
    prove_dlopen,
    prove_freethread,
    prove_payload,
    prove_pip_bridge,
    prove_provenance,
    prove_recipe,
    prove_recipe_v1,
    prove_script,
    prove_sysroot,
    prove_waves,
    rule_contract,
)


@invariant_contract("input_bytes <= 4194304")
@rule_contract("WHITE iff all target triples and outputs close cleanly")
def verify_conda_feedstock(meta_yaml: Path, cbc_yaml: Path) -> list[dict[str, object]]:
    cbc = load_conda_build_config(cbc_yaml, target_platform="linux-64")
    return [
        prove_recipe(
            meta_yaml,
            cbc=cbc_yaml,
            variant=variant,
            target_platform="linux-64",
            use_rust=True,
        )
        for variant in expand_conda_variants(cbc, target_platform="linux-64")
    ]


# Audit a built .conda v2 archive across payload, dlopen, and cp314t ABI provers
artifact = Path("dist/libfast-1.4.0-py314t_0.conda")
payload_verdict = prove_payload(artifact, profile="conda", verify_variant=True)
dlopen_verdict = prove_dlopen(artifact)
ft_verdict = prove_freethread(artifact, target_abi="cp314t")
assert payload_verdict["schema_version"] == RECEIPT_SCHEMA_VERSION
```

### Command-Line Interface (`pkg-probatio`, 18 Subcommands)

```bash
# 1. Render Conda meta.yaml + conda_build_config.yaml to normalized JSON IR
#    (add --conda-build-api when conda-build is installed to delegate offline rendering)
pkg-probatio render-conda recipe/meta.yaml --cbc conda_build_config.yaml --target-platform linux-64 --json

# 2. Prove 4-stratum Galois closure from meta.yaml, recipe directory, or polyglot JSON
pkg-probatio prove-recipe recipe/meta.yaml --cbc conda_build_config.yaml --target-platform linux-64 --json
pkg-probatio prove-recipe recipe/meta.yaml --cbc conda_build_config.yaml --conda-build-api --json

# 3. Prove 5-plane hermeticity of POSIX build.sh, Windows bld.bat, or recipe scripts
pkg-probatio prove-script recipe/ --json

# 4. Stratify multi-recipe buildout waves and detect transitive run_exports pinches
pkg-probatio prove-waves feedstocks/ --cbc conda_build_config.yaml --require-freethread-pairs --json

# 5. Extract root causes from compiler, pip, conda-build, or libmamba logs (up to 64 MiB)
pkg-probatio autopsy-build build_err.log --max-log-bytes 67108864 --matrix ci_matrix.json --json

# 6. Audit a .conda, .tar.zst, .tar.bz2, wheel, tarball, or .deb (up to 1 GiB)
pkg-probatio prove-payload dist/demo-1.0.0-py314t_0.conda --profile conda --verify-variant --max-archive-bytes 134217728 --prefix /opt/bld/work --source-date-epoch 1735689600 --json

# 7. Prove dynamic-loader (dlopen/ctypes/LoadLibrary) and RPATH-lattice closure
pkg-probatio prove-dlopen dist/demo-1.0.0-py314t_0.conda --exclude-tests --json

# 8. Prove Python free-threaded (cp313t/cp314t/cp315t) ABI and lock-order safety
pkg-probatio prove-freethread dist/demo-1.0.0-py314t_0.conda --target-abi cp314t --json

# 9. Bisect two builds across Q0..Q3 quotient strata via SHA-256 Merkle trees
pkg-probatio bisect-builds build_a/demo.conda build_b/demo.conda --policy allow_q2 --json

# 10. Prove sterile installed-prefix isolation and 5-plane revdep SemVer compatibility
pkg-probatio prove-revdep revdep_manifest.json --json

# 11. Verify anti-XZ VCS-vs-tarball Merkle parity and 8-stage Probatio Plena quorum
pkg-probatio notarize-release release_manifest.json --json

# 12. Run unified lifecycle certification (5 core + optional extended stages) and render SVG
pkg-probatio certify-lifecycle lifecycle_bundle.json --format svg

# 13. Prove binary sysroot floors, target subdir arch alignment, and stack safety
pkg-probatio prove-sysroot dist/demo-1.0.0-py314t_0.conda --declared-glibc 2.17 --target-subdir linux-64 --json

# 14. Prove Conda-Pip metadata bridge, RECORD integrity, and CFEP-25 purity
pkg-probatio prove-pip-bridge dist/demo-1.0.0-py314t_0.conda --python-min 3.10 --json

# 15. Prove CEP-13 recipe.yaml (v1) CFEP-25, Galois SAT, and v0<->v1 parity
pkg-probatio prove-recipe-v1 recipe/recipe.yaml --legacy-meta-yaml recipe/meta.yaml --platform linux-64 --json

# 16. Prove split-output package partition disjointness and symlink closure
pkg-probatio prove-clobber dist/libdemo-1.0.0.conda dist/demo-dev-1.0.0.conda --json

# 17. Prove archive safety, zero-fuzz patch anchoring, and license attribution
pkg-probatio prove-provenance dist/demo-1.0.0-py314t_0.conda --declared-license Apache-2.0 --json

# 18. Check Python runtime and Pure Safe Rust worker health
pkg-probatio doctor --json
```

### Stdio MCP Server (`pkg-probatio-mcp`, 17 Tools)

Run the built-in self-test across all 17 JSON-RPC 2.0 Model Context Protocol tools:

```bash
pkg-probatio-mcp --self-test
```

The MCP server enforces JSON-RPC `2.0`, a 4 MiB stdin cap, pre-parse BiDi/NUL rejection, optional `PKG_PROBATIO_ALLOWED_ROOT` directory confinement, and compacts every tool response to at most 8,000 characters:

1. `pkg_probatio_prove_recipe`
2. `pkg_probatio_prove_payload`
3. `pkg_probatio_autopsy_build`
4. `pkg_probatio_prove_revdep`
5. `pkg_probatio_notarize_release`
6. `pkg_probatio_certify_lifecycle`
7. `pkg_probatio_doctor`
8. `pkg_probatio_prove_dlopen`
9. `pkg_probatio_prove_freethread`
10. `pkg_probatio_prove_waves`
11. `pkg_probatio_prove_script`
12. `pkg_probatio_bisect_builds`
13. `pkg_probatio_prove_sysroot`
14. `pkg_probatio_prove_pip_bridge`
15. `pkg_probatio_prove_recipe_v1`
16. `pkg_probatio_prove_clobber`
17. `pkg_probatio_prove_provenance`

## Supported Ecosystems and Formats

- **Recipe Formats & Grammars (16)**: Native Conda `meta.yaml` + `conda_build_config.yaml` (single- and multi-output, selectors, `zip_keys`, `compiler()`, `stdlib()`, `cdt()`, `pin_subpackage()`, `pin_compatible()`, `pin_run_as_build`, `run_constrained`, `noarch`, optional offline `--conda-build-api`) plus `rattler`, `nix`, `homebrew`, `deb`, `rpm`, `apk`, `pep517`, `cargo`, `npm`, `maven`, `cmake`, `meson`, `bazel`, `conan`, and `vcpkg`.
- **Archive Containers**: Streams `.conda` v2, `.tar.zst`, `.tar.bz2`, `.whl`, `.zip`, `.tar`, `.tar.gz`, `.tgz`, and `.deb` without disk extraction.
- **Binary Headers**: Parses bounds-safe 32-bit and 64-bit ELF (`DT_NEEDED`, `DT_SONAME`, `DT_RPATH`, `DT_RUNPATH`, `.dynsym`, `.rodata` `PyModuleDef_Slot`, `.note.gnu.build-id`), Mach-O (`LC_LOAD_DYLIB`, `LC_ID_DYLIB`, `LC_RPATH`, `LC_UUID`, `LC_CODE_SIGNATURE`), and Windows PE import/export/section tables.
- **Build-Script & Log Grammars**: POSIX `build.sh`, Windows `bld.bat`, inline `meta.yaml` `build.script`, GCC/Clang/MSVC/Rustc, Make, Ninja, pip PEP 517, Python exceptions, Conda-Build, `LibMambaUnsatisfiableError` trees, and structured JSON event streams.
- **Monochrome Dossiers**: `pkg_probatio.report` renders deterministic ASCII, SVG, and HTML5 dossiers restricted strictly to `#000000` and `#FFFFFF` with escaping and CSP headers.

## Runnable Examples

Self-contained zero-dependency Python 3.10-3.14 examples live under [`examples/`](examples/README.md):

- [`examples/01_conda_recipe_and_cbc_adapter.py`](examples/01_conda_recipe_and_cbc_adapter.py): CBC variant expansion (`3.14` + `cp314t`), multi-output `meta.yaml` rendering, distinct `probatio-receipt/v2` receipts, `BLACK_CROSS_STRATUM_CONFLICT`, and `BLACK_NOARCH_ARCH_CONTAMINATION`.
- [`examples/02_conda_payload_and_large_artifact_proof.py`](examples/02_conda_payload_and_large_artifact_proof.py): `.conda` v2 archive (> 8 MiB payload, ELF64 `DT_SONAME`, SONAME symlink, prefix slot), `"conda"` profile proof, `canonicalize_archive_with_receipt`, and `cp314t` variant layout verification.
- [`examples/03_full_conda_ci_lifecycle_pipeline.py`](examples/03_full_conda_ci_lifecycle_pipeline.py): Core end-to-end advisory CI pipeline including pip/libmamba/event/`UNPARSED_LOG`/windowed log autopsy and monochrome ASCII/SVG dossiers.
- [`examples/04_advanced_static_provers_and_reproducibility.py`](examples/04_advanced_static_provers_and_reproducibility.py): All five advanced static provers (`prove_script`, `prove_waves`, `prove_dlopen`, `prove_freethread`, `bisect_builds` + `project_quotient_stratum`) with 100% Rust <-> `--no-rust` parity.

## Performance Benchmarks

Measured on `Linux x86_64`, `Python 3.14.10`, `rustc 1.101.0`, and `conda-build 26.11.0` (`--quick` mode, `pkg-probatio 0.3.0`, worker `391f23502d85a2ea`, `#![forbid(unsafe_code)]`, 0 external crates). All 16 workloads covering all 15 static provers assert **100% bit-for-bit output and `probatio-receipt/v2` `receipt_sha256` parity** between Rust and `--no-rust`:

#### Core Archive, Log, and Recipe Workloads

| Workload | Rust Median | Baseline Median | Speedup | Throughput |
| :--- | ---: | ---: | ---: | ---: |
| 4 MiB / 400-Error Cascade + LibMamba Autopsy | 107.73 ms | 2,138.27 ms (Python) | **19.85x** | 37.13 MB/s |
| Conda Recipe Render (`native` vs `conda-build`) | 0.72 ms | 1,187.87 ms (`cb.api`) | **1,640.70x** | 1,381.2 ops/s |
| `.conda` v2 Zstd Proof vs Pure RFC 8878 | 32.59 ms | 57.73 ms (pure Zstd) | **1.77x** | 78.22 MB/s |
| 4 MiB Multi-Prefix & `.pyc` Scan (8 prefixes) | 49.18 ms | 52.73 ms (Python) | **1.07x** | 81.62 MB/s |

#### Static Provers (v0.2.0 and v0.3.0)

| Prover Workload | Rust Median | Python Median | Speedup | Throughput |
| :--- | ---: | ---: | ---: | ---: |
| `prove_freethread` (`cp314t`, 10 modules) | 0.56 ms | 1.92 ms | **3.41x** | 1,776.2 ops/s |
| `prove_clobber` (32 split-output files) | 0.60 ms | 1.50 ms | **2.49x** | 1,663.9 ops/s |
| `prove_pip_bridge` (8 modules + RECORD) | 0.59 ms | 1.31 ms | **2.23x** | 1,709.4 ops/s |
| `prove_script` (25-line POSIX build script) | 0.51 ms | 0.90 ms | **1.78x** | 1,980.2 ops/s |
| `prove_dlopen` (ELF + `ctypes` lattice) | 0.59 ms | 0.99 ms | **1.68x** | 1,689.2 ops/s |

#### Sysroot, Provenance, Waves, and Parity

| Prover Workload | Rust Median | Python Median | Speedup | Throughput |
| :--- | ---: | ---: | ---: | ---: |
| `prove_sysroot` (glibc 2.17 + `linux-64`) | 0.46 ms | 0.70 ms | **1.54x** | 2,197.8 ops/s |
| `prove_provenance` (Apache-2.0 + zero-fuzz patch) | 0.78 ms | 0.89 ms | **1.14x** | 1,282.1 ops/s |
| `prove_waves` (40 recipes, 4 waves, `cp314t`) | 15.09 ms | 15.35 ms | **1.02x** | 2,650.9 rec/s |
| `prove_recipe_v1` (CEP-13 + CFEP-25 parity) | 0.43 ms | 0.30 ms | 0.69x | 2,304.1 ops/s |

See [`docs/BENCHMARKS.md`](docs/BENCHMARKS.md) for all 16 workloads (including `prove_revdep` + `notarize_release`, `prove_recipe` batch IPC, and `bisect_builds` `Q0..Q3`), p95 latency, and architectural trade-off notes, or reproduce locally with `python3 benchmarks/bench_rust_vs_python.py --quick`.

## When NOT to Use / Advisory Boundaries

`pkg-probatio` is a static formal gate and diagnostic aid. It complements, and does not replace, the following mandatory packaging controls:

- **Full Repodata SAT Solving (`conda-libmamba` / `rattler`)**: `prove_recipe` and `prove_waves` check algebraic interval closure, `HOST <-> RUN` overlap, `run_exports` propagation, and `noarch` hygiene locally without downloading channel repodata. Actual channel availability and transitive solver compatibility still require `conda-libmamba`; feed its resolution into `solver_facts` to cross-check solver output against recipe bounds while keeping `closure_proven` separate.
- **Runtime Variant Verifiers and Functional Tests**: `verify_conda_artifact_variant` and `prove_freethread` verify static layout, `Py_mod_gil` slots, borrowed-ref C-APIs, and lock-across-import hazards. They do not replace runtime import smoke tests, thread-sanitizer stress tests, or behavioral test suites whose public signatures stay unchanged.
- **Opaque Runtime Dynamic Loading**: `prove_dlopen` folds static string constants and prefix sets and flags opaque runtime strings as `Top` (`BLACK_UNBOUNDED_DYNAMIC_LOAD`) unless allowlisted. Dynamically computed plugin paths still require runtime execution traces.
- **Dynamic Build Scripts and Registry Publishing**: Turing-complete recipe macros (`load_setup_py_data`, `load_file_regex`, unset `environ.get`) are quarantined fail-closed as `BLACK_UNRESOLVED_MACRO` unless rendered ahead of time (`--conda-build-api`). `notarize_release` verifies Merkle parity and two-principal HMAC-SHA256 chains offline; channel uploads and external key management remain separate deployment steps.

Roll out `pkg-probatio` as an advisory CI check first, then promote specific gates (such as prefix-leak rejection, `BLACK_RPATH_ESCAPE`, or release notarization) to blocking once allowlists and size budgets are tuned for your feedstock graph.

## Verification Suite

Execute all test tiers (`unit`, `integration`, `property`, `fuzz`, the 15 AIAG-VDA FMEA `poka_yoke` gates, Conda v0.2.0, security hardening, and all 5 advanced provers) plus examples and benchmarks:

```bash
cargo test --manifest-path rust/Cargo.toml
cargo clippy --manifest-path rust/Cargo.toml --bins -- -D clippy::unwrap_used -D clippy::expect_used -D warnings
cargo clippy --manifest-path rust/Cargo.toml --all-targets -- -D warnings
ruff check src tests examples benchmarks
mypy --strict src
bandit -q -r src
pytest -W error -q
python3 examples/01_conda_recipe_and_cbc_adapter.py
python3 examples/02_conda_payload_and_large_artifact_proof.py
python3 examples/03_full_conda_ci_lifecycle_pipeline.py
python3 examples/04_advanced_static_provers_and_reproducibility.py
python3 benchmarks/bench_rust_vs_python.py --quick
pkg-probatio-mcp --self-test
```

## Documentation

- [Runnable Examples Guide](examples/README.md)
- [Performance Benchmarks](docs/BENCHMARKS.md)
- [Architecture Specification](docs/ARCHITECTURE.md)
- [Competitive Research and Threat Coverage](docs/COMPETITIVE_RESEARCH.md)
- [Security Policy](SECURITY.md)
- [Contributing Guide](CONTRIBUTING.md)
- [Changelog](CHANGELOG.md)

## License

Apache License 2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
