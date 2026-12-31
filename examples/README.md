# Runnable Examples

Each script in this directory is self-contained, deterministic, requires zero third-party
dependencies, and writes all temporary files inside `tempfile.TemporaryDirectory()`. Every
example asserts 1:1 output and `probatio-receipt/v2` SHA-256 parity between the Pure Safe Rust
worker (`use_rust=True`) and the pure-Python fallback (`use_rust=False`).

## Running the Examples

After installing `pkg-probatio` (or setting `PYTHONPATH=src`), run any script directly on
Python 3.10 through 3.14:

```bash
python3 examples/01_conda_recipe_and_cbc_adapter.py
python3 examples/02_conda_payload_and_large_artifact_proof.py
python3 examples/03_full_conda_ci_lifecycle_pipeline.py
python3 examples/04_advanced_static_provers_and_reproducibility.py
```

## Example Index

1. [`01_conda_recipe_and_cbc_adapter.py`](01_conda_recipe_and_cbc_adapter.py)
   - Loads an aggregate-style `conda_build_config.yaml` containing Python 3.14 (GIL and
     `3.14.* *_cp314t` freethreading), `numpy`, `zip_keys`, `c_compiler`, `c_stdlib`, and
     `pin_run_as_build`.
   - Renders a multi-output `meta.yaml` with `{{ compiler('c') }}`, `{{ stdlib('c') }}`,
     `pin_subpackage`, `pin_compatible`, and `run_constrained`.
   - Confirms distinct `probatio-receipt/v2` input-bound receipts across multiple `WHITE`
     packages (`fastcore` GIL vs `cp314t`, `packaging`, `flit-core`, `psutil`).
   - Catches `BLACK_CROSS_STRATUM_CONFLICT` (`host: python >=3.12` vs `run: python <3.11`)
     with QuickXplain `MUS*` and `BLACK_NOARCH_ARCH_CONTAMINATION` on platform-contaminated
     `noarch: python` recipes.

2. [`02_conda_payload_and_large_artifact_proof.py`](02_conda_payload_and_large_artifact_proof.py)
   - Constructs a `.conda` v2 archive (`metadata.json` mode `0o600`, `info-*.tar.zst` with
     `info/index.json`, `info/paths.json`, and `info/has_prefix`, and `pkg-*.tar.zst` with
     `0o664`/`0o775` modes, ELF64 `DT_SONAME`, an intra-archive SONAME symlink, a registered
     prefix placeholder, and an > 8 MiB payload exceeding the 4 MiB wire cap).
   - Generates portable RFC 8878 Zstandard frames using stdlib `compression.zstd` on Python
     3.14+ and Raw/RLE frames on Python 3.10-3.13.
   - Proves the archive under `profile="conda"` through direct Pure Safe Rust archive loading,
     demonstrates `canonicalize_archive_with_receipt`, and verifies `cp314t` freethreading
     layout detection (`verify_conda_artifact_variant`).

3. [`03_full_conda_ci_lifecycle_pipeline.py`](03_full_conda_ci_lifecycle_pipeline.py)
   - Exercises the core end-to-end advisory CI lifecycle: `doctor_status`, `prove_recipe`
     (with optional `solver_facts`), `autopsy_build` (pip PEP 517 `BackendUnavailable`,
     `LibMambaUnsatisfiableError` box-drawing conflict tree, structured JSON events with
     Dharmakirti *Trairupya* matrix proof, explicit `UNPARSED_LOG` vs `WHITE_CLEAN_BUILD_LOG`,
     and > 4 MiB windowed logs), `prove_payload` + `verify_conda_artifact_variant`,
     `prove_revdep`, `notarize_release`, and `certify_lifecycle` with monochrome ASCII and
     SVG dossiers.

4. [`04_advanced_static_provers_and_reproducibility.py`](04_advanced_static_provers_and_reproducibility.py)
   - Exercises all five advanced static provers with 100% Rust <-> `--no-rust` receipt parity:
     - `prove_script`: 5-plane hermeticity across POSIX `build.sh` and Windows `bld.bat`.
     - `prove_waves`: Kahn build waves, transitive `run_exports` fixed-point pinch with
       QuickXplain `MUS*`, and paired `cp314`/`cp314t` wave checks.
     - `prove_dlopen`: 4-level constant-folding `ctypes`/`dlopen` closure and hard-gate
       dominance (`BLACK_RPATH_ESCAPE` cannot be bypassed by allowlists).
     - `prove_freethread`: Free-threaded `cp314t` ELF64 `PyModuleDef_Slot` `{slot=4, value=1}`,
       borrowed-reference C-API checks, and Python lock-across-import analysis.
     - `bisect_builds` and `project_quotient_stratum`: `Q0..Q3` idempotent quotient projection
       and `O(log2 N)` SHA-256 Merkle bisection catching 1-byte `.text` semantic divergence.

## Wiring `pkg-probatio` as an Advisory CI Gate

`pkg-probatio` complements rather than replaces `conda-libmamba` solving, functional test
suites, and runtime variant verifiers. A practical advisory Conda CI pipeline wires the CLI
at five checkpoints:

```bash
# 1. Pre-build: check recipe closure, build scripts, and whole-buildout wave pinches
pkg-probatio prove-recipe recipe/meta.yaml --cbc conda_build_config.yaml --target-platform linux-64 --json
pkg-probatio prove-script recipe/ --json
pkg-probatio prove-waves feedstocks/ --cbc conda_build_config.yaml --require-freethread-pairs --json

# 2. On build failure: isolate root causes (compiler, pip, conda-build, libmamba) up to 64 MiB
pkg-probatio autopsy-build build.log --max-log-bytes 67108864 --json

# 3. Post-build: audit payload closure, dlopen/RPATH closure, and cp314t ABI safety
pkg-probatio prove-payload dist/pkg-1.0.0-py314t_0.conda --profile conda --verify-variant --prefix "$BUILD_PREFIX" --json
pkg-probatio prove-dlopen dist/pkg-1.0.0-py314t_0.conda --json
pkg-probatio prove-freethread dist/pkg-1.0.0-py314t_0.conda --target-abi cp314t --json

# 4. Dual-build reproducibility: bisect two builds across Q0..Q3 quotient strata
pkg-probatio bisect-builds build_a/pkg.conda build_b/pkg.conda --policy allow_q2 --json

# 5. Pre-release: verify revdep isolation, VCS-vs-tarball parity, and two-principal quorum
pkg-probatio certify-lifecycle lifecycle_bundle.json --format ascii
```

Start with advisory (non-blocking) status reporting alongside your mandatory `conda-libmamba`
solve, functional tests, and variant checks. Promote individual gates (such as prefix-leak
rejection, `BLACK_RPATH_ESCAPE`, or `probatio-receipt/v2` notarization) to blocking once
allowlists and size caps are calibrated for your feedstock graph.
