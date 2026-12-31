# Competitive Research and Threat Coverage

Package ecosystems split verification across disconnected linters, single-OS binary repair scripts, ad-hoc shell checks, and post-hoc vulnerability scanners. `pkg-probatio` unifies 15 static verification engines across recipes (v0 `meta.yaml` and CEP-13 `recipe.yaml` v1), build scripts, multi-recipe build waves, native `.conda`/binary archive closure, sysroot/CUDA/stack floors, Conda-Pip `RECORD` bridges, split-output clobber checks, zero-fuzz patch/license provenance, dynamic-loader RPATH lattices, free-threaded Python ABI safety, multi-grammar build-log DAGs, dual-build quotient bisection, sterile revdep bisimulation, and anti-XZ notarization in one zero-dependency engine with input-bound `probatio-receipt/v2` receipts.

## 1. Landscape Comparison Matrix

| Tool / Ecosystem | Recipe Galois + Multi-Recipe Wave Pinch | `.conda`/Zstd + Prefix/Binary + `dlopen` + Free-Threaded ABI | Build-Script Hermeticity + Multi-Grammar Log Autopsy | Dual-Build `Q0..Q3` Bisection + Sterile 5-Plane Revdep | Anti-XZ Tarball Parity + 8-Stage Quorum | Zero-Dep Python + `#![forbid(unsafe_code)]` Rust |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **`pkg-probatio`** | **Yes (16 grammars + CBC + 1,024-recipe wave pinch)** | **Yes (up to 1 GiB + `dlopen` lattice + `cp313t-315t`)** | **Yes (5-plane POSIX/BAT + 64 MiB log DAG + Taguchi)** | **Yes (`O(log2 N)` Merkle bisect + 5-plane revdep)** | **Yes** | **Yes (0 crates / 0 PyPI deps)** |
| `conda-smithy` / `conda-verify` | Conda-only lint heuristics | Partial ASCII prefix check | No | No | No | No (Python dependency tree) |
| `rattler-build` | Conda/Rattler solver | Relocation during build | No | No | No | Rust with external crate graph |
| `auditwheel` / `delocate` / `delvewheel` | No | Single-OS wheel repair (`ldd`/`otool`); no `dlopen`/freethread | No | No | No | No (`pyelftools` / OS tools) |
| `shellcheck` | No | No | POSIX lint only (no Conda `$BUILD_PREFIX`/BAT/network planes) | No | No | Haskell binary |
| `diffoscope` | No | No | No | Manual recursive diff via external tools (no `Q0..Q3` policy/receipts) | Manual diff only; no macro grammar or quorum | No (dozens of external CLI tools) |
| `libabigail` (`abidiff`) | No | ELF DWARF/CTF only | No | ABI plane only (no CLI/CMake/`.pth`) | No | C++ with `libdw`/`libelf` |
| `in-toto` / `SLSA` verifiers | No | Digest attestation only | No | No | Provenance layout; no built-in `.m4`/NFC diff | External crypto and protobuf deps |

## 2. Structural Gaps in Existing Toolchains

### 2.1 Single-Recipe Linters vs 4-Stratum Galois Closure & Whole-Buildout Wave Pinches

`lintian`, `rpmlint`, and `conda-smithy` inspect one recipe at a time. None of them expand `conda_build_config.yaml` (`zip_keys`, `pin_run_as_build`) across 16 grammars into a 4-stratum hypergraph (`BUILD`, `HOST`, `RUN`, `RUN_CONSTRAINED`) and propagate transitive `strong`/`weak`/`noarch` `run_exports` across an entire multi-recipe buildout DAG. `pkg-probatio` isolates minimal QuickXplain `MUS*` witnesses for single recipes (`prove_recipe`) and multi-wave buildouts (`prove_waves`), detects missing `cp3XX` -> `cp3XXt` wave pairs, and binds every verdict to `input_sha256` under `probatio-receipt/v2`.

### 2.2 Static `DT_NEEDED` Audits vs `dlopen` Lattices & Free-Threaded Python ABI Safety

`auditwheel`, `delocate`, and `ldd` wrappers only inspect static dynamic-library tables (`DT_NEEDED`/`LC_LOAD_DYLIB`) and miss `ctypes.CDLL`, C `dlopen`, Rust `Library::new`, escaping `$ORIGIN`/`@loader_path` RPATHs, and Python free-threading (`cp313t`/`cp314t`/`cp315t`) hazards. `pkg-probatio` decodes `.conda` v2, `.tar.zst`, `.tar.bz2`, `.whl`, `.tar.gz`, and `.deb` natively in Pure Safe Rust, closes static imports (`prove_payload`), folds dynamic-loader string lattices while enforcing unbypassable `BLACK_RPATH_ESCAPE` dominance (`prove_dlopen`), and verifies PEP 703 `Py_mod_gil` slots, legacy GIL APIs, borrowed-reference C-APIs, and lock-across-import hazards (`prove_freethread`).

### 2.3 Ad-Hoc Build Scripts & Regex Log Scrapers vs Hermeticity Proofs & Causal DAGs

CI scripts routinely mask errors (`|| true`, missing `pipefail` or `if errorlevel 1 exit`), pull unpinned network assets, leak `$BUILD_PREFIX` artifacts into `$PREFIX`, or deadlock buffered `conda run` runners. Meanwhile, regex log bots surface cascading `subprocess-exited-with-error` wrappers and misclassify silent failures. `pkg-probatio` statically audits POSIX `build.sh`, Windows `bld.bat`, and inline `meta.yaml` scripts across five hermeticity planes (`prove_script`) and runs a linear `O(V)` causal DAG + *Trairupya* matrix analyzer over logs up to 64 MiB (`autopsy_build`).

### 2.4 Raw Hash Diffs vs 4-Stratum Quotient Bisection & Sterile 5-Plane Revdep Bisimulation

Byte-for-byte hash comparison rejects benign timestamp or container-order drift without identifying the cause, while ignoring differences blindly risks missing 1-byte code tampering. `pkg-probatio` projects dual builds through an idempotent 4-stratum quotient tower (`Q0..Q3`) and runs `O(log2 N)` SHA-256 Merkle bisection (`bisect_builds`) with 0% semantic tamper leakage on `.text`/`.rodata`/`.data`/`.pyc` bytecode. Paired with `.pth`/`realpath` shadow-import blocking and 5-plane SemVer bisimulation (`prove_revdep`), teams separate benign build noise from real ABI or behavioral regressions.

### 2.5 CVE-2024-3094 (XZ Utils) and Tarball-vs-VCS Drift

The March 2024 XZ Utils attack (`CVE-2024-3094`) exploited drift between clean Git commits and release tarballs through a modified `m4/build-to-host.m4` macro and binary test blobs absent from Git review. `pkg-probatio` blocks duplicate, case-folded, and Unicode NFC/NFD path collisions, rejects unattested `.m4`, script, and binary divergences with byte-offset witnesses, chains 8 lifecycle stages, and enforces two-principal HMAC-SHA256 release approval (`builder_key_fp != approver_key_fp`).

## 3. Threat and Failure-Mode Coverage

| Failure Vector | Verdict Code | Enforcement Mechanism |
| :--- | :--- | :--- |
| Unexpanded Jinja/Nix/RPM dynamic macro in recipe | `BLACK_UNRESOLVED_MACRO` | Zero-`eval` static renderer + pre-solve dynamic macro quarantine |
| Epoch or prerelease interval inversion (`>=1.0,<1.0-rc.1`) | `BLACK_UNSATISFIABLE_INTERVALS` | Ecosystem-tagged version tuple lattice + QuickXplain `MUS*` |
| Disjoint `HOST` and `RUN` version intervals | `BLACK_CROSS_STRATUM_CONFLICT` | Cross-stratum `HOST <-> RUN` interval compatibility gate + QuickXplain `MUS*` |
| Self-contradictory `run_constrained` or conflict with `RUN` | `BLACK_RUN_CONSTRAINED_CONFLICT` | 4th-stratum `RUN_CONSTRAINED` solver + `RUN` union check + QuickXplain `MUS*` |
| Platform selector or compiler toolchain inside `noarch` | `BLACK_NOARCH_ARCH_CONTAMINATION` | Preserved platform-selector check + compiler macro / toolchain blocker |
| External solver resolution violates recipe bounds or unsat | `BLACK_SOLVER_FACTS_UNSAT` | Optional `solver_facts` verification separate from `closure_proven` |
| Cross-scheme version coercion (`rpm` vs `cargo`) | `BLACK_CROSS_SCHEME_COERCION` | Explicit per-package version scheme consistency gate |
| Phantom `BUILD -> RUN` leak or cross-arch `HOST -> BUILD` | `BLACK_PHANTOM_BUILD_TO_RUN_LEAK` / `BLACK_CROSS_ARCH_HOST_IN_BUILD` | Stratum BFS reachability and cross-triple edge verifier |
| Multi-recipe cycle, duplicate producer, or `run_exports` pinch | `BLACK_BUILDOUT_CYCLE` / `BLACK_DUPLICATE_OUTPUT_PRODUCER` / `BLACK_TRANSITIVE_RUN_EXPORTS_PINCH` | Kahn wave stratification + monotone fixed-point propagation + QuickXplain `MUS*` |
| Missing `cp3XXt` freethread pair in multi-recipe buildout | `BLACK_MISSING_FREETHREAD_WAVE_PAIR` | Paired `cp3XX` (`XX >= 13`) -> `cp3XXt` build-wave coverage check |
| Script `eval`, secret echo, network egress, pipe deadlock, `$BUILD_PREFIX` leak, fail-open | `BLACK_SCRIPT_UNSAFE_EVAL_OR_SECRET` / `BLACK_SCRIPT_NETWORK_EGRESS` / `BLACK_SCRIPT_PIPE_DEADLOCK_RISK` / `BLACK_SCRIPT_BUILD_PREFIX_LEAK` / `BLACK_SCRIPT_FAIL_OPEN` | 5-plane zero-regex `O(N)` POSIX/BAT build-script tokenizer |
| 32:1 archive/Zstd bomb, `> 32,768` members, or cap exceeded | `BLACK_DECOMPRESSION_BOMB` | 64 KiB streaming byte, member-count, and ratio fuse across Zstd/DEFLATE/bzip2/zip |
| `../` traversal or archive-escaping symlink (`info-*`/`pkg-*`) | `BLACK_ARCHIVE_LINK_OR_PATH_ESCAPE` | Relative depth tracker across outer ZIP, info tar, and payload tar |
| Build-root leak in UTF-8, UTF-16LE PE, or `.pyc` zlib stream | `BLACK_BUILD_PREFIX_LEAK` | Precompiled BMH dual-encoding scan + inner `.pyc` scan honoring `paths.json` slots |
| Truncated ELF/Mach-O/PE header or UPX-packed binary | `BLACK_MALFORMED_BINARY_HEADER` / `BLACK_PACKED_BINARY` | `#![forbid(unsafe_code)]` checked slice bounds parser + `UPX!` blocker |
| Undeclared static `DT_NEEDED`, dylib, or PE DLL import | `BLACK_UNDECLARED_DYNAMIC_NEED` | Closure check against `Provided U DT_SONAME/LC_ID_DYLIB U Symlinks U SysAllowlist U RunExports` |
| Escaping `$ORIGIN`/`@loader_path` RPATH or undeclared/unbounded `dlopen`/`ctypes` | `BLACK_RPATH_ESCAPE` / `BLACK_SHADOW_DEP_UNDECLARED` / `BLACK_UNBOUNDED_DYNAMIC_LOAD` | Hard-gate RPATH dominance + 4-level constant-folding lattice across `.py`/`.c`/`.rs`/binaries/`.pyc` |
| Free-threaded `cp313t-315t` layout, `abi3`, legacy GIL, missing `Py_mod_gil`, borrowed-ref, or lock-across-import hazard | `BLACK_FREETHREAD_LAYOUT_MISMATCH` / `BLACK_FREETHREAD_ABI3_INCOMPATIBLE` / `BLACK_FREETHREAD_LEGACY_GIL_API` / `BLACK_FREETHREAD_GIL_FALLBACK` / `BLACK_UNSAFE_BORROWED_REF` / `BLACK_LOCK_ACROSS_IMPORT_HAZARD` | 4-plane binary slot/symbol analyzer + indentation/token lock-import disjointness verifier |
| Empty Conda package, compiled extension in `noarch`, or `cp314t` mismatch | `BLACK_CONDA_VARIANT_LAYOUT_MISMATCH` | Conda variant layout verifier (`verify_conda_artifact_variant` / `verify_variant=True`) |
| Non-empty failed build log with no recognized markers or confounded CI axes | `UNPARSED_LOG` / `BLACK_CONFOUNDED_AXES` | Explicit `log_status="UNPARSED_LOG"` fail-closed state + Taguchi `probe_cell` synthesis |
| Dual-build reproducibility divergence or 1-byte `.text`/bytecode tamper | `BLACK_REPRODUCIBILITY_DIVERGENCE` | Idempotent `Q0..Q3` quotient projection + `O(log2 N)` SHA-256 Merkle bisection |
| Editable `.pth` hook, `./src` shadow import, or ELF `st_size`/`VERDEF` drift | `BLACK_SHADOW_IMPORT` / `BLACK_REVDEP_CONTRACT_BREAK` | `os.path.realpath` disjointness + 5-plane SemVer bisimulator |
| Modified `.m4`/binary in tarball, NFC/case collision, or self-approval | `BLACK_XZ_TARBALL_PARITY_DIVERGENCE` / `BLACK_ARCHIVE_PATH_COLLISION` / `BLACK_SELF_APPROVAL_PROBATIO_SEMIPLENA` | Default-deny codegen grammar, pre-Merkle collision scan, two-principal HMAC-SHA256 quorum |

### 3.2 Sysroot, Pip Bridge, Recipe v1, Clobber, and Provenance Coverage

| Failure Vector | Verdict Code | Enforcement Mechanism |
| :--- | :--- | :--- |
| Exceeded glibc/OSX/CUDA/CXXABI floor, wrong arch, or exec stack | `BLACK_GLIBC_FLOOR_EXCEEDED` / `BLACK_EXECUTABLE_STACK` / `BLACK_SUBDIR_ARCH_MISMATCH` | ELF/Mach-O/CUDA header & `PT_GNU_STACK` floor gate (`prove_sysroot`) |
| Tampered `.dist-info/RECORD`, broken entry point, or CFEP-25 drift | `BLACK_RECORD_DIGEST_MISMATCH` / `BLACK_BROKEN_ENTRY_POINT` / `BLACK_CFEP25_PYTHON_MIN_MISMATCH` | SHA-256 `RECORD`, `entry_points.txt`, and `Requires-Dist` bridge (`prove_pip_bridge`) |
| Invalid CEP-13 `recipe.yaml`, CFEP-25 violation, or v0<->v1 drift | `BLACK_RECIPE_V1_CFEP25_VIOLATION` / `BLACK_RECIPE_V1_MIGRATION_DRIFT` | CEP-13 parser, Galois SAT, and v0<->v1 parity prover (`prove_recipe_v1`) |
| Split-output path/case-fold clobber, orphan prefix, or dangling link | `BLACK_PATH_CLOBBER` / `BLACK_CASE_FOLD_CLOBBER` / `BLACK_DANGLING_SPLIT_SYMLINK` | Multi-archive partition disjointness & symlink closure (`prove_clobber`) |
| Patch fuzz/traversal or incomplete/conflicting license attribution | `BLACK_PATCH_FUZZ_OR_DRIFT` / `BLACK_LICENSE_INCOMPLETE` / `BLACK_UNATTRIBUTED_STATIC_BUNDLE` | Zero-fuzz unified diff anchor & license reciprocity audit (`prove_provenance`) |

## 4. References

1. Junker, U. (2004). *QuickXplain: Preferred Explanations and Relaxations for Over-Constrained Problems*. AAAI-04, pp. 167-172.
2. Cousot, P., & Cousot, R. (1977). *Abstract Interpretation: A Unified Lattice Model for Static Analysis of Programs by Construction or Approximation of Fixpoints*. POPL-77, pp. 238-252.
3. Collet, Y., & Kucherawy, M. (2021). *Zstandard Compression and the 'application/zstd' Media Type* (RFC 8878). IETF.
4. Gross, S. et al. (2023). *PEP 703: Making the Global Interpreter Lock Optional in CPython* (`Py_mod_gil`, `PyCriticalSection`).
5. National Vulnerability Database (2024). *CVE-2024-3094: Malicious Code in XZ Utils Upstream Tarballs (`liblzma` / `build-to-host.m4`)*.
6. Reproducible Builds Project. *`SOURCE_DATE_EPOCH` Specification, Version 1.1*. [reproducible-builds.org](https://reproducible-builds.org/specs/source-date-epoch/)
7. System V Application Binary Interface (gABI) & GNU Symbol Versioning (`SHT_GNU_verdef` / `SHT_GNU_versym`).
8. Dharmakirti. *Nyayabindu* (Three-Fold Inferential Sign / *Trairupya*: *paksa*, *sapaksa*, *vipaksa*).
