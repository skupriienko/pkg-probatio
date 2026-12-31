# Architecture Specification

`pkg-probatio` separates polyglot and Conda manifest normalization in Python 3.10-3.14 from deterministic verification in Pure Safe Rust (`#![forbid(unsafe_code)]`, zero external crates, zero `.unwrap()`/`.expect()` in production code, compiled with `opt-level = 3`, `lto = "thin"`, `codegen-units = 1`). Both backends run identical algorithms over canonical JSON IR and emit bit-for-bit identical deterministic `WHITE` pass / `BLACK` fail-closed verdicts, counterexample witnesses, and `probatio-receipt/v2` input-bound `receipt_sha256` digests.

## 1. Layered Module Topology

The package maintains a strictly acyclic 27-module import DAG across Python and Rust:

```text
  contracts.py (<= 4 MiB wire guard, BiDi/NUL pre-gate, canonical JSON, SHA-256, receipt/v2)
       |
       +----------------------------+----------------------------+
       v                            v                            v
  conda_adapter.py           zstd_codec.py               rust_bridge.py
  (CBC, selectors,           (RFC 8878 Zstd:             (persistent --worker-loop
   Jinja2 subset,             3.14+ stdlib fast path,     daemon + single-shot stdio
   optional conda_build       3.10-3.13 Rust/pure         + scrubbed sterile env
   .api.render hook)          RFC 8878 fallback)          + 1:1 Python fallback)
       |                            |                            |
       +------------------+---------+----------------------------+
       |                  |                                      |
       v                  v                                      v
  Layer-3 Verification Engines (15 Python <-> Pure Safe Rust Provers):
    1. recipe_galois.py    <-> rust/src/recipe.rs
    2. payload_closure.py  <-> rust/src/{payload,archive,zstd,inflate}.rs
    3. build_autopsy.py    <-> rust/src/autopsy.rs
    4. revdep_regress.py   <-> rust/src/revdep.rs
    5. release_notary.py   <-> rust/src/notary.rs
    6. dlopen_lattice.py   <-> rust/src/dlopen.rs
    7. freethread_abi.py   <-> rust/src/freethread.rs
    8. wave_pinch.py       <-> rust/src/wave_pinch.rs
    9. script_hermetic.py  <-> rust/src/script.rs
   10. quotient_bisect.py  <-> rust/src/quotient.rs
   11. sysroot_floor.py    <-> rust/src/sysroot_floor.rs
   12. pip_bridge.py       <-> rust/src/pip_bridge.rs
   13. recipe_v1_parity.py <-> rust/src/recipe_v1_parity.rs
   14. split_clobber.py    <-> rust/src/split_clobber.rs
   15. provenance_audit.py <-> rust/src/provenance_audit.rs
       |
       v
  pipeline.py (certify_lifecycle 5-stage core + 10 optional provers -> 8-stage chain + v2 receipt)
       |
       v
  report.py (monochrome #000000/#FFFFFF ASCII, SVG, HTML5 with CSP and escaping)
       |
   +---+-----------+
   v               v
  cli.py          mcp_server.py
  (18 subcmds)    (17 JSON-RPC 2.0 tools, <= 8,000-char wire cap)
```

### 1.1 Persistent `--worker-loop` IPC (`rust/src/main.rs` + `rust_bridge.py`)

To eliminate per-invocation process spawn latency on batch workloads while keeping strict wire and process-isolation bounds:

- **Daemon Mode (`pkg-probatio-worker --worker-loop`)**: Reads newline-delimited canonical JSON lines from `BufReader<Stdin>`, enforces `MAX_STDIN_BYTES` (`4,194,304` bytes) per request line, validates BiDi/NUL safety, returns structured JSON error objects without crashing the loop, and flushes one canonical JSON line per response. Default no-arg single-shot stdio execution remains intact.
- **Thread-Safe Client (`rust_bridge.py`)**: Guards a persistent `subprocess.Popen([worker, "--worker-loop"], stdin=PIPE, stdout=PIPE, stderr=DEVNULL, close_fds=True, env=STERILE_ENV)` behind `threading.Lock`. Reads use non-blocking `selectors.DefaultSelector` timeout enforcement with a `16 MiB` stdout cap, kill and respawn automatically on timeout/EOF/framing desync, auto-restart whenever `(path, st_mtime_ns, st_size)` changes, and register `close_persistent_worker()` via `atexit`.

## 2. Formal Invariants Across the Fifteen Verification Engines

### 2.1 Engine 1: Conda Adapter, 4-Stratum Galois Closure, and QuickXplain `MUS*` (`conda_adapter` + `recipe_galois`)

#### Conda CBC and `meta.yaml` Adapter (`conda_adapter.py`)

`conda_adapter.py` imports only the Python standard library and `pkg_probatio.contracts`. It converts raw Conda feedstocks into canonical IR without executing untrusted recipe code by default:

- **Zero-`eval` Selector and Jinja2 Subset**: An indentation-aware YAML subset parser preserves `# [selector]` comments (including platform selectors inside `noarch` recipes so the purity gate catches them). A memoized (`lru_cache`) recursive-descent evaluator handles `# [selector]` predicates, `{% set %}`, `{% if/elif/else/endif %}`, `{% for %}`, string operators (`~`, `+`, `.replace`, `.split`, `.lower`), filters, `compiler()`, `stdlib()`, `cdt()`, `pin_subpackage()`, and `pin_compatible()`, bounded by `MAX_YAML_DEPTH = 32`, `MAX_EXPR_DEPTH = 48`, `MAX_JINJA_LOOP_ITERS = 256`, `MAX_RENDERED_BYTES = 4 MiB`, and `MAX_VARIANT_COMBINATIONS = 1,024`. Dynamic macros (`load_setup_py_data`, `load_file_regex`, unset `environ.get`) remain unexpanded so `recipe_galois` quarantines them fail-closed.
- **Optional Offline `conda_build.api.render` Integration (`use_conda_build_api=True` / `--conda-build-api`)**: When `conda-build` is installed (zero PyPI dependency when absent), `render_conda_recipe` and `prove_recipe` accept recipe directories, `meta.yaml` files, raw YAML strings, and CBC paths/strings/dicts via an ephemeral `0700`/`0600` temp directory cleaned in `finally:`, suppressing stray stdout/stderr so `--json` CLI/MCP output stays pure JSON.
- **CBC Matrix Expansion**: `load_conda_build_config` evaluates selectors, validates `zip_keys` lengths, and normalizes `pin_run_as_build`. `expand_conda_variants` expands zipped and independent axes deterministically. `convert_conda_matchspec` translates Conda specs like `"3.14.* *_cp314t"` into interval bounds (`>=3.14,<3.15`) plus `build_tags`.

#### 4-Stratum Galois Solver (`recipe_galois.py` / `rust/src/recipe.rs`)

`normalize_recipe_manifest` compiles 16 package grammars (`conda`, `rattler`, `nix`, `homebrew`, `deb`, `rpm`, `apk`, `pep517`, `cargo`, `npm`, `maven`, `cmake`, `meson`, `bazel`, `conan`, `vcpkg`) into a 4-stratum interval hypergraph (`BUILD`, `HOST`, `RUN`, `RUN_CONSTRAINED`). Both Python and Rust expose strictly allowlisted `normalized_ir` keys before hashing.

For every unit (top-level or each non-skipped entry in multi-output `outputs`) and target triple `tau`, the solver verifies:

1. **Macro Totality**: Unexpanded template tokens fail closed as `BLACK_UNRESOLVED_MACRO`.
2. **Dependency Cycles and Cross-Scheme Coercion**: Rejects cyclic edges (`BLACK_DEPENDENCY_CYCLE`) and conflicting version schemes on the same `(stratum, pkg)` (`BLACK_CROSS_SCHEME_COERCION`).
3. **`noarch` Architecture Purity**: Rejects `has_compiler_macro=True`, compiled toolchain packages, and platform-specific selectors inside `noarch: python`/`generic` (`BLACK_NOARCH_ARCH_CONTAMINATION`).
4. **Phantom `BUILD -> RUN` Disjointness and Cross-Compilation Isolation**: Verifies `E(BUILD -> RUN) \ E_explicit = empty` and blocks foreign-architecture `HOST -> BUILD` or `BUILD -> HOST` execution edges when `tau != build_triple` (`BLACK_CROSS_ARCH_HOST_IN_BUILD`).
5. **Galois Closure (`strong`, `weak`, `noarch`) and `ignore_run_exports`**: `strong` exports from `BUILD` inject bounds into `HOST` and `RUN`; `weak` exports from `HOST` inject bounds into `RUN`; `ignore_run_exports` and `ignore_run_exports_from` suppress matching exports cleanly.
6. **Zero-Clone QuickXplain `MUS*`, `RUN_CONSTRAINED`, and Cross-Stratum `HOST <-> RUN`**: Ecosystem-tagged version tuples evaluate same-stratum intervals (`BLACK_UNSATISFIABLE_INTERVALS`), `RUN_CONSTRAINED` compatibility (`BLACK_RUN_CONSTRAINED_CONFLICT`), and `HOST <-> RUN` overlap (`BLACK_CROSS_STRATUM_CONFLICT`). Index-slice QuickXplain (`PreparedClause`, `CmpOp`, `SatScratch`) isolates minimal `MUS*` in `O(k log(n/k))` checks without recursive deep clones.
7. **Optional External `solver_facts` Verification**: Verifies caller-supplied solver resolutions against active stratum bounds (`BLACK_SOLVER_FACTS_UNSAT`) while keeping `witness["closure_proven"] = True` distinct from solver compatibility.

### 2.2 Engine 2: Native Archive/Codec Stack, Relocation, and Binary Closure (`zstd_codec` + `payload_closure`)

- **Zero-Dependency RFC 1951/1950/1952 & RFC 8878 Codecs (`rust/src/inflate.rs`, `rust/src/zstd.rs`, `zstd_codec.py`)**: Pure Safe Rust DEFLATE/Zlib/Gzip/`.pyc` decompressor (`inflate.rs`) and RFC 8878 Zstandard decompressor (`zstd.rs`, with XXH64 checksums, header `Frame_Content_Size` and 128 MiB `Window_Descriptor` caps, and mid-stream bomb fuses). Python 3.14+ uses stdlib `compression.zstd` streaming; Python 3.10-3.13 dispatches to Rust (`cmd: "decompress_zstd"`) with `decompress_zstd_pure` fallback.
- **Direct Rust `archive_path` Loading (`rust/src/archive.rs` + `rust/src/payload.rs`)**: Non-bz2/non-xz file paths (`.conda` v2, `.tar.zst`, `.tar.gz`/`.tgz`, `.tar` ustar/PAX/GNU, `.whl`/`.zip` with `RECORD`, `.deb`) stream directly inside Pure Safe Rust with zero Python unpacking and zero temp arena writes. Legacy `.tar.bz2`/`.tar.xz` and raw byte streams use atomic `0600` ephemeral arenas (`probatio_arena_*`, configurable up to `1 GiB`).
- **Auto-Derived Conda Metadata & Precompiled BMH Prefix Scan**: Extracts `info/paths.json` digests and exact byte-offset `relocation_slots` (`prefix_placeholder` + `info/has_prefix`), maps `info/index.json` `depends` to shared-lib exports, selects `subdir`-aware system allowlists, precompiles Boyer-Moore-Horspool tables for UTF-8 and UTF-16LE slash/backslash prefix variants, and scans inner `.pyc` zlib streams.
- **Intra-Archive `DT_SONAME`, `LC_ID_DYLIB`, and Symlink Closure**: Pre-pass harvests non-escaping file/symlink/hardlink basenames, ELF `DT_SONAME`, and Mach-O `LC_ID_DYLIB` before auditing ELF/Mach-O/PE dynamic imports (`BLACK_UNDECLARED_DYNAMIC_NEED`, `BLACK_MALFORMED_BINARY_HEADER`, `BLACK_PACKED_BINARY`).
- **`"conda"` vs `"strict"` Normal-Form Profiles & Variant Verifier**: `"conda"` profile validates modes/order/mtime/digests and computes a mode-normalized `normal_form_sha256` matching the strict canonical quotient (`canonicalize_archive_with_receipt`). `verify_conda_artifact_variant` (`verify_variant=True`) catches empty packages, `noarch` compiled extensions, and `cp3XXt`/`cp3XX` layout mismatches (`BLACK_CONDA_VARIANT_LAYOUT_MISMATCH`).

### 2.3 Engine 3: Linear `O(V)` Build Autopsy and Dharmakirti *Trairupya* (`build_autopsy`)

- **Five Diagnostic Grammars**: Zero-regex `O(N)` ANSI/BiDi sanitizer and line classifier covering C/C++/Rust/Make/Ninja, pip PEP 517 (`BackendUnavailable`, wheel-build wrappers), Python exceptions, Conda-Build errors, `LibMambaUnsatisfiableError` UTF-8 box-drawing conflict trees (`solver_conflicts`), and structured JSON `events`.
- **Linear `O(V)` Root-DAG Filtering & Direct Rust `log_path` Windowing**: Single-pass producer map isolates `in_degree == 0` roots in linear time. Plain log files pass `log_path` directly to `rust/src/autopsy.rs` with `S_ISREG` checks, TOCTOU-safe `.take(max_log_bytes + 1)` (default 64 MiB), NUL rejection, and deterministic head+diagnostics+tail windowing under 4 MiB (`window_build_log`).
- **Explicit `UNPARSED_LOG` & Taguchi Probes**: Distinguishes `WHITE_CLEAN_BUILD_LOG` (`build_succeeded=True`) from `BLACK` / `UNPARSED_LOG`. Across CI matrix cells, proves minimal *Trairupya* conjunctions (arity <= 3), rejects flaky contradictions (`BLACK_NON_DETERMINISTIC_CELL`), and synthesizes orthogonal `probe_cell` coordinates on `BLACK_CONFOUNDED_AXES`.

### 2.4 Engine 4: Sterile-Install Isolation and 5-Plane Revdep Bisimulation (`revdep_regress`)

`_collect_trace_paths` resolves `source_dir`, `installed_prefix`, `cwd`, `sys.path`, loader env vars, `.pth` entries, and opened files via `os.path.realpath`, rejecting source-tree overlap or executable `.pth` `import` hooks (`BLACK_SHADOW_IMPORT`). `diff_5planes` bisimulates `abi` (SONAME, `st_size`, binding, type, GNU `VERDEF`), `cli` (paired with hardened `probe_cli_surface`), `api`, `pkgconfig_cmake`, and `entrypoints` against downstream consumer demands.

### 2.5 Engine 5: Anti-XZ Release Notary and `Probatio Plena` Quorum (`release_notary`)

Rejects duplicate, Unicode NFC/NFD, and case-folded path collisions (`BLACK_ARCHIVE_PATH_COLLISION`), enforces default-deny VCS-vs-tarball parity blocking unattested `.m4`, build-script, and binary divergences (`BLACK_XZ_TARBALL_PARITY_DIVERGENCE`), validates the 8-stage SHA-256 hash chain `H_1..H_8`, and verifies constant-time HMAC-SHA256 two-principal approval tokens (`builder_id != approver_id`, `builder_key_fp != approver_key_fp`).

### 2.6 Engine 6: Dynamic-Loader & RPATH-Lattice Closure (`dlopen_lattice` / `rust/src/dlopen.rs`)

Statically closes dynamic library loading across four artifact planes using a 4-level constant-folding lattice (`Bottom`, `Const(s)`, `PrefixSet(prefixes)`, `Top`):

1. **Python Sources (`*.py`)**: Tracks local constants, tuple/list literal sets, and prefix concatenations/f-strings flowing into `ctypes.CDLL`/`WinDLL`/`PyDLL`/`OleDLL`, `LoadLibrary`, `find_library`, and `ffi.dlopen`.
2. **C/C++/Rust Sources (`*.c`/`*.cc`/`*.cpp`/`*.h`/`*.rs`)**: Extracts arguments to `dlopen`, `dlmopen`, `LoadLibraryA/W/ExA/ExW`, and `Library::new`.
3. **Compiled Binaries (ELF/Mach-O/PE)**: Inspects binaries importing `dlopen`/`dlmopen`/`_dlopen`/`LoadLibrary*`, extracting `DT_RPATH`/`DT_RUNPATH`/`LC_RPATH` and `.rodata`/`__cstring`/`.rdata` shared-library string literals (emitting `Top` if imported with zero static candidates).
4. **`.pyc` Payloads**: Scans extracted inner zlib streams combining loader calls with shared-library literals.

- **Hard Security Dominance Gate**: External `arena_path`, non-regular files, BiDi/NUL, archive bombs, link escapes, malformed binary headers, and `$ORIGIN`/`${ORIGIN}`/`@loader_path`/`@executable_path` RPATH entries escaping the archive root (`BLACK_RPATH_ESCAPE`) always fail closed and cannot be bypassed by `dlopen_allowlist`, `allow_top_patterns`, or `exclude_tests` (`--exclude-tests`, which skips callsite extraction on shipped test files while keeping all security gates active). Unresolved concrete candidates return `BLACK_SHADOW_DEP_UNDECLARED`, unallowlisted `Top` returns `BLACK_UNBOUNDED_DYNAMIC_LOAD`, else `WHITE_DLOPEN_CLOSED`.

### 2.7 Engine 7: Python Free-Threaded ABI & Lock-Order Safety (`freethread_abi` / `rust/src/freethread.rs`)

Audits free-threaded Python packages (`cp313t`/`cp314t`/`cp315t`) identically in Python and Pure Safe Rust across four planes:

1. **ABI & Layout Alignment**: Rejects GIL extension tags or `lib/python3.XX/site-packages` inside free-threaded targets (`BLACK_FREETHREAD_LAYOUT_MISMATCH`) and blocks `abi3` extensions unless tagged `abi3t` with `allow_pep803_abi3t=True` (`BLACK_FREETHREAD_ABI3_INCOMPATIBLE`).
2. **C-Extension GIL Slot & Legacy API Audit**: Rejects legacy GIL APIs (`PyEval_InitThreads`, `PyEval_AcquireLock`, `PyEval_ReleaseLock` -> `BLACK_FREETHREAD_LEGACY_GIL_API`) and requires either `PyUnstable_Module_SetGIL` or PEP 489/703 `PyModuleDef_Slot` `{slot=4 (Py_mod_gil), value=1 (Py_MOD_GIL_NOT_USED)}` without `{slot=4, value=0}` (`BLACK_FREETHREAD_GIL_FALLBACK`).
3. **Borrowed-Reference C-API Check**: Flags unmitigated `PyDict_GetItem*`, `PyList_GetItem`, `PyTuple_GetItem`, and `PyWeakref_GetObject` unless paired with PEP 703 critical-section/strong-ref APIs (`PyCriticalSection_Begin`, `PyDict_GetItemRef`, `PyMutex_Lock`) or `allow_borrowed_ref_apis=True` (`BLACK_UNSAFE_BORROWED_REF`).
4. **Lock-Across-Import Analyzer**: Deterministic indentation/token analyzer (identical in Python and Rust without version-dependent AST dumps) detecting `import`, `from ... import`, `importlib.import_module`, `__import__`, or same-file importing helpers inside `with <lock>:` or `<lock>.acquire()..release()` scopes (`BLACK_LOCK_ACROSS_IMPORT_HAZARD`).

### 2.8 Engine 8: Multi-Recipe Build-Wave & `run_exports` Fixed-Point Pinch (`wave_pinch` / `rust/src/wave_pinch.rs`)

Validates whole multi-recipe buildouts (directories of `meta.yaml` feedstocks, lists, or manifests up to `MAX_BUILDOUT_RECIPES = 1,024` -> `BLACK_WAVE_BUDGET_EXCEEDED`):

- Rejects duplicate output producers (`BLACK_DUPLICATE_OUTPUT_PRODUCER`).
- Builds intra-buildout dependency graphs (honoring `bootstrap_seeds` to break intentional bootstrap cycles), catches cycles with lexicographically minimal cycle witnesses (`BLACK_BUILDOUT_CYCLE`), and stratifies into deterministic sorted Kahn parallel waves (`waves: list[list[str]]`).
- Runs monotone least-fixed-point propagation of `strong`/`weak`/`noarch` `run_exports` and shared upstream host-to-run constraints across waves (honoring `ignore_run_exports`/`ignore_run_exports_from`), invoking QuickXplain to isolate `BLACK_TRANSITIVE_RUN_EXPORTS_PINCH` with `pinched_recipe`, `pinched_package`, `wave_index`, `propagation_chain`, and `mus`.
- Optionally enforces paired `cp3XX` (`XX >= 13`) -> `cp3XXt` variant coverage across the buildout (`require_freethread_pairs=True` -> `BLACK_MISSING_FREETHREAD_WAVE_PAIR`), else `WHITE_WAVES_PINCH_FREE`.

### 2.9 Engine 9: Build-Script Hermeticity (`script_hermetic` / `rust/src/script.rs`)

Runs a zero-regex `O(N)` quote- and comment-aware tokenizer across POSIX `build.sh`, Windows `bld.bat`, and inline `meta.yaml` `build.script` commands (bounded at `MAX_SCRIPT_BYTES = 1,048,576` bytes with `S_ISREG` guards), evaluating five planes in strict priority order:

1. `CWE78_AND_SECRET_HYGIENE` (`BLACK_SCRIPT_UNSAFE_EVAL_OR_SECRET`): `eval`, unquoted destructive `rm -rf /` or `rm -rf $VAR/`, bare `env`/`printenv`, or echoing secret variable names.
2. `OFFLINE_NETWORK_HERMETICITY` (`BLACK_SCRIPT_NETWORK_EGRESS`, unless `allow_network=True`): `curl`/`wget`/`aria2c`/`git clone|fetch|pull`/`Invoke-WebRequest`, `pip install` missing `--no-deps` + (`--no-build-isolation` or `--no-index`), online `cargo`/`npm`/`yarn`/`pnpm`/`go` invocations.
3. `PIPE_DEADLOCK_AND_BUFFERED_RUNNER` (`BLACK_SCRIPT_PIPE_DEADLOCK_RISK`): `conda run` without `--no-capture-output`, single-process bidirectional `mkfifo` without backgrounding, or `.wait()` before reading piped stdout/stderr.
4. `BUILD_PREFIX_QUARANTINE` (`BLACK_SCRIPT_BUILD_PREFIX_LEAK`): copying/linking from `$BUILD_PREFIX`/`%BUILD_PREFIX%` into `$PREFIX`/`$SP_DIR` or embedding `$BUILD_PREFIX` in `-Wl,-rpath`/`INSTALL_RPATH`.
5. `FAIL_CLOSED_EXIT_DISCIPLINE` (`BLACK_SCRIPT_FAIL_OPEN`): POSIX pipelines without `pipefail`, multi-command scripts without `set -e`, `|| true` masking primary build commands, or Windows `bat` build commands lacking `if errorlevel 1 exit` / `|| exit /b`.

### 2.10 Engine 10: 4-Stratum Quotient-Normal-Form Dual-Build Bisector (`quotient_bisect` / `rust/src/quotient.rs`)

Compares two builds (`left` and `right`, preserving untouched `raw_sha256_left` and `raw_sha256_right`) across a strictly idempotent (`Q_k(Q_k(A)) == Q_k(A)`) 4-stratum quotient tower (`project_quotient_stratum`):

- **`Q0`**: Raw container SHA-256.
- **`Q1`**: Sorted member paths, `uid=gid=mtime=0`, normalized modes (`0o777` symlink, `0o755` executable, `0o644` regular).
- **`Q2`**: `Q1` plus UTF-8/UTF-16LE build prefixes and Conda `prefix_placeholder` normalized to `<PROBATIO_BUILD_ROOT>`, `.pyc` `[4..16]` PEP 552 header zeroed (bytecode `[16..]` verbatim), ELF `.debug_*`/`.zdebug_*`/`.gnu_debuglink`/`.note.gnu.build-id`/`.comment` zeroed, PE COFF `TimeDateStamp` & `CheckSum` zeroed, Mach-O `__DWARF` & `LC_UUID` (plus `LC_CODE_SIGNATURE` when `ignore_code_signatures=True`) zeroed.
- **`Q3`**: `Q2` plus Conda `info/{index,about,paths}.json` volatile timestamp normalization and canonical semantic section digest projection (ELF `SHF_ALLOC` excluding build-id/comment, PE `.text`/`.rdata`/`.data`/`.idata`/`.edata`, Mach-O `__TEXT,*`/`__DATA*,*`), guaranteeing 0% tamper leakage on any 1-byte code/data/bytecode mutation.

Balanced binary SHA-256 Merkle trees at `Q1..Q3` run top-down `O(log2 N)` bisection (`bisection_steps <= ceil(log2(max(N, 1))) + 1`) to isolate `(equivalent_at_stratum, divergence_stratum, cause_class, member_path, section_name, first_divergent_offset, bisection_steps)` and evaluate `policy` (`strict_q0`, `allow_q1`, `allow_q2`, `semantic_q3`) into `WHITE_REPRODUCIBLE_AT_Q0..Q3` or `BLACK_REPRODUCIBILITY_DIVERGENCE`.

### 2.11 Engine 11: Binary Sysroot Floor & Stack Safety (`sysroot_floor` / `rust/src/sysroot_floor.rs`)

`prove_sysroot` inspects ELF (`GLIBC_*` / `CXXABI_*` versioned symbols, `PT_GNU_STACK` flags, ELF `e_machine`), Mach-O (`LC_BUILD_VERSION` / `LC_VERSION_MIN_MACOSX` SDK floors, CPU type), and CUDA fatbin/PTX SM architecture tags against `declared_glibc`, `declared_osx`, `declared_cuda`, `declared_cxxabi`, and `target_subdir` (`BLACK_GLIBC_FLOOR_EXCEEDED`, `BLACK_OSX_SDK_FLOOR_EXCEEDED`, `BLACK_CUDA_ARCH_FLOOR_MISMATCH`, `BLACK_CXXABI_FLOOR_EXCEEDED`, `BLACK_EXECUTABLE_STACK`, `BLACK_SUBDIR_ARCH_MISMATCH`).

### 2.12 Engine 12: Conda-Pip Metadata Bridge (`pip_bridge` / `rust/src/pip_bridge.rs`)

`prove_pip_bridge` bridges Conda `info/index.json` metadata and `.dist-info/` wheel metadata inside an archive: verifying `METADATA`/`WHEEL` presence (`BLACK_ORPHAN_DIST_INFO`), `.dist-info/RECORD` SHA-256 digests (`BLACK_RECORD_DIGEST_MISMATCH`), `entry_points.txt` module/object targets (`BLACK_BROKEN_ENTRY_POINT`), `Requires-Dist` against Conda `depends` with optional `name_aliases` (`BLACK_PIP_CONDA_DEP_MISMATCH`), `noarch` wheel tags (`BLACK_NOARCH_WHEEL_TAG`), and CFEP-25 `python_min` alignment (`BLACK_CFEP25_PYTHON_MIN_MISMATCH`).

### 2.13 Engine 13: CEP-13 `recipe.yaml` (v1) & CFEP-25 Parity (`recipe_v1_parity` / `rust/src/recipe_v1_parity.rs`)

`prove_recipe_v1` parses CEP-13 `recipe.yaml` (`schema_version: 1`, `context`, `${{ ... }}` expressions, `if/then/else` branches), enforces schema and context totality (`BLACK_RECIPE_V1_SCHEMA_INVALID`, `BLACK_RECIPE_V1_UNDEFINED_CONTEXT`), checks CFEP-25 `python_min` compliance (`BLACK_RECIPE_V1_CFEP25_VIOLATION`), runs Galois SAT closure across `platforms` (`BLACK_RECIPE_V1_UNSAT_CONSTRAINTS`), and optionally proves v0 `meta.yaml` <-> v1 parity (`BLACK_RECIPE_V1_MIGRATION_DRIFT`).

### 2.14 Engine 14: Split-Output Clobber & Symlink Closure (`split_clobber` / `rust/src/split_clobber.rs`)

`prove_clobber` audits multi-output archive sets for exact path collisions (`BLACK_PATH_CLOBBER`), case-folded collisions on case-insensitive filesystems (`BLACK_CASE_FOLD_CLOBBER`), orphan `prefix_files` not covered by any output (`BLACK_ORPHAN_PREFIX_FILES`), and dangling split-output symlinks (`BLACK_DANGLING_SPLIT_SYMLINK`) while honoring `ignore_globs`.

### 2.15 Engine 15: Zero-Fuzz Patch & License Provenance (`provenance_audit` / `rust/src/provenance_audit.rs`)

`prove_provenance` enforces archive safety (`BLACK_UNSAFE_MEMBER_PATH`, `BLACK_ESCAPING_LINK`), zero-fuzz unified diff patch anchoring against `source_files` and `disk_patch_names` (`BLACK_PATCH_FUZZ_OR_DRIFT`, `BLACK_PATCH_PATH_TRAVERSAL`, `BLACK_UNREFERENCED_PATCH`), license completeness and reciprocity (`BLACK_LICENSE_INCOMPLETE`, `BLACK_LICENSE_RECIPROCITY_CONFLICT`), and static-bundle attribution (`BLACK_UNATTRIBUTED_STATIC_BUNDLE`).

## 3. Wire Boundaries, Input-Bound Receipts (`probatio-receipt/v2`), and Determinism

- **4 MiB JSON Wire Fuse + Direct Rust File Streaming**: The persistent Rust worker stdio boundary and MCP server cap JSON envelopes at `4,194,304` bytes. Archive and log provers (`prove_payload`, `prove_dlopen`, `prove_freethread`, `bisect_builds`, `prove_sysroot`, `prove_pip_bridge`, `prove_clobber`, `prove_provenance`, `autopsy_build`) pass file paths directly to Rust (`archive_path` / `log_path`), while legacy `.tar.bz2`/`.tar.xz` and raw byte streams use atomic `0600` ephemeral files (`probatio_arena_*` / `probatio_qarc_*`, up to 1 GiB configurable).
- **8,000-Character MCP Ceiling**: `mcp_server._compact_wire_payload` compacts oversized tool responses across all 17 tools below `8,000` characters while retaining `schema_version`, `input_sha256`, `verdict`, `reason_code`, `receipt_sha256`, and engine-specific summary keys.
- **Input-Bound `probatio-receipt/v2`**: All 15 engines and `certify_lifecycle` embed `"schema_version": "probatio-receipt/v2"` and `"input_sha256"` (plus `"artifact_sha256"` on archive/notary checks) before hashing `receipt_sha256`. Default 5-stage `certify_lifecycle` bundles preserve bit-for-bit identical digests while optional `dlopen`, `freethread`, `waves`, `script`, `bisect`, `sysroot`, `pip_bridge`, `recipe_v1`, `clobber`, and `provenance` stages fold cleanly into extended lifecycle proofs.
