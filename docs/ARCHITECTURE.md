# Architecture Specification

`pkg-probatio` separates polyglot manifest normalization in Python 3.10+ from deterministic verification in Pure Safe Rust (`#![forbid(unsafe_code)]`, zero crates). Both backends run identical algorithms over canonical JSON IR and emit identical verdicts, witnesses, and `receipt_sha256` digests.

## 1. Layered Module Topology

The package maintains an acyclic import DAG with cyclomatic complexity at most 10 per function across Python and Rust:

```text
  contracts.py (<= 4 MiB guard, BiDi/NUL pre-gate, canonical JSON, SHA-256)
       |
       v
  rust_bridge.py (shell=False stdio worker bridge + 1:1 Python fallback registry)
       |
       +--> recipe_galois.py   <--> rust/src/recipe.rs
       +--> payload_closure.py <--> rust/src/payload.rs
       +--> build_autopsy.py   <--> rust/src/autopsy.rs
       +--> revdep_regress.py  <--> rust/src/revdep.rs
       +--> release_notary.py  <--> rust/src/notary.rs
                 |
                 v
            pipeline.py (certify_lifecycle 5-module -> 8-stage chain)
                 |
                 v
            report.py (monochrome #000000/#FFFFFF ASCII, SVG, HTML5)
                 |
           +-----+-----+
           v           v
        cli.py    mcp_server.py (7 JSON-RPC 2.0 tools, <= 8,000-char wire cap)
```

## 2. Formal Invariants Across the Five Engines

### 2.1 GREEN Anchor: 3-Stratum Galois Closure and QuickXplain `MUS*` (`recipe_galois`)

`normalize_recipe_manifest` compiles 16 package grammars into a 3-stratum interval hypergraph over `BUILD`, `HOST`, and `RUN`. Supported grammars cover `conda`, `rattler`, `nix`, `homebrew`, `deb`, `rpm`, `apk`, `pep517`, `cargo`, `npm`, `maven`, `cmake`, `meson`, `bazel`, `conan`, and `vcpkg`.

For every target triple `tau` in `target_triples`, the solver verifies four algebraic conditions:

1. **Macro Totality**: Unexpanded template tokens (`{{ ... }}`, `${{ ... }}`, `%{...}`, `%lua:`, `environ.get`) fail closed as `BLACK_UNRESOLVED_MACRO`. Static selectors expand deterministically across every declared target triple.
2. **Phantom `BUILD -> RUN` Disjointness**: Breadth-first reachability over non-allowlisted edges verifies `E(BUILD -> RUN) \ E_explicit = empty`.
3. **Cross-Compilation Isolation**: Whenever `tau != build_triple`, the solver blocks `HOST -> BUILD` edges and `BUILD -> HOST` execution edges (`BLACK_CROSS_ARCH_HOST_IN_BUILD`).
4. **Galois Closure and QuickXplain `MUS*`**: Each `HOST` `run_exports` entry injects lower and upper ABI bounds into `RUN`. Ecosystem-tagged version tuples `(epoch, segments, pre_rank, pre_label, pre_num)` block silent cross-scheme coercion. On conflict, QuickXplain isolates a Minimal Unsatisfiable Subset `MUS*` in `O(k log(n/k))` checks. Deleting any single clause from `MUS*` restores satisfiability.

### 2.2 BLUE-1: Hermetic Archive Relocation and Binary Closure (`payload_closure`)

`load_archive_members` streams `.whl`, `.zip`, `.tar`, `.tar.gz`, `.tgz`, `.deb`, and `.conda` archives in 64 KiB blocks without disk writes:

- **Bomb and Escape Guards**: Decompression aborts mid-stream above 64 MiB or above a 32:1 expansion ratio (`BLACK_DECOMPRESSION_BOMB`). Path checks block root paths, drive letters, `..` segments, and archive-escaping links.
- **Dual-Encoding and `.pyc` Scan**: The scanner checks slash and backslash variants of each build prefix in UTF-8 and UTF-16LE. It inspects both raw member bytes and inner `.pyc` zlib constant streams while skipping registered null-padded relocation slots.
- **Bounds-Safe Binary Parsing**: Checked slice bounds parse 32-bit and 64-bit ELF `PT_DYNAMIC`, Mach-O `LC_LOAD_DYLIB`, and Windows PE `.idata` tables. Truncated headers return `BLACK_MALFORMED_BINARY_HEADER` with zero panics, and `UPX!` binaries return `BLACK_PACKED_BINARY`. Every dynamic need must match `Provided(A) U SysAllowlist U DeclaredRunExports`.
- **Canonical Normal Form**: Verifies sorted entry order, `uid == 0`, `gid == 0`, `0644`/`0755` modes, `mtime <= source_date_epoch`, and manifest digests.

### 2.3 BLUE-2: Linear-Time Build-Log DAG and Dharmakirti *Trairupya* (`build_autopsy`)

`sanitize_build_log` runs a zero-regex `O(N)` character state machine. It strips ANSI CSI or OSC escapes and Unicode BiDi controls while counting stripped tokens. The line classifier collapses C++ template instantiation notes in `O(1)` time per line. It tracks per-job targets and links producer errors to downstream missing-artifact cascades so `in_degree == 0` nodes expose primary root causes.

Across failing `S_fail` and passing `S_pass` CI matrix cells, the solver evaluates conjunctions `phi` of up to 3 literals:

- **Contradiction Gate**: Identical coordinates in both `S_fail` and `S_pass` return `BLACK_NON_DETERMINISTIC_CELL`.
- **Dharmakirti *Trairupya***: Candidate `phi` holds across all `S_fail` (*sapaksa*), matches zero `S_pass` (*vipaksa* empty), and has no valid proper subset.
- **Taguchi Probe Synthesis**: Tied minimal conjunctions return `BLACK_CONFOUNDED_AXES`. The solver then synthesizes an unseen `probe_cell` that splits tied candidates at minimal Hamming distance.

### 2.4 BLUE-3: Sterile Arena and 5-Plane Revdep Bisimulation (`revdep_regress`)

`_collect_trace_paths` resolves `source_dir`, `installed_prefix`, `cwd`, `sys.path`, loader environment paths, `.pth` entries, and opened files via `os.path.realpath`. Any overlap with `realpath(source_dir)` or executable `import` hook inside a `.pth` file returns `BLACK_SHADOW_IMPORT`.

`diff_5planes` evaluates a reflexive, transitive simulation preorder across five contract planes:

1. **ABI**: ELF SONAME, symbol presence, `st_size` layout size, binding, type, and GNU `VERDEF` version tags.
2. **CLI**: Subcommands, required flags, and exit codes, paired with `probe_cli_surface` (`shell=False`, `stdin=DEVNULL`, sterile environment, 5-second timeout).
3. **Public API**: Qualified module export signatures.
4. **pkg-config and CMake**: `.pc` flags, variables, and imported CMake targets.
5. **Entrypoints**: Console script and plugin group targets.

### 2.5 BLUE-4: Anti-XZ Release Notary and `Probatio Plena` Quorum (`release_notary`)

`notarize_release` guards promotion from source control to distribution channels:

- **Collision Gate**: Rejects duplicate paths, Unicode NFC/NFD collisions, and case-folded collisions (`BLACK_ARCHIVE_PATH_COLLISION`) before building Merkle trees.
- **VCS-vs-Tarball Parity**: Compares every tarball member against the VCS tree. Default-deny rules block unattested `.m4`, `configure`, `Makefile*`, `CMakeLists.txt`, `build.rs`, `setup.py`, script, or binary blob divergences (`BLACK_XZ_TARBALL_PARITY_DIVERGENCE`). Only non-binary declarative metadata (`PKG-INFO`, `.git_archival.txt`, `.cargo_vcs_info.json`) or hash-pinned `attested_codegen` entries pass.
- **8-Stage Hash Chain**: Verifies `H_k = SHA256(H_{k-1} | stage_k | payload_k)` across all 8 canonical lifecycle stages.
- **Two-Principal Quorum**: Enforces `builder_id != approver_id`, `builder_key_fp != approver_key_fp`, monotonic channel order `local < staging < rc < stable`, and expiry bounds. Constant-time HMAC-SHA256 verification binds `(pkg_name, version, artifact_sha256, H_7, src_channel, dst_channel, expiry_epoch, approver_id, approver_key_fp)`.

## 3. Wire Boundaries and Determinism

- **4 MiB Wire Fuse**: All entry points cap structured payloads and stdin streams at `4,194,304` bytes.
- **8,000-Character MCP Ceiling**: `mcp_server._compact_wire_payload` compacts oversized tool responses below `8,000` characters while keeping `verdict` and `receipt_sha256`.
- **Canonical Receipts**: Rust and Python serialize sorted compact ASCII JSON and compute identical FIPS 180-4 `receipt_sha256` digests.
