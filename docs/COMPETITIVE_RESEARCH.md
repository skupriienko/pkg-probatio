# Competitive Research and Threat Coverage

Package ecosystems split verification across disconnected linters, single-OS binary repair scripts, and post-hoc vulnerability scanners. `pkg-probatio` unifies recipe algebra, binary archive closure, build-log DAGs, sterile revdep bisimulation, and anti-XZ notarization in one zero-dependency engine.

## 1. Landscape Comparison Matrix

| Tool / Ecosystem | Polyglot 3-Stratum Galois + `MUS*` | Zero-Exec UTF-8/16/`.pyc` + ELF/Mach-O/PE Closure | Build-Log DAG + CI Matrix *Trairupya* | Sterile `.pth` Guard + 5-Plane Revdep Bisim | Anti-XZ VCS-vs-Tarball Parity + 8-Stage Quorum | Zero-Dep Python + `#![forbid(unsafe_code)]` Rust |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **`pkg-probatio`** | **Yes (16 grammars)** | **Yes** | **Yes (with Taguchi probe)** | **Yes** | **Yes** | **Yes (0 crates / 0 PyPI deps)** |
| `conda-smithy` / `conda-verify` | Conda-only lint heuristics | Partial ASCII prefix check | No | No | No | No (Python dependency tree) |
| `rattler-build` | Conda/Rattler solver | Relocation during build | No | No | No | Rust with external crate graph |
| `auditwheel` / `delocate` / `delvewheel` | No | Single-OS wheel repair (`ldd`/`otool`) | No | No | No | No (`pyelftools` / OS tools) |
| `rpmlint` / `lintian` / `namcap` | Distro-specific rules | Single-format `.rpm`/`.deb`/`.pkg` | No | No | No | No (Perl/Python/system binaries) |
| `diffoscope` | No | Diffs two archives via external tools | No | No | Manual diff only; no macro grammar or quorum | No (dozens of external CLI tools) |
| `libabigail` (`abidiff`) | No | ELF DWARF/CTF only | No | ABI plane only (no CLI/CMake/`.pth`) | No | C++ with `libdw`/`libelf` |
| `in-toto` / `SLSA` verifiers | No | Digest attestation only | No | No | Provenance layout; no built-in `.m4`/NFC diff | External crypto and protobuf deps |

## 2. Structural Gaps in Existing Toolchains

### 2.1 Single-Ecosystem Linters vs 3-Stratum Galois Closure

`lintian`, `rpmlint`, and `conda-smithy` check syntax rules for one packaging format at a time. None of them compile `BUILD`, `HOST`, and `RUN` strata into one interval hypergraph across 16 package ecosystems. When cross-compilation or `run_exports` bounds conflict, traditional SAT solvers emit long conflict traces. `pkg-probatio` extracts a guaranteed minimal QuickXplain `MUS*` alongside explicit `BUILD -> RUN` or `HOST -> BUILD` witness paths.

### 2.2 Dynamic Loader Execution vs Zero-Execution Binary Parsing

`auditwheel` and `ldd` wrappers inspect Linux libraries by invoking dynamic loader paths or host utilities. Teams must also maintain separate tools (`delocate` on macOS and `delvewheel` on Windows) for each platform. Executing `ldd` on untrusted binaries introduces code-execution risk. Naive ASCII grep also misses UTF-16LE paths inside PE `.rdata` tables and build prefixes compressed inside `.pyc` files. `pkg-probatio` parses ELF, Mach-O, and PE headers directly in memory with checked slice bounds under `#![forbid(unsafe_code)]`.

### 2.3 Regex Log Scrapers vs Causal Error DAGs and *Trairupya*

CI log bots typically grep for `error:` and return cascading `subcommand failed` messages or C++ template instantiation notes. Sparse CI matrices also confound operating system, CPU architecture, and compiler axes. `pkg-probatio` strips ANSI and BiDi controls in linear time and isolates `in_degree == 0` producer-consumer error roots. It then tests Dharmakirti's *Trairupya* conditions across matrix cells and synthesizes an orthogonal Taguchi probe cell whenever axes covary.

### 2.4 Source-Checkout Shadow Imports vs Sterile 5-Plane Bisimulation

Packages often pass `pytest` or `ctest` in CI while broken in production. Editable `.pth` files, symlinks, or `PYTHONPATH=.` silently resolve imports from `./src` instead of the installed artifact. Single-plane tools like `abidiff` inspect only ELF DWARF data, whereas AST tools check only Python signatures. `pkg-probatio` blocks `.pth` and `realpath` shadow imports first. It then bisimulates `abi` (`st_size` and `VERDEF`), `cli`, `api`, `pkgconfig_cmake`, and `entrypoints` against downstream consumer demand slices.

### 2.5 CVE-2024-3094 (XZ Utils) and Tarball-vs-VCS Drift

The March 2024 XZ Utils attack (`CVE-2024-3094`) exploited drift between clean Git commits and release tarballs. A modified `m4/build-to-host.m4` macro inside the release tarball extracted backdoor stages from binary test blobs absent from Git review. Standard checksum signing signs whatever archive the build host emits. `pkg-probatio` checks raw archive entries before deduplication and blocks duplicate, case-folded, and Unicode NFC/NFD path collisions. It rejects unattested `.m4`, script, and binary divergences with byte-offset witnesses and requires distinct key fingerprints (`builder_key_fp != approver_key_fp`).

## 3. Threat and Failure-Mode Coverage

| Failure Vector | Verdict Code | Enforcement Mechanism |
| :--- | :--- | :--- |
| Unexpanded Jinja/Nix/RPM dynamic macro in recipe | `BLACK_UNRESOLVED_MACRO` | Pre-solve static macro scanner + selector truth-table expansion |
| Epoch or prerelease interval inversion (`>=1.0,<1.0-rc.1`) | `BLACK_UNSATISFIABLE_INTERVALS` | Ecosystem-tagged version tuple lattice + QuickXplain `MUS*` |
| Cross-scheme version coercion (`rpm` vs `cargo`) | `BLACK_CROSS_SCHEME_COERCION` | Explicit per-package version scheme consistency gate |
| Phantom `BUILD -> RUN` transitive dependency leak | `BLACK_PHANTOM_BUILD_TO_RUN_LEAK` | Stratum BFS reachability returning concrete leak path |
| Foreign-arch `HOST -> BUILD` execution during cross-build | `BLACK_CROSS_ARCH_HOST_IN_BUILD` | Target-triple vs build-triple stratum edge verifier |
| 32:1 archive decompression bomb or `> 64 MiB` payload | `BLACK_DECOMPRESSION_BOMB` | 64 KiB streaming byte budget fuse with zero disk extraction |
| `../` path traversal or archive-escaping symlink | `BLACK_ARCHIVE_LINK_OR_PATH_ESCAPE` | Relative depth tracker rejecting negative depth and root paths |
| Build-root leak in UTF-8, UTF-16LE PE, or `.pyc` zlib stream | `BLACK_BUILD_PREFIX_LEAK` | Dual-encoding prefix scanner + inner `.pyc` zlib decompressor |
| Truncated or out-of-bounds ELF, Mach-O, or PE header | `BLACK_MALFORMED_BINARY_HEADER` | `#![forbid(unsafe_code)]` checked slice bounds parser |
| Undeclared `DT_NEEDED`, dylib, or PE DLL import | `BLACK_UNDECLARED_DYNAMIC_NEED` | Closure check against `Provided U SysAllowlist U RunExports` |
| Confounded CI matrix axes (`os` covaries with `arch`) | `BLACK_CONFOUNDED_AXES` | Uniqueness gate + Taguchi orthogonal `probe_cell` synthesis |
| Editable `.pth` hook or symlink resolving into `./src` | `BLACK_SHADOW_IMPORT` | `os.path.realpath` prefix disjointness + `.pth` hook blocker |
| ELF `st_size` or GNU `VERDEF` drift on unchanged symbol | `BLACK_REVDEP_CONTRACT_BREAK` | 5-plane ABI symbol size + version definition bisimulator |
| Modified `.m4` macro or injected binary blob in tarball | `BLACK_XZ_TARBALL_PARITY_DIVERGENCE` | Default-deny codegen grammar + first-divergent-byte witness |
| Duplicate, case-folded, or NFC/NFD colliding tar entries | `BLACK_ARCHIVE_PATH_COLLISION` | Pre-Merkle ordered entry scan across raw, NFC, and casefold keys |
| Token replay or same-key alias self-approval | `BLACK_SELF_APPROVAL_PROBATIO_SEMIPLENA` | Constant-time HMAC-SHA256 + `builder_key_fp != approver_key_fp` |

## 4. References

1. Junker, U. (2004). *QuickXplain: Preferred Explanations and Relaxations for Over-Constrained Problems*. AAAI-04, pp. 167-172.
2. Cousot, P., & Cousot, R. (1977). *Abstract Interpretation: A Unified Lattice Model for Static Analysis of Programs by Construction or Approximation of Fixpoints*. POPL-77, pp. 238-252.
3. National Vulnerability Database (2024). *CVE-2024-3094: Malicious Code in XZ Utils Upstream Tarballs (`liblzma` / `build-to-host.m4`)*.
4. Reproducible Builds Project. *`SOURCE_DATE_EPOCH` Specification, Version 1.1*. [reproducible-builds.org](https://reproducible-builds.org/specs/source-date-epoch/)
5. System V Application Binary Interface (gABI) & GNU Symbol Versioning (`SHT_GNU_verdef` / `SHT_GNU_versym`).
6. Dharmakirti. *Nyayabindu* (Three-Fold Inferential Sign / *Trairupya*: *paksa*, *sapaksa*, *vipaksa*).
