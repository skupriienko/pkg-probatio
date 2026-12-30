# pkg-probatio

[![Python 3.10+](https://img.shields.io/badge/python-3.10+-black.svg)](https://www.python.org/downloads/)
[![Rust: Safe](https://img.shields.io/badge/rust-%23!%5Bforbid(unsafe__code)%5D-black.svg)](https://doc.rust-lang.org/rustc/lints/levels.html)
[![Dependencies: Zero](https://img.shields.io/badge/dependencies-zero-black.svg)](pyproject.toml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-black.svg)](LICENSE)

## About

`pkg-probatio` verifies polyglot package builds in zero-dependency Python 3.10+ and Pure Safe Rust (`#![forbid(unsafe_code)]`). It combines a 3-stratum Galois MUS solver, binary archive closure auditor, CI build-log autopsy, revdep bisimulator, and anti-XZ notary.

- **Core Invariant**: Separates finite empirical build runs from deductive `WHITE` or `BLACK` proofs across the full packaging lifecycle.
- **Verification Engines**:
  - **GREEN Anchor** (`pkg_probatio.recipe_galois`): Solves 3-stratum (`BUILD`, `HOST`, `RUN`) Galois interval closure and QuickXplain `MUS*` across 16 grammars.
  - **BLUE-1** (`pkg_probatio.payload_closure`): Audits archive bomb ratios, link escapes, UTF-8/UTF-16LE/`.pyc` prefix leaks, ELF/Mach-O/PE dynamic needs, and normal form.
  - **BLUE-2** (`pkg_probatio.build_autopsy`): Strips ANSI and BiDi controls, isolates `in_degree == 0` error roots, and synthesizes Taguchi matrix probes.
  - **BLUE-3** (`pkg_probatio.revdep_regress`): Blocks `.pth` and `realpath` shadow imports and bisimulates 5-plane SemVer surfaces against revdep slices.
  - **BLUE-4** (`pkg_probatio.release_notary`): Enforces anti-XZ VCS-vs-tarball Merkle parity and 8-stage Roman-Canon `Probatio Plena` two-principal quorum.
- **Topics**: `build-systems`, `ci-cd`, `cross-compilation`, `deterministic`, `formal-verification`, `mcp`, `model-context-protocol`, `package-management`, `polyglot`, `python`, `reproducible-builds`, `rust`, `software-supply-chain`, `zero-dependency`.

## Why Package Building Needs Deductive Proofs

Passing a build script on one runner yields weak empirical evidence, not a deductive proof of package safety. Cross-compiled recipes often hide foreign-architecture `HOST -> BUILD` binary calls behind untested platform selectors. Green wheels or tarballs still leak build-root paths inside UTF-16LE PE tables or compressed `.pyc` constants. Editable `.pth` hooks route test imports back into `./src`, masking missing archive files. Release tarballs also diverge from signed Git commits through injected `.m4` macros or binary blobs, as shown in CVE-2024-3094.

`pkg-probatio` closes each gap offline with zero third-party Python packages and zero external Rust crates. Every check emits either a `WHITE` SHA-256 receipt or a `BLACK` verdict with a minimal counterexample witness.

```text
  [1. Recipe Manifest]  --> prove-recipe     (3-Stratum Galois Closure + QuickXplain MUS*)
          |
          v
  [2. CI Matrix Logs]   --> autopsy-build    (in-degree-0 Error DAG + Trairupya / Taguchi Probe)
          |
          v
  [3. Built Archive]    --> prove-payload    (UTF-8/UTF-16LE/.pyc Prefix Scan + ELF/Mach-O/PE Closure)
          |
          v
  [4. Sterile Install]  --> prove-revdep     (.pth/realpath Isolation + 5-Plane Revdep Bisimulation)
          |
          v
  [5. Release Tarball]  --> notarize-release (Anti-XZ Merkle Parity + 8-Stage Probatio Plena Quorum)
```

## Installation

Install the Python package and compile the Pure Safe Rust worker binary:

```bash
pip install -e .
cargo build --release --manifest-path rust/Cargo.toml
cp rust/target/release/pkg-probatio-worker src/pkg_probatio/_bin/pkg-probatio-worker
chmod +x src/pkg_probatio/_bin/pkg-probatio-worker
```

Install optional development linters and property-testing tools:

```bash
pip install -e ".[dev]"
```

Every CLI subcommand and Python function also supports `--no-rust` (`use_rust=False`). That fallback path maintains 100% output and SHA-256 receipt parity with `pkg-probatio-worker`.

## Quickstart

### Python API and Contract Decorators

```python
from pkg_probatio import invariant_contract, prove_recipe, rule_contract


@invariant_contract("input_bytes <= 4194304")
@rule_contract("WHITE iff all target triples close without cross-stratum leaks")
def verify_conda_recipe(manifest: dict[str, object]) -> dict[str, object]:
    return prove_recipe(manifest, use_rust=True)


verdict = verify_conda_recipe(
    {
        "ecosystem": "rattler",
        "name": "libfast",
        "version": "1.4.0",
        "build_triple": "linux-x86_64",
        "target_triples": ["linux-x86_64", "linux-aarch64"],
        "requirements": {
            "build": ["cmake >=3.26"],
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
    }
)
assert verdict["verdict"] == "WHITE"
```

### Command-Line Interface (`pkg-probatio`)

```bash
# 1. Prove 3-stratum BUILD/HOST/RUN Galois closure across 16 ecosystems
pkg-probatio prove-recipe recipe.json --json

# 2. Audit a wheel, tarball, or .deb for prefix leaks, DT_NEEDED closure, and normal form
pkg-probatio prove-payload dist/demo-0.1.0.tar.gz --prefix /opt/bld/work --source-date-epoch 1700000000 --json

# 3. Extract in-degree-0 build errors and Dharmakirti Trairupya matrix causes
pkg-probatio autopsy-build build_err.log --matrix ci_matrix.json --json

# 4. Prove sterile installed-prefix isolation and 5-plane revdep SemVer compatibility
pkg-probatio prove-revdep revdep_manifest.json --json

# 5. Verify anti-XZ VCS-vs-tarball Merkle parity and 8-stage Probatio Plena quorum
pkg-probatio notarize-release release_manifest.json --json

# 6. Run full 5-stage lifecycle certification and render a monochrome SVG dossier
pkg-probatio certify-lifecycle lifecycle_bundle.json --format svg

# 7. Check Python runtime and Pure Safe Rust worker health
pkg-probatio doctor --json
```

### Stdio MCP Server (`pkg-probatio-mcp`)

Run the built-in self-test across all 7 JSON-RPC 2.0 Model Context Protocol tools:

```bash
pkg-probatio-mcp --self-test
```

The MCP server enforces a 4 MiB stdin cap and rejects NUL or Unicode BiDi injection before parsing. It compacts every tool response to at most 8,000 characters:

1. `pkg_probatio_prove_recipe`
2. `pkg_probatio_prove_payload`
3. `pkg_probatio_autopsy_build`
4. `pkg_probatio_prove_revdep`
5. `pkg_probatio_notarize_release`
6. `pkg_probatio_certify_lifecycle`
7. `pkg_probatio_doctor`

## Supported Ecosystems and Formats

- **Recipe Grammars (16)**: `conda`, `rattler`, `nix`, `homebrew`, `deb`, `rpm`, `apk`, `pep517`, `cargo`, `npm`, `maven`, `cmake`, `meson`, `bazel`, `conan`, and `vcpkg`.
- **Archive Containers**: Streams `.whl`, `.zip`, `.tar`, `.tar.gz`, `.tgz`, `.deb`, and outer `.conda` archives in memory without disk extraction.
- **Binary Headers**: Parses bounds-safe 32-bit and 64-bit ELF, Mach-O, and Windows PE dynamic import tables.
- **Monochrome Dossiers**: `pkg_probatio.report` renders deterministic ASCII, SVG, and HTML5 dossiers restricted strictly to `#000000` and `#FFFFFF`.

## Residual Limitations

- Dynamic Turing-complete recipe code resists static evaluation. `prove_recipe` quarantines unexpanded dynamic macros fail-closed as `BLACK_UNRESOLVED_MACRO`.
- Static ELF, Mach-O, and PE headers cannot observe computed `dlopen` strings. Pair `prove_payload` with sterile `prove_revdep` execution traces.
- Surface bisimulation catches ABI size, `VERDEF`, SONAME, CMake, API, and CLI drift. Internal logic bugs with unchanged signatures still require functional tests.
- Offline `notarize_release` verifies Merkle parity and two-principal HMAC-SHA256 chains locally. Registry HTTP uploads remain separate external deployment steps.

## Verification Suite

Execute all five test tiers (`unit`, `integration`, `property`, `fuzz`, and the 15 AIAG-VDA FMEA `poka_yoke` gates):

```bash
cargo test --manifest-path rust/Cargo.toml
cargo clippy --manifest-path rust/Cargo.toml --all-targets -- -D warnings
ruff check src tests
mypy --strict src
pytest -W error -q
pkg-probatio-mcp --self-test
```

## Documentation

- [Architecture Specification](docs/ARCHITECTURE.md)
- [Competitive Research and Threat Coverage](docs/COMPETITIVE_RESEARCH.md)
- [Security Policy](SECURITY.md)
- [Contributing Guide](CONTRIBUTING.md)
- [Changelog](CHANGELOG.md)

## License

Apache License 2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
