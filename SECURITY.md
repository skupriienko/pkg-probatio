# Security Policy

## Reporting a Vulnerability

Do not open public issues for security vulnerabilities.
Report vulnerabilities privately through GitHub Security Advisories for this repository.

## Trust Boundaries

`pkg-probatio` treats every caller-supplied recipe (`meta.yaml`, `conda_build_config.yaml`, polyglot JSON), build script (`build.sh`, `bld.bat`), buildout directory, build log, package archive (`.conda`, `.tar.zst`, `.tar.bz2`, `.whl`, `.tar.gz`, `.deb`), reverse-dependency manifest, release tarball, and MCP JSON-RPC request as untrusted input.

```text
  [Untrusted Inputs: Recipes, Scripts, Buildouts, Logs, Archives, MCP JSON-RPC]
       |
       v  (Boundary 1: Pre-parse BiDi/NUL rejection, 4 MiB JSON cap, S_ISREG file check,
       |               PKG_PROBATIO_ALLOWED_ROOT confinement)
  [Python Normalization & CLI/MCP Dispatch (zero PyPI deps, 10 engines)]
       |
       v  (Boundary 2: Scrubbed sterile env, shell=False, non-world-writable binary,
       |               4 MiB stdin / 16 MiB stdout cap, internal-only 0600 arenas)
  [Pure Safe Rust Worker: #![forbid(unsafe_code)], 0 crates, 0 unwrap/expect]
       |
       v  (Boundary 3: Input-bound probatio-receipt/v2 SHA-256 + escaped ASCII/SVG/HTML)
  [Verdict Output: WHITE pass / BLACK fail-closed + Minimal Counterexample Witness]
```

## STRIDE Threat Model

| STRIDE Category | Concrete Threat | Enforcement Mechanism |
| :--- | :--- | :--- |
| **Spoofing** | Replaying a `WHITE` receipt from one package onto another; self-approving a release under a second alias of the same signing key | `probatio-receipt/v2` binds `schema_version`, `input_sha256`, and `artifact_sha256` inside `receipt_sha256`; two-principal notary enforces `builder_id != approver_id` and `builder_key_fp != approver_key_fp` with `hmac.compare_digest` |
| **Tampering** | CVE-2024-3094 tarball-vs-VCS macro/binary injection; 1-byte `.text`/`.pyc` bytecode tampering hidden under reproducibility normalization; NFC/NFD or case-folded path collisions; Unicode BiDi Trojan Source | Pre-Merkle raw/NFC/casefold collision blocker; default-deny `.m4`/script/binary divergence gate; `Q3` semantic section projection preserving 0% code/data tamper leakage; `info/paths.json` & `RECORD` SHA-256 verification; pre-parse BiDi/NUL rejection |
| **Repudiation** | Disputing which recipe IR, buildout wave, archive transformation, or channel promotion produced a verdict | Deterministic allowlisted `normalized_ir`, `canonicalize_archive_with_receipt` transformation receipts, untouched `raw_sha256_left`/`raw_sha256_right` in `bisect_builds`, and 8-stage SHA-256 hash chain `H_1..H_8` |
| **Information Disclosure** | External `arena_path` arbitrary-file prefix oracle (CWE-200); leaking parent CI tokens (`GITHUB_TOKEN`) into worker subprocesses (CWE-526); build scripts dumping `env`/`$SECRET`; leaking `secret_key` into witness/error JSON (CWE-209/532); MCP `../` filesystem traversal (CWE-22) | External `arena_path` rejected fail-closed (`REJECTED_EXTERNAL_ARENA_PATH`) across `prove_payload`, `prove_dlopen`, `prove_freethread`, and `bisect_builds`; scrubbed sterile worker env (`LC_ALL=C`, `LANG=C`, minimal `PATH`, `close_fds=True`); `prove_script` blocks `printenv`/bare `env`/secret echoes; allowlisted IR/witness serialization; `PKG_PROBATIO_ALLOWED_ROOT` confinement via `Path.resolve().is_relative_to()` across all 12 MCP tools |
| **Denial of Service** | 32:1 Zstd/DEFLATE/bzip2 bombs; 3.75 GiB Zstd `Window_Descriptor` OOM; >32,768 member tar/zip bombs; FIFO named-pipe or `/dev/zero` open hangs (CWE-61/400); oversized scripts (>1 MiB) or buildouts (>1,024 recipes); CBC Cartesian explosion or deep YAML/Jinja recursion (CWE-674); unbounded worker stdout | Streaming 64 KiB byte & 32:1 ratio fuses; Zstd header `Frame_Content_Size` & 128 MiB window cap (`with_capacity <= 65,536`); cumulative `.conda` budget; `MAX_ARCHIVE_MEMBERS = 32,768`; pre-open & post-open `S_ISREG`/`is_file()` checks across all file-accepting engines and CLI commands; `MAX_SCRIPT_BYTES = 1 MiB`, `MAX_BUILDOUT_RECIPES = 1,024`; YAML depth `32`, expr depth `48`, Jinja loops `256`, CBC combinations `1,024`; 16 MiB worker stdout cap with kill & respawn |
| **Elevation of Privilege** | Executing `ldd`/untrusted loaders; Jinja `eval`/`exec`; `build.sh` `eval` or unquoted `rm -rf $VAR/`; escaping `$ORIGIN`/`@loader_path` RPATHs bypassed via allowlists; PATH hijacking of `pkg-probatio-worker` (CWE-426/732); CLI probe shell/interpreter injection (`-c`/`-m`/`env`/`xargs`, CWE-78/88); HTML/SVG XSS or terminal ANSI escape injection (CWE-79/150) | Zero-execution bounds-checked ELF/Mach-O/PE parsers; zero-`eval` recursive-descent Conda parser; `prove_script` CWE-78 plane; unbypassable `BLACK_RPATH_ESCAPE` hard-gate dominance in `prove_dlopen`; non-world-writable regular-file worker checks (PATH lookup opt-in via `PKG_PROBATIO_ALLOW_PATH_WORKER=1`); `probe_cli_surface` interpreter/flag blocklist; `html.escape(..., quote=True)`, strict CSP & `no-referrer` headers, and ASCII C0/BiDi stripping |

## 22-Layer Defense-in-Depth Controls Matrix

| # | Control Layer | Primary CWE / Standard | Enforced Guarantee |
| :--- | :--- | :--- | :--- |
| 1 | Zero runtime dependency surface | Supply Chain | `dependencies = []` in Python; zero external crates in `rust/Cargo.toml` |
| 2 | Memory-safe Rust kernel | CWE-119 / CWE-787 | `#![forbid(unsafe_code)]` across all Rust modules; zero `.unwrap()`/`.expect()` in production code |
| 3 | Input-bound `probatio-receipt/v2` | CWE-294 / CWE-345 | All 10 engines and `certify_lifecycle` hash `schema_version`, `input_sha256`, and `artifact_sha256` into `receipt_sha256` |
| 4 | External `arena_path` oracle block | CWE-200 / CWE-22 | Caller-supplied `arena_path` dicts fail closed (`REJECTED_EXTERNAL_ARENA_PATH`) across `prove_payload`, `prove_dlopen`, `prove_freethread`, `bisect_builds`, and MCP; Rust verifies `probatio_arena_` prefix, no `..`, non-symlink regular file, and POSIX `0600` mode |
| 5 | Atomic `0600` ephemeral temp files | CWE-377 / CWE-732 | Internal binary arenas (`probatio_arena_*`) and quotient byte archives (`probatio_qarc_*`) created with `tempfile.mkstemp` (`O_CREAT|O_EXCL|0600`), `chmod 0o600`, unlinked in `finally:` |
| 6 | Non-blocking regular-file gate | CWE-400 / CWE-61 | Pre-open `stat.S_ISREG` / `metadata().is_file()` and post-open `fstat` / `file.metadata()` across `archive_path`, `log_path`, `meta_yaml`, `cbc`, `prove_script`, `prove_waves`, `prove_dlopen`, `prove_freethread`, `bisect_builds`, and all 13 CLI subcommands block FIFOs and `/dev/*` hangs |
| 7 | Scrubbed persistent worker isolation | CWE-526 / CWE-426 / CWE-732 | Persistent `--worker-loop` and oneshot workers run with `shell=False`, `close_fds=True`, minimal sterile `env`, regular non-world-writable binary checks, and opt-in PATH lookup |
| 8 | Bounded worker wire & stdout caps | CWE-400 | 4 MiB JSON stdin cap, 16 MiB worker stdout cap (`_read_line_with_timeout`), trailing-byte desync detection with immediate kill & respawn |
| 9 | Archive member-count bomb fuse | CWE-400 | `MAX_ARCHIVE_MEMBERS = 32,768` across `.tar`, `.zip`/`.whl`, `.deb`, and `.conda` in Python and Rust (`BLACK_DECOMPRESSION_BOMB`) |
| 10 | Zstd header & window OOM guard | CWE-400 / CWE-190 | Rejects `Frame_Content_Size > max_output_bytes`, caps initial `Vec::with_capacity` at `65,536`, caps `Window_Descriptor` at `max(max_output_bytes, 128 MiB)`, verifies XXH64 checksums |
| 11 | Cumulative `.conda` & 32:1 ratio fuse | CWE-409 | Single cumulative uncompressed byte budget across `info-*.tar.*` + `pkg-*.tar.*` (default 64 MiB, max 1 GiB) and 32:1 expansion ratio check in 64 KiB streams |
| 12 | Zero-extraction path & link escape gate | CWE-22 / CWE-59 | Rejects absolute paths, drive prefixes, `..` traversal, and escaping symlinks/hardlinks across outer ZIP, `info-*.tar.*`, and `pkg-*.tar.*` |
| 13 | Hard-gate RPATH dominance (`prove_dlopen`) | CWE-426 / CWE-22 | `$ORIGIN`/`${ORIGIN}`/`@loader_path`/`@executable_path` RPATH escapes (`BLACK_RPATH_ESCAPE`), bombs, escapes, and malformed headers fail closed unconditionally and cannot be overridden by `dlopen_allowlist` or `allow_top_patterns` |
| 14 | Build-script & buildout anti-DoS caps | CWE-400 / CWE-78 | `prove_script` enforces `MAX_SCRIPT_BYTES = 1,048,576`, blocks `eval`/secret dumps/network egress/pipe deadlocks/`$BUILD_PREFIX` leaks; `prove_waves` caps `MAX_BUILDOUT_RECIPES = 1,024` (`BLACK_WAVE_BUDGET_EXCEEDED`) |
| 15 | Zero-`eval` Conda & anti-DoS caps | CWE-94 / CWE-674 | Recursive-descent YAML/selector/Jinja2 engine with `MAX_YAML_DEPTH = 32`, `MAX_EXPR_DEPTH = 48`, `MAX_JINJA_LOOP_ITERS = 256`, `MAX_RENDERED_BYTES = 4 MiB`, `MAX_VARIANT_COMBINATIONS = 1,024`, and `0700`/`0600` temp dirs for optional `conda_build.api.render` |
| 16 | Bounded windowed build-log handling | CWE-400 / CWE-150 | Direct Rust `log_path` TOCTOU-safe `take(max_log_bytes + 1)` (default 64 MiB), NUL rejection, `O(N)` ANSI/BiDi stripping, deterministic windowing under 4 MiB, explicit `UNPARSED_LOG` fail-closed state |
| 17 | CLI probe injection hardening | CWE-78 / CWE-88 | `probe_cli_surface` enforces `shell=False`, `stdin=DEVNULL`, `close_fds=True`, 5 s timeout, rejects leading `-` args, 27 shell/wrapper/interpreter basenames, and Python `-c`/`--command`/`-m` flags |
| 18 | Pre-parse BiDi & NUL rejection | CWE-116 / CWE-158 | Structured JSON inputs and MCP `tools/call` arguments reject Unicode BiDi (`U+202A..U+202E`, `U+2066..U+2069`) and NUL bytes prior to processing |
| 19 | MCP 12-tool protocol & root confinement | OWASP LLM01 / CWE-22 | Requires `jsonrpc == "2.0"` (`-32600`), blocks external `arena_path`, sanitizes error strings (`<= 256` chars), caps responses at 8,000 chars, and enforces `PKG_PROBATIO_ALLOWED_ROOT` via `Path.resolve().is_relative_to()` across all 12 tools (including nested `certify_lifecycle` paths) |
| 20 | Secret & error-surface hygiene | CWE-209 / CWE-532 | `secret_key`, `builder_key`, and `approver_key` never enter witnesses or errors; `normalized_ir` emits allowlisted keys only |
| 21 | Dossier XSS & terminal escape defense | CWE-79 / CWE-150 | `report.py` strips C0/BiDi controls in ASCII dossiers, uses `html.escape(..., quote=True)` in SVG/HTML, emits strict `Content-Security-Policy` + `no-referrer` meta tags, and enforces `#000000`/`#FFFFFF` monochrome |
| 22 | CI supply-chain & static analysis gates | OWASP CI/CD | GitHub Actions runs with `permissions: contents: read`, `persist-credentials: false`, `timeout-minutes: 15`, Ruff `S` (flake8-bandit) rules, `bandit -q -r src`, `mypy --strict src`, and `cargo clippy --bins -- -D clippy::unwrap_used -D clippy::expect_used -D warnings` |
