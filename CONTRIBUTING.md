# Contributing

Thank you for contributing to `pkg-probatio`!

## Development Setup

```bash
pip install -e ".[dev]"
cargo build --release --manifest-path rust/Cargo.toml
cp rust/target/release/pkg-probatio-worker src/pkg_probatio/_bin/pkg-probatio-worker
chmod +x src/pkg_probatio/_bin/pkg-probatio-worker
cargo test --manifest-path rust/Cargo.toml
pytest -W error -q
```

## Engineering Standards

- Keep zero third-party runtime dependencies in `[project].dependencies`.
- Keep Pure Safe Rust (`#![forbid(unsafe_code)]`) with zero external crates in `rust/Cargo.toml`.
- Preserve 100% 1:1 output parity between `pkg-probatio-worker` and `--no-rust` Python mode.
- Pass `ruff check src tests`, `mypy --strict src`, `cargo clippy --all-targets -- -D warnings`, `pkg-probatio-mcp --self-test`, and all 5 test tiers.
