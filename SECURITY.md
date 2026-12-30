# Security Policy

## Reporting a Vulnerability

Do not open public issues for security vulnerabilities.
Report vulnerabilities privately through GitHub Security Advisories for this repository.

## Security Guarantees

- Zero third-party Python runtime dependencies (`dependencies = []`).
- Pure Safe Rust (`#![forbid(unsafe_code)]`) with zero external crates.
- Bounded 4 MiB (`4,194,304` bytes) stdin and JSON payload guard across CLI, Rust worker, and Stdio MCP server.
- Streaming 64 MiB uncompressed archive cap, 32:1 decompression bomb fuse, and zero-extraction symlink/path-traversal rejection.
- Pre-parse Unicode BiDi (`U+202A..U+202E`, `U+2066..U+2069`) and NUL byte rejection on structured inputs, plus linear-time byte-slice log sanitization.
- Constant-time HMAC-SHA256 release approval token verification (`hmac.compare_digest`) with two-principal key-fingerprint inequality (`builder_key_fp != approver_key_fp`).
- Strict `shell=False`, `stdin=DEVNULL`, sterile environment scrubbing, and hard timeout bounds on subprocess boundaries.
