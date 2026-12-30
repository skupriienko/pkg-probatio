"""Bounded stdio bridge to Pure Safe Rust worker with 100% 1:1 Python fallback."""

from __future__ import annotations

import json
import shutil
import subprocess  # nosec B404
from collections.abc import Callable
from pathlib import Path
from typing import Any

from pkg_probatio.contracts import (
    MAX_STDIN_BYTES,
    canonical_json,
    check_payload_size,
    value_has_bidi_or_nul,
)

FallbackHandler = Callable[[dict[str, Any]], dict[str, Any]]

_PYTHON_FALLBACKS: dict[str, FallbackHandler] = {}


def register_python_fallback(cmd: str, handler: FallbackHandler) -> None:
    """Register a 1:1 deterministic Python fallback handler for worker command cmd."""
    _PYTHON_FALLBACKS[cmd] = handler


def find_worker_binary() -> Path | None:
    """Locate the compiled pkg-probatio-worker binary if present."""
    pkg_dir = Path(__file__).resolve().parent
    candidates = [
        pkg_dir / "_bin" / "pkg-probatio-worker",
        pkg_dir.parent.parent / "rust" / "target" / "release" / "pkg-probatio-worker",
        pkg_dir.parent.parent / "rust" / "target" / "debug" / "pkg-probatio-worker",
    ]
    for path in candidates:
        if path.is_file():
            return path
    found = shutil.which("pkg-probatio-worker")
    return Path(found) if found else None


def _validate_worker_payload(payload: dict[str, Any]) -> bytes:
    """Validate BiDi/NUL safety and 4 MiB wire cap before kernel execution."""
    cmd = str(payload.get("cmd", ""))
    skip_key = "log_text" if cmd == "autopsy_build" else None
    if cmd == "autopsy_build" and "\x00" in str(payload.get("log_text", "")):
        raise ValueError("REJECTED_BIDI_OR_NUL")
    if value_has_bidi_or_nul(payload, skip_key=skip_key):
        raise ValueError("REJECTED_BIDI_OR_NUL")
    raw = canonical_json(payload).encode("utf-8")
    check_payload_size(raw, max_bytes=MAX_STDIN_BYTES, label="worker_stdin")
    return raw


def call_rust_worker(
    payload: dict[str, Any],
    *,
    timeout: float = 15.0,
) -> dict[str, Any] | None:
    """Invoke pkg-probatio-worker over bounded stdio with shell=False."""
    raw = _validate_worker_payload(payload)
    worker = find_worker_binary()
    if worker is None:
        return None
    proc = subprocess.run(
        [str(worker)],
        input=raw,
        capture_output=True,
        timeout=timeout,
        check=False,
    )  # nosec B603
    if proc.returncode != 0 or not proc.stdout:
        return None
    decoded = json.loads(proc.stdout.decode("utf-8"))
    if not isinstance(decoded, dict):
        return None
    if not decoded.get("ok"):
        err = str(decoded.get("error", "worker error"))
        raise ValueError(err)
    return decoded


def call_python_fallback(payload: dict[str, Any]) -> dict[str, Any]:
    """Execute the 1:1 pure-Python fallback kernel for payload."""
    _validate_worker_payload(payload)
    cmd = str(payload.get("cmd", ""))
    if cmd == "ping":
        return {
            "ok": True,
            "protocol": "json-stdio-v1",
            "worker": "pkg-probatio-python-fallback",
        }
    handler = _PYTHON_FALLBACKS.get(cmd)
    if handler is None:
        raise ValueError(f"unknown cmd: {cmd}")
    return handler(payload)


def invoke_kernel(
    payload: dict[str, Any],
    fallback: FallbackHandler,
    *,
    use_rust: bool = True,
    timeout: float = 15.0,
) -> dict[str, Any]:
    """Dispatch payload to Pure Safe Rust worker when enabled, else 1:1 Python fallback."""
    if use_rust:
        res = call_rust_worker(payload, timeout=timeout)
        if res is not None:
            return res
    _validate_worker_payload(payload)
    return fallback(payload)


def doctor_status(*, use_rust: bool = True) -> dict[str, Any]:
    """Report Python runtime and Pure Safe Rust worker health."""
    worker = find_worker_binary()
    ping = call_rust_worker({"cmd": "ping"}) if (use_rust and worker is not None) else None
    healthy = bool(ping and ping.get("ok"))
    return {
        "ok": True,
        "backend": "rust" if healthy else "python-fallback",
        "fallback_commands": sorted(_PYTHON_FALLBACKS),
        "rust_worker_found": worker is not None,
        "rust_worker_healthy": healthy,
    }
