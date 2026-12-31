"""Bounded stdio bridge to Pure Safe Rust worker with persistent loop and 1:1 Python fallback."""

from __future__ import annotations

import atexit
import contextlib
import json
import os
import selectors
import shutil
import stat
import subprocess  # nosec B404
import threading
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

from pkg_probatio.contracts import (
    MAX_STDIN_BYTES,
    canonical_json,
    check_payload_size,
    value_has_bidi_or_nul,
)

MAX_WORKER_STDOUT_BYTES = 16_777_216

FallbackHandler = Callable[[dict[str, Any]], dict[str, Any]]

_PYTHON_FALLBACKS: dict[str, FallbackHandler] = {}

_WORKER_LOCK = threading.Lock()
_WORKER_PROC: subprocess.Popen[bytes] | None = None
_WORKER_SIG: tuple[str, int, int] | None = None


def register_python_fallback(cmd: str, handler: FallbackHandler) -> None:
    """Register a 1:1 deterministic Python fallback handler for worker command cmd."""
    _PYTHON_FALLBACKS[cmd] = handler


def _is_safe_worker_binary(path: Path) -> bool:
    """Verify worker path is a regular executable file and not world-writable on POSIX."""
    try:
        st = path.stat()
    except OSError:
        return False
    if not stat.S_ISREG(st.st_mode):
        return False
    return os.name == "nt" or ((st.st_mode & 0o002) == 0 and (st.st_mode & 0o111) != 0)


def _scrubbed_worker_env() -> dict[str, str]:
    """Return a minimal sterile environment so secrets and loader overrides never leak."""
    if os.name == "nt":
        sysroot = os.environ.get("SYSTEMROOT", r"C:\Windows")
        return {
            "LC_ALL": "C",
            "LANG": "C",
            "PATH": f"{sysroot}\\System32",
            "SYSTEMROOT": sysroot,
        }
    return {"LC_ALL": "C", "LANG": "C", "PATH": "/usr/bin:/bin"}


def find_worker_binary() -> Path | None:
    """Locate a vetted compiled pkg-probatio-worker binary if present."""
    explicit = os.environ.get("PKG_PROBATIO_WORKER_BIN", "").strip()
    if explicit:
        explicit_path = Path(explicit)
        return explicit_path if _is_safe_worker_binary(explicit_path) else None

    pkg_dir = Path(__file__).resolve().parent
    candidates = [
        pkg_dir / "_bin" / "pkg-probatio-worker",
        pkg_dir.parent.parent / "rust" / "target" / "release" / "pkg-probatio-worker",
        pkg_dir.parent.parent / "rust" / "target" / "debug" / "pkg-probatio-worker",
    ]
    for path in candidates:
        if _is_safe_worker_binary(path):
            return path
    if os.environ.get("PKG_PROBATIO_ALLOW_PATH_WORKER") == "1":
        found = shutil.which("pkg-probatio-worker")
        if found:
            found_path = Path(found)
            if _is_safe_worker_binary(found_path):
                return found_path
    return None


def _kill_worker_unlocked() -> None:
    global _WORKER_PROC, _WORKER_SIG
    proc = _WORKER_PROC
    _WORKER_PROC = None
    _WORKER_SIG = None
    if proc is None:
        return
    with contextlib.suppress(OSError):
        if proc.stdin is not None:
            proc.stdin.close()
    with contextlib.suppress(OSError):
        if proc.stdout is not None:
            proc.stdout.close()
    if proc.poll() is None:
        with contextlib.suppress(OSError):
            proc.terminate()
        try:
            proc.wait(timeout=0.5)
        except subprocess.TimeoutExpired:
            with contextlib.suppress(OSError):
                proc.kill()
            with contextlib.suppress(OSError, subprocess.TimeoutExpired):
                proc.wait(timeout=0.5)


def close_persistent_worker() -> None:
    """Terminate and clean up the persistent Rust worker daemon if running."""
    with _WORKER_LOCK:
        _kill_worker_unlocked()


atexit.register(close_persistent_worker)


def _worker_file_sig(worker: Path) -> tuple[str, int, int] | None:
    try:
        st = worker.stat()
    except OSError:
        return None
    if not stat.S_ISREG(st.st_mode):
        return None
    if os.name != "nt" and (st.st_mode & 0o002) != 0:
        return None
    return (str(worker), st.st_mtime_ns, st.st_size)


def _ensure_worker_unlocked(worker: Path) -> subprocess.Popen[bytes] | None:
    global _WORKER_PROC, _WORKER_SIG
    sig = _worker_file_sig(worker)
    if sig is None:
        _kill_worker_unlocked()
        return None
    if _WORKER_PROC is not None and _WORKER_PROC.poll() is None and sig == _WORKER_SIG:
        return _WORKER_PROC
    _kill_worker_unlocked()
    try:
        # Vetted local binary path (regular file, non-world-writable), shell=False, scrubbed env.
        proc = subprocess.Popen(  # noqa: S603  # nosec B603
            [str(worker), "--worker-loop"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            env=_scrubbed_worker_env(),
            close_fds=True,
        )
    except OSError:
        return None
    if proc.stdout is not None:
        with contextlib.suppress(AttributeError, OSError):
            os.set_blocking(proc.stdout.fileno(), False)
    _WORKER_PROC = proc
    _WORKER_SIG = sig
    return proc


def _read_line_with_timeout(stdout_fd: int, timeout: float) -> bytes | None:
    deadline = time.monotonic() + max(timeout, 0.01)
    buf = bytearray()
    with selectors.DefaultSelector() as sel:
        sel.register(stdout_fd, selectors.EVENT_READ)
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return None
            events = sel.select(remaining)
            if not events:
                return None
            try:
                chunk = os.read(stdout_fd, 65_536)
            except BlockingIOError:
                continue
            except OSError:
                return None
            if not chunk:
                return None
            buf.extend(chunk)
            nl = buf.find(b"\n")
            if nl >= 0:
                if nl > MAX_WORKER_STDOUT_BYTES or nl + 1 < len(buf):
                    return None
                return bytes(buf[:nl])
            if len(buf) > MAX_WORKER_STDOUT_BYTES:
                return None


def _call_persistent_worker(worker: Path, raw: bytes, timeout: float) -> bytes | None:
    if os.name == "nt" or b"\n" in raw:
        return None
    line_out = raw + b"\n"
    with _WORKER_LOCK:
        for _attempt in range(2):
            proc = _ensure_worker_unlocked(worker)
            if proc is None or proc.stdin is None or proc.stdout is None:
                return None
            try:
                proc.stdin.write(line_out)
                proc.stdin.flush()
                reply = _read_line_with_timeout(proc.stdout.fileno(), timeout)
            except (BrokenPipeError, OSError):
                _kill_worker_unlocked()
                continue
            if reply is None:
                _kill_worker_unlocked()
                if proc.poll() is not None:
                    continue
                return None
            return reply
    return None


def _call_oneshot_worker(worker: Path, raw: bytes, timeout: float) -> bytes | None:
    try:
        # Vetted local binary path (regular file, non-world-writable), shell=False, scrubbed env.
        proc = subprocess.run(  # noqa: S603  # nosec B603
            [str(worker)],
            input=raw,
            capture_output=True,
            timeout=timeout,
            check=False,
            env=_scrubbed_worker_env(),
            close_fds=True,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    if proc.returncode != 0 or not proc.stdout or len(proc.stdout) > MAX_WORKER_STDOUT_BYTES:
        return None
    return proc.stdout


def _validate_worker_payload(
    payload: dict[str, Any],
    max_bytes: int = MAX_STDIN_BYTES,
) -> bytes:
    """Validate BiDi/NUL safety and wire cap before kernel execution."""
    cmd = str(payload.get("cmd", ""))
    skip_key = "log_text" if cmd == "autopsy_build" else None
    if cmd == "autopsy_build" and "\x00" in str(payload.get("log_text", "")):
        raise ValueError("REJECTED_BIDI_OR_NUL")
    if value_has_bidi_or_nul(payload, skip_key=skip_key):
        raise ValueError("REJECTED_BIDI_OR_NUL")
    raw = canonical_json(payload).encode("utf-8")
    check_payload_size(raw, max_bytes=max_bytes, label="worker_stdin")
    return raw


def call_rust_worker(
    payload: dict[str, Any],
    *,
    timeout: float = 15.0,
) -> dict[str, Any] | None:
    """Invoke pkg-probatio-worker over bounded persistent stdio with shell=False."""
    raw = _validate_worker_payload(payload)
    worker = find_worker_binary()
    if worker is None:
        return None
    out_bytes = _call_persistent_worker(worker, raw, timeout)
    if out_bytes is None and os.name == "nt":
        out_bytes = _call_oneshot_worker(worker, raw, timeout)
    if not out_bytes:
        return None
    try:
        decoded = json.loads(out_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None
    if not isinstance(decoded, dict):
        return None
    if not decoded.get("ok"):
        err = str(decoded.get("error", "worker error"))
        raise ValueError(err)
    return decoded


def call_python_fallback(
    payload: dict[str, Any],
    *,
    max_bytes: int = MAX_STDIN_BYTES,
) -> dict[str, Any]:
    """Execute the 1:1 pure-Python fallback kernel for payload."""
    _validate_worker_payload(payload, max_bytes=max_bytes)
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
    max_wire_bytes: int = MAX_STDIN_BYTES,
) -> dict[str, Any]:
    """Dispatch payload to Pure Safe Rust worker when enabled, else 1:1 Python fallback."""
    if use_rust:
        res = call_rust_worker(payload, timeout=timeout)
        if res is not None:
            return res
    _validate_worker_payload(payload, max_bytes=max_wire_bytes)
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
