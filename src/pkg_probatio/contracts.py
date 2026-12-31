"""Contract decorators, pre-parse payload guards, and deterministic hashing helpers."""

from __future__ import annotations

import functools
import hashlib
import json
from collections.abc import Callable
from typing import Any, TypeVar

MAX_STDIN_BYTES = 4_194_304
MAX_ARCHIVE_BYTES = 536_870_912
MAX_LOG_BYTES = 67_108_864
MAX_EXPANSION_RATIO = 32
MAX_CONSTRAINTS = 2048
MAX_WIRE_CHARS = 8000
RECEIPT_SCHEMA_VERSION = "probatio-receipt/v2"

F = TypeVar("F", bound=Callable[..., Any])

_BIDI_RANGES = ((0x202A, 0x202E), (0x2066, 0x2069))


def is_bidi_codepoint(code: int) -> bool:
    """Return True if Unicode scalar code is a BiDi override or isolate control."""
    return (0x202A <= code <= 0x202E) or (0x2066 <= code <= 0x2069)


def has_bidi_or_nul(text: str) -> bool:
    """Return True if text contains NUL bytes or Unicode BiDi control characters."""
    for ch in text:
        code = ord(ch)
        if code == 0 or is_bidi_codepoint(code):
            return True
    return False


def value_has_bidi_or_nul(val: Any, *, skip_key: str | None = None) -> bool:
    """Recursively check JSON-like values for NUL bytes or BiDi controls."""
    if isinstance(val, str):
        return has_bidi_or_nul(val)
    if isinstance(val, list | tuple):
        return any(value_has_bidi_or_nul(item, skip_key=skip_key) for item in val)
    if isinstance(val, dict):
        for k, v in val.items():
            if isinstance(k, str) and has_bidi_or_nul(k):
                return True
            if k != skip_key and value_has_bidi_or_nul(v, skip_key=skip_key):
                return True
    return False


def check_payload_size(
    payload: bytes | str,
    *,
    max_bytes: int = MAX_STDIN_BYTES,
    label: str = "input",
) -> int:
    """Verify payload byte length does not exceed max_bytes."""
    size = len(payload.encode("utf-8")) if isinstance(payload, str) else len(payload)
    if size > max_bytes:
        raise ValueError(f"PAYLOAD_TOO_LARGE: {label} ({size} bytes > {max_bytes} bytes)")
    return size


def sanitize_text_fail_closed(
    text: str,
    *,
    max_bytes: int = MAX_STDIN_BYTES,
    label: str = "input",
) -> str:
    """Enforce payload byte limit and reject NUL or BiDi control characters."""
    check_payload_size(text, max_bytes=max_bytes, label=label)
    if has_bidi_or_nul(text):
        raise ValueError(f"REJECTED_BIDI_OR_NUL in {label}")
    return text


def canonical_json(obj: Any) -> str:
    """Serialize obj deterministically with sorted keys and ASCII escaping."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def sha256_bytes(data: bytes) -> str:
    """Return lowercase hexadecimal SHA-256 digest of raw bytes."""
    return hashlib.sha256(data).hexdigest()


def sha256_text(text: str) -> str:
    """Return lowercase hexadecimal SHA-256 digest of UTF-8 text."""
    return sha256_bytes(text.encode("utf-8"))


def finalize_receipt(result: dict[str, Any]) -> dict[str, Any]:
    """Attach ok=True and deterministic receipt_sha256 matching the Rust worker."""
    base = {k: v for k, v in result.items() if k != "receipt_sha256"}
    base["ok"] = True
    digest = sha256_text(canonical_json(base))
    base["receipt_sha256"] = digest
    return base


def _estimate_bytes(val: Any) -> int:
    """Estimate UTF-8/raw byte footprint of nested Python structures without failing on bytes."""
    if isinstance(val, bytes):
        return len(val)
    if isinstance(val, str):
        return len(val.encode("utf-8"))
    if isinstance(val, dict):
        return 2 + sum(_estimate_bytes(k) + _estimate_bytes(v) + 4 for k, v in val.items())
    if isinstance(val, list | tuple):
        return 2 + sum(_estimate_bytes(x) + 2 for x in val)
    return 8


def _guard_call_args(args: tuple[Any, ...], kwargs: dict[str, Any], max_bytes: int) -> None:
    """Check direct str, bytes, or dict arguments against max_bytes."""
    for item in (*args, *kwargs.values()):
        if isinstance(item, bytes | str):
            check_payload_size(item, max_bytes=max_bytes, label="contract_arg")
        elif isinstance(item, dict):
            est = _estimate_bytes(item)
            if est > max_bytes:
                raise ValueError(
                    f"PAYLOAD_TOO_LARGE: contract_dict ({est} bytes > {max_bytes} bytes)"
                )


def invariant_contract(
    expression: str,
    *,
    max_bytes: int = MAX_STDIN_BYTES,
) -> Callable[[F], F]:
    """Attach an algebraic invariant expression and bounded payload guard to a callable."""

    def decorator(func: F) -> F:
        @functools.wraps(func)
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            _guard_call_args(args, kwargs, max_bytes)
            return func(*args, **kwargs)

        existing = list(getattr(func, "_invariant_contracts", []))
        existing.append(expression)
        wrapper._invariant_contracts = existing  # type: ignore[attr-defined]
        return wrapper  # type: ignore[return-value]

    return decorator


def rule_contract(
    rule: str = "",
    *,
    stratum: str = "L2_PACKAGE_PROVER",
    modality: str = "MUST",
    max_bytes: int = MAX_STDIN_BYTES,
) -> Callable[[F], F]:
    """Attach a WHITE/BLACK decision rule contract and payload guard to a callable."""

    def decorator(func: F) -> F:
        @functools.wraps(func)
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            _guard_call_args(args, kwargs, max_bytes)
            return func(*args, **kwargs)

        wrapper._rule_contract = {  # type: ignore[attr-defined]
            "rule": rule,
            "stratum": stratum,
            "modality": modality,
            "max_bytes": max_bytes,
        }
        return wrapper  # type: ignore[return-value]

    return decorator
