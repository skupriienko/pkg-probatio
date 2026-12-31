"""Hermetic package archive relocation, symbol-closure, and normal-form prover."""

from __future__ import annotations

import bz2
import contextlib
import io
import json
import lzma
import os
import re
import shlex
import stat
import struct
import tarfile
import tempfile
import zipfile
import zlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from pkg_probatio.contracts import (
    MAX_ARCHIVE_BYTES,
    MAX_EXPANSION_RATIO,
    MAX_STDIN_BYTES,
    canonical_json,
    finalize_receipt,
    invariant_contract,
    rule_contract,
    sha256_bytes,
    sha256_text,
)
from pkg_probatio.rust_bridge import (
    call_rust_worker,
    find_worker_binary,
    invoke_kernel,
    register_python_fallback,
)
from pkg_probatio.zstd_codec import (
    ZstdDecompressionBombError,
    ZstdFormatError,
    decompress_zstd,
    is_zstd_frame,
)

MAX_TRUSTED_ARCHIVE_BYTES = 1_073_741_824
MAX_ARCHIVE_MEMBERS = 32_768
RECEIPT_SCHEMA_VERSION = "probatio-receipt/v2"

DEFAULT_SYS_ALLOWLIST: tuple[str, ...] = (
    "libc.so.6",
    "libm.so.6",
    "libdl.so.2",
    "libpthread.so.0",
    "librt.so.1",
    "libgcc_s.so.1",
    "libstdc++.so.6",
    "ld-linux-x86-64.so.2",
    "ld-linux-aarch64.so.1",
    "libsystem.b.dylib",
    "libc++.1.dylib",
    "kernel32.dll",
    "ntdll.dll",
    "ucrtbase.dll",
    "msvcrt.dll",
    "advapi32.dll",
    "ws2_32.dll",
)

_LINUX_SYS_ALLOWLIST: tuple[str, ...] = (
    "libc.so.6",
    "libm.so.6",
    "libdl.so.2",
    "libpthread.so.0",
    "librt.so.1",
    "libutil.so.1",
    "libresolv.so.2",
    "libnsl.so.1",
    "libgcc_s.so.1",
    "libstdc++.so.6",
    "ld-linux-x86-64.so.2",
    "ld-linux-aarch64.so.1",
    "ld64.so.2",
    "ld64.so.1",
)

_OSX_SYS_ALLOWLIST: tuple[str, ...] = (
    "libsystem.b.dylib",
    "libc++.1.dylib",
    "libobjc.a.dylib",
    "libz.1.dylib",
    "corefoundation",
    "foundation",
    "security",
    "systemconfiguration",
    "accelerate",
    "metal",
    "iokit",
    "cfnetwork",
)

_WIN_SYS_ALLOWLIST: tuple[str, ...] = (
    "kernel32.dll",
    "ntdll.dll",
    "ucrtbase.dll",
    "msvcrt.dll",
    "advapi32.dll",
    "ws2_32.dll",
    "user32.dll",
    "shell32.dll",
    "ole32.dll",
    "oleaut32.dll",
    "bcrypt.dll",
    "crypt32.dll",
    "shlwapi.dll",
    "rpcrt4.dll",
    "secur32.dll",
    "psapi.dll",
    "iphlpapi.dll",
    "userenv.dll",
    "dbghelp.dll",
    "version.dll",
    "netapi32.dll",
    "gdi32.dll",
    "comctl32.dll",
    "winhttp.dll",
    "wininet.dll",
)

_PYTHON_RUNTIME_LIBS: tuple[str, ...] = tuple(
    lib
    for minor in range(8, 16)
    for lib in (
        f"libpython3.{minor}.so.1.0",
        f"libpython3.{minor}t.so.1.0",
        f"libpython3.{minor}.dylib",
        f"libpython3.{minor}t.dylib",
        f"python3{minor}.dll",
        f"python3{minor}t.dll",
    )
) + ("libpython3.so", "python3.dll")

_CONDA_DEP_TO_LIBS: dict[str, tuple[str, ...]] = {
    "libgcc": ("libgcc_s.so.1", "libatomic.so.1", "libgomp.so.1", "libquadmath.so.0"),
    "libgcc-ng": ("libgcc_s.so.1", "libatomic.so.1", "libgomp.so.1", "libquadmath.so.0"),
    "libstdcxx": ("libstdc++.so.6",),
    "libstdcxx-ng": ("libstdc++.so.6",),
    "libcxx": ("libc++.1.dylib", "libc++abi.1.dylib", "libc++.so.1"),
    "libgfortran": (
        "libgfortran.so.5",
        "libgfortran.so.4",
        "libgfortran.so.3",
        "libgfortran.5.dylib",
        "libquadmath.so.0",
        "libquadmath.0.dylib",
    ),
    "libgfortran5": (
        "libgfortran.so.5",
        "libgfortran.5.dylib",
        "libquadmath.so.0",
        "libquadmath.0.dylib",
    ),
    "libgfortran-ng": (
        "libgfortran.so.5",
        "libgfortran.so.4",
        "libgfortran.so.3",
        "libgfortran.5.dylib",
        "libquadmath.so.0",
        "libquadmath.0.dylib",
    ),
    "libgomp": ("libgomp.so.1",),
    "_openmp_mutex": ("libgomp.so.1", "libomp.dylib", "libiomp5.so"),
    "llvm-openmp": ("libomp.dylib", "libomp.so"),
    "intel-openmp": ("libiomp5.so", "libiomp5.dylib", "libiomp5md.dll"),
    "zlib": ("libz.so.1", "libz.1.dylib", "zlib.dll", "zlib1.dll", "z.dll"),
    "libzlib": ("libz.so.1", "libz.1.dylib", "zlib.dll", "zlib1.dll", "z.dll"),
    "openssl": (
        "libssl.so.3",
        "libcrypto.so.3",
        "libssl.so.1.1",
        "libcrypto.so.1.1",
        "libssl.3.dylib",
        "libcrypto.3.dylib",
        "libssl.1.1.dylib",
        "libcrypto.1.1.dylib",
        "libssl-3-x64.dll",
        "libcrypto-3-x64.dll",
        "libssl-3.dll",
        "libcrypto-3.dll",
    ),
    "libopenssl": (
        "libssl.so.3",
        "libcrypto.so.3",
        "libssl.3.dylib",
        "libcrypto.3.dylib",
        "libssl-3-x64.dll",
        "libcrypto-3-x64.dll",
    ),
    "bzip2": ("libbz2.so.1.0", "libbz2.so.1", "libbz2.dylib", "libbz2.1.0.dylib", "libbz2.dll"),
    "libbzip2": ("libbz2.so.1.0", "libbz2.so.1", "libbz2.dylib", "libbz2.1.0.dylib", "libbz2.dll"),
    "xz": ("liblzma.so.5", "liblzma.5.dylib", "liblzma.dll"),
    "liblzma": ("liblzma.so.5", "liblzma.5.dylib", "liblzma.dll"),
    "zstd": ("libzstd.so.1", "libzstd.1.dylib", "zstd.dll", "libzstd.dll"),
    "libzstd": ("libzstd.so.1", "libzstd.1.dylib", "zstd.dll", "libzstd.dll"),
    "lz4-c": ("liblz4.so.1", "liblz4.1.dylib", "lz4.dll", "liblz4.dll"),
    "liblz4": ("liblz4.so.1", "liblz4.1.dylib", "lz4.dll", "liblz4.dll"),
    "libffi": (
        "libffi.so.8",
        "libffi.so.7",
        "libffi.so.6",
        "libffi.8.dylib",
        "libffi.7.dylib",
        "ffi-8.dll",
        "ffi-7.dll",
        "ffi.dll",
    ),
    "sqlite": ("libsqlite3.so.0", "libsqlite3.0.dylib", "sqlite3.dll"),
    "libsqlite": ("libsqlite3.so.0", "libsqlite3.0.dylib", "sqlite3.dll"),
    "ncurses": (
        "libncursesw.so.6",
        "libtinfow.so.6",
        "libpanelw.so.6",
        "libformw.so.6",
        "libmenuw.so.6",
        "libncurses.so.6",
        "libtinfo.so.6",
        "libpanel.so.6",
        "libncurses.6.dylib",
        "libncursesw.6.dylib",
    ),
    "libmpdec": ("libmpdec.so.4", "libmpdec.so.3", "libmpdec.4.dylib", "libmpdec.3.dylib"),
    "tk": (
        "libtk8.6.so",
        "libtcl8.6.so",
        "libtk8.6.dylib",
        "libtcl8.6.dylib",
        "tk86t.dll",
        "tcl86t.dll",
    ),
    "libxcrypt": ("libcrypt.so.2", "libcrypt.so.1"),
    "libnsl": ("libnsl.so.3", "libnsl.so.2", "libnsl.so.1"),
    "gdbm": ("libgdbm.so.6", "libgdbm_compat.so.4"),
    "libbrotlidec": ("libbrotlidec.so.1", "libbrotlicommon.so.1", "libbrotlidec.1.dylib"),
    "brotli": ("libbrotlidec.so.1", "libbrotlicommon.so.1", "libbrotlienc.so.1"),
    "harfbuzz": ("libharfbuzz.so.0", "libharfbuzz.0.dylib", "harfbuzz.dll"),
    "libssh2": ("libssh2.so.1", "libssh2.1.dylib", "libssh2.dll"),
    "krb5": (
        "libkrb5.so.3",
        "libgssapi_krb5.so.2",
        "libk5crypto.so.3",
        "libcom_err.so.3",
        "libkrb5support.so.0",
        "libkrb5.3.dylib",
        "libgssapi_krb5.2.dylib",
    ),
    "libnghttp2": ("libnghttp2.so.14", "libnghttp2.14.dylib", "nghttp2.dll"),
    "c-ares": ("libcares.so.2", "libcares.2.dylib", "cares.dll"),
    "readline": ("libreadline.so.8", "libreadline.8.dylib", "libhistory.so.8"),
    "libcurl": ("libcurl.so.4", "libcurl.4.dylib", "libcurl.dll"),
    "curl": ("libcurl.so.4", "libcurl.4.dylib", "libcurl.dll"),
    "libxml2": ("libxml2.so.2", "libxml2.so.16", "libxml2.2.dylib", "libxml2.dll"),
    "libxslt": ("libxslt.so.1", "libexslt.so.0", "libxslt.1.dylib", "libxslt.dll"),
    "libpng": ("libpng16.so.16", "libpng16.16.dylib", "libpng16.dll"),
    "libjpeg-turbo": ("libjpeg.so.8", "libjpeg.so.9", "libjpeg.8.dylib", "jpeg8.dll"),
    "jpeg": ("libjpeg.so.8", "libjpeg.so.9", "libjpeg.8.dylib", "jpeg8.dll"),
    "libtiff": ("libtiff.so.6", "libtiff.so.5", "libtiff.6.dylib", "tiff.dll"),
    "libwebp-base": ("libwebp.so.7", "libwebpdemux.so.2", "libwebpmux.so.3", "libwebp.7.dylib"),
    "libwebp": ("libwebp.so.7", "libwebpdemux.so.2", "libwebpmux.so.3", "libwebp.7.dylib"),
    "freetype": ("libfreetype.so.6", "libfreetype.6.dylib", "freetype.dll"),
    "expat": ("libexpat.so.1", "libexpat.1.dylib", "expat.dll", "libexpat.dll"),
    "libexpat": ("libexpat.so.1", "libexpat.1.dylib", "expat.dll", "libexpat.dll"),
    "libiconv": ("libiconv.so.2", "libiconv.2.dylib", "iconv.dll"),
    "mkl": (
        "libmkl_rt.so.2",
        "libmkl_rt.so.1",
        "libmkl_rt.so",
        "libmkl_intel_lp64.so.2",
        "libmkl_core.so.2",
        "libmkl_gnu_thread.so.2",
        "libmkl_intel_thread.so.2",
        "libmkl_sequential.so.2",
        "libmkl_rt.2.dylib",
        "libmkl_rt.dylib",
        "mkl_rt.2.dll",
        "mkl_rt.dll",
    ),
    "mkl-service": ("libmkl_rt.so.2", "libmkl_rt.so.1", "libmkl_rt.2.dylib", "mkl_rt.2.dll"),
    "libblas": ("libblas.so.3", "libblas.3.dylib", "blas.dll"),
    "libcblas": ("libcblas.so.3", "libcblas.3.dylib", "cblas.dll"),
    "liblapack": ("liblapack.so.3", "liblapack.3.dylib", "lapack.dll"),
    "liblapacke": ("liblapacke.so.3", "liblapacke.3.dylib"),
    "openblas": ("libopenblas.so.0", "libopenblas.0.dylib", "openblas.dll"),
    "libopenblas": ("libopenblas.so.0", "libopenblas.0.dylib", "openblas.dll"),
    "blas": ("libblas.so.3", "libcblas.so.3", "liblapack.so.3", "libopenblas.so.0"),
    "gmp": ("libgmp.so.10", "libgmpxx.so.4", "libgmp.10.dylib"),
    "mpfr": ("libmpfr.so.6", "libmpfr.6.dylib"),
    "mpc": ("libmpc.so.3", "libmpc.3.dylib"),
    "hdf5": ("libhdf5.so.310", "libhdf5_hl.so.310", "libhdf5.310.dylib", "hdf5.dll"),
    "libyaml": ("libyaml-0.so.2", "libyaml-0.2.dylib", "yaml.dll"),
    "yaml": ("libyaml-0.so.2", "libyaml-0.2.dylib", "yaml.dll"),
    "libuuid": ("libuuid.so.1",),
    "python": _PYTHON_RUNTIME_LIBS,
    "python_abi": _PYTHON_RUNTIME_LIBS,
    "vc": (
        "vcruntime140.dll",
        "vcruntime140_1.dll",
        "msvcp140.dll",
        "msvcp140_1.dll",
        "concrt140.dll",
        "ucrtbase.dll",
    ),
    "ucrt": (
        "ucrtbase.dll",
        "api-ms-win-crt-runtime-l1-1-0.dll",
        "api-ms-win-crt-heap-l1-1-0.dll",
        "api-ms-win-crt-stdio-l1-1-0.dll",
        "api-ms-win-crt-string-l1-1-0.dll",
        "api-ms-win-crt-math-l1-1-0.dll",
        "api-ms-win-crt-convert-l1-1-0.dll",
        "api-ms-win-crt-locale-l1-1-0.dll",
        "api-ms-win-crt-time-l1-1-0.dll",
        "api-ms-win-crt-filesystem-l1-1-0.dll",
        "api-ms-win-crt-environment-l1-1-0.dll",
        "api-ms-win-crt-utility-l1-1-0.dll",
        "api-ms-win-crt-process-l1-1-0.dll",
        "api-ms-win-crt-conio-l1-1-0.dll",
        "api-ms-win-crt-multibyte-l1-1-0.dll",
    ),
    "vs2015_runtime": (
        "vcruntime140.dll",
        "vcruntime140_1.dll",
        "msvcp140.dll",
        "msvcp140_1.dll",
        "concrt140.dll",
    ),
    "vs2022_runtime": (
        "vcruntime140.dll",
        "vcruntime140_1.dll",
        "msvcp140.dll",
        "msvcp140_1.dll",
        "concrt140.dll",
    ),
    "vc14_runtime": (
        "vcruntime140.dll",
        "vcruntime140_1.dll",
        "msvcp140.dll",
        "msvcp140_1.dll",
        "concrt140.dll",
    ),
    "cuda-cudart": ("libcudart.so.12", "libcudart.so.11.0", "libcuda.so.1", "cudart64_12.dll"),
    "cudatoolkit": ("libcudart.so.12", "libcudart.so.11.0", "libcuda.so.1", "cudart64_12.dll"),
}

_BOMB_MIN_TRIGGER_BYTES = 65_536
_STREAM_CHUNK_BYTES = 65_536

_RE_PY_BUILD_TAG = re.compile(
    r"(?:(?:py|cp)3(\d+)(t)?)(?=h[0-9a-f]{4,}|[^a-z0-9]|_|$)",
    re.IGNORECASE,
)
_RE_SITE_PKG_DIR = re.compile(r"^lib/python(3\.\d+)(t)?/site-packages/", re.IGNORECASE)
_RE_CPYTHON_SO_TAG = re.compile(r"\.cpython-3(\d+)(t)?-", re.IGNORECASE)
_RE_WIN_PYD_TAG = re.compile(r"\.cp3(\d+)(t)?-", re.IGNORECASE)
_RE_SHA256_HEX = re.compile(r"^[0-9a-fA-F]{64}$")


class _DecompressionBombError(Exception):
    """Raised mid-stream when archive expansion violates byte or ratio bounds."""


class _ArchiveEscapeError(Exception):
    """Raised when outer .conda or info-*.tar.* members escape archive root."""

    def __init__(self, member: str, link_target: str = "") -> None:
        super().__init__(f"archive escape in {member}")
        self.member = member
        self.link_target = link_target


@dataclass
class _RawMember:
    path: str
    kind: str
    link_target: str
    mode: int
    uid: int
    gid: int
    mtime: int
    data: bytes
    extra_scan: bytes
    declared_sha256: str = ""
    precomputed_data_sha256: str | None = None
    digest_only: bool = False


@dataclass
class _ArchiveBundle:
    members: list[_RawMember]
    artifact_sha256: str
    is_conda: bool = False
    conda_meta: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class _ReceiptCtx:
    artifact_sha256: str
    profile: str
    input_sha256: str


def _normalize_profile(raw: str) -> str:
    return "conda" if raw == "conda" else "strict"


def _strip_dot_slash(path: str) -> str:
    out = path
    while out.startswith("./"):
        out = out[2:]
    return out


def _has_drive_prefix(path: str) -> bool:
    return len(path) >= 2 and path[1] == ":"


def _is_unsafe_member_path(path: str) -> bool:
    if not path or path.startswith(("/", "\\")) or "\\" in path:
        return True
    return _has_drive_prefix(path) or (".." in path.split("/"))


def _parent_depth(member_path: str) -> int:
    if "/" not in member_path:
        return 0
    parent = member_path.rsplit("/", 1)[0]
    return sum(1 for seg in parent.split("/") if seg and seg != ".")


def _is_escaping_link(member_path: str, target: str) -> bool:
    if not target or target.startswith(("/", "\\")) or _has_drive_prefix(target):
        return True
    depth = _parent_depth(member_path)
    for seg in target.split("/"):
        if seg == "..":
            depth -= 1
            if depth < 0:
                return True
        elif seg and seg != ".":
            depth += 1
    return False


def _extract_pyc_zlib_payloads(path: str, raw: bytes) -> bytes:
    """Decompress bounded inner zlib streams inside .pyc files if present."""
    if not path.lower().endswith(".pyc") or len(raw) < 18:
        return b""
    out = bytearray()
    for sig in (b"\x78\x9c", b"\x78\xda", b"\x78\x01"):
        _collect_zlib_matches(raw, sig, out)
    return bytes(out[:262_144])


def _collect_zlib_matches(raw: bytes, sig: bytes, out: bytearray) -> None:
    start = 0
    while True:
        idx = raw.find(sig, start)
        if idx < 0:
            return
        start = idx + 1
        try:
            dobj = zlib.decompressobj()
            chunk = dobj.decompress(raw[idx:], 262_144)
            if chunk and dobj.eof and not dobj.unconsumed_tail:
                out.extend(chunk)
        except zlib.error:
            continue


def _check_header_bomb(
    uncomp_size: int,
    comp_ref: int,
    *,
    max_archive_bytes: int = MAX_ARCHIVE_BYTES,
    max_expansion_ratio: int = MAX_EXPANSION_RATIO,
) -> None:
    over_ratio = uncomp_size >= _BOMB_MIN_TRIGGER_BYTES and uncomp_size > max_expansion_ratio * max(
        comp_ref, 1
    )
    if uncomp_size > max_archive_bytes or over_ratio:
        raise _DecompressionBombError("archive_expansion_limit_exceeded")


def _read_bounded_stream(
    reader: Any,
    *,
    compressed_ref: int,
    running_total: int,
    max_archive_bytes: int = MAX_ARCHIVE_BYTES,
    max_expansion_ratio: int = MAX_EXPANSION_RATIO,
) -> tuple[bytes, int]:
    """Read stream in 64 KiB blocks enforcing byte and expansion-ratio caps."""
    chunks: list[bytes] = []
    total = running_total
    denom = max(compressed_ref, 1)
    while True:
        block = reader.read(_STREAM_CHUNK_BYTES)
        if not block:
            break
        total += len(block)
        _check_header_bomb(
            total,
            denom,
            max_archive_bytes=max_archive_bytes,
            max_expansion_ratio=max_expansion_ratio,
        )
        chunks.append(block)
    return b"".join(chunks), total


def _decompress_bz2_bounded(
    raw: bytes,
    *,
    compressed_ref: int,
    max_archive_bytes: int,
    max_expansion_ratio: int,
) -> bytes:
    """Decompress bzip2 (including multi-stream) in 64 KiB chunks with bomb bounds."""
    if not raw:
        raise OSError("empty bzip2 stream")
    out = bytearray()
    mv = memoryview(raw)
    pos = 0
    total_len = len(raw)
    while pos < total_len:
        decomp = bz2.BZ2Decompressor()
        while not decomp.eof:
            if decomp.needs_input:
                if pos >= total_len:
                    raise OSError("truncated bzip2 stream")
                in_chunk: bytes | memoryview = mv[pos : pos + _STREAM_CHUNK_BYTES]
                pos += len(in_chunk)
            else:
                in_chunk = b""
            rem_cap = max_archive_bytes - len(out)
            step_max = min(_STREAM_CHUNK_BYTES, rem_cap + 1)
            chunk = decomp.decompress(in_chunk, max_length=step_max)
            if chunk:
                out.extend(chunk)
                _check_header_bomb(
                    len(out),
                    compressed_ref,
                    max_archive_bytes=max_archive_bytes,
                    max_expansion_ratio=max_expansion_ratio,
                )
        if decomp.unused_data:
            pos -= len(decomp.unused_data)
    return bytes(out)


def _decompress_tar_payload_if_needed(
    raw: bytes,
    *,
    compressed_ref: int,
    max_archive_bytes: int,
    max_expansion_ratio: int,
) -> tuple[bytes, int]:
    """Decompress .tar.zst or .tar.bz2 streams with bounded 64 KiB bomb checks."""
    if is_zstd_frame(raw):
        try:
            unpacked = decompress_zstd(
                raw,
                max_output_bytes=max_archive_bytes,
                max_ratio=max_expansion_ratio,
                compressed_ref=compressed_ref,
            )
        except ZstdDecompressionBombError as exc:
            raise _DecompressionBombError("archive_expansion_limit_exceeded") from exc
        except ZstdFormatError as exc:
            raise tarfile.ReadError(str(exc)) from exc
        return unpacked, max(compressed_ref, 1)
    if raw.startswith(b"BZh"):
        unpacked = _decompress_bz2_bounded(
            raw,
            compressed_ref=compressed_ref,
            max_archive_bytes=max_archive_bytes,
            max_expansion_ratio=max_expansion_ratio,
        )
        return unpacked, max(compressed_ref, 1)
    return raw, max(compressed_ref, 1)


def _parse_wheel_record(text: str, out: dict[str, str]) -> None:
    for line in text.splitlines():
        parts = line.split(",")
        if len(parts) >= 2 and parts[1].startswith("sha256=") and len(parts[1]) == 71:
            out[parts[0]] = parts[1][7:]


def _zip_entry_to_raw_member(
    zf: zipfile.ZipFile,
    info: zipfile.ZipInfo,
    comp_total: int,
    total: int,
    record_digests: dict[str, str],
    *,
    max_archive_bytes: int,
    max_expansion_ratio: int,
) -> tuple[_RawMember, int]:
    _check_header_bomb(
        info.file_size,
        info.compress_size,
        max_archive_bytes=max_archive_bytes,
        max_expansion_ratio=max_expansion_ratio,
    )
    with zf.open(info, "r") as fh:
        data, new_total = _read_bounded_stream(
            fh,
            compressed_ref=comp_total,
            running_total=total,
            max_archive_bytes=max_archive_bytes,
            max_expansion_ratio=max_expansion_ratio,
        )
    attr_hi = info.external_attr >> 16
    is_symlink = (attr_hi & 0o170000) == 0o120000
    mode = (attr_hi & 0o7777) if attr_hi else 0o644
    link_target = data.decode("utf-8", errors="replace") if is_symlink else ""
    if info.filename.endswith("/RECORD") or info.filename == "RECORD":
        _parse_wheel_record(data.decode("utf-8", errors="replace"), record_digests)
    payload_bytes = b"" if is_symlink else data
    member = _RawMember(
        path=info.filename,
        kind="symlink" if is_symlink else "file",
        link_target=link_target,
        mode=mode,
        uid=0,
        gid=0,
        mtime=0,
        data=payload_bytes,
        extra_scan=_extract_pyc_zlib_payloads(info.filename, payload_bytes),
        declared_sha256="",
    )
    return member, new_total


def _tar_entry_to_raw_member(
    tf: tarfile.TarFile,
    ti: tarfile.TarInfo,
    comp_total: int,
    total: int,
    *,
    max_archive_bytes: int,
    max_expansion_ratio: int,
) -> tuple[_RawMember, int]:
    _check_header_bomb(
        ti.size,
        comp_total,
        max_archive_bytes=max_archive_bytes,
        max_expansion_ratio=max_expansion_ratio,
    )
    data = b""
    kind = "file"
    link_target = ""
    new_total = total
    if ti.issym() or ti.islnk():
        kind = "symlink" if ti.issym() else "hardlink"
        link_target = ti.linkname
    else:
        extracted = tf.extractfile(ti)
        if extracted is not None:
            data, new_total = _read_bounded_stream(
                extracted,
                compressed_ref=comp_total,
                running_total=total,
                max_archive_bytes=max_archive_bytes,
                max_expansion_ratio=max_expansion_ratio,
            )
    member = _RawMember(
        path=ti.name,
        kind=kind,
        link_target=link_target,
        mode=ti.mode & 0o7777,
        uid=ti.uid,
        gid=ti.gid,
        mtime=int(ti.mtime),
        data=data,
        extra_scan=_extract_pyc_zlib_payloads(ti.name, data),
        declared_sha256="",
    )
    return member, new_total


def _load_tar_raw_members(
    raw_archive: bytes,
    *,
    compressed_ref: int | None = None,
    max_archive_bytes: int = MAX_ARCHIVE_BYTES,
    max_expansion_ratio: int = MAX_EXPANSION_RATIO,
    cumulative_budget: list[int] | None = None,
) -> list[_RawMember]:
    comp_ref = max(len(raw_archive) if compressed_ref is None else compressed_ref, 1)
    rem_bytes = (
        max(0, max_archive_bytes - cumulative_budget[0])
        if cumulative_budget is not None
        else max_archive_bytes
    )
    tar_bytes, comp_total = _decompress_tar_payload_if_needed(
        raw_archive,
        compressed_ref=comp_ref,
        max_archive_bytes=rem_bytes,
        max_expansion_ratio=max_expansion_ratio,
    )
    if cumulative_budget is not None:
        cumulative_budget[0] += len(tar_bytes)
        if cumulative_budget[0] > max_archive_bytes:
            raise _DecompressionBombError("archive_expansion_limit_exceeded")
    total = 0
    members: list[_RawMember] = []
    with tarfile.open(fileobj=io.BytesIO(tar_bytes), mode="r:*") as tf:
        for ti in tf.getmembers():
            if not ti.isdir():
                if cumulative_budget is not None:
                    cumulative_budget[1] += 1
                    if cumulative_budget[1] > MAX_ARCHIVE_MEMBERS:
                        raise _DecompressionBombError("archive_expansion_limit_exceeded")
                elif len(members) >= MAX_ARCHIVE_MEMBERS:
                    raise _DecompressionBombError("archive_expansion_limit_exceeded")
                member, total = _tar_entry_to_raw_member(
                    tf,
                    ti,
                    comp_total,
                    total,
                    max_archive_bytes=max_archive_bytes,
                    max_expansion_ratio=max_expansion_ratio,
                )
                members.append(member)
    return members


def _audit_info_members_for_escapes(info_members: list[_RawMember]) -> None:
    for m in info_members:
        is_link = m.kind in ("symlink", "hardlink")
        if _is_unsafe_member_path(m.path) or (is_link and _is_escaping_link(m.path, m.link_target)):
            raise _ArchiveEscapeError(m.path, m.link_target)


def _extract_conda_meta_from_info(
    info_members: list[_RawMember],
    format_metadata: dict[str, Any] | None = None,
) -> dict[str, Any]:
    meta: dict[str, Any] = {}
    if format_metadata is not None:
        meta["format_metadata"] = format_metadata
    for m in info_members:
        norm = _strip_dot_slash(m.path)
        if m.kind != "file":
            continue
        if norm == "info/index.json":
            parsed = json.loads(m.data.decode("utf-8"))
            if isinstance(parsed, dict):
                meta["index"] = parsed
        elif norm == "info/paths.json":
            parsed = json.loads(m.data.decode("utf-8"))
            if isinstance(parsed, dict):
                meta["paths"] = parsed
        elif norm == "info/run_exports.json":
            parsed = json.loads(m.data.decode("utf-8"))
            if isinstance(parsed, dict):
                meta["run_exports"] = parsed
        elif norm == "info/has_prefix":
            meta["has_prefix"] = m.data.decode("utf-8", errors="replace")
    return meta


def _is_conda_v2_zip(names: list[str]) -> bool:
    has_meta = "metadata.json" in names
    has_inner = any(
        (n.startswith("pkg-") or n.startswith("info-")) and ".tar" in n for n in names
    )
    return has_meta and has_inner


def _load_conda_v2_bundle(
    zf: zipfile.ZipFile,
    raw_archive: bytes,
    artifact_sha256: str,
    *,
    max_archive_bytes: int,
    max_expansion_ratio: int,
) -> _ArchiveBundle:
    comp_total = max(len(raw_archive), 1)
    running = 0
    meta_bytes: bytes | None = None
    info_tar_blobs: list[bytes] = []
    pkg_tar_blobs: list[bytes] = []

    for info in zf.infolist():
        if info.is_dir():
            continue
        attr_hi = info.external_attr >> 16
        is_symlink = (attr_hi & 0o170000) == 0o120000
        if _is_unsafe_member_path(info.filename):
            raise _ArchiveEscapeError(info.filename, "")
        _check_header_bomb(
            info.file_size,
            info.compress_size,
            max_archive_bytes=max_archive_bytes,
            max_expansion_ratio=max_expansion_ratio,
        )
        with zf.open(info, "r") as fh:
            blob, running = _read_bounded_stream(
                fh,
                compressed_ref=comp_total,
                running_total=running,
                max_archive_bytes=max_archive_bytes,
                max_expansion_ratio=max_expansion_ratio,
            )
        if is_symlink:
            ltarget = blob.decode("utf-8", errors="replace")
            if _is_escaping_link(info.filename, ltarget):
                raise _ArchiveEscapeError(info.filename, ltarget)
            continue
        if info.filename == "metadata.json":
            meta_bytes = blob
        elif info.filename.startswith("info-") and ".tar" in info.filename:
            info_tar_blobs.append(blob)
        elif info.filename.startswith("pkg-") and ".tar" in info.filename:
            pkg_tar_blobs.append(blob)

    if meta_bytes is None or not pkg_tar_blobs:
        raise zipfile.BadZipFile("incomplete .conda v2 archive: missing metadata.json or pkg tar")
    if not meta_bytes.strip():
        fmt_meta: dict[str, Any] = {"conda_pkg_format_version": 2}
    else:
        try:
            parsed_fmt = json.loads(meta_bytes.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise zipfile.BadZipFile(f"invalid .conda metadata.json: {exc}") from exc
        if not isinstance(parsed_fmt, dict):
            raise zipfile.BadZipFile("invalid .conda metadata.json root")
        fmt_meta = parsed_fmt

    cumulative_budget = [0, 0]  # [uncompressed_tar_bytes, member_count]
    info_members: list[_RawMember] = []
    for blob in info_tar_blobs:
        info_members.extend(
            _load_tar_raw_members(
                blob,
                compressed_ref=len(blob),
                max_archive_bytes=max_archive_bytes,
                max_expansion_ratio=max_expansion_ratio,
                cumulative_budget=cumulative_budget,
            )
        )
    _audit_info_members_for_escapes(info_members)
    try:
        conda_meta = _extract_conda_meta_from_info(info_members, fmt_meta)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise zipfile.BadZipFile(f"invalid .conda info metadata: {exc}") from exc

    pkg_members: list[_RawMember] = []
    for blob in pkg_tar_blobs:
        pkg_members.extend(
            _load_tar_raw_members(
                blob,
                compressed_ref=len(blob),
                max_archive_bytes=max_archive_bytes,
                max_expansion_ratio=max_expansion_ratio,
                cumulative_budget=cumulative_budget,
            )
        )
    return _ArchiveBundle(
        members=pkg_members,
        artifact_sha256=artifact_sha256,
        is_conda=True,
        conda_meta=conda_meta,
    )


def _load_zip_bundle(
    raw_archive: bytes,
    artifact_sha256: str,
    *,
    max_archive_bytes: int,
    max_expansion_ratio: int,
) -> _ArchiveBundle:
    with zipfile.ZipFile(io.BytesIO(raw_archive), "r") as zf:
        names = [info.filename for info in zf.infolist() if not info.is_dir()]
        if len(names) > MAX_ARCHIVE_MEMBERS:
            raise _DecompressionBombError("archive_expansion_limit_exceeded")
        if _is_conda_v2_zip(names):
            return _load_conda_v2_bundle(
                zf,
                raw_archive,
                artifact_sha256,
                max_archive_bytes=max_archive_bytes,
                max_expansion_ratio=max_expansion_ratio,
            )
        total = 0
        comp_total = max(len(raw_archive), 1)
        members: list[_RawMember] = []
        record_digests: dict[str, str] = {}
        for info in zf.infolist():
            if not info.is_dir():
                member, total = _zip_entry_to_raw_member(
                    zf,
                    info,
                    comp_total,
                    total,
                    record_digests,
                    max_archive_bytes=max_archive_bytes,
                    max_expansion_ratio=max_expansion_ratio,
                )
                members.append(member)
        for m in members:
            if m.path in record_digests:
                m.declared_sha256 = record_digests[m.path]
        return _ArchiveBundle(members=members, artifact_sha256=artifact_sha256)


def _load_deb_bundle(
    raw_archive: bytes,
    artifact_sha256: str,
    *,
    max_archive_bytes: int,
    max_expansion_ratio: int,
) -> _ArchiveBundle:
    """Extract data.tar* member from a Debian ar archive without filesystem writes."""
    pos = 8
    while pos + 60 <= len(raw_archive):
        hdr = raw_archive[pos : pos + 60]
        name = hdr[:16].decode("ascii", errors="replace").strip().rstrip("/")
        size_str = hdr[48:58].decode("ascii", errors="replace").strip()
        size = int(size_str) if size_str.isdigit() else 0
        body_start = pos + 60
        body_end = min(body_start + size, len(raw_archive))
        if name.startswith("data.tar"):
            members = _load_tar_raw_members(
                raw_archive[body_start:body_end],
                max_archive_bytes=max_archive_bytes,
                max_expansion_ratio=max_expansion_ratio,
            )
            return _ArchiveBundle(members=members, artifact_sha256=artifact_sha256)
        pos = body_end + (body_end % 2)
    return _ArchiveBundle(members=[], artifact_sha256=artifact_sha256)


def _open_regular_file_bytes(path: Path, max_bytes: int) -> bytes:
    """Safely read up to max_bytes + 1 from a regular file without blocking on FIFOs/devices."""
    pre_st = os.stat(path)
    if not stat.S_ISREG(pre_st.st_mode):
        raise OSError("archive path is not a regular file")
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0)
    fd = os.open(path, flags)
    try:
        post_st = os.fstat(fd)
        if not stat.S_ISREG(post_st.st_mode):
            raise OSError("archive path is not a regular file")
    except Exception:
        os.close(fd)
        raise
    with os.fdopen(fd, "rb") as fh:
        return fh.read(max_bytes + 1)


def _read_source_bytes_bounded(source: Path | bytes, max_archive_bytes: int) -> bytes:
    if isinstance(source, bytes):
        if len(source) > max_archive_bytes:
            raise _DecompressionBombError("archive_size_limit_exceeded")
        return source
    raw = _open_regular_file_bytes(source, max_archive_bytes)
    if len(raw) > max_archive_bytes:
        raise _DecompressionBombError("archive_size_limit_exceeded")
    return raw


def _load_archive_bundle(
    source: Path | bytes,
    *,
    max_archive_bytes: int = MAX_ARCHIVE_BYTES,
    max_expansion_ratio: int = MAX_EXPANSION_RATIO,
) -> _ArchiveBundle:
    raw = _read_source_bytes_bounded(source, max_archive_bytes)
    artifact_sha = sha256_bytes(raw)
    if raw.startswith(b"!<arch>\n"):
        return _load_deb_bundle(
            raw,
            artifact_sha,
            max_archive_bytes=max_archive_bytes,
            max_expansion_ratio=max_expansion_ratio,
        )
    if raw.startswith((b"PK\x03\x04", b"PK\x05\x06")):
        return _load_zip_bundle(
            raw,
            artifact_sha,
            max_archive_bytes=max_archive_bytes,
            max_expansion_ratio=max_expansion_ratio,
        )
    all_members = _load_tar_raw_members(
        raw,
        max_archive_bytes=max_archive_bytes,
        max_expansion_ratio=max_expansion_ratio,
    )
    has_conda_index = any(
        _strip_dot_slash(m.path) == "info/index.json" and m.kind == "file" for m in all_members
    )
    if has_conda_index:
        info_members: list[_RawMember] = []
        pkg_members: list[_RawMember] = []
        for m in all_members:
            norm = _strip_dot_slash(m.path)
            if norm.startswith("info/"):
                info_members.append(m)
            else:
                pkg_members.append(m)
        _audit_info_members_for_escapes(info_members)
        try:
            conda_meta = _extract_conda_meta_from_info(info_members)
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise tarfile.ReadError(f"invalid conda info metadata: {exc}") from exc
        return _ArchiveBundle(
            members=pkg_members,
            artifact_sha256=artifact_sha,
            is_conda=True,
            conda_meta=conda_meta,
        )
    return _ArchiveBundle(members=all_members, artifact_sha256=artifact_sha)


def _raw_member_to_hex_dict(m: _RawMember) -> dict[str, Any]:
    return {
        "path": m.path,
        "kind": m.kind,
        "link_target": m.link_target,
        "mode": m.mode,
        "uid": m.uid,
        "gid": m.gid,
        "mtime": m.mtime,
        "data_hex": m.data.hex(),
        "extra_scan_hex": m.extra_scan.hex(),
        "declared_sha256": m.declared_sha256,
    }


def load_archive_members(
    source: Path | bytes,
    *,
    max_archive_bytes: int = MAX_ARCHIVE_BYTES,
    max_expansion_ratio: int = MAX_EXPANSION_RATIO,
) -> list[dict[str, Any]]:
    """Parse archive bytes into bounded in-memory member records with zero extraction."""
    bundle = _load_archive_bundle(
        source,
        max_archive_bytes=max_archive_bytes,
        max_expansion_ratio=max_expansion_ratio,
    )
    return [_raw_member_to_hex_dict(m) for m in bundle.members]


# ---------------------------------------------------------------------------
# Conda Metadata Auto-Derivation & Variant Verifier
# ---------------------------------------------------------------------------


def _parse_has_prefix_lines(text: str) -> list[tuple[str, str]]:
    """Return (rel_path, prefix_placeholder) pairs parsed from info/has_prefix."""
    out: list[tuple[str, str]] = []
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        try:
            parts = shlex.split(line)
        except ValueError:
            parts = line.split()
        if len(parts) >= 3:
            out.append((_strip_dot_slash(parts[2]), parts[0]))
        elif len(parts) == 1:
            out.append((_strip_dot_slash(parts[0]), "/opt/anaconda1anaconda2anaconda3"))
    return out


def _find_placeholder_slots(
    member_path: str,
    data: bytes,
    placeholder: str,
) -> list[dict[str, Any]]:
    if not placeholder or not data:
        return []
    fwd = placeholder.replace("\\", "/")
    bwd = placeholder.replace("/", "\\")
    patterns = list(
        dict.fromkeys(
            (
                fwd.encode("utf-8"),
                bwd.encode("utf-8"),
                fwd.encode("utf-16le"),
                bwd.encode("utf-16le"),
            )
        )
    )
    intervals: list[tuple[int, int]] = []
    for pat in patterns:
        if not pat or len(data) < len(pat):
            continue
        start = 0
        while True:
            pos = data.find(pat, start)
            if pos < 0:
                break
            intervals.append((pos, pos + len(pat)))
            start = pos + 1
    if not intervals:
        return []
    intervals.sort()
    merged: list[tuple[int, int]] = [intervals[0]]
    for st, en in intervals[1:]:
        prev_st, prev_en = merged[-1]
        if st <= prev_en:
            merged[-1] = (prev_st, max(prev_en, en))
        else:
            merged.append((st, en))
    return [{"member": member_path, "start": st, "length": en - st} for st, en in merged]


def _extract_dep_pkg_name(spec: str) -> str:
    s = spec.strip()
    if "::" in s:
        s = s.rsplit("::", 1)[-1]
    tok = s.split()[0] if s.split() else ""
    for sep in ("<", ">", "=", "!", "~"):
        if sep in tok:
            tok = tok.split(sep, 1)[0]
    return tok.strip().lower()


def _conda_sys_allowlist_for_subdir(subdir: str) -> list[str]:
    low = subdir.strip().lower()
    if low.startswith("linux-"):
        return list(_LINUX_SYS_ALLOWLIST)
    if low.startswith("osx-"):
        return list(_OSX_SYS_ALLOWLIST)
    if low.startswith("win-"):
        return list(_WIN_SYS_ALLOWLIST)
    return list(DEFAULT_SYS_ALLOWLIST)


def _derive_conda_metadata(
    bundle: _ArchiveBundle,
    *,
    existing_slots: list[dict[str, Any]],
    existing_run_exports: list[str],
    caller_sys_allowlist: list[str] | None,
) -> tuple[list[dict[str, Any]], list[str], list[str]]:
    """Populate declared_sha256, relocation_slots, exports, and allowlist from conda info."""
    meta = bundle.conda_meta
    paths_doc = meta.get("paths")
    index_doc = meta.get("index")
    has_prefix_txt = str(meta.get("has_prefix", "") or "")

    sha_by_rel: dict[str, str] = {}
    placeholders_by_rel: dict[str, list[str]] = {}

    if isinstance(paths_doc, dict):
        for entry in paths_doc.get("paths", []):
            if not isinstance(entry, dict):
                continue
            rel = _strip_dot_slash(str(entry.get("_path", "") or ""))
            if not rel:
                continue
            ptype = str(entry.get("path_type", "") or "").lower()
            decl_sha = str(entry.get("sha256", "") or "")
            if decl_sha and ptype != "softlink":
                sha_by_rel[rel] = decl_sha.lower()
            ph = str(entry.get("prefix_placeholder", "") or "")
            if ph:
                placeholders_by_rel.setdefault(rel, []).append(ph)

    if has_prefix_txt:
        for rel, ph in _parse_has_prefix_lines(has_prefix_txt):
            placeholders_by_rel.setdefault(rel, []).append(ph)

    derived_slots: list[dict[str, Any]] = list(existing_slots)
    seen_slots: set[tuple[str, int, int]] = {
        (str(s.get("member", "")), max(0, int(s.get("start", 0))), max(0, int(s.get("length", 0))))
        for s in derived_slots
    }

    for m in bundle.members:
        rel = _strip_dot_slash(m.path)
        if m.kind == "file" and not m.declared_sha256 and rel in sha_by_rel:
            m.declared_sha256 = sha_by_rel[rel]
        if m.kind == "file" and rel in placeholders_by_rel:
            for ph in dict.fromkeys(placeholders_by_rel[rel]):
                for sl in _find_placeholder_slots(m.path, m.data, ph):
                    key = (str(sl["member"]), int(sl["start"]), int(sl["length"]))
                    if key not in seen_slots:
                        seen_slots.add(key)
                        derived_slots.append(sl)

    derived_exports: list[str] = list(existing_run_exports)
    seen_exports: set[str] = {x.lower() for x in derived_exports}
    subdir = ""
    if isinstance(index_doc, dict):
        subdir = str(index_doc.get("subdir", "") or "")
        for dep in index_doc.get("depends", []):
            pkg = _extract_dep_pkg_name(str(dep))
            for lib in _CONDA_DEP_TO_LIBS.get(pkg, ()):
                if lib.lower() not in seen_exports:
                    seen_exports.add(lib.lower())
                    derived_exports.append(lib)

    effective_sys = (
        list(caller_sys_allowlist)
        if caller_sys_allowlist is not None
        else _conda_sys_allowlist_for_subdir(subdir)
    )
    return derived_slots, derived_exports, effective_sys


def _detect_conda_python_variant(index: dict[str, Any]) -> tuple[str | None, bool | None]:
    build = str(index.get("build", "") or "")
    depends = [str(d) for d in index.get("depends", []) if isinstance(d, str)]
    m_build = _RE_PY_BUILD_TAG.search(build)
    build_ver = f"3.{m_build.group(1)}" if m_build else None
    build_has_t = bool(m_build.group(2)) if m_build else False

    for dep in depends:
        pkg_name = _extract_dep_pkg_name(dep)
        low = dep.lower()
        if "python-freethreading" in low or "freethreading" in pkg_name:
            m_ft = re.search(r"3\.(\d+)", low)
            return (f"3.{m_ft.group(1)}" if m_ft else build_ver), True
        if pkg_name == "python_abi":
            m_abi = _RE_PY_BUILD_TAG.search(low)
            if m_abi:
                return f"3.{m_abi.group(1)}", bool(m_abi.group(2))
        if pkg_name == "python":
            parts = low.split()
            if len(parts) >= 3:
                m_py = _RE_PY_BUILD_TAG.search(parts[2])
                if m_py:
                    return f"3.{m_py.group(1)}", bool(m_py.group(2))

    if m_build:
        return build_ver, True if build_has_t else None
    return None, None


def _is_compiled_extension_path(path: str) -> bool:
    low = path.lower()
    if low.endswith((".so", ".pyd", ".dll", ".dylib")):
        return True
    return ".so." in low


def verify_conda_artifact_variant(
    conda_meta: dict[str, Any],
    members: list[dict[str, Any]],
) -> dict[str, Any]:
    """Verify conda artifact layout: non-empty, noarch purity, cp3XXt vs cp3XX alignment."""
    raw_idx = conda_meta.get("index")
    index: dict[str, Any] = raw_idx if isinstance(raw_idx, dict) else conda_meta
    paths = [_strip_dot_slash(str(m.get("path", ""))) for m in members]
    noarch = str(index.get("noarch", "") or "").lower()
    subdir = str(index.get("subdir", "") or "").lower()
    py_ver, is_ft = _detect_conda_python_variant(index)

    violations: list[dict[str, Any]] = []
    if not paths:
        violations.append(
            {"check": "non_empty_package", "detail": "package contains zero payload members"}
        )

    if noarch == "python":
        for p in paths:
            if _is_compiled_extension_path(p):
                violations.append({"check": "noarch_compiled_extension", "member": p})

    if is_ft is not None and noarch != "python":
        is_win = subdir.startswith("win-")
        for p in paths:
            if not is_win:
                m_dir = _RE_SITE_PKG_DIR.match(p)
                if m_dir:
                    obs_ver, obs_t = m_dir.group(1), bool(m_dir.group(2))
                    if is_ft and not obs_t:
                        violations.append(
                            {
                                "check": "freethreaded_site_packages_mismatch",
                                "expected_prefix": f"lib/python{py_ver or obs_ver}t/site-packages/",
                                "member": p,
                            }
                        )
                    elif (not is_ft) and obs_t:
                        violations.append(
                            {
                                "check": "gil_site_packages_mismatch",
                                "expected_prefix": f"lib/python{py_ver or obs_ver}/site-packages/",
                                "member": p,
                            }
                        )
                    elif py_ver and obs_ver != py_ver:
                        suffix = "t" if is_ft else ""
                        violations.append(
                            {
                                "check": "python_version_site_packages_mismatch",
                                "expected_prefix": f"lib/python{py_ver}{suffix}/site-packages/",
                                "member": p,
                            }
                        )
            if _is_compiled_extension_path(p):
                m_so = _RE_CPYTHON_SO_TAG.search(p)
                if m_so:
                    so_ver, so_t = f"3.{m_so.group(1)}", bool(m_so.group(2))
                    if (is_ft != so_t) or (py_ver is not None and so_ver != py_ver):
                        violations.append(
                            {
                                "check": (
                                    "freethreaded_abi_tag_mismatch"
                                    if is_ft
                                    else "gil_abi_tag_mismatch"
                                ),
                                "member": p,
                            }
                        )
            m_pyd = _RE_WIN_PYD_TAG.search(p)
            if m_pyd and p.lower().endswith(".pyd"):
                pyd_ver, pyd_t = f"3.{m_pyd.group(1)}", bool(m_pyd.group(2))
                if (is_ft != pyd_t) or (py_ver is not None and pyd_ver != py_ver):
                    violations.append(
                        {
                            "check": (
                                "freethreaded_abi_tag_mismatch"
                                if is_ft
                                else "gil_abi_tag_mismatch"
                            ),
                            "member": p,
                        }
                    )
    elif py_ver is not None and noarch != "python":
        is_win = subdir.startswith("win-")
        for p in paths:
            if not is_win:
                m_dir = _RE_SITE_PKG_DIR.match(p)
                if m_dir:
                    obs_ver, obs_t = m_dir.group(1), bool(m_dir.group(2))
                    if obs_ver != py_ver:
                        suffix = "t" if obs_t else ""
                        violations.append(
                            {
                                "check": "python_version_site_packages_mismatch",
                                "expected_prefix": f"lib/python{py_ver}{suffix}/site-packages/",
                                "member": p,
                            }
                        )
            if _is_compiled_extension_path(p):
                m_so = _RE_CPYTHON_SO_TAG.search(p)
                if m_so:
                    so_ver, so_t = f"3.{m_so.group(1)}", bool(m_so.group(2))
                    if so_ver != py_ver:
                        violations.append(
                            {
                                "check": (
                                    "freethreaded_abi_tag_mismatch"
                                    if so_t
                                    else "gil_abi_tag_mismatch"
                                ),
                                "member": p,
                            }
                        )
            m_pyd = _RE_WIN_PYD_TAG.search(p)
            if m_pyd and p.lower().endswith(".pyd"):
                pyd_ver, pyd_t = f"3.{m_pyd.group(1)}", bool(m_pyd.group(2))
                if pyd_ver != py_ver:
                    violations.append(
                        {
                            "check": (
                                "freethreaded_abi_tag_mismatch"
                                if pyd_t
                                else "gil_abi_tag_mismatch"
                            ),
                            "member": p,
                        }
                    )

    ok = len(violations) == 0
    return {
        "ok": ok,
        "verdict": "WHITE" if ok else "BLACK",
        "reason_code": (
            "WHITE_CONDA_VARIANT_LAYOUT_VALID" if ok else "BLACK_CONDA_VARIANT_LAYOUT_MISMATCH"
        ),
        "member_count": len(members),
        "noarch": noarch,
        "detected_python": py_ver,
        "is_freethreaded": is_ft,
        "violations": violations,
    }


# ---------------------------------------------------------------------------
# Canonicalization & Transformation Receipt
# ---------------------------------------------------------------------------


def _add_canonical_tar_member(
    out_tf: tarfile.TarFile,
    m: dict[str, Any],
    source_date_epoch: int,
) -> None:
    info = tarfile.TarInfo(name=str(m["path"]).lstrip("./"))
    info.uid = 0
    info.gid = 0
    info.uname = ""
    info.gname = ""
    info.mtime = min(int(m["mtime"]), source_date_epoch) if source_date_epoch >= 0 else 0
    info.mode = 0o755 if (int(m["mode"]) & 0o111) else 0o644
    kind = str(m["kind"])
    if kind in ("symlink", "hardlink"):
        info.type = tarfile.SYMTYPE if kind == "symlink" else tarfile.LNKTYPE
        info.linkname = str(m["link_target"])
        out_tf.addfile(info)
    else:
        data = bytes.fromhex(str(m["data_hex"]))
        info.size = len(data)
        out_tf.addfile(info, io.BytesIO(data))


def canonicalize_tar_bytes(raw_tar: bytes, *, source_date_epoch: int = 0) -> bytes:
    """Rewrite a tar archive into deterministic normal form (sorted, uid/gid=0, modes)."""
    clean_sorted = sorted(
        [_raw_member_to_hex_dict(m) for m in _load_tar_raw_members(raw_tar)],
        key=lambda m: str(m["path"]).lstrip("./"),
    )
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as out_tf:
        for m in clean_sorted:
            _add_canonical_tar_member(out_tf, m, source_date_epoch)
    return buf.getvalue()


def canonicalize_archive_with_receipt(
    source: Path | bytes,
    *,
    source_date_epoch: int = 0,
    max_archive_bytes: int = MAX_ARCHIVE_BYTES,
    max_expansion_ratio: int = MAX_EXPANSION_RATIO,
) -> tuple[bytes, dict[str, Any]]:
    """Rewrite any supported archive to canonical tar bytes and emit a v2 transformation receipt."""
    bundle = _load_archive_bundle(
        source,
        max_archive_bytes=max_archive_bytes,
        max_expansion_ratio=max_expansion_ratio,
    )
    orig_paths = [m.path.lstrip("./") for m in bundle.members]
    sorted_members = sorted(bundle.members, key=lambda m: m.path.lstrip("./"))
    sorted_paths = [m.path.lstrip("./") for m in sorted_members]

    reordered_members = sorted(
        {
            p
            for idx, p in enumerate(sorted_paths)
            if idx >= len(orig_paths) or orig_paths[idx] != p
        }
    )
    rewritten_modes: list[dict[str, Any]] = []
    digest_lines: list[str] = []

    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as out_tf:
        for m in sorted_members:
            clean_path = m.path.lstrip("./")
            old_perm = m.mode & 0o7777
            new_perm = 0o755 if (old_perm & 0o111) else 0o644
            if old_perm != new_perm:
                rewritten_modes.append(
                    {"member": clean_path, "from_mode": old_perm, "to_mode": new_perm}
                )
            info = tarfile.TarInfo(name=clean_path)
            info.uid = 0
            info.gid = 0
            info.uname = ""
            info.gname = ""
            info.mtime = min(m.mtime, source_date_epoch) if source_date_epoch >= 0 else 0
            info.mode = new_perm
            if m.kind in ("symlink", "hardlink"):
                info.type = tarfile.SYMTYPE if m.kind == "symlink" else tarfile.LNKTYPE
                info.linkname = m.link_target
                out_tf.addfile(info)
                data_sha = sha256_bytes(b"")
            else:
                info.size = len(m.data)
                out_tf.addfile(info, io.BytesIO(m.data))
                data_sha = sha256_bytes(m.data)
            digest_lines.append(f"{clean_path}:{m.kind}:{new_perm:o}:{m.link_target}:{data_sha}\n")

    canonical_tar = buf.getvalue()
    receipt = finalize_receipt(
        {
            "schema_version": RECEIPT_SCHEMA_VERSION,
            "original_artifact_sha256": bundle.artifact_sha256,
            "canonical_tar_sha256": sha256_bytes(canonical_tar),
            "normal_form_sha256": sha256_text("".join(digest_lines)),
            "member_count": len(sorted_members),
            "source_date_epoch": source_date_epoch,
            "rewritten_modes": rewritten_modes,
            "reordered_members": reordered_members,
        }
    )
    return canonical_tar, receipt


# ---------------------------------------------------------------------------
# Prefix Scanner & Bounds-Safe ELF/Mach-O/PE Binary Parser (1:1 Rust Parity)
# ---------------------------------------------------------------------------


def _in_reloc_slot_py(
    slots: list[dict[str, Any]],
    member: str,
    pos: int,
    pat_len: int,
) -> bool:
    for sl in slots:
        st = max(0, int(sl.get("start", 0)))
        ln = max(0, int(sl.get("length", 0)))
        if str(sl.get("member", "")) == member and pos >= st and pos + pat_len <= st + ln:
            return True
    return False


def _find_outside_slots(
    haystack: bytes,
    needle: bytes,
    slots: list[dict[str, Any]],
    member: str,
    *,
    enforce_slots: bool,
) -> int | None:
    if not needle or len(haystack) < len(needle):
        return None
    start = 0
    while True:
        pos = haystack.find(needle, start)
        if pos < 0:
            return None
        if not (enforce_slots and _in_reloc_slot_py(slots, member, pos, len(needle))):
            return pos
        start = pos + 1


def _scan_member_prefixes_py(
    m: _RawMember,
    prefixes: list[str],
    slots: list[dict[str, Any]],
) -> tuple[int, str, str] | None:
    if not m.data and not m.extra_scan:
        return None
    for p in prefixes:
        if not p:
            continue
        fwd, bwd = p.replace("\\", "/"), p.replace("/", "\\")
        patterns = (
            (fwd.encode("utf-8"), "utf-8"),
            (bwd.encode("utf-8"), "utf-8"),
            (fwd.encode("utf-16le"), "utf-16le"),
            (bwd.encode("utf-16le"), "utf-16le"),
        )
        for pat, enc in patterns:
            off = _find_outside_slots(m.data, pat, slots, m.path, enforce_slots=True)
            if off is not None:
                return off, p, enc
            off2 = _find_outside_slots(m.extra_scan, pat, slots, m.path, enforce_slots=False)
            if off2 is not None:
                return off2, p, f"pyc-{enc}"
    return None


def _read_u16(buf: bytes, off: int, le: bool) -> int | None:
    if off < 0 or off + 2 > len(buf):
        return None
    val: int = struct.unpack("<H" if le else ">H", buf[off : off + 2])[0]
    return val


def _read_u32(buf: bytes, off: int, le: bool) -> int | None:
    if off < 0 or off + 4 > len(buf):
        return None
    val: int = struct.unpack("<I" if le else ">I", buf[off : off + 4])[0]
    return val


def _read_u64(buf: bytes, off: int, le: bool) -> int | None:
    if off < 0 or off + 8 > len(buf):
        return None
    val: int = struct.unpack("<Q" if le else ">Q", buf[off : off + 8])[0]
    return val


def _read_cstr(buf: bytes, off: int) -> str | None:
    if off < 0 or off > len(buf):
        return None
    tail = buf[off:]
    nul = tail.find(b"\x00")
    raw = tail[:nul] if nul >= 0 else tail
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return None


def _read_elf_layout_py(data: bytes, is64: bool, le: bool) -> tuple[int, int, int] | None:
    if is64:
        if len(data) < 64:
            return None
        phoff, phent, phnum = (
            _read_u64(data, 32, le),
            _read_u16(data, 54, le),
            _read_u16(data, 56, le),
        )
    else:
        phoff, phent, phnum = (
            _read_u32(data, 28, le),
            _read_u16(data, 42, le),
            _read_u16(data, 44, le),
        )
    if phoff is None or phent is None or phnum is None:
        return None
    return phoff, phent, phnum


def _parse_elf_py(data: bytes) -> tuple[list[str], list[str], list[str]]:
    if len(data) < 52 or data[4] not in (1, 2) or data[5] not in (1, 2):
        raise ValueError("invalid or truncated ELF header")
    is64 = data[4] == 2
    le = data[5] == 1
    layout = _read_elf_layout_py(data, is64, le)
    if layout is None:
        raise ValueError("truncated ELF layout")
    return _parse_elf_phdrs_py(data, is64, le, layout[0], layout[1], layout[2])


def _read_one_phdr_py(data: bytes, base: int, is64: bool, le: bool) -> tuple[int, int, int, int]:
    p_type = _read_u32(data, base, le) or 0
    if is64:
        return (
            p_type,
            _read_u64(data, base + 8, le) or 0,
            _read_u64(data, base + 16, le) or 0,
            _read_u64(data, base + 32, le) or 0,
        )
    return (
        p_type,
        _read_u32(data, base + 4, le) or 0,
        _read_u32(data, base + 8, le) or 0,
        _read_u32(data, base + 16, le) or 0,
    )


def _parse_elf_phdrs_py(
    data: bytes,
    is64: bool,
    le: bool,
    phoff: int,
    phentsize: int,
    phnum: int,
) -> tuple[list[str], list[str], list[str]]:
    min_ent = 56 if is64 else 32
    if (phnum > 0 and phentsize < min_ent) or (phoff + phnum * phentsize > len(data)):
        raise ValueError("ELF phdr table out of bounds")
    loads: list[tuple[int, int, int]] = []
    dyn_range: tuple[int, int] | None = None
    for i in range(phnum):
        p_type, p_offset, p_vaddr, p_filesz = _read_one_phdr_py(
            data, phoff + i * phentsize, is64, le
        )
        end = p_offset + p_filesz
        if end > len(data):
            raise ValueError("ELF segment out of bounds")
        if p_type == 1:
            loads.append((p_vaddr, p_offset, p_filesz))
        elif p_type == 2:
            dyn_range = (p_offset, end)
    if dyn_range is None:
        return [], [], []
    return _extract_elf_dynamic_py(data, is64, le, loads, data[dyn_range[0] : dyn_range[1]])


def _read_dyn_pair_py(dyn_slice: bytes, pos: int, is64: bool, le: bool) -> tuple[int, int]:
    if is64:
        return _read_u64(dyn_slice, pos, le) or 0, _read_u64(dyn_slice, pos + 8, le) or 0
    return _read_u32(dyn_slice, pos, le) or 0, _read_u32(dyn_slice, pos + 4, le) or 0


def _scan_dyn_tags_py(
    dyn_slice: bytes,
    is64: bool,
    le: bool,
) -> tuple[list[int], list[int], list[int], int | None, int]:
    step = 16 if is64 else 8
    needed_offs: list[int] = []
    rpath_offs: list[int] = []
    soname_offs: list[int] = []
    strtab_vaddr: int | None = None
    strsz = 0
    for pos in range(0, len(dyn_slice) - step + 1, step):
        tag, val = _read_dyn_pair_py(dyn_slice, pos, is64, le)
        if tag == 0:
            break
        if tag == 1:
            needed_offs.append(val)
        elif tag == 14:
            soname_offs.append(val)
        elif tag in (15, 29):
            rpath_offs.append(val)
        elif tag == 5:
            strtab_vaddr = val
        elif tag == 10:
            strsz = val
    return needed_offs, rpath_offs, soname_offs, strtab_vaddr, strsz


def _extract_elf_dynamic_py(
    data: bytes,
    is64: bool,
    le: bool,
    loads: list[tuple[int, int, int]],
    dyn_slice: bytes,
) -> tuple[list[str], list[str], list[str]]:
    needed_offs, rpath_offs, soname_offs, strtab_vaddr, strsz = _scan_dyn_tags_py(
        dyn_slice, is64, le
    )
    if strtab_vaddr is None:
        return [], [], []
    mapped = _map_vaddr_py(strtab_vaddr, loads)
    str_off = strtab_vaddr if mapped is None else mapped
    if str_off + strsz > len(data):
        raise ValueError("ELF strtab out of bounds")
    strtab = data[str_off : str_off + strsz]
    needed = [s for o in needed_offs if (s := _read_cstr(strtab, o))]
    sonames = [s for o in soname_offs if (s := _read_cstr(strtab, o))]
    rpaths = [
        part for o in rpath_offs if (s := _read_cstr(strtab, o)) for part in s.split(":") if part
    ]
    return needed, rpaths, sonames


def _map_vaddr_py(vaddr: int, loads: list[tuple[int, int, int]]) -> int | None:
    for lv, loff, lsz in loads:
        if lv <= vaddr < lv + lsz:
            return loff + (vaddr - lv)
    return None


_MACHO_LAYOUTS: dict[int, tuple[int, bool]] = {
    0xFEEDFACE: (28, False),
    0xCEFAEDFE: (28, True),
    0xFEEDFACF: (32, False),
    0xCFFAEDFE: (32, True),
}


def _parse_macho_cmd_py(
    cslice: bytes,
    cmd: int,
    le: bool,
    needed: list[str],
    rpaths: list[str],
    sonames: list[str],
) -> None:
    if cmd in (0x0C, 0x80000018, 0x8000001F):
        soff = _read_u32(cslice, 8, le)
        raw = _read_cstr(cslice, soff) if soff is not None else None
        if raw is None:
            raise ValueError("dylib name out of bounds")
        base = raw.rsplit("/", 1)[-1]
        if base:
            needed.append(base)
    elif cmd == 0x0D:
        soff = _read_u32(cslice, 8, le)
        raw = _read_cstr(cslice, soff) if soff is not None else None
        if raw is None:
            raise ValueError("dylib id out of bounds")
        base = raw.rsplit("/", 1)[-1]
        if base:
            sonames.append(base)
    elif cmd == 0x8000001C:
        soff = _read_u32(cslice, 8, le)
        raw = _read_cstr(cslice, soff) if soff is not None else None
        if raw is None:
            raise ValueError("rpath out of bounds")
        if raw:
            rpaths.append(raw)


def _parse_macho_py(data: bytes) -> tuple[list[str], list[str], list[str]]:
    magic = _read_u32(data, 0, False)
    if magic not in _MACHO_LAYOUTS:
        raise ValueError("unknown Mach-O magic")
    hdr_sz, le = _MACHO_LAYOUTS[magic]
    ncmds = _read_u32(data, 16, le)
    sizeofcmds = _read_u32(data, 20, le)
    if ncmds is None or sizeofcmds is None or hdr_sz + sizeofcmds > len(data):
        raise ValueError("Mach-O load commands out of bounds")
    cmds_end = hdr_sz + sizeofcmds
    pos = hdr_sz
    needed: list[str] = []
    rpaths: list[str] = []
    sonames: list[str] = []
    for _ in range(ncmds):
        cmd = _read_u32(data, pos, le)
        cmdsize = _read_u32(data, pos + 4, le)
        if cmd is None or cmdsize is None or cmdsize < 8 or pos + cmdsize > cmds_end:
            raise ValueError("invalid Mach-O cmdsize")
        _parse_macho_cmd_py(data[pos : pos + cmdsize], cmd, le, needed, rpaths, sonames)
        pos += cmdsize
    return needed, rpaths, sonames


def _is_non_text_byte(b: int) -> bool:
    return b == 0 or (b < 0x20 and b not in (9, 10, 13)) or b > 0x7E


def _is_pe_candidate_py(path: str, data: bytes) -> bool:
    if data[:2] != b"MZ":
        return False
    if path.lower().endswith((".exe", ".dll", ".pyd", ".sys")):
        return True
    return any(_is_non_text_byte(b) for b in data[:64])


def _parse_pe_py(data: bytes) -> tuple[list[str], list[str], list[str]]:
    pe_off = _read_u32(data, 0x3C, True)
    if len(data) < 64 or pe_off is None or data[pe_off : pe_off + 4] != b"PE\x00\x00":
        raise ValueError("missing PE signature")
    coff_off = pe_off + 4
    num_sec = _read_u16(data, coff_off + 2, True)
    opt_sz = _read_u16(data, coff_off + 16, True)
    opt_off = coff_off + 20
    if (
        num_sec is None
        or opt_sz is None
        or opt_sz < 2
        or opt_off + opt_sz + num_sec * 40 > len(data)
    ):
        raise ValueError("PE optional/section headers out of bounds")
    return _parse_pe_imports_py(data, opt_off, opt_sz, opt_off + opt_sz, num_sec), [], []


def _read_pe_sections_py(data: bytes, sec_off: int, num_sec: int) -> list[tuple[int, int, int]]:
    sections: list[tuple[int, int, int]] = []
    for i in range(num_sec):
        b = sec_off + i * 40
        vsz = _read_u32(data, b + 8, True) or 0
        vaddr = _read_u32(data, b + 12, True) or 0
        rsz = _read_u32(data, b + 16, True) or 0
        roff = _read_u32(data, b + 20, True) or 0
        if roff + rsz > len(data):
            raise ValueError("PE section raw data out of bounds")
        sections.append((vaddr, max(vsz, rsz), roff))
    return sections


def _scan_pe_import_table_py(
    data: bytes,
    pos: int,
    sections: list[tuple[int, int, int]],
) -> list[str]:
    needed: list[str] = []
    while pos + 20 <= len(data):
        name_rva = _read_u32(data, pos + 12, True) or 0
        ft = _read_u32(data, pos + 16, True) or 0
        if name_rva == 0 and ft == 0:
            break
        noff = _map_vaddr_py(name_rva, sections)
        dll = _read_cstr(data, noff) if noff is not None else None
        if dll is None:
            raise ValueError("PE DLL name invalid")
        if dll:
            needed.append(dll)
        pos += 20
    return needed


def _parse_pe_imports_py(
    data: bytes,
    opt_off: int,
    opt_sz: int,
    sec_off: int,
    num_sec: int,
) -> list[str]:
    magic_offsets = {0x10B: 96, 0x20B: 112}
    opt_magic = _read_u16(data, opt_off, True)
    if opt_magic not in magic_offsets:
        raise ValueError("unknown PE optional magic")
    dd_off = opt_off + magic_offsets[opt_magic]
    sections = _read_pe_sections_py(data, sec_off, num_sec)
    if dd_off + 16 > opt_off + opt_sz:
        return []
    imp_rva = _read_u32(data, dd_off + 8, True) or 0
    imp_sz = _read_u32(data, dd_off + 12, True) or 0
    if imp_rva == 0 or imp_sz == 0:
        return []
    pos = _map_vaddr_py(imp_rva, sections)
    if pos is None:
        raise ValueError("PE import RVA unmapped")
    return _scan_pe_import_table_py(data, pos, sections)


def _check_not_upx_py(data: bytes) -> None:
    if b"UPX!" in data:
        raise RuntimeError("UPX_PACKED")


def _inspect_binary_py(m: _RawMember) -> tuple[list[str], list[str], list[str]] | None:
    if m.digest_only or m.kind != "file" or not m.data:
        return None
    data = m.data
    if data.startswith(b"\x7fELF"):
        _check_not_upx_py(data)
        try:
            return _parse_elf_py(data)
        except ValueError as exc:
            raise ValueError("malformed_elf_header") from exc
    if _read_u32(data, 0, False) in _MACHO_LAYOUTS:
        _check_not_upx_py(data)
        try:
            return _parse_macho_py(data)
        except ValueError as exc:
            raise ValueError("malformed_macho_header") from exc
    if _is_pe_candidate_py(m.path, data):
        _check_not_upx_py(data)
        try:
            return _parse_pe_py(data)
        except ValueError as exc:
            raise ValueError("malformed_pe_header") from exc
    return None


# ---------------------------------------------------------------------------
# Receipt Binding & Kernel IR Resolution (1:1 Rust Parity)
# ---------------------------------------------------------------------------


def _compute_malformed_input_sha256(artifact_sha256: str, profile: str, sde: int) -> str:
    return sha256_text(
        canonical_json(
            {
                "artifact_sha256": artifact_sha256,
                "cmd": "prove_payload",
                "error": "malformed_ir",
                "profile": profile,
                "source_date_epoch": sde,
            }
        )
    )


def _compute_pre_ir_input_sha256(artifact_sha256: str, profile: str, sde: int) -> str:
    return sha256_text(
        canonical_json(
            {
                "artifact_sha256": artifact_sha256,
                "cmd": "prove_payload",
                "profile": profile,
                "source_date_epoch": sde,
            }
        )
    )


def _compute_input_sha256_py(
    *,
    artifact_sha256: str,
    profile: str,
    sde: int,
    prefixes: list[str],
    slots: list[dict[str, Any]],
    declared_run_exports: list[str],
    sys_allowlist: list[str],
    provided_libs: list[str],
    members: list[_RawMember],
    member_data_shas: list[str],
) -> str:
    mem_arr = [
        {
            "data_sha256": dsha,
            "declared_sha256": m.declared_sha256,
            "extra_scan_sha256": sha256_bytes(m.extra_scan),
            "gid": m.gid,
            "kind": m.kind,
            "link_target": m.link_target,
            "mode": m.mode & 0o7777,
            "mtime": m.mtime,
            "path": m.path,
            "uid": m.uid,
        }
        for m, dsha in zip(members, member_data_shas, strict=True)
    ]
    slot_arr = [
        {
            "length": max(0, int(sl.get("length", 0))),
            "member": str(sl.get("member", "")),
            "start": max(0, int(sl.get("start", 0))),
        }
        for sl in slots
    ]
    root = {
        "artifact_sha256": artifact_sha256,
        "cmd": "prove_payload",
        "declared_run_exports": declared_run_exports,
        "forbidden_prefixes": prefixes,
        "members": mem_arr,
        "profile": profile,
        "provided_libs": provided_libs,
        "relocation_slots": slot_arr,
        "source_date_epoch": sde,
        "sys_allowlist": sys_allowlist,
    }
    return sha256_text(canonical_json(root))


def _make_payload_resp(
    ctx: _ReceiptCtx,
    verdict: str,
    reason_code: str,
    nf_sha: str,
    witness: dict[str, Any],
) -> dict[str, Any]:
    return finalize_receipt(
        {
            "schema_version": RECEIPT_SCHEMA_VERSION,
            "artifact_sha256": ctx.artifact_sha256,
            "profile": ctx.profile,
            "input_sha256": ctx.input_sha256,
            "verdict": verdict,
            "reason_code": reason_code,
            "normal_form_sha256": nf_sha,
            "witness": witness,
        }
    )


def _slice_arena_py(arena: bytes | None, off: int, length: int) -> bytes:
    if off < 0 or length < 0:
        raise ValueError("negative arena offset or length")
    if length == 0 and arena is None:
        return b""
    if arena is None:
        raise ValueError("arena_path required for offset member")
    end = off + length
    if end > len(arena):
        raise ValueError("arena slice out of bounds")
    return arena[off:end]


def _decode_chunks_py(chunks: list[Any], arena: bytes | None, max_bytes: int) -> bytes:
    out = bytearray()
    for item in chunks:
        if isinstance(item, str):
            try:
                part = bytes.fromhex(item)
            except ValueError as exc:
                raise ValueError("invalid hex") from exc
        elif isinstance(item, dict):
            if "len" in item or "off" in item:
                part = _slice_arena_py(arena, int(item.get("off", 0)), int(item.get("len", 0)))
            else:
                try:
                    part = bytes.fromhex(str(item.get("data_hex", "")))
                except ValueError as exc:
                    raise ValueError("invalid hex") from exc
        else:
            raise ValueError("invalid chunk entry")
        if len(out) + len(part) > max_bytes:
            raise ValueError("chunk exceeds max_archive_bytes")
        out.extend(part)
    return bytes(out)


def _load_validated_arena_py(arena_path: str, max_arena_bytes: int) -> bytes:
    """Validate internal 0600 probatio_arena_ file and read bounded bytes."""
    p = Path(arena_path)
    if ".." in p.parts or not p.name.startswith("probatio_arena_"):
        raise ValueError("invalid arena_path")
    try:
        lst = os.lstat(p)
    except OSError as exc:
        raise ValueError("arena open error") from exc
    if stat.S_ISLNK(lst.st_mode) or not stat.S_ISREG(lst.st_mode):
        raise ValueError("invalid arena_path")
    if os.name != "nt" and (lst.st_mode & 0o077) != 0:
        raise ValueError("invalid arena_path permissions")
    try:
        fd = os.open(p, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0))
    except OSError as exc:
        raise ValueError("arena open error") from exc
    try:
        fst = os.fstat(fd)
        if not stat.S_ISREG(fst.st_mode):
            raise ValueError("invalid arena_path")
        if os.name != "nt" and (fst.st_mode & 0o077) != 0:
            raise ValueError("invalid arena_path permissions")
    except Exception:
        os.close(fd)
        raise
    try:
        with os.fdopen(fd, "rb") as fh:
            arena_buf = fh.read(max_arena_bytes + 1)
    except OSError as exc:
        raise ValueError("arena open error") from exc
    if len(arena_buf) > max_arena_bytes:
        raise ValueError("arena exceeds max_archive_bytes")
    return arena_buf


def _parse_ir_members_py(ir: dict[str, Any]) -> list[_RawMember]:
    raw_max = int(ir.get("max_archive_bytes", MAX_ARCHIVE_BYTES))
    max_arena_bytes = max(1, min(raw_max, MAX_TRUSTED_ARCHIVE_BYTES))
    arena_path = str(ir.get("arena_path", "") or "")
    arena_buf: bytes | None = (
        _load_validated_arena_py(arena_path, max_arena_bytes) if arena_path else None
    )

    raw_members = ir.get("members", [])
    if isinstance(raw_members, list) and len(raw_members) > MAX_ARCHIVE_MEMBERS:
        raise ValueError("member count exceeds MAX_ARCHIVE_MEMBERS")
    out: list[_RawMember] = []
    for raw_m in raw_members:
        if not isinstance(raw_m, dict):
            continue
        pre_sha: str | None = None
        digest_only = False
        if "data_len" in raw_m:
            data = _slice_arena_py(
                arena_buf, int(raw_m.get("data_off", 0)), int(raw_m.get("data_len", 0))
            )
        elif isinstance(raw_m.get("chunks"), list):
            data = _decode_chunks_py(raw_m["chunks"], arena_buf, max_arena_bytes)
        elif "data_hex" in raw_m:
            try:
                data = bytes.fromhex(str(raw_m.get("data_hex", "")))
            except ValueError as exc:
                raise ValueError("invalid hex") from exc
        elif str(raw_m.get("data_sha256", "")):
            cand = str(raw_m.get("data_sha256", ""))
            if not _RE_SHA256_HEX.match(cand):
                raise ValueError("invalid data_sha256")
            data = b""
            pre_sha = cand.lower()
            digest_only = True
        else:
            data = b""

        if "extra_len" in raw_m:
            extra = _slice_arena_py(
                arena_buf, int(raw_m.get("extra_off", 0)), int(raw_m.get("extra_len", 0))
            )
        else:
            try:
                extra = bytes.fromhex(str(raw_m.get("extra_scan_hex", "")))
            except ValueError as exc:
                raise ValueError("invalid hex") from exc

        raw_kind = str(raw_m.get("kind", "") or "")
        out.append(
            _RawMember(
                path=str(raw_m.get("path", "")),
                kind=raw_kind if raw_kind else "file",
                link_target=str(raw_m.get("link_target", "")),
                mode=int(raw_m.get("mode", 0o644)),
                uid=int(raw_m.get("uid", 0)),
                gid=int(raw_m.get("gid", 0)),
                mtime=int(raw_m.get("mtime", 0)),
                data=data,
                extra_scan=extra,
                declared_sha256=str(raw_m.get("declared_sha256", "")),
                precomputed_data_sha256=pre_sha,
                digest_only=digest_only,
            )
        )
    return out


def _prove_payload_python_ir(ir: dict[str, Any]) -> dict[str, Any]:
    artifact_sha256 = str(ir.get("artifact_sha256", "") or "")
    profile = _normalize_profile(str(ir.get("profile", "") or ""))
    sde = int(ir.get("source_date_epoch", -1))

    try:
        members = _parse_ir_members_py(ir)
    except ValueError as exc:
        ctx = _ReceiptCtx(
            artifact_sha256=artifact_sha256,
            profile=profile,
            input_sha256=_compute_malformed_input_sha256(artifact_sha256, profile, sde),
        )
        return _make_payload_resp(
            ctx,
            "BLACK",
            "BLACK_MALFORMED_PAYLOAD_IR",
            "",
            {"decode_error": str(exc)},
        )

    prefixes = [str(p) for p in ir.get("forbidden_prefixes", []) if isinstance(p, str)]
    slots = [dict(s) for s in ir.get("relocation_slots", []) if isinstance(s, dict)]
    declared_run_exports = [
        str(x) for x in ir.get("declared_run_exports", []) if isinstance(x, str)
    ]
    sys_allowlist = [str(x) for x in ir.get("sys_allowlist", []) if isinstance(x, str)]
    provided_libs = [str(x) for x in ir.get("provided_libs", []) if isinstance(x, str)]

    member_data_shas = [
        m.precomputed_data_sha256 if m.precomputed_data_sha256 is not None else sha256_bytes(m.data)
        for m in members
    ]
    input_sha256 = _compute_input_sha256_py(
        artifact_sha256=artifact_sha256,
        profile=profile,
        sde=sde,
        prefixes=prefixes,
        slots=slots,
        declared_run_exports=declared_run_exports,
        sys_allowlist=sys_allowlist,
        provided_libs=provided_libs,
        members=members,
        member_data_shas=member_data_shas,
    )
    ctx = _ReceiptCtx(artifact_sha256=artifact_sha256, profile=profile, input_sha256=input_sha256)

    allowed: set[str] = {
        item.lower()
        for group in (declared_run_exports, sys_allowlist, provided_libs)
        for item in group
    }
    for m in members:
        if _is_unsafe_member_path(m.path):
            continue
        is_link = m.kind in ("symlink", "hardlink")
        if m.kind == "file" or (is_link and not _is_escaping_link(m.path, m.link_target)):
            base = m.path.rsplit("/", 1)[-1]
            if base:
                allowed.add(base.lower())

    # Pre-pass: harvest ELF DT_SONAME and Mach-O LC_ID_DYLIB from valid members.
    parsed_cache: list[tuple[str, Any]] = []
    for m in members:
        try:
            parsed = _inspect_binary_py(m)
            parsed_cache.append(("ok", parsed))
            if parsed is not None and not _is_unsafe_member_path(m.path):
                for sn in parsed[2]:
                    base = sn.replace("\\", "/").rsplit("/", 1)[-1]
                    if base:
                        allowed.add(base.lower())
        except RuntimeError:
            parsed_cache.append(("upx", None))
        except ValueError as exc:
            parsed_cache.append(("err", str(exc)))

    err = _audit_members_py(ctx, members, parsed_cache, prefixes, slots, allowed)
    return err if err is not None else _check_normal_form_py(ctx, members, member_data_shas, sde)


def _is_bad_path_or_link_py(m: _RawMember) -> bool:
    is_link = m.kind in ("symlink", "hardlink")
    return _is_unsafe_member_path(m.path) or (is_link and _is_escaping_link(m.path, m.link_target))


def _audit_members_py(
    ctx: _ReceiptCtx,
    members: list[_RawMember],
    parsed_cache: list[tuple[str, Any]],
    prefixes: list[str],
    slots: list[dict[str, Any]],
    allowed: set[str],
) -> dict[str, Any] | None:
    for m, bin_entry in zip(members, parsed_cache, strict=True):
        if _is_bad_path_or_link_py(m):
            return _make_payload_resp(
                ctx,
                "BLACK",
                "BLACK_ARCHIVE_LINK_OR_PATH_ESCAPE",
                "",
                {"member": m.path, "link_target": m.link_target},
            )
        leak = _scan_member_prefixes_py(m, prefixes, slots)
        if leak is not None:
            off, leaked_p, enc = leak
            return _make_payload_resp(
                ctx,
                "BLACK",
                "BLACK_BUILD_PREFIX_LEAK",
                "",
                {
                    "member": m.path,
                    "byte_offset_hex": f"0x{off:08x}",
                    "leaked_prefix": leaked_p,
                    "encoding": enc,
                },
            )
        bin_err = _audit_single_binary_py(ctx, m.path, bin_entry, prefixes, allowed)
        if bin_err is not None:
            return bin_err
    return None


def _audit_single_binary_py(
    ctx: _ReceiptCtx,
    path: str,
    bin_entry: tuple[str, Any],
    prefixes: list[str],
    allowed: set[str],
) -> dict[str, Any] | None:
    status, payload = bin_entry
    if status == "upx":
        return _make_payload_resp(ctx, "BLACK", "BLACK_PACKED_BINARY", "", {"member": path})
    if status == "err":
        return _make_payload_resp(
            ctx,
            "BLACK",
            "BLACK_MALFORMED_BINARY_HEADER",
            "",
            {"member": path, "detail": str(payload)},
        )
    if payload is None:
        return None
    needed, rpaths, _sonames = payload
    for rp in rpaths:
        for p in prefixes:
            if p and p in rp:
                return _make_payload_resp(
                    ctx,
                    "BLACK",
                    "BLACK_BUILD_PREFIX_LEAK",
                    "",
                    {"member": path, "rpath": rp, "leaked_prefix": p},
                )
    for lib in needed:
        base = lib.replace("\\", "/").rsplit("/", 1)[-1]
        if base.lower() not in allowed:
            return _make_payload_resp(
                ctx,
                "BLACK",
                "BLACK_UNDECLARED_DYNAMIC_NEED",
                "",
                {"member": path, "undeclared_needed": base},
            )
    return None


def _validate_strict_meta_py(
    idx: int,
    prev_path: str,
    m: _RawMember,
    sde: int,
    actual_sha: str,
) -> dict[str, Any] | None:
    if idx > 0 and m.path < prev_path:
        return {"field": "entry_order", "prev_member": prev_path, "member": m.path}
    if m.uid != 0 or m.gid != 0:
        return {"field": "uid_gid", "member": m.path}
    perm = m.mode & 0o7777
    if perm not in (0o644, 0o755):
        return {"field": "mode", "member": m.path, "observed_mode": perm}
    if sde >= 0 and m.mtime > sde:
        return {"field": "mtime", "member": m.path}
    if m.declared_sha256 and m.declared_sha256.lower() != actual_sha:
        return {"field": "manifest_digest", "member": m.path}
    return None


def _validate_conda_meta_py(
    seen_paths: set[str],
    m: _RawMember,
    sde: int,
    actual_sha: str,
) -> dict[str, Any] | None:
    if m.path in seen_paths:
        return {"field": "duplicate_path", "member": m.path}
    seen_paths.add(m.path)
    perm = m.mode & 0o7777
    if m.kind == "symlink":
        bad_mode = (perm & 0o7000) != 0 or perm == 0
    else:
        bad_mode = (perm & 0o7002) != 0 or perm == 0
    if bad_mode:
        return {"field": "mode", "member": m.path, "observed_mode": perm}
    if sde >= 0 and m.mtime > sde:
        return {"field": "mtime", "member": m.path}
    if m.declared_sha256 and m.declared_sha256.lower() != actual_sha:
        return {"field": "manifest_digest", "member": m.path}
    return None


def _check_normal_form_py(
    ctx: _ReceiptCtx,
    members: list[_RawMember],
    member_data_shas: list[str],
    sde: int,
) -> dict[str, Any]:
    if ctx.profile == "conda":
        seen_paths: set[str] = set()
        normalized: list[tuple[str, str, int, str, str]] = []
        for m, actual_sha in zip(members, member_data_shas, strict=True):
            bad_meta = _validate_conda_meta_py(seen_paths, m, sde, actual_sha)
            if bad_meta is not None:
                return _make_payload_resp(
                    ctx, "BLACK", "BLACK_NON_CANONICAL_NORMAL_FORM", "", bad_meta
                )
            perm = m.mode & 0o7777
            norm_perm = 0o755 if (perm & 0o111) else 0o644
            normalized.append((m.path, m.kind, norm_perm, m.link_target, actual_sha))
        normalized.sort(key=lambda item: item[0])
        digest_lines = [
            f"{path}:{kind}:{norm_perm:o}:{ltarget}:{actual_sha}\n"
            for path, kind, norm_perm, ltarget, actual_sha in normalized
        ]
        nf_sha = sha256_text("".join(digest_lines))
        return _make_payload_resp(
            ctx, "WHITE", "WHITE_PAYLOAD_CLOSURE_PROVEN", nf_sha, {"member_count": len(members)}
        )

    prev_path = ""
    digest_lines = []
    for idx, (m, actual_sha) in enumerate(zip(members, member_data_shas, strict=True)):
        bad_meta = _validate_strict_meta_py(idx, prev_path, m, sde, actual_sha)
        if bad_meta is not None:
            return _make_payload_resp(ctx, "BLACK", "BLACK_NON_CANONICAL_NORMAL_FORM", "", bad_meta)
        prev_path = m.path
        perm = m.mode & 0o7777
        digest_lines.append(f"{m.path}:{m.kind}:{perm:o}:{m.link_target}:{actual_sha}\n")
    nf_sha = sha256_text("".join(digest_lines))
    return _make_payload_resp(
        ctx, "WHITE", "WHITE_PAYLOAD_CLOSURE_PROVEN", nf_sha, {"member_count": len(members)}
    )


# ---------------------------------------------------------------------------
# Ephemeral 0600 Binary Arena Transport & Public Entrypoint
# ---------------------------------------------------------------------------


def _write_binary_arena(
    members: list[_RawMember],
) -> tuple[str, list[dict[str, Any]], int]:
    """Write raw member payloads to an ephemeral 0600 temp file and return compact descriptors."""
    fd, arena_path = tempfile.mkstemp(prefix="probatio_arena_", suffix=".bin")
    compact_members: list[dict[str, Any]] = []
    offset = 0
    try:
        os.chmod(arena_path, 0o600)
        with os.fdopen(fd, "wb") as fh:
            for m in members:
                data_off = offset
                data_len = len(m.data)
                if data_len:
                    fh.write(m.data)
                    offset += data_len
                extra_off = offset
                extra_len = len(m.extra_scan)
                if extra_len:
                    fh.write(m.extra_scan)
                    offset += extra_len
                compact_members.append(
                    {
                        "path": m.path,
                        "kind": m.kind,
                        "link_target": m.link_target,
                        "mode": m.mode,
                        "uid": m.uid,
                        "gid": m.gid,
                        "mtime": m.mtime,
                        "data_off": data_off,
                        "data_len": data_len,
                        "extra_off": extra_off,
                        "extra_len": extra_len,
                        "declared_sha256": m.declared_sha256,
                    }
                )
    except Exception:
        with contextlib.suppress(OSError):
            os.unlink(arena_path)
        raise
    return arena_path, compact_members, offset


def _format_bomb_hint_py(max_archive_bytes: int) -> str:
    if max_archive_bytes < MAX_TRUSTED_ARCHIVE_BYTES:
        suggested = min(MAX_TRUSTED_ARCHIVE_BYTES, max(max_archive_bytes * 2, 1))
        return f"pass --max-archive-bytes >= {suggested} for this trusted artifact"
    return (
        f"artifact exceeds hard cap ({MAX_TRUSTED_ARCHIVE_BYTES} bytes), "
        "member limit, or max_expansion_ratio"
    )


def _peek_archive_magic(path: Path) -> bytes:
    try:
        return _open_regular_file_bytes(path, 5)[:6]
    except OSError:
        return b""


def _try_direct_rust_archive(
    archive_path: Path,
    *,
    forbidden_prefixes: list[str] | None,
    relocation_slots: list[dict[str, Any]] | None,
    declared_run_exports: list[str] | None,
    sys_allowlist: list[str] | None,
    provided_libs: list[str] | None,
    source_date_epoch: int,
    profile: str,
    max_archive_bytes: int,
    max_expansion_ratio: int,
    auto_conda_metadata: bool,
    verify_variant: bool,
) -> dict[str, Any] | None:
    """Dispatch archive path directly to persistent Rust worker (zero Python unpacking/arena)."""
    if find_worker_binary() is None:
        return None
    magic = _peek_archive_magic(archive_path)
    if magic.startswith((b"BZh", b"\xfd7zXZ\x00")):
        return None
    req: dict[str, Any] = {
        "cmd": "prove_payload",
        "archive_path": str(archive_path),
        "forbidden_prefixes": list(forbidden_prefixes or []),
        "relocation_slots": list(relocation_slots or []),
        "declared_run_exports": list(declared_run_exports or []),
        "provided_libs": list(provided_libs or []),
        "source_date_epoch": source_date_epoch,
        "profile": profile,
        "max_archive_bytes": max_archive_bytes,
        "max_expansion_ratio": max_expansion_ratio,
        "auto_conda_metadata": auto_conda_metadata,
        "verify_variant": verify_variant,
    }
    if sys_allowlist is not None:
        req["sys_allowlist"] = list(sys_allowlist)
    try:
        res = call_rust_worker(req, timeout=60.0)
    except ValueError as exc:
        if "UNSUPPORTED_ARCHIVE_COMPRESSION" in str(exc):
            return None
        raise
    return res


def _prove_archive_source(
    source: Path | bytes,
    *,
    forbidden_prefixes: list[str] | None,
    relocation_slots: list[dict[str, Any]] | None,
    declared_run_exports: list[str] | None,
    sys_allowlist: list[str] | None,
    provided_libs: list[str] | None,
    source_date_epoch: int,
    profile: str,
    max_archive_bytes: int,
    max_expansion_ratio: int,
    auto_conda_metadata: bool,
    verify_variant: bool,
    use_rust: bool,
) -> dict[str, Any]:
    if use_rust:
        if isinstance(source, Path):
            direct = _try_direct_rust_archive(
                source,
                forbidden_prefixes=forbidden_prefixes,
                relocation_slots=relocation_slots,
                declared_run_exports=declared_run_exports,
                sys_allowlist=sys_allowlist,
                provided_libs=provided_libs,
                source_date_epoch=source_date_epoch,
                profile=profile,
                max_archive_bytes=max_archive_bytes,
                max_expansion_ratio=max_expansion_ratio,
                auto_conda_metadata=auto_conda_metadata,
                verify_variant=verify_variant,
            )
            if direct is not None:
                return direct
        elif (
            len(source) <= max_archive_bytes
            and not source.startswith((b"BZh", b"\xfd7zXZ\x00"))
            and find_worker_binary() is not None
        ):
            fd, tmp_arc = tempfile.mkstemp(prefix="probatio_arc_", suffix=".bin")
            try:
                os.chmod(tmp_arc, 0o600)
                with os.fdopen(fd, "wb") as fh:
                    fh.write(source)
                direct = _try_direct_rust_archive(
                    Path(tmp_arc),
                    forbidden_prefixes=forbidden_prefixes,
                    relocation_slots=relocation_slots,
                    declared_run_exports=declared_run_exports,
                    sys_allowlist=sys_allowlist,
                    provided_libs=provided_libs,
                    source_date_epoch=source_date_epoch,
                    profile=profile,
                    max_archive_bytes=max_archive_bytes,
                    max_expansion_ratio=max_expansion_ratio,
                    auto_conda_metadata=auto_conda_metadata,
                    verify_variant=verify_variant,
                )
                if direct is not None:
                    return direct
            finally:
                with contextlib.suppress(OSError):
                    os.unlink(tmp_arc)

    pre_art_sha = ""
    fallback_profile = _normalize_profile(profile)
    try:
        raw_bytes = _read_source_bytes_bounded(source, max_archive_bytes)
        pre_art_sha = sha256_bytes(raw_bytes)
        bundle = _load_archive_bundle(
            raw_bytes,
            max_archive_bytes=max_archive_bytes,
            max_expansion_ratio=max_expansion_ratio,
        )
    except _DecompressionBombError as exc:
        ctx = _ReceiptCtx(
            artifact_sha256=pre_art_sha,
            profile=fallback_profile,
            input_sha256=_compute_pre_ir_input_sha256(
                pre_art_sha, fallback_profile, source_date_epoch
            ),
        )
        return _make_payload_resp(
            ctx,
            "BLACK",
            "BLACK_DECOMPRESSION_BOMB",
            "",
            {
                "detail": str(exc),
                "hint": _format_bomb_hint_py(max_archive_bytes),
                "max_archive_bytes": max_archive_bytes,
            },
        )
    except _ArchiveEscapeError as exc:
        esc_prof = "conda" if profile == "auto" else fallback_profile
        ctx = _ReceiptCtx(
            artifact_sha256=pre_art_sha,
            profile=esc_prof,
            input_sha256=_compute_pre_ir_input_sha256(pre_art_sha, esc_prof, source_date_epoch),
        )
        return _make_payload_resp(
            ctx,
            "BLACK",
            "BLACK_ARCHIVE_LINK_OR_PATH_ESCAPE",
            "",
            {"member": exc.member, "link_target": exc.link_target},
        )
    except (
        tarfile.TarError,
        zipfile.BadZipFile,
        lzma.LZMAError,
        zlib.error,
        EOFError,
        OSError,
    ):
        ctx = _ReceiptCtx(
            artifact_sha256=pre_art_sha,
            profile=fallback_profile,
            input_sha256=_compute_pre_ir_input_sha256(
                pre_art_sha, fallback_profile, source_date_epoch
            ),
        )
        return _make_payload_resp(
            ctx, "BLACK", "BLACK_MALFORMED_ARCHIVE", "", {"detail": "malformed_archive"}
        )

    if profile == "auto":
        effective_profile = "conda" if bundle.is_conda else "strict"
    elif profile in ("strict", "conda"):
        effective_profile = profile
    else:
        raise ValueError(f"unsupported profile: {profile}")

    prefixes_list = list(forbidden_prefixes or [])
    slots_list = list(relocation_slots or [])
    exports_list = list(declared_run_exports or [])
    provided_list = list(provided_libs or [])

    if bundle.is_conda and auto_conda_metadata:
        slots_list, exports_list, allow_list = _derive_conda_metadata(
            bundle,
            existing_slots=slots_list,
            existing_run_exports=exports_list,
            caller_sys_allowlist=sys_allowlist,
        )
    else:
        allow_list = (
            list(sys_allowlist) if sys_allowlist is not None else list(DEFAULT_SYS_ALLOWLIST)
        )

    if verify_variant and (bundle.is_conda or effective_profile == "conda"):
        escaped = next((m for m in bundle.members if _is_bad_path_or_link_py(m)), None)
        if escaped is None:
            variant_res = verify_conda_artifact_variant(
                bundle.conda_meta,
                [{"path": m.path, "kind": m.kind} for m in bundle.members],
            )
            if not variant_res["ok"]:
                member_shas = [sha256_bytes(m.data) for m in bundle.members]
                inp_sha = _compute_input_sha256_py(
                    artifact_sha256=bundle.artifact_sha256,
                    profile=effective_profile,
                    sde=source_date_epoch,
                    prefixes=prefixes_list,
                    slots=slots_list,
                    declared_run_exports=exports_list,
                    sys_allowlist=allow_list,
                    provided_libs=provided_list,
                    members=bundle.members,
                    member_data_shas=member_shas,
                )
                ctx = _ReceiptCtx(
                    artifact_sha256=bundle.artifact_sha256,
                    profile=effective_profile,
                    input_sha256=inp_sha,
                )
                return _make_payload_resp(
                    ctx,
                    "BLACK",
                    "BLACK_CONDA_VARIANT_LAYOUT_MISMATCH",
                    "",
                    {
                        "violations": variant_res["violations"],
                        "member_count": variant_res["member_count"],
                        "noarch": variant_res["noarch"],
                        "detected_python": variant_res["detected_python"],
                        "is_freethreaded": variant_res["is_freethreaded"],
                    },
                )

    arena_path, compact_members, arena_bytes_written = _write_binary_arena(bundle.members)
    try:
        arena_cap = min(MAX_TRUSTED_ARCHIVE_BYTES, max(max_archive_bytes, arena_bytes_written))
        ir = {
            "cmd": "prove_payload",
            "arena_path": arena_path,
            "max_archive_bytes": arena_cap,
            "artifact_sha256": bundle.artifact_sha256,
            "profile": effective_profile,
            "members": compact_members,
            "forbidden_prefixes": prefixes_list,
            "relocation_slots": slots_list,
            "declared_run_exports": exports_list,
            "sys_allowlist": allow_list,
            "provided_libs": provided_list,
            "source_date_epoch": source_date_epoch,
        }
        wire_size = len(canonical_json(ir).encode("utf-8"))
        effective_rust = use_rust and (wire_size <= MAX_STDIN_BYTES)
        wire_cap = max(MAX_STDIN_BYTES, wire_size + 4096)
        return invoke_kernel(
            ir,
            _prove_payload_python_ir,
            use_rust=effective_rust,
            max_wire_bytes=wire_cap,
        )
    finally:
        with contextlib.suppress(OSError):
            os.unlink(arena_path)


@invariant_contract(
    "archive_bytes <= 1073741824 and member_expansion_ratio <= cap and forbid_dynamic_loader_exec",
    max_bytes=MAX_TRUSTED_ARCHIVE_BYTES,
)
@rule_contract(
    "WHITE iff prefix_leaks == 0 and undeclared_dt_needed == 0 and normal_form_meta else BLACK",
    max_bytes=MAX_TRUSTED_ARCHIVE_BYTES,
)
def prove_payload(
    target: Path | str | bytes | dict[str, Any],
    *,
    forbidden_prefixes: list[str] | None = None,
    relocation_slots: list[dict[str, Any]] | None = None,
    declared_run_exports: list[str] | None = None,
    sys_allowlist: list[str] | None = None,
    provided_libs: list[str] | None = None,
    source_date_epoch: int = -1,
    profile: str = "auto",
    max_archive_bytes: int = MAX_ARCHIVE_BYTES,
    max_expansion_ratio: int = MAX_EXPANSION_RATIO,
    auto_conda_metadata: bool = True,
    verify_variant: bool = False,
    use_rust: bool = True,
) -> dict[str, Any]:
    """Prove package archive prefix relocation, dynamic symbol closure, and normal form."""
    if max_archive_bytes < 1 or max_archive_bytes > MAX_TRUSTED_ARCHIVE_BYTES:
        raise ValueError(
            f"max_archive_bytes must be in [1, {MAX_TRUSTED_ARCHIVE_BYTES}], "
            f"got {max_archive_bytes}"
        )
    if max_expansion_ratio < 1:
        raise ValueError(f"max_expansion_ratio must be >= 1, got {max_expansion_ratio}")
    if profile not in ("auto", "strict", "conda"):
        raise ValueError(f"unsupported profile: {profile}")

    if isinstance(target, dict):
        if "arena_path" in target:
            raise ValueError("REJECTED_EXTERNAL_ARENA_PATH")
        if target.get("archive_path"):
            arc_path = Path(str(target["archive_path"]))
            return _prove_archive_source(
                arc_path,
                forbidden_prefixes=(
                    forbidden_prefixes
                    if forbidden_prefixes is not None
                    else target.get("forbidden_prefixes")
                ),
                relocation_slots=(
                    relocation_slots
                    if relocation_slots is not None
                    else target.get("relocation_slots")
                ),
                declared_run_exports=(
                    declared_run_exports
                    if declared_run_exports is not None
                    else target.get("declared_run_exports")
                ),
                sys_allowlist=(
                    sys_allowlist if sys_allowlist is not None else target.get("sys_allowlist")
                ),
                provided_libs=(
                    provided_libs if provided_libs is not None else target.get("provided_libs")
                ),
                source_date_epoch=(
                    source_date_epoch
                    if source_date_epoch != -1
                    else int(target.get("source_date_epoch", -1))
                ),
                profile=str(target.get("profile", profile)) if profile == "auto" else profile,
                max_archive_bytes=int(target.get("max_archive_bytes", max_archive_bytes)),
                max_expansion_ratio=int(target.get("max_expansion_ratio", max_expansion_ratio)),
                auto_conda_metadata=bool(target.get("auto_conda_metadata", auto_conda_metadata)),
                verify_variant=bool(target.get("verify_variant", verify_variant)),
                use_rust=use_rust,
            )
        ir = dict(target)
        ir["cmd"] = "prove_payload"
        ir.setdefault("sys_allowlist", list(DEFAULT_SYS_ALLOWLIST))
        if profile != "auto":
            ir["profile"] = profile
        else:
            ir["profile"] = _normalize_profile(str(ir.get("profile", "strict") or "strict"))
        ir.setdefault("max_archive_bytes", max_archive_bytes)
        ir.setdefault("artifact_sha256", "")
        wire_size = len(canonical_json(ir).encode("utf-8"))
        effective_rust = use_rust and (wire_size <= MAX_STDIN_BYTES)
        wire_cap = max(MAX_STDIN_BYTES, max_archive_bytes * 2 + 1_048_576)
        return invoke_kernel(
            ir,
            _prove_payload_python_ir,
            use_rust=effective_rust,
            max_wire_bytes=wire_cap,
        )

    src: Path | bytes = Path(target) if isinstance(target, str) else target
    return _prove_archive_source(
        src,
        forbidden_prefixes=forbidden_prefixes,
        relocation_slots=relocation_slots,
        declared_run_exports=declared_run_exports,
        sys_allowlist=sys_allowlist,
        provided_libs=provided_libs,
        source_date_epoch=source_date_epoch,
        profile=profile,
        max_archive_bytes=max_archive_bytes,
        max_expansion_ratio=max_expansion_ratio,
        auto_conda_metadata=auto_conda_metadata,
        verify_variant=verify_variant,
        use_rust=use_rust,
    )


register_python_fallback("prove_payload", _prove_payload_python_ir)
