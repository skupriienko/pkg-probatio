"""Comprehensive 5-tier tests for the 5 Wave 3 provers with 100% Python<->Rust parity.

Covers:
1. prove_sysroot: glibc/libstdcxx/osx/cuda floors, exec stack, subdir arch, ELF cycle guard.
2. prove_pip_bridge: RECORD integrity, PyPI<->Conda deps, entry points, CFEP-25 noarch checks.
3. prove_recipe_v1: CEP-13 schema, context cycles, CFEP-25, Galois SAT, v0<->v1 parity.
4. prove_clobber: disjoint split outputs, path/case-fold clobber, orphan prefix, symlinks.
5. prove_provenance: archive safety, zero-fuzz patches, ../ traversal, license & static bundles.
6. CLI subcommands, 5 MCP tools (pkg_probatio_prove_*), certify_lifecycle 15-stage integration,
   and Hypothesis property invariants (clobber symmetry, determinism).
"""

from __future__ import annotations

import base64
import hashlib
import io
import json
import struct
import sys
import tarfile
from pathlib import Path
from typing import Any

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from pkg_probatio import (
    RECEIPT_SCHEMA_VERSION,
    certify_lifecycle,
    prove_clobber,
    prove_pip_bridge,
    prove_provenance,
    prove_recipe_v1,
    prove_sysroot,
)
from pkg_probatio.cli import main as cli_main
from pkg_probatio.mcp_server import handle_request
from pkg_probatio.zstd_codec import ZSTD_MAGIC_U32

# ---------------------------------------------------------------------------
# Parity & Binary Helpers (Pure 7-bit ASCII)
# ---------------------------------------------------------------------------


def _assert_parity(fn: Any, *args: Any, **kwargs: Any) -> dict[str, Any]:
    r_rust = fn(*args, use_rust=True, **kwargs)
    r_py = fn(*args, use_rust=False, **kwargs)
    assert r_rust["ok"] is True
    assert r_rust["schema_version"] == RECEIPT_SCHEMA_VERSION
    assert r_rust["input_sha256"] == r_py["input_sha256"]
    assert r_rust["verdict"] == r_py["verdict"]
    assert r_rust["reason_code"] == r_py["reason_code"]
    assert r_rust["witness"] == r_py["witness"]
    assert r_rust["receipt_sha256"] == r_py["receipt_sha256"]
    assert r_rust == r_py
    return dict(r_rust)


def _encode_zstd_rle_frame(byte_val: int, count: int) -> bytes:
    out = bytearray()
    out.extend(struct.pack("<I", ZSTD_MAGIC_U32))
    out.append(0xA0)
    out.extend(struct.pack("<I", count))
    rem = count
    while rem > 0:
        step = min(rem, 131_072)
        rem -= step
        is_last = 1 if rem == 0 else 0
        bh = (step << 3) | (1 << 1) | is_last
        out.extend(struct.pack("<I", bh)[:3])
        out.append(byte_val)
    return bytes(out)


def _build_tar_bytes(entries: list[dict[str, Any]], *, gz: bool = False) -> bytes:
    buf = io.BytesIO()
    mode = "w:gz" if gz else "w"
    with tarfile.open(fileobj=buf, mode=mode) as tf:  # type: ignore[call-overload]
        for ent in entries:
            ti = tarfile.TarInfo(name=str(ent["path"]))
            ti.mode = int(ent.get("mode", 0o644))
            ti.uid = 0
            ti.gid = 0
            ti.mtime = 1_700_000_000
            kind = str(ent.get("kind", "file"))
            if kind == "symlink":
                ti.type = tarfile.SYMTYPE
                ti.linkname = str(ent["link_target"])
                ti.size = 0
                tf.addfile(ti)
            else:
                data = bytes(ent.get("data", b""))
                ti.type = tarfile.REGTYPE
                ti.size = len(data)
                tf.addfile(ti, io.BytesIO(data))
    return buf.getvalue()


def _build_elf64(
    *,
    e_machine: int = 0x3E,
    exec_stack: bool = False,
    verneed_syms: list[str] | None = None,
    cyclic_verneed: bool = False,
) -> bytes:
    syms = verneed_syms or []
    phnum = 1 if exec_stack else 0
    phoff = 64 if exec_stack else 0
    phentsize = 56
    ph_bytes = b""
    if exec_stack:
        ph_bytes = struct.pack(
            "<IIQQQQQQ",
            0x6474E551,
            7,
            0,
            0,
            0,
            0,
            0,
            16,
        )

    dynstr = bytearray(b"\x00")
    sym_offs: list[int] = []
    for s in syms:
        sym_offs.append(len(dynstr))
        dynstr.extend(s.encode("ascii") + b"\x00")

    verneed = bytearray()
    for idx, name_off in enumerate(sym_offs):
        if cyclic_verneed and idx == 0:
            # Self-referential vn_next / vna_next to test bounded loop guard
            vn_next = 0 if len(sym_offs) == 1 else 0
            verneed.extend(struct.pack("<HHIII", 1, 1, 0, 16, 16 if len(sym_offs) == 1 else 0))
            verneed.extend(struct.pack("<IHHII", 0, 0, 2 + idx, name_off, 16))
        else:
            vn_next = 32 if idx + 1 < len(sym_offs) else 0
            verneed.extend(struct.pack("<HHIII", 1, 1, 0, 16, vn_next))
            verneed.extend(struct.pack("<IHHII", 0, 0, 2 + idx, name_off, 0))

    body_off = 64 + len(ph_bytes)
    dynstr_off = body_off
    verneed_off = dynstr_off + len(dynstr)
    shoff = verneed_off + len(verneed)

    sh_null = b"\x00" * 64
    sh_dynstr = struct.pack(
        "<IIQQQQIIQQ",
        0,
        3,
        2,
        0,
        dynstr_off,
        len(dynstr),
        0,
        0,
        1,
        0,
    )
    sh_verneed = struct.pack(
        "<IIQQQQIIQQ",
        0,
        0x6FFFFFFE,
        2,
        0,
        verneed_off,
        len(verneed),
        1,
        len(sym_offs),
        4,
        0,
    )
    shnum = 3 if syms else 0
    actual_shoff = shoff if syms else 0

    ehdr = struct.pack(
        "<16sHHIQQQIHHHHHH",
        b"\x7fELF\x02\x01\x01" + b"\x00" * 9,
        3,
        e_machine,
        1,
        0,
        phoff,
        actual_shoff,
        0,
        64,
        phentsize,
        phnum,
        64,
        shnum,
        0,
    )
    if syms:
        return ehdr + ph_bytes + bytes(dynstr) + bytes(verneed) + sh_null + sh_dynstr + sh_verneed
    return ehdr + ph_bytes


def _build_macho_arm64(minos_major: int, minos_minor: int) -> bytes:
    minos = (minos_major << 16) | (minos_minor << 8)
    lc = struct.pack("<IIIIII", 0x32, 24, 1, minos, minos, 0)
    hdr = struct.pack("<IIIIIIII", 0xFEEDFACF, 0x0100000C, 0, 6, 1, len(lc), 0, 0)
    return hdr + lc


def _b64_sha256(data: bytes) -> str:
    return base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode("ascii")


def _make_clean_pip_files() -> dict[str, bytes]:
    init_py = b"def main() -> int:\n    return 0\n"
    meta = (
        b"Metadata-Version: 2.1\n"
        b"Name: demo-bridge\n"
        b"Version: 1.0.0\n"
        b"Requires-Python: >=3.10\n"
        b"Requires-Dist: PyYAML >=6.0\n"
        b"Requires-Dist: torch >=2.1\n"
        b"Requires-Dist: pywin32 >=300; sys_platform == 'win32'\n"
        b"Requires-Dist: pytest >=7.0; extra == 'test'\n"
    )
    wheel = (
        b"Wheel-Version: 1.0\n"
        b"Generator: flit 3.9.0\n"
        b"Root-Is-Purelib: true\n"
        b"Tag: py3-none-any\n"
    )
    ep = b"[console_scripts]\ndemo-cli = demo_bridge.cli:main\n"
    record_lines = [
        f"demo_bridge/__init__.py,sha256={_b64_sha256(init_py)},{len(init_py)}",
        f"demo_bridge/cli.py,sha256={_b64_sha256(init_py)},{len(init_py)}",
        f"demo_bridge-1.0.0.dist-info/METADATA,sha256={_b64_sha256(meta)},{len(meta)}",
        f"demo_bridge-1.0.0.dist-info/WHEEL,sha256={_b64_sha256(wheel)},{len(wheel)}",
        f"demo_bridge-1.0.0.dist-info/entry_points.txt,sha256={_b64_sha256(ep)},{len(ep)}",
        "demo_bridge-1.0.0.dist-info/RECORD,,",
    ]
    record = ("\n".join(record_lines) + "\n").encode("utf-8")
    index_json = json.dumps(
        {
            "name": "demo-bridge",
            "version": "1.0.0",
            "subdir": "noarch",
            "noarch": "python",
            "depends": ["python >=3.10", "pyyaml >=6.0", "pytorch >=2.0"],
        }
    ).encode("utf-8")
    return {
        "info/index.json": index_json,
        "site-packages/demo_bridge/__init__.py": init_py,
        "site-packages/demo_bridge/cli.py": init_py,
        "site-packages/demo_bridge-1.0.0.dist-info/METADATA": meta,
        "site-packages/demo_bridge-1.0.0.dist-info/WHEEL": wheel,
        "site-packages/demo_bridge-1.0.0.dist-info/entry_points.txt": ep,
        "site-packages/demo_bridge-1.0.0.dist-info/RECORD": record,
    }


def _dict_to_tar_bytes(files: dict[str, bytes], *, gz: bool = True) -> bytes:
    entries = [{"path": k, "data": v} for k, v in sorted(files.items())]
    return _build_tar_bytes(entries, gz=gz)


# ---------------------------------------------------------------------------
# Tier 1: prove_sysroot (WHITE + all BLACK_* + CWE + Parity)
# ---------------------------------------------------------------------------


def test_sysroot_white_and_all_black_reason_codes() -> None:
    index_linux = json.dumps(
        {
            "name": "demo-ext",
            "version": "1.0.0",
            "subdir": "linux-64",
            "depends": ["__glibc >=2.17,<3.0.a0", "libstdcxx-ng >=11.2.0"],
        }
    ).encode("utf-8")

    # WHITE
    arc_white = _dict_to_tar_bytes(
        {
            "info/index.json": index_linux,
            "lib/libdemo.so": _build_elf64(
                e_machine=0x3E,
                verneed_syms=["GLIBC_2.17", "GLIBCXX_3.4.29"],
            ),
        }
    )
    r_w = _assert_parity(prove_sysroot, arc_white)
    assert r_w["verdict"] == "WHITE"
    assert r_w["reason_code"] == "WHITE_SYSROOT_FLOOR_VERIFIED"

    # BLACK_GLIBC_FLOOR_EXCEEDED
    arc_glibc = _dict_to_tar_bytes(
        {
            "info/index.json": index_linux,
            "lib/libdemo.so": _build_elf64(e_machine=0x3E, verneed_syms=["GLIBC_2.34"]),
        }
    )
    assert _assert_parity(prove_sysroot, arc_glibc)["reason_code"] == "BLACK_GLIBC_FLOOR_EXCEEDED"

    # BLACK_CXXABI_FLOOR_EXCEEDED
    arc_cxx = _dict_to_tar_bytes(
        {
            "info/index.json": index_linux,
            "lib/libdemo.so": _build_elf64(e_machine=0x3E, verneed_syms=["GLIBCXX_3.4.32"]),
        }
    )
    assert _assert_parity(prove_sysroot, arc_cxx)["reason_code"] == "BLACK_CXXABI_FLOOR_EXCEEDED"

    # BLACK_EXECUTABLE_STACK
    arc_stack = _dict_to_tar_bytes(
        {
            "info/index.json": index_linux,
            "lib/libdemo.so": _build_elf64(e_machine=0x3E, exec_stack=True),
        }
    )
    assert _assert_parity(prove_sysroot, arc_stack)["reason_code"] == "BLACK_EXECUTABLE_STACK"

    # BLACK_SUBDIR_ARCH_MISMATCH
    arc_arch = _dict_to_tar_bytes(
        {
            "info/index.json": index_linux,
            "lib/libdemo.so": _build_elf64(e_machine=0xB7),
        }
    )
    assert _assert_parity(prove_sysroot, arc_arch)["reason_code"] == "BLACK_SUBDIR_ARCH_MISMATCH"

    # BLACK_OSX_SDK_FLOOR_EXCEEDED
    index_osx = json.dumps(
        {
            "name": "demo-osx",
            "version": "1.0.0",
            "subdir": "osx-arm64",
            "depends": ["__osx >=11.0,<15.0"],
        }
    ).encode("utf-8")
    arc_osx = _dict_to_tar_bytes(
        {
            "info/index.json": index_osx,
            "lib/libdemo.dylib": _build_macho_arm64(14, 0),
        }
    )
    assert _assert_parity(prove_sysroot, arc_osx)["reason_code"] == "BLACK_OSX_SDK_FLOOR_EXCEEDED"

    # BLACK_CUDA_ARCH_FLOOR_MISMATCH
    r_cuda = _assert_parity(
        prove_sysroot,
        {
            "target_subdir": "linux-64",
            "declared_cuda": "11.8",
            "members": [
                {
                    "path": "lib/libkern.so",
                    "kind": "file",
                    "data_hex": b".target sm_100\n".hex(),
                }
            ],
        },
    )
    assert r_cuda["reason_code"] == "BLACK_CUDA_ARCH_FLOOR_MISMATCH"


def test_sysroot_cwe_adversarial_and_cycle_guard() -> None:
    # Cyclic ELF verneed offsets must terminate cleanly without hanging
    elf_cyc = _build_elf64(e_machine=0x3E, verneed_syms=["GLIBC_2.17"], cyclic_verneed=True)
    r_cyc = _assert_parity(
        prove_sysroot,
        {
            "target_subdir": "linux-64",
            "declared_glibc": "2.17",
            "members": [{"path": "lib/libcyc.so", "kind": "file", "data_hex": elf_cyc.hex()}],
        },
    )
    assert r_cyc["verdict"] == "WHITE"

    # Unsafe member path
    r_unsafe = _assert_parity(
        prove_sysroot,
        {"members": [{"path": "../etc/passwd", "kind": "file", "data_hex": "00"}]},
    )
    assert r_unsafe["reason_code"] == "BLACK_UNSAFE_MEMBER_PATH"

    # Escaping symlink
    r_esc = _assert_parity(
        prove_sysroot,
        {"members": [{"path": "lib/bad", "kind": "symlink", "link_target": "../../etc/shadow"}]},
    )
    assert r_esc["reason_code"] == "BLACK_ESCAPING_LINK"

    # Malformed archive & malformed payload IR
    r_bad_arc = _assert_parity(prove_sysroot, b"not-an-archive")
    assert r_bad_arc["reason_code"] == "BLACK_MALFORMED_ARCHIVE"
    r_bad_ir = _assert_parity(prove_sysroot, {"members": [{"path": "a", "data_hex": "zz"}]})
    assert r_bad_ir["reason_code"] == "BLACK_MALFORMED_PAYLOAD_IR"

    # Decompression bomb (Zstd RLE)
    bomb = _encode_zstd_rle_frame(0x41, 200_000)
    r_bomb = _assert_parity(prove_sysroot, bomb, max_expansion_ratio=2)
    assert r_bomb["reason_code"] == "BLACK_DECOMPRESSION_BOMB"

    # BiDi / NUL rejection
    with pytest.raises(ValueError, match="REJECTED_BIDI_OR_NUL"):
        prove_sysroot({"target_subdir": "linux-64\u202e"}, use_rust=False)
    with pytest.raises(ValueError, match="REJECTED_BIDI_OR_NUL"):
        prove_sysroot({"target_subdir": "linux\x00"}, use_rust=True)


# ---------------------------------------------------------------------------
# Tier 2: prove_pip_bridge (WHITE + all BLACK_* + CWE + Parity)
# ---------------------------------------------------------------------------


def test_pip_bridge_white_and_all_black_reason_codes() -> None:
    clean_arc = _dict_to_tar_bytes(_make_clean_pip_files())
    r_w = _assert_parity(prove_pip_bridge, clean_arc, python_min="3.10")
    assert r_w["verdict"] == "WHITE"
    assert r_w["reason_code"] == "WHITE_PIP_BRIDGE_VERIFIED"

    # BLACK_ORPHAN_DIST_INFO
    orphan = _make_clean_pip_files()
    del orphan["site-packages/demo_bridge-1.0.0.dist-info/WHEEL"]
    assert (
        _assert_parity(prove_pip_bridge, _dict_to_tar_bytes(orphan))["reason_code"]
        == "BLACK_ORPHAN_DIST_INFO"
    )

    # BLACK_RECORD_DIGEST_MISMATCH
    unlisted = _make_clean_pip_files()
    unlisted["site-packages/demo_bridge/extra.py"] = b"x = 1\n"
    assert (
        _assert_parity(prove_pip_bridge, _dict_to_tar_bytes(unlisted))["reason_code"]
        == "BLACK_RECORD_DIGEST_MISMATCH"
    )

    # BLACK_PIP_CONDA_DEP_MISMATCH
    bad_dep = _make_clean_pip_files()
    bad_dep["info/index.json"] = json.dumps(
        {
            "name": "demo-bridge",
            "version": "1.0.0",
            "subdir": "linux-64",
            "depends": ["python >=3.10", "pyyaml >=6.0", "pytorch <2.0"],
        }
    ).encode("utf-8")
    assert (
        _assert_parity(prove_pip_bridge, _dict_to_tar_bytes(bad_dep))["reason_code"]
        == "BLACK_PIP_CONDA_DEP_MISMATCH"
    )

    # BLACK_BROKEN_ENTRY_POINT
    bad_ep = _make_clean_pip_files()
    del bad_ep["site-packages/demo_bridge/cli.py"]
    init_py = bad_ep["site-packages/demo_bridge/__init__.py"]
    meta = bad_ep["site-packages/demo_bridge-1.0.0.dist-info/METADATA"]
    wheel = bad_ep["site-packages/demo_bridge-1.0.0.dist-info/WHEEL"]
    ep = bad_ep["site-packages/demo_bridge-1.0.0.dist-info/entry_points.txt"]
    bad_ep["site-packages/demo_bridge-1.0.0.dist-info/RECORD"] = (
        "\n".join(
            [
                f"demo_bridge/__init__.py,sha256={_b64_sha256(init_py)},{len(init_py)}",
                f"demo_bridge-1.0.0.dist-info/METADATA,sha256={_b64_sha256(meta)},{len(meta)}",
                f"demo_bridge-1.0.0.dist-info/WHEEL,sha256={_b64_sha256(wheel)},{len(wheel)}",
                f"demo_bridge-1.0.0.dist-info/entry_points.txt,sha256={_b64_sha256(ep)},{len(ep)}",
                "demo_bridge-1.0.0.dist-info/RECORD,,",
            ]
        )
        + "\n"
    ).encode("utf-8")
    assert (
        _assert_parity(prove_pip_bridge, _dict_to_tar_bytes(bad_ep))["reason_code"]
        == "BLACK_BROKEN_ENTRY_POINT"
    )

    # BLACK_NOARCH_BINARY_LEAK
    bin_leak = _make_clean_pip_files()
    so_bytes = b"\x7fELF\x02\x01\x01" + b"\x00" * 57
    bin_leak["site-packages/demo_bridge/_native.so"] = so_bytes
    bin_leak["site-packages/demo_bridge-1.0.0.dist-info/RECORD"] += (
        f"demo_bridge/_native.so,sha256={_b64_sha256(so_bytes)},{len(so_bytes)}\n"
    ).encode()
    assert (
        _assert_parity(prove_pip_bridge, _dict_to_tar_bytes(bin_leak))["reason_code"]
        == "BLACK_NOARCH_BINARY_LEAK"
    )

    # BLACK_NOARCH_WHEEL_TAG
    bad_tag = _make_clean_pip_files()
    wheel_bad = b"Wheel-Version: 1.0\nRoot-Is-Purelib: false\nTag: cp312-cp312-linux_x86_64\n"
    bad_tag["site-packages/demo_bridge-1.0.0.dist-info/WHEEL"] = wheel_bad
    init_py = bad_tag["site-packages/demo_bridge/__init__.py"]
    meta = bad_tag["site-packages/demo_bridge-1.0.0.dist-info/METADATA"]
    ep = bad_tag["site-packages/demo_bridge-1.0.0.dist-info/entry_points.txt"]
    bad_tag["site-packages/demo_bridge-1.0.0.dist-info/RECORD"] = (
        "\n".join(
            [
                f"demo_bridge/__init__.py,sha256={_b64_sha256(init_py)},{len(init_py)}",
                f"demo_bridge/cli.py,sha256={_b64_sha256(init_py)},{len(init_py)}",
                f"demo_bridge-1.0.0.dist-info/METADATA,sha256={_b64_sha256(meta)},{len(meta)}",
                f"demo_bridge-1.0.0.dist-info/WHEEL,sha256={_b64_sha256(wheel_bad)},{len(wheel_bad)}",
                f"demo_bridge-1.0.0.dist-info/entry_points.txt,sha256={_b64_sha256(ep)},{len(ep)}",
                "demo_bridge-1.0.0.dist-info/RECORD,,",
            ]
        )
        + "\n"
    ).encode("utf-8")
    assert (
        _assert_parity(prove_pip_bridge, _dict_to_tar_bytes(bad_tag))["reason_code"]
        == "BLACK_NOARCH_WHEEL_TAG"
    )

    # BLACK_CFEP25_PYTHON_MIN_MISMATCH
    assert (
        _assert_parity(prove_pip_bridge, clean_arc, python_min="3.11")["reason_code"]
        == "BLACK_CFEP25_PYTHON_MIN_MISMATCH"
    )


def test_pip_bridge_cwe_adversarial() -> None:
    assert (
        _assert_parity(
            prove_pip_bridge,
            {"members": [{"path": "../evil.py", "kind": "file", "data_hex": "00"}]},
        )["reason_code"]
        == "BLACK_UNSAFE_MEMBER_PATH"
    )
    assert (
        _assert_parity(
            prove_pip_bridge,
            {"members": [{"path": "lib/lnk", "kind": "symlink", "link_target": "/etc/passwd"}]},
        )["reason_code"]
        == "BLACK_ESCAPING_LINK"
    )
    assert _assert_parity(prove_pip_bridge, b"bad")["reason_code"] == "BLACK_MALFORMED_ARCHIVE"
    assert (
        _assert_parity(
            prove_pip_bridge,
            {"members": [{"path": "a", "data_hex": "zz"}]},
        )["reason_code"]
        == "BLACK_MALFORMED_PAYLOAD_IR"
    )
    bomb = _encode_zstd_rle_frame(0x42, 200_000)
    assert (
        _assert_parity(prove_pip_bridge, bomb, max_expansion_ratio=2)["reason_code"]
        == "BLACK_DECOMPRESSION_BOMB"
    )
    with pytest.raises(ValueError, match="REJECTED_BIDI_OR_NUL"):
        prove_pip_bridge({"python_min": "3.10\u202e"}, use_rust=False)


# ---------------------------------------------------------------------------
# Tier 3: prove_recipe_v1 (WHITE + all BLACK_* + Parity)
# ---------------------------------------------------------------------------

VALID_NOARCH_V1 = """\
schema_version: 1

context:
  name: my-pure-pkg
  version: "1.2.0"
  python_min: "3.10"

package:
  name: ${{ name }}
  version: ${{ version }}

build:
  number: 0
  noarch: python

requirements:
  host:
    - python ${{ python_min }}.*
    - pip
    - setuptools
  run:
    - python >=${{ python_min }}
    - requests >=2.28,<3
"""

LEGACY_META_YAML = """\
{% set name = "my-pure-pkg" %}
{% set version = "1.2.0" %}

package:
  name: {{ name }}
  version: {{ version }}

build:
  number: 0
  noarch: python

requirements:
  host:
    - python 3.10.*
    - pip
    - setuptools
  run:
    - python >=3.10
    - requests >=2.28,<3
"""


def test_recipe_v1_white_and_all_black_reason_codes() -> None:
    r_ok = _assert_parity(prove_recipe_v1, VALID_NOARCH_V1)
    assert r_ok["verdict"] == "WHITE"
    assert r_ok["reason_code"] == "WHITE_RECIPE_V1_VERIFIED"

    r_par = _assert_parity(prove_recipe_v1, VALID_NOARCH_V1, legacy_meta_yaml=LEGACY_META_YAML)
    assert r_par["verdict"] == "WHITE"

    # BLACK_RECIPE_V1_SCHEMA_INVALID
    assert (
        _assert_parity(prove_recipe_v1, "schema_version: 99\npackage:\n  name: x\n")[
            "reason_code"
        ]
        == "BLACK_RECIPE_V1_SCHEMA_INVALID"
    )

    # BLACK_RECIPE_V1_UNDEFINED_CONTEXT (cycle)
    cyc = (
        "schema_version: 1\ncontext:\n  a: ${{ b }}\n  b: ${{ a }}\n"
        "package:\n  name: c\n  version: ${{ a }}\n"
    )
    r_cyc = _assert_parity(prove_recipe_v1, cyc)
    assert r_cyc["reason_code"] == "BLACK_RECIPE_V1_UNDEFINED_CONTEXT"

    # BLACK_RECIPE_V1_CFEP25_VIOLATION
    cfep_bad = (
        "schema_version: 1\ncontext:\n  python_min: '3.11'\n"
        "package:\n  name: b\n  version: '0.1'\n"
        "build:\n  noarch: python\n"
        "requirements:\n  host:\n    - python\n  run:\n    - python\n"
    )
    assert (
        _assert_parity(prove_recipe_v1, cfep_bad)["reason_code"]
        == "BLACK_RECIPE_V1_CFEP25_VIOLATION"
    )

    # BLACK_RECIPE_V1_UNSAT_CONSTRAINTS
    unsat = (
        "schema_version: 1\npackage:\n  name: u\n  version: '1.0'\n"
        "requirements:\n  host:\n    - zlib >=1.3\n"
        "    - if: linux and x86_64\n      then:\n        - zlib <1.2.13\n"
    )
    assert (
        _assert_parity(prove_recipe_v1, unsat)["reason_code"]
        == "BLACK_RECIPE_V1_UNSAT_CONSTRAINTS"
    )

    # BLACK_RECIPE_V1_MIGRATION_DRIFT
    drift_meta = LEGACY_META_YAML.replace("requests >=2.28,<3", "requests >=2.25,<3")
    assert (
        _assert_parity(prove_recipe_v1, VALID_NOARCH_V1, legacy_meta_yaml=drift_meta)[
            "reason_code"
        ]
        == "BLACK_RECIPE_V1_MIGRATION_DRIFT"
    )

    # BiDi / NUL rejection
    with pytest.raises(ValueError, match="REJECTED_BIDI_OR_NUL"):
        prove_recipe_v1("schema_version: 1\npackage:\n  name: x\x00\n", use_rust=False)


# ---------------------------------------------------------------------------
# Tier 4: prove_clobber (WHITE + all BLACK_* + CWE + Parity)
# ---------------------------------------------------------------------------


def test_clobber_white_and_all_black_reason_codes(tmp_path: Path) -> None:
    libfoo = tmp_path / "libfoo.tar.gz"
    libfoo.write_bytes(
        _dict_to_tar_bytes(
            {
                "info/index.json": json.dumps(
                    {"name": "libfoo", "version": "1.0.0", "depends": []}
                ).encode("utf-8"),
                "lib/libfoo.so.1.0": b"\x7fELF",
            }
        )
    )
    libfoo_dev = tmp_path / "libfoo-dev.tar.gz"
    libfoo_dev.write_bytes(
        _build_tar_bytes(
            [
                {
                    "path": "info/index.json",
                    "data": json.dumps(
                        {"name": "libfoo-dev", "version": "1.0.0", "depends": ["libfoo ==1.0.0"]}
                    ).encode("utf-8"),
                },
                {"path": "include/foo.h", "data": b"#define FOO 1\n"},
                {"path": "lib/libfoo.so", "kind": "symlink", "link_target": "libfoo.so.1.0"},
            ],
            gz=True,
        )
    )

    # WHITE
    r_ok = _assert_parity(
        prove_clobber,
        {
            "prefix_files": [
                "lib/libfoo.so.1.0",
                "lib/libfoo.so",
                "include/foo.h",
                "conda_build.sh",
            ],
            "ignore_globs": ["conda_build.*"],
            "outputs": [
                {"name": "libfoo", "archive_path": str(libfoo)},
                {"name": "libfoo-dev", "archive_path": str(libfoo_dev)},
            ],
        },
    )
    assert r_ok["verdict"] == "WHITE"
    assert r_ok["reason_code"] == "WHITE_SPLIT_PARTITION_DISJOINT"

    # BLACK_EMPTY_SPLIT_OUTPUTS
    r_empty = _assert_parity(prove_clobber, {"outputs": []})
    assert r_empty["reason_code"] == "BLACK_EMPTY_SPLIT_OUTPUTS"

    # BLACK_PATH_CLOBBER
    assert _assert_parity(prove_clobber, [libfoo, libfoo])["reason_code"] == "BLACK_PATH_CLOBBER"

    # BLACK_CASE_FOLD_CLOBBER
    assert (
        _assert_parity(
            prove_clobber,
            {
                "outputs": [
                    {"name": "a", "files": ["lib/Foo.py"]},
                    {"name": "b", "files": ["lib/foo.py"]},
                ]
            },
        )["reason_code"]
        == "BLACK_CASE_FOLD_CLOBBER"
    )

    # BLACK_ORPHAN_PREFIX_FILES
    assert (
        _assert_parity(
            prove_clobber,
            {"outputs": [{"name": "a", "files": ["bin/ok"]}]},
            prefix_files=["bin/ok", "bin/orphan"],
        )["reason_code"]
        == "BLACK_ORPHAN_PREFIX_FILES"
    )

    # BLACK_DANGLING_SPLIT_SYMLINK
    assert (
        _assert_parity(
            prove_clobber,
            {
                "outputs": [
                    {"name": "libfoo", "files": ["lib/libfoo.so.1.0"]},
                    {
                        "name": "libfoo-dev",
                        "files": ["include/foo.h"],
                        "symlinks": [{"path": "lib/libfoo.so", "target": "libfoo.so.1.0"}],
                        "run_depends": [],
                    },
                ]
            },
        )["reason_code"]
        == "BLACK_DANGLING_SPLIT_SYMLINK"
    )


def test_clobber_cwe_adversarial(tmp_path: Path) -> None:
    assert (
        _assert_parity(
            prove_clobber,
            {"outputs": [{"name": "a", "files": ["../etc/passwd"]}]},
        )["reason_code"]
        == "BLACK_UNSAFE_MEMBER_PATH"
    )
    assert (
        _assert_parity(
            prove_clobber,
            {
                "outputs": [
                    {
                        "name": "a",
                        "files": [],
                        "symlinks": [{"path": "lib/s", "target": "../../etc/passwd"}],
                    }
                ]
            },
        )["reason_code"]
        == "BLACK_ESCAPING_LINK"
    )
    bad_arc = tmp_path / "bad.tar.gz"
    bad_arc.write_bytes(b"corrupt")
    assert _assert_parity(prove_clobber, [bad_arc])["reason_code"] == "BLACK_MALFORMED_ARCHIVE"

    bomb_arc = tmp_path / "bomb.tar.zst"
    bomb_arc.write_bytes(_encode_zstd_rle_frame(0x41, 200_000))
    assert (
        _assert_parity(prove_clobber, [bomb_arc], max_expansion_ratio=2)["reason_code"]
        == "BLACK_DECOMPRESSION_BOMB"
    )

    with pytest.raises(ValueError, match="REJECTED_BIDI_OR_NUL"):
        prove_clobber({"outputs": [{"name": "a\u202e", "files": ["bin/x"]}]}, use_rust=False)


# ---------------------------------------------------------------------------
# Tier 5: prove_provenance (WHITE + all BLACK_* + CWE + Parity)
# ---------------------------------------------------------------------------


def test_provenance_white_and_all_black_reason_codes(tmp_path: Path) -> None:
    mit_text = (
        b"MIT License\n\n"
        b"Permission is hereby granted, free of charge, to any person obtaining a copy "
        b"of this software and associated documentation files.\n"
    )
    clean_tar = tmp_path / "clean.tar"
    clean_tar.write_bytes(
        _build_tar_bytes(
            [
                {"path": "info/index.json", "data": json.dumps({"license": "MIT"}).encode("utf-8")},
                {"path": "info/licenses/LICENSE", "data": mit_text},
                {
                    "path": "info/licenses/THIRDPARTY.yml",
                    "data": b"crates:\n  - serde: MIT OR Apache-2.0\n",
                },
                {"path": "bin/tool", "data": b"\x7fELF\xff Go buildinf:main\x00"},
            ]
        )
    )
    r_w = _assert_parity(
        prove_provenance,
        clean_tar,
        patches={
            "0001-fix.patch": (
                "--- a/src/a.c\n"
                "+++ b/src/a.c\n"
                "@@ -1,3 +1,3 @@\n"
                " int x = 1;\n"
                "-int y = 2;\n"
                "+int y = 3;\n"
                " int z = 4;\n"
            )
        },
        source_files={"src/a.c": "int x = 1;\nint y = 2;\nint z = 4;\n"},
        disk_patch_names=["0001-fix.patch"],
    )
    assert r_w["verdict"] == "WHITE"
    assert r_w["reason_code"] == "WHITE_PROVENANCE_VERIFIED"

    # BLACK_PATCH_PATH_TRAVERSAL (header ../ and symlink mode 120000)
    assert (
        _assert_parity(
            prove_provenance,
            clean_tar,
            patches={"trav.patch": "--- a/../etc/passwd\n+++ b/../etc/passwd\n"},
        )["reason_code"]
        == "BLACK_PATCH_PATH_TRAVERSAL"
    )
    assert (
        _assert_parity(
            prove_provenance,
            clean_tar,
            patches={
                "sym.patch": (
                    "diff --git a/l b/l\nnew file mode 120000\n"
                    "--- /dev/null\n+++ b/l\n@@ -0,0 +1 @@\n+/etc/shadow\n"
                )
            },
        )["reason_code"]
        == "BLACK_PATCH_PATH_TRAVERSAL"
    )

    # BLACK_UNREFERENCED_PATCH
    assert (
        _assert_parity(
            prove_provenance,
            clean_tar,
            patches={"0001.patch": "--- a/src/a.c\n+++ b/src/a.c\n"},
            disk_patch_names=["0001.patch", "0002-unused.patch"],
        )["reason_code"]
        == "BLACK_UNREFERENCED_PATCH"
    )

    # BLACK_PATCH_FUZZ_OR_DRIFT
    assert (
        _assert_parity(
            prove_provenance,
            clean_tar,
            patches={
                "0001.patch": (
                    "--- a/src/a.c\n+++ b/src/a.c\n@@ -1,3 +1,3 @@\n"
                    " int x = 1;\n-int y = 999;\n+int y = 3;\n int z = 4;\n"
                )
            },
            source_files={"src/a.c": "int x = 1;\nint y = 2;\nint z = 4;\n"},
        )["reason_code"]
        == "BLACK_PATCH_FUZZ_OR_DRIFT"
    )

    # BLACK_LICENSE_INCOMPLETE
    bad_apache = tmp_path / "bad_apache.tar"
    bad_apache.write_bytes(
        _build_tar_bytes(
            [
                {
                    "path": "info/about.json",
                    "data": json.dumps({"license": "Apache-2.0"}).encode("utf-8"),
                },
                {
                    "path": "info/licenses/LICENSE",
                    "data": (
                        b"Apache-2.0 short stub license text exceeding "
                        b"64 non-whitespace bytes.\n"
                    ),
                },
            ]
        )
    )
    assert _assert_parity(prove_provenance, bad_apache)["reason_code"] == "BLACK_LICENSE_INCOMPLETE"

    # BLACK_UNATTRIBUTED_STATIC_BUNDLE
    static_tar = tmp_path / "static.tar"
    static_tar.write_bytes(
        _build_tar_bytes(
            [
                {"path": "info/licenses/LICENSE", "data": mit_text},
                {"path": "bin/tool", "data": b"\x7fELF\xff Go buildinf:main\x00"},
            ]
        )
    )
    assert (
        _assert_parity(prove_provenance, static_tar, declared_license="MIT")["reason_code"]
        == "BLACK_UNATTRIBUTED_STATIC_BUNDLE"
    )

    # BLACK_LICENSE_RECIPROCITY_CONFLICT
    conflict_tar = tmp_path / "conflict.tar"
    conflict_tar.write_bytes(
        _build_tar_bytes(
            [
                {"path": "info/licenses/LICENSE", "data": mit_text},
                {
                    "path": "info/licenses/THIRD_PARTY_NOTICES.txt",
                    "data": b"Bundled dependency under GNU GENERAL PUBLIC LICENSE Version 3.\n",
                },
            ]
        )
    )
    assert (
        _assert_parity(prove_provenance, conflict_tar, declared_license="MIT")["reason_code"]
        == "BLACK_LICENSE_RECIPROCITY_CONFLICT"
    )


def test_provenance_cwe_adversarial(tmp_path: Path) -> None:
    unsafe_tar = tmp_path / "unsafe.tar"
    unsafe_tar.write_bytes(_build_tar_bytes([{"path": "../etc/passwd", "data": b"x"}]))
    assert _assert_parity(prove_provenance, unsafe_tar)["reason_code"] == "BLACK_UNSAFE_MEMBER_PATH"

    esc_tar = tmp_path / "esc.tar"
    esc_tar.write_bytes(
        _build_tar_bytes(
            [{"path": "lib/bad", "kind": "symlink", "link_target": "../../etc/passwd"}]
        )
    )
    assert _assert_parity(prove_provenance, esc_tar)["reason_code"] == "BLACK_ESCAPING_LINK"

    assert _assert_parity(prove_provenance, b"corrupt")["reason_code"] == "BLACK_MALFORMED_ARCHIVE"
    bomb = _encode_zstd_rle_frame(0x41, 200_000)
    assert (
        _assert_parity(prove_provenance, bomb, max_expansion_ratio=2)["reason_code"]
        == "BLACK_DECOMPRESSION_BOMB"
    )

    with pytest.raises(ValueError, match="REJECTED_BIDI_OR_NUL"):
        prove_provenance({"declared_license": "MIT\u202e"}, use_rust=False)


# ---------------------------------------------------------------------------
# Integration: CLI Subcommands, 5 MCP Tools, & 15-Stage certify_lifecycle
# ---------------------------------------------------------------------------


def test_wave3_cli_subcommands(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    sys_arc = tmp_path / "sys.tar.gz"
    sys_arc.write_bytes(
        _dict_to_tar_bytes(
            {
                "info/index.json": json.dumps(
                    {
                        "name": "d",
                        "version": "1.0",
                        "subdir": "linux-64",
                        "depends": ["__glibc >=2.17"],
                    }
                ).encode(),
                "lib/libd.so": _build_elf64(e_machine=0x3E, verneed_syms=["GLIBC_2.17"]),
            }
        )
    )
    pip_arc = tmp_path / "pip.tar.gz"
    pip_arc.write_bytes(_dict_to_tar_bytes(_make_clean_pip_files()))

    rv1_path = tmp_path / "recipe.yaml"
    rv1_path.write_text(VALID_NOARCH_V1, encoding="utf-8")

    clb_a = tmp_path / "a.tar.gz"
    clb_a.write_bytes(_dict_to_tar_bytes({"lib/a.txt": b"a"}))
    clb_b = tmp_path / "b.tar.gz"
    clb_b.write_bytes(_dict_to_tar_bytes({"lib/b.txt": b"b"}))

    mit_text = (
        b"MIT License\n\nPermission is hereby granted, free of charge, to any person obtaining "
        b"a copy of this software and associated documentation files.\n"
    )
    prv_arc = tmp_path / "prv.tar"
    prv_arc.write_bytes(
        _build_tar_bytes(
            [
                {"path": "info/index.json", "data": json.dumps({"license": "MIT"}).encode("utf-8")},
                {"path": "info/licenses/LICENSE", "data": mit_text},
            ]
        )
    )

    cmds = [
        ["prove-sysroot", str(sys_arc), "--json"],
        ["prove-pip-bridge", str(pip_arc), "--python-min", "3.10", "--json"],
        ["prove-recipe-v1", str(rv1_path), "--json"],
        ["prove-clobber", str(clb_a), str(clb_b), "--json"],
        ["prove-provenance", str(prv_arc), "--json"],
    ]
    for argv in cmds:
        monkeypatch.setattr(sys, "argv", ["pkg-probatio", *argv])
        rc = cli_main()
        assert rc == 0
        out = json.loads(capsys.readouterr().out)
        assert out["verdict"] == "WHITE"
        assert out["ok"] is True


def test_wave3_mcp_tools(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PKG_PROBATIO_ALLOWED_ROOT", str(tmp_path))

    list_resp = handle_request({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    names = {t["name"] for t in list_resp["result"]["tools"]}
    assert len(names) == 17
    for expected in (
        "pkg_probatio_prove_sysroot",
        "pkg_probatio_prove_pip_bridge",
        "pkg_probatio_prove_recipe_v1",
        "pkg_probatio_prove_clobber",
        "pkg_probatio_prove_provenance",
    ):
        assert expected in names

    # Call all 5 MCP tools
    calls = [
        (
            "pkg_probatio_prove_sysroot",
            {
                "payload": {
                    "target_subdir": "linux-64",
                    "declared_glibc": "2.17",
                    "members": [
                        {
                            "path": "lib/libd.so",
                            "kind": "file",
                            "data_hex": _build_elf64(
                                e_machine=0x3E, verneed_syms=["GLIBC_2.17"]
                            ).hex(),
                        }
                    ],
                }
            },
        ),
        (
            "pkg_probatio_prove_pip_bridge",
            {
                "payload": {
                    "members": [
                        {
                            "path": "info/index.json",
                            "kind": "file",
                            "data_hex": json.dumps(
                                {
                                    "name": "d",
                                    "version": "1.0.0",
                                    "subdir": "noarch",
                                    "noarch": "python",
                                }
                            )
                            .encode()
                            .hex(),
                        }
                    ]
                }
            },
        ),
        ("pkg_probatio_prove_recipe_v1", {"recipe_yaml": VALID_NOARCH_V1}),
        (
            "pkg_probatio_prove_clobber",
            {
                "manifest": {
                    "outputs": [
                        {"name": "a", "files": ["lib/a.py"]},
                        {"name": "b", "files": ["lib/b.py"]},
                    ]
                }
            },
        ),
        (
            "pkg_probatio_prove_provenance",
            {
                "manifest": {
                    "declared_license": "MIT",
                    "members": [
                        {
                            "path": "info/licenses/LICENSE",
                            "kind": "file",
                            "data_hex": (
                                b"MIT License\n\nPermission is hereby granted, free of charge, "
                                b"to any person obtaining a copy of this software and files.\n"
                            ).hex(),
                        }
                    ],
                }
            },
        ),
    ]
    for idx, (tool_name, args) in enumerate(calls, start=10):
        resp = handle_request(
            {
                "jsonrpc": "2.0",
                "id": idx,
                "method": "tools/call",
                "params": {"name": tool_name, "arguments": args},
            }
        )
        payload = json.loads(resp["result"]["content"][0]["text"])
        assert payload["ok"] is True
        assert payload["verdict"] == "WHITE"


def test_certify_lifecycle_all_5_wave3_optional_stages() -> None:
    mit_text = (
        b"MIT License\n\nPermission is hereby granted, free of charge, to any person obtaining "
        b"a copy of this software and associated documentation files.\n"
    )
    bundle: dict[str, Any] = {
        "pkg_name": "demo-wave3",
        "version": "1.0.0",
        "recipe": {
            "name": "demo-wave3",
            "version": "1.0.0",
            "ecosystem": "conda",
            "requirements": {"host": ["python >=3.10"], "run": ["python >=3.10"]},
        },
        "autopsy": {"build_succeeded": True, "lines": ["+ echo ok"]},
        "payload": {
            "members": [
                {
                    "path": "lib/python3.12/site-packages/demo/__init__.py",
                    "kind": "file",
                    "data_hex": "78203d20310a",
                }
            ]
        },
        "revdep": {"before": {"symbols": ["a"]}, "after": {"symbols": ["a"]}},
        "notary": {
            "vcs_tree": {"a.py": "A=1\n"},
            "tarball_tree": {"a.py": "A=1\n"},
            "approval": {
                "auto_sign": True,
                "approver_id": "ci-bot",
                "builder_id": "builder-ci",
                "approver_key": "k1",
                "builder_key": "k2",
                "secret_key": "secret-test-key",
                "src_channel": "staging",
                "dst_channel": "stable",
                "expiry_epoch": 2_000_000_000,
                "now_epoch": 1_750_000_000,
            },
        },
        "sysroot": {
            "target_subdir": "linux-64",
            "declared_glibc": "2.17",
            "members": [
                {
                    "path": "lib/libd.so",
                    "kind": "file",
                    "data_hex": _build_elf64(e_machine=0x3E, verneed_syms=["GLIBC_2.17"]).hex(),
                }
            ],
        },
        "pip_bridge": {
            "members": [
                {
                    "path": "info/index.json",
                    "kind": "file",
                    "data_hex": json.dumps(
                        {
                            "name": "demo-wave3",
                            "version": "1.0.0",
                            "subdir": "noarch",
                            "noarch": "python",
                        }
                    )
                    .encode()
                    .hex(),
                }
            ]
        },
        "recipe_v1": {"recipe_yaml": VALID_NOARCH_V1},
        "clobber": {
            "outputs": [
                {"name": "demo-a", "files": ["lib/a.py"]},
                {"name": "demo-b", "files": ["lib/b.py"]},
            ]
        },
        "provenance": {
            "declared_license": "MIT",
            "members": [
                {"path": "info/licenses/LICENSE", "kind": "file", "data_hex": mit_text.hex()}
            ],
        },
    }
    res_rust = certify_lifecycle(bundle, use_rust=True)
    res_py = certify_lifecycle(bundle, use_rust=False)
    assert res_rust == res_py
    assert res_rust["verdict"] == "WHITE"
    assert res_rust["reason_code"] == "WHITE_LIFECYCLE_CERTIFIED"
    for stage_key in (
        "sysroot_floor",
        "pip_bridge",
        "recipe_v1_parity",
        "split_clobber",
        "provenance_audit",
    ):
        assert stage_key in res_rust["stages"]
        assert res_rust["stages"][stage_key]["verdict"] == "WHITE"


# ---------------------------------------------------------------------------
# Property Invariants (Hypothesis)
# ---------------------------------------------------------------------------

_SAFE_SEGMENT = st.text(alphabet="abcdefghijklmnopqrstuvwxyz0123456789_", min_size=1, max_size=8)


@settings(max_examples=25, deadline=None)
@given(
    files_a=st.lists(_SAFE_SEGMENT, min_size=1, max_size=4, unique=True),
    files_b=st.lists(_SAFE_SEGMENT, min_size=1, max_size=4, unique=True),
)
def test_property_clobber_symmetry_and_determinism(
    files_a: list[str],
    files_b: list[str],
) -> None:
    paths_a = [f"lib/{s}.py" for s in files_a]
    paths_b = [f"lib/{s}.py" for s in files_b]
    r_ab = prove_clobber(
        {"outputs": [{"name": "a", "files": paths_a}, {"name": "b", "files": paths_b}]},
        use_rust=False,
    )
    r_ba = prove_clobber(
        {"outputs": [{"name": "b", "files": paths_b}, {"name": "a", "files": paths_a}]},
        use_rust=False,
    )
    assert r_ab["verdict"] == r_ba["verdict"]
    assert r_ab["reason_code"] == r_ba["reason_code"]
    # Determinism
    r_ab_2 = prove_clobber(
        {"outputs": [{"name": "a", "files": paths_a}, {"name": "b", "files": paths_b}]},
        use_rust=False,
    )
    assert r_ab["receipt_sha256"] == r_ab_2["receipt_sha256"]
