"""Example 04: Advanced static provers (script, waves, dlopen, freethread, quotient bisect).

Demonstrates all five Wave-5 universal static provers with 100% Pure Safe Rust vs --no-rust
Python parity assertions (exact output dict and probatio-receipt/v2 SHA-256 equality):
1. `prove_script`: 5-plane hermeticity across POSIX `build.sh` and Windows `bld.bat`.
2. `prove_waves`: Multi-recipe Kahn build waves, transitive `run_exports` fixed-point pinch
   with QuickXplain MUS*, cycle detection with `bootstrap_seeds`, and freethread pair parity.
3. `prove_dlopen`: 4-level constant-folding dynamic-loader closure and hard-gate dominance
   (`BLACK_RPATH_ESCAPE` cannot be overridden by allowlists).
4. `prove_freethread`: Free-threaded `cp314t` ELF64 `PyModuleDef_Slot` `{slot=4, value=1}`,
   borrowed-reference checks, and Python lock-across-import hazard detection.
5. `bisect_builds` & `project_quotient_stratum`: 4-stratum `Q0..Q3` idempotent quotient tower
   and `O(log2 N)` SHA-256 Merkle bisection catching 1-byte `.text` semantic divergence.
"""

from __future__ import annotations

import gzip
import io
import struct
import tarfile
import tempfile
from pathlib import Path
from typing import Any

from pkg_probatio import (
    RECEIPT_SCHEMA_VERSION,
    bisect_builds,
    project_quotient_stratum,
    prove_dlopen,
    prove_freethread,
    prove_script,
    prove_waves,
)

SOURCE_DATE_EPOCH = 1_735_689_600


def _assert_parity(label: str, rust_res: dict[str, Any], py_res: dict[str, Any]) -> None:
    assert rust_res == py_res, f"Rust vs --no-rust mismatch in {label}: {rust_res} != {py_res}"
    assert rust_res["schema_version"] == RECEIPT_SCHEMA_VERSION
    assert len(rust_res["input_sha256"]) == 64


def _build_elf64_with_sections(
    *,
    soname: str | None = None,
    needed: tuple[str, ...] = (),
    runpath: str | None = None,
    rodata: bytes = b"",
    text_bytes: bytes = b"\xc3\x90\x90\x90\x90\x90\x90\x90",
    build_id: bytes = b"\x01\x02\x03\x04\x05\x06\x07\x08",
    exported_syms: tuple[str, ...] = (),
    imported_syms: tuple[str, ...] = (),
) -> bytes:
    """Build a bounds-valid 64-bit little-endian ELF shared object with PT_DYNAMIC + sections."""
    dynstr = bytearray(b"\x00")

    def _add_dynstr(s: str) -> int:
        off = len(dynstr)
        dynstr.extend(s.encode("utf-8") + b"\x00")
        return off

    soname_off = _add_dynstr(soname) if soname else None
    needed_offs = [_add_dynstr(lib) for lib in needed]
    runpath_off = _add_dynstr(runpath) if runpath else None
    exp_offs = [_add_dynstr(sym) for sym in exported_syms]
    imp_offs = [_add_dynstr(sym) for sym in imported_syms]

    # Build .dynsym (24 bytes per Elf64_Sym): entry 0 is STN_UNDEF.
    dynsym = bytearray(24)
    for soff in exp_offs:
        # st_name, st_info=(STB_GLOBAL<<4)|STT_FUNC=0x12, st_other=0, st_shndx=1 (.text), val, sz
        dynsym.extend(struct.pack("<IBBHQQ", soff, 0x12, 0, 1, 0x1000, 16))
    for soff in imp_offs:
        # Undefined imported symbol: st_shndx=0
        dynsym.extend(struct.pack("<IBBHQQ", soff, 0x12, 0, 0, 0, 0))

    dyn_entries: list[tuple[int, int]] = []
    if soname_off is not None:
        dyn_entries.append((14, soname_off))
    for off in needed_offs:
        dyn_entries.append((1, off))
    if runpath_off is not None:
        dyn_entries.append((29, runpath_off))

    shstrtab = bytearray(b"\x00")

    def _add_shstr(name: str) -> int:
        off = len(shstrtab)
        shstrtab.extend(name.encode("ascii") + b"\x00")
        return off

    sh_name_text = _add_shstr(".text")
    sh_name_rodata = _add_shstr(".rodata")
    sh_name_note = _add_shstr(".note.gnu.build-id")
    sh_name_dynstr = _add_shstr(".dynstr")
    sh_name_dynsym = _add_shstr(".dynsym")
    sh_name_shstr = _add_shstr(".shstrtab")

    ehdr_sz, phdr_sz, phnum = 64, 56, 2
    dyn_off = ehdr_sz + phnum * phdr_sz
    dyn_sz = (len(dyn_entries) + 3) * 16

    cur = dyn_off + dyn_sz
    text_off = cur
    cur += len(text_bytes)
    rodata_off = cur
    cur += len(rodata)
    note_off = cur
    cur += len(build_id)
    dynstr_off = cur
    cur += len(dynstr)
    dynsym_off = cur
    cur += len(dynsym)
    shstr_off = cur
    cur += len(shstrtab)
    shoff = cur

    shnum = 7  # null + 6 sections
    shentsize = 64
    total_sz = shoff + shnum * shentsize

    dyn_entries.extend(((5, dynstr_off), (10, len(dynstr)), (0, 0)))
    dyn_blob = b"".join(struct.pack("<QQ", tag, val) for tag, val in dyn_entries)

    ehdr = struct.pack(
        "<16sHHIQQQIHHHHHH",
        b"\x7fELF\x02\x01\x01" + b"\x00" * 9,
        3,  # ET_DYN
        62,  # EM_X86_64
        1,
        0,
        ehdr_sz,
        shoff,
        0,
        ehdr_sz,
        phdr_sz,
        phnum,
        shentsize,
        shnum,
        6,  # shstrndx = .shstrtab
    )
    ph_load = struct.pack("<IIQQQQQQ", 1, 5, 0, 0, 0, total_sz, total_sz, 0x1000)
    ph_dyn = struct.pack("<IIQQQQQQ", 2, 6, dyn_off, dyn_off, dyn_off, dyn_sz, dyn_sz, 8)

    def _shdr(
        name_off: int,
        sh_type: int,
        flags: int,
        offset: int,
        size: int,
        link: int = 0,
        entsize: int = 0,
    ) -> bytes:
        return struct.pack(
            "<IIQQQQIIQQ",
            name_off,
            sh_type,
            flags,
            offset,
            offset,
            size,
            link,
            0,
            8,
            entsize,
        )

    shdrs = b"".join(
        [
            b"\x00" * 64,  # 0: SHT_NULL
            _shdr(sh_name_text, 1, 0x6, text_off, len(text_bytes)),  # 1: .text (ALLOC|EXEC)
            _shdr(sh_name_rodata, 1, 0x2, rodata_off, len(rodata)),  # 2: .rodata (ALLOC)
            _shdr(sh_name_note, 7, 0x2, note_off, len(build_id)),  # 3: .note.gnu.build-id
            _shdr(sh_name_dynstr, 3, 0x2, dynstr_off, len(dynstr)),  # 4: .dynstr (SHT_STRTAB)
            _shdr(sh_name_dynsym, 11, 0x2, dynsym_off, len(dynsym), link=4, entsize=24),  # 5
            _shdr(sh_name_shstr, 3, 0x0, shstr_off, len(shstrtab)),  # 6: .shstrtab
        ]
    )
    return (
        ehdr
        + ph_load
        + ph_dyn
        + dyn_blob
        + text_bytes
        + rodata
        + build_id
        + bytes(dynstr)
        + bytes(dynsym)
        + bytes(shstrtab)
        + shdrs
    )


def _write_targz(dest: Path, entries: list[tuple[str, bytes, int, int]]) -> None:
    """Write a deterministic .tar.gz archive from (path, data, mode, mtime) tuples."""
    tar_buf = io.BytesIO()
    with tarfile.open(fileobj=tar_buf, mode="w") as tf:
        for path, payload, mode, mtime in entries:
            ti = tarfile.TarInfo(name=path)
            ti.uid = 0
            ti.gid = 0
            ti.mode = mode
            ti.mtime = mtime
            ti.size = len(payload)
            tf.addfile(ti, io.BytesIO(payload))
    with gzip.GzipFile(filename="", mode="wb", mtime=0, fileobj=dest.open("wb")) as gz:
        gz.write(tar_buf.getvalue())


def _demo_prove_script(tmp_dir: Path) -> None:
    good_sh = tmp_dir / "build.sh"
    good_sh.write_text(
        "#!/usr/bin/env bash\n"
        "set -euo pipefail\n"
        'cmake -S . -B build -DCMAKE_INSTALL_PREFIX="$PREFIX"\n'
        "ninja -C build install\n"
        '"$PYTHON" -m pip install . --no-deps --no-build-isolation\n',
        encoding="utf-8",
    )
    ok_r = prove_script(good_sh, use_rust=True)
    ok_p = prove_script(good_sh, use_rust=False)
    _assert_parity("prove_script/white", ok_r, ok_p)
    assert ok_r["verdict"] == "WHITE" and ok_r["reason_code"] == "WHITE_SCRIPT_HERMETIC"

    bad_net = prove_script(
        "set -euo pipefail\ncurl -fsSL https://example.invalid/dep.tar.gz -o dep.tar.gz\n",
        dialect="posix",
        use_rust=True,
    )
    _assert_parity(
        "prove_script/net",
        bad_net,
        prove_script(
            "set -euo pipefail\ncurl -fsSL https://example.invalid/dep.tar.gz -o dep.tar.gz\n",
            dialect="posix",
            use_rust=False,
        ),
    )
    assert bad_net["verdict"] == "BLACK" and bad_net["reason_code"] == "BLACK_SCRIPT_NETWORK_EGRESS"

    bad_leak = prove_script(
        'set -euo pipefail\ncp "$BUILD_PREFIX/lib/libfoo.so" "$PREFIX/lib/libfoo.so"\n',
        dialect="posix",
        use_rust=True,
    )
    assert bad_leak["verdict"] == "BLACK"
    assert bad_leak["reason_code"] == "BLACK_SCRIPT_BUILD_PREFIX_LEAK"

    bad_bat = prove_script(
        "cmake --build build --target install\n",
        dialect="bat",
        use_rust=True,
    )
    assert bad_bat["verdict"] == "BLACK" and bad_bat["reason_code"] == "BLACK_SCRIPT_FAIL_OPEN"
    print(
        f"[1] prove_script: clean={ok_r['reason_code']}, "
        f"caught=[{bad_net['reason_code']}, {bad_leak['reason_code']}, {bad_bat['reason_code']}]"
    )


def _demo_prove_waves() -> None:
    clean_buildout = {
        "recipes": [
            {
                "id": "zlib",
                "name": "zlib",
                "version": "1.3.1",
                "requirements": {"host": [], "run": []},
                "run_exports": [{"pkg": "zlib", "min_ver": "1.3.0", "max_ver": "2.0.0"}],
            },
            {
                "id": "libfast-cp314",
                "name": "libfast",
                "version": "2.0.0",
                "abi_tag": "cp314",
                "requirements": {"host": ["zlib >=1.3.0,<2.0.0"], "run": []},
                "run_exports": [{"pkg": "libfast", "min_ver": "2.0.0", "max_ver": "2.1.0"}],
            },
            {
                "id": "libfast-cp314t",
                "name": "libfast",
                "version": "2.0.0",
                "abi_tag": "cp314t",
                "requirements": {"host": ["zlib >=1.3.0,<2.0.0"], "run": []},
                "run_exports": [{"pkg": "libfast", "min_ver": "2.0.0", "max_ver": "2.1.0"}],
            },
            {
                "id": "app-cp314",
                "name": "app",
                "version": "1.0.0",
                "abi_tag": "cp314",
                "requirements": {
                    "host": ["libfast >=2.0.0,<2.1.0"],
                    "run": ["zlib >=1.3.0,<2.0.0"],
                },
            },
            {
                "id": "app-cp314t",
                "name": "app",
                "version": "1.0.0",
                "abi_tag": "cp314t",
                "requirements": {
                    "host": ["libfast >=2.0.0,<2.1.0"],
                    "run": ["zlib >=1.3.0,<2.0.0"],
                },
            },
        ]
    }
    ok_r = prove_waves(clean_buildout, require_freethread_pairs=True, use_rust=True)
    ok_p = prove_waves(clean_buildout, require_freethread_pairs=True, use_rust=False)
    _assert_parity("prove_waves/white", ok_r, ok_p)
    assert ok_r["verdict"] == "WHITE" and ok_r["reason_code"] == "WHITE_WAVES_PINCH_FREE"
    assert len(ok_r["waves"]) == 3

    pinched_buildout = {
        "recipes": [
            {
                "id": "zlib",
                "name": "zlib",
                "version": "1.3.1",
                "run_exports": [{"pkg": "zlib", "min_ver": "1.3.0", "max_ver": "2.0.0"}],
            },
            {
                "id": "libfast",
                "name": "libfast",
                "version": "2.0.0",
                "requirements": {"host": ["zlib >=1.3.0,<2.0.0"]},
                "run_exports": [{"pkg": "zlib", "min_ver": "1.3.0", "max_ver": "2.0.0"}],
            },
            {
                "id": "legacy-app",
                "name": "legacy-app",
                "version": "1.0.0",
                "requirements": {
                    "host": ["libfast >=2.0.0"],
                    "run": ["zlib <1.2.13"],
                },
            },
        ]
    }
    pinch_r = prove_waves(pinched_buildout, use_rust=True)
    pinch_p = prove_waves(pinched_buildout, use_rust=False)
    _assert_parity("prove_waves/pinch", pinch_r, pinch_p)
    assert pinch_r["verdict"] == "BLACK"
    assert pinch_r["reason_code"] == "BLACK_TRANSITIVE_RUN_EXPORTS_PINCH"
    assert pinch_r["witness"]["pinched_package"] == "zlib"
    assert len(pinch_r["mus"]) == 2
    print(
        f"[2] prove_waves: clean_waves={len(ok_r['waves'])} ({ok_r['reason_code']}), "
        f"pinch={pinch_r['reason_code']} on {pinch_r['witness']['pinched_package']} "
        f"MUS*={pinch_r['mus']}"
    )


def _demo_prove_dlopen(tmp_dir: Path) -> None:
    clean_arc = tmp_dir / "dlopen_clean.tar.gz"
    lib_elf = _build_elf64_with_sections(soname="libfast.so.2", needed=("libc.so.6",))
    _write_targz(
        clean_arc,
        [
            ("lib/libfast.so.2", lib_elf, 0o755, SOURCE_DATE_EPOCH),
            (
                "pkg/loader.py",
                b'import ctypes\nLIB = "libfast.so.2"\nctypes.CDLL(LIB)\n',
                0o644,
                SOURCE_DATE_EPOCH,
            ),
        ],
    )
    ok_r = prove_dlopen(clean_arc, use_rust=True)
    ok_p = prove_dlopen(clean_arc, use_rust=False)
    _assert_parity("prove_dlopen/white", ok_r, ok_p)
    assert ok_r["verdict"] == "WHITE" and ok_r["reason_code"] == "WHITE_DLOPEN_CLOSED"

    # Hard security dominance: RPATH escape CANNOT be overridden by dlopen_allowlist.
    escape_arc = tmp_dir / "dlopen_rpath_escape.tar.gz"
    bad_elf = _build_elf64_with_sections(
        needed=("libc.so.6",),
        runpath="$ORIGIN/../../../../etc",
        imported_syms=("dlopen",),
        rodata=b"libfast.so.2\x00",
    )
    _write_targz(escape_arc, [("lib/libbad.so", bad_elf, 0o755, SOURCE_DATE_EPOCH)])
    esc_r = prove_dlopen(
        escape_arc,
        dlopen_allowlist=["libfast.so.2"],
        allow_top_patterns=["*"],
        use_rust=True,
    )
    esc_p = prove_dlopen(
        escape_arc,
        dlopen_allowlist=["libfast.so.2"],
        allow_top_patterns=["*"],
        use_rust=False,
    )
    _assert_parity("prove_dlopen/rpath_escape", esc_r, esc_p)
    assert esc_r["verdict"] == "BLACK" and esc_r["reason_code"] == "BLACK_RPATH_ESCAPE"
    print(f"[3] prove_dlopen: clean={ok_r['reason_code']}, hard_gate={esc_r['reason_code']}")


def _demo_prove_freethread(tmp_dir: Path) -> None:
    # PEP 489/703 PyModuleDef_Slot: {slot=4 (Py_mod_gil), value=1 (Py_MOD_GIL_NOT_USED)}, {0, 0}.
    slot_gil_not_used = struct.pack("<IIQQQ", 4, 0, 1, 0, 0)
    slot_gil_used = struct.pack("<IIQQQ", 4, 0, 0, 0, 0)

    safe_ext = _build_elf64_with_sections(
        rodata=slot_gil_not_used,
        exported_syms=("PyInit_fastmod",),
        imported_syms=("PyDict_GetItemRef",),
    )
    safe_arc = tmp_dir / "freethread_safe.tar.gz"
    _write_targz(
        safe_arc,
        [
            (
                "lib/python3.14t/site-packages/fastmod/"
                "_core.cpython-314t-x86_64-linux-gnu.so",
                safe_ext,
                0o755,
                SOURCE_DATE_EPOCH,
            ),
            (
                "lib/python3.14t/site-packages/fastmod/__init__.py",
                b"import json\nimport threading\n_lock = threading.Lock()\n"
                b"def load_cfg(raw: str) -> object:\n    with _lock:\n        return raw\n",
                0o644,
                SOURCE_DATE_EPOCH,
            ),
        ],
    )
    ok_r = prove_freethread(safe_arc, target_abi="cp314t", use_rust=True)
    ok_p = prove_freethread(safe_arc, target_abi="cp314t", use_rust=False)
    _assert_parity("prove_freethread/white", ok_r, ok_p)
    assert ok_r["verdict"] == "WHITE" and ok_r["reason_code"] == "WHITE_FREETHREAD_SAFE"

    # Detect GIL fallback ({slot=4, value=0}) and lock-across-import hazard.
    gil_ext = _build_elf64_with_sections(
        rodata=slot_gil_used,
        exported_syms=("PyInit_oldmod",),
        imported_syms=("PyDict_GetItem",),
    )
    bad_arc = tmp_dir / "freethread_bad.tar.gz"
    _write_targz(
        bad_arc,
        [
            (
                "lib/python3.14t/site-packages/oldmod/"
                "_core.cpython-314t-x86_64-linux-gnu.so",
                gil_ext,
                0o755,
                SOURCE_DATE_EPOCH,
            ),
            (
                "lib/python3.14t/site-packages/oldmod/lazy.py",
                b"import threading\n_lock = threading.Lock()\n"
                b"def init():\n    with _lock:\n        import json\n        return json\n",
                0o644,
                SOURCE_DATE_EPOCH,
            ),
        ],
    )
    bad_r = prove_freethread(bad_arc, target_abi="cp314t", use_rust=True)
    bad_p = prove_freethread(bad_arc, target_abi="cp314t", use_rust=False)
    _assert_parity("prove_freethread/bad", bad_r, bad_p)
    assert bad_r["verdict"] == "BLACK"
    assert bad_r["reason_code"] == "BLACK_FREETHREAD_GIL_FALLBACK"
    hazard_codes = {h["reason_code"] for h in bad_r["hazards"]}
    assert {
        "BLACK_FREETHREAD_GIL_FALLBACK",
        "BLACK_UNSAFE_BORROWED_REF",
        "BLACK_LOCK_ACROSS_IMPORT_HAZARD",
    } <= hazard_codes
    print(
        f"[4] prove_freethread: clean={ok_r['reason_code']}, "
        f"detected_hazards={sorted(hazard_codes)}"
    )


def _demo_bisect_builds(tmp_dir: Path) -> None:
    elf_left = _build_elf64_with_sections(
        text_bytes=b"\x55\x48\x89\xe5\x31\xc0\x5d\xc3",
        rodata=b"prefix=/opt/build_slot_A/src\x00",
        build_id=b"\xaa" * 16,
    )
    elf_right_q2 = _build_elf64_with_sections(
        text_bytes=b"\x55\x48\x89\xe5\x31\xc0\x5d\xc3",
        rodata=b"prefix=/opt/build_slot_B/src\x00",
        build_id=b"\xbb" * 16,
    )
    elf_right_tampered = _build_elf64_with_sections(
        text_bytes=b"\x55\x48\x89\xe5\x31\xc9\x5d\xc3",  # 1-byte .text mutation
        rodata=b"prefix=/opt/build_slot_B/src\x00",
        build_id=b"\xbb" * 16,
    )

    # Verify strict Q2 idempotence: Q2(Q2(x)) == Q2(x).
    q2_once = project_quotient_stratum(
        elf_left, stratum="Q2", build_prefixes=["/opt/build_slot_A"], member_path="lib/libmod.so"
    )
    q2_twice = project_quotient_stratum(
        q2_once, stratum="Q2", build_prefixes=["/opt/build_slot_A"], member_path="lib/libmod.so"
    )
    assert q2_once == q2_twice

    left_arc = tmp_dir / "build_left.tar.gz"
    right_q2_arc = tmp_dir / "build_right_q2.tar.gz"
    right_tamper_arc = tmp_dir / "build_right_tamper.tar.gz"
    _write_targz(left_arc, [("lib/libmod.so", elf_left, 0o755, SOURCE_DATE_EPOCH)])
    _write_targz(right_q2_arc, [("lib/libmod.so", elf_right_q2, 0o755, SOURCE_DATE_EPOCH + 60)])
    _write_targz(
        right_tamper_arc, [("lib/libmod.so", elf_right_tampered, 0o755, SOURCE_DATE_EPOCH + 60)]
    )

    prefixes = ["/opt/build_slot_A", "/opt/build_slot_B"]
    q2_r = bisect_builds(
        left_arc, right_q2_arc, policy="allow_q2", build_prefixes=prefixes, use_rust=True
    )
    q2_p = bisect_builds(
        left_arc, right_q2_arc, policy="allow_q2", build_prefixes=prefixes, use_rust=False
    )
    _assert_parity("bisect_builds/q2_white", q2_r, q2_p)
    assert q2_r["verdict"] == "WHITE" and q2_r["reason_code"] == "WHITE_REPRODUCIBLE_AT_Q2"
    assert q2_r["raw_sha256_left"] != q2_r["raw_sha256_right"]

    # 1-byte .text mutation is caught fail-closed even under semantic_q3!
    q3_r = bisect_builds(
        left_arc, right_tamper_arc, policy="semantic_q3", build_prefixes=prefixes, use_rust=True
    )
    q3_p = bisect_builds(
        left_arc, right_tamper_arc, policy="semantic_q3", build_prefixes=prefixes, use_rust=False
    )
    _assert_parity("bisect_builds/q3_tamper", q3_r, q3_p)
    assert q3_r["verdict"] == "BLACK" and q3_r["reason_code"] == "BLACK_REPRODUCIBILITY_DIVERGENCE"
    assert q3_r["cause_class"] == "BINARY_SEMANTIC_CODE_OR_DATA"
    assert q3_r["member_path"] == "lib/libmod.so"
    print(
        f"[5] bisect_builds: q2={q2_r['reason_code']}, "
        f"1B_text_tamper={q3_r['reason_code']} ({q3_r['cause_class']}, "
        f"steps={q3_r['bisection_steps']})"
    )


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="probatio-ex04-") as tmp:
        tmp_dir = Path(tmp)
        _demo_prove_script(tmp_dir)
        _demo_prove_waves()
        _demo_prove_dlopen(tmp_dir)
        _demo_prove_freethread(tmp_dir)
        _demo_bisect_builds(tmp_dir)
    print("[OK] Example 04 passed with 100% Rust <-> --no-rust parity across all 5 new provers.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
