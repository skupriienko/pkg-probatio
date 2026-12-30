"""Tier 1: Unit tests for pkg-probatio contracts, 5 domain modules, and monochrome reports."""

from __future__ import annotations

import ast
import io
import re
import struct
import tarfile
from pathlib import Path

import pytest

from pkg_probatio import (
    SUPPORTED_ECOSYSTEMS,
    autopsy_build,
    build_stage_chain,
    invariant_contract,
    key_fingerprint,
    normalize_recipe_manifest,
    notarize_release,
    prove_payload,
    prove_recipe,
    prove_revdep,
    render_ascii_dossier,
    render_html_dossier,
    render_svg_dossier,
    rule_contract,
    sanitize_text_fail_closed,
    sign_approval_token,
)


def _build_minimal_elf64(needed_lib: str, rpath: str = "") -> bytes:
    """Construct a minimal valid 64-bit little-endian ELF with PT_LOAD and PT_DYNAMIC."""
    strtab = b"\x00" + needed_lib.encode("utf-8") + b"\x00"
    rpath_off = len(strtab)
    if rpath:
        strtab += rpath.encode("utf-8") + b"\x00"
    dyn_entries = [
        (1, 1),  # DT_NEEDED -> offset 1
        (5, 0x200),  # DT_STRTAB -> vaddr 0x200
        (10, len(strtab)),  # DT_STRSZ
    ]
    if rpath:
        dyn_entries.append((15, rpath_off))  # DT_RPATH
    dyn_entries.append((0, 0))  # DT_NULL
    dyn_bytes = b"".join(struct.pack("<QQ", tag, val) for tag, val in dyn_entries)

    ehdr_sz = 64
    phent_sz = 56
    phnum = 2
    body_off = 0x200
    dyn_off = body_off + len(strtab)
    total_sz = dyn_off + len(dyn_bytes)

    e_ident = b"\x7fELF" + bytes([2, 1, 1, 0]) + b"\x00" * 8
    ehdr = e_ident + struct.pack(
        "<HHIQQQIHHHHHH",
        3,
        0x3E,
        1,
        0,
        ehdr_sz,
        0,
        0,
        ehdr_sz,
        phent_sz,
        phnum,
        0,
        0,
        0,
    )
    ph_load = struct.pack(
        "<IIQQQQQQ", 1, 5, body_off, 0x200, 0x200, len(strtab) + len(dyn_bytes), 0x1000, 0x1000
    )
    ph_dyn = struct.pack(
        "<IIQQQQQQ", 2, 6, dyn_off, 0x200 + len(strtab), 0, len(dyn_bytes), len(dyn_bytes), 8
    )
    pad = b"\x00" * (body_off - (ehdr_sz + phent_sz * phnum))
    assert (
        len(ehdr) + len(ph_load) + len(ph_dyn) + len(pad) + len(strtab) + len(dyn_bytes) == total_sz
    )
    return ehdr + ph_load + ph_dyn + pad + strtab + dyn_bytes


def _build_minimal_macho64(dylib_path: str) -> bytes:
    """Construct a minimal valid 64-bit little-endian Mach-O with LC_LOAD_DYLIB."""
    raw_name = dylib_path.encode("utf-8") + b"\x00"
    str_off = 24
    cmd_len = 24 + len(raw_name)
    if cmd_len % 8 != 0:
        pad_len = 8 - (cmd_len % 8)
        raw_name += b"\x00" * pad_len
        cmd_len += pad_len
    cmd = struct.pack("<IIIIII", 0x0C, cmd_len, str_off, 0, 0x10000, 0x10000) + raw_name
    hdr = struct.pack("<IIIIIIII", 0xFEEDFACF, 0x0100000C, 0, 2, 1, len(cmd), 0, 0)
    return hdr + cmd


def _build_minimal_pe64(dll_name: str) -> bytes:
    """Construct a minimal valid PE32+ image importing dll_name."""
    dos = bytearray(64)
    dos[0:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, 64)
    pe_sig = b"PE\x00\x00"
    opt_sz = 128
    coff = struct.pack("<HHIIIHH", 0x8664, 1, 0, 0, 0, opt_sz, 0x2002)
    opt = bytearray(opt_sz)
    struct.pack_into("<H", opt, 0, 0x20B)
    struct.pack_into("<II", opt, 112 + 8, 0x1000, 40)  # DataDirectory[1]: Import Table

    sec_raw_off = 0x200
    dll_bytes = dll_name.encode("ascii") + b"\x00"
    imp_desc = struct.pack("<IIIII", 0, 0, 0, 0x1000 + 40, 0x1000 + 40)
    null_desc = b"\x00" * 20
    idata = imp_desc + null_desc + dll_bytes
    sec_hdr = b".idata\x00\x00" + struct.pack(
        "<IIIIIIHHI", len(idata), 0x1000, len(idata), sec_raw_off, 0, 0, 0, 0, 0x40000040
    )
    prefix = bytes(dos) + pe_sig + coff + bytes(opt) + sec_hdr
    return prefix + b"\x00" * (sec_raw_off - len(prefix)) + idata


def test_contracts_decorators_and_acyclic_imports() -> None:
    @invariant_contract("x >= 0", max_bytes=64)
    @rule_contract("WHITE iff x >= 0", stratum="L2_UNIT")
    def echo(payload: str) -> str:
        return payload

    assert echo("ok") == "ok"
    assert echo._invariant_contracts == ["x >= 0"]
    assert echo._rule_contract["stratum"] == "L2_UNIT"
    with pytest.raises(ValueError, match="PAYLOAD_TOO_LARGE"):
        echo("x" * 100)
    with pytest.raises(ValueError, match="REJECTED_BIDI_OR_NUL"):
        sanitize_text_fail_closed("bad\u202etext")

    src_dir = Path(__file__).resolve().parent.parent / "src" / "pkg_probatio"
    graph: dict[str, set[str]] = {}
    for py_file in sorted(src_dir.glob("*.py")):
        tree = ast.parse(py_file.read_text(encoding="utf-8"))
        deps: set[str] = set()
        for node in ast.walk(tree):
            if (
                isinstance(node, ast.ImportFrom)
                and node.module
                and node.module.startswith("pkg_probatio.")
            ):
                deps.add(node.module.split(".")[1])
        graph[py_file.stem] = deps - {py_file.stem}
    # Kahn topological check proves 0 circular imports across all package modules.
    remaining = {k: set(v) for k, v in graph.items()}
    while remaining:
        leaves = [k for k, v in remaining.items() if not (v & set(remaining))]
        assert leaves, f"Circular import detected among: {sorted(remaining)}"
        for leaf in leaves:
            remaining.pop(leaf)


def test_polyglot_16_ecosystems_and_cross_stratum_guards() -> None:
    assert len(SUPPORTED_ECOSYSTEMS) == 16
    for eco in SUPPORTED_ECOSYSTEMS:
        norm = normalize_recipe_manifest(
            {
                "ecosystem": eco,
                "name": "demo",
                "version": "1.2.0",
                "requirements": {
                    "build": ["cmake >=3.20"],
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
        assert norm["ecosystem"] == eco
    res_ok = prove_recipe(
        {
            "ecosystem": "conda",
            "name": "pkg",
            "build_triple": "linux-x86_64",
            "target_triples": ["linux-x86_64", "linux-aarch64"],
            "requirements": {
                "build": ["cmake >=3.24"],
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
    assert res_ok["verdict"] == "WHITE"

    # Phantom BUILD -> RUN transitive leak must fail closed.
    leak_res = prove_recipe(
        {
            "name": "leaky",
            "edges": [
                {
                    "src": "bison",
                    "src_stratum": "BUILD",
                    "dst": "libhelper",
                    "dst_stratum": "HOST",
                    "kind": "link",
                },
                {
                    "src": "libhelper",
                    "src_stratum": "HOST",
                    "dst": "runtime",
                    "dst_stratum": "RUN",
                    "kind": "link",
                },
            ],
        }
    )
    assert leak_res["verdict"] == "BLACK"
    assert leak_res["reason_code"] == "BLACK_PHANTOM_BUILD_TO_RUN_LEAK"
    assert leak_res["witness"]["leak_path"] == ["bison(BUILD)", "libhelper(HOST)", "runtime(RUN)"]

    # HOST -> BUILD foreign architecture execution during cross-compile must fail closed.
    cross_res = prove_recipe(
        {
            "name": "cross-bad",
            "build_triple": "linux-x86_64",
            "target_triples": ["linux-aarch64"],
            "edges": [
                {
                    "src": "protoc",
                    "src_stratum": "HOST",
                    "dst": "codegen_step",
                    "dst_stratum": "BUILD",
                    "kind": "exec",
                }
            ],
        }
    )
    assert cross_res["verdict"] == "BLACK"
    assert cross_res["reason_code"] == "BLACK_CROSS_ARCH_HOST_IN_BUILD"


def test_payload_elf_macho_pe_closure_and_relocation_slots() -> None:
    elf_ok = _build_minimal_elf64("libz.so.1")
    macho_ok = _build_minimal_macho64("@rpath/libz.1.dylib")
    pe_ok = _build_minimal_pe64("zlib1.dll")

    # Prefix inside registered relocation slot is allowed; undeclared dynamic lib is blocked.
    padded_blob = b"HEADER:" + b"/opt/bld/slot_01\x00\x00\x00\x00" + b":END"
    res_white = prove_payload(
        {
            "members": [
                {"path": "bin/a_elf", "kind": "file", "mode": 0o755, "data_hex": elf_ok.hex()},
                {"path": "bin/b_macho", "kind": "file", "mode": 0o755, "data_hex": macho_ok.hex()},
                {"path": "bin/c_pe.dll", "kind": "file", "mode": 0o755, "data_hex": pe_ok.hex()},
                {
                    "path": "share/reloc.dat",
                    "kind": "file",
                    "mode": 0o644,
                    "data_hex": padded_blob.hex(),
                },
            ],
            "forbidden_prefixes": ["/opt/bld/slot_01"],
            "relocation_slots": [{"member": "share/reloc.dat", "start": 7, "length": 20}],
            "declared_run_exports": ["libz.so.1", "libz.1.dylib", "zlib1.dll"],
            "source_date_epoch": 1700000000,
        }
    )
    assert res_white["verdict"] == "WHITE"

    # Missing declared_run_exports triggers BLACK_UNDECLARED_DYNAMIC_NEED.
    res_undecl = prove_payload(
        {
            "members": [
                {"path": "bin/a_elf", "kind": "file", "mode": 0o755, "data_hex": elf_ok.hex()}
            ],
            "declared_run_exports": [],
        }
    )
    assert res_undecl["verdict"] == "BLACK"
    assert res_undecl["reason_code"] == "BLACK_UNDECLARED_DYNAMIC_NEED"
    assert res_undecl["witness"]["undeclared_needed"] == "libz.so.1"


def test_payload_deb_archive_and_non_canonical_order() -> None:
    tar_buf = io.BytesIO()
    with tarfile.open(fileobj=tar_buf, mode="w:gz") as tf:
        ti = tarfile.TarInfo("usr/share/demo.txt")
        data = b"clean payload\n"
        ti.size = len(data)
        ti.mode = 0o644
        ti.uid = 0
        ti.gid = 0
        ti.mtime = 100
        tf.addfile(ti, io.BytesIO(data))
    tar_bytes = tar_buf.getvalue()
    hdr = (
        f"{'data.tar.gz':<16}{'0':<12}{'0':<6}{'0':<6}{'100644':<8}{len(tar_bytes):<10}`\n".encode(
            "ascii"
        )
    )
    deb_bytes = b"!<arch>\n" + hdr + tar_bytes + (b"\n" if len(tar_bytes) % 2 else b"")
    res_deb = prove_payload(
        deb_bytes, forbidden_prefixes=["/opt/bld/slot_01"], source_date_epoch=200
    )
    assert res_deb["verdict"] == "WHITE"

    # Out-of-order members fail normal-form check.
    bad_order = prove_payload(
        {
            "members": [
                {"path": "z_last.txt", "kind": "file", "mode": 0o644, "data_hex": b"1".hex()},
                {"path": "a_first.txt", "kind": "file", "mode": 0o644, "data_hex": b"2".hex()},
            ]
        }
    )
    assert bad_order["verdict"] == "BLACK"
    assert bad_order["reason_code"] == "BLACK_NON_CANONICAL_NORMAL_FORM"


def test_autopsy_unique_tekmerion_and_flaky_cell_detection() -> None:
    log = (
        "[1/4] Building C object core.o\n"
        "src/core.c:11:10: fatal error: simd_arm.h: No such file or directory\n"
        "ninja: error: 'core.o', needed by 'libapp.so', missing and no known rule to make it\n"
        "ninja: build stopped: subcommand failed\n"
    )
    cells = [
        {"cell_id": "c1", "coords": {"os": "linux", "arch": "aarch64"}, "failed": True},
        {"cell_id": "c2", "coords": {"os": "macos", "arch": "aarch64"}, "failed": True},
        {"cell_id": "c3", "coords": {"os": "linux", "arch": "x86_64"}, "failed": False},
        {"cell_id": "c4", "coords": {"os": "macos", "arch": "x86_64"}, "failed": False},
    ]
    res = autopsy_build(log, matrix_cells=cells)
    assert res["verdict"] == "WHITE"
    assert res["tekmerion"] == {"arch": "aarch64"}
    assert len(res["root_errors"]) == 1
    assert "simd_arm.h" in res["root_errors"][0]["message"]

    flaky_cells = [
        *cells,
        {"cell_id": "c5_flake", "coords": {"os": "linux", "arch": "aarch64"}, "failed": False},
    ]
    res_flaky = autopsy_build(log, matrix_cells=flaky_cells)
    assert res_flaky["verdict"] == "BLACK"
    assert res_flaky["reason_code"] == "BLACK_NON_DETERMINISTIC_CELL"


def test_revdep_5_planes_and_semver_major_override() -> None:
    prev = {
        "abi": {
            "soname": "libfoo.so.1",
            "symbols": {
                "foo_init": {"size": 32, "binding": "GLOBAL", "sym_type": "FUNC", "verdef": "FOO_1"}
            },
        },
        "cli": {"commands": {"foo": {"flags": ["--json", "--strict"], "exit_codes": {"ok": 0}}}},
        "api": {"exports": {"foo.run": "(x: int) -> int"}},
        "pkgconfig_cmake": {
            "cmake_targets": ["Foo::foo"],
            "pkgconfig": {
                "foo": {
                    "libs": ["-lfoo"],
                    "cflags": ["-I/include"],
                    "variables": {"prefix": "/usr"},
                }
            },
        },
        "entrypoints": {"console_scripts": {"foo": "foo.cli:main"}},
    }
    cand_broken = {
        **prev,
        "cli": {"commands": {"foo": {"flags": ["--json"], "exit_codes": {"ok": 0}}}},
    }
    revdeps = [
        {
            "consumer_id": "downstream-cli",
            "demands": {"cli": {"commands": {"foo": {"flags": ["--strict"]}}}},
        }
    ]
    res_minor = prove_revdep(
        {
            "prev_surface": prev,
            "cand_surface": cand_broken,
            "revdeps": revdeps,
            "semver_bump": "minor",
        }
    )
    assert res_minor["verdict"] == "BLACK"
    assert res_minor["reason_code"] == "BLACK_REVDEP_CONTRACT_BREAK"

    res_major = prove_revdep(
        {
            "prev_surface": prev,
            "cand_surface": cand_broken,
            "revdeps": revdeps,
            "semver_bump": "major",
        }
    )
    assert res_major["verdict"] == "WHITE"


def test_notary_channel_downgrade_and_monochrome_dossiers() -> None:
    receipts = {
        stage: f"{i + 1:064x}"
        for i, stage in enumerate(
            (
                "RECIPE_SOLVED",
                "ENV_ISOLATED",
                "BUILD_CLEAN",
                "PAYLOAD_RELOCATED",
                "STERILE_REVDEP_GREEN",
                "VCS_TARBALL_PARITY",
                "REVIEW_APPROVED",
                "CHANNEL_DISTRIBUTED",
            )
        )
    }
    links = build_stage_chain(receipts)
    a_fp = key_fingerprint("approver-k1")
    b_fp = key_fingerprint("builder-k1")
    sig = sign_approval_token(
        secret_key="sec",
        pkg_name="pkg",
        version="1.0.0",
        artifact_sha256="b" * 64,
        chain_head_h7=links[6]["chain_hash"],
        src_channel="stable",
        dst_channel="staging",
        expiry_epoch=2000,
        approver_id="alice",
        approver_key_fp=a_fp,
    )
    res = notarize_release(
        {
            "pkg_name": "pkg",
            "version": "1.0.0",
            "artifact_sha256": "b" * 64,
            "vcs_tree": {"a.py": "x = 1\n"},
            "tarball_tree": {"a.py": "x = 1\n"},
            "stage_links": links,
            "approval": {
                "builder_id": "bob",
                "builder_key_fp": b_fp,
                "approver_id": "alice",
                "approver_key_fp": a_fp,
                "secret_key": "sec",
                "src_channel": "stable",
                "dst_channel": "staging",
                "expiry_epoch": 2000,
                "now_epoch": 1500,
                "signature": sig,
            },
        }
    )
    assert res["verdict"] == "BLACK"
    assert res["reason_code"] == "BLACK_CHANNEL_DOWNGRADE"

    ascii_doc = render_ascii_dossier(res)
    svg_doc = render_svg_dossier(res)
    html_doc = render_html_dossier(res)
    assert "PKG-PROBATIO NOTARY DOSSIER" in ascii_doc
    hex_colors = {c.upper() for c in re.findall(r"#[0-9a-fA-F]{6}", svg_doc + html_doc)}
    assert hex_colors <= {"#000000", "#FFFFFF"}
