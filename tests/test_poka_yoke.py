"""Tier 5: All 15 AIAG-VDA FMEA Poka-Yoke tests covering every locked failure mode."""

from __future__ import annotations

import io
import os
import struct
import sys
import tarfile
import time
import zipfile
import zlib
from pathlib import Path

import pytest

from pkg_probatio import (
    MAX_CONSTRAINTS,
    autopsy_build,
    build_stage_chain,
    extract_elf_abi_surface,
    key_fingerprint,
    notarize_release,
    parse_version,
    probe_cli_surface,
    prove_payload,
    prove_recipe,
    prove_revdep,
    sign_approval_token,
)


def test_poka_yoke_fmea_360_01_unresolved_macro_and_selector_expansion() -> None:
    """FMEA-360-01: Unresolved dynamic macros fail closed; selectors expand across all triples."""
    macro_recipe = {
        "ecosystem": "conda",
        "name": "macro-pkg",
        "requirements": {"host": ["openssl {{ environ.get('OPENSSL_VER') }}"]},
    }
    for use_rust in (True, False):
        r_mac = prove_recipe(macro_recipe, use_rust=use_rust)
        assert r_mac["verdict"] == "BLACK"
        assert r_mac["reason_code"] == "BLACK_UNRESOLVED_MACRO"

    # Selector hides a HOST -> BUILD foreign-arch execution edge ONLY on linux-aarch64.
    selector_recipe = {
        "ecosystem": "conda",
        "name": "sel-pkg",
        "build_triple": "linux-x86_64",
        "target_triples": ["linux-x86_64", "linux-aarch64"],
        "edges": [
            {
                "src": "target_codegen",
                "src_stratum": "HOST",
                "dst": "build_step",
                "dst_stratum": "BUILD",
                "kind": "exec",
                "selector": "aarch64",
            }
        ],
    }
    for use_rust in (True, False):
        r_sel = prove_recipe(selector_recipe, use_rust=use_rust)
        assert r_sel["verdict"] == "BLACK"
        assert r_sel["reason_code"] == "BLACK_CROSS_ARCH_HOST_IN_BUILD"
        assert r_sel["failing_triple"] == "linux-aarch64"


def test_poka_yoke_fmea_360_02_epoch_prerelease_interval_lattice() -> None:
    """FMEA-360-02: Epoch ordering, prerelease inversion, and cross-scheme coercion ban."""
    assert parse_version("1:1.0.0") > parse_version("0:9.9.9")
    assert (
        parse_version("1.0.0.dev1") < parse_version("1.0.0-alpha.1") < parse_version("1.0.0-rc.1")
    )
    assert parse_version("1.0.0-rc.1") < parse_version("1.0.0") < parse_version("1.0.0.post1")

    # Prerelease interval inversion: >=1.0.0 AND <1.0.0-rc.1 is empty.
    inverted = {
        "ecosystem": "cargo",
        "name": "inv-pkg",
        "requirements": {"run": ["serde >=1.0.0,<1.0.0-rc.1"]},
    }
    assert prove_recipe(inverted)["verdict"] == "BLACK"
    assert prove_recipe(inverted)["reason_code"] == "BLACK_UNSATISFIABLE_INTERVALS"

    # Cross-scheme coercion ban: mixing explicit rpm and cargo schemes on same package.
    coerced = {
        "name": "mixed-scheme",
        "constraints": [
            {
                "id": "c1",
                "stratum": "RUN",
                "pkg": "libfoo",
                "op": ">=",
                "ver": "1:1.0",
                "scheme": "rpm",
            },
            {
                "id": "c2",
                "stratum": "RUN",
                "pkg": "libfoo",
                "op": "<",
                "ver": "2.0.0",
                "scheme": "cargo",
            },
        ],
    }
    for use_rust in (True, False):
        res = prove_recipe(coerced, use_rust=use_rust)
        assert res["verdict"] == "BLACK"
        assert res["reason_code"] == "BLACK_CROSS_SCHEME_COERCION"


def test_poka_yoke_fmea_360_03_stdin_4mib_and_mus_budget_cap() -> None:
    """FMEA-360-03: > 4 MiB payload rejected and > 2,048 constraints capped fail-closed."""
    with pytest.raises(ValueError, match="PAYLOAD_TOO_LARGE"):
        prove_recipe({"name": "huge", "padding": "A" * 4_200_000})

    over_budget = {
        "name": "many-clauses",
        "constraints": [
            {
                "id": f"c{i}",
                "stratum": "RUN",
                "pkg": "zlib",
                "op": ">=",
                "ver": "1.0.0",
                "scheme": "conda",
            }
            for i in range(MAX_CONSTRAINTS + 5)
        ],
    }
    for use_rust in (True, False):
        res = prove_recipe(over_budget, use_rust=use_rust)
        assert res["verdict"] == "BLACK"
        assert res["reason_code"] == "BLACK_CONSTRAINT_BUDGET_EXCEEDED"


def test_poka_yoke_fmea_361_01_decompression_bomb_and_link_escape() -> None:
    """FMEA-361-01: 32:1 decompression bomb fuse and '../' / external symlink escape guard."""
    bomb_buf = io.BytesIO()
    with zipfile.ZipFile(bomb_buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("bomb.bin", b"\x00" * 512_000)
    bomb_bytes = bomb_buf.getvalue()
    assert len(bomb_bytes) < 4_096  # Expansion ratio > 125:1 (> 32:1 limit)
    res_bomb = prove_payload(bomb_bytes)
    assert res_bomb["verdict"] == "BLACK"
    assert res_bomb["reason_code"] == "BLACK_DECOMPRESSION_BOMB"

    esc_tar = io.BytesIO()
    with tarfile.open(fileobj=esc_tar, mode="w") as tf:
        ti = tarfile.TarInfo(name="bin/evil_link")
        ti.type = tarfile.SYMTYPE
        ti.linkname = "../../../etc/passwd"
        ti.mode = 0o755
        tf.addfile(ti)
    for use_rust in (True, False):
        res_link = prove_payload(esc_tar.getvalue(), use_rust=use_rust)
        assert res_link["verdict"] == "BLACK"
        assert res_link["reason_code"] == "BLACK_ARCHIVE_LINK_OR_PATH_ESCAPE"


def test_poka_yoke_fmea_361_02_utf16le_pe_and_pyc_prefix_leak() -> None:
    """FMEA-361-02: UTF-16LE Windows PE strings and zlib-compressed inner .pyc prefix leaks."""
    win_prefix = "D:\\bld\\work_slot_77"
    utf16_payload = b"MZ_STUB\x00" + win_prefix.encode("utf-16le") + b"\x00\x00"
    for use_rust in (True, False):
        res_pe = prove_payload(
            {
                "members": [
                    {
                        "path": "lib/helper.dat",
                        "kind": "file",
                        "mode": 0o644,
                        "data_hex": utf16_payload.hex(),
                    }
                ],
                "forbidden_prefixes": ["D:/bld/work_slot_77"],
            },
            use_rust=use_rust,
        )
        assert res_pe["verdict"] == "BLACK"
        assert res_pe["reason_code"] == "BLACK_BUILD_PREFIX_LEAK"
        assert res_pe["witness"]["encoding"] == "utf-16le"

    # Simulated .pyc embedding zlib-compressed code string constants hiding build prefix.
    pyc_bytes = (
        b"\xcb\r\r\n" + b"\x00" * 12 + zlib.compress(b"const:/opt/bld/pyc_secret_root/mod.py")
    )
    zip_buf = io.BytesIO()
    with zipfile.ZipFile(zip_buf, "w") as zf:
        zf.writestr("pkg/__pycache__/mod.cpython-312.pyc", pyc_bytes)
    for use_rust in (True, False):
        res_pyc = prove_payload(
            zip_buf.getvalue(),
            forbidden_prefixes=["/opt/bld/pyc_secret_root"],
            use_rust=use_rust,
        )
        assert res_pyc["verdict"] == "BLACK"
        assert res_pyc["reason_code"] == "BLACK_BUILD_PREFIX_LEAK"


def test_poka_yoke_fmea_361_03_truncated_elf_macho_pe_bounds_safe() -> None:
    """FMEA-361-03: Truncated/out-of-bounds ELF, Mach-O, and PE headers never panic."""
    malformed_samples = [
        ("bin/trunc_elf", b"\x7fELF\x02\x01\x01\x00" + b"\xff" * 24),
        (
            "bin/oob_elf64",
            b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 24 + struct.pack("<Q", 999999) + b"\x00" * 24,
        ),
        ("bin/trunc_macho", struct.pack(">IIIIII", 0xFEEDFACF, 0, 0, 2, 5, 99999)),
        ("bin/trunc_pe.dll", b"MZ" + b"\x00" * 58 + struct.pack("<I", 4096)),
    ]
    for path, raw in malformed_samples:
        for use_rust in (True, False):
            res = prove_payload(
                {"members": [{"path": path, "kind": "file", "mode": 0o755, "data_hex": raw.hex()}]},
                use_rust=use_rust,
            )
            assert res["verdict"] == "BLACK"
            assert res["reason_code"] == "BLACK_MALFORMED_BINARY_HEADER"


def test_poka_yoke_fmea_362_01_ansi_bidi_and_interleaved_stderr_dag() -> None:
    """FMEA-362-01: ANSI/BiDi controls and interleaved cascade lines isolate root cause."""
    interleaved_log = (
        "[job-2] ninja: error: 'gen_table.o', needed by 'libengine.so', missing\n"
        "\x1b[31m[job-1] src/gen_table.c:14:10: \u202efatal error: "
        "generated_cfg.h: No such file or directory\u202c\x1b[0m\n"
        "[job-3] FAILED: gen_cfg_step generated_cfg.h\n"
        "ninja: build stopped: subcommand failed\n"
    )
    for use_rust in (True, False):
        res = autopsy_build(interleaved_log, use_rust=use_rust)
        assert res["verdict"] == "WHITE"
        assert res["ansi_stripped"] >= 2
        assert res["bidi_stripped"] >= 2
        # Only job-3 (producing generated_cfg.h) has in-degree 0; job-1 and job-2 depend on it!
        assert len(res["root_errors"]) == 1
        assert res["root_errors"][0]["produced_artifact"] == "generated_cfg.h"


def test_poka_yoke_fmea_362_02_confounded_matrix_axes_emit_probe_cell() -> None:
    """FMEA-362-02: Confounded CI matrix axes fail closed and emit orthogonal Taguchi probe cell."""
    cells = [
        {"cell_id": "fail_m1", "coords": {"os": "macos", "arch": "aarch64"}, "failed": True},
        {"cell_id": "pass_l1", "coords": {"os": "linux", "arch": "x86_64"}, "failed": False},
    ]
    for use_rust in (True, False):
        res = autopsy_build("", matrix_cells=cells, use_rust=use_rust)
        assert res["verdict"] == "BLACK"
        assert res["reason_code"] == "BLACK_CONFOUNDED_AXES"
        assert len(res["tied_candidates"]) == 2
        assert res["probe_cell"] == {"arch": "aarch64", "os": "linux"}


def test_poka_yoke_fmea_362_03_cpp_template_bomb_linear_time() -> None:
    """FMEA-362-03: 40,000-line C++ template instantiation log processes in linear time."""
    lines = ["src/tmpl.cpp:88:5: error: static assertion failed: bad trait"]
    lines.extend(
        f"src/tmpl.hpp:{i}:12: note: in instantiation of Struct<Trait<{i}>> requested here"
        for i in range(40_000)
    )
    huge_log = "\n".join(lines)
    t0 = time.monotonic()
    res_rust = autopsy_build(huge_log, use_rust=True)
    elapsed = time.monotonic() - t0
    assert elapsed < 2.0
    assert res_rust["verdict"] == "WHITE"
    assert res_rust["collapsed_template_notes"] == 40_000
    assert len(res_rust["root_errors"]) == 1


def test_poka_yoke_fmea_363_01_pth_and_realpath_symlink_shadow_blocked(tmp_path: Path) -> None:
    """FMEA-363-01: Editable .pth links and realpath symlinks into source_dir fail closed."""
    src_dir = tmp_path / "checkout_src"
    inst_dir = tmp_path / "sterile_site_packages"
    src_dir.mkdir()
    inst_dir.mkdir()
    (src_dir / "mod.py").write_text("X = 1\n", encoding="utf-8")

    # Case 1: .pth file inside installed prefix points back to source checkout.
    pth_file = inst_dir / "editable.pth"
    pth_file.write_text(f"{src_dir}\n", encoding="utf-8")
    for use_rust in (True, False):
        res_pth = prove_revdep(
            {"source_dir": str(src_dir), "installed_prefix": str(inst_dir)},
            use_rust=use_rust,
        )
        assert res_pth["verdict"] == "BLACK"
        assert res_pth["reason_code"] == "BLACK_SHADOW_IMPORT"
    pth_file.unlink()

    # Case 2: symlink inside installed prefix points back to source checkout file.
    sym_mod = inst_dir / "mod.py"
    os.symlink(src_dir / "mod.py", sym_mod)
    for use_rust in (True, False):
        res_sym = prove_revdep(
            {
                "source_dir": str(src_dir),
                "installed_prefix": str(inst_dir),
                "resolved_files": [str(sym_mod)],
            },
            use_rust=use_rust,
        )
        assert res_sym["verdict"] == "BLACK"
        assert res_sym["reason_code"] == "BLACK_SHADOW_IMPORT"


def _build_elf64_dynsym_with_verdef(sym_name: str, sym_size: int, ver_tag: str) -> bytes:
    """Build a minimal bounds-safe ELF64 binary with .dynstr, .dynsym, and .gnu.version_d."""
    dynstr = b"\x00" + sym_name.encode("utf-8") + b"\x00" + ver_tag.encode("utf-8") + b"\x00"
    ver_off = 1 + len(sym_name) + 1
    null_sym = b"\x00" * 24
    real_sym = struct.pack("<IBBHQQ", 1, (1 << 4) | 2, 0, 1, 0x1000, sym_size)
    dynsym = null_sym + real_sym
    versym = struct.pack("<HH", 0, 2)
    verdef = struct.pack("<HHHHIII", 1, 0, 2, 1, 0, 20, 0) + struct.pack("<II", ver_off, 0)

    ehdr_sz = 64
    off_str = ehdr_sz
    off_sym = off_str + len(dynstr)
    off_vs = off_sym + len(dynsym)
    off_vd = off_vs + len(versym)
    shoff = off_vd + len(verdef)

    def _shdr(sh_type: int, off: int, sz: int, link: int = 0, entsz: int = 0) -> bytes:
        return struct.pack("<IIQQQQIIQQ", 0, sh_type, 0, 0, off, sz, link, 0, 1, entsz)

    shdrs = (
        _shdr(0, 0, 0)
        + _shdr(3, off_str, len(dynstr))
        + _shdr(11, off_sym, len(dynsym), link=1, entsz=24)
        + _shdr(0x6FFFFFFF, off_vs, len(versym), link=2, entsz=2)
        + _shdr(0x6FFFFFFD, off_vd, len(verdef), link=1, entsz=0)
    )
    ehdr = (
        b"\x7fELF"
        + bytes([2, 1, 1, 0])
        + b"\x00" * 8
        + struct.pack("<HHIQQQIHHHHHH", 3, 0x3E, 1, 0, 0, shoff, 0, ehdr_sz, 0, 0, 64, 5, 0)
    )
    return ehdr + dynstr + dynsym + versym + verdef + shdrs


def test_poka_yoke_fmea_363_02_elf_symbol_size_and_verdef_drift() -> None:
    """FMEA-363-02: Struct st_size or GNU VERDEF drift on identical symbol caught as BLACK."""
    elf_v1 = _build_elf64_dynsym_with_verdef("ctx_state", 64, "LIBCTX_1.0")
    elf_v2_size_drift = _build_elf64_dynsym_with_verdef("ctx_state", 128, "LIBCTX_1.0")
    elf_v2_ver_drift = _build_elf64_dynsym_with_verdef("ctx_state", 64, "LIBCTX_2.0")

    abi_v1 = extract_elf_abi_surface(elf_v1)
    abi_sz = extract_elf_abi_surface(elf_v2_size_drift)
    abi_vd = extract_elf_abi_surface(elf_v2_ver_drift)
    assert abi_v1["symbols"]["ctx_state"]["size"] == 64
    assert abi_v1["symbols"]["ctx_state"]["verdef"] == "LIBCTX_1.0"

    revdeps = [{"consumer_id": "plugin-a", "demands": {"abi": abi_v1}}]
    for cand_abi in (abi_sz, abi_vd):
        for use_rust in (True, False):
            res = prove_revdep(
                {
                    "prev_surface": {"abi": abi_v1},
                    "cand_surface": {"abi": cand_abi},
                    "revdeps": revdeps,
                    "semver_bump": "minor",
                },
                use_rust=use_rust,
            )
            assert res["verdict"] == "BLACK"
            assert res["reason_code"] == "BLACK_REVDEP_CONTRACT_BREAK"


def test_poka_yoke_fmea_363_03_cli_probe_shell_false_devnull_timeout(tmp_path: Path) -> None:
    """FMEA-363-03: CLI probe blocks shell wrappers, sets stdin=DEVNULL, and enforces timeout."""
    # 1. Shell wrappers and shell metacharacters fail closed immediately.
    assert probe_cli_surface(["sh", "-c", "echo hi"])["reason_code"] == "BLACK_UNSAFE_CLI_PROBE"
    assert (
        probe_cli_surface([sys.executable, "; echo pwn"])["reason_code"] == "BLACK_UNSAFE_CLI_PROBE"
    )

    # 2. Subprocess reading stdin receives immediate EOF via stdin=DEVNULL without hanging.
    eof_script = tmp_path / "cli_eof.py"
    eof_script.write_text(
        "import sys\n_ = sys.stdin.read()\nprint('--ready --strict')\n",
        encoding="utf-8",
    )
    eof_probe = probe_cli_surface([sys.executable, str(eof_script)], timeout=2.0)
    assert eof_probe["ok"] is True
    assert "--ready" in eof_probe["flags"]

    # 3. Hanging subprocess hits hard timeout cleanly.
    hang_script = tmp_path / "cli_hang.py"
    hang_script.write_text("import time\ntime.sleep(10)\n", encoding="utf-8")
    hang_probe = probe_cli_surface([sys.executable, str(hang_script)], timeout=0.15)
    assert hang_probe["ok"] is False
    assert hang_probe["reason_code"] == "BLACK_CLI_PROBE_TIMEOUT"


def _make_base_notary_fixture() -> dict[str, object]:
    receipts = {
        st_name: f"{i + 1:064x}"
        for i, st_name in enumerate(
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
    a_fp = key_fingerprint("approver-ed-key-1")
    b_fp = key_fingerprint("builder-ed-key-1")
    sig = sign_approval_token(
        secret_key="probatio-hmac-key",
        pkg_name="liblz-demo",
        version="5.6.0",
        artifact_sha256="d" * 64,
        chain_head_h7=links[6]["chain_hash"],
        src_channel="staging",
        dst_channel="stable",
        expiry_epoch=2000,
        approver_id="maintainer-b",
        approver_key_fp=a_fp,
    )
    return {
        "pkg_name": "liblz-demo",
        "version": "5.6.0",
        "artifact_sha256": "d" * 64,
        "vcs_tree": {
            "m4/build-to-host.m4": "AC_DEFUN([gl_BUILD_TO_HOST], [clean])\n",
            "src/decompress.c": "int ok(void) { return 0; }\n",
        },
        "tarball_tree": {
            "m4/build-to-host.m4": "AC_DEFUN([gl_BUILD_TO_HOST], [clean])\n",
            "src/decompress.c": "int ok(void) { return 0; }\n",
            "PKG-INFO": "Name: liblz-demo\n",
        },
        "stage_links": links,
        "approval": {
            "builder_id": "builder-a",
            "builder_key_fp": b_fp,
            "approver_id": "maintainer-b",
            "approver_key_fp": a_fp,
            "secret_key": "probatio-hmac-key",
            "src_channel": "staging",
            "dst_channel": "stable",
            "expiry_epoch": 2000,
            "now_epoch": 1500,
            "signature": sig,
        },
    }


def test_poka_yoke_fmea_364_01_xz_m4_and_binary_blob_tarball_injection_blocked() -> None:
    """FMEA-364-01: XZ-Utils-style modified .m4 macro or injected binary test fixture blocked."""
    base_ok = _make_base_notary_fixture()
    assert notarize_release(base_ok)["verdict"] == "WHITE"

    # Vector A: modified .m4 macro inside release tarball vs VCS commit tree.
    xz_m4 = _make_base_notary_fixture()
    tar_m4 = dict(xz_m4["tarball_tree"])  # type: ignore[arg-type]
    tar_m4["m4/build-to-host.m4"] = "AC_DEFUN([gl_BUILD_TO_HOST], [eval $gl_am_configmake])\n"
    xz_m4["tarball_tree"] = tar_m4
    for use_rust in (True, False):
        res_m4 = notarize_release(xz_m4, use_rust=use_rust)
        assert res_m4["verdict"] == "BLACK"
        assert res_m4["reason_code"] == "BLACK_XZ_TARBALL_PARITY_DIVERGENCE"
        assert res_m4["witness"]["tarball_path"] == "m4/build-to-host.m4"
        assert res_m4["witness"]["first_divergent_byte_offset"] == 30

    # Vector B: injected tarball-only binary test blob (tests/files/bad-3-corrupt_lzma2.xz).
    xz_blob = _make_base_notary_fixture()
    tar_blob = dict(xz_blob["tarball_tree"])  # type: ignore[arg-type]
    tar_blob["tests/files/bad-3-corrupt.xz"] = b"\xfd7zXZ\x00\x01\xde\xad\xbe\xef"
    xz_blob["tarball_tree"] = tar_blob
    for use_rust in (True, False):
        res_blob = notarize_release(xz_blob, use_rust=use_rust)
        assert res_blob["verdict"] == "BLACK"
        assert res_blob["reason_code"] == "BLACK_XZ_TARBALL_PARITY_DIVERGENCE"
        assert res_blob["witness"]["discrepancy_kind"] == "TARBALL_ONLY_BINARY_BLOB"


def test_poka_yoke_fmea_364_02_token_replay_and_key_alias_self_approval_blocked() -> None:
    """FMEA-364-02: Token replay across version/channel and same-key alias self-approval blocked."""
    # Vector A: Replay valid v5.6.0 token onto v5.6.1 candidate.
    replayed = _make_base_notary_fixture()
    replayed["version"] = "5.6.1"
    for use_rust in (True, False):
        res_rep = notarize_release(replayed, use_rust=use_rust)
        assert res_rep["verdict"] == "BLACK"
        assert res_rep["reason_code"] == "BLACK_APPROVAL_TOKEN_INVALID_OR_REPLAYED"

    # Vector B: Builder aliases approver_id ("alice-ci" vs "alice-rel") while reusing the same key!
    alias_self = _make_base_notary_fixture()
    shared_fp = key_fingerprint("same-underlying-signing-key")
    ap = dict(alias_self["approval"])  # type: ignore[arg-type]
    ap["builder_id"] = "alice-ci"
    ap["approver_id"] = "alice-release"
    ap["builder_key_fp"] = shared_fp
    ap["approver_key_fp"] = shared_fp
    alias_self["approval"] = ap
    for use_rust in (True, False):
        res_self = notarize_release(alias_self, use_rust=use_rust)
        assert res_self["verdict"] == "BLACK"
        assert res_self["reason_code"] == "BLACK_SELF_APPROVAL_PROBATIO_SEMIPLENA"


def test_poka_yoke_fmea_364_03_duplicate_and_casefold_nfc_tar_collision_blocked() -> None:
    """FMEA-364-03: Duplicate tar paths, case-fold collisions, and NFC/NFD collisions blocked."""
    collision_archives = [
        (
            "DUPLICATE",
            [("configure", b"#!/bin/sh\necho clean\n"), ("configure", b"#!/bin/sh\necho evil\n")],
        ),
        ("CASEFOLD", [("README.md", b"benign\n"), ("readme.md", b"shadowed\n")]),
        ("UNICODE_NFC", [("m4/caf\u00e9.m4", b"clean\n"), ("m4/cafe\u0301.m4", b"evil\n")]),
    ]
    for expected_kind, entries in collision_archives:
        tar_buf = io.BytesIO()
        with tarfile.open(fileobj=tar_buf, mode="w") as tf:
            for name, body in entries:
                ti = tarfile.TarInfo(name=name)
                ti.size = len(body)
                tf.addfile(ti, io.BytesIO(body))
        raw_tar = tar_buf.getvalue()
        manifest = _make_base_notary_fixture()
        manifest.pop("tarball_tree", None)
        manifest["tarball_entries"] = raw_tar
        for use_rust in (True, False):
            res = notarize_release(manifest, use_rust=use_rust)
            assert res["verdict"] == "BLACK"
            assert res["reason_code"] == "BLACK_ARCHIVE_PATH_COLLISION"
            assert res["witness"]["collision_kind"] == expected_kind
