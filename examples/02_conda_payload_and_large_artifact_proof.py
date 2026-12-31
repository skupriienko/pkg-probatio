"""Example 02: Native .conda v2 payload proof, large-artifact streaming, and cp314t layout checks.

Demonstrates:
1. Constructing a realistic `.conda` v2 archive with zero external dependencies:
   - `metadata.json` with mode `0o600` (conda-build convention)
   - `info-*.tar.zst` with `info/index.json`, `info/paths.json`, and `info/has_prefix`
   - `pkg-*.tar.zst` with `0o664`/`0o775` modes, ELF64 `DT_SONAME`, intra-archive SONAME
     symlink, registered prefix placeholder, and an > 8 MiB payload exceeding the 4 MiB wire cap
   - Valid RFC 8878 Zstandard frames across Python 3.10-3.14 (stdlib `compression.zstd` on
     3.14+ with RFC 8878 Raw/RLE block encoding fallback on 3.10-3.13)
2. Proving the `.conda` archive under `"conda"` profile identically across Rust and `--no-rust`
   via the ephemeral `0600` binary arena transport, plus verifying strict profile mode rejection.
3. Emitting a transformation receipt with `canonicalize_archive_with_receipt` and verifying
   that the conda normal-form quotient matches the strict canonical digest.
4. Verifying `cp314t` freethreading variant layout detection (`WHITE` vs `BLACK` mismatch).
"""

from __future__ import annotations

import hashlib
import importlib
import io
import json
import struct
import tarfile
import tempfile
import zipfile
from pathlib import Path
from typing import Any

from pkg_probatio import (
    RECEIPT_SCHEMA_VERSION,
    canonicalize_archive_with_receipt,
    decompress_zstd,
    decompress_zstd_pure,
    prove_payload,
    sha256_bytes,
    verify_conda_artifact_variant,
)

SOURCE_DATE_EPOCH = 1_735_689_600
PREFIX_PLACEHOLDER = "/opt/conda_build_placeholder_0000000000000000"
ZSTD_MAGIC = b"\x28\xb5\x2f\xfd"
MAX_ZSTD_BLOCK_SIZE = 131_072


def encode_rfc8878_zstd_frame(data: bytes) -> bytes:
    """Encode data as a valid RFC 8878 Zstandard frame using Raw/RLE blocks (Python 3.10+)."""
    # Frame_Header_Descriptor: FCS_Flag=2 (4-byte little-endian FCS), Single_Segment=1, no checksum.
    out = bytearray(ZSTD_MAGIC)
    out.append(0xA0)
    out.extend(struct.pack("<I", len(data)))

    if not data:
        # Single empty last Raw block: (size=0 << 3) | (type=0 << 1) | last=1.
        out.extend(bytes((1, 0, 0)))
        return bytes(out)

    total = len(data)
    pos = 0
    while pos < total:
        end = min(pos + MAX_ZSTD_BLOCK_SIZE, total)
        chunk = data[pos:end]
        is_last = 1 if end == total else 0
        # Use RLE only on small frames (< 64 KiB) to avoid tripping the 32:1 bomb fuse on zeros.
        is_rle = total < 65_536 and len(chunk) >= 8 and chunk == chunk[:1] * len(chunk)
        block_type = 1 if is_rle else 0
        bh = (len(chunk) << 3) | (block_type << 1) | is_last
        out.extend(bytes((bh & 0xFF, (bh >> 8) & 0xFF, (bh >> 16) & 0xFF)))
        if is_rle:
            out.append(chunk[0])
        else:
            out.extend(chunk)
        pos = end
    return bytes(out)


def compress_zstd_portable(data: bytes) -> bytes:
    """Compress with stdlib compression.zstd on Python 3.14+, else RFC 8878 Raw/RLE frame."""
    try:
        zstd_mod = importlib.import_module("compression.zstd")
    except ImportError:
        return encode_rfc8878_zstd_frame(data)
    compressed: bytes = zstd_mod.compress(data)
    return compressed


def build_minimal_elf64(
    *,
    soname: str | None = None,
    needed: tuple[str, ...] = (),
    runpath: str | None = None,
) -> bytes:
    """Construct a bounds-valid 64-bit little-endian ELF shared object with PT_DYNAMIC."""
    strtab = bytearray(b"\x00")

    def _add_str(text: str) -> int:
        off = len(strtab)
        strtab.extend(text.encode("utf-8") + b"\x00")
        return off

    soname_off = _add_str(soname) if soname else None
    needed_offs = [_add_str(lib) for lib in needed]
    runpath_off = _add_str(runpath) if runpath else None

    dyn_entries: list[tuple[int, int]] = []
    if soname_off is not None:
        dyn_entries.append((14, soname_off))  # DT_SONAME
    for off in needed_offs:
        dyn_entries.append((1, off))  # DT_NEEDED
    if runpath_off is not None:
        dyn_entries.append((29, runpath_off))  # DT_RUNPATH
    # Placeholder indices for DT_STRTAB (5) and DT_STRSZ (10), finalized once sizes are known.
    dyn_count = len(dyn_entries) + 3  # + DT_STRTAB, DT_STRSZ, DT_NULL
    ehdr_size = 64
    phdr_size = 56
    phnum = 2
    dyn_off = ehdr_size + phnum * phdr_size
    dyn_size = dyn_count * 16
    strtab_off = dyn_off + dyn_size
    total_size = strtab_off + len(strtab)

    ehdr = struct.pack(
        "<16sHHIQQQIHHHHHH",
        b"\x7fELF\x02\x01\x01" + b"\x00" * 9,
        3,  # ET_DYN
        62,  # EM_X86_64
        1,  # EV_CURRENT
        0,  # e_entry
        ehdr_size,  # e_phoff
        0,  # e_shoff
        0,  # e_flags
        ehdr_size,
        phdr_size,
        phnum,
        0,
        0,
        0,
    )
    ph_load = struct.pack(
        "<IIQQQQQQ",
        1,  # PT_LOAD
        5,  # PF_R | PF_X
        0,
        0,
        0,
        total_size,
        total_size,
        0x1000,
    )
    ph_dyn = struct.pack(
        "<IIQQQQQQ",
        2,  # PT_DYNAMIC
        6,  # PF_R | PF_W
        dyn_off,
        dyn_off,
        dyn_off,
        dyn_size,
        dyn_size,
        8,
    )

    dyn_entries.append((5, strtab_off))  # DT_STRTAB
    dyn_entries.append((10, len(strtab)))  # DT_STRSZ
    dyn_entries.append((0, 0))  # DT_NULL
    dyn_blob = b"".join(struct.pack("<QQ", tag, val) for tag, val in dyn_entries)
    return ehdr + ph_load + ph_dyn + dyn_blob + bytes(strtab)


def _tar_bytes(entries: list[dict[str, Any]]) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        for entry in entries:
            ti = tarfile.TarInfo(name=str(entry["path"]))
            ti.uid = int(entry.get("uid", 1000))
            ti.gid = int(entry.get("gid", 1000))
            ti.mode = int(entry.get("mode", 0o664))
            ti.mtime = int(entry.get("mtime", SOURCE_DATE_EPOCH))
            kind = str(entry.get("kind", "file"))
            if kind == "symlink":
                ti.type = tarfile.SYMTYPE
                ti.linkname = str(entry["link_target"])
                tf.addfile(ti)
            else:
                data = bytes(entry["data"])
                ti.size = len(data)
                tf.addfile(ti, io.BytesIO(data))
    return buf.getvalue()


def build_realistic_conda_v2(dest_path: Path) -> dict[str, Any]:
    """Build an > 8 MiB `.conda` v2 archive with ELF64 DT_SONAME, symlink, and prefix slot."""
    lib_elf = build_minimal_elf64(
        soname="libfastcore.so.2",
        needed=("libc.so.6", "libz.so.1"),
    )
    ext_elf = build_minimal_elf64(
        needed=("libfastcore.so.2", "libc.so.6"),
        runpath="$ORIGIN/../../..",
    )
    init_py = b'"""fastcore freethreading module."""\n__version__ = "2.4.0"\n'
    cli_script = f"#!{PREFIX_PLACEHOLDER}/bin/python\nprint('fastcore-cli')\n".encode()
    # Deterministic incompressible > 8 MiB payload (exceeds legacy 4 MiB stdin wire cap).
    weights_blob = b"FASTCORE_DATA_V1" + hashlib.shake_128(b"fastcore-ex02-20260401").digest(
        8_500_000
    )

    # Deliberately unsorted member order and conda-build 0o664/0o775/0o777 modes.
    pkg_entries: list[dict[str, Any]] = [
        {
            "path": "lib/python3.14t/site-packages/fastcore/weights.bin",
            "kind": "file",
            "mode": 0o664,
            "data": weights_blob,
        },
        {
            "path": "lib/python3.14t/site-packages/fastcore/__init__.py",
            "kind": "file",
            "mode": 0o664,
            "data": init_py,
        },
        {
            "path": (
                "lib/python3.14t/site-packages/fastcore/"
                "_native.cpython-314t-x86_64-linux-gnu.so"
            ),
            "kind": "file",
            "mode": 0o775,
            "data": ext_elf,
        },
        {
            "path": "lib/libfastcore.so.2",
            "kind": "symlink",
            "mode": 0o777,
            "link_target": "libfastcore.so.2.4.0",
        },
        {
            "path": "lib/libfastcore.so.2.4.0",
            "kind": "file",
            "mode": 0o775,
            "data": lib_elf,
        },
        {
            "path": "bin/fastcore-cli",
            "kind": "file",
            "mode": 0o775,
            "data": cli_script,
        },
    ]

    index_doc = {
        "name": "fastcore",
        "version": "2.4.0",
        "build": "py314t_0",
        "build_number": 0,
        "subdir": "linux-64",
        "depends": [
            "libzlib >=1.2.13,<2.0a0",
            "python >=3.14,<3.15.0a0 *_cp314t",
            "python_abi 3.14.* *_cp314t",
        ],
        "timestamp": SOURCE_DATE_EPOCH * 1000,
    }
    paths_entries: list[dict[str, Any]] = []
    for entry in pkg_entries:
        if entry["kind"] == "symlink":
            paths_entries.append(
                {
                    "_path": entry["path"],
                    "path_type": "softlink",
                    "size_in_bytes": 0,
                }
            )
        else:
            rec: dict[str, Any] = {
                "_path": entry["path"],
                "path_type": "hardlink",
                "sha256": sha256_bytes(entry["data"]),
                "size_in_bytes": len(entry["data"]),
            }
            if entry["path"] == "bin/fastcore-cli":
                rec["file_mode"] = "text"
                rec["prefix_placeholder"] = PREFIX_PLACEHOLDER
            paths_entries.append(rec)

    paths_doc = {"paths": paths_entries, "paths_version": 1}
    has_prefix_text = f"{PREFIX_PLACEHOLDER} text bin/fastcore-cli\n"

    info_tar = _tar_bytes(
        [
            {
                "path": "info/index.json",
                "mode": 0o664,
                "data": json.dumps(index_doc, sort_keys=True).encode("utf-8"),
            },
            {
                "path": "info/paths.json",
                "mode": 0o664,
                "data": json.dumps(paths_doc, sort_keys=True).encode("utf-8"),
            },
            {
                "path": "info/has_prefix",
                "mode": 0o664,
                "data": has_prefix_text.encode("utf-8"),
            },
        ]
    )
    pkg_tar = _tar_bytes(pkg_entries)

    info_zst = compress_zstd_portable(info_tar)
    pkg_zst = compress_zstd_portable(pkg_tar)

    # Sanity-check our pure-Python RFC 8878 decompressor on the generated frame.
    assert decompress_zstd(info_zst) == info_tar
    assert decompress_zstd_pure(info_zst) == info_tar

    meta_json = json.dumps({"conda_pkg_format_version": 2}).encode("utf-8")
    with zipfile.ZipFile(dest_path, "w", compression=zipfile.ZIP_STORED) as zf:
        meta_zi = zipfile.ZipInfo("metadata.json", date_time=(2026, 1, 1, 0, 0, 0))
        meta_zi.external_attr = (0o100600 & 0xFFFF) << 16
        zf.writestr(meta_zi, meta_json)

        info_zi = zipfile.ZipInfo("info-fastcore-2.4.0-py314t_0.tar.zst", (2026, 1, 1, 0, 0, 0))
        info_zi.external_attr = (0o100644 & 0xFFFF) << 16
        zf.writestr(info_zi, info_zst)

        pkg_zi = zipfile.ZipInfo("pkg-fastcore-2.4.0-py314t_0.tar.zst", (2026, 1, 1, 0, 0, 0))
        pkg_zi.external_attr = (0o100644 & 0xFFFF) << 16
        zf.writestr(pkg_zi, pkg_zst)

    return {
        "index": index_doc,
        "pkg_members": [{"path": e["path"], "kind": e["kind"]} for e in pkg_entries],
        "archive_bytes": dest_path.stat().st_size,
    }


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="probatio-ex02-") as tmp:
        conda_path = Path(tmp) / "fastcore-2.4.0-py314t_0.conda"
        info = build_realistic_conda_v2(conda_path)
        size_mib = info["archive_bytes"] / (1024 * 1024)
        assert info["archive_bytes"] > 8 * 1024 * 1024
        print(f"[1] Built realistic .conda v2 archive ({size_mib:.2f} MiB > 4 MiB legacy wire cap)")

        # 2. Prove under "conda" profile identically across Rust and --no-rust (ephemeral arena).
        res_rust = prove_payload(
            conda_path,
            forbidden_prefixes=[PREFIX_PLACEHOLDER],
            source_date_epoch=SOURCE_DATE_EPOCH,
            profile="conda",
            verify_variant=True,
            use_rust=True,
        )
        res_py = prove_payload(
            conda_path,
            forbidden_prefixes=[PREFIX_PLACEHOLDER],
            source_date_epoch=SOURCE_DATE_EPOCH,
            profile="conda",
            verify_variant=True,
            use_rust=False,
        )
        assert res_rust == res_py, f"Rust vs Python mismatch: {res_rust} != {res_py}"
        assert res_rust["verdict"] == "WHITE"
        assert res_rust["reason_code"] == "WHITE_PAYLOAD_CLOSURE_PROVEN"
        assert res_rust["profile"] == "conda"
        assert res_rust["schema_version"] == RECEIPT_SCHEMA_VERSION
        assert res_rust["witness"]["member_count"] == 6
        print(
            f"[2] Proved .conda under 'conda' profile (Rust == --no-rust): "
            f"verdict={res_rust['verdict']}, members={res_rust['witness']['member_count']}"
        )
        print(
            f"    artifact_sha256={res_rust['artifact_sha256'][:16]}... "
            f"normal_form={res_rust['normal_form_sha256'][:16]}... "
            f"receipt={res_rust['receipt_sha256'][:16]}..."
        )

        # Strict profile rejects raw conda-build 0o664/0o775 modes and unsorted entries.
        strict_raw = prove_payload(
            conda_path,
            forbidden_prefixes=[PREFIX_PLACEHOLDER],
            source_date_epoch=SOURCE_DATE_EPOCH,
            profile="strict",
            use_rust=True,
        )
        assert strict_raw["verdict"] == "BLACK"
        assert strict_raw["reason_code"] == "BLACK_NON_CANONICAL_NORMAL_FORM"
        print(
            f"[3] Strict profile rejected raw conda modes/order as expected: "
            f"{strict_raw['reason_code']} (field={strict_raw['witness']['field']})"
        )

        # 3. Canonicalize with transformation receipt and confirm normal_form_sha256 quotient match.
        canonical_tar, canon_receipt = canonicalize_archive_with_receipt(
            conda_path,
            source_date_epoch=SOURCE_DATE_EPOCH,
        )
        assert canon_receipt["schema_version"] == RECEIPT_SCHEMA_VERSION
        assert canon_receipt["original_artifact_sha256"] == res_rust["artifact_sha256"]
        assert canon_receipt["normal_form_sha256"] == res_rust["normal_form_sha256"]
        assert len(canon_receipt["rewritten_modes"]) >= 1

        strict_canon = prove_payload(
            canonical_tar,
            declared_run_exports=["libz.so.1"],
            source_date_epoch=SOURCE_DATE_EPOCH,
            profile="strict",
            use_rust=True,
        )
        assert strict_canon["verdict"] == "WHITE"
        assert strict_canon["normal_form_sha256"] == res_rust["normal_form_sha256"]
        print(
            f"[4] canonicalize_archive_with_receipt rewrote {len(canon_receipt['rewritten_modes'])}"
            f" modes; strict quotient matches conda normal_form_sha256="
            f"{strict_canon['normal_form_sha256'][:16]}..."
        )

        # 4. Verify cp314t freethreading variant layout detection (valid vs mismatched vs empty).
        valid_var = verify_conda_artifact_variant(info["index"], info["pkg_members"])
        assert valid_var["verdict"] == "WHITE"
        assert valid_var["detected_python"] == "3.14"
        assert valid_var["is_freethreaded"] is True

        misplaced_members = [
            {
                "path": (
                    "lib/python3.14/site-packages/fastcore/"
                    "_native.cpython-314-x86_64-linux-gnu.so"
                ),
                "kind": "file",
            }
        ]
        bad_var = verify_conda_artifact_variant(info["index"], misplaced_members)
        assert bad_var["verdict"] == "BLACK"
        assert bad_var["reason_code"] == "BLACK_CONDA_VARIANT_LAYOUT_MISMATCH"
        checks = {v["check"] for v in bad_var["violations"]}
        assert "freethreaded_site_packages_mismatch" in checks
        assert "freethreaded_abi_tag_mismatch" in checks

        empty_var = verify_conda_artifact_variant(info["index"], [])
        assert empty_var["verdict"] == "BLACK"
        assert empty_var["violations"][0]["check"] == "non_empty_package"
        print(
            f"[5] cp314t variant check: valid={valid_var['reason_code']}, "
            f"misplaced={sorted(checks)}, empty={empty_var['violations'][0]['check']}"
        )

    print("[OK] Example 02 passed with 100% Rust <-> --no-rust parity.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
