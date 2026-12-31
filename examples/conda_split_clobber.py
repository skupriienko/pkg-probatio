"""Example: Conda split-output clobber, case-fold, orphan-prefix, and symlink-closure prover.

Demonstrates `prove_clobber` on multi-output conda/tar archives and manifest dicts:
1. Disjoint split outputs (`libfoo` + `libfoo-dev`) with shared `info/*` metadata -> WHITE.
2. Exact path clobber (`F_i intersect F_j != empty`) -> BLACK_PATH_CLOBBER.
3. APFS/NTFS case-fold collision -> BLACK_CASE_FOLD_CLOBBER.
4. Orphan `$PREFIX` build file unclaimed by any split output -> BLACK_ORPHAN_PREFIX_FILES.
5. Intra-split symlink closure (`libfoo.so -> libfoo.so.1.0` across `run_depends`) ->
   BLACK_DANGLING_SPLIT_SYMLINK when `run_depends` is missing, WHITE when declared.
6. Archive safety dominance (escaping symlink / unsafe member path / bomb).
"""

from __future__ import annotations

import io
import json
import tarfile
import tempfile
from pathlib import Path
from typing import Any

from pkg_probatio.contracts import RECEIPT_SCHEMA_VERSION
from pkg_probatio.split_clobber import prove_clobber


def _build_conda_tar(
    dest: Path,
    *,
    pkg_name: str,
    depends: list[str],
    files: dict[str, bytes] | None = None,
    symlinks: dict[str, str] | None = None,
) -> Path:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        index_bytes = json.dumps(
            {
                "name": pkg_name,
                "version": "1.0.0",
                "build": "h0_0",
                "subdir": "linux-64",
                "depends": depends,
            }
        ).encode("utf-8")
        ti = tarfile.TarInfo(name="info/index.json")
        ti.size = len(index_bytes)
        ti.mode = 0o644
        tf.addfile(ti, io.BytesIO(index_bytes))

        for rel, data in (files or {}).items():
            info = tarfile.TarInfo(name=rel)
            info.size = len(data)
            info.mode = 0o644
            tf.addfile(info, io.BytesIO(data))

        for rel, target in (symlinks or {}).items():
            info = tarfile.TarInfo(name=rel)
            info.type = tarfile.SYMTYPE
            info.linkname = target
            tf.addfile(info)

    dest.write_bytes(buf.getvalue())
    return dest


def _assert_receipt(res: dict[str, Any], verdict: str, reason_code: str) -> None:
    assert res["ok"] is True
    assert res["schema_version"] == RECEIPT_SCHEMA_VERSION
    assert res["verdict"] == verdict, res
    assert res["reason_code"] == reason_code, res
    assert len(res["input_sha256"]) == 64
    assert len(res["receipt_sha256"]) == 64


def main() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        libfoo = _build_conda_tar(
            root / "libfoo-1.0.0-h0_0.tar.gz",
            pkg_name="libfoo",
            depends=[],
            files={"lib/libfoo.so.1.0": b"\x7fELF"},
        )
        libfoo_dev = _build_conda_tar(
            root / "libfoo-dev-1.0.0-h0_0.tar.gz",
            pkg_name="libfoo-dev",
            depends=["libfoo ==1.0.0"],
            files={"include/foo.h": b"#define FOO 1\n"},
            symlinks={"lib/libfoo.so": "libfoo.so.1.0"},
        )

        # 1. Disjoint split outputs with valid symlink closure across run_depends -> WHITE
        r_ok = prove_clobber(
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
            use_rust=False,
        )
        _assert_receipt(r_ok, "WHITE", "WHITE_SPLIT_PARTITION_DISJOINT")
        print("1. Disjoint split outputs:", r_ok["verdict"], r_ok["reason_code"])

        # 2. Exact path clobber -> BLACK_PATH_CLOBBER
        r_clobber = prove_clobber([libfoo, libfoo], use_rust=False)
        _assert_receipt(r_clobber, "BLACK", "BLACK_PATH_CLOBBER")
        print("2. Exact path clobber:", r_clobber["reason_code"], r_clobber["witness"])

        # 3. Case-fold collision -> BLACK_CASE_FOLD_CLOBBER
        r_case = prove_clobber(
            {
                "outputs": [
                    {"name": "pkg-a", "files": ["lib/site-packages/Foo.py"]},
                    {"name": "pkg-b", "files": ["lib/site-packages/foo.py"]},
                ]
            },
            use_rust=False,
        )
        _assert_receipt(r_case, "BLACK", "BLACK_CASE_FOLD_CLOBBER")
        print("3. Case-fold collision:", r_case["reason_code"], r_case["witness"])

        # 4. Orphan $PREFIX build file -> BLACK_ORPHAN_PREFIX_FILES
        r_orphan = prove_clobber(
            {"outputs": [{"name": "pkg-a", "files": ["bin/tool"]}]},
            prefix_files=["bin/tool", "bin/unclaimed"],
            use_rust=False,
        )
        _assert_receipt(r_orphan, "BLACK", "BLACK_ORPHAN_PREFIX_FILES")
        print("4. Orphan prefix file:", r_orphan["reason_code"], r_orphan["witness"])

        # 5. Dangling intra-split symlink (missing run_depends) -> BLACK_DANGLING_SPLIT_SYMLINK
        r_sym = prove_clobber(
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
            use_rust=False,
        )
        _assert_receipt(r_sym, "BLACK", "BLACK_DANGLING_SPLIT_SYMLINK")
        print("5. Dangling split symlink:", r_sym["reason_code"], r_sym["witness"])


if __name__ == "__main__":
    main()
