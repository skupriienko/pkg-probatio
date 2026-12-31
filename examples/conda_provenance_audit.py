"""Example: Conda provenance audit (archive safety, zero-fuzz patches, license & static closure).

Demonstrates `prove_provenance` across all eight deterministic decision gates:
1. Archive safety dominance
   (`BLACK_UNSAFE_MEMBER_PATH`, `BLACK_ESCAPING_LINK`, `BLACK_DECOMPRESSION_BOMB`)
2. Patch path traversal (`BLACK_PATCH_PATH_TRAVERSAL`, including symlink mode `120000`)
3. Unreferenced disk patches (`BLACK_UNREFERENCED_PATCH`)
4. Exact zero-fuzz unified-diff hunk anchoring (`BLACK_PATCH_FUZZ_OR_DRIFT`)
5. Primary license completeness including Apache-2.0 (`BLACK_LICENSE_INCOMPLETE`)
6. Static-bundle third-party attribution (`BLACK_UNATTRIBUTED_STATIC_BUNDLE`)
7. License reciprocity conflict (`BLACK_LICENSE_RECIPROCITY_CONFLICT`)
8. Verified `WHITE_PROVENANCE_VERIFIED` conda `.tar.zst` / `.conda` artifact
"""

from __future__ import annotations

import io
import json
import tarfile
import tempfile
from pathlib import Path
from typing import Any

from pkg_probatio.contracts import RECEIPT_SCHEMA_VERSION
from pkg_probatio.provenance_audit import prove_provenance


def _build_tar_bytes(entries: list[dict[str, Any]]) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        for ent in entries:
            ti = tarfile.TarInfo(name=ent["path"])
            kind = ent.get("kind", "file")
            if kind == "symlink":
                ti.type = tarfile.SYMTYPE
                ti.linkname = ent["link_target"]
                ti.size = 0
                tf.addfile(ti)
            else:
                data = ent["data"]
                ti.type = tarfile.REGTYPE
                ti.size = len(data)
                tf.addfile(ti, io.BytesIO(data))
    return buf.getvalue()


def _assert_receipt_ok(res: dict[str, Any], expected_verdict: str, expected_reason: str) -> None:
    assert res["ok"] is True
    assert res["schema_version"] == RECEIPT_SCHEMA_VERSION
    assert res["verdict"] == expected_verdict, f"Expected {expected_verdict}, got {res}"
    assert res["reason_code"] == expected_reason, f"Expected {expected_reason}, got {res}"
    assert len(res["input_sha256"]) == 64
    assert len(res["receipt_sha256"]) == 64


def main() -> None:
    with tempfile.TemporaryDirectory(prefix="prov_audit_") as tmp:
        root = Path(tmp)

        # 1. Archive safety dominance: escaping symlink
        esc_tar = root / "escape.tar"
        esc_tar.write_bytes(
            _build_tar_bytes(
                [
                    {
                        "path": "lib/bad_link",
                        "kind": "symlink",
                        "link_target": "../../etc/passwd",
                    }
                ]
            )
        )
        res_esc = prove_provenance(esc_tar, declared_license="MIT", use_rust=False)
        _assert_receipt_ok(res_esc, "BLACK", "BLACK_ESCAPING_LINK")

        # 2. Patch path traversal (symlink mode 120000)
        good_tar = root / "good.tar"
        mit_text = (
            b"MIT License\n\n"
            b"Permission is hereby granted, free of charge, to any person obtaining a copy "
            b"of this software and associated documentation files.\n"
        )
        good_tar.write_bytes(
            _build_tar_bytes(
                [
                    {
                        "path": "info/index.json",
                        "data": json.dumps({"license": "MIT"}).encode("utf-8"),
                    },
                    {"path": "info/licenses/LICENSE", "data": mit_text},
                    {"path": "lib/pkg.py", "data": b"VALUE = 1\n"},
                ]
            )
        )
        res_trav = prove_provenance(
            good_tar,
            patches={
                "evil.patch": (
                    "diff --git a/link b/link\n"
                    "new file mode 120000\n"
                    "--- /dev/null\n"
                    "+++ b/link\n"
                    "@@ -0,0 +1 @@\n"
                    "+/etc/shadow\n"
                )
            },
            use_rust=False,
        )
        _assert_receipt_ok(res_trav, "BLACK", "BLACK_PATCH_PATH_TRAVERSAL")

        # 3. Unreferenced disk patch
        res_unref = prove_provenance(
            good_tar,
            patches={"0001-fix.patch": "--- a/src/a.c\n+++ b/src/a.c\n"},
            disk_patch_names=["0001-fix.patch", "0002-unused.patch"],
            use_rust=False,
        )
        _assert_receipt_ok(res_unref, "BLACK", "BLACK_UNREFERENCED_PATCH")

        # 4. Zero-fuzz hunk anchoring failure
        res_fuzz = prove_provenance(
            good_tar,
            patches={
                "0001-fix.patch": (
                    "--- a/src/a.c\n"
                    "+++ b/src/a.c\n"
                    "@@ -1,3 +1,3 @@\n"
                    " int x = 1;\n"
                    "-int y = 999;\n"
                    "+int y = 3;\n"
                    " int z = 4;\n"
                )
            },
            source_files={"src/a.c": "int x = 1;\nint y = 2;\nint z = 4;\n"},
            use_rust=False,
        )
        _assert_receipt_ok(res_fuzz, "BLACK", "BLACK_PATCH_FUZZ_OR_DRIFT")

        # 5. Incomplete Apache-2.0 license
        bad_apache_tar = root / "bad_apache.tar"
        bad_apache_tar.write_bytes(
            _build_tar_bytes(
                [
                    {
                        "path": "info/about.json",
                        "data": json.dumps({"license": "Apache-2.0"}).encode("utf-8"),
                    },
                    {
                        "path": "info/licenses/LICENSE",
                        "data": (
                            b"Apache-2.0 short stub license file that exceeds "
                            b"64 non-whitespace bytes easily.\n"
                        ),
                    },
                ]
            )
        )
        res_apache = prove_provenance(bad_apache_tar, use_rust=False)
        _assert_receipt_ok(res_apache, "BLACK", "BLACK_LICENSE_INCOMPLETE")

        # 6. Static-bundle third-party attribution missing
        static_tar = root / "static_unattributed.tar"
        static_tar.write_bytes(
            _build_tar_bytes(
                [
                    {"path": "info/licenses/LICENSE", "data": mit_text},
                    {"path": "bin/tool", "data": b"\x7fELF\xff Go buildinf:main\x00"},
                ]
            )
        )
        res_static = prove_provenance(static_tar, declared_license="MIT", use_rust=False)
        _assert_receipt_ok(res_static, "BLACK", "BLACK_UNATTRIBUTED_STATIC_BUNDLE")

        # 7. License reciprocity conflict (MIT declared, GPL-3 bundled without exception)
        conflict_tar = root / "conflict.tar"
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
        res_conflict = prove_provenance(conflict_tar, declared_license="MIT", use_rust=False)
        _assert_receipt_ok(res_conflict, "BLACK", "BLACK_LICENSE_RECIPROCITY_CONFLICT")

        # 8. Clean WHITE verified provenance
        clean_tar = root / "clean.tar"
        clean_tar.write_bytes(
            _build_tar_bytes(
                [
                    {
                        "path": "info/index.json",
                        "data": json.dumps({"license": "MIT"}).encode("utf-8"),
                    },
                    {"path": "info/licenses/LICENSE", "data": mit_text},
                    {
                        "path": "info/licenses/THIRDPARTY.yml",
                        "data": b"crates:\n  - serde: MIT OR Apache-2.0\n",
                    },
                    {"path": "bin/tool", "data": b"\x7fELF\xff Go buildinf:main\x00"},
                ]
            )
        )
        res_white = prove_provenance(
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
            use_rust=False,
        )
        _assert_receipt_ok(res_white, "WHITE", "WHITE_PROVENANCE_VERIFIED")
        print("All 8 provenance audit gates verified (WHITE + 7 BLACK modes).")


if __name__ == "__main__":
    main()
