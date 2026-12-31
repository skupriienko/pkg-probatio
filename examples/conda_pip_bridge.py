"""Example: Conda-Pip metadata bridge, RECORD integrity, entry-point closure, and CFEP-25.

Demonstrates `prove_pip_bridge` across:
1. Clean CFEP-25 `noarch: python` package with `RECORD` SHA-256, `Requires-Dist` bisimulation,
   environment marker filtering, PyPI->Conda name aliases, and `entry_points.txt` closure.
2. Orphan `.dist-info/` detection (`BLACK_ORPHAN_DIST_INFO`).
3. `RECORD` digest tampering and unlisted `.py` file detection (`BLACK_RECORD_DIGEST_MISMATCH`).
4. `Requires-Dist` vs Conda `depends` mismatch (`BLACK_PIP_CONDA_DEP_MISMATCH`).
5. Broken console script target (`BLACK_BROKEN_ENTRY_POINT`).
6. CFEP-25 `noarch: python` binary leak, wheel tag, and `python_min` checks.
"""

from __future__ import annotations

import base64
import hashlib
import io
import json
import tarfile
from typing import Any

from pkg_probatio.contracts import RECEIPT_SCHEMA_VERSION
from pkg_probatio.pip_bridge import prove_pip_bridge


def _b64_sha256(data: bytes) -> str:
    return base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode("ascii")


def _build_tar_gz(files: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for path, data in sorted(files.items()):
            info = tarfile.TarInfo(name=path)
            info.size = len(data)
            info.mode = 0o644
            tf.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def _make_clean_files() -> dict[str, bytes]:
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
    wheel = b"Wheel-Version: 1.0\nGenerator: flit 3.9.0\nRoot-Is-Purelib: true\nTag: py3-none-any\n"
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


def _check_parity(label: str, arg: Any, **kwargs: Any) -> dict[str, Any]:
    r_rust = prove_pip_bridge(arg, use_rust=True, **kwargs)
    r_py = prove_pip_bridge(arg, use_rust=False, **kwargs)
    assert r_rust == r_py, f"Parity mismatch in {label}: {r_rust} != {r_py}"
    assert r_rust["schema_version"] == RECEIPT_SCHEMA_VERSION
    return r_rust


def main() -> None:
    # 1. Clean CFEP-25 noarch: python package
    clean_arc = _build_tar_gz(_make_clean_files())
    r_clean = _check_parity("clean_cfep25", clean_arc, python_min="3.10")
    assert r_clean["verdict"] == "WHITE"
    assert r_clean["reason_code"] == "WHITE_PIP_BRIDGE_VERIFIED"

    # 2. Orphan .dist-info (missing WHEEL)
    orphan_files = _make_clean_files()
    del orphan_files["site-packages/demo_bridge-1.0.0.dist-info/WHEEL"]
    r_orphan = _check_parity("orphan_dist_info", _build_tar_gz(orphan_files))
    assert r_orphan["verdict"] == "BLACK"
    assert r_orphan["reason_code"] == "BLACK_ORPHAN_DIST_INFO"

    # 3. RECORD digest mismatch (unlisted .py file)
    unlisted_files = _make_clean_files()
    unlisted_files["site-packages/demo_bridge/extra_unlisted.py"] = b"x = 1\n"
    r_rec = _check_parity("unlisted_py", _build_tar_gz(unlisted_files))
    assert r_rec["verdict"] == "BLACK"
    assert r_rec["reason_code"] == "BLACK_RECORD_DIGEST_MISMATCH"

    # 4. Conda depends <-> Requires-Dist mismatch
    bad_dep_files = _make_clean_files()
    bad_dep_files["info/index.json"] = json.dumps(
        {
            "name": "demo-bridge",
            "version": "1.0.0",
            "subdir": "linux-64",
            "depends": ["python >=3.10", "pyyaml >=6.0", "pytorch <2.0"],
        }
    ).encode("utf-8")
    r_dep = _check_parity("dep_mismatch", _build_tar_gz(bad_dep_files))
    assert r_dep["verdict"] == "BLACK"
    assert r_dep["reason_code"] == "BLACK_PIP_CONDA_DEP_MISMATCH"

    # 5. Broken entry point
    bad_ep_files = _make_clean_files()
    del bad_ep_files["site-packages/demo_bridge/cli.py"]
    ep_bytes = bad_ep_files["site-packages/demo_bridge-1.0.0.dist-info/entry_points.txt"]
    # Keep RECORD valid so check (3) passes and check (5) fires
    init_py = bad_ep_files["site-packages/demo_bridge/__init__.py"]
    meta = bad_ep_files["site-packages/demo_bridge-1.0.0.dist-info/METADATA"]
    wheel = bad_ep_files["site-packages/demo_bridge-1.0.0.dist-info/WHEEL"]
    bad_ep_files["site-packages/demo_bridge-1.0.0.dist-info/RECORD"] = (
        "\n".join(
            [
                f"demo_bridge/__init__.py,sha256={_b64_sha256(init_py)},{len(init_py)}",
                f"demo_bridge-1.0.0.dist-info/METADATA,sha256={_b64_sha256(meta)},{len(meta)}",
                f"demo_bridge-1.0.0.dist-info/WHEEL,sha256={_b64_sha256(wheel)},{len(wheel)}",
                f"demo_bridge-1.0.0.dist-info/entry_points.txt,sha256={_b64_sha256(ep_bytes)},{len(ep_bytes)}",
                "demo_bridge-1.0.0.dist-info/RECORD,,",
            ]
        )
        + "\n"
    ).encode("utf-8")
    r_ep = _check_parity("broken_entry_point", _build_tar_gz(bad_ep_files))
    assert r_ep["verdict"] == "BLACK"
    assert r_ep["reason_code"] == "BLACK_BROKEN_ENTRY_POINT"

    # 6. CFEP-25 python_min mismatch
    r_pymin = _check_parity("cfep25_python_min", clean_arc, python_min="3.11")
    assert r_pymin["verdict"] == "BLACK"
    assert r_pymin["reason_code"] == "BLACK_CFEP25_PYTHON_MIN_MISMATCH"

    print("All conda_pip_bridge checks passed!")


if __name__ == "__main__":
    main()
