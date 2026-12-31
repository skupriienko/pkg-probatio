"""Example 03: Complete advisory Conda CI lifecycle pipeline across all 7 pkg-probatio tools.

Demonstrates:
1. `doctor_status`: Python runtime and Pure Safe Rust worker health check.
2. `prove_recipe`: Conda meta.yaml + CBC rendering with optional solver_facts integration.
3. `autopsy_build`:
   - Pip PEP 517 `BackendUnavailable` root-cause extraction (filtering summary aborts)
   - `LibMambaUnsatisfiableError` UTF-8 box-drawing conflict tree parsing
   - Structured JSON event stream + Dharmakirti Trairupya matrix root-cause proof
   - Explicit `UNPARSED_LOG` vs `WHITE_CLEAN_BUILD_LOG` (`build_succeeded=True`)
   - Windowed large log (> 4 MiB) via `window_build_log` and `autopsy_build`
4. `prove_payload` + `verify_conda_artifact_variant`: Native `.conda` v2 proof under `"conda"`.
5. `prove_revdep`: Sterile installed-prefix isolation + 5-plane SemVer bisimulation.
6. `notarize_release`: Anti-XZ VCS-vs-tarball Merkle parity + 8-stage Probatio Plena quorum.
7. `certify_lifecycle`: End-to-end 5-engine chain + monochrome ASCII and SVG dossiers.
"""

from __future__ import annotations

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
    autopsy_build,
    build_stage_chain,
    certify_lifecycle,
    doctor_status,
    key_fingerprint,
    notarize_release,
    prove_payload,
    prove_recipe,
    prove_revdep,
    render_ascii_dossier,
    render_svg_dossier,
    sha256_bytes,
    sha256_text,
    sign_approval_token,
    verify_conda_artifact_variant,
    window_build_log,
)

SOURCE_DATE_EPOCH = 1_735_689_600

CBC_YAML = """\
python:
  - "3.14.* *_cp314t"
numpy:
  - "2.3"
pin_run_as_build:
  python:
    min_pin: x.x
    max_pin: x.x
"""

RECIPE_YAML = """\
package:
  name: scihelper
  version: "1.2.0"
requirements:
  host:
    - python
    - numpy
  run:
    - python
    - {{ pin_compatible('numpy') }}
  run_constrained:
    - scipy >=1.14,<2.0
"""

PIP_BACKEND_UNAVAILABLE_LOG = """\
Processing /work/src/scihelper
  Installing build dependencies: started
  Installing build dependencies: finished with status 'done'
  Getting requirements to build wheel did not run successfully.
  exit code: 1
  Traceback (most recent call last):
    File "/env/lib/python3.14t/site-packages/pip/_vendor/pyproject_hooks/_in_process.py", line 12
      raise BackendUnavailable(traceback.format_exc())
  pip._vendor.pyproject_hooks._impl.BackendUnavailable: Cannot import 'mesonpy'
error: subprocess-exited-with-error
ERROR: Could not build wheels for scihelper, which is required to install pyproject.toml projects
"""

# Construct a LibMambaUnsatisfiableError box-drawing tree using pure-ASCII Unicode escapes.
LIBMAMBA_CONFLICT_LOG = (
    "LibMambaUnsatisfiableError: Encountered problems while solving:\n"
    "Could not solve for environment specs\n"
    "The following packages are incompatible\n"
    "\u251c\u2500 mkl_fft 1.3.14 is not installable because it requires\n"
    "\u2502  \u251c\u2500 numpy >=2.0,<2.3, which conflicts with any installable "
    "versions previously reported;\n"
    "\u2502  \u2570\u2500> nothing provides requested python_abi 3.14.* *_cp314t\n"
    "\u2570\u2500> package scihelper-1.2.0 requires mkl_fft >=1.3, "
    "but none of the providers can be installed\n"
)


def _encode_raw_zstd(data: bytes) -> bytes:
    """Emit a portable RFC 8878 Raw-block Zstd frame (Python 3.10-3.14, zero deps)."""
    out = bytearray(b"\x28\xb5\x2f\xfd\xa0")
    out.extend(struct.pack("<I", len(data)))
    if not data:
        out.extend(bytes((1, 0, 0)))
        return bytes(out)
    pos = 0
    total = len(data)
    while pos < total:
        end = min(pos + 131_072, total)
        chunk = data[pos:end]
        is_last = 1 if end == total else 0
        bh = (len(chunk) << 3) | is_last
        out.extend(bytes((bh & 0xFF, (bh >> 8) & 0xFF, (bh >> 16) & 0xFF)))
        out.extend(chunk)
        pos = end
    return bytes(out)


def _make_tar(files: list[tuple[str, bytes, int]]) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        for path, payload, mode in files:
            ti = tarfile.TarInfo(name=path)
            ti.mode = mode
            ti.uid = 0
            ti.gid = 0
            ti.mtime = SOURCE_DATE_EPOCH
            ti.size = len(payload)
            tf.addfile(ti, io.BytesIO(payload))
    return buf.getvalue()


def _build_conda_pkg(dest: Path) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    mod_bytes = b'"""scihelper package."""\ndef compute(x: int) -> int:\n    return x * 2\n'
    mod_path = "lib/python3.14t/site-packages/scihelper/__init__.py"
    index_doc = {
        "name": "scihelper",
        "version": "1.2.0",
        "build": "py314t_0",
        "subdir": "linux-64",
        "depends": ["python >=3.14,<3.15.0a0 *_cp314t", "numpy >=2.3,<3"],
    }
    paths_doc = {
        "paths": [
            {
                "_path": mod_path,
                "path_type": "hardlink",
                "sha256": sha256_bytes(mod_bytes),
                "size_in_bytes": len(mod_bytes),
            }
        ],
        "paths_version": 1,
    }
    info_tar = _make_tar(
        [
            ("info/index.json", json.dumps(index_doc, sort_keys=True).encode("utf-8"), 0o664),
            ("info/paths.json", json.dumps(paths_doc, sort_keys=True).encode("utf-8"), 0o664),
        ]
    )
    pkg_tar = _make_tar([(mod_path, mod_bytes, 0o664)])

    with zipfile.ZipFile(dest, "w", compression=zipfile.ZIP_STORED) as zf:
        zf.writestr("metadata.json", json.dumps({"conda_pkg_format_version": 2}))
        zf.writestr("info-scihelper-1.2.0-py314t_0.tar.zst", _encode_raw_zstd(info_tar))
        zf.writestr("pkg-scihelper-1.2.0-py314t_0.tar.zst", _encode_raw_zstd(pkg_tar))
    return index_doc, [{"path": mod_path, "kind": "file"}]


def _assert_parity(label: str, rust_res: dict[str, Any], py_res: dict[str, Any]) -> None:
    assert rust_res == py_res, f"Rust vs --no-rust mismatch in {label}: {rust_res} != {py_res}"
    assert rust_res["schema_version"] == RECEIPT_SCHEMA_VERSION


def _run_autopsy_demos(tmp_dir: Path) -> None:
    # 2a. Pip PEP 517 BackendUnavailable
    pip_rust = autopsy_build(PIP_BACKEND_UNAVAILABLE_LOG, use_rust=True)
    pip_py = autopsy_build(PIP_BACKEND_UNAVAILABLE_LOG, use_rust=False)
    _assert_parity("autopsy/pip", pip_rust, pip_py)
    assert pip_rust["verdict"] == "WHITE"
    assert pip_rust["log_status"] == "PARSED_ERRORS"
    assert len(pip_rust["root_errors"]) == 1
    assert pip_rust["root_errors"][0]["tool"] == "pip"
    assert pip_rust["root_errors"][0]["target"] == "mesonpy"

    # 2b. LibMambaUnsatisfiableError box-drawing tree
    mamba_rust = autopsy_build(LIBMAMBA_CONFLICT_LOG, use_rust=True)
    mamba_py = autopsy_build(LIBMAMBA_CONFLICT_LOG, use_rust=False)
    _assert_parity("autopsy/libmamba", mamba_rust, mamba_py)
    assert mamba_rust["verdict"] == "WHITE"
    assert len(mamba_rust["solver_conflicts"]) >= 3
    conflict_kinds = {c["kind"] for c in mamba_rust["solver_conflicts"]}
    assert {"nothing_provides", "incompatible_package", "version_conflict"} <= conflict_kinds

    # 2c. Structured JSON event stream + Trairupya matrix root-cause proof
    structured_events = [
        {
            "id": "E001",
            "line_no": 12,
            "tool": "compiler",
            "target": "kernel.o",
            "produced_artifact": "kernel.o",
            "message": "kernel.c:42: error: Py_GIL_DISABLED undeclared",
        },
        {
            "id": "E002",
            "line_no": 40,
            "tool": "ninja",
            "target": "libscihelper.so",
            "missing_artifacts": ["kernel.o"],
            "message": "ninja: error: 'kernel.o', needed by 'libscihelper.so'",
        },
        {
            "id": "E003",
            "line_no": 41,
            "tool": "ninja",
            "target": "build",
            "is_summary_abort": True,
            "message": "ninja: build stopped: subcommand failed.",
        },
    ]
    matrix_cells = [
        {
            "cell_id": "lin-ft",
            "coords": {"os": "linux", "py": "cp314t", "cc": "gcc"},
            "failed": True,
        },
        {
            "cell_id": "osx-ft",
            "coords": {"os": "osx", "py": "cp314t", "cc": "clang"},
            "failed": True,
        },
        {
            "cell_id": "lin-gil",
            "coords": {"os": "linux", "py": "cp314", "cc": "gcc"},
            "failed": False,
        },
        {
            "cell_id": "osx-gil",
            "coords": {"os": "osx", "py": "cp314", "cc": "clang"},
            "failed": False,
        },
    ]
    ev_rust = autopsy_build(
        "", events=structured_events, matrix_cells=matrix_cells, use_rust=True
    )
    ev_py = autopsy_build(
        "", events=structured_events, matrix_cells=matrix_cells, use_rust=False
    )
    _assert_parity("autopsy/events", ev_rust, ev_py)
    assert ev_rust["verdict"] == "WHITE"
    assert ev_rust["reason_code"] == "WHITE_TRAIRUPYA_TEKMERION_PROVEN"
    assert ev_rust["log_status"] == "STRUCTURED_EVENTS"
    assert ev_rust["tekmerion"] == {"py": "cp314t"}
    assert [r["id"] for r in ev_rust["root_errors"]] == ["E001"]

    # 2d. Explicit UNPARSED_LOG vs WHITE_CLEAN_BUILD_LOG
    unparsed = autopsy_build("info: custom runner exited without diagnostics\n", use_rust=True)
    assert unparsed["verdict"] == "BLACK"
    assert unparsed["reason_code"] == "UNPARSED_LOG"
    assert unparsed["log_status"] == "UNPARSED_LOG"
    assert unparsed["unparsed_log"] is True

    clean_ok = autopsy_build(
        "info: all 12 build targets completed cleanly\n",
        build_succeeded=True,
        use_rust=True,
    )
    assert clean_ok["verdict"] == "WHITE"
    assert clean_ok["reason_code"] == "WHITE_CLEAN_BUILD_LOG"
    assert clean_ok["unparsed_log"] is False

    # 2e. Windowed large log (> 4 MiB)
    big_log_path = tmp_dir / "large_ci_build.log"
    filler = "info: compiling module chunk 0123456789abcdef0123456789abcdef\n"
    half = filler * 38_000
    big_log_path.write_text(
        half + "CondaBuildUserError: Empty package: no files were packaged\n" + half,
        encoding="utf-8",
    )
    windowed_text, win_meta = window_build_log(big_log_path)
    assert win_meta["log_windowed"] is True
    assert win_meta["original_log_bytes"] > 4_194_304
    assert "CondaBuildUserError:" in windowed_text

    big_rust = autopsy_build(big_log_path, use_rust=True)
    big_py = autopsy_build(big_log_path, use_rust=False)
    _assert_parity("autopsy/windowed", big_rust, big_py)
    assert big_rust["verdict"] == "WHITE"
    assert big_rust["log_windowed"] is True
    assert big_rust["original_log_bytes"] > 4_194_304
    assert big_rust["root_errors"][0]["tool"] == "conda-build"

    print(
        f"[3] autopsy_build verified: pip={pip_rust['root_errors'][0]['target']}, "
        f"libmamba_leaves={len(mamba_rust['solver_conflicts'])}, "
        f"trairupya={ev_rust['tekmerion']}, unparsed={unparsed['reason_code']}, "
        f"windowed={big_rust['original_log_bytes']}B"
    )


def main() -> int:
    # 1. Doctor check
    doc = doctor_status(use_rust=True)
    assert doc["ok"] is True
    print(
        f"[1] doctor_status: ok={doc['ok']}, backend={doc['backend']}, "
        f"rust_worker_healthy={doc['rust_worker_healthy']}"
    )

    with tempfile.TemporaryDirectory(prefix="probatio-ex03-") as tmp:
        tmp_dir = Path(tmp)
        cbc_path = tmp_dir / "conda_build_config.yaml"
        cbc_path.write_text(CBC_YAML, encoding="utf-8")

        # 2. Pre-build recipe proof with optional conda-libmamba solver_facts.
        recipe_input: dict[str, Any] = {
            "meta_yaml": RECIPE_YAML,
            "cbc": str(cbc_path),
            "target_platform": "linux-64",
            "solver_facts": {
                "satisfiable": True,
                "resolved": {
                    "HOST": {"python": "3.14.0", "numpy": "2.3.1"},
                    "RUN": {"python": "3.14.0", "numpy": "2.3.1", "scipy": "1.15.0"},
                },
            },
        }
        r_recipe = prove_recipe(recipe_input, use_rust=True)
        _assert_parity("prove_recipe", r_recipe, prove_recipe(recipe_input, use_rust=False))
        assert r_recipe["verdict"] == "WHITE"
        assert r_recipe["witness"]["closure_proven"] is True
        assert r_recipe["witness"]["solver_facts_checked"] is True
        print(
            f"[2] prove_recipe: {r_recipe['reason_code']} "
            f"(receipt={r_recipe['receipt_sha256'][:12]}...)"
        )

        # 3. Build autopsy across pip, libmamba, structured events, UNPARSED_LOG, and > 4 MiB logs.
        _run_autopsy_demos(tmp_dir)

        # 4. Post-build `.conda` v2 payload proof + variant verifier.
        conda_path = tmp_dir / "scihelper-1.2.0-py314t_0.conda"
        index_doc, pkg_members = _build_conda_pkg(conda_path)
        r_payload = prove_payload(
            conda_path,
            source_date_epoch=SOURCE_DATE_EPOCH,
            profile="conda",
            verify_variant=True,
            use_rust=True,
        )
        _assert_parity(
            "prove_payload",
            r_payload,
            prove_payload(
                conda_path,
                source_date_epoch=SOURCE_DATE_EPOCH,
                profile="conda",
                verify_variant=True,
                use_rust=False,
            ),
        )
        assert r_payload["verdict"] == "WHITE"
        v_check = verify_conda_artifact_variant(index_doc, pkg_members)
        assert v_check["verdict"] == "WHITE"
        print(
            f"[4] prove_payload + variant check: {r_payload['reason_code']} / "
            f"{v_check['reason_code']}"
        )

        # 5. Sterile install isolation + 5-plane revdep bisimulation.
        src_dir = tmp_dir / "checkout"
        inst_dir = tmp_dir / "conda-env"
        src_dir.mkdir()
        inst_dir.mkdir()
        revdep_manifest = {
            "source_dir": str(src_dir),
            "installed_prefix": str(inst_dir),
            "cwd": str(inst_dir),
            "sys_path": [str(inst_dir / "lib/python3.14t/site-packages")],
            "prev_surface": {"api": {"exports": {"scihelper.compute": "(int)->int"}}},
            "cand_surface": {
                "api": {
                    "exports": {
                        "scihelper.compute": "(int)->int",
                        "scihelper.fast_norm": "(list)->float",
                    }
                }
            },
            "revdeps": [
                {
                    "consumer_id": "downstream-analytics",
                    "demands": {"api": {"exports": {"scihelper.compute": "(int)->int"}}},
                }
            ],
        }
        r_revdep = prove_revdep(revdep_manifest, use_rust=True)
        _assert_parity("prove_revdep", r_revdep, prove_revdep(revdep_manifest, use_rust=False))
        assert r_revdep["verdict"] == "WHITE"
        print(f"[5] prove_revdep: {r_revdep['reason_code']}")

        # 6. Anti-XZ VCS-vs-tarball Merkle parity + 8-stage Probatio Plena quorum.
        demo_hmac_material = sha256_text("pkg-probatio-example03-ephemeral-hmac-seed")
        builder_fp = key_fingerprint("ci-builder-ed25519-pub-01")
        approver_fp = key_fingerprint("release-approver-ed25519-pub-02")
        stage_links = build_stage_chain(
            {
                "RECIPE_SOLVED": r_recipe["receipt_sha256"],
                "ENV_ISOLATED": sha256_text("env:scihelper:1.2.0"),
                "BUILD_CLEAN": sha256_text("build:scihelper:1.2.0"),
                "PAYLOAD_RELOCATED": r_payload["receipt_sha256"],
                "STERILE_REVDEP_GREEN": r_revdep["receipt_sha256"],
                "VCS_TARBALL_PARITY": sha256_text("parity:scihelper:1.2.0"),
                "REVIEW_APPROVED": sha256_text("review:scihelper:1.2.0"),
                "CHANNEL_DISTRIBUTED": sha256_text("channel:scihelper:1.2.0"),
            }
        )
        sig = sign_approval_token(
            secret_key=demo_hmac_material,
            pkg_name="scihelper",
            version="1.2.0",
            artifact_sha256=r_payload["artifact_sha256"],
            chain_head_h7=stage_links[6]["chain_hash"],
            src_channel="staging",
            dst_channel="stable",
            expiry_epoch=2_000_000_000,
            approver_id="release-mgr",
            approver_key_fp=approver_fp,
        )
        notary_manifest = {
            "pkg_name": "scihelper",
            "version": "1.2.0",
            "artifact_sha256": r_payload["artifact_sha256"],
            "vcs_tree": {"src/scihelper/__init__.py": "def compute(x): return x * 2\n"},
            "tarball_tree": {
                "src/scihelper/__init__.py": "def compute(x): return x * 2\n",
                "PKG-INFO": "Name: scihelper\nVersion: 1.2.0\n",
            },
            "stage_links": stage_links,
            "approval": {
                "builder_id": "ci-builder",
                "builder_key_fp": builder_fp,
                "approver_id": "release-mgr",
                "approver_key_fp": approver_fp,
                "secret_key": demo_hmac_material,
                "src_channel": "staging",
                "dst_channel": "stable",
                "expiry_epoch": 2_000_000_000,
                "now_epoch": SOURCE_DATE_EPOCH,
                "signature": sig,
            },
        }
        r_notary = notarize_release(notary_manifest, use_rust=True)
        _assert_parity(
            "notarize_release", r_notary, notarize_release(notary_manifest, use_rust=False)
        )
        assert r_notary["verdict"] == "WHITE"
        print(f"[6] notarize_release: {r_notary['reason_code']}")

        # 7. Unified certify_lifecycle + monochrome ASCII and SVG dossiers.
        lifecycle_bundle = {
            "pkg_name": "scihelper",
            "version": "1.2.0",
            "recipe": recipe_input,
            "autopsy": {
                "log_text": "All 12 build targets succeeded cleanly.\n",
                "build_succeeded": True,
            },
            "payload": {
                "archive_path": str(conda_path),
                "source_date_epoch": SOURCE_DATE_EPOCH,
                "profile": "conda",
                "verify_variant": True,
            },
            "revdep": revdep_manifest,
            "notary": {
                "artifact_sha256": r_payload["artifact_sha256"],
                "vcs_tree": notary_manifest["vcs_tree"],
                "tarball_tree": notary_manifest["tarball_tree"],
                "approval": {
                    "auto_sign": True,
                    "builder_id": "ci-builder",
                    "builder_key_fp": builder_fp,
                    "approver_id": "release-mgr",
                    "approver_key_fp": approver_fp,
                    "secret_key": demo_hmac_material,
                    "src_channel": "staging",
                    "dst_channel": "stable",
                    "expiry_epoch": 2_000_000_000,
                    "now_epoch": SOURCE_DATE_EPOCH,
                },
            },
        }
        cert_rust = certify_lifecycle(lifecycle_bundle, use_rust=True)
        cert_py = certify_lifecycle(lifecycle_bundle, use_rust=False)
        _assert_parity("certify_lifecycle", cert_rust, cert_py)
        assert cert_rust["verdict"] == "WHITE"
        assert cert_rust["reason_code"] == "WHITE_LIFECYCLE_CERTIFIED"

        ascii_dossier = render_ascii_dossier(cert_rust)
        svg_dossier = render_svg_dossier(cert_rust)
        assert svg_dossier.startswith("<svg ")
        assert "#000000" in svg_dossier and "#FFFFFF" in svg_dossier
        print("[7] certify_lifecycle ASCII dossier:")
        print(ascii_dossier)
        print(f"    SVG monochrome dossier length: {len(svg_dossier)} bytes")

    print("[OK] Example 03 passed with 100% Rust <-> --no-rust parity across all 7 tools.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
