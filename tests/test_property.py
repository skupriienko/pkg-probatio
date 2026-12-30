"""Tier 3: Property-based tests for MUS minimality, idempotence, transitivity, and 1:1 parity."""

from __future__ import annotations

import io
import tarfile
from typing import Any

from hypothesis import given, settings
from hypothesis import strategies as st

from pkg_probatio import (
    autopsy_build,
    build_stage_chain,
    canonicalize_tar_bytes,
    is_surface_compatible,
    key_fingerprint,
    notarize_release,
    prove_payload,
    prove_recipe,
    prove_revdep,
    sign_approval_token,
)
from pkg_probatio.recipe_galois import Clause, is_clauses_sat, quickxplain

_OP_STRAT = st.sampled_from([">=", ">", "<=", "<", "==", "!="])
_VER_STRAT = st.builds(
    lambda maj, mn, pt: f"{maj}.{mn}.{pt}",
    st.integers(min_value=0, max_value=4),
    st.integers(min_value=0, max_value=5),
    st.integers(min_value=0, max_value=5),
)


@settings(max_examples=60, deadline=None, database=None)
@given(
    specs=st.lists(
        st.tuples(st.sampled_from(["zlib", "openssl"]), _OP_STRAT, _VER_STRAT),
        min_size=2,
        max_size=14,
    )
)
def test_property_quickxplain_mus_minimality_and_rust_parity(
    specs: list[tuple[str, str, str]],
) -> None:
    clauses = [
        Clause(
            id=f"c{i}",
            stratum="RUN",
            pkg=pkg,
            op=op,
            ver=ver,
            scheme="conda",
            selector="",
        )
        for i, (pkg, op, ver) in enumerate(specs)
    ]
    mus = quickxplain(clauses)
    if is_clauses_sat(clauses):
        assert mus == []
    else:
        assert not is_clauses_sat(mus)
        # Every proper subset obtained by removing 1 clause MUST be satisfiable (exact minimality).
        for idx in range(len(mus)):
            reduced = mus[:idx] + mus[idx + 1 :]
            assert is_clauses_sat(reduced)

    manifest = {
        "ecosystem": "conda",
        "name": "prop-pkg",
        "constraints": [
            {
                "id": c.id,
                "stratum": c.stratum,
                "pkg": c.pkg,
                "op": c.op,
                "ver": c.ver,
                "scheme": c.scheme,
                "selector": c.selector,
            }
            for c in clauses
        ],
    }
    assert prove_recipe(manifest, use_rust=True) == prove_recipe(manifest, use_rust=False)


@settings(max_examples=35, deadline=None, database=None)
@given(
    files=st.dictionaries(
        keys=st.from_regex(r"[a-z]{1,6}/[a-z]{1,6}\.txt", fullmatch=True),
        values=st.from_regex(r"[A-Za-z0-9_ =\n]{0,64}", fullmatch=True).map(
            lambda s: s.encode("utf-8")
        ),
        min_size=1,
        max_size=6,
    )
)
def test_property_normal_form_idempotence_and_payload_parity(
    files: dict[str, bytes],
) -> None:
    raw_buf = io.BytesIO()
    with tarfile.open(fileobj=raw_buf, mode="w") as tf:
        # Deliberately scramble order, uid/gid, and modes before canonicalizing.
        for idx, (path, content) in enumerate(reversed(list(files.items()))):
            ti = tarfile.TarInfo(name=f"./{path}")
            ti.uid = 1000 + idx
            ti.gid = 1000 + idx
            ti.mode = 0o664
            ti.mtime = 1_900_000_000
            ti.size = len(content)
            tf.addfile(ti, io.BytesIO(content))
    once = canonicalize_tar_bytes(raw_buf.getvalue(), source_date_epoch=1_700_000_000)
    twice = canonicalize_tar_bytes(once, source_date_epoch=1_700_000_000)
    assert once == twice

    r_rust = prove_payload(once, source_date_epoch=1_700_000_000, use_rust=True)
    r_py = prove_payload(once, source_date_epoch=1_700_000_000, use_rust=False)
    assert r_rust["verdict"] == "WHITE"
    assert r_rust == r_py


@settings(max_examples=40, deadline=None, database=None)
@given(
    s1_flags=st.sets(st.sampled_from(["--json", "--strict", "--quiet", "--no-rust"]), max_size=3),
    s2_extra=st.sets(st.sampled_from(["--verbose", "--format"]), max_size=2),
    s3_extra=st.sets(st.sampled_from(["--output", "--version"]), max_size=2),
    s1_syms=st.sets(st.sampled_from(["sym_a", "sym_b", "sym_c"]), max_size=3),
    s2_syms=st.sets(st.sampled_from(["sym_d"]), max_size=1),
    s3_syms=st.sets(st.sampled_from(["sym_e"]), max_size=1),
)
def test_property_revdep_preorder_reflexivity_and_transitivity(
    s1_flags: set[str],
    s2_extra: set[str],
    s3_extra: set[str],
    s1_syms: set[str],
    s2_syms: set[str],
    s3_syms: set[str],
) -> None:
    def _mk_surface(flags: set[str], syms: set[str]) -> dict[str, Any]:
        return {
            "abi": {
                "soname": "libcore.so.1",
                "symbols": {
                    s: {"size": 16, "binding": "GLOBAL", "sym_type": "FUNC", "verdef": "V1"}
                    for s in sorted(syms)
                },
            },
            "cli": {"commands": {"tool": {"flags": sorted(flags), "exit_codes": {"ok": 0}}}},
        }

    surf1 = _mk_surface(s1_flags, s1_syms)
    surf2 = _mk_surface(s1_flags | s2_extra, s1_syms | s2_syms)
    surf3 = _mk_surface(s1_flags | s2_extra | s3_extra, s1_syms | s2_syms | s3_syms)

    assert is_surface_compatible(surf1, surf1)[0]
    assert is_surface_compatible(surf1, surf2)[0]
    assert is_surface_compatible(surf2, surf3)[0]
    assert is_surface_compatible(surf1, surf3)[0]

    manifest = {
        "prev_surface": surf2,
        "cand_surface": surf1,
        "revdeps": [{"consumer_id": "c1", "demands": surf2}],
        "semver_bump": "minor",
    }
    assert prove_revdep(manifest, use_rust=True) == prove_revdep(manifest, use_rust=False)


def test_property_rust_vs_no_rust_1_to_1_parity_autopsy_and_notary() -> None:
    autopsy_in = {
        "log_text": "\x1b[31msrc/k.c:9:2: error: broken\x1b[0m\n",
        "matrix_cells": [
            {"cell_id": "f1", "coords": {"os": "linux", "arch": "aarch64"}, "failed": True},
            {"cell_id": "p1", "coords": {"os": "macos", "arch": "x86_64"}, "failed": False},
        ],
    }
    assert autopsy_build(autopsy_in, use_rust=True) == autopsy_build(autopsy_in, use_rust=False)

    receipts = {
        st_name: f"{i + 10:064x}"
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
    a_fp = key_fingerprint("approver-1")
    b_fp = key_fingerprint("builder-1")
    sig = sign_approval_token(
        secret_key="k",
        pkg_name="p",
        version="1.0.0",
        artifact_sha256="c" * 64,
        chain_head_h7=links[6]["chain_hash"],
        src_channel="rc",
        dst_channel="stable",
        expiry_epoch=5000,
        approver_id="apr",
        approver_key_fp=a_fp,
    )
    notary_in = {
        "pkg_name": "p",
        "version": "1.0.0",
        "artifact_sha256": "c" * 64,
        "vcs_tree": {"src/main.rs": "fn main() {}\n"},
        "tarball_tree": {"src/main.rs": "fn main() {}\n"},
        "stage_links": links,
        "approval": {
            "builder_id": "bld",
            "builder_key_fp": b_fp,
            "approver_id": "apr",
            "approver_key_fp": a_fp,
            "secret_key": "k",
            "src_channel": "rc",
            "dst_channel": "stable",
            "expiry_epoch": 5000,
            "now_epoch": 4000,
            "signature": sig,
        },
    }
    assert notarize_release(notary_in, use_rust=True) == notarize_release(notary_in, use_rust=False)
