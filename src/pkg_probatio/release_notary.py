"""Anti-backdoor VCS-vs-tarball Merkle parity & Roman-Canon Probatio Plena release notary."""

from __future__ import annotations

import hashlib
import hmac
import io
import tarfile
import unicodedata
import zipfile
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from pkg_probatio.contracts import (
    MAX_STDIN_BYTES,
    canonical_json,
    finalize_receipt,
    invariant_contract,
    rule_contract,
    sha256_bytes,
    sha256_text,
)
from pkg_probatio.rust_bridge import invoke_kernel, register_python_fallback

RECEIPT_SCHEMA_VERSION = "probatio-receipt/v2"

CANONICAL_STAGES: tuple[str, ...] = (
    "RECIPE_SOLVED",
    "ENV_ISOLATED",
    "BUILD_CLEAN",
    "PAYLOAD_RELOCATED",
    "STERILE_REVDEP_GREEN",
    "VCS_TARBALL_PARITY",
    "REVIEW_APPROVED",
    "CHANNEL_DISTRIBUTED",
)

SAFE_DECLARATIVE_METADATA: tuple[str, ...] = (
    "PKG-INFO",
    ".git_archival.txt",
    ".cargo_vcs_info.json",
)

CHANNEL_ORDER: dict[str, int] = {
    "local": 0,
    "staging": 1,
    "rc": 2,
    "stable": 3,
}


def normalize_rel_path(path: str) -> str:
    """Normalize relative path separators without collapsing Unicode or case."""
    slash = path.replace("\\", "/")
    if slash.startswith("./"):
        slash = slash[2:]
    return slash.strip("/")


def key_fingerprint(raw_key_or_fp: str) -> str:
    """Derive canonical 64-hex key fingerprint from key identifier or raw key material."""
    trimmed = raw_key_or_fp.strip()
    if len(trimmed) == 64 and all(c in "0123456789abcdef" for c in trimmed):
        return trimmed
    return sha256_text(f"key-fp:{trimmed}") if trimmed else ""


def build_stage_chain(stage_receipts: Mapping[str, str]) -> list[dict[str, str]]:
    """Build the 8-stage monotonic SHA-256 Probatio Plena hash chain H_1..H_8."""
    prev_h = "0" * 64
    links: list[dict[str, str]] = []
    for stage in CANONICAL_STAGES:
        payload = str(stage_receipts.get(stage, ""))
        if not payload:
            break
        chain_hash = sha256_text(f"{prev_h}|{stage}|{payload}")
        links.append(
            {
                "stage": stage,
                "payload_sha256": payload,
                "chain_hash": chain_hash,
            }
        )
        prev_h = chain_hash
    return links


def sign_approval_token(
    *,
    secret_key: str,
    pkg_name: str,
    version: str,
    artifact_sha256: str,
    chain_head_h7: str,
    src_channel: str,
    dst_channel: str,
    expiry_epoch: int,
    approver_id: str,
    approver_key_fp: str,
) -> str:
    """Compute HMAC-SHA256 approval token bound to package, digest, H_7, and channel pair."""
    msg = (
        f"{pkg_name}|{version}|{artifact_sha256}|{chain_head_h7}|"
        f"{src_channel}|{dst_channel}|{expiry_epoch}|{approver_id}|{approver_key_fp}"
    )
    return hmac.new(secret_key.encode("utf-8"), msg.encode("utf-8"), hashlib.sha256).hexdigest()


def _is_binary_bytes(raw: bytes) -> bool:
    if b"\x00" in raw:
        return True
    try:
        raw.decode("utf-8")
        return False
    except UnicodeDecodeError:
        return True


def _entry_from_bytes(
    path: str,
    raw: bytes,
    *,
    is_binary: bool | None = None,
) -> dict[str, Any]:
    binary = _is_binary_bytes(raw) if is_binary is None else is_binary
    return {
        "path": normalize_rel_path(path),
        "sha256": sha256_bytes(raw),
        "sample_hex": raw[:4096].hex(),
        "size": len(raw),
        "is_binary": binary,
    }


def entries_from_directory(root_dir: Path) -> list[dict[str, Any]]:
    """Collect deterministic VCS tree entries from an on-disk directory."""
    entries: list[dict[str, Any]] = []
    for file_path in sorted(root_dir.rglob("*")):
        if not file_path.is_file():
            continue
        rel = file_path.relative_to(root_dir).as_posix()
        if rel.startswith(".git/"):
            continue
        entries.append(_entry_from_bytes(rel, file_path.read_bytes()))
    return entries


def entries_from_archive_bytes(
    raw_archive: bytes,
    *,
    strip_top_dir: bool = False,
) -> list[dict[str, Any]]:
    """Collect ordered tarball/zip entries WITHOUT deduplicating colliding paths."""
    out: list[dict[str, Any]] = []
    if raw_archive.startswith((b"PK\x03\x04", b"PK\x05\x06")):
        with zipfile.ZipFile(io.BytesIO(raw_archive), "r") as zf:
            for zi in zf.infolist():
                if zi.is_dir():
                    continue
                path = _maybe_strip_top(zi.filename, strip_top_dir)
                out.append(_entry_from_bytes(path, zf.read(zi)))
        return out
    with tarfile.open(fileobj=io.BytesIO(raw_archive), mode="r:*") as tf:
        for ti in tf.getmembers():
            if ti.isdir():
                continue
            fh = tf.extractfile(ti)
            data = fh.read() if fh is not None else b""
            path = _maybe_strip_top(ti.name, strip_top_dir)
            out.append(_entry_from_bytes(path, data))
    return out


def _maybe_strip_top(path: str, strip_top: bool) -> str:
    norm = normalize_rel_path(path)
    if strip_top and "/" in norm:
        return norm.split("/", 1)[1]
    return norm


def _coerce_single_list_item(item: dict[str, Any]) -> dict[str, Any]:
    if "sha256" not in item and ("content" in item or "content_hex" in item):
        if "content_hex" in item:
            raw_b = bytes.fromhex(str(item["content_hex"]))
        else:
            raw_c = item.get("content", b"")
            raw_b = raw_c if isinstance(raw_c, bytes) else str(raw_c).encode("utf-8")
        return _entry_from_bytes(str(item.get("path", "")), raw_b, is_binary=item.get("is_binary"))
    e = dict(item)
    e["path"] = normalize_rel_path(str(e.get("path", "")))
    e.setdefault("sample_hex", "")
    e.setdefault("size", 0)
    e.setdefault("is_binary", False)
    return e


def _coerce_tree_entries(source: Any, *, strip_top_dir: bool = False) -> list[dict[str, Any]]:
    if isinstance(source, Path):
        if source.is_dir():
            return entries_from_directory(source)
        return entries_from_archive_bytes(source.read_bytes(), strip_top_dir=strip_top_dir)
    if isinstance(source, bytes):
        return entries_from_archive_bytes(source, strip_top_dir=strip_top_dir)
    if isinstance(source, dict):
        return [
            _entry_from_bytes(str(k), v if isinstance(v, bytes) else str(v).encode("utf-8"))
            for k, v in sorted(source.items())
        ]
    if isinstance(source, list):
        return [_coerce_single_list_item(x) for x in source if isinstance(x, dict)]
    return []


def _check_collisions_py(entries: list[dict[str, Any]]) -> dict[str, Any] | None:
    seen_raw: dict[str, str] = {}
    seen_nfc: dict[str, str] = {}
    seen_fold: dict[str, str] = {}
    for e in entries:
        p = normalize_rel_path(str(e.get("path", "")))
        if p in seen_raw:
            return {"first_path": seen_raw[p], "colliding_path": p, "collision_kind": "DUPLICATE"}
        seen_raw[p] = p
        nfc = unicodedata.normalize("NFC", p)
        if nfc in seen_nfc:
            return {
                "first_path": seen_nfc[nfc],
                "colliding_path": p,
                "collision_kind": "UNICODE_NFC",
            }
        seen_nfc[nfc] = p
        folded = unicodedata.normalize("NFC", nfc.casefold())
        if folded in seen_fold:
            return {
                "first_path": seen_fold[folded],
                "colliding_path": p,
                "collision_kind": "CASEFOLD",
            }
        seen_fold[folded] = p
    return None


def _compute_merkle_root_py(entries: list[dict[str, Any]]) -> str:
    pairs = sorted((normalize_rel_path(str(e["path"])), str(e["sha256"])) for e in entries)
    payload = "".join(f"{p}:{h}\n" for p, h in pairs)
    return sha256_text(payload)


def _first_diff_offset_py(a: bytes, b: bytes) -> int:
    limit = min(len(a), len(b))
    for i in range(limit):
        if a[i] != b[i]:
            return i
    return limit


def _check_parity_py(
    vcs_entries: list[dict[str, Any]],
    tar_entries: list[dict[str, Any]],
    attested: dict[str, str],
) -> dict[str, Any] | None:
    vcs_map = {normalize_rel_path(str(e["path"])): e for e in vcs_entries}
    for te in tar_entries:
        p = normalize_rel_path(str(te["path"]))
        t_sha = str(te["sha256"])
        if attested.get(p) == t_sha:
            continue
        t_sample = bytes.fromhex(str(te.get("sample_hex", "")))
        is_bin = bool(te.get("is_binary", False)) or (b"\x00" in t_sample)
        ve = vcs_map.get(p)
        if ve is None:
            base = p.rsplit("/", 1)[-1]
            if (not is_bin) and (base in SAFE_DECLARATIVE_METADATA):
                continue
            kind = "TARBALL_ONLY_BINARY_BLOB" if is_bin else "TARBALL_ONLY_UNALLOWLISTED_FILE"
            return {
                "tarball_path": p,
                "discrepancy_kind": kind,
                "first_divergent_byte_offset": 0,
                "vcs_sha256": "MISSING",
                "tarball_sha256": t_sha,
            }
        v_sha = str(ve["sha256"])
        if v_sha != t_sha:
            v_sample = bytes.fromhex(str(ve.get("sample_hex", "")))
            return {
                "tarball_path": p,
                "discrepancy_kind": "BYTE_DIVERGENCE_FROM_VCS",
                "first_divergent_byte_offset": _first_diff_offset_py(v_sample, t_sample),
                "vcs_sha256": v_sha,
                "tarball_sha256": t_sha,
            }
    return None


def _verify_stage_links_py(links: list[dict[str, Any]]) -> tuple[str, str] | dict[str, Any]:
    if len(links) != 8:
        return {"observed_stages": len(links), "reason": "MISSING_RECEIPT"}
    prev_h = "0" * 64
    h7 = ""
    for idx, link in enumerate(links):
        stage = str(link.get("stage", ""))
        payload = str(link.get("payload_sha256", ""))
        chain_hash = str(link.get("chain_hash", ""))
        if stage != CANONICAL_STAGES[idx] or not payload:
            return {"stage": CANONICAL_STAGES[idx], "reason": "MISSING_RECEIPT"}
        expected = sha256_text(f"{prev_h}|{stage}|{payload}")
        if expected != chain_hash:
            return {"stage": stage, "reason": "HASH_CHAIN_MISMATCH"}
        if idx == 6:
            h7 = expected
        prev_h = expected
    return h7, prev_h


def _make_notary_resp(
    verdict: str,
    reason_code: str,
    vcs_root: str,
    tar_root: str,
    chain_head: str,
    witness: dict[str, Any],
    *,
    input_sha256: str,
) -> dict[str, Any]:
    return finalize_receipt(
        {
            "schema_version": RECEIPT_SCHEMA_VERSION,
            "input_sha256": input_sha256,
            "verdict": verdict,
            "reason_code": reason_code,
            "vcs_merkle_root": vcs_root,
            "tarball_merkle_root": tar_root,
            "chain_head_h8": chain_head,
            "witness": witness,
        }
    )


def _notarize_release_python_ir(ir: dict[str, Any]) -> dict[str, Any]:
    ir_canon = dict(ir)
    ir_canon.setdefault("cmd", "notarize_release")
    input_sha256 = sha256_text(canonical_json(ir_canon))
    vcs_entries = [dict(e) for e in ir_canon.get("vcs_entries", [])]
    tar_entries = [dict(e) for e in ir_canon.get("tarball_entries", [])]
    cw = _check_collisions_py(tar_entries)
    if cw is not None:
        return _make_notary_resp(
            "BLACK", "BLACK_ARCHIVE_PATH_COLLISION", "", "", "", cw, input_sha256=input_sha256
        )
    vcs_root = _compute_merkle_root_py(vcs_entries)
    tar_root = _compute_merkle_root_py(tar_entries)
    attested = {
        normalize_rel_path(str(k)): str(v)
        for k, v in dict(ir_canon.get("attested_codegen") or {}).items()
    }
    pw = _check_parity_py(vcs_entries, tar_entries, attested)
    if pw is not None:
        return _make_notary_resp(
            "BLACK",
            "BLACK_XZ_TARBALL_PARITY_DIVERGENCE",
            vcs_root,
            tar_root,
            "",
            pw,
            input_sha256=input_sha256,
        )
    chain_res = _verify_stage_links_py([dict(x) for x in ir_canon.get("stage_links", [])])
    if isinstance(chain_res, dict):
        return _make_notary_resp(
            "BLACK",
            "BLACK_PROBATIO_CHAIN_BROKEN",
            vcs_root,
            tar_root,
            "",
            chain_res,
            input_sha256=input_sha256,
        )
    h7, h8 = chain_res
    return _verify_quorum_and_token_py(ir_canon, vcs_root, tar_root, h7, h8, input_sha256)


def _is_distinct_two_principals(ap: dict[str, Any]) -> bool:
    b_id = str(ap.get("builder_id", ""))
    a_id = str(ap.get("approver_id", ""))
    b_fp = str(ap.get("builder_key_fp", ""))
    a_fp = str(ap.get("approver_key_fp", ""))
    return bool(b_id and a_id and b_fp and a_fp and b_id != a_id and b_fp != a_fp)


def _is_valid_channel_promotion(src_ch: str, dst_ch: str) -> bool:
    sr = CHANNEL_ORDER.get(src_ch)
    dr = CHANNEL_ORDER.get(dst_ch)
    return sr is not None and dr is not None and sr < dr


def _verify_quorum_and_token_py(
    ir: dict[str, Any],
    vcs_root: str,
    tar_root: str,
    h7: str,
    h8: str,
    input_sha256: str,
) -> dict[str, Any]:
    ap = dict(ir.get("approval") or {})
    if not ap:
        return _make_notary_resp(
            "BLACK",
            "BLACK_PROBATIO_CHAIN_BROKEN",
            vcs_root,
            tar_root,
            h8,
            {"reason": "missing approval"},
            input_sha256=input_sha256,
        )
    if not _is_distinct_two_principals(ap):
        return _make_notary_resp(
            "BLACK",
            "BLACK_SELF_APPROVAL_PROBATIO_SEMIPLENA",
            vcs_root,
            tar_root,
            h8,
            {
                "builder_id": str(ap.get("builder_id", "")),
                "approver_id": str(ap.get("approver_id", "")),
                "reason": "SELF_APPROVAL_PROBATIO_SEMIPLENA",
            },
            input_sha256=input_sha256,
        )
    src_ch, dst_ch = str(ap.get("src_channel", "")), str(ap.get("dst_channel", ""))
    if not _is_valid_channel_promotion(src_ch, dst_ch):
        return _make_notary_resp(
            "BLACK",
            "BLACK_CHANNEL_DOWNGRADE",
            vcs_root,
            tar_root,
            h8,
            {"src_channel": src_ch, "dst_channel": dst_ch},
            input_sha256=input_sha256,
        )
    return _verify_expiry_and_hmac_py(ir, ap, vcs_root, tar_root, h7, h8, input_sha256)


def _verify_expiry_and_hmac_py(
    ir: dict[str, Any],
    ap: dict[str, Any],
    vcs_root: str,
    tar_root: str,
    h7: str,
    h8: str,
    input_sha256: str,
) -> dict[str, Any]:
    src_ch, dst_ch = str(ap.get("src_channel", "")), str(ap.get("dst_channel", ""))
    expiry, now = int(ap.get("expiry_epoch", 0)), int(ap.get("now_epoch", 0))
    if now > expiry:
        return _make_notary_resp(
            "BLACK",
            "BLACK_EXPIRED_APPROVAL_TOKEN",
            vcs_root,
            tar_root,
            h8,
            {"expiry_epoch": expiry, "now_epoch": now},
            input_sha256=input_sha256,
        )
    expected_sig = sign_approval_token(
        secret_key=str(ap.get("secret_key", "")),
        pkg_name=str(ir.get("pkg_name", "")),
        version=str(ir.get("version", "")),
        artifact_sha256=str(ir.get("artifact_sha256", "")),
        chain_head_h7=h7,
        src_channel=src_ch,
        dst_channel=dst_ch,
        expiry_epoch=expiry,
        approver_id=str(ap.get("approver_id", "")),
        approver_key_fp=str(ap.get("approver_key_fp", "")),
    )
    if not hmac.compare_digest(expected_sig, str(ap.get("signature", ""))):
        return _make_notary_resp(
            "BLACK",
            "BLACK_APPROVAL_TOKEN_INVALID_OR_REPLAYED",
            vcs_root,
            tar_root,
            h8,
            {"reason": "INVALID_OR_REPLAYED_SIGNATURE"},
            input_sha256=input_sha256,
        )
    return _make_notary_resp(
        "WHITE",
        "WHITE_PROBATIO_PLENA_NOTARIZED",
        vcs_root,
        tar_root,
        h8,
        {"src_channel": src_ch, "dst_channel": dst_ch},
        input_sha256=input_sha256,
    )


def _normalize_approval_keys(ap_raw: dict[str, Any]) -> dict[str, Any]:
    if not ap_raw:
        return ap_raw
    for role in ("builder", "approver"):
        fp_key = f"{role}_key_fp"
        raw_key = f"{role}_key"
        raw_val = ap_raw.pop(raw_key, None)
        if fp_key in ap_raw:
            ap_raw[fp_key] = key_fingerprint(str(ap_raw[fp_key]))
        elif raw_val is not None:
            ap_raw[fp_key] = key_fingerprint(str(raw_val))
    return ap_raw


def _normalize_notary_manifest(manifest: dict[str, Any]) -> dict[str, Any]:
    strip_top = bool(manifest.get("strip_top_dir", False))
    vcs_src = manifest["vcs_entries"] if "vcs_entries" in manifest else manifest.get("vcs_tree", [])
    tar_src = (
        manifest["tarball_entries"]
        if "tarball_entries" in manifest
        else manifest.get("tarball_tree", [])
    )
    vcs_entries = _coerce_tree_entries(vcs_src, strip_top_dir=False)
    tar_entries = _coerce_tree_entries(tar_src, strip_top_dir=strip_top)
    links = list(manifest.get("stage_links", []))
    if not links and isinstance(manifest.get("stage_receipts"), dict):
        links = build_stage_chain(manifest["stage_receipts"])
    ap_raw = _normalize_approval_keys(dict(manifest.get("approval") or {}))
    return {
        "cmd": "notarize_release",
        "pkg_name": str(manifest.get("pkg_name", "pkg")),
        "version": str(manifest.get("version", "0.1.0")),
        "artifact_sha256": str(manifest.get("artifact_sha256", "")),
        "vcs_entries": vcs_entries,
        "tarball_entries": tar_entries,
        "attested_codegen": dict(manifest.get("attested_codegen") or {}),
        "stage_links": links,
        "approval": ap_raw,
    }


@invariant_contract(
    "builder_key_fp != approver_key_fp and chain_stages == 8 and input_bytes <= 4194304",
    max_bytes=MAX_STDIN_BYTES,
)
@rule_contract(
    "WHITE iff vcs_tarball_divergences_unallowlisted == 0 and probatio_plena_quorum else BLACK"
)
def notarize_release(
    manifest: dict[str, Any],
    *,
    use_rust: bool = True,
) -> dict[str, Any]:
    """Verify anti-XZ VCS-vs-tarball Merkle parity and 8-stage Probatio Plena quorum."""
    ir = _normalize_notary_manifest(manifest)
    return invoke_kernel(ir, _notarize_release_python_ir, use_rust=use_rust)


register_python_fallback("notarize_release", _notarize_release_python_ir)
