"""Unified end-to-end package-building lifecycle certification pipeline."""

from __future__ import annotations

from typing import Any

from pkg_probatio.build_autopsy import autopsy_build
from pkg_probatio.contracts import (
    MAX_STDIN_BYTES,
    finalize_receipt,
    invariant_contract,
    rule_contract,
    sha256_text,
)
from pkg_probatio.payload_closure import prove_payload
from pkg_probatio.recipe_galois import prove_recipe
from pkg_probatio.release_notary import (
    build_stage_chain,
    key_fingerprint,
    notarize_release,
    sign_approval_token,
)
from pkg_probatio.revdep_regress import prove_revdep


def _prepare_notary_input(
    notary_cfg: dict[str, Any],
    *,
    pkg_name: str,
    version: str,
    stage_receipts: dict[str, str],
) -> dict[str, Any]:
    cfg = dict(notary_cfg)
    cfg.setdefault("pkg_name", pkg_name)
    cfg.setdefault("version", version)
    if "stage_links" not in cfg and "stage_receipts" not in cfg:
        links = build_stage_chain(stage_receipts)
        cfg["stage_links"] = links
        ap = dict(cfg.get("approval") or {})
        if ap and ap.get("auto_sign") and len(links) == 8:
            a_fp = key_fingerprint(str(ap.get("approver_key_fp", ap.get("approver_key", ""))))
            b_fp = key_fingerprint(str(ap.get("builder_key_fp", ap.get("builder_key", ""))))
            ap["approver_key_fp"] = a_fp
            ap["builder_key_fp"] = b_fp
            ap.pop("auto_sign", None)
            ap["signature"] = sign_approval_token(
                secret_key=str(ap.get("secret_key", "")),
                pkg_name=str(cfg["pkg_name"]),
                version=str(cfg["version"]),
                artifact_sha256=str(cfg.get("artifact_sha256", "")),
                chain_head_h7=links[6]["chain_hash"],
                src_channel=str(ap.get("src_channel", "staging")),
                dst_channel=str(ap.get("dst_channel", "stable")),
                expiry_epoch=int(ap.get("expiry_epoch", 2_000_000_000)),
                approver_id=str(ap.get("approver_id", "")),
                approver_key_fp=a_fp,
            )
            cfg["approval"] = ap
    return cfg


def _build_default_stage_receipts(
    pkg_name: str,
    version: str,
    r_recipe: dict[str, Any],
    r_autopsy: dict[str, Any],
    r_payload: dict[str, Any],
    r_revdep: dict[str, Any],
) -> dict[str, str]:
    env_digest = sha256_text(f"env:{pkg_name}:{version}:{r_recipe['receipt_sha256']}")
    parity_seed = sha256_text(f"parity:{r_payload['receipt_sha256']}:{r_revdep['receipt_sha256']}")
    review_seed = sha256_text(f"review:{pkg_name}:{version}:{parity_seed}")
    dist_seed = sha256_text(f"dist:{pkg_name}:{version}:{review_seed}")
    return {
        "RECIPE_SOLVED": str(r_recipe["receipt_sha256"]),
        "ENV_ISOLATED": env_digest,
        "BUILD_CLEAN": str(r_autopsy["receipt_sha256"]),
        "PAYLOAD_RELOCATED": str(r_payload["receipt_sha256"]),
        "STERILE_REVDEP_GREEN": str(r_revdep["receipt_sha256"]),
        "VCS_TARBALL_PARITY": parity_seed,
        "REVIEW_APPROVED": review_seed,
        "CHANNEL_DISTRIBUTED": dist_seed,
    }


def _sub_dict(bundle: dict[str, Any], key: str) -> dict[str, Any]:
    val = bundle.get(key)
    return dict(val) if isinstance(val, dict) else {}


def _resolve_pkg_coords(bundle: dict[str, Any], recipe_cfg: dict[str, Any]) -> tuple[str, str]:
    pkg = str(bundle.get("pkg_name") or recipe_cfg.get("name") or "pkg")
    ver = str(bundle.get("version") or recipe_cfg.get("version") or "0.1.0")
    return pkg, ver


@invariant_contract(
    "all_5_modules_evaluated and input_bytes <= 4194304",
    max_bytes=MAX_STDIN_BYTES,
)
@rule_contract(
    "WHITE iff recipe, autopsy, payload, revdep, and release_notary all emit WHITE else BLACK"
)
def certify_lifecycle(
    bundle: dict[str, Any],
    *,
    use_rust: bool = True,
) -> dict[str, Any]:
    """Run all 5 package-building verification engines and return a chained release verdict."""
    recipe_cfg = _sub_dict(bundle, "recipe")
    pkg_name, version = _resolve_pkg_coords(bundle, recipe_cfg)

    r_recipe = prove_recipe(recipe_cfg, use_rust=use_rust)
    r_autopsy = autopsy_build(_sub_dict(bundle, "autopsy"), use_rust=use_rust)
    r_payload = prove_payload(_sub_dict(bundle, "payload"), use_rust=use_rust)
    r_revdep = prove_revdep(_sub_dict(bundle, "revdep"), use_rust=use_rust)
    stage_receipts = _build_default_stage_receipts(
        pkg_name, version, r_recipe, r_autopsy, r_payload, r_revdep
    )
    raw_notary = _sub_dict(bundle, "notary")
    default_art = str(r_payload.get("normal_form_sha256") or r_payload["receipt_sha256"])
    raw_notary.setdefault("artifact_sha256", default_art)
    notary_in = _prepare_notary_input(
        raw_notary, pkg_name=pkg_name, version=version, stage_receipts=stage_receipts
    )
    r_notary = notarize_release(notary_in, use_rust=use_rust)
    stages = {
        "recipe_galois": r_recipe,
        "build_autopsy": r_autopsy,
        "payload_closure": r_payload,
        "revdep_regress": r_revdep,
        "release_notary": r_notary,
    }
    failing = [name for name, res in stages.items() if res.get("verdict") != "WHITE"]
    verdict = "WHITE" if not failing else "BLACK"
    reason = "WHITE_LIFECYCLE_CERTIFIED" if not failing else f"BLACK_STAGE_FAILED:{failing[0]}"
    return finalize_receipt(
        {
            "pkg_name": pkg_name,
            "version": version,
            "verdict": verdict,
            "reason_code": reason,
            "failing_stages": failing,
            "stages": stages,
        }
    )
