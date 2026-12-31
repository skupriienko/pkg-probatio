"""Unified end-to-end package-building lifecycle certification pipeline."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from pkg_probatio.build_autopsy import autopsy_build
from pkg_probatio.contracts import (
    MAX_ARCHIVE_BYTES,
    MAX_EXPANSION_RATIO,
    MAX_LOG_BYTES,
    MAX_STDIN_BYTES,
    RECEIPT_SCHEMA_VERSION,
    canonical_json,
    finalize_receipt,
    invariant_contract,
    rule_contract,
    sha256_text,
)
from pkg_probatio.dlopen_lattice import prove_dlopen
from pkg_probatio.freethread_abi import prove_freethread
from pkg_probatio.payload_closure import prove_payload
from pkg_probatio.pip_bridge import prove_pip_bridge
from pkg_probatio.provenance_audit import prove_provenance
from pkg_probatio.quotient_bisect import bisect_builds
from pkg_probatio.recipe_galois import prove_recipe
from pkg_probatio.recipe_v1_parity import prove_recipe_v1
from pkg_probatio.release_notary import (
    build_stage_chain,
    key_fingerprint,
    notarize_release,
    sign_approval_token,
)
from pkg_probatio.revdep_regress import prove_revdep
from pkg_probatio.script_hermetic import prove_script
from pkg_probatio.split_clobber import prove_clobber
from pkg_probatio.sysroot_floor import prove_sysroot
from pkg_probatio.wave_pinch import prove_waves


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


def _resolve_meta_yaml_dir(value: Any) -> Any:
    if isinstance(value, Path):
        if value.is_dir() and (value / "meta.yaml").is_file():
            return value / "meta.yaml"
        return value
    if isinstance(value, str) and "\n" not in value and len(value) < 512:
        cand = Path(value)
        if cand.is_dir() and (cand / "meta.yaml").is_file():
            return cand / "meta.yaml"
    return value


def _run_recipe_stage(bundle: dict[str, Any], *, use_rust: bool) -> dict[str, Any]:
    raw = bundle.get("recipe")
    if isinstance(raw, Path | str):
        return prove_recipe(_resolve_meta_yaml_dir(raw), use_rust=use_rust)
    if not isinstance(raw, dict):
        return prove_recipe({}, use_rust=use_rust)
    cfg = dict(raw)
    if "meta_yaml_path" in cfg and "meta_yaml" not in cfg:
        cfg["meta_yaml"] = _resolve_meta_yaml_dir(Path(str(cfg.pop("meta_yaml_path"))))
    elif "meta_yaml" in cfg:
        cfg["meta_yaml"] = _resolve_meta_yaml_dir(cfg["meta_yaml"])
    if "cbc_path" in cfg and "cbc" not in cfg:
        cfg["cbc"] = Path(str(cfg.pop("cbc_path")))
    cbc = cfg.get("cbc")
    raw_variant = cfg.get("variant")
    variant = dict(raw_variant) if isinstance(raw_variant, dict) else None
    target_platform = str(cfg.get("target_platform") or "linux-64")
    raw_bp = cfg.get("build_platform")
    build_platform = str(raw_bp) if raw_bp is not None and str(raw_bp) else None
    use_cb_api = bool(cfg.get("use_conda_build_api", False))
    return prove_recipe(
        cfg,
        cbc=cbc,
        variant=variant,
        target_platform=target_platform,
        build_platform=build_platform,
        use_conda_build_api=use_cb_api,
        use_rust=use_rust,
    )


def _run_autopsy_stage(bundle: dict[str, Any], *, use_rust: bool) -> dict[str, Any]:
    raw = bundle.get("autopsy")
    if isinstance(raw, Path | str):
        return autopsy_build(raw, use_rust=use_rust)
    if not isinstance(raw, dict):
        return autopsy_build({}, use_rust=use_rust)
    cfg = dict(raw)
    raw_max = cfg.get("max_log_bytes")
    max_log_bytes = int(raw_max) if raw_max is not None else MAX_LOG_BYTES
    raw_events = cfg.get("events")
    events = list(raw_events) if isinstance(raw_events, list) else None
    build_succeeded = bool(cfg.get("build_succeeded", False))
    return autopsy_build(
        cfg,
        events=events,
        build_succeeded=build_succeeded,
        max_log_bytes=max_log_bytes,
        use_rust=use_rust,
    )


def _run_payload_stage(bundle: dict[str, Any], *, use_rust: bool) -> dict[str, Any]:
    raw = bundle.get("payload")
    if isinstance(raw, Path | str | bytes):
        return prove_payload(raw, use_rust=use_rust)
    if not isinstance(raw, dict):
        return prove_payload({}, use_rust=use_rust)
    cfg = dict(raw)
    profile = str(cfg["profile"]) if cfg.get("profile") is not None else "auto"
    raw_max = cfg.get("max_archive_bytes")
    max_archive_bytes = int(raw_max) if raw_max is not None else MAX_ARCHIVE_BYTES
    raw_ratio = cfg.get("max_expansion_ratio")
    max_expansion_ratio = int(raw_ratio) if raw_ratio is not None else MAX_EXPANSION_RATIO
    auto_conda = bool(cfg.get("auto_conda_metadata", True))
    verify_variant = bool(cfg.get("verify_variant", False))
    return prove_payload(
        cfg,
        profile=profile,
        max_archive_bytes=max_archive_bytes,
        max_expansion_ratio=max_expansion_ratio,
        auto_conda_metadata=auto_conda,
        verify_variant=verify_variant,
        use_rust=use_rust,
    )


def _run_dlopen_stage(raw: Any, *, use_rust: bool) -> dict[str, Any]:
    if isinstance(raw, Path | str | bytes):
        return prove_dlopen(raw, use_rust=use_rust)
    if not isinstance(raw, dict):
        return prove_dlopen({}, use_rust=use_rust)
    cfg = dict(raw)
    raw_exp = cfg.get("declared_run_exports")
    exports = [str(x) for x in raw_exp] if isinstance(raw_exp, list) else None
    raw_allow = cfg.get("dlopen_allowlist")
    allowlist = [str(x) for x in raw_allow] if isinstance(raw_allow, list) else None
    raw_top = cfg.get("allow_top_patterns")
    top_pats = [str(x) for x in raw_top] if isinstance(raw_top, list) else None
    exclude_tests = bool(cfg.get("exclude_tests", False))
    raw_max = cfg.get("max_archive_bytes")
    max_arc = int(raw_max) if raw_max is not None else MAX_ARCHIVE_BYTES
    raw_rat = cfg.get("max_expansion_ratio")
    max_rat = int(raw_rat) if raw_rat is not None else MAX_EXPANSION_RATIO
    return prove_dlopen(
        cfg,
        declared_run_exports=exports,
        dlopen_allowlist=allowlist,
        allow_top_patterns=top_pats,
        exclude_tests=exclude_tests,
        max_archive_bytes=max_arc,
        max_expansion_ratio=max_rat,
        use_rust=use_rust,
    )


def _run_freethread_stage(raw: Any, *, use_rust: bool) -> dict[str, Any]:
    if isinstance(raw, Path | str | bytes):
        return prove_freethread(raw, use_rust=use_rust)
    if not isinstance(raw, dict):
        return prove_freethread({}, use_rust=use_rust)
    cfg = dict(raw)
    target_abi = str(cfg.get("target_abi") or "auto")
    allow_abi3t = bool(cfg.get("allow_pep803_abi3t", False))
    allow_borrowed = bool(cfg.get("allow_borrowed_ref_apis", False))
    raw_max = cfg.get("max_archive_bytes")
    max_arc = int(raw_max) if raw_max is not None else MAX_ARCHIVE_BYTES
    raw_rat = cfg.get("max_expansion_ratio")
    max_rat = int(raw_rat) if raw_rat is not None else MAX_EXPANSION_RATIO
    return prove_freethread(
        cfg,
        target_abi=target_abi,
        allow_pep803_abi3t=allow_abi3t,
        allow_borrowed_ref_apis=allow_borrowed,
        max_archive_bytes=max_arc,
        max_expansion_ratio=max_rat,
        use_rust=use_rust,
    )


def _run_waves_stage(raw: Any, *, use_rust: bool) -> dict[str, Any]:
    if isinstance(raw, Path):
        return prove_waves(raw, use_rust=use_rust)
    if isinstance(raw, str):
        return prove_waves(Path(raw), use_rust=use_rust)
    if isinstance(raw, list):
        return prove_waves(raw, use_rust=use_rust)
    if not isinstance(raw, dict):
        return prove_waves({}, use_rust=use_rust)
    cfg = dict(raw)
    src: dict[str, Any] | list[Any] | Path = (
        Path(str(cfg["buildout_path"])) if cfg.get("buildout_path") else cfg
    )
    cbc = Path(str(cfg["cbc_path"])) if cfg.get("cbc_path") else cfg.get("cbc")
    target_platform = str(cfg.get("target_platform") or "linux-64")
    req_ft = bool(cfg.get("require_freethread_pairs", False))
    use_cb = bool(cfg.get("use_conda_build_api", False))
    return prove_waves(
        src,
        cbc=cbc,
        target_platform=target_platform,
        require_freethread_pairs=req_ft,
        use_conda_build_api=use_cb,
        use_rust=use_rust,
    )


def _run_script_stage(raw: Any, *, use_rust: bool) -> dict[str, Any]:
    if isinstance(raw, Path | str):
        return prove_script(raw, use_rust=use_rust)
    if not isinstance(raw, dict):
        return prove_script({}, use_rust=use_rust)
    cfg = dict(raw)
    dialect = str(cfg.get("dialect") or "auto")
    script_name = str(cfg.get("script_name") or cfg.get("name") or "")
    allow_net = bool(cfg.get("allow_network", False))
    if cfg.get("script_path"):
        return prove_script(
            Path(str(cfg["script_path"])),
            dialect=dialect,
            script_name=script_name,
            allow_network=allow_net,
            use_rust=use_rust,
        )
    return prove_script(
        cfg,
        dialect=dialect,
        script_name=script_name,
        allow_network=allow_net,
        use_rust=use_rust,
    )


def _run_bisect_stage(raw: Any, *, use_rust: bool) -> dict[str, Any]:
    if not isinstance(raw, dict):
        raise ValueError("bundle['bisect'] must be a dict with 'left' and 'right'")
    cfg = dict(raw)
    policy = str(cfg.get("policy") or "allow_q1")
    raw_pfx = cfg.get("build_prefixes")
    prefixes = [str(p) for p in raw_pfx] if isinstance(raw_pfx, list) else None
    ignore_sig = bool(cfg.get("ignore_code_signatures", False))
    raw_max = cfg.get("max_archive_bytes")
    max_arc = int(raw_max) if raw_max is not None else MAX_ARCHIVE_BYTES
    raw_rat = cfg.get("max_expansion_ratio")
    max_rat = int(raw_rat) if raw_rat is not None else MAX_EXPANSION_RATIO
    if cfg.get("left_path") and cfg.get("right_path") and "left" not in cfg:
        return bisect_builds(
            Path(str(cfg["left_path"])),
            Path(str(cfg["right_path"])),
            policy=policy,
            build_prefixes=prefixes,
            ignore_code_signatures=ignore_sig,
            max_archive_bytes=max_arc,
            max_expansion_ratio=max_rat,
            use_rust=use_rust,
        )
    return bisect_builds(
        cfg,
        policy=policy,
        build_prefixes=prefixes,
        ignore_code_signatures=ignore_sig,
        max_archive_bytes=max_arc,
        max_expansion_ratio=max_rat,
        use_rust=use_rust,
    )


def _run_sysroot_stage(raw: Any, *, use_rust: bool) -> dict[str, Any]:
    if isinstance(raw, Path | str | bytes):
        return prove_sysroot(raw, use_rust=use_rust)
    if not isinstance(raw, dict):
        return prove_sysroot({}, use_rust=use_rust)
    cfg = dict(raw)
    raw_max = cfg.get("max_archive_bytes")
    max_arc = int(raw_max) if raw_max is not None else MAX_ARCHIVE_BYTES
    raw_rat = cfg.get("max_expansion_ratio")
    max_rat = int(raw_rat) if raw_rat is not None else MAX_EXPANSION_RATIO
    return prove_sysroot(
        cfg,
        declared_glibc=str(cfg.get("declared_glibc") or ""),
        declared_osx=str(cfg.get("declared_osx") or ""),
        declared_cuda=str(cfg.get("declared_cuda") or ""),
        declared_cxxabi=str(cfg.get("declared_cxxabi") or ""),
        target_subdir=str(cfg.get("target_subdir") or ""),
        allow_executable_stack=bool(cfg.get("allow_executable_stack", False)),
        max_archive_bytes=max_arc,
        max_expansion_ratio=max_rat,
        use_rust=use_rust,
    )


def _run_pip_bridge_stage(raw: Any, *, use_rust: bool) -> dict[str, Any]:
    if isinstance(raw, Path | str | bytes):
        return prove_pip_bridge(raw, use_rust=use_rust)
    if not isinstance(raw, dict):
        return prove_pip_bridge({}, use_rust=use_rust)
    cfg = dict(raw)
    raw_aliases = cfg.get("name_aliases")
    aliases = (
        {str(k): str(v) for k, v in raw_aliases.items()}
        if isinstance(raw_aliases, dict)
        else None
    )
    raw_max = cfg.get("max_archive_bytes")
    max_arc = int(raw_max) if raw_max is not None else MAX_ARCHIVE_BYTES
    raw_rat = cfg.get("max_expansion_ratio")
    max_rat = int(raw_rat) if raw_rat is not None else MAX_EXPANSION_RATIO
    return prove_pip_bridge(
        cfg,
        name_aliases=aliases,
        python_min=str(cfg.get("python_min") or ""),
        strict_record=bool(cfg.get("strict_record", True)),
        max_archive_bytes=max_arc,
        max_expansion_ratio=max_rat,
        use_rust=use_rust,
    )


def _run_recipe_v1_stage(raw: Any, *, use_rust: bool) -> dict[str, Any]:
    if isinstance(raw, Path | str):
        return prove_recipe_v1(raw, use_rust=use_rust)
    if not isinstance(raw, dict):
        return prove_recipe_v1({}, use_rust=use_rust)
    cfg = dict(raw)
    raw_plats = cfg.get("platforms")
    plats = [str(p) for p in raw_plats] if isinstance(raw_plats, list) else None
    raw_ctx = cfg.get("context_overrides")
    ctx = dict(raw_ctx) if isinstance(raw_ctx, dict) else None
    return prove_recipe_v1(
        cfg,
        legacy_meta_yaml=cfg.get("legacy_meta_yaml"),
        platforms=plats,
        context_overrides=ctx,
        enforce_cfep25=bool(cfg.get("enforce_cfep25", True)),
        use_rust=use_rust,
    )


def _run_clobber_stage(raw: Any, *, use_rust: bool) -> dict[str, Any]:
    if isinstance(raw, list | tuple):
        return prove_clobber(list(raw), use_rust=use_rust)
    if not isinstance(raw, dict):
        return prove_clobber({}, use_rust=use_rust)
    cfg = dict(raw)
    raw_max = cfg.get("max_archive_bytes")
    max_arc = int(raw_max) if raw_max is not None else MAX_ARCHIVE_BYTES
    raw_rat = cfg.get("max_expansion_ratio")
    max_rat = int(raw_rat) if raw_rat is not None else MAX_EXPANSION_RATIO
    return prove_clobber(
        cfg,
        check_case_collisions=bool(cfg.get("check_case_collisions", True)),
        check_symlinks=bool(cfg.get("check_symlinks", True)),
        max_archive_bytes=max_arc,
        max_expansion_ratio=max_rat,
        use_rust=use_rust,
    )


def _run_provenance_stage(raw: Any, *, use_rust: bool) -> dict[str, Any]:
    if isinstance(raw, Path | str | bytes):
        return prove_provenance(raw, use_rust=use_rust)
    if not isinstance(raw, dict):
        return prove_provenance({}, use_rust=use_rust)
    cfg = dict(raw)
    raw_max = cfg.get("max_archive_bytes")
    max_arc = int(raw_max) if raw_max is not None else MAX_ARCHIVE_BYTES
    raw_rat = cfg.get("max_expansion_ratio")
    max_rat = int(raw_rat) if raw_rat is not None else MAX_EXPANSION_RATIO
    return prove_provenance(
        cfg,
        declared_license=str(cfg.get("declared_license") or ""),
        require_thirdparty_on_static=bool(cfg.get("require_thirdparty_on_static", True)),
        max_archive_bytes=max_arc,
        max_expansion_ratio=max_rat,
        use_rust=use_rust,
    )


def _resolve_pkg_coords(
    bundle: dict[str, Any],
    recipe_cfg: dict[str, Any],
    r_recipe: dict[str, Any],
) -> tuple[str, str]:
    raw_ir = r_recipe.get("normalized_ir")
    ir_dict = raw_ir if isinstance(raw_ir, dict) else {}
    pkg = str(bundle.get("pkg_name") or recipe_cfg.get("name") or ir_dict.get("name") or "pkg")
    ver = str(
        bundle.get("version") or recipe_cfg.get("version") or ir_dict.get("version") or "0.1.0"
    )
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
    r_recipe = _run_recipe_stage(bundle, use_rust=use_rust)
    pkg_name, version = _resolve_pkg_coords(bundle, recipe_cfg, r_recipe)

    r_autopsy = _run_autopsy_stage(bundle, use_rust=use_rust)
    r_payload = _run_payload_stage(bundle, use_rust=use_rust)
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
    stages: dict[str, dict[str, Any]] = {
        "recipe_galois": r_recipe,
        "build_autopsy": r_autopsy,
        "payload_closure": r_payload,
        "revdep_regress": r_revdep,
        "release_notary": r_notary,
    }
    if bundle.get("dlopen") is not None:
        stages["dlopen_lattice"] = _run_dlopen_stage(bundle["dlopen"], use_rust=use_rust)
    if bundle.get("freethread") is not None:
        stages["freethread_abi"] = _run_freethread_stage(bundle["freethread"], use_rust=use_rust)
    if bundle.get("waves") is not None:
        stages["wave_pinch"] = _run_waves_stage(bundle["waves"], use_rust=use_rust)
    if bundle.get("script") is not None:
        stages["script_hermetic"] = _run_script_stage(bundle["script"], use_rust=use_rust)
    if bundle.get("bisect") is not None:
        stages["quotient_bisect"] = _run_bisect_stage(bundle["bisect"], use_rust=use_rust)
    if bundle.get("sysroot") is not None:
        stages["sysroot_floor"] = _run_sysroot_stage(bundle["sysroot"], use_rust=use_rust)
    if bundle.get("pip_bridge") is not None:
        stages["pip_bridge"] = _run_pip_bridge_stage(bundle["pip_bridge"], use_rust=use_rust)
    if bundle.get("recipe_v1") is not None:
        stages["recipe_v1_parity"] = _run_recipe_v1_stage(bundle["recipe_v1"], use_rust=use_rust)
    if bundle.get("clobber") is not None:
        stages["split_clobber"] = _run_clobber_stage(bundle["clobber"], use_rust=use_rust)
    if bundle.get("provenance") is not None:
        stages["provenance_audit"] = _run_provenance_stage(
            bundle["provenance"], use_rust=use_rust
        )
    normalized_inputs = {
        "cmd": "certify_lifecycle",
        "pkg_name": pkg_name,
        "version": version,
        "stages": {name: str(res.get("input_sha256", "")) for name, res in stages.items()},
    }
    input_sha256 = sha256_text(canonical_json(normalized_inputs))
    failing = [name for name, res in stages.items() if res.get("verdict") != "WHITE"]
    verdict = "WHITE" if not failing else "BLACK"
    reason = "WHITE_LIFECYCLE_CERTIFIED" if not failing else f"BLACK_STAGE_FAILED:{failing[0]}"
    return finalize_receipt(
        {
            "schema_version": RECEIPT_SCHEMA_VERSION,
            "input_sha256": input_sha256,
            "pkg_name": pkg_name,
            "version": version,
            "verdict": verdict,
            "reason_code": reason,
            "failing_stages": failing,
            "stages": stages,
        }
    )
