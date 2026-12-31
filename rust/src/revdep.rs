//! Sterile-install shadow-import blocker and 5-plane reverse-dependency SemVer bisimulator.

use std::collections::{BTreeMap, BTreeSet};

use crate::json::{as_arr, as_bool, as_int, as_str, as_str_vec, to_canonical_json, JsonVal};
use crate::sha256::sha256_hex;

pub const RECEIPT_SCHEMA_VERSION: &str = "probatio-receipt/v2";

fn clean_prefix(p: &str) -> String {
    let norm = p.replace('\\', "/");
    if norm == "/" {
        norm
    } else {
        norm.trim_end_matches('/').to_string()
    }
}

fn path_is_within(candidate: &str, root: &str) -> bool {
    let c = clean_prefix(candidate);
    let r = clean_prefix(root);
    if c.is_empty() || r.is_empty() {
        return false;
    }
    c == r || c.starts_with(&format!("{r}/"))
}

fn make_break_record(
    consumer_id: &str,
    plane: &str,
    item: &str,
    expected: &str,
    observed: &str,
) -> JsonVal {
    let mut m = BTreeMap::new();
    m.insert(
        "consumer_id".to_string(),
        JsonVal::Str(consumer_id.to_string()),
    );
    m.insert("plane".to_string(), JsonVal::Str(plane.to_string()));
    m.insert("item".to_string(), JsonVal::Str(item.to_string()));
    m.insert("expected".to_string(), JsonVal::Str(expected.to_string()));
    m.insert("observed".to_string(), JsonVal::Str(observed.to_string()));
    JsonVal::Obj(m)
}

fn get_sub_obj<'a>(
    obj: &'a BTreeMap<String, JsonVal>,
    key: &str,
) -> Option<&'a BTreeMap<String, JsonVal>> {
    match obj.get(key) {
        Some(JsonVal::Obj(m)) => Some(m),
        _ => None,
    }
}

fn diff_abi_plane(
    consumer: &str,
    req: &BTreeMap<String, JsonVal>,
    cand: &BTreeMap<String, JsonVal>,
    breaks: &mut Vec<JsonVal>,
) {
    let req_soname = as_str(req, "soname");
    let cand_soname = as_str(cand, "soname");
    if !req_soname.is_empty() && req_soname != cand_soname {
        breaks.push(make_break_record(
            consumer,
            "abi",
            "soname",
            req_soname,
            cand_soname,
        ));
    }
    let Some(req_syms) = get_sub_obj(req, "symbols") else {
        return;
    };
    let empty = BTreeMap::new();
    let cand_syms = get_sub_obj(cand, "symbols").unwrap_or(&empty);
    for (sym, rval) in req_syms {
        let JsonVal::Obj(rm) = rval else {
            continue;
        };
        let Some(JsonVal::Obj(cm)) = cand_syms.get(sym) else {
            breaks.push(make_break_record(consumer, "abi", sym, "present", "missing"));
            continue;
        };
        compare_abi_symbol(consumer, sym, rm, cm, breaks);
    }
}

fn compare_abi_symbol(
    consumer: &str,
    sym: &str,
    rm: &BTreeMap<String, JsonVal>,
    cm: &BTreeMap<String, JsonVal>,
    breaks: &mut Vec<JsonVal>,
) {
    let r_sz = as_int(rm, "size", -1);
    let c_sz = as_int(cm, "size", -1);
    if r_sz >= 0 && r_sz != c_sz {
        breaks.push(make_break_record(
            consumer,
            "abi",
            &format!("{sym}:st_size"),
            &r_sz.to_string(),
            &c_sz.to_string(),
        ));
    }
    for field in ["binding", "sym_type", "verdef"] {
        let rv = as_str(rm, field);
        let cv = as_str(cm, field);
        if !rv.is_empty() && rv != cv {
            breaks.push(make_break_record(
                consumer,
                "abi",
                &format!("{sym}:{field}"),
                rv,
                cv,
            ));
        }
    }
}

fn diff_cli_plane(
    consumer: &str,
    req: &BTreeMap<String, JsonVal>,
    cand: &BTreeMap<String, JsonVal>,
    breaks: &mut Vec<JsonVal>,
) {
    let Some(req_cmds) = get_sub_obj(req, "commands") else {
        return;
    };
    let empty = BTreeMap::new();
    let cand_cmds = get_sub_obj(cand, "commands").unwrap_or(&empty);
    for (cmd, rval) in req_cmds {
        let JsonVal::Obj(rm) = rval else {
            continue;
        };
        let Some(JsonVal::Obj(cm)) = cand_cmds.get(cmd) else {
            breaks.push(make_break_record(consumer, "cli", cmd, "present", "missing"));
            continue;
        };
        let c_flags: BTreeSet<String> = as_str_vec(cm, "flags").into_iter().collect();
        for fl in as_str_vec(rm, "flags") {
            if !c_flags.contains(&fl) {
                breaks.push(make_break_record(
                    consumer,
                    "cli",
                    &format!("{cmd}:{fl}"),
                    "supported",
                    "removed",
                ));
            }
        }
        if let Some(r_codes) = get_sub_obj(rm, "exit_codes") {
            let c_codes = get_sub_obj(cm, "exit_codes").unwrap_or(&empty);
            for (k, rv) in r_codes {
                if c_codes.get(k) != Some(rv) {
                    breaks.push(make_break_record(
                        consumer,
                        "cli",
                        &format!("{cmd}:exit:{k}"),
                        &to_canonical_json(rv),
                        &c_codes
                            .get(k)
                            .map(to_canonical_json)
                            .unwrap_or_else(|| "missing".to_string()),
                    ));
                }
            }
        }
    }
}

fn diff_kv_map(
    consumer: &str,
    plane: &str,
    prefix: &str,
    req_map: &BTreeMap<String, JsonVal>,
    cand_map: &BTreeMap<String, JsonVal>,
    breaks: &mut Vec<JsonVal>,
) {
    for (k, rv) in req_map {
        let item_name = if prefix.is_empty() {
            k.clone()
        } else {
            format!("{prefix}:{k}")
        };
        match cand_map.get(k) {
            None => breaks.push(make_break_record(
                consumer,
                plane,
                &item_name,
                &to_canonical_json(rv),
                "missing",
            )),
            Some(cv) if cv != rv => breaks.push(make_break_record(
                consumer,
                plane,
                &item_name,
                &to_canonical_json(rv),
                &to_canonical_json(cv),
            )),
            Some(_) => {}
        }
    }
}

fn diff_pkgconfig_cmake_plane(
    consumer: &str,
    req: &BTreeMap<String, JsonVal>,
    cand: &BTreeMap<String, JsonVal>,
    breaks: &mut Vec<JsonVal>,
) {
    let c_targets: BTreeSet<String> = as_str_vec(cand, "cmake_targets").into_iter().collect();
    for t in as_str_vec(req, "cmake_targets") {
        if !c_targets.contains(&t) {
            breaks.push(make_break_record(
                consumer,
                "pkgconfig_cmake",
                &format!("cmake:{t}"),
                "present",
                "missing",
            ));
        }
    }
    let Some(req_pcs) = get_sub_obj(req, "pkgconfig") else {
        return;
    };
    let empty = BTreeMap::new();
    let cand_pcs = get_sub_obj(cand, "pkgconfig").unwrap_or(&empty);
    for (pc, rval) in req_pcs {
        let JsonVal::Obj(rm) = rval else {
            continue;
        };
        let Some(JsonVal::Obj(cm)) = cand_pcs.get(pc) else {
            breaks.push(make_break_record(
                consumer,
                "pkgconfig_cmake",
                &format!("pc:{pc}"),
                "present",
                "missing",
            ));
            continue;
        };
        for list_key in ["libs", "cflags"] {
            let c_set: BTreeSet<String> = as_str_vec(cm, list_key).into_iter().collect();
            for flag in as_str_vec(rm, list_key) {
                if !c_set.contains(&flag) {
                    breaks.push(make_break_record(
                        consumer,
                        "pkgconfig_cmake",
                        &format!("pc:{pc}:{list_key}:{flag}"),
                        "present",
                        "missing",
                    ));
                }
            }
        }
        if let Some(rvars) = get_sub_obj(rm, "variables") {
            let cvars = get_sub_obj(cm, "variables").unwrap_or(&empty);
            diff_kv_map(
                consumer,
                "pkgconfig_cmake",
                &format!("pc:{pc}:var"),
                rvars,
                cvars,
                breaks,
            );
        }
    }
}

fn diff_5planes(
    consumer: &str,
    req: &BTreeMap<String, JsonVal>,
    cand: &BTreeMap<String, JsonVal>,
) -> Vec<JsonVal> {
    let empty = BTreeMap::new();
    let mut breaks = Vec::new();
    if let Some(r_abi) = get_sub_obj(req, "abi") {
        diff_abi_plane(
            consumer,
            r_abi,
            get_sub_obj(cand, "abi").unwrap_or(&empty),
            &mut breaks,
        );
    }
    if let Some(r_cli) = get_sub_obj(req, "cli") {
        diff_cli_plane(
            consumer,
            r_cli,
            get_sub_obj(cand, "cli").unwrap_or(&empty),
            &mut breaks,
        );
    }
    if let Some(r_api) = get_sub_obj(req, "api") {
        if let Some(rexp) = get_sub_obj(r_api, "exports") {
            let cexp = get_sub_obj(cand, "api")
                .and_then(|m| get_sub_obj(m, "exports"))
                .unwrap_or(&empty);
            diff_kv_map(consumer, "api", "", rexp, cexp, &mut breaks);
        }
    }
    if let Some(r_pc) = get_sub_obj(req, "pkgconfig_cmake") {
        diff_pkgconfig_cmake_plane(
            consumer,
            r_pc,
            get_sub_obj(cand, "pkgconfig_cmake").unwrap_or(&empty),
            &mut breaks,
        );
    }
    if let Some(r_ep) = get_sub_obj(req, "entrypoints") {
        let c_ep = get_sub_obj(cand, "entrypoints").unwrap_or(&empty);
        for (grp, rval) in r_ep {
            if let JsonVal::Obj(rm) = rval {
                let cm = get_sub_obj(c_ep, grp).unwrap_or(&empty);
                diff_kv_map(consumer, "entrypoints", grp, rm, cm, &mut breaks);
            }
        }
    }
    breaks
}

fn finalize_revdep(
    verdict: &str,
    reason_code: &str,
    breaks: Vec<JsonVal>,
    witness: BTreeMap<String, JsonVal>,
    input_sha256: &str,
) -> JsonVal {
    let mut out = BTreeMap::new();
    out.insert(
        "schema_version".to_string(),
        JsonVal::Str(RECEIPT_SCHEMA_VERSION.to_string()),
    );
    out.insert(
        "input_sha256".to_string(),
        JsonVal::Str(input_sha256.to_string()),
    );
    out.insert("ok".to_string(), JsonVal::Bool(true));
    out.insert("verdict".to_string(), JsonVal::Str(verdict.to_string()));
    out.insert(
        "reason_code".to_string(),
        JsonVal::Str(reason_code.to_string()),
    );
    out.insert("breaks".to_string(), JsonVal::Arr(breaks));
    out.insert("witness".to_string(), JsonVal::Obj(witness));
    let canonical = to_canonical_json(&JsonVal::Obj(out.clone()));
    let receipt = sha256_hex(canonical.as_bytes());
    out.insert("receipt_sha256".to_string(), JsonVal::Str(receipt));
    JsonVal::Obj(out)
}

fn inspect_trace_entry(
    m: &BTreeMap<String, JsonVal>,
    src_real: &str,
    inst_real: &str,
) -> Result<(bool, i64), BTreeMap<String, JsonVal>> {
    let source = as_str(m, "source");
    let raw = as_str(m, "raw");
    let real = as_str(m, "real");
    if source == "pth_exec_hook" || (!src_real.is_empty() && path_is_within(real, src_real)) {
        let mut w = BTreeMap::new();
        w.insert("source".to_string(), JsonVal::Str(source.to_string()));
        w.insert("raw".to_string(), JsonVal::Str(raw.to_string()));
        w.insert("real".to_string(), JsonVal::Str(real.to_string()));
        return Err(w);
    }
    if source == "resolved_file" {
        let touch = i64::from(!inst_real.is_empty() && path_is_within(real, inst_real));
        return Ok((true, touch));
    }
    Ok((false, 0))
}

pub fn handle_prove_revdep(obj: &BTreeMap<String, JsonVal>) -> JsonVal {
    let input_sha256 = sha256_hex(to_canonical_json(&JsonVal::Obj(obj.clone())).as_bytes());
    let src_real = as_str(obj, "source_dir_real");
    let inst_real = as_str(obj, "installed_prefix_real");
    let mut inst_touches: i64 = 0;
    let mut has_resolved_trace = false;
    for item in as_arr(obj, "trace_paths") {
        if let JsonVal::Obj(m) = item {
            match inspect_trace_entry(m, src_real, inst_real) {
                Ok((is_res, touch)) => {
                    has_resolved_trace |= is_res;
                    inst_touches += touch;
                }
                Err(w) => {
                    return finalize_revdep(
                        "BLACK",
                        "BLACK_SHADOW_IMPORT",
                        Vec::new(),
                        w,
                        &input_sha256,
                    );
                }
            }
        }
    }
    let need_touch = has_resolved_trace || as_bool(obj, "require_installed_touch", false);
    if !inst_real.is_empty() && need_touch && inst_touches == 0 {
        let mut w = BTreeMap::new();
        w.insert(
            "installed_prefix_real".to_string(),
            JsonVal::Str(inst_real.to_string()),
        );
        return finalize_revdep(
            "BLACK",
            "BLACK_UNTOUCHED_INSTALLED_PREFIX",
            Vec::new(),
            w,
            &input_sha256,
        );
    }
    evaluate_surface_bisimulation(obj, inst_touches, &input_sha256)
}

fn evaluate_surface_bisimulation(
    obj: &BTreeMap<String, JsonVal>,
    inst_touches: i64,
    input_sha256: &str,
) -> JsonVal {
    let empty = BTreeMap::new();
    let prev = get_sub_obj(obj, "prev_surface").unwrap_or(&empty);
    let cand = get_sub_obj(obj, "cand_surface").unwrap_or(&empty);
    let bump = {
        let b = as_str(obj, "semver_bump");
        if b.is_empty() { "minor" } else { b }
    };
    let enforce_on_major = as_bool(obj, "enforce_revdeps_on_major", false);
    let mut revdep_breaks = Vec::new();
    for item in as_arr(obj, "revdeps") {
        if let JsonVal::Obj(m) = item {
            let cid = as_str(m, "consumer_id");
            let demands = get_sub_obj(m, "demands").unwrap_or(&empty);
            revdep_breaks.extend(diff_5planes(cid, demands, cand));
        }
    }
    if !revdep_breaks.is_empty() && (bump != "major" || enforce_on_major) {
        let mut w = BTreeMap::new();
        w.insert(
            "semver_bump".to_string(),
            JsonVal::Str(bump.to_string()),
        );
        w.insert(
            "break_count".to_string(),
            JsonVal::Int(revdep_breaks.len() as i64),
        );
        return finalize_revdep(
            "BLACK",
            "BLACK_REVDEP_CONTRACT_BREAK",
            revdep_breaks,
            w,
            input_sha256,
        );
    }
    let self_breaks = diff_5planes("self_semver", prev, cand);
    if !self_breaks.is_empty() && bump != "major" {
        let mut w = BTreeMap::new();
        w.insert(
            "semver_bump".to_string(),
            JsonVal::Str(bump.to_string()),
        );
        w.insert(
            "break_count".to_string(),
            JsonVal::Int(self_breaks.len() as i64),
        );
        return finalize_revdep(
            "BLACK",
            "BLACK_SEMVER_SURFACE_REGRESSION",
            self_breaks,
            w,
            input_sha256,
        );
    }
    let mut w = BTreeMap::new();
    w.insert(
        "installed_touches".to_string(),
        JsonVal::Int(inst_touches),
    );
    w.insert(
        "semver_bump".to_string(),
        JsonVal::Str(bump.to_string()),
    );
    finalize_revdep(
        "WHITE",
        "WHITE_STERILE_REVDEP_PROVEN",
        Vec::new(),
        w,
        input_sha256,
    )
}
