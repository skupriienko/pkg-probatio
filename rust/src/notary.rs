//! Anti-backdoor VCS-vs-tarball Merkle parity & Roman-Canon Probatio Plena 8-stage release notary.

use std::collections::BTreeMap;

use crate::json::{as_arr, as_bool, as_int, as_str, to_canonical_json, JsonVal};
use crate::sha256::{constant_time_eq, hex_decode, hmac_sha256_hex, sha256_hex};

pub const RECEIPT_SCHEMA_VERSION: &str = "probatio-receipt/v2";

pub const CANONICAL_STAGES: [&str; 8] = [
    "RECIPE_SOLVED",
    "ENV_ISOLATED",
    "BUILD_CLEAN",
    "PAYLOAD_RELOCATED",
    "STERILE_REVDEP_GREEN",
    "VCS_TARBALL_PARITY",
    "REVIEW_APPROVED",
    "CHANNEL_DISTRIBUTED",
];

const SAFE_DECLARATIVE_METADATA: [&str; 3] = [
    "PKG-INFO",
    ".git_archival.txt",
    ".cargo_vcs_info.json",
];

#[derive(Clone, Debug)]
struct TreeEntry {
    path: String,
    sha256: String,
    sample: Vec<u8>,
    size: i64,
    is_binary: bool,
}

fn normalize_rel_path(p: &str) -> String {
    let slash = p.replace('\\', "/");
    let stripped = slash.strip_prefix("./").unwrap_or(&slash);
    stripped.trim_matches('/').to_string()
}

fn compose_pair(base: char, comb: char) -> Option<char> {
    match (base, comb) {
        ('A', '\u{0300}') => Some('\u{00C0}'),
        ('A', '\u{0301}') => Some('\u{00C1}'),
        ('A', '\u{0302}') => Some('\u{00C2}'),
        ('A', '\u{0303}') => Some('\u{00C3}'),
        ('A', '\u{0308}') => Some('\u{00C4}'),
        ('A', '\u{030A}') => Some('\u{00C5}'),
        ('C', '\u{0327}') => Some('\u{00C7}'),
        ('E', '\u{0300}') => Some('\u{00C8}'),
        ('E', '\u{0301}') => Some('\u{00C9}'),
        ('E', '\u{0302}') => Some('\u{00CA}'),
        ('E', '\u{0308}') => Some('\u{00CB}'),
        ('I', '\u{0300}') => Some('\u{00CC}'),
        ('I', '\u{0301}') => Some('\u{00CD}'),
        ('I', '\u{0302}') => Some('\u{00CE}'),
        ('I', '\u{0308}') => Some('\u{00CF}'),
        ('N', '\u{0303}') => Some('\u{00D1}'),
        ('O', '\u{0300}') => Some('\u{00D2}'),
        ('O', '\u{0301}') => Some('\u{00D3}'),
        ('O', '\u{0302}') => Some('\u{00D4}'),
        ('O', '\u{0303}') => Some('\u{00D5}'),
        ('O', '\u{0308}') => Some('\u{00D6}'),
        ('U', '\u{0300}') => Some('\u{00D9}'),
        ('U', '\u{0301}') => Some('\u{00DA}'),
        ('U', '\u{0302}') => Some('\u{00DB}'),
        ('U', '\u{0308}') => Some('\u{00DC}'),
        ('Y', '\u{0301}') => Some('\u{00DD}'),
        _ => compose_pair_lower(base, comb),
    }
}

fn compose_pair_lower(base: char, comb: char) -> Option<char> {
    match (base, comb) {
        ('a', '\u{0300}') => Some('\u{00E0}'),
        ('a', '\u{0301}') => Some('\u{00E1}'),
        ('a', '\u{0302}') => Some('\u{00E2}'),
        ('a', '\u{0303}') => Some('\u{00E3}'),
        ('a', '\u{0308}') => Some('\u{00E4}'),
        ('a', '\u{030A}') => Some('\u{00E5}'),
        ('c', '\u{0327}') => Some('\u{00E7}'),
        ('e', '\u{0300}') => Some('\u{00E8}'),
        ('e', '\u{0301}') => Some('\u{00E9}'),
        ('e', '\u{0302}') => Some('\u{00EA}'),
        ('e', '\u{0308}') => Some('\u{00EB}'),
        ('i', '\u{0300}') => Some('\u{00EC}'),
        ('i', '\u{0301}') => Some('\u{00ED}'),
        ('i', '\u{0302}') => Some('\u{00EE}'),
        ('i', '\u{0308}') => Some('\u{00EF}'),
        ('n', '\u{0303}') => Some('\u{00F1}'),
        ('o', '\u{0300}') => Some('\u{00F2}'),
        ('o', '\u{0301}') => Some('\u{00F3}'),
        ('o', '\u{0302}') => Some('\u{00F4}'),
        ('o', '\u{0303}') => Some('\u{00F5}'),
        ('o', '\u{0308}') => Some('\u{00F6}'),
        ('u', '\u{0300}') => Some('\u{00F9}'),
        ('u', '\u{0301}') => Some('\u{00FA}'),
        ('u', '\u{0302}') => Some('\u{00FB}'),
        ('u', '\u{0308}') => Some('\u{00FC}'),
        ('y', '\u{0301}') => Some('\u{00FD}'),
        ('y', '\u{0308}') => Some('\u{00FF}'),
        _ => None,
    }
}

pub fn to_nfc_approx(s: &str) -> String {
    let mut out: Vec<char> = Vec::with_capacity(s.len());
    for ch in s.chars() {
        if let Some(&prev) = out.last() {
            if let Some(composed) = compose_pair(prev, ch) {
                out.pop();
                out.push(composed);
                continue;
            }
        }
        out.push(ch);
    }
    out.into_iter().collect()
}

pub fn to_casefold_nfc(s: &str) -> String {
    let nfc = to_nfc_approx(s);
    let mut folded = String::with_capacity(nfc.len());
    for ch in nfc.chars() {
        if ch == '\u{00DF}' {
            folded.push_str("ss");
        } else {
            for lc in ch.to_lowercase() {
                folded.push(lc);
            }
        }
    }
    to_nfc_approx(&folded)
}

fn check_tarball_collisions(entries: &[TreeEntry]) -> Option<BTreeMap<String, JsonVal>> {
    let mut seen_raw: BTreeMap<String, String> = BTreeMap::new();
    let mut seen_nfc: BTreeMap<String, String> = BTreeMap::new();
    let mut seen_fold: BTreeMap<String, String> = BTreeMap::new();
    for e in entries {
        if let Some(first) = seen_raw.get(&e.path) {
            return Some(collision_witness(first, &e.path, "DUPLICATE"));
        }
        seen_raw.insert(e.path.clone(), e.path.clone());
        let nfc = to_nfc_approx(&e.path);
        if let Some(first) = seen_nfc.get(&nfc) {
            return Some(collision_witness(first, &e.path, "UNICODE_NFC"));
        }
        seen_nfc.insert(nfc, e.path.clone());
        let fold = to_casefold_nfc(&e.path);
        if let Some(first) = seen_fold.get(&fold) {
            return Some(collision_witness(first, &e.path, "CASEFOLD"));
        }
        seen_fold.insert(fold, e.path.clone());
    }
    None
}

fn collision_witness(first: &str, second: &str, kind: &str) -> BTreeMap<String, JsonVal> {
    let mut w = BTreeMap::new();
    w.insert("first_path".to_string(), JsonVal::Str(first.to_string()));
    w.insert(
        "colliding_path".to_string(),
        JsonVal::Str(second.to_string()),
    );
    w.insert("collision_kind".to_string(), JsonVal::Str(kind.to_string()));
    w
}

fn is_safe_declarative_metadata(path: &str) -> bool {
    let base = path.rsplit('/').next().unwrap_or(path);
    SAFE_DECLARATIVE_METADATA.contains(&base)
}

fn first_diff_offset(a: &[u8], b: &[u8]) -> i64 {
    let min_len = a.len().min(b.len());
    for i in 0..min_len {
        if a[i] != b[i] {
            return i as i64;
        }
    }
    min_len as i64
}

fn compute_merkle_root(entries: &[TreeEntry]) -> String {
    let mut sorted: Vec<(&str, &str)> = entries
        .iter()
        .map(|e| (e.path.as_str(), e.sha256.as_str()))
        .collect();
    sorted.sort_unstable();
    let mut buf = String::new();
    for (p, h) in sorted {
        buf.push_str(p);
        buf.push(':');
        buf.push_str(h);
        buf.push('\n');
    }
    sha256_hex(buf.as_bytes())
}

fn parse_entries(obj: &BTreeMap<String, JsonVal>, key: &str) -> Result<Vec<TreeEntry>, String> {
    let mut out = Vec::new();
    for item in as_arr(obj, key) {
        if let JsonVal::Obj(m) = item {
            let sample = hex_decode(as_str(m, "sample_hex"))?;
            let is_bin = as_bool(m, "is_binary", false) || sample.contains(&0);
            out.push(TreeEntry {
                path: normalize_rel_path(as_str(m, "path")),
                sha256: as_str(m, "sha256").to_string(),
                sample,
                size: as_int(m, "size", 0),
                is_binary: is_bin,
            });
        }
    }
    Ok(out)
}

fn parse_attested_map(obj: &BTreeMap<String, JsonVal>) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    if let Some(JsonVal::Obj(m)) = obj.get("attested_codegen") {
        for (k, v) in m {
            if let JsonVal::Str(sv) = v {
                out.insert(normalize_rel_path(k), sv.clone());
            }
        }
    }
    out
}

fn channel_rank(ch: &str) -> Option<i32> {
    match ch {
        "local" => Some(0),
        "staging" => Some(1),
        "rc" => Some(2),
        "stable" => Some(3),
        _ => None,
    }
}

fn finalize_notary(
    verdict: &str,
    reason_code: &str,
    vcs_root: &str,
    tar_root: &str,
    chain_head: &str,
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
    out.insert(
        "vcs_merkle_root".to_string(),
        JsonVal::Str(vcs_root.to_string()),
    );
    out.insert(
        "tarball_merkle_root".to_string(),
        JsonVal::Str(tar_root.to_string()),
    );
    out.insert(
        "chain_head_h8".to_string(),
        JsonVal::Str(chain_head.to_string()),
    );
    out.insert("witness".to_string(), JsonVal::Obj(witness));
    let canonical = to_canonical_json(&JsonVal::Obj(out.clone()));
    let receipt = sha256_hex(canonical.as_bytes());
    out.insert("receipt_sha256".to_string(), JsonVal::Str(receipt));
    JsonVal::Obj(out)
}

pub fn handle_notarize_release(obj: &BTreeMap<String, JsonVal>) -> JsonVal {
    let input_sha256 = sha256_hex(to_canonical_json(&JsonVal::Obj(obj.clone())).as_bytes());
    let vcs_entries = match parse_entries(obj, "vcs_entries") {
        Ok(v) => v,
        Err(e) => {
            let mut w = BTreeMap::new();
            w.insert("error".to_string(), JsonVal::Str(e));
            return finalize_notary(
                "BLACK",
                "BLACK_MALFORMED_NOTARY_IR",
                "",
                "",
                "",
                w,
                &input_sha256,
            );
        }
    };
    let tar_entries = match parse_entries(obj, "tarball_entries") {
        Ok(v) => v,
        Err(e) => {
            let mut w = BTreeMap::new();
            w.insert("error".to_string(), JsonVal::Str(e));
            return finalize_notary(
                "BLACK",
                "BLACK_MALFORMED_NOTARY_IR",
                "",
                "",
                "",
                w,
                &input_sha256,
            );
        }
    };
    if let Some(cw) = check_tarball_collisions(&tar_entries) {
        return finalize_notary(
            "BLACK",
            "BLACK_ARCHIVE_PATH_COLLISION",
            "",
            "",
            "",
            cw,
            &input_sha256,
        );
    }
    let vcs_root = compute_merkle_root(&vcs_entries);
    let tar_root = compute_merkle_root(&tar_entries);
    let attested = parse_attested_map(obj);
    if let Some(pw) = check_vcs_tarball_parity(&vcs_entries, &tar_entries, &attested) {
        return finalize_notary(
            "BLACK",
            "BLACK_XZ_TARBALL_PARITY_DIVERGENCE",
            &vcs_root,
            &tar_root,
            "",
            pw,
            &input_sha256,
        );
    }
    verify_chain_and_quorum(obj, &vcs_root, &tar_root, &input_sha256)
}

fn check_vcs_tarball_parity(
    vcs_entries: &[TreeEntry],
    tar_entries: &[TreeEntry],
    attested: &BTreeMap<String, String>,
) -> Option<BTreeMap<String, JsonVal>> {
    let vcs_map: BTreeMap<&str, &TreeEntry> =
        vcs_entries.iter().map(|e| (e.path.as_str(), e)).collect();
    for te in tar_entries {
        if attested.get(&te.path) == Some(&te.sha256) {
            continue;
        }
        match vcs_map.get(te.path.as_str()) {
            None => {
                if !te.is_binary && is_safe_declarative_metadata(&te.path) {
                    continue;
                }
                let kind = if te.is_binary {
                    "TARBALL_ONLY_BINARY_BLOB"
                } else {
                    "TARBALL_ONLY_UNALLOWLISTED_FILE"
                };
                return Some(parity_witness(&te.path, kind, 0, "MISSING", &te.sha256));
            }
            Some(ve) if ve.sha256 != te.sha256 => {
                let off = first_diff_offset(&ve.sample, &te.sample);
                let _ = (ve.size, te.size);
                return Some(parity_witness(
                    &te.path,
                    "BYTE_DIVERGENCE_FROM_VCS",
                    off,
                    &ve.sha256,
                    &te.sha256,
                ));
            }
            Some(_) => {}
        }
    }
    None
}

fn parity_witness(
    path: &str,
    kind: &str,
    offset: i64,
    vcs_sha: &str,
    tar_sha: &str,
) -> BTreeMap<String, JsonVal> {
    let mut w = BTreeMap::new();
    w.insert("tarball_path".to_string(), JsonVal::Str(path.to_string()));
    w.insert(
        "discrepancy_kind".to_string(),
        JsonVal::Str(kind.to_string()),
    );
    w.insert(
        "first_divergent_byte_offset".to_string(),
        JsonVal::Int(offset),
    );
    w.insert("vcs_sha256".to_string(), JsonVal::Str(vcs_sha.to_string()));
    w.insert(
        "tarball_sha256".to_string(),
        JsonVal::Str(tar_sha.to_string()),
    );
    w
}

fn verify_stage_links(links: &[JsonVal]) -> Result<(String, String), BTreeMap<String, JsonVal>> {
    if links.len() != 8 {
        let mut w = BTreeMap::new();
        w.insert("observed_stages".to_string(), JsonVal::Int(links.len() as i64));
        w.insert("reason".to_string(), JsonVal::Str("MISSING_RECEIPT".to_string()));
        return Err(w);
    }
    let mut prev_h = "0".repeat(64);
    let mut h7 = String::new();
    for (idx, item) in links.iter().enumerate() {
        let JsonVal::Obj(m) = item else {
            let mut w = BTreeMap::new();
            w.insert("stage_index".to_string(), JsonVal::Int(idx as i64));
            return Err(w);
        };
        let stage = as_str(m, "stage");
        let payload = as_str(m, "payload_sha256");
        let chain_hash = as_str(m, "chain_hash");
        if stage != CANONICAL_STAGES[idx] || payload.is_empty() {
            let mut w = BTreeMap::new();
            w.insert("stage".to_string(), JsonVal::Str(CANONICAL_STAGES[idx].to_string()));
            w.insert("reason".to_string(), JsonVal::Str("MISSING_RECEIPT".to_string()));
            return Err(w);
        }
        let expected = sha256_hex(format!("{prev_h}|{stage}|{payload}").as_bytes());
        if expected != chain_hash {
            let mut w = BTreeMap::new();
            w.insert("stage".to_string(), JsonVal::Str(stage.to_string()));
            w.insert(
                "reason".to_string(),
                JsonVal::Str("HASH_CHAIN_MISMATCH".to_string()),
            );
            return Err(w);
        }
        if idx == 6 {
            h7 = expected.clone();
        }
        prev_h = expected;
    }
    Ok((h7, prev_h))
}

fn verify_chain_and_quorum(
    obj: &BTreeMap<String, JsonVal>,
    vcs_root: &str,
    tar_root: &str,
    input_sha256: &str,
) -> JsonVal {
    let (h7, h8) = match verify_stage_links(as_arr(obj, "stage_links")) {
        Ok(pair) => pair,
        Err(w) => {
            return finalize_notary(
                "BLACK",
                "BLACK_PROBATIO_CHAIN_BROKEN",
                vcs_root,
                tar_root,
                "",
                w,
                input_sha256,
            )
        }
    };
    let Some(JsonVal::Obj(ap)) = obj.get("approval") else {
        let mut w = BTreeMap::new();
        w.insert("reason".to_string(), JsonVal::Str("missing approval".to_string()));
        return finalize_notary(
            "BLACK",
            "BLACK_PROBATIO_CHAIN_BROKEN",
            vcs_root,
            tar_root,
            &h8,
            w,
            input_sha256,
        );
    };
    let builder_id = as_str(ap, "builder_id");
    let approver_id = as_str(ap, "approver_id");
    let builder_fp = as_str(ap, "builder_key_fp");
    let approver_fp = as_str(ap, "approver_key_fp");
    if builder_id.is_empty()
        || approver_id.is_empty()
        || builder_fp.is_empty()
        || approver_fp.is_empty()
        || builder_id == approver_id
        || builder_fp == approver_fp
    {
        let mut w = BTreeMap::new();
        w.insert("builder_id".to_string(), JsonVal::Str(builder_id.to_string()));
        w.insert("approver_id".to_string(), JsonVal::Str(approver_id.to_string()));
        w.insert(
            "reason".to_string(),
            JsonVal::Str("SELF_APPROVAL_PROBATIO_SEMIPLENA".to_string()),
        );
        return finalize_notary(
            "BLACK",
            "BLACK_SELF_APPROVAL_PROBATIO_SEMIPLENA",
            vcs_root,
            tar_root,
            &h8,
            w,
            input_sha256,
        );
    }
    check_channel_and_token(obj, ap, vcs_root, tar_root, &h7, &h8, input_sha256)
}

fn check_channel_and_token(
    obj: &BTreeMap<String, JsonVal>,
    ap: &BTreeMap<String, JsonVal>,
    vcs_root: &str,
    tar_root: &str,
    h7: &str,
    h8: &str,
    input_sha256: &str,
) -> JsonVal {
    let src_ch = as_str(ap, "src_channel");
    let dst_ch = as_str(ap, "dst_channel");
    match (channel_rank(src_ch), channel_rank(dst_ch)) {
        (Some(sr), Some(dr)) if sr < dr => {}
        _ => {
            let mut w = BTreeMap::new();
            w.insert("src_channel".to_string(), JsonVal::Str(src_ch.to_string()));
            w.insert("dst_channel".to_string(), JsonVal::Str(dst_ch.to_string()));
            return finalize_notary(
                "BLACK",
                "BLACK_CHANNEL_DOWNGRADE",
                vcs_root,
                tar_root,
                h8,
                w,
                input_sha256,
            );
        }
    }
    let expiry = as_int(ap, "expiry_epoch", 0);
    let now = as_int(ap, "now_epoch", 0);
    if now > expiry {
        let mut w = BTreeMap::new();
        w.insert("expiry_epoch".to_string(), JsonVal::Int(expiry));
        w.insert("now_epoch".to_string(), JsonVal::Int(now));
        return finalize_notary(
            "BLACK",
            "BLACK_EXPIRED_APPROVAL_TOKEN",
            vcs_root,
            tar_root,
            h8,
            w,
            input_sha256,
        );
    }
    let msg = format!(
        "{}|{}|{}|{}|{}|{}|{}|{}|{}",
        as_str(obj, "pkg_name"),
        as_str(obj, "version"),
        as_str(obj, "artifact_sha256"),
        h7,
        src_ch,
        dst_ch,
        expiry,
        as_str(ap, "approver_id"),
        as_str(ap, "approver_key_fp")
    );
    let expected_sig = hmac_sha256_hex(as_str(ap, "secret_key").as_bytes(), msg.as_bytes());
    if !constant_time_eq(&expected_sig, as_str(ap, "signature")) {
        let mut w = BTreeMap::new();
        w.insert(
            "reason".to_string(),
            JsonVal::Str("INVALID_OR_REPLAYED_SIGNATURE".to_string()),
        );
        return finalize_notary(
            "BLACK",
            "BLACK_APPROVAL_TOKEN_INVALID_OR_REPLAYED",
            vcs_root,
            tar_root,
            h8,
            w,
            input_sha256,
        );
    }
    let mut w = BTreeMap::new();
    w.insert("src_channel".to_string(), JsonVal::Str(src_ch.to_string()));
    w.insert("dst_channel".to_string(), JsonVal::Str(dst_ch.to_string()));
    finalize_notary(
        "WHITE",
        "WHITE_PROBATIO_PLENA_NOTARIZED",
        vcs_root,
        tar_root,
        h8,
        w,
        input_sha256,
    )
}
