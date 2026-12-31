//! Split-output package clobber, case-fold, prefix-orphan, and symlink-closure prover.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use crate::archive::{load_archive_from_path, strip_dot_slash, ArchiveLoadError};
use crate::json::{as_arr, as_bool, as_int, as_str, as_str_vec, to_canonical_json, JsonVal};
use crate::payload::{is_escaping_link, is_unsafe_member_path};
use crate::sha256::sha256_hex;

const DEFAULT_MAX_ARCHIVE_BYTES: usize = 536_870_912;
const DEFAULT_MAX_EXPANSION_RATIO: usize = 32;
const HARD_MAX_ARCHIVE_BYTES: usize = 1_073_741_824;
const RECEIPT_SCHEMA_VERSION: &str = "probatio-receipt/v2";

#[derive(Clone, Debug)]
struct OutputIr {
    name: String,
    archive_path: String,
    files: Vec<String>,
    members: Vec<MemberIr>,
    symlinks: Vec<(String, String)>,
    run_depends: Vec<String>,
}

#[derive(Clone, Debug)]
struct MemberIr {
    kind: String,
    link_target: String,
    path: String,
}

#[derive(Clone, Debug)]
struct ParsedOutput {
    name: String,
    files: BTreeSet<String>,
    symlinks: BTreeMap<String, String>,
    run_depends: BTreeSet<String>,
}

fn file_basename(p: &str) -> String {
    Path::new(p)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_string()
}

fn normalize_rel_path(path: &str) -> String {
    let mut s = strip_dot_slash(path.trim()).to_string();
    while s.starts_with('/') {
        s.remove(0);
    }
    while s.ends_with('/') && s.len() > 1 {
        s.pop();
    }
    s
}

fn is_info_path(norm: &str) -> bool {
    norm == "info" || norm.starts_with("info/")
}

fn extract_dep_name(spec: &str) -> String {
    let trimmed = spec.trim();
    let tok = trimmed.split_whitespace().next().unwrap_or("");
    let mut end = tok.len();
    for (idx, ch) in tok.char_indices() {
        if matches!(ch, '=' | '<' | '>' | '!' | '~' | '[') {
            end = idx;
            break;
        }
    }
    tok[..end].trim().to_string()
}

fn resolve_posix_target(link_path: &str, target: &str) -> String {
    let mut parts: Vec<&str> = link_path
        .split('/')
        .filter(|s| !s.is_empty() && *s != ".")
        .collect();
    if !parts.is_empty() {
        parts.pop();
    }
    for seg in target.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            parts.pop();
        } else {
            parts.push(seg);
        }
    }
    parts.join("/")
}

fn match_char_class(pat: &[char], idx: usize, ch: char) -> (bool, usize) {
    let n = pat.len();
    let mut j = idx + 1;
    let mut neg = false;
    if j < n && (pat[j] == '!' || pat[j] == '^') {
        neg = true;
        j += 1;
    }
    if j < n && pat[j] == ']' {
        j += 1;
    }
    while j < n && pat[j] != ']' {
        j += 1;
    }
    if j >= n {
        return (ch == '[', idx + 1);
    }
    let start = idx + 1 + usize::from(neg);
    let inner = &pat[start..j];
    let mut matched = false;
    let mut k = 0;
    while k < inner.len() {
        if k + 2 < inner.len() && inner[k + 1] == '-' {
            if inner[k] <= ch && ch <= inner[k + 2] {
                matched = true;
            }
            k += 3;
        } else {
            if ch == inner[k] {
                matched = true;
            }
            k += 1;
        }
    }
    (if neg { !matched } else { matched }, j + 1)
}

fn glob_match(pattern: &str, text: &str) -> bool {
    let pat: Vec<char> = pattern.chars().collect();
    let txt: Vec<char> = text.chars().collect();
    let mut pi = 0usize;
    let mut ti = 0usize;
    let mut star_pi: Option<usize> = None;
    let mut star_ti = 0usize;

    while ti < txt.len() {
        if pi < pat.len() && pat[pi] == '*' {
            star_pi = Some(pi);
            star_ti = ti;
            pi += 1;
        } else if pi < pat.len() && pat[pi] == '?' {
            pi += 1;
            ti += 1;
        } else if pi < pat.len() && pat[pi] == '[' {
            let (ok, next_pi) = match_char_class(&pat, pi, txt[ti]);
            if ok {
                pi = next_pi;
                ti += 1;
            } else if let Some(sp) = star_pi {
                pi = sp + 1;
                star_ti += 1;
                ti = star_ti;
            } else {
                return false;
            }
        } else if pi < pat.len() && pat[pi] == txt[ti] {
            pi += 1;
            ti += 1;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }
    while pi < pat.len() && pat[pi] == '*' {
        pi += 1;
    }
    pi == pat.len()
}

fn canonicalize_outputs(obj: &BTreeMap<String, JsonVal>) -> (Vec<OutputIr>, JsonVal) {
    let mut parsed = Vec::new();
    let mut json_arr = Vec::new();

    for (idx, item) in as_arr(obj, "outputs").iter().enumerate() {
        match item {
            JsonVal::Str(arc) => {
                let base = file_basename(arc);
                let name = if base.is_empty() {
                    format!("output_{idx}")
                } else {
                    base
                };
                let mut m = BTreeMap::new();
                m.insert("archive_path".to_string(), JsonVal::Str(arc.clone()));
                m.insert("files".to_string(), JsonVal::Arr(Vec::new()));
                m.insert("members".to_string(), JsonVal::Arr(Vec::new()));
                m.insert("name".to_string(), JsonVal::Str(name.clone()));
                m.insert("run_depends".to_string(), JsonVal::Arr(Vec::new()));
                m.insert("symlinks".to_string(), JsonVal::Arr(Vec::new()));
                json_arr.push(JsonVal::Obj(m));
                parsed.push(OutputIr {
                    name,
                    archive_path: arc.clone(),
                    files: Vec::new(),
                    members: Vec::new(),
                    symlinks: Vec::new(),
                    run_depends: Vec::new(),
                });
            }
            JsonVal::Obj(om) => {
                let arc = as_str(om, "archive_path").to_string();
                let raw_name = as_str(om, "name").to_string();
                let name = if !raw_name.is_empty() {
                    raw_name
                } else {
                    let base = file_basename(&arc);
                    if base.is_empty() {
                        format!("output_{idx}")
                    } else {
                        base
                    }
                };
                let files = as_str_vec(om, "files");
                let run_depends = as_str_vec(om, "run_depends");

                let mut members = Vec::new();
                let mut members_json = Vec::new();
                for mm_val in as_arr(om, "members") {
                    if let JsonVal::Obj(mm) = mm_val {
                        let kind = {
                            let k = as_str(mm, "kind");
                            if k.is_empty() { "file".to_string() } else { k.to_string() }
                        };
                        let link_target = {
                            let lt = as_str(mm, "link_target");
                            if lt.is_empty() {
                                as_str(mm, "target").to_string()
                            } else {
                                lt.to_string()
                            }
                        };
                        let path = as_str(mm, "path").to_string();
                        let mut jm = BTreeMap::new();
                        jm.insert("kind".to_string(), JsonVal::Str(kind.clone()));
                        jm.insert("link_target".to_string(), JsonVal::Str(link_target.clone()));
                        jm.insert("path".to_string(), JsonVal::Str(path.clone()));
                        members_json.push(JsonVal::Obj(jm));
                        members.push(MemberIr {
                            kind,
                            link_target,
                            path,
                        });
                    }
                }

                let mut symlinks = Vec::new();
                let mut symlinks_json = Vec::new();
                match om.get("symlinks") {
                    Some(JsonVal::Obj(smap)) => {
                        for (sp, st_val) in smap {
                            let st = match st_val {
                                JsonVal::Str(s) => s.clone(),
                                _ => String::new(),
                            };
                            let mut js = BTreeMap::new();
                            js.insert("path".to_string(), JsonVal::Str(sp.clone()));
                            js.insert("target".to_string(), JsonVal::Str(st.clone()));
                            symlinks_json.push(JsonVal::Obj(js));
                            symlinks.push((sp.clone(), st));
                        }
                    }
                    Some(JsonVal::Arr(sarr)) => {
                        for item in sarr {
                            if let JsonVal::Obj(sm) = item {
                                let sp = as_str(sm, "path").to_string();
                                let st = {
                                    let t = as_str(sm, "target");
                                    if t.is_empty() {
                                        as_str(sm, "link_target").to_string()
                                    } else {
                                        t.to_string()
                                    }
                                };
                                let mut js = BTreeMap::new();
                                js.insert("path".to_string(), JsonVal::Str(sp.clone()));
                                js.insert("target".to_string(), JsonVal::Str(st.clone()));
                                symlinks_json.push(JsonVal::Obj(js));
                                symlinks.push((sp, st));
                            }
                        }
                    }
                    _ => {}
                }

                let mut m = BTreeMap::new();
                m.insert("archive_path".to_string(), JsonVal::Str(arc.clone()));
                m.insert(
                    "files".to_string(),
                    JsonVal::Arr(files.iter().cloned().map(JsonVal::Str).collect()),
                );
                m.insert("members".to_string(), JsonVal::Arr(members_json));
                m.insert("name".to_string(), JsonVal::Str(name.clone()));
                m.insert(
                    "run_depends".to_string(),
                    JsonVal::Arr(run_depends.iter().cloned().map(JsonVal::Str).collect()),
                );
                m.insert("symlinks".to_string(), JsonVal::Arr(symlinks_json));
                json_arr.push(JsonVal::Obj(m));
                parsed.push(OutputIr {
                    name,
                    archive_path: arc,
                    files,
                    members,
                    symlinks,
                    run_depends,
                });
            }
            _ => {}
        }
    }

    (parsed, JsonVal::Arr(json_arr))
}

fn make_clobber_resp(
    input_sha256: &str,
    verdict: &str,
    reason_code: &str,
    witness: BTreeMap<String, JsonVal>,
) -> JsonVal {
    let mut out = BTreeMap::new();
    out.insert(
        "input_sha256".to_string(),
        JsonVal::Str(input_sha256.to_string()),
    );
    out.insert("ok".to_string(), JsonVal::Bool(true));
    out.insert(
        "reason_code".to_string(),
        JsonVal::Str(reason_code.to_string()),
    );
    out.insert(
        "schema_version".to_string(),
        JsonVal::Str(RECEIPT_SCHEMA_VERSION.to_string()),
    );
    out.insert("verdict".to_string(), JsonVal::Str(verdict.to_string()));
    out.insert("witness".to_string(), JsonVal::Obj(witness));
    let canonical = to_canonical_json(&JsonVal::Obj(out.clone()));
    let receipt = sha256_hex(canonical.as_bytes());
    out.insert("receipt_sha256".to_string(), JsonVal::Str(receipt));
    JsonVal::Obj(out)
}

fn load_and_audit_output(
    out_ir: &OutputIr,
    input_sha256: &str,
    max_archive_bytes: usize,
    max_expansion_ratio: usize,
) -> Result<ParsedOutput, JsonVal> {
    let mut files_set: BTreeSet<String> = BTreeSet::new();
    let mut symlinks: BTreeMap<String, String> = BTreeMap::new();
    let mut run_depends: BTreeSet<String> = out_ir
        .run_depends
        .iter()
        .map(|d| extract_dep_name(d))
        .filter(|d| !d.is_empty())
        .collect();

    let has_inline =
        !out_ir.files.is_empty() || !out_ir.members.is_empty() || !out_ir.symlinks.is_empty();

    if !out_ir.archive_path.is_empty() && !has_inline {
        let loaded = match load_archive_from_path(
            &out_ir.archive_path,
            max_archive_bytes,
            max_expansion_ratio,
        ) {
            Ok(l) => l,
            Err(ArchiveLoadError::Bomb { detail, .. }) => {
                let mut w = BTreeMap::new();
                w.insert(
                    "archive_path".to_string(),
                    JsonVal::Str(out_ir.archive_path.clone()),
                );
                w.insert("detail".to_string(), JsonVal::Str(detail));
                w.insert(
                    "max_archive_bytes".to_string(),
                    JsonVal::Int(max_archive_bytes as i64),
                );
                w.insert("output".to_string(), JsonVal::Str(out_ir.name.clone()));
                return Err(make_clobber_resp(
                    input_sha256,
                    "BLACK",
                    "BLACK_DECOMPRESSION_BOMB",
                    w,
                ));
            }
            Err(ArchiveLoadError::Escape {
                member,
                link_target,
                ..
            }) => {
                let mut w = BTreeMap::new();
                w.insert("member".to_string(), JsonVal::Str(member.clone()));
                w.insert("output".to_string(), JsonVal::Str(out_ir.name.clone()));
                if is_unsafe_member_path(&member) {
                    return Err(make_clobber_resp(
                        input_sha256,
                        "BLACK",
                        "BLACK_UNSAFE_MEMBER_PATH",
                        w,
                    ));
                }
                w.insert("link_target".to_string(), JsonVal::Str(link_target));
                return Err(make_clobber_resp(
                    input_sha256,
                    "BLACK",
                    "BLACK_ESCAPING_LINK",
                    w,
                ));
            }
            Err(ArchiveLoadError::Malformed { .. })
            | Err(ArchiveLoadError::UnsupportedCompression) => {
                let mut w = BTreeMap::new();
                w.insert(
                    "archive_path".to_string(),
                    JsonVal::Str(out_ir.archive_path.clone()),
                );
                w.insert(
                    "detail".to_string(),
                    JsonVal::Str("malformed_archive".to_string()),
                );
                w.insert("output".to_string(), JsonVal::Str(out_ir.name.clone()));
                return Err(make_clobber_resp(
                    input_sha256,
                    "BLACK",
                    "BLACK_MALFORMED_ARCHIVE",
                    w,
                ));
            }
        };

        if loaded.is_conda && run_depends.is_empty() {
            for spec in &loaded.conda_meta.depends {
                let dep = extract_dep_name(spec);
                if !dep.is_empty() {
                    run_depends.insert(dep);
                }
            }
        }

        for m in &loaded.members {
            if is_unsafe_member_path(&m.path) {
                let mut w = BTreeMap::new();
                w.insert("member".to_string(), JsonVal::Str(m.path.clone()));
                w.insert("output".to_string(), JsonVal::Str(out_ir.name.clone()));
                return Err(make_clobber_resp(
                    input_sha256,
                    "BLACK",
                    "BLACK_UNSAFE_MEMBER_PATH",
                    w,
                ));
            }
            if (m.kind == "symlink" || m.kind == "hardlink")
                && is_escaping_link(&m.path, &m.link_target)
            {
                let mut w = BTreeMap::new();
                w.insert("link_target".to_string(), JsonVal::Str(m.link_target.clone()));
                w.insert("member".to_string(), JsonVal::Str(m.path.clone()));
                w.insert("output".to_string(), JsonVal::Str(out_ir.name.clone()));
                return Err(make_clobber_resp(
                    input_sha256,
                    "BLACK",
                    "BLACK_ESCAPING_LINK",
                    w,
                ));
            }
            let norm = strip_dot_slash(&m.path);
            if norm.is_empty() || is_info_path(norm) || m.kind == "dir" {
                continue;
            }
            files_set.insert(norm.to_string());
            if m.kind == "symlink" {
                symlinks.insert(norm.to_string(), m.link_target.clone());
            }
        }
    } else {
        for m in &out_ir.members {
            if is_unsafe_member_path(&m.path) {
                let mut w = BTreeMap::new();
                w.insert("member".to_string(), JsonVal::Str(m.path.clone()));
                w.insert("output".to_string(), JsonVal::Str(out_ir.name.clone()));
                return Err(make_clobber_resp(
                    input_sha256,
                    "BLACK",
                    "BLACK_UNSAFE_MEMBER_PATH",
                    w,
                ));
            }
            if (m.kind == "symlink" || m.kind == "hardlink")
                && is_escaping_link(&m.path, &m.link_target)
            {
                let mut w = BTreeMap::new();
                w.insert("link_target".to_string(), JsonVal::Str(m.link_target.clone()));
                w.insert("member".to_string(), JsonVal::Str(m.path.clone()));
                w.insert("output".to_string(), JsonVal::Str(out_ir.name.clone()));
                return Err(make_clobber_resp(
                    input_sha256,
                    "BLACK",
                    "BLACK_ESCAPING_LINK",
                    w,
                ));
            }
            let norm = strip_dot_slash(&m.path);
            if norm.is_empty() || is_info_path(norm) || m.kind == "dir" {
                continue;
            }
            files_set.insert(norm.to_string());
            if m.kind == "symlink" {
                symlinks.insert(norm.to_string(), m.link_target.clone());
            }
        }

        for f in &out_ir.files {
            if is_unsafe_member_path(f) {
                let mut w = BTreeMap::new();
                w.insert("member".to_string(), JsonVal::Str(f.clone()));
                w.insert("output".to_string(), JsonVal::Str(out_ir.name.clone()));
                return Err(make_clobber_resp(
                    input_sha256,
                    "BLACK",
                    "BLACK_UNSAFE_MEMBER_PATH",
                    w,
                ));
            }
            let norm = strip_dot_slash(f);
            if !norm.is_empty() && !is_info_path(norm) {
                files_set.insert(norm.to_string());
            }
        }

        for (sp, st) in &out_ir.symlinks {
            if is_unsafe_member_path(sp) {
                let mut w = BTreeMap::new();
                w.insert("member".to_string(), JsonVal::Str(sp.clone()));
                w.insert("output".to_string(), JsonVal::Str(out_ir.name.clone()));
                return Err(make_clobber_resp(
                    input_sha256,
                    "BLACK",
                    "BLACK_UNSAFE_MEMBER_PATH",
                    w,
                ));
            }
            if is_escaping_link(sp, st) {
                let mut w = BTreeMap::new();
                w.insert("link_target".to_string(), JsonVal::Str(st.clone()));
                w.insert("member".to_string(), JsonVal::Str(sp.clone()));
                w.insert("output".to_string(), JsonVal::Str(out_ir.name.clone()));
                return Err(make_clobber_resp(
                    input_sha256,
                    "BLACK",
                    "BLACK_ESCAPING_LINK",
                    w,
                ));
            }
            let norm = strip_dot_slash(sp);
            if !norm.is_empty() && !is_info_path(norm) {
                files_set.insert(norm.to_string());
                symlinks.insert(norm.to_string(), st.clone());
            }
        }
    }

    Ok(ParsedOutput {
        name: out_ir.name.clone(),
        files: files_set,
        symlinks,
        run_depends,
    })
}

fn output_name_aliases(name: &str) -> Vec<String> {
    let mut aliases = vec![name.to_string()];
    let mut stem = name;
    for ext in [
        ".tar.zst",
        ".tar.gz",
        ".tar.bz2",
        ".conda",
        ".tar",
        ".whl",
        ".zip",
        ".deb",
    ] {
        if let Some(stripped) = stem.strip_suffix(ext) {
            stem = stripped;
            aliases.push(stem.to_string());
            break;
        }
    }
    let parts: Vec<&str> = stem.rsplitn(3, '-').collect();
    if parts.len() == 3 && !parts[2].is_empty() {
        aliases.push(parts[2].to_string());
    }
    aliases
}

fn target_exists_in_files(target: &str, files: &BTreeSet<String>) -> bool {
    if target.is_empty() {
        return false;
    }
    if files.contains(target) {
        return true;
    }
    let prefix = format!("{target}/");
    files.iter().any(|f| f.starts_with(&prefix))
}

pub fn handle_prove_clobber(obj: &BTreeMap<String, JsonVal>) -> JsonVal {
    let check_case_collisions = as_bool(obj, "check_case_collisions", true);
    let check_symlinks = as_bool(obj, "check_symlinks", true);
    let ignore_globs = as_str_vec(obj, "ignore_globs");
    let prefix_files = as_str_vec(obj, "prefix_files");
    let raw_max_bytes = as_int(obj, "max_archive_bytes", DEFAULT_MAX_ARCHIVE_BYTES as i64);
    let max_archive_bytes = (raw_max_bytes.max(1) as usize).min(HARD_MAX_ARCHIVE_BYTES);
    let raw_max_ratio = as_int(obj, "max_expansion_ratio", DEFAULT_MAX_EXPANSION_RATIO as i64);
    let max_expansion_ratio = raw_max_ratio.max(1) as usize;

    let (outputs_ir, outputs_json) = canonicalize_outputs(obj);

    let mut canon = BTreeMap::new();
    canon.insert(
        "check_case_collisions".to_string(),
        JsonVal::Bool(check_case_collisions),
    );
    canon.insert("check_symlinks".to_string(), JsonVal::Bool(check_symlinks));
    canon.insert(
        "ignore_globs".to_string(),
        JsonVal::Arr(ignore_globs.iter().cloned().map(JsonVal::Str).collect()),
    );
    canon.insert(
        "max_archive_bytes".to_string(),
        JsonVal::Int(max_archive_bytes as i64),
    );
    canon.insert(
        "max_expansion_ratio".to_string(),
        JsonVal::Int(max_expansion_ratio as i64),
    );
    canon.insert("outputs".to_string(), outputs_json);
    canon.insert(
        "prefix_files".to_string(),
        JsonVal::Arr(prefix_files.iter().cloned().map(JsonVal::Str).collect()),
    );

    let input_sha256 = sha256_hex(to_canonical_json(&JsonVal::Obj(canon)).as_bytes());

    // (1) Empty outputs check
    if outputs_ir.is_empty() {
        let mut w = BTreeMap::new();
        w.insert("output_count".to_string(), JsonVal::Int(0));
        return make_clobber_resp(&input_sha256, "BLACK", "BLACK_EMPTY_SPLIT_OUTPUTS", w);
    }

    let mut parsed_outputs = Vec::with_capacity(outputs_ir.len());
    for out_ir in &outputs_ir {
        match load_and_audit_output(out_ir, &input_sha256, max_archive_bytes, max_expansion_ratio) {
            Ok(p) => parsed_outputs.push(p),
            Err(resp) => return resp,
        }
    }

    // (2) Exact path overlap (F_i \cap F_j != empty)
    let mut path_owners: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for out in &parsed_outputs {
        for path in &out.files {
            path_owners
                .entry(path.clone())
                .or_default()
                .push(out.name.clone());
        }
    }
    let exact_collisions: Vec<(String, Vec<String>)> = path_owners
        .into_iter()
        .filter(|(_, owners)| owners.len() >= 2)
        .map(|(path, mut owners)| {
            owners.sort();
            (path, owners)
        })
        .collect();
    if let Some((first_path, first_owners)) = exact_collisions.first() {
        let mut w = BTreeMap::new();
        w.insert(
            "collision_count".to_string(),
            JsonVal::Int(exact_collisions.len() as i64),
        );
        w.insert(
            "outputs".to_string(),
            JsonVal::Arr(first_owners.iter().cloned().map(JsonVal::Str).collect()),
        );
        w.insert("path".to_string(), JsonVal::Str(first_path.clone()));
        return make_clobber_resp(&input_sha256, "BLACK", "BLACK_PATH_CLOBBER", w);
    }

    // (3) Case-folded APFS/NTFS collision
    if check_case_collisions {
        let mut folded_map: BTreeMap<String, Vec<(String, String)>> = BTreeMap::new();
        for out in &parsed_outputs {
            for path in &out.files {
                folded_map
                    .entry(path.to_lowercase())
                    .or_default()
                    .push((out.name.clone(), path.clone()));
            }
        }
        let mut case_collisions: Vec<(String, Vec<String>, Vec<String>)> = Vec::new();
        for (folded, entries) in folded_map {
            if entries.len() >= 2 {
                let paths: BTreeSet<String> = entries.iter().map(|(_, p)| p.clone()).collect();
                let owners: BTreeSet<String> = entries.iter().map(|(o, _)| o.clone()).collect();
                case_collisions.push((
                    folded,
                    paths.into_iter().collect(),
                    owners.into_iter().collect(),
                ));
            }
        }
        if let Some((folded, paths, owners)) = case_collisions.first() {
            let mut w = BTreeMap::new();
            w.insert(
                "collision_count".to_string(),
                JsonVal::Int(case_collisions.len() as i64),
            );
            w.insert("folded_path".to_string(), JsonVal::Str(folded.clone()));
            w.insert(
                "outputs".to_string(),
                JsonVal::Arr(owners.iter().cloned().map(JsonVal::Str).collect()),
            );
            w.insert(
                "paths".to_string(),
                JsonVal::Arr(paths.iter().cloned().map(JsonVal::Str).collect()),
            );
            return make_clobber_resp(&input_sha256, "BLACK", "BLACK_CASE_FOLD_CLOBBER", w);
        }
    }

    // (4) Orphan $PREFIX build files
    let mut claimed: BTreeSet<String> = BTreeSet::new();
    for out in &parsed_outputs {
        for f in &out.files {
            claimed.insert(f.clone());
        }
    }

    let mut checked_prefix_files: BTreeSet<String> = BTreeSet::new();
    if !prefix_files.is_empty() {
        for raw_p in &prefix_files {
            let norm = normalize_rel_path(raw_p);
            if norm.is_empty() || is_info_path(&norm) {
                continue;
            }
            if ignore_globs.iter().any(|pat| glob_match(pat, &norm)) {
                continue;
            }
            checked_prefix_files.insert(norm);
        }
        let orphans: Vec<String> = checked_prefix_files
            .iter()
            .filter(|p| !claimed.contains(*p))
            .cloned()
            .collect();
        if !orphans.is_empty() {
            let mut w = BTreeMap::new();
            w.insert(
                "orphan_count".to_string(),
                JsonVal::Int(orphans.len() as i64),
            );
            w.insert(
                "orphan_files".to_string(),
                JsonVal::Arr(orphans.iter().take(64).cloned().map(JsonVal::Str).collect()),
            );
            return make_clobber_resp(&input_sha256, "BLACK", "BLACK_ORPHAN_PREFIX_FILES", w);
        }
    }

    // (5) Intra-split symlink closure
    let total_symlinks: usize = parsed_outputs.iter().map(|o| o.symlinks.len()).sum();
    if check_symlinks {
        let mut by_name: BTreeMap<String, &ParsedOutput> = BTreeMap::new();
        for out in &parsed_outputs {
            for alias in output_name_aliases(&out.name) {
                by_name.entry(alias).or_insert(out);
            }
        }
        let mut sorted_outputs: Vec<&ParsedOutput> = parsed_outputs.iter().collect();
        sorted_outputs.sort_by(|a, b| a.name.cmp(&b.name));

        for out in &sorted_outputs {
            for (link_path, target) in &out.symlinks {
                let resolved = resolve_posix_target(link_path, target);
                let mut satisfied = target_exists_in_files(&resolved, &out.files);
                if !satisfied {
                    for dep_name in &out.run_depends {
                        if let Some(dep_out) = by_name.get(dep_name) {
                            if target_exists_in_files(&resolved, &dep_out.files) {
                                satisfied = true;
                                break;
                            }
                        }
                    }
                }
                if !satisfied {
                    let mut unlisted = String::new();
                    for other in &sorted_outputs {
                        if other.name != out.name && target_exists_in_files(&resolved, &other.files) {
                            unlisted = other.name.clone();
                            break;
                        }
                    }
                    let mut w = BTreeMap::new();
                    w.insert(
                        "found_in_unlisted_output".to_string(),
                        JsonVal::Str(unlisted),
                    );
                    w.insert("output".to_string(), JsonVal::Str(out.name.clone()));
                    w.insert("resolved_target".to_string(), JsonVal::Str(resolved));
                    w.insert(
                        "run_depends".to_string(),
                        JsonVal::Arr(
                            out.run_depends
                                .iter()
                                .cloned()
                                .map(JsonVal::Str)
                                .collect(),
                        ),
                    );
                    w.insert("symlink".to_string(), JsonVal::Str(link_path.clone()));
                    w.insert("target".to_string(), JsonVal::Str(target.clone()));
                    return make_clobber_resp(
                        &input_sha256,
                        "BLACK",
                        "BLACK_DANGLING_SPLIT_SYMLINK",
                        w,
                    );
                }
            }
        }
    }

    // (6) WHITE
    let mut w = BTreeMap::new();
    w.insert(
        "checked_prefix_files".to_string(),
        JsonVal::Int(checked_prefix_files.len() as i64),
    );
    w.insert(
        "checked_symlinks".to_string(),
        JsonVal::Int(total_symlinks as i64),
    );
    w.insert(
        "output_count".to_string(),
        JsonVal::Int(parsed_outputs.len() as i64),
    );
    w.insert("total_files".to_string(), JsonVal::Int(claimed.len() as i64));
    make_clobber_resp(
        &input_sha256,
        "WHITE",
        "WHITE_SPLIT_PARTITION_DISJOINT",
        w,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_output(name: &str, files: &[&str], run_depends: &[&str]) -> JsonVal {
        let mut m = BTreeMap::new();
        m.insert("name".to_string(), JsonVal::Str(name.to_string()));
        m.insert(
            "files".to_string(),
            JsonVal::Arr(files.iter().map(|s| JsonVal::Str((*s).to_string())).collect()),
        );
        m.insert(
            "run_depends".to_string(),
            JsonVal::Arr(
                run_depends
                    .iter()
                    .map(|s| JsonVal::Str((*s).to_string()))
                    .collect(),
            ),
        );
        JsonVal::Obj(m)
    }

    #[test]
    fn test_disjoint_split_and_exact_clobber() {
        let mut req = BTreeMap::new();
        req.insert(
            "outputs".to_string(),
            JsonVal::Arr(vec![
                mk_output("libfoo", &["lib/libfoo.so.1", "info/index.json"], &[]),
                mk_output("libfoo-dev", &["include/foo.h", "info/index.json"], &["libfoo"]),
            ]),
        );
        let ok = handle_prove_clobber(&req);
        let JsonVal::Obj(om) = ok else { panic!("expected obj") };
        assert_eq!(as_str(&om, "verdict"), "WHITE");
        assert_eq!(as_str(&om, "reason_code"), "WHITE_SPLIT_PARTITION_DISJOINT");

        req.insert(
            "outputs".to_string(),
            JsonVal::Arr(vec![
                mk_output("libfoo", &["lib/libfoo.so.1"], &[]),
                mk_output("libfoo-dev", &["lib/libfoo.so.1", "include/foo.h"], &["libfoo"]),
            ]),
        );
        let bad = handle_prove_clobber(&req);
        let JsonVal::Obj(bm) = bad else { panic!("expected obj") };
        assert_eq!(as_str(&bm, "verdict"), "BLACK");
        assert_eq!(as_str(&bm, "reason_code"), "BLACK_PATH_CLOBBER");
    }

    #[test]
    fn test_case_fold_orphan_and_symlink_closure() {
        let mut req = BTreeMap::new();
        req.insert(
            "outputs".to_string(),
            JsonVal::Arr(vec![
                mk_output("pkg-a", &["lib/site-packages/Foo.py"], &[]),
                mk_output("pkg-b", &["lib/site-packages/foo.py"], &[]),
            ]),
        );
        let cf = handle_prove_clobber(&req);
        let JsonVal::Obj(cfm) = cf else { panic!("expected obj") };
        assert_eq!(as_str(&cfm, "reason_code"), "BLACK_CASE_FOLD_CLOBBER");

        let mut orph_req = BTreeMap::new();
        orph_req.insert(
            "outputs".to_string(),
            JsonVal::Arr(vec![mk_output("pkg-a", &["bin/a"], &[])]),
        );
        orph_req.insert(
            "prefix_files".to_string(),
            JsonVal::Arr(vec![
                JsonVal::Str("bin/a".to_string()),
                JsonVal::Str("bin/orphan".to_string()),
                JsonVal::Str("conda_build.sh".to_string()),
            ]),
        );
        orph_req.insert(
            "ignore_globs".to_string(),
            JsonVal::Arr(vec![JsonVal::Str("conda_build.*".to_string())]),
        );
        let orph = handle_prove_clobber(&orph_req);
        let JsonVal::Obj(om) = orph else { panic!("expected obj") };
        assert_eq!(as_str(&om, "reason_code"), "BLACK_ORPHAN_PREFIX_FILES");
    }
}
