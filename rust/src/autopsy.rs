//! Linear-time build-log ANSI/BiDi sanitizer, causal root-error DAG, and Dharmakirti Trairupya prover.

use std::collections::{BTreeMap, BTreeSet};

use crate::json::{as_arr, as_bool, as_str, is_bidi_char, to_canonical_json, JsonVal};
use crate::sha256::sha256_hex;

#[derive(Clone, Debug)]
struct ErrNode {
    id: String,
    line_no: usize,
    target: String,
    produced_artifact: String,
    produced_all: Vec<String>,
    missing_artifacts: Vec<String>,
    is_summary_abort: bool,
    message: String,
}

#[derive(Clone, Debug)]
struct MatrixCell {
    cell_id: String,
    coords: BTreeMap<String, String>,
    failed: bool,
}

fn is_extended_bidi(ch: char) -> bool {
    let code = ch as u32;
    is_bidi_char(ch) || matches!(code, 0x200E | 0x200F | 0x061C)
}

pub fn sanitize_build_log(raw: &str) -> (String, i64, i64) {
    let chars: Vec<char> = raw.chars().collect();
    let mut out = String::with_capacity(raw.len());
    let mut ansi_count: i64 = 0;
    let mut bidi_count: i64 = 0;
    let mut i = 0;
    while i < chars.len() {
        let ch = chars[i];
        if ch == '\x1b' {
            ansi_count += 1;
            i = skip_ansi_sequence(&chars, i + 1);
            continue;
        }
        if is_extended_bidi(ch) || ch == '\0' {
            if is_extended_bidi(ch) {
                bidi_count += 1;
            }
            i += 1;
            continue;
        }
        if ch != '\r' {
            out.push(ch);
        }
        i += 1;
    }
    (out, ansi_count, bidi_count)
}

fn skip_ansi_sequence(chars: &[char], start: usize) -> usize {
    let Some(&next) = chars.get(start) else {
        return start;
    };
    let mut i = start + 1;
    if next == '[' {
        while i < chars.len() {
            let code = chars[i] as u32;
            i += 1;
            if (0x40..=0x7E).contains(&code) {
                break;
            }
        }
        return i;
    }
    if next == ']' {
        while i < chars.len() {
            if chars[i] == '\x07' {
                return i + 1;
            }
            if chars[i] == '\x1b' && chars.get(i + 1) == Some(&'\\') {
                return i + 2;
            }
            i += 1;
        }
        return i;
    }
    i
}

fn strip_job_tag(line: &str) -> (&str, &str) {
    let trimmed = line.trim();
    if let Some(rest) = trimmed.strip_prefix('[') {
        if let Some(end) = rest.find(']') {
            let tag = &rest[..end];
            if tag.starts_with("job") || tag.bytes().all(|b| b.is_ascii_digit() || b == b'/') {
                return (tag, rest[end + 1..].trim());
            }
        }
    }
    ("", trimmed)
}

fn is_template_noise_line(body: &str) -> bool {
    body.starts_with("note:")
        || body.contains(": note:")
        || body.starts_with("In instantiation of")
        || body.starts_with("in instantiation of")
        || body.starts_with("required from")
}

fn detect_building_target(body: &str) -> Option<String> {
    for marker in ["Building CXX object ", "Building C object ", "Compiling "] {
        if let Some(idx) = body.find(marker) {
            let tail = body[idx + marker.len()..].trim();
            let tok = tail.split_whitespace().next().unwrap_or("");
            if !tok.is_empty() {
                return Some(basename_clean(tok));
            }
        }
    }
    if let Some(idx) = body.find(" -o ") {
        let tail = body[idx + 4..].trim();
        let tok = tail.split_whitespace().next().unwrap_or("");
        if !tok.is_empty() {
            return Some(basename_clean(tok));
        }
    }
    None
}

fn basename_clean(s: &str) -> String {
    let trimmed = s.trim_matches(|c: char| matches!(c, '\'' | '"' | ',' | ';' | ':' | '[' | ']'));
    trimmed.rsplit('/').next().unwrap_or(trimmed).to_string()
}

fn infer_source_object(body: &str) -> String {
    let first = body.split(':').next().unwrap_or("").trim();
    let base = basename_clean(first);
    for ext in [".cpp", ".cxx", ".cc", ".c"] {
        if let Some(stem) = base.strip_suffix(ext) {
            return format!("{stem}.o");
        }
    }
    if let Some(stem) = base.strip_suffix(".rs") {
        return format!("lib{stem}.rlib");
    }
    String::new()
}

const ERROR_SUBSTRINGS: [&str; 4] = [
    "fatal error:",
    "error:",
    "error[",
    "undefined reference to",
];

fn classify_error_body(body: &str) -> (bool, bool) {
    let is_summary = body.contains("build stopped: subcommand failed")
        || (body.contains("make") && body.contains("[all] Error"));
    let is_make_err = body.contains("*** [") && body.contains("] Error");
    let has_marker = ERROR_SUBSTRINGS.iter().any(|m| body.contains(m));
    let is_err = is_summary || is_make_err || body.starts_with("FAILED:") || has_marker;
    (is_err, is_summary)
}

fn parse_error_line(
    line_no: usize,
    node_idx: usize,
    job_target: &str,
    body: &str,
) -> Option<ErrNode> {
    let (is_err, is_summary) = classify_error_body(body);
    if !is_err {
        return None;
    }
    let mut produced = if job_target.is_empty() {
        infer_source_object(body)
    } else {
        job_target.to_string()
    };
    let mut produced_all = Vec::new();
    let mut missing = Vec::new();
    extract_artifacts_from_error(body, &mut produced, &mut produced_all, &mut missing);
    if !produced.is_empty() && !produced_all.contains(&produced) {
        produced_all.push(produced.clone());
    }
    let target = if produced.is_empty() {
        "unknown".to_string()
    } else {
        produced.clone()
    };
    Some(ErrNode {
        id: format!("E{node_idx:03}"),
        line_no,
        target,
        produced_artifact: produced,
        produced_all,
        missing_artifacts: missing,
        is_summary_abort: is_summary,
        message: body.chars().take(160).collect(),
    })
}

fn parse_failed_header_tokens(
    rest: &str,
    produced: &mut String,
    produced_all: &mut Vec<String>,
) {
    let toks: Vec<String> = rest
        .split_whitespace()
        .map(basename_clean)
        .filter(|s| !s.is_empty())
        .collect();
    if let Some(chosen) = toks.iter().rfind(|t| t.contains('.')).or_else(|| toks.first()) {
        *produced = chosen.clone();
    }
    for t in toks {
        if !produced_all.contains(&t) {
            produced_all.push(t);
        }
    }
}

fn extract_artifacts_from_error(
    body: &str,
    produced: &mut String,
    produced_all: &mut Vec<String>,
    missing: &mut Vec<String>,
) {
    if let Some(rest) = body.strip_prefix("FAILED:") {
        parse_failed_header_tokens(rest, produced, produced_all);
    }
    if let Some( after ) = body.split_once("*** [").map(|(_, a)| a) {
        if let Some((tok, _)) = after.split_once(']') {
            *produced = basename_clean(tok);
        }
    }
    if let Some(after) = body.split_once("fatal error:").map(|(_, a)| a.trim()) {
        if let Some((hdr_raw, _)) = after.split_once(':') {
            let hdr = basename_clean(hdr_raw);
            if !hdr.is_empty() {
                missing.push(hdr);
            }
        }
    }
    extract_linker_and_ninja_missing(body, produced, missing);
}

fn extract_linker_and_ninja_missing(body: &str, produced: &mut String, missing: &mut Vec<String>) {
    if let Some(idx) = body.find("ninja: error:") {
        let after = body[idx + 13..].trim();
        let parts: Vec<&str> = after.split('\'').collect();
        if parts.len() >= 4 && after.contains("needed by") {
            missing.push(basename_clean(parts[1]));
            *produced = basename_clean(parts[3]);
        }
    }
    if let Some(idx) = body.find("cannot find ") {
        let tok = body[idx + 12..].split_whitespace().next().unwrap_or("");
        if let Some(stem) = tok.strip_prefix("-l") {
            missing.push(format!("lib{stem}.a"));
            missing.push(format!("lib{stem}.so"));
        } else if !tok.is_empty() {
            missing.push(basename_clean(tok));
        }
    }
    if let Some(idx) = body.find("No such file or directory") {
        let prefix = body[..idx].trim_end_matches([':', ' ']);
        let last_tok = prefix.rsplit([' ', '\'', '"']).next().unwrap_or("");
        let clean = basename_clean(last_tok);
        if clean.contains('.') && !missing.contains(&clean) {
            missing.push(clean);
        }
    }
}

fn node_causes(src: &ErrNode, dst: &ErrNode) -> bool {
    let direct = src
        .produced_all
        .iter()
        .any(|p| !p.is_empty() && dst.missing_artifacts.contains(p));
    let summary = !src.is_summary_abort && dst.is_summary_abort;
    direct || summary
}

fn filter_root_nodes(nodes: Vec<ErrNode>) -> Vec<ErrNode> {
    let total = nodes.len();
    let mut in_deg = vec![0usize; total];
    for (i, src) in nodes.iter().enumerate() {
        for (j, dst) in nodes.iter().enumerate() {
            if i != j && node_causes(src, dst) {
                in_deg[j] += 1;
            }
        }
    }
    nodes
        .into_iter()
        .enumerate()
        .filter(|(idx, _)| in_deg[*idx] == 0)
        .map(|(_, n)| n)
        .collect()
}

fn extract_dag_roots(clean_log: &str) -> (Vec<ErrNode>, usize, i64) {
    let mut job_targets: BTreeMap<String, String> = BTreeMap::new();
    let mut nodes: Vec<ErrNode> = Vec::new();
    let mut collapsed_notes: i64 = 0;
    for (idx, raw_line) in clean_log.lines().enumerate() {
        let (job, body) = strip_job_tag(raw_line);
        if body.is_empty() {
            continue;
        }
        if is_template_noise_line(body) {
            collapsed_notes += 1;
            continue;
        }
        if let Some(t) = detect_building_target(body) {
            job_targets.insert(job.to_string(), t);
        }
        let jt = job_targets.get(job).map_or("", String::as_str);
        if let Some(node) = parse_error_line(idx + 1, nodes.len() + 1, jt, body) {
            nodes.push(node);
        }
    }
    let total_nodes = nodes.len();
    (filter_root_nodes(nodes), total_nodes, collapsed_notes)
}

type Conj = Vec<(String, String)>;

fn conj_matches(phi: &Conj, coords: &BTreeMap<String, String>) -> bool {
    phi.iter().all(|(k, v)| coords.get(k) == Some(v))
}

fn find_minimal_trairupya(fails: &[MatrixCell], passes: &[MatrixCell]) -> Vec<Conj> {
    let first = &fails[0].coords;
    let inv_lits: Vec<(String, String)> = first
        .iter()
        .filter(|(k, v)| fails.iter().all(|c| c.coords.get(*k) == Some(*v)))
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    let mut minimal: Vec<Conj> = Vec::new();
    let n = inv_lits.len();
    for arity in 1..=3usize {
        if arity > n {
            break;
        }
        let mut indices: Vec<usize> = (0..arity).collect();
        loop {
            let cand: Conj = indices.iter().map(|&i| inv_lits[i].clone()).collect();
            let vipaksa_empty = passes.iter().all(|p| !conj_matches(&cand, &p.coords));
            let has_sub = minimal
                .iter()
                .any(|m| m.iter().all(|lit| cand.contains(lit)));
            if vipaksa_empty && !has_sub {
                minimal.push(cand);
            }
            if !next_combination(&mut indices, n) {
                break;
            }
        }
    }
    minimal
}

fn next_combination(idx: &mut [usize], n: usize) -> bool {
    let k = idx.len();
    for i in (0..k).rev() {
        if idx[i] + (k - i) < n {
            idx[i] += 1;
            for j in (i + 1)..k {
                idx[j] = idx[j - 1] + 1;
            }
            return true;
        }
    }
    false
}

fn synthesize_probe_cell(
    cells: &[MatrixCell],
    base: &BTreeMap<String, String>,
    tied: &[Conj],
) -> BTreeMap<String, String> {
    let mut domains: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for c in cells {
        for (k, v) in &c.coords {
            let entry = domains.entry(k.clone()).or_default();
            if !entry.contains(v) {
                entry.push(v.clone());
            }
        }
    }
    for vals in domains.values_mut() {
        vals.sort();
    }
    let existing: BTreeSet<BTreeMap<String, String>> =
        cells.iter().map(|c| c.coords.clone()).collect();
    let mut candidates: Vec<BTreeMap<String, String>> = Vec::new();
    collect_probe_candidates(base, &domains, &existing, &mut candidates);
    let total = tied.len() as i64;
    candidates.sort_by(|a, b| {
        let sa = tied.iter().filter(|p| conj_matches(p, a)).count() as i64;
        let sb = tied.iter().filter(|p| conj_matches(p, b)).count() as i64;
        let ba = (2 * sa - total).abs();
        let bb = (2 * sb - total).abs();
        let ha = hamming_dist(base, a);
        let hb = hamming_dist(base, b);
        ba.cmp(&bb).then_with(|| ha.cmp(&hb)).then_with(|| a.cmp(b))
    });
    for cand in candidates {
        let hits = tied.iter().filter(|p| conj_matches(p, &cand)).count();
        if hits > 0 && hits < tied.len() {
            return cand;
        }
    }
    base.clone()
}

fn collect_probe_candidates(
    base: &BTreeMap<String, String>,
    domains: &BTreeMap<String, Vec<String>>,
    existing: &BTreeSet<BTreeMap<String, String>>,
    out: &mut Vec<BTreeMap<String, String>>,
) {
    let keys: Vec<String> = domains.keys().cloned().collect();
    for i in 0..keys.len() {
        for v1 in &domains[&keys[i]] {
            let mut c1 = base.clone();
            c1.insert(keys[i].clone(), v1.clone());
            if !existing.contains(&c1) && !out.contains(&c1) {
                out.push(c1.clone());
            }
            for k2 in keys.iter().skip(i + 1) {
                for v2 in &domains[k2] {
                    let mut c2 = c1.clone();
                    c2.insert(k2.clone(), v2.clone());
                    if !existing.contains(&c2) && !out.contains(&c2) {
                        out.push(c2);
                    }
                }
            }
        }
    }
}

fn hamming_dist(a: &BTreeMap<String, String>, b: &BTreeMap<String, String>) -> usize {
    a.iter().filter(|(k, v)| b.get(*k) != Some(*v)).count()
}

fn parse_matrix_cells(obj: &BTreeMap<String, JsonVal>) -> Vec<MatrixCell> {
    let mut out = Vec::new();
    for item in as_arr(obj, "matrix_cells") {
        if let JsonVal::Obj(m) = item {
            let mut coords = BTreeMap::new();
            if let Some(JsonVal::Obj(cm)) = m.get("coords") {
                for (k, v) in cm {
                    if let JsonVal::Str(sv) = v {
                        coords.insert(k.clone(), sv.clone());
                    }
                }
            }
            out.push(MatrixCell {
                cell_id: as_str(m, "cell_id").to_string(),
                coords,
                failed: as_bool(m, "failed", false),
            });
        }
    }
    out
}

fn conj_to_json(phi: &Conj) -> JsonVal {
    let mut m = BTreeMap::new();
    for (k, v) in phi {
        m.insert(k.clone(), JsonVal::Str(v.clone()));
    }
    JsonVal::Obj(m)
}

fn root_to_json(n: &ErrNode) -> JsonVal {
    let mut m = BTreeMap::new();
    m.insert("id".to_string(), JsonVal::Str(n.id.clone()));
    m.insert("line_no".to_string(), JsonVal::Int(n.line_no as i64));
    m.insert("target".to_string(), JsonVal::Str(n.target.clone()));
    m.insert(
        "produced_artifact".to_string(),
        JsonVal::Str(n.produced_artifact.clone()),
    );
    m.insert("message".to_string(), JsonVal::Str(n.message.clone()));
    JsonVal::Obj(m)
}

fn finalize_autopsy(mut out: BTreeMap<String, JsonVal>) -> JsonVal {
    out.insert("ok".to_string(), JsonVal::Bool(true));
    let canonical = to_canonical_json(&JsonVal::Obj(out.clone()));
    let receipt = sha256_hex(canonical.as_bytes());
    out.insert("receipt_sha256".to_string(), JsonVal::Str(receipt));
    JsonVal::Obj(out)
}

pub fn handle_autopsy_build(obj: &BTreeMap<String, JsonVal>) -> JsonVal {
    let raw_log = as_str(obj, "log_text");
    let (clean_log, ansi_stripped, bidi_stripped) = sanitize_build_log(raw_log);
    let (roots, total_err_nodes, collapsed_notes) = extract_dag_roots(&clean_log);
    let cells = parse_matrix_cells(obj);
    let mut out = BTreeMap::new();
    out.insert("ansi_stripped".to_string(), JsonVal::Int(ansi_stripped));
    out.insert("bidi_stripped".to_string(), JsonVal::Int(bidi_stripped));
    out.insert(
        "collapsed_template_notes".to_string(),
        JsonVal::Int(collapsed_notes),
    );
    out.insert(
        "total_error_nodes".to_string(),
        JsonVal::Int(total_err_nodes as i64),
    );
    out.insert(
        "root_errors".to_string(),
        JsonVal::Arr(roots.iter().map(root_to_json).collect()),
    );
    if !raw_log.trim().is_empty() && roots.is_empty() {
        out.insert("verdict".to_string(), JsonVal::Str("BLACK".to_string()));
        out.insert(
            "reason_code".to_string(),
            JsonVal::Str("BLACK_EMPTY_ERROR_DAG".to_string()),
        );
        out.insert("tekmerion".to_string(), JsonVal::Obj(BTreeMap::new()));
        out.insert("probe_cell".to_string(), JsonVal::Obj(BTreeMap::new()));
        out.insert("tied_candidates".to_string(), JsonVal::Arr(Vec::new()));
        return finalize_autopsy(out);
    }
    evaluate_matrix_trairupya(out, &cells)
}

fn evaluate_matrix_trairupya(
    mut out: BTreeMap<String, JsonVal>,
    cells: &[MatrixCell],
) -> JsonVal {
    let fails: Vec<MatrixCell> = cells.iter().filter(|c| c.failed).cloned().collect();
    let passes: Vec<MatrixCell> = cells.iter().filter(|c| !c.failed).cloned().collect();
    if fails.is_empty() {
        out.insert("verdict".to_string(), JsonVal::Str("WHITE".to_string()));
        out.insert(
            "reason_code".to_string(),
            JsonVal::Str("WHITE_AUTOPSY_ROOT_ISOLATED".to_string()),
        );
        out.insert("tekmerion".to_string(), JsonVal::Obj(BTreeMap::new()));
        out.insert("probe_cell".to_string(), JsonVal::Obj(BTreeMap::new()));
        out.insert("tied_candidates".to_string(), JsonVal::Arr(Vec::new()));
        return finalize_autopsy(out);
    }
    let pass_coords: BTreeSet<BTreeMap<String, String>> =
        passes.iter().map(|p| p.coords.clone()).collect();
    if let Some(flaky) = fails.iter().find(|f| pass_coords.contains(&f.coords)) {
        out.insert("verdict".to_string(), JsonVal::Str("BLACK".to_string()));
        out.insert(
            "reason_code".to_string(),
            JsonVal::Str("BLACK_NON_DETERMINISTIC_CELL".to_string()),
        );
        out.insert(
            "flaky_cell_id".to_string(),
            JsonVal::Str(flaky.cell_id.clone()),
        );
        out.insert("tekmerion".to_string(), JsonVal::Obj(BTreeMap::new()));
        out.insert("probe_cell".to_string(), JsonVal::Obj(BTreeMap::new()));
        out.insert("tied_candidates".to_string(), JsonVal::Arr(Vec::new()));
        return finalize_autopsy(out);
    }
    let minimal = find_minimal_trairupya(&fails, &passes);
    if minimal.len() == 1 {
        out.insert("verdict".to_string(), JsonVal::Str("WHITE".to_string()));
        out.insert(
            "reason_code".to_string(),
            JsonVal::Str("WHITE_TRAIRUPYA_TEKMERION_PROVEN".to_string()),
        );
        out.insert("tekmerion".to_string(), conj_to_json(&minimal[0]));
        out.insert("probe_cell".to_string(), JsonVal::Obj(BTreeMap::new()));
        out.insert("tied_candidates".to_string(), JsonVal::Arr(Vec::new()));
        return finalize_autopsy(out);
    }
    if minimal.len() > 1 {
        let probe = synthesize_probe_cell(cells, &fails[0].coords, &minimal);
        let probe_json = probe
            .into_iter()
            .map(|(k, v)| (k, JsonVal::Str(v)))
            .collect();
        out.insert("verdict".to_string(), JsonVal::Str("BLACK".to_string()));
        out.insert(
            "reason_code".to_string(),
            JsonVal::Str("BLACK_CONFOUNDED_AXES".to_string()),
        );
        out.insert("tekmerion".to_string(), JsonVal::Obj(BTreeMap::new()));
        out.insert("probe_cell".to_string(), JsonVal::Obj(probe_json));
        out.insert(
            "tied_candidates".to_string(),
            JsonVal::Arr(minimal.iter().map(conj_to_json).collect()),
        );
        return finalize_autopsy(out);
    }
    out.insert("verdict".to_string(), JsonVal::Str("BLACK".to_string()));
    out.insert(
        "reason_code".to_string(),
        JsonVal::Str("BLACK_NO_TRAIRUPYA_CONJUNCTION".to_string()),
    );
    out.insert("tekmerion".to_string(), JsonVal::Obj(BTreeMap::new()));
    out.insert("probe_cell".to_string(), JsonVal::Obj(BTreeMap::new()));
    out.insert("tied_candidates".to_string(), JsonVal::Arr(Vec::new()));
    finalize_autopsy(out)
}
