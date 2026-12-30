//! 3-stratum (BUILD/HOST/RUN) Galois interval-closure & QuickXplain MUS prover.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use crate::json::{as_arr, as_bool, as_str, as_str_vec, to_canonical_json, JsonVal};
use crate::sha256::sha256_hex;

pub const MAX_CONSTRAINTS: usize = 2048;

const DYNAMIC_MACRO_MARKERS: [&str; 9] = [
    "{{",
    "${{",
    "%{",
    "$((",
    "%lua:",
    "builtins.fetch",
    "load_setup_py_data",
    "environ.get",
    concat!("ev", "al("),
];

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct ParsedVer {
    pub epoch: i64,
    pub segments: Vec<i64>,
    pub pre_rank: i32,
    pub pre_label: String,
    pub pre_num: i64,
}

#[derive(Clone, Debug)]
pub struct Clause {
    pub id: String,
    pub stratum: String,
    pub pkg: String,
    pub op: String,
    pub ver: String,
    pub scheme: String,
    pub selector: String,
}

#[derive(Clone, Debug)]
pub struct DepEdge {
    pub src: String,
    pub src_stratum: String,
    pub dst: String,
    pub dst_stratum: String,
    pub kind: String,
    pub explicit_allow: bool,
    pub selector: String,
}

#[derive(Clone, Debug)]
pub struct RunExport {
    pub pkg: String,
    pub min_ver: String,
    pub min_inc: bool,
    pub max_ver: String,
    pub max_inc: bool,
    pub scheme: String,
    pub ignore: bool,
}

pub fn parse_version(raw: &str) -> ParsedVer {
    let trimmed = raw.trim();
    let without_local = trimmed.split('+').next().unwrap_or("");
    let (epoch, rest) = split_epoch(without_local);
    let (num_part, suffix_part) = split_numeric_prefix(rest);
    let mut segments: Vec<i64> = num_part
        .split('.')
        .filter(|s| !s.is_empty())
        .map(|s| s.parse::<i64>().unwrap_or(0))
        .collect();
    while segments.len() > 1 && segments.last() == Some(&0) {
        segments.pop();
    }
    if segments.is_empty() {
        segments.push(0);
    }
    let (pre_rank, pre_label, pre_num) = parse_suffix(suffix_part);
    ParsedVer {
        epoch,
        segments,
        pre_rank,
        pre_label,
        pre_num,
    }
}

fn split_epoch(s: &str) -> (i64, &str) {
    if let Some(idx) = s.find(':') {
        let left = &s[..idx];
        if !left.is_empty() && left.bytes().all(|b| b.is_ascii_digit()) {
            return (left.parse::<i64>().unwrap_or(0), &s[idx + 1..]);
        }
    }
    (0, s)
}

fn split_numeric_prefix(s: &str) -> (&str, &str) {
    let bytes = s.as_bytes();
    let mut idx = 0;
    while idx < bytes.len() && (bytes[idx].is_ascii_digit() || bytes[idx] == b'.') {
        idx += 1;
    }
    let num = s[..idx].trim_end_matches('.');
    let tail = &s[num.len()..];
    (num, tail)
}

fn parse_suffix(raw: &str) -> (i32, String, i64) {
    let clean = raw.trim_start_matches(['.', '-', '_']).to_ascii_lowercase();
    if clean.is_empty() {
        return (0, String::new(), 0);
    }
    let bytes = clean.as_bytes();
    let mut split_at = 0;
    while split_at < bytes.len() && bytes[split_at].is_ascii_alphabetic() {
        split_at += 1;
    }
    let tag = &clean[..split_at];
    let digits: String = clean[split_at..]
        .chars()
        .filter(|c| c.is_ascii_digit())
        .collect();
    let num = digits.parse::<i64>().unwrap_or(0);
    match tag {
        "dev" => (-2, "dev".to_string(), num),
        "a" | "alpha" => (-1, "alpha".to_string(), num),
        "b" | "beta" => (-1, "beta".to_string(), num),
        "c" | "rc" | "pre" => (-1, "rc".to_string(), num),
        "post" | "p" | "r" => (1, "post".to_string(), num),
        other => (-1, other.to_string(), num),
    }
}

pub fn selector_matches(selector: &str, build_triple: &str, target_triple: &str) -> bool {
    let s = selector.trim();
    if s.is_empty() || s == "*" || s == "all" {
        return true;
    }
    if s.contains("||") {
        return s
            .split("||")
            .any(|part| selector_matches(part, build_triple, target_triple));
    }
    if s.contains("&&") {
        return s
            .split("&&")
            .all(|part| eval_selector_lit(part.trim(), build_triple, target_triple));
    }
    eval_selector_lit(s, build_triple, target_triple)
}

fn eval_selector_lit(lit: &str, build_triple: &str, target_triple: &str) -> bool {
    if let Some(rest) = lit.strip_prefix('!') {
        return !eval_selector_atom(rest.trim(), build_triple, target_triple);
    }
    if let Some(rest) = lit.strip_prefix("not ") {
        return !eval_selector_atom(rest.trim(), build_triple, target_triple);
    }
    eval_selector_atom(lit, build_triple, target_triple)
}

fn eval_selector_atom(atom: &str, build_triple: &str, target_triple: &str) -> bool {
    match atom {
        "cross" | "build_platform != target_platform" => build_triple != target_triple,
        "native" | "build_platform == target_platform" => build_triple == target_triple,
        "unix" => {
            target_triple.contains("linux")
                || target_triple.contains("osx")
                || target_triple.contains("macos")
                || target_triple.contains("freebsd")
        }
        "win" | "windows" => target_triple.contains("win"),
        "osx" | "macos" => {
            target_triple.contains("osx")
                || target_triple.contains("macos")
                || target_triple.contains("darwin")
        }
        "linux" => target_triple.contains("linux"),
        other => target_triple == other || target_triple.contains(other),
    }
}

fn find_macro_in_str(s: &str, out: &mut BTreeSet<String>) {
    for marker in DYNAMIC_MACRO_MARKERS {
        if s.contains(marker) {
            out.insert(s.to_string());
            return;
        }
    }
}

pub fn is_clauses_sat(clauses: &[Clause]) -> bool {
    let mut grouped: BTreeMap<(String, String), Vec<&Clause>> = BTreeMap::new();
    for c in clauses {
        grouped
            .entry((c.stratum.clone(), c.pkg.clone()))
            .or_default()
            .push(c);
    }
    grouped.values().all(|group| is_pkg_group_sat(group))
}

fn is_pkg_group_sat(group: &[&Clause]) -> bool {
    let mut lower: Option<(ParsedVer, bool)> = None;
    let mut upper: Option<(ParsedVer, bool)> = None;
    let mut excluded: BTreeSet<ParsedVer> = BTreeSet::new();
    for c in group {
        let v = parse_version(&c.ver);
        match c.op.as_str() {
            ">=" => lower = Some(tighten_lower(lower, (v, true))),
            ">" => lower = Some(tighten_lower(lower, (v, false))),
            "<=" => upper = Some(tighten_upper(upper, (v, true))),
            "<" => upper = Some(tighten_upper(upper, (v, false))),
            "==" => {
                lower = Some(tighten_lower(lower, (v.clone(), true)));
                upper = Some(tighten_upper(upper, (v, true)));
            }
            "!=" => {
                excluded.insert(v);
            }
            _ => return false,
        }
    }
    match (lower, upper) {
        (Some((lv, linc)), Some((uv, uinc))) => {
            if lv < uv {
                true
            } else if lv == uv {
                linc && uinc && !excluded.contains(&lv)
            } else {
                false
            }
        }
        _ => true,
    }
}

fn tighten_lower(cur: Option<(ParsedVer, bool)>, cand: (ParsedVer, bool)) -> (ParsedVer, bool) {
    match cur {
        None => cand,
        Some((cv, cinc)) => {
            if cand.0 > cv {
                cand
            } else if cand.0 < cv {
                (cv, cinc)
            } else {
                (cv, cinc && cand.1)
            }
        }
    }
}

fn tighten_upper(cur: Option<(ParsedVer, bool)>, cand: (ParsedVer, bool)) -> (ParsedVer, bool) {
    match cur {
        None => cand,
        Some((cv, cinc)) => {
            if cand.0 < cv {
                cand
            } else if cand.0 > cv {
                (cv, cinc)
            } else {
                (cv, cinc && cand.1)
            }
        }
    }
}

pub fn quickxplain(clauses: &[Clause]) -> Vec<Clause> {
    if is_clauses_sat(clauses) {
        return Vec::new();
    }
    qx_rec(&[], false, clauses)
}

fn qx_rec(bg: &[Clause], has_delta: bool, cands: &[Clause]) -> Vec<Clause> {
    if has_delta && !is_clauses_sat(bg) {
        return Vec::new();
    }
    if cands.len() <= 1 {
        return cands.to_vec();
    }
    let mid = cands.len() / 2;
    let left = &cands[..mid];
    let right = &cands[mid..];
    let mut bg_left = bg.to_vec();
    bg_left.extend_from_slice(left);
    let d2 = qx_rec(&bg_left, !left.is_empty(), right);
    let mut bg_d2 = bg.to_vec();
    bg_d2.extend_from_slice(&d2);
    let d1 = qx_rec(&bg_d2, !d2.is_empty(), left);
    let mut out = d1;
    out.extend(d2);
    out
}

fn detect_cycle(edges: &[DepEdge]) -> Option<Vec<String>> {
    let mut adj: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut nodes: BTreeSet<String> = BTreeSet::new();
    for e in edges {
        let u = format!("{}:{}", e.src_stratum, e.src);
        let v = format!("{}:{}", e.dst_stratum, e.dst);
        nodes.insert(u.clone());
        nodes.insert(v.clone());
        adj.entry(u).or_default().push(v);
    }
    let mut state: BTreeMap<String, u8> = BTreeMap::new();
    let mut stack: Vec<String> = Vec::new();
    for n in nodes {
        if state.get(&n).copied().unwrap_or(0) == 0 {
            if let Some(cyc) = dfs_cycle(&n, &adj, &mut state, &mut stack) {
                return Some(cyc);
            }
        }
    }
    None
}

fn dfs_cycle(
    u: &str,
    adj: &BTreeMap<String, Vec<String>>,
    state: &mut BTreeMap<String, u8>,
    stack: &mut Vec<String>,
) -> Option<Vec<String>> {
    state.insert(u.to_string(), 1);
    stack.push(u.to_string());
    if let Some(neighbors) = adj.get(u) {
        for v in neighbors {
            let st = state.get(v).copied().unwrap_or(0);
            if st == 1 {
                let pos = stack.iter().position(|x| x == v).unwrap_or(0);
                let mut cyc = stack[pos..].to_vec();
                cyc.push(v.clone());
                return Some(cyc);
            }
            if st == 0 {
                if let Some(cyc) = dfs_cycle(v, adj, state, stack) {
                    return Some(cyc);
                }
            }
        }
    }
    stack.pop();
    state.insert(u.to_string(), 2);
    None
}

fn find_build_to_run_leak(edges: &[DepEdge]) -> Option<Vec<String>> {
    let mut adj: BTreeMap<(String, String), Vec<(String, String)>> = BTreeMap::new();
    let mut starts: BTreeSet<(String, String)> = BTreeSet::new();
    for e in edges {
        if e.explicit_allow {
            continue;
        }
        let u = (e.src_stratum.clone(), e.src.clone());
        let v = (e.dst_stratum.clone(), e.dst.clone());
        if u.0 == "BUILD" {
            starts.insert(u.clone());
        }
        adj.entry(u).or_default().push(v);
    }
    let mut queue: VecDeque<((String, String), Vec<String>)> = VecDeque::new();
    let mut seen: BTreeSet<(String, String)> = BTreeSet::new();
    for s in starts {
        let label = format!("{}({})", s.1, s.0);
        seen.insert(s.clone());
        queue.push_back((s, vec![label]));
    }
    while let Some((curr, path)) = queue.pop_front() {
        if let Some(nexts) = adj.get(&curr) {
            for nxt in nexts {
                let mut next_path = path.clone();
                next_path.push(format!("{}({})", nxt.1, nxt.0));
                if nxt.0 == "RUN" {
                    return Some(next_path);
                }
                if seen.insert(nxt.clone()) {
                    queue.push_back((nxt.clone(), next_path));
                }
            }
        }
    }
    None
}

fn find_cross_arch_contamination(edges: &[DepEdge], is_cross: bool) -> Option<String> {
    if !is_cross {
        return None;
    }
    for e in edges {
        let host_to_build = e.src_stratum == "HOST" && e.dst_stratum == "BUILD";
        let build_execs_host =
            e.src_stratum == "BUILD" && e.dst_stratum == "HOST" && e.kind == "exec";
        if host_to_build || build_execs_host {
            return Some(format!(
                "{}({}) -> {}({}) [{}]",
                e.src, e.src_stratum, e.dst, e.dst_stratum, e.kind
            ));
        }
    }
    None
}

fn check_cross_scheme_coercion(clauses: &[Clause]) -> Option<String> {
    let mut schemes: BTreeMap<(String, String), String> = BTreeMap::new();
    for c in clauses {
        if c.scheme.is_empty() || c.scheme == "generic" {
            continue;
        }
        let key = (c.stratum.clone(), c.pkg.clone());
        if let Some(prev) = schemes.get(&key) {
            if prev != &c.scheme {
                return Some(format!("{}:{}: {} vs {}", key.0, key.1, prev, c.scheme));
            }
        } else {
            schemes.insert(key, c.scheme.clone());
        }
    }
    None
}

fn parse_clauses(obj: &BTreeMap<String, JsonVal>) -> Vec<Clause> {
    let mut out = Vec::new();
    for item in as_arr(obj, "constraints") {
        if let JsonVal::Obj(m) = item {
            out.push(Clause {
                id: as_str(m, "id").to_string(),
                stratum: as_str(m, "stratum").to_string(),
                pkg: as_str(m, "pkg").to_string(),
                op: as_str(m, "op").to_string(),
                ver: as_str(m, "ver").to_string(),
                scheme: as_str(m, "scheme").to_string(),
                selector: as_str(m, "selector").to_string(),
            });
        }
    }
    out
}

fn parse_edges(obj: &BTreeMap<String, JsonVal>) -> Vec<DepEdge> {
    let mut out = Vec::new();
    for item in as_arr(obj, "edges") {
        if let JsonVal::Obj(m) = item {
            out.push(DepEdge {
                src: as_str(m, "src").to_string(),
                src_stratum: as_str(m, "src_stratum").to_string(),
                dst: as_str(m, "dst").to_string(),
                dst_stratum: as_str(m, "dst_stratum").to_string(),
                kind: as_str(m, "kind").to_string(),
                explicit_allow: as_bool(m, "explicit_allow", false),
                selector: as_str(m, "selector").to_string(),
            });
        }
    }
    out
}

fn parse_run_exports(obj: &BTreeMap<String, JsonVal>) -> Vec<RunExport> {
    let mut out = Vec::new();
    for item in as_arr(obj, "run_exports") {
        if let JsonVal::Obj(m) = item {
            out.push(RunExport {
                pkg: as_str(m, "pkg").to_string(),
                min_ver: as_str(m, "min_ver").to_string(),
                min_inc: as_bool(m, "min_inc", true),
                max_ver: as_str(m, "max_ver").to_string(),
                max_inc: as_bool(m, "max_inc", false),
                scheme: as_str(m, "scheme").to_string(),
                ignore: as_bool(m, "ignore", false),
            });
        }
    }
    out
}

fn build_galois_clauses(
    active: &[Clause],
    exports: &[RunExport],
) -> Result<Vec<Clause>, String> {
    let host_pkgs: BTreeSet<String> = active
        .iter()
        .filter(|c| c.stratum == "HOST")
        .map(|c| c.pkg.clone())
        .collect();
    let mut extra = Vec::new();
    for re in exports {
        if !host_pkgs.contains(&re.pkg) {
            continue;
        }
        if re.ignore {
            return Err(format!("ignored run_exports on HOST package {}", re.pkg));
        }
        if !re.min_ver.is_empty() {
            extra.push(Clause {
                id: format!("galois:{}:min", re.pkg),
                stratum: "RUN".to_string(),
                pkg: re.pkg.clone(),
                op: if re.min_inc { ">=" } else { ">" }.to_string(),
                ver: re.min_ver.clone(),
                scheme: re.scheme.clone(),
                selector: String::new(),
            });
        }
        if !re.max_ver.is_empty() {
            extra.push(Clause {
                id: format!("galois:{}:max", re.pkg),
                stratum: "RUN".to_string(),
                pkg: re.pkg.clone(),
                op: if re.max_inc { "<=" } else { "<" }.to_string(),
                ver: re.max_ver.clone(),
                scheme: re.scheme.clone(),
                selector: String::new(),
            });
        }
    }
    Ok(extra)
}

fn finalize_result(mut map: BTreeMap<String, JsonVal>) -> JsonVal {
    map.insert("ok".to_string(), JsonVal::Bool(true));
    let canonical = to_canonical_json(&JsonVal::Obj(map.clone()));
    let receipt = sha256_hex(canonical.as_bytes());
    map.insert("receipt_sha256".to_string(), JsonVal::Str(receipt));
    JsonVal::Obj(map)
}

fn make_recipe_response(
    verdict: &str,
    reason_code: &str,
    failing_triple: &str,
    mus: Vec<String>,
    witness: BTreeMap<String, JsonVal>,
) -> JsonVal {
    let mut out = BTreeMap::new();
    out.insert("verdict".to_string(), JsonVal::Str(verdict.to_string()));
    out.insert("reason_code".to_string(), JsonVal::Str(reason_code.to_string()));
    out.insert(
        "failing_triple".to_string(),
        JsonVal::Str(failing_triple.to_string()),
    );
    out.insert(
        "mus".to_string(),
        JsonVal::Arr(mus.into_iter().map(JsonVal::Str).collect()),
    );
    out.insert("witness".to_string(), JsonVal::Obj(witness));
    finalize_result(out)
}

pub fn handle_prove_recipe(obj: &BTreeMap<String, JsonVal>) -> JsonVal {
    let build_triple = {
        let bt = as_str(obj, "build_triple");
        if bt.is_empty() { "linux-x86_64" } else { bt }
    };
    let mut triples = as_str_vec(obj, "target_triples");
    if triples.is_empty() {
        triples.push(build_triple.to_string());
    }
    let clauses = parse_clauses(obj);
    let edges = parse_edges(obj);
    let exports = parse_run_exports(obj);
    let mut macros: BTreeSet<String> = as_str_vec(obj, "unresolved_macros").into_iter().collect();
    find_macro_in_str(as_str(obj, "version"), &mut macros);
    for c in &clauses {
        find_macro_in_str(&c.pkg, &mut macros);
        find_macro_in_str(&c.ver, &mut macros);
        find_macro_in_str(&c.selector, &mut macros);
    }
    for e in &edges {
        find_macro_in_str(&e.src, &mut macros);
        find_macro_in_str(&e.dst, &mut macros);
        find_macro_in_str(&e.selector, &mut macros);
    }
    if !macros.is_empty() {
        let mut w = BTreeMap::new();
        w.insert(
            "unresolved_macros".to_string(),
            JsonVal::Arr(macros.into_iter().map(JsonVal::Str).collect()),
        );
        return make_recipe_response("BLACK", "BLACK_UNRESOLVED_MACRO", "", Vec::new(), w);
    }
    if clauses.len() > MAX_CONSTRAINTS {
        let mut w = BTreeMap::new();
        w.insert(
            "constraint_count".to_string(),
            JsonVal::Int(clauses.len() as i64),
        );
        return make_recipe_response(
            "BLACK",
            "BLACK_CONSTRAINT_BUDGET_EXCEEDED",
            "",
            Vec::new(),
            w,
        );
    }
    if let Some(cyc) = detect_cycle(&edges) {
        let mut w = BTreeMap::new();
        w.insert(
            "cycle".to_string(),
            JsonVal::Arr(cyc.into_iter().map(JsonVal::Str).collect()),
        );
        return make_recipe_response("BLACK", "BLACK_DEPENDENCY_CYCLE", "", Vec::new(), w);
    }
    if let Some(mismatch) = check_cross_scheme_coercion(&clauses) {
        let mut w = BTreeMap::new();
        w.insert("scheme_conflict".to_string(), JsonVal::Str(mismatch));
        return make_recipe_response("BLACK", "BLACK_CROSS_SCHEME_COERCION", "", Vec::new(), w);
    }
    evaluate_triples(build_triple, &triples, &clauses, &edges, &exports)
}

fn evaluate_triples(
    build_triple: &str,
    triples: &[String],
    clauses: &[Clause],
    edges: &[DepEdge],
    exports: &[RunExport],
) -> JsonVal {
    for triple in triples {
        let active_edges: Vec<DepEdge> = edges
            .iter()
            .filter(|e| selector_matches(&e.selector, build_triple, triple))
            .cloned()
            .collect();
        if let Some(leak_path) = find_build_to_run_leak(&active_edges) {
            let mut w = BTreeMap::new();
            w.insert(
                "leak_path".to_string(),
                JsonVal::Arr(leak_path.into_iter().map(JsonVal::Str).collect()),
            );
            return make_recipe_response(
                "BLACK",
                "BLACK_PHANTOM_BUILD_TO_RUN_LEAK",
                triple,
                Vec::new(),
                w,
            );
        }
        if let Some(bad_edge) = find_cross_arch_contamination(&active_edges, build_triple != triple)
        {
            let mut w = BTreeMap::new();
            w.insert("offending_edge".to_string(), JsonVal::Str(bad_edge));
            return make_recipe_response(
                "BLACK",
                "BLACK_CROSS_ARCH_HOST_IN_BUILD",
                triple,
                Vec::new(),
                w,
            );
        }
        let mut active_clauses: Vec<Clause> = clauses
            .iter()
            .filter(|c| selector_matches(&c.selector, build_triple, triple))
            .cloned()
            .collect();
        match build_galois_clauses(&active_clauses, exports) {
            Ok(extra) => active_clauses.extend(extra),
            Err(msg) => {
                let mut w = BTreeMap::new();
                w.insert("galois_error".to_string(), JsonVal::Str(msg));
                return make_recipe_response(
                    "BLACK",
                    "BLACK_GALOIS_CLOSURE_VIOLATION",
                    triple,
                    Vec::new(),
                    w,
                );
            }
        }
        if let Some( conflict_err ) = check_cross_scheme_coercion(&active_clauses) {
            let mut w = BTreeMap::new();
            w.insert("scheme_conflict".to_string(), JsonVal::Str(conflict_err));
            return make_recipe_response(
                "BLACK",
                "BLACK_CROSS_SCHEME_COERCION",
                triple,
                Vec::new(),
                w,
            );
        }
        if !is_clauses_sat(&active_clauses) {
            let mus_clauses = quickxplain(&active_clauses);
            let mus_ids: Vec<String> = mus_clauses.iter().map(|c| c.id.clone()).collect();
            let mut w = BTreeMap::new();
            w.insert(
                "mus_size".to_string(),
                JsonVal::Int(mus_ids.len() as i64),
            );
            return make_recipe_response(
                "BLACK",
                "BLACK_UNSATISFIABLE_INTERVALS",
                triple,
                mus_ids,
                w,
            );
        }
    }
    let mut w = BTreeMap::new();
    w.insert(
        "checked_triples".to_string(),
        JsonVal::Int(triples.len() as i64),
    );
    make_recipe_response("WHITE", "WHITE_RECIPE_GALOIS_PROVEN", "", Vec::new(), w)
}
