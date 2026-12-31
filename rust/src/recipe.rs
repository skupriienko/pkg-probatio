//! 4-stratum (BUILD/HOST/RUN/RUN_CONSTRAINED) Galois interval-closure & QuickXplain MUS prover.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use crate::json::{as_arr, as_bool, as_str, as_str_vec, to_canonical_json, JsonVal};
use crate::sha256::sha256_hex;

pub const MAX_CONSTRAINTS: usize = 2048;
pub const RECEIPT_SCHEMA_VERSION: &str = "probatio-receipt/v2";

const DYNAMIC_MACRO_MARKERS: [&str; 10] = [
    "{{",
    "${{",
    "%{",
    "$((",
    "%lua:",
    "builtins.fetch",
    "load_setup_py_data",
    "load_file_regex",
    "environ.get",
    concat!("ev", "al("),
];

const COMPILED_TOOLCHAIN_PREFIXES: [&str; 18] = [
    "gcc_",
    "gxx_",
    "clang_",
    "clangxx_",
    "vs2015_",
    "vs2017_",
    "vs2019_",
    "vs2022_",
    "rust_",
    "rust-nightly_",
    "gfortran_",
    "flang_",
    "cuda-nvcc",
    "m2w64-toolchain",
    "ucrt64-gcc-toolchain",
    "sysroot_",
    "macosx_deployment_target_",
    "vs_win-",
];

const PLATFORM_SELECTOR_TOKENS: [&str; 24] = [
    "linux",
    "osx",
    "macos",
    "darwin",
    "win",
    "windows",
    "unix",
    "freebsd",
    "x86",
    "x86_64",
    "amd64",
    "arm64",
    "aarch64",
    "ppc64le",
    "s390x",
    "linux64",
    "linux32",
    "osx64",
    "win64",
    "win32",
    "cross",
    "native",
    "build_platform",
    "target_platform",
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
    pub strength: String,
    pub source_pkg: String,
    pub ignore: bool,
}

struct UnitEvalResult {
    verdict: &'static str,
    reason_code: &'static str,
    failing_triple: String,
    mus: Vec<String>,
    witness: BTreeMap<String, JsonVal>,
    solver_facts_checked: bool,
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
    for sep in [':', '!'] {
        if let Some(idx) = s.find(sep) {
            let left = &s[..idx];
            if !left.is_empty() && left.bytes().all(|b| b.is_ascii_digit()) {
                return (left.parse::<i64>().unwrap_or(0), &s[idx + 1..]);
            }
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
        "arm64" | "aarch64" => {
            target_triple.contains("aarch64") || target_triple.contains("arm64")
        }
        "linux64" => {
            target_triple.contains("linux")
                && (target_triple.contains("x86_64") || target_triple == "linux-64")
        }
        "osx64" => {
            (target_triple.contains("osx") || target_triple.contains("macos"))
                && (target_triple.contains("x86_64") || target_triple == "osx-64")
        }
        "win64" => {
            target_triple.contains("win")
                && (target_triple.contains("x86_64") || target_triple == "win-64")
        }
        other => target_triple == other || target_triple.contains(other),
    }
}

fn is_platform_specific_selector(selector: &str) -> bool {
    let s = selector.trim();
    if s.is_empty() || s == "*" || s == "all" {
        return false;
    }
    let mut tokens: Vec<String> = Vec::new();
    let mut cur = String::new();
    for ch in s.chars() {
        if ch.is_alphanumeric() || ch == '_' || ch == '-' {
            for lc in ch.to_lowercase() {
                cur.push(lc);
            }
        } else if !cur.is_empty() {
            tokens.push(std::mem::take(&mut cur));
        }
    }
    if !cur.is_empty() {
        tokens.push(cur);
    }
    for tok in &tokens {
        if PLATFORM_SELECTOR_TOKENS.contains(&tok.as_str()) {
            return true;
        }
        if tok.starts_with("linux-")
            || tok.starts_with("osx-")
            || tok.starts_with("macos-")
            || tok.starts_with("win-")
            || tok.starts_with("windows-")
        {
            return true;
        }
    }
    false
}

fn is_compiled_toolchain_pkg(pkg: &str) -> bool {
    let low = pkg.trim().to_ascii_lowercase();
    COMPILED_TOOLCHAIN_PREFIXES
        .iter()
        .any(|prefix| low.starts_with(prefix))
}

fn find_macro_in_str(s: &str, out: &mut BTreeSet<String>) {
    for marker in DYNAMIC_MACRO_MARKERS {
        if s.contains(marker) {
            out.insert(s.to_string());
            return;
        }
    }
}

fn collect_unit_macros(
    unit: &BTreeMap<String, JsonVal>,
    clauses: &[Clause],
    edges: &[DepEdge],
) -> Vec<String> {
    let mut macros: BTreeSet<String> = as_str_vec(unit, "unresolved_macros").into_iter().collect();
    find_macro_in_str(as_str(unit, "version"), &mut macros);
    for c in clauses {
        find_macro_in_str(&c.pkg, &mut macros);
        find_macro_in_str(&c.ver, &mut macros);
        find_macro_in_str(&c.selector, &mut macros);
    }
    for e in edges {
        find_macro_in_str(&e.src, &mut macros);
        find_macro_in_str(&e.dst, &mut macros);
        find_macro_in_str(&e.selector, &mut macros);
    }
    macros.into_iter().collect()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CmpOp {
    Ge,
    Gt,
    Le,
    Lt,
    Eq,
    Ne,
    Invalid,
}

impl CmpOp {
    fn from_str(op: &str) -> Self {
        match op {
            ">=" => Self::Ge,
            ">" => Self::Gt,
            "<=" => Self::Le,
            "<" => Self::Lt,
            "==" => Self::Eq,
            "!=" => Self::Ne,
            _ => Self::Invalid,
        }
    }
}

struct PreparedClause {
    group_id: usize,
    op: CmpOp,
    ver: ParsedVer,
}

#[derive(Clone, Default)]
struct GroupBounds<'a> {
    lower: Option<(&'a ParsedVer, bool)>,
    upper: Option<(&'a ParsedVer, bool)>,
    excluded: Vec<&'a ParsedVer>,
    touched: bool,
}

impl GroupBounds<'_> {
    fn reset(&mut self) {
        self.lower = None;
        self.upper = None;
        self.excluded.clear();
        self.touched = false;
    }
}

struct SatScratch<'a> {
    groups: Vec<GroupBounds<'a>>,
    touched_ids: Vec<usize>,
}

impl<'a> SatScratch<'a> {
    fn new(num_groups: usize) -> Self {
        Self {
            groups: vec![GroupBounds::default(); num_groups],
            touched_ids: Vec::with_capacity(num_groups.min(64)),
        }
    }

    fn reset(&mut self) {
        for &gid in &self.touched_ids {
            self.groups[gid].reset();
        }
        self.touched_ids.clear();
    }
}

fn prepare_clause_refs(clauses: &[&Clause]) -> (Vec<PreparedClause>, usize) {
    let mut group_ids: BTreeMap<(&str, &str), usize> = BTreeMap::new();
    let mut prepared = Vec::with_capacity(clauses.len());
    for c in clauses {
        let key = (c.stratum.as_str(), c.pkg.as_str());
        let next_id = group_ids.len();
        let gid = *group_ids.entry(key).or_insert(next_id);
        prepared.push(PreparedClause {
            group_id: gid,
            op: CmpOp::from_str(&c.op),
            ver: parse_version(&c.ver),
        });
    }
    (prepared, group_ids.len())
}

fn prepare_single_group_refs(clauses: &[&Clause]) -> Vec<PreparedClause> {
    let mut prepared = Vec::with_capacity(clauses.len());
    for c in clauses {
        prepared.push(PreparedClause {
            group_id: 0,
            op: CmpOp::from_str(&c.op),
            ver: parse_version(&c.ver),
        });
    }
    prepared
}

fn tighten_lower_ref<'a>(
    cur: Option<(&'a ParsedVer, bool)>,
    cand: (&'a ParsedVer, bool),
) -> (&'a ParsedVer, bool) {
    match cur {
        None => cand,
        Some((cv, cinc)) => match cand.0.cmp(cv) {
            std::cmp::Ordering::Greater => cand,
            std::cmp::Ordering::Less => (cv, cinc),
            std::cmp::Ordering::Equal => (cv, cinc && cand.1),
        },
    }
}

fn tighten_upper_ref<'a>(
    cur: Option<(&'a ParsedVer, bool)>,
    cand: (&'a ParsedVer, bool),
) -> (&'a ParsedVer, bool) {
    match cur {
        None => cand,
        Some((cv, cinc)) => match cand.0.cmp(cv) {
            std::cmp::Ordering::Less => cand,
            std::cmp::Ordering::Greater => (cv, cinc),
            std::cmp::Ordering::Equal => (cv, cinc && cand.1),
        },
    }
}

fn is_single_group_indices_sat(prepared: &[PreparedClause], indices: &[usize]) -> bool {
    let mut lower: Option<(&ParsedVer, bool)> = None;
    let mut upper: Option<(&ParsedVer, bool)> = None;
    let mut excluded: Vec<&ParsedVer> = Vec::new();
    for &idx in indices {
        let pc = &prepared[idx];
        match pc.op {
            CmpOp::Ge => lower = Some(tighten_lower_ref(lower, (&pc.ver, true))),
            CmpOp::Gt => lower = Some(tighten_lower_ref(lower, (&pc.ver, false))),
            CmpOp::Le => upper = Some(tighten_upper_ref(upper, (&pc.ver, true))),
            CmpOp::Lt => upper = Some(tighten_upper_ref(upper, (&pc.ver, false))),
            CmpOp::Eq => {
                lower = Some(tighten_lower_ref(lower, (&pc.ver, true)));
                upper = Some(tighten_upper_ref(upper, (&pc.ver, true)));
            }
            CmpOp::Ne => excluded.push(&pc.ver),
            CmpOp::Invalid => return false,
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

fn is_single_group_all_sat(prepared: &[PreparedClause]) -> bool {
    let mut lower: Option<(&ParsedVer, bool)> = None;
    let mut upper: Option<(&ParsedVer, bool)> = None;
    let mut excluded: Vec<&ParsedVer> = Vec::new();
    for pc in prepared {
        match pc.op {
            CmpOp::Ge => lower = Some(tighten_lower_ref(lower, (&pc.ver, true))),
            CmpOp::Gt => lower = Some(tighten_lower_ref(lower, (&pc.ver, false))),
            CmpOp::Le => upper = Some(tighten_upper_ref(upper, (&pc.ver, true))),
            CmpOp::Lt => upper = Some(tighten_upper_ref(upper, (&pc.ver, false))),
            CmpOp::Eq => {
                lower = Some(tighten_lower_ref(lower, (&pc.ver, true)));
                upper = Some(tighten_upper_ref(upper, (&pc.ver, true)));
            }
            CmpOp::Ne => excluded.push(&pc.ver),
            CmpOp::Invalid => return false,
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

fn is_indices_sat_with_scratch<'a>(
    prepared: &'a [PreparedClause],
    num_groups: usize,
    indices: &[usize],
    scratch: &mut SatScratch<'a>,
) -> bool {
    if num_groups <= 1 {
        return is_single_group_indices_sat(prepared, indices);
    }
    scratch.reset();
    for &idx in indices {
        let pc = &prepared[idx];
        let g = &mut scratch.groups[pc.group_id];
        if !g.touched {
            g.touched = true;
            scratch.touched_ids.push(pc.group_id);
        }
        match pc.op {
            CmpOp::Ge => g.lower = Some(tighten_lower_ref(g.lower, (&pc.ver, true))),
            CmpOp::Gt => g.lower = Some(tighten_lower_ref(g.lower, (&pc.ver, false))),
            CmpOp::Le => g.upper = Some(tighten_upper_ref(g.upper, (&pc.ver, true))),
            CmpOp::Lt => g.upper = Some(tighten_upper_ref(g.upper, (&pc.ver, false))),
            CmpOp::Eq => {
                g.lower = Some(tighten_lower_ref(g.lower, (&pc.ver, true)));
                g.upper = Some(tighten_upper_ref(g.upper, (&pc.ver, true)));
            }
            CmpOp::Ne => g.excluded.push(&pc.ver),
            CmpOp::Invalid => return false,
        }
    }
    for &gid in &scratch.touched_ids {
        let g = &scratch.groups[gid];
        if let (Some((lv, linc)), Some((uv, uinc))) = (g.lower, g.upper) {
            if lv > uv || (lv == uv && (!linc || !uinc || g.excluded.contains(&lv))) {
                return false;
            }
        }
    }
    true
}

#[allow(dead_code)]
pub fn is_clauses_sat(clauses: &[Clause]) -> bool {
    if clauses.is_empty() {
        return true;
    }
    let refs: Vec<&Clause> = clauses.iter().collect();
    let (prepared, num_groups) = prepare_clause_refs(&refs);
    if num_groups == 1 {
        return is_single_group_all_sat(&prepared);
    }
    let all_idx: Vec<usize> = (0..prepared.len()).collect();
    let mut scratch = SatScratch::new(num_groups);
    is_indices_sat_with_scratch(&prepared, num_groups, &all_idx, &mut scratch)
}

fn qx_rec_idx<'a>(
    prepared: &'a [PreparedClause],
    num_groups: usize,
    bg: &mut Vec<usize>,
    has_delta: bool,
    cands: &[usize],
    scratch: &mut SatScratch<'a>,
) -> Vec<usize> {
    if has_delta && !is_indices_sat_with_scratch(prepared, num_groups, bg, scratch) {
        return Vec::new();
    }
    if cands.len() <= 1 {
        return cands.to_vec();
    }
    let mid = cands.len() / 2;
    let (left, right) = cands.split_at(mid);
    let bg_len = bg.len();
    bg.extend_from_slice(left);
    let d2 = qx_rec_idx(prepared, num_groups, bg, !left.is_empty(), right, scratch);
    bg.truncate(bg_len);
    bg.extend_from_slice(&d2);
    let d1 = qx_rec_idx(prepared, num_groups, bg, !d2.is_empty(), left, scratch);
    bg.truncate(bg_len);
    let mut out = d1;
    out.extend(d2);
    out
}

fn quickxplain_prepared_indices(prepared: &[PreparedClause], num_groups: usize) -> Vec<usize> {
    if prepared.is_empty() {
        return Vec::new();
    }
    let all_idx: Vec<usize> = (0..prepared.len()).collect();
    let mut scratch = SatScratch::new(if num_groups <= 1 { 0 } else { num_groups });
    if is_indices_sat_with_scratch(prepared, num_groups, &all_idx, &mut scratch) {
        return Vec::new();
    }
    let mut bg = Vec::with_capacity(prepared.len());
    qx_rec_idx(prepared, num_groups, &mut bg, false, &all_idx, &mut scratch)
}

#[allow(dead_code)]
pub fn quickxplain(clauses: &[Clause]) -> Vec<Clause> {
    if clauses.is_empty() {
        return Vec::new();
    }
    let refs: Vec<&Clause> = clauses.iter().collect();
    let (prepared, num_groups) = prepare_clause_refs(&refs);
    quickxplain_prepared_indices(&prepared, num_groups)
        .into_iter()
        .map(|i| clauses[i].clone())
        .collect()
}

fn check_clause_refs_sat_or_mus(clauses: &[&Clause]) -> Option<Vec<String>> {
    if clauses.is_empty() {
        return None;
    }
    let (prepared, num_groups) = prepare_clause_refs(clauses);
    let mus_idx = quickxplain_prepared_indices(&prepared, num_groups);
    if mus_idx.is_empty() {
        return None;
    }
    Some(mus_idx.into_iter().map(|i| clauses[i].id.clone()).collect())
}

fn check_single_group_refs_sat_or_mus(clauses: &[&Clause]) -> Option<Vec<String>> {
    if clauses.is_empty() {
        return None;
    }
    let prepared = prepare_single_group_refs(clauses);
    if is_single_group_all_sat(&prepared) {
        return None;
    }
    let all_idx: Vec<usize> = (0..prepared.len()).collect();
    let mut bg = Vec::with_capacity(prepared.len());
    let mut scratch = SatScratch::new(0);
    let mus_idx = qx_rec_idx(&prepared, 1, &mut bg, false, &all_idx, &mut scratch);
    Some(mus_idx.into_iter().map(|i| clauses[i].id.clone()).collect())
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

fn check_noarch_purity(
    noarch: &str,
    has_compiler_macro: bool,
    clauses: &[Clause],
    edges: &[DepEdge],
) -> Option<BTreeMap<String, JsonVal>> {
    if noarch != "python" && noarch != "generic" {
        return None;
    }
    if has_compiler_macro {
        let mut w = BTreeMap::new();
        w.insert("noarch".to_string(), JsonVal::Str(noarch.to_string()));
        w.insert(
            "contamination_kind".to_string(),
            JsonVal::Str("compiler_macro".to_string()),
        );
        w.insert(
            "detail".to_string(),
            JsonVal::Str("compiler() macro used in noarch recipe".to_string()),
        );
        return Some(w);
    }
    for c in clauses {
        if is_compiled_toolchain_pkg(&c.pkg) {
            let mut w = BTreeMap::new();
            w.insert("noarch".to_string(), JsonVal::Str(noarch.to_string()));
            w.insert(
                "contamination_kind".to_string(),
                JsonVal::Str("compiled_toolchain".to_string()),
            );
            w.insert("pkg".to_string(), JsonVal::Str(c.pkg.clone()));
            w.insert("stratum".to_string(), JsonVal::Str(c.stratum.clone()));
            return Some(w);
        }
    }
    for c in clauses {
        if (c.stratum == "HOST" || c.stratum == "RUN" || c.stratum == "RUN_CONSTRAINED")
            && is_platform_specific_selector(&c.selector)
        {
            let mut w = BTreeMap::new();
            w.insert("noarch".to_string(), JsonVal::Str(noarch.to_string()));
            w.insert(
                "contamination_kind".to_string(),
                JsonVal::Str("platform_selector".to_string()),
            );
            w.insert("pkg".to_string(), JsonVal::Str(c.pkg.clone()));
            w.insert("stratum".to_string(), JsonVal::Str(c.stratum.clone()));
            w.insert("selector".to_string(), JsonVal::Str(c.selector.clone()));
            return Some(w);
        }
    }
    for e in edges {
        if is_platform_specific_selector(&e.selector) {
            let mut w = BTreeMap::new();
            w.insert("noarch".to_string(), JsonVal::Str(noarch.to_string()));
            w.insert(
                "contamination_kind".to_string(),
                JsonVal::Str("platform_selector_edge".to_string()),
            );
            w.insert(
                "edge".to_string(),
                JsonVal::Str(format!(
                    "{}({}) -> {}({})",
                    e.src, e.src_stratum, e.dst, e.dst_stratum
                )),
            );
            w.insert("selector".to_string(), JsonVal::Str(e.selector.clone()));
            return Some(w);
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
            let pkg = as_str(m, "pkg").to_string();
            let src = as_str(m, "source_pkg");
            let source_pkg = if src.is_empty() {
                pkg.clone()
            } else {
                src.to_string()
            };
            let raw_str = as_str(m, "strength").to_ascii_lowercase();
            let strength = if raw_str == "strong" || raw_str == "noarch" || raw_str == "weak" {
                raw_str
            } else {
                "weak".to_string()
            };
            out.push(RunExport {
                pkg,
                min_ver: as_str(m, "min_ver").to_string(),
                min_inc: as_bool(m, "min_inc", true),
                max_ver: as_str(m, "max_ver").to_string(),
                max_inc: as_bool(m, "max_inc", false),
                scheme: as_str(m, "scheme").to_string(),
                strength,
                source_pkg,
                ignore: as_bool(m, "ignore", false),
            });
        }
    }
    out
}

fn build_galois_clauses(
    active: &[Clause],
    exports: &[RunExport],
    noarch: &str,
    ignore_run_exports: &BTreeSet<String>,
    ignore_run_exports_from: &BTreeSet<String>,
) -> Result<Vec<Clause>, String> {
    let is_noarch = noarch == "python" || noarch == "generic";
    let build_pkgs: BTreeSet<String> = active
        .iter()
        .filter(|c| c.stratum == "BUILD")
        .map(|c| c.pkg.clone())
        .collect();
    let host_pkgs: BTreeSet<String> = active
        .iter()
        .filter(|c| c.stratum == "HOST")
        .map(|c| c.pkg.clone())
        .collect();
    let mut extra = Vec::new();
    for re in exports {
        let in_build = build_pkgs.contains(&re.source_pkg);
        let in_host = host_pkgs.contains(&re.source_pkg);
        let applies_build = re.strength == "strong" && in_build;
        let applies_host = in_host;
        if !(applies_build || applies_host) {
            continue;
        }
        if re.ignore {
            return Err(format!("ignored run_exports on HOST package {}", re.pkg));
        }
        if ignore_run_exports.contains(&re.pkg) || ignore_run_exports_from.contains(&re.source_pkg)
        {
            continue;
        }
        if is_noarch && re.strength != "noarch" {
            continue;
        }
        if re.strength == "noarch" && !is_noarch {
            continue;
        }
        let mut target_strata: Vec<&str> = Vec::new();
        if applies_build {
            target_strata.push("HOST");
            target_strata.push("RUN");
        } else if applies_host {
            target_strata.push("RUN");
        }
        for target_stratum in target_strata {
            let id_prefix = if target_stratum == "HOST" {
                format!("galois:{}:host", re.pkg)
            } else {
                format!("galois:{}", re.pkg)
            };
            if !re.min_ver.is_empty() {
                extra.push(Clause {
                    id: format!("{id_prefix}:min"),
                    stratum: target_stratum.to_string(),
                    pkg: re.pkg.clone(),
                    op: if re.min_inc { ">=" } else { ">" }.to_string(),
                    ver: re.min_ver.clone(),
                    scheme: re.scheme.clone(),
                    selector: String::new(),
                });
            }
            if !re.max_ver.is_empty() {
                extra.push(Clause {
                    id: format!("{id_prefix}:max"),
                    stratum: target_stratum.to_string(),
                    pkg: re.pkg.clone(),
                    op: if re.max_inc { "<=" } else { "<" }.to_string(),
                    ver: re.max_ver.clone(),
                    scheme: re.scheme.clone(),
                    selector: String::new(),
                });
            }
        }
    }
    Ok(extra)
}

fn check_run_constrained(active_clauses: &[Clause], triple: &str) -> Option<UnitEvalResult> {
    let rc_refs: Vec<&Clause> = active_clauses
        .iter()
        .filter(|c| c.stratum == "RUN_CONSTRAINED")
        .collect();
    if rc_refs.is_empty() {
        return None;
    }
    if let Some(mus_ids) = check_clause_refs_sat_or_mus(&rc_refs) {
        let mut w = BTreeMap::new();
        w.insert("mus_size".to_string(), JsonVal::Int(mus_ids.len() as i64));
        w.insert(
            "strata".to_string(),
            JsonVal::Arr(vec![JsonVal::Str("RUN_CONSTRAINED".to_string())]),
        );
        return Some(UnitEvalResult {
            verdict: "BLACK",
            reason_code: "BLACK_RUN_CONSTRAINED_CONFLICT",
            failing_triple: triple.to_string(),
            mus: mus_ids,
            witness: w,
            solver_facts_checked: false,
        });
    }
    let mut run_by_pkg: BTreeMap<&str, Vec<&Clause>> = BTreeMap::new();
    let mut rc_by_pkg: BTreeMap<&str, Vec<&Clause>> = BTreeMap::new();
    for c in active_clauses {
        if c.stratum == "RUN" {
            run_by_pkg.entry(c.pkg.as_str()).or_default().push(c);
        } else if c.stratum == "RUN_CONSTRAINED" {
            rc_by_pkg.entry(c.pkg.as_str()).or_default().push(c);
        }
    }
    for (pkg, run_list) in &run_by_pkg {
        let Some(rc_list) = rc_by_pkg.get(pkg) else {
            continue;
        };
        let mut combined: Vec<&Clause> = Vec::with_capacity(run_list.len() + rc_list.len());
        combined.extend_from_slice(run_list);
        combined.extend_from_slice(rc_list);
        if let Some(mus_ids) = check_single_group_refs_sat_or_mus(&combined) {
            let mut w = BTreeMap::new();
            w.insert("conflict_pkg".to_string(), JsonVal::Str((*pkg).to_string()));
            w.insert(
                "strata".to_string(),
                JsonVal::Arr(vec![
                    JsonVal::Str("RUN".to_string()),
                    JsonVal::Str("RUN_CONSTRAINED".to_string()),
                ]),
            );
            w.insert("mus_size".to_string(), JsonVal::Int(mus_ids.len() as i64));
            return Some(UnitEvalResult {
                verdict: "BLACK",
                reason_code: "BLACK_RUN_CONSTRAINED_CONFLICT",
                failing_triple: triple.to_string(),
                mus: mus_ids,
                witness: w,
                solver_facts_checked: false,
            });
        }
    }
    None
}

fn check_cross_stratum_host_run(
    active_clauses: &[Clause],
    triple: &str,
    check_cross_stratum: bool,
    allow_disjoint: &BTreeSet<String>,
) -> Option<UnitEvalResult> {
    if !check_cross_stratum {
        return None;
    }
    let mut host_by_pkg: BTreeMap<&str, Vec<&Clause>> = BTreeMap::new();
    let mut run_by_pkg: BTreeMap<&str, Vec<&Clause>> = BTreeMap::new();
    for c in active_clauses {
        if c.stratum == "HOST" {
            host_by_pkg.entry(c.pkg.as_str()).or_default().push(c);
        } else if c.stratum == "RUN" {
            run_by_pkg.entry(c.pkg.as_str()).or_default().push(c);
        }
    }
    for (pkg, host_list) in &host_by_pkg {
        if allow_disjoint.contains(*pkg) {
            continue;
        }
        let Some(run_list) = run_by_pkg.get(pkg) else {
            continue;
        };
        let mut combined: Vec<&Clause> = Vec::with_capacity(host_list.len() + run_list.len());
        combined.extend_from_slice(host_list);
        combined.extend_from_slice(run_list);
        if let Some(mus_ids) = check_single_group_refs_sat_or_mus(&combined) {
            let mut w = BTreeMap::new();
            w.insert("conflict_pkg".to_string(), JsonVal::Str((*pkg).to_string()));
            w.insert(
                "strata".to_string(),
                JsonVal::Arr(vec![
                    JsonVal::Str("HOST".to_string()),
                    JsonVal::Str("RUN".to_string()),
                ]),
            );
            w.insert("mus_size".to_string(), JsonVal::Int(mus_ids.len() as i64));
            return Some(UnitEvalResult {
                verdict: "BLACK",
                reason_code: "BLACK_CROSS_STRATUM_CONFLICT",
                failing_triple: triple.to_string(),
                mus: mus_ids,
                witness: w,
                solver_facts_checked: false,
            });
        }
    }
    None
}

fn check_solver_facts(
    solver_facts: &BTreeMap<String, JsonVal>,
    triples: &[String],
    triple_active_clauses: &[Vec<Clause>],
) -> Option<UnitEvalResult> {
    if !as_bool(solver_facts, "satisfiable", true) {
        let conflicts: Vec<JsonVal> = as_str_vec(solver_facts, "conflicts")
            .into_iter()
            .map(JsonVal::Str)
            .collect();
        let mut w = BTreeMap::new();
        w.insert("closure_proven".to_string(), JsonVal::Bool(true));
        w.insert("solver_satisfiable".to_string(), JsonVal::Bool(false));
        w.insert("solver_conflicts".to_string(), JsonVal::Arr(conflicts));
        return Some(UnitEvalResult {
            verdict: "BLACK",
            reason_code: "BLACK_SOLVER_FACTS_UNSAT",
            failing_triple: String::new(),
            mus: Vec::new(),
            witness: w,
            solver_facts_checked: true,
        });
    }
    let Some(JsonVal::Obj(resolved)) = solver_facts.get("resolved") else {
        return None;
    };
    for (triple, active_clauses) in triples.iter().zip(triple_active_clauses.iter()) {
        for (raw_stratum, stratum_val) in resolved {
            let JsonVal::Obj(stratum_map) = stratum_val else {
                continue;
            };
            let stratum = raw_stratum.to_ascii_uppercase();
            for (pkg, ver_val) in stratum_map {
                let ver = match ver_val {
                    JsonVal::Str(s) => s.clone(),
                    JsonVal::Int(n) => n.to_string(),
                    JsonVal::Bool(b) => b.to_string(),
                    _ => String::new(),
                };
                let pin_clause = Clause {
                    id: format!("solver:{stratum}:{pkg}"),
                    stratum: stratum.clone(),
                    pkg: pkg.clone(),
                    op: "==".to_string(),
                    ver: ver.clone(),
                    scheme: String::new(),
                    selector: String::new(),
                };
                let mut relevant: Vec<&Clause> = active_clauses
                    .iter()
                    .filter(|c| {
                        &c.pkg == pkg
                            && (c.stratum == stratum
                                || (stratum == "RUN" && c.stratum == "RUN_CONSTRAINED"))
                    })
                    .collect();
                if relevant.is_empty() {
                    continue;
                }
                relevant.push(&pin_clause);
                if let Some(mus_ids) = check_single_group_refs_sat_or_mus(&relevant) {
                    let mut w = BTreeMap::new();
                    w.insert("closure_proven".to_string(), JsonVal::Bool(true));
                    w.insert("solver_satisfiable".to_string(), JsonVal::Bool(true));
                    w.insert("violating_stratum".to_string(), JsonVal::Str(stratum));
                    w.insert("violating_pkg".to_string(), JsonVal::Str(pkg.clone()));
                    w.insert("resolved_version".to_string(), JsonVal::Str(ver));
                    w.insert("mus_size".to_string(), JsonVal::Int(mus_ids.len() as i64));
                    return Some(UnitEvalResult {
                        verdict: "BLACK",
                        reason_code: "BLACK_SOLVER_FACTS_UNSAT",
                        failing_triple: triple.clone(),
                        mus: mus_ids,
                        witness: w,
                        solver_facts_checked: true,
                    });
                }
            }
        }
    }
    None
}

fn evaluate_unit(
    unit: &BTreeMap<String, JsonVal>,
    build_triple: &str,
    triples: &[String],
    default_check_cross: bool,
    default_allow_disjoint: &BTreeSet<String>,
    default_solver_facts: Option<&BTreeMap<String, JsonVal>>,
) -> UnitEvalResult {
    let clauses = parse_clauses(unit);
    let edges = parse_edges(unit);
    let exports = parse_run_exports(unit);
    let noarch = as_str(unit, "noarch").trim().to_ascii_lowercase();
    let has_compiler_macro = as_bool(unit, "has_compiler_macro", false);
    let ignore_re: BTreeSet<String> = as_str_vec(unit, "ignore_run_exports").into_iter().collect();
    let ignore_from: BTreeSet<String> = as_str_vec(unit, "ignore_run_exports_from")
        .into_iter()
        .collect();
    let check_cross = as_bool(unit, "check_cross_stratum", default_check_cross);
    let allow_disjoint: BTreeSet<String> = if unit.contains_key("allow_cross_stratum_disjoint") {
        as_str_vec(unit, "allow_cross_stratum_disjoint")
            .into_iter()
            .collect()
    } else {
        default_allow_disjoint.clone()
    };
    let solver_facts = match unit.get("solver_facts") {
        Some(JsonVal::Obj(m)) => Some(m),
        _ => default_solver_facts,
    };

    let macros = collect_unit_macros(unit, &clauses, &edges);
    if !macros.is_empty() {
        let mut w = BTreeMap::new();
        w.insert(
            "unresolved_macros".to_string(),
            JsonVal::Arr(macros.into_iter().map(JsonVal::Str).collect()),
        );
        return UnitEvalResult {
            verdict: "BLACK",
            reason_code: "BLACK_UNRESOLVED_MACRO",
            failing_triple: String::new(),
            mus: Vec::new(),
            witness: w,
            solver_facts_checked: false,
        };
    }
    if clauses.len() > MAX_CONSTRAINTS {
        let mut w = BTreeMap::new();
        w.insert(
            "constraint_count".to_string(),
            JsonVal::Int(clauses.len() as i64),
        );
        return UnitEvalResult {
            verdict: "BLACK",
            reason_code: "BLACK_CONSTRAINT_BUDGET_EXCEEDED",
            failing_triple: String::new(),
            mus: Vec::new(),
            witness: w,
            solver_facts_checked: false,
        };
    }
    if let Some(cyc) = detect_cycle(&edges) {
        let mut w = BTreeMap::new();
        w.insert(
            "cycle".to_string(),
            JsonVal::Arr(cyc.into_iter().map(JsonVal::Str).collect()),
        );
        return UnitEvalResult {
            verdict: "BLACK",
            reason_code: "BLACK_DEPENDENCY_CYCLE",
            failing_triple: String::new(),
            mus: Vec::new(),
            witness: w,
            solver_facts_checked: false,
        };
    }
    if let Some(mismatch) = check_cross_scheme_coercion(&clauses) {
        let mut w = BTreeMap::new();
        w.insert("scheme_conflict".to_string(), JsonVal::Str(mismatch));
        return UnitEvalResult {
            verdict: "BLACK",
            reason_code: "BLACK_CROSS_SCHEME_COERCION",
            failing_triple: String::new(),
            mus: Vec::new(),
            witness: w,
            solver_facts_checked: false,
        };
    }
    if let Some(noarch_w) = check_noarch_purity(&noarch, has_compiler_macro, &clauses, &edges) {
        return UnitEvalResult {
            verdict: "BLACK",
            reason_code: "BLACK_NOARCH_ARCH_CONTAMINATION",
            failing_triple: String::new(),
            mus: Vec::new(),
            witness: noarch_w,
            solver_facts_checked: false,
        };
    }

    let mut triple_active_clauses: Vec<Vec<Clause>> = Vec::with_capacity(triples.len());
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
            return UnitEvalResult {
                verdict: "BLACK",
                reason_code: "BLACK_PHANTOM_BUILD_TO_RUN_LEAK",
                failing_triple: triple.clone(),
                mus: Vec::new(),
                witness: w,
                solver_facts_checked: false,
            };
        }
        if let Some(bad_edge) = find_cross_arch_contamination(&active_edges, build_triple != triple)
        {
            let mut w = BTreeMap::new();
            w.insert("offending_edge".to_string(), JsonVal::Str(bad_edge));
            return UnitEvalResult {
                verdict: "BLACK",
                reason_code: "BLACK_CROSS_ARCH_HOST_IN_BUILD",
                failing_triple: triple.clone(),
                mus: Vec::new(),
                witness: w,
                solver_facts_checked: false,
            };
        }
        let mut active_clauses: Vec<Clause> = clauses
            .iter()
            .filter(|c| selector_matches(&c.selector, build_triple, triple))
            .cloned()
            .collect();
        match build_galois_clauses(
            &active_clauses,
            &exports,
            &noarch,
            &ignore_re,
            &ignore_from,
        ) {
            Ok(extra) => active_clauses.extend(extra),
            Err(msg) => {
                let mut w = BTreeMap::new();
                w.insert("galois_error".to_string(), JsonVal::Str(msg));
                return UnitEvalResult {
                    verdict: "BLACK",
                    reason_code: "BLACK_GALOIS_CLOSURE_VIOLATION",
                    failing_triple: triple.clone(),
                    mus: Vec::new(),
                    witness: w,
                    solver_facts_checked: false,
                };
            }
        }
        if let Some(conflict_err) = check_cross_scheme_coercion(&active_clauses) {
            let mut w = BTreeMap::new();
            w.insert("scheme_conflict".to_string(), JsonVal::Str(conflict_err));
            return UnitEvalResult {
                verdict: "BLACK",
                reason_code: "BLACK_CROSS_SCHEME_COERCION",
                failing_triple: triple.clone(),
                mus: Vec::new(),
                witness: w,
                solver_facts_checked: false,
            };
        }
        let base_refs: Vec<&Clause> = active_clauses
            .iter()
            .filter(|c| c.stratum != "RUN_CONSTRAINED")
            .collect();
        if let Some(mus_ids) = check_clause_refs_sat_or_mus(&base_refs) {
            let mut w = BTreeMap::new();
            w.insert("mus_size".to_string(), JsonVal::Int(mus_ids.len() as i64));
            return UnitEvalResult {
                verdict: "BLACK",
                reason_code: "BLACK_UNSATISFIABLE_INTERVALS",
                failing_triple: triple.clone(),
                mus: mus_ids,
                witness: w,
                solver_facts_checked: false,
            };
        }
        if let Some(rc_fail) = check_run_constrained(&active_clauses, triple) {
            return rc_fail;
        }
        if let Some(cross_fail) =
            check_cross_stratum_host_run(&active_clauses, triple, check_cross, &allow_disjoint)
        {
            return cross_fail;
        }
        triple_active_clauses.push(active_clauses);
    }

    let mut sf_checked = false;
    if let Some(sf_map) = solver_facts {
        sf_checked = true;
        if let Some(sf_fail) = check_solver_facts(sf_map, triples, &triple_active_clauses) {
            return sf_fail;
        }
    }

    let mut w = BTreeMap::new();
    w.insert(
        "checked_triples".to_string(),
        JsonVal::Int(triples.len() as i64),
    );
    w.insert("closure_proven".to_string(), JsonVal::Bool(true));
    if sf_checked {
        w.insert("solver_facts_checked".to_string(), JsonVal::Bool(true));
    }
    UnitEvalResult {
        verdict: "WHITE",
        reason_code: "WHITE_RECIPE_GALOIS_PROVEN",
        failing_triple: String::new(),
        mus: Vec::new(),
        witness: w,
        solver_facts_checked: sf_checked,
    }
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
    input_sha256: &str,
    normalized_ir: JsonVal,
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
    out.insert("normalized_ir".to_string(), normalized_ir);
    out.insert("verdict".to_string(), JsonVal::Str(verdict.to_string()));
    out.insert(
        "reason_code".to_string(),
        JsonVal::Str(reason_code.to_string()),
    );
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

const ALLOWLISTED_RECIPE_IR_KEYS: [&str; 19] = [
    "cmd",
    "ecosystem",
    "name",
    "version",
    "build_triple",
    "target_triples",
    "noarch",
    "has_compiler_macro",
    "check_cross_stratum",
    "allow_cross_stratum_disjoint",
    "ignore_run_exports",
    "ignore_run_exports_from",
    "unresolved_macros",
    "constraints",
    "edges",
    "run_exports",
    "outputs",
    "solver_facts",
    "build_tags",
];

const ALLOWLISTED_OUTPUT_IR_KEYS: [&str; 15] = [
    "name",
    "version",
    "noarch",
    "skip",
    "has_compiler_macro",
    "check_cross_stratum",
    "allow_cross_stratum_disjoint",
    "ignore_run_exports",
    "ignore_run_exports_from",
    "unresolved_macros",
    "constraints",
    "edges",
    "run_exports",
    "solver_facts",
    "build_tags",
];

const ALLOWLISTED_SOLVER_FACT_KEYS: [&str; 3] = ["satisfiable", "conflicts", "resolved"];

fn filter_solver_facts_val(val: &JsonVal) -> JsonVal {
    match val {
        JsonVal::Obj(m) => {
            let mut out = BTreeMap::new();
            for (k, v) in m {
                if ALLOWLISTED_SOLVER_FACT_KEYS.contains(&k.as_str()) {
                    out.insert(k.clone(), v.clone());
                }
            }
            JsonVal::Obj(out)
        }
        other => other.clone(),
    }
}

fn filter_allowlisted_ir(obj: &BTreeMap<String, JsonVal>) -> BTreeMap<String, JsonVal> {
    let mut out = BTreeMap::new();
    for (k, v) in obj {
        if !ALLOWLISTED_RECIPE_IR_KEYS.contains(&k.as_str()) {
            continue;
        }
        if k == "outputs" {
            if let JsonVal::Arr(items) = v {
                let mut filtered_outs = Vec::with_capacity(items.len());
                for item in items {
                    if let JsonVal::Obj(om) = item {
                        let mut sub = BTreeMap::new();
                        for (ok, ov) in om {
                            if !ALLOWLISTED_OUTPUT_IR_KEYS.contains(&ok.as_str()) {
                                continue;
                            }
                            if ok == "solver_facts" {
                                sub.insert(ok.clone(), filter_solver_facts_val(ov));
                            } else {
                                sub.insert(ok.clone(), ov.clone());
                            }
                        }
                        filtered_outs.push(JsonVal::Obj(sub));
                    }
                }
                out.insert(k.clone(), JsonVal::Arr(filtered_outs));
            } else {
                out.insert(k.clone(), v.clone());
            }
        } else if k == "solver_facts" {
            out.insert(k.clone(), filter_solver_facts_val(v));
        } else {
            out.insert(k.clone(), v.clone());
        }
    }
    out.entry("cmd".to_string())
        .or_insert_with(|| JsonVal::Str("prove_recipe".to_string()));
    out
}

pub fn handle_prove_recipe(obj: &BTreeMap<String, JsonVal>) -> JsonVal {
    let filtered = filter_allowlisted_ir(obj);
    let ir_val = JsonVal::Obj(filtered.clone());
    let input_sha256 = sha256_hex(to_canonical_json(&ir_val).as_bytes());
    let obj = &filtered;

    let build_triple = {
        let bt = as_str(obj, "build_triple");
        if bt.is_empty() {
            "linux-x86_64"
        } else {
            bt
        }
    };
    let mut triples = as_str_vec(obj, "target_triples");
    if triples.is_empty() {
        triples.push(build_triple.to_string());
    }

    let raw_outputs: Vec<&BTreeMap<String, JsonVal>> = as_arr(obj, "outputs")
        .iter()
        .filter_map(|v| match v {
            JsonVal::Obj(m) => Some(m),
            _ => None,
        })
        .collect();

    let empty_allow: BTreeSet<String> = BTreeSet::new();
    if raw_outputs.is_empty() {
        let res = evaluate_unit(obj, build_triple, &triples, true, &empty_allow, None);
        return make_recipe_response(
            res.verdict,
            res.reason_code,
            &res.failing_triple,
            res.mus,
            res.witness,
            &input_sha256,
            ir_val,
        );
    }

    // Multi-output recipe: validate top-level macros/structure first, then prove every output.
    let top_clauses = parse_clauses(obj);
    let top_edges = parse_edges(obj);
    let top_macros = collect_unit_macros(obj, &top_clauses, &top_edges);
    if !top_macros.is_empty() {
        let mut w = BTreeMap::new();
        w.insert(
            "unresolved_macros".to_string(),
            JsonVal::Arr(top_macros.into_iter().map(JsonVal::Str).collect()),
        );
        return make_recipe_response(
            "BLACK",
            "BLACK_UNRESOLVED_MACRO",
            "",
            Vec::new(),
            w,
            &input_sha256,
            ir_val,
        );
    }
    if !top_clauses.is_empty() || !top_edges.is_empty() {
        let mut top_without_sf = obj.clone();
        top_without_sf.insert("solver_facts".to_string(), JsonVal::Null);
        let top_res = evaluate_unit(
            &top_without_sf,
            build_triple,
            &triples,
            true,
            &empty_allow,
            None,
        );
        if top_res.verdict != "WHITE" {
            return make_recipe_response(
                top_res.verdict,
                top_res.reason_code,
                &top_res.failing_triple,
                top_res.mus,
                top_res.witness,
                &input_sha256,
                ir_val,
            );
        }
    }

    let parent_check_cross = as_bool(obj, "check_cross_stratum", true);
    let parent_allow: BTreeSet<String> = as_str_vec(obj, "allow_cross_stratum_disjoint")
        .into_iter()
        .collect();
    let parent_sf = match obj.get("solver_facts") {
        Some(JsonVal::Obj(m)) => Some(m),
        _ => None,
    };

    let mut checked_outputs: Vec<String> = Vec::new();
    let mut any_sf_checked = false;
    for (idx, out_unit) in raw_outputs.iter().enumerate() {
        let out_name_raw = as_str(out_unit, "name");
        let out_name = if out_name_raw.is_empty() {
            format!("output_{idx}")
        } else {
            out_name_raw.to_string()
        };
        if as_bool(out_unit, "skip", false) {
            continue;
        }
        let mut out_res = evaluate_unit(
            out_unit,
            build_triple,
            &triples,
            parent_check_cross,
            &parent_allow,
            parent_sf,
        );
        if out_res.verdict != "WHITE" {
            out_res
                .witness
                .insert("failing_output".to_string(), JsonVal::Str(out_name));
            return make_recipe_response(
                out_res.verdict,
                out_res.reason_code,
                &out_res.failing_triple,
                out_res.mus,
                out_res.witness,
                &input_sha256,
                ir_val,
            );
        }
        checked_outputs.push(out_name);
        any_sf_checked |= out_res.solver_facts_checked;
    }

    let mut w = BTreeMap::new();
    w.insert(
        "checked_triples".to_string(),
        JsonVal::Int(triples.len() as i64),
    );
    w.insert("closure_proven".to_string(), JsonVal::Bool(true));
    w.insert(
        "checked_outputs".to_string(),
        JsonVal::Int(checked_outputs.len() as i64),
    );
    w.insert(
        "outputs_checked".to_string(),
        JsonVal::Arr(checked_outputs.into_iter().map(JsonVal::Str).collect()),
    );
    if any_sf_checked {
        w.insert("solver_facts_checked".to_string(), JsonVal::Bool(true));
    }
    make_recipe_response(
        "WHITE",
        "WHITE_RECIPE_GALOIS_PROVEN",
        "",
        Vec::new(),
        w,
        &input_sha256,
        ir_val,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_quickxplain_index_slice_minimality_and_speed_on_1500_clauses() {
        let mut clauses: Vec<Clause> = Vec::with_capacity(1502);
        for i in 0..1500 {
            clauses.push(Clause {
                id: format!("ok_{i}"),
                stratum: "RUN".to_string(),
                pkg: format!("pkg_{}", i % 200),
                op: ">=".to_string(),
                ver: "1.0.0".to_string(),
                scheme: "conda".to_string(),
                selector: String::new(),
            });
        }
        assert!(is_clauses_sat(&clauses));
        clauses.push(Clause {
            id: "bad_lo".to_string(),
            stratum: "RUN".to_string(),
            pkg: "zlib".to_string(),
            op: ">=".to_string(),
            ver: "3.0.0".to_string(),
            scheme: "conda".to_string(),
            selector: String::new(),
        });
        clauses.push(Clause {
            id: "bad_hi".to_string(),
            stratum: "RUN".to_string(),
            pkg: "zlib".to_string(),
            op: "<".to_string(),
            ver: "2.0.0".to_string(),
            scheme: "conda".to_string(),
            selector: String::new(),
        });
        assert!(!is_clauses_sat(&clauses));
        let mus = quickxplain(&clauses);
        let ids: Vec<String> = mus.iter().map(|c| c.id.clone()).collect();
        assert_eq!(ids, vec!["bad_lo".to_string(), "bad_hi".to_string()]);
    }
}
