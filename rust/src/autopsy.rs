//! Linear-time build-log ANSI/BiDi sanitizer, causal root-error DAG, and Dharmakirti Trairupya prover.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs::File;
use std::hash::{BuildHasher, Hasher};
use std::io::Read;
use std::path::Path;

use crate::json::{as_arr, as_bool, as_str, as_str_vec, is_bidi_char, to_canonical_json, JsonVal};
use crate::sha256::sha256_hex;

const RECEIPT_SCHEMA_VERSION: &str = "probatio-receipt/v2";
const MAX_STDIN_BYTES: usize = 4_194_304;
const MAX_LOG_BYTES_DEFAULT: usize = 67_108_864;
const DEFAULT_WIRE_BUDGET_BYTES: usize = 3_145_728;

#[derive(Clone, Debug)]
struct ErrNode {
    id: String,
    line_no: usize,
    tool: String,
    target: String,
    produced_artifact: String,
    produced_all: Vec<String>,
    missing_artifacts: Vec<String>,
    is_summary_abort: bool,
    message: String,
}

#[derive(Clone, Debug)]
struct SolverConflict {
    kind: String,
    line_no: usize,
    package: String,
    detail: String,
}

#[derive(Clone, Debug)]
struct MatrixCell {
    cell_id: String,
    coords: BTreeMap<String, String>,
    failed: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Producer {
    Single(usize),
    Multiple,
}

#[derive(Default)]
struct FnvHasher(u64);

impl Hasher for FnvHasher {
    fn finish(&self) -> u64 {
        let mut h = self.0;
        h ^= h >> 33;
        h = h.wrapping_mul(0xff51_afd7_ed55_8ccd);
        h ^= h >> 33;
        h
    }

    fn write(&mut self, bytes: &[u8]) {
        let mut h = self.0;
        for &b in bytes {
            h ^= u64::from(b);
            h = h.wrapping_mul(0x0100_0000_01b3u64);
        }
        self.0 = h;
    }
}

#[derive(Clone, Copy, Default)]
struct FnvBuildHasher;

impl BuildHasher for FnvBuildHasher {
    type Hasher = FnvHasher;

    fn build_hasher(&self) -> Self::Hasher {
        FnvHasher(0xcbf2_9ce4_8422_2325u64)
    }
}

fn is_extended_bidi(ch: char) -> bool {
    let code = ch as u32;
    is_bidi_char(ch) || matches!(code, 0x200E | 0x200F | 0x061C)
}

pub fn sanitize_build_log(raw: &str) -> (String, i64, i64) {
    if raw.is_ascii() && !raw.bytes().any(|b| matches!(b, 0x1b | 0x00 | b'\r')) {
        return (raw.to_string(), 0, 0);
    }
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

fn is_box_drawing(ch: char) -> bool {
    let code = ch as u32;
    (0x2500..=0x257F).contains(&code)
}

fn strip_tree_prefix(text: &str) -> &str {
    let mut s = text.trim();
    let mut saw_box = false;
    while let Some(first) = s.chars().next() {
        if is_box_drawing(first) {
            saw_box = true;
            s = s[first.len_utf8()..].trim_start();
        } else if saw_box && first == '>' {
            saw_box = false;
            s = s[1..].trim_start();
        } else if let Some(rest) = s.strip_prefix("- ") {
            saw_box = false;
            s = rest.trim_start();
        } else if let Some(rest) = s.strip_prefix("\u{00d7} ") {
            saw_box = false;
            s = rest.trim_start();
        } else {
            break;
        }
    }
    s
}

fn is_template_noise_line(body: &str) -> bool {
    body.starts_with("note:")
        || body.contains(": note:")
        || body.starts_with("In instantiation of")
        || body.starts_with("in instantiation of")
        || body.starts_with("required from")
}

fn detect_building_target(body: &str) -> Option<String> {
    if body.contains("Building C") {
        for marker in ["Building CXX object ", "Building C object "] {
            if let Some(idx) = body.find(marker) {
                let tail = body[idx + marker.len()..].trim();
                let tok = tail.split_whitespace().next().unwrap_or("");
                if !tok.is_empty() {
                    return Some(basename_clean(tok));
                }
            }
        }
    }
    if let Some(idx) = body.find("Compiling ") {
        let tail = body[idx + 10..].trim();
        let tok = tail.split_whitespace().next().unwrap_or("");
        if !tok.is_empty() {
            return Some(basename_clean(tok));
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

fn is_pkg_stop_char(ch: char) -> bool {
    matches!(
        ch,
        ' ' | '\t'
            | ','
            | ';'
            | ':'
            | '('
            | ')'
            | '['
            | ']'
            | '<'
            | '>'
            | '='
            | '!'
            | '~'
            | '\''
            | '"'
            | '`'
    )
}

fn extract_pkg_name(text: &str) -> String {
    let s = text.trim().trim_start_matches(['\'', '"', '`']);
    let end = s.find(is_pkg_stop_char).unwrap_or(s.len());
    let tok = s[..end].trim_matches(['\'', '"', '`']);
    if tok.is_empty() {
        return String::new();
    }
    let parts: Vec<&str> = tok.rsplitn(3, '-').collect();
    if parts.len() == 3
        && !parts[2].is_empty()
        && parts[1].as_bytes().first().is_some_and(u8::is_ascii_digit)
    {
        return parts[2].to_string();
    }
    tok.to_string()
}

fn strip_leading_package_word(text: &str) -> &str {
    let s = text.trim();
    if s.to_ascii_lowercase().starts_with("package ") {
        s[8..].trim()
    } else {
        s
    }
}

fn strip_trailing_which(text: &str) -> &str {
    let mut s = text.trim().trim_end_matches(',').trim();
    let low = s.to_ascii_lowercase();
    if low == "which" {
        return "";
    }
    if low.ends_with("which") && s.len() > 5 {
        let prev = s.as_bytes()[s.len() - 6];
        if matches!(prev, b' ' | b'\t' | b',') {
            s = s[..s.len() - 5].trim().trim_end_matches(',').trim();
        }
    }
    s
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

const SOLVER_BANNERS: [&str; 5] = [
    "LibMambaUnsatisfiableError",
    "ExplainedDependencyNeedsBuildingError",
    "Encountered problems while solving",
    "Could not solve for environment specs",
    "The following packages are incompatible",
];

const CONDA_BUILD_EXACT_MARKERS: [&str; 10] = [
    "CondaBuildUserError:",
    "CondaBuildException:",
    "OverLinkingError:",
    "OverDependingError:",
    "BrokenPackageError:",
    "PackagingError:",
    "PaddingError:",
    "PrefixLengthError:",
    "LinkError:",
    "ClobberError:",
];

const CONDA_BUILD_LOWER_MARKERS: [&str; 4] = [
    "no files were packaged",
    "empty package",
    "sha256 mismatch:",
    "md5 mismatch:",
];

const PYTHON_EXCEPTION_MARKERS: [&str; 4] = [
    "ModuleNotFoundError:",
    "ImportError:",
    "SyntaxError:",
    "CalledProcessError:",
];

fn truncate_chars(s: &str, max_chars: usize) -> String {
    s.chars().take(max_chars).collect()
}

fn to_ascii_lower_into(src: &str, dst: &mut String) {
    dst.clear();
    dst.push_str(src);
    dst.make_ascii_lowercase();
}

fn parse_solver_conflict(line_no: usize, body: &str, lower: &str) -> Option<SolverConflict> {
    if let Some(idx_np) = lower.find("nothing provides ") {
        let mut after = body[idx_np + 17..].trim();
        if after.to_ascii_lowercase().starts_with("requested ") {
            after = after[10..].trim();
        }
        let pkg = extract_pkg_name(after);
        return Some(SolverConflict {
            kind: "nothing_provides".to_string(),
            line_no,
            package: if pkg.is_empty() {
                "unknown".to_string()
            } else {
                pkg
            },
            detail: truncate_chars(body, 160),
        });
    }
    if !lower.contains("install") {
        return None;
    }
    if let Some(idx_req) = lower.find("requires ") {
        if lower.contains("but none of the providers can be installed") {
            let before = strip_leading_package_word(&body[..idx_req]);
            let pkg = extract_pkg_name(before);
            return Some(SolverConflict {
                kind: "incompatible_package".to_string(),
                line_no,
                package: if pkg.is_empty() {
                    "unknown".to_string()
                } else {
                    pkg
                },
                detail: truncate_chars(body, 160),
            });
        }
    }
    if let Some(idx_ni) = lower.find("is not installable because") {
        let before = strip_leading_package_word(&body[..idx_ni]);
        let pkg = extract_pkg_name(before);
        return Some(SolverConflict {
            kind: "incompatible_package".to_string(),
            line_no,
            package: if pkg.is_empty() {
                "unknown".to_string()
            } else {
                pkg
            },
            detail: truncate_chars(body, 160),
        });
    }
    if let Some(idx_vc) = lower.find("conflicts with any installable versions") {
        let before = strip_leading_package_word(strip_trailing_which(&body[..idx_vc]));
        let pkg = extract_pkg_name(before);
        return Some(SolverConflict {
            kind: "version_conflict".to_string(),
            line_no,
            package: if pkg.is_empty() {
                "unknown".to_string()
            } else {
                pkg
            },
            detail: truncate_chars(body, 160),
        });
    }
    None
}

fn is_pip_summary_abort(lower: &str, has_error_colon: bool) -> bool {
    if has_error_colon
        && (lower.contains("error: subprocess-exited-with-error")
            || lower.contains("error: could not build wheels for")
            || lower.contains("error: failed building wheel for"))
    {
        return true;
    }
    if lower.contains("did not run successfully") {
        return lower.contains("building wheel for ")
            || lower.contains("getting requirements to build wheel did not run successfully")
            || lower.contains("preparing metadata");
    }
    false
}

fn is_pip_root_error(body: &str, lower: &str, has_error_colon: bool) -> bool {
    if body.contains("BackendUnavailable")
        && (body.contains("BackendUnavailable:")
            || body.contains("pip._vendor.pyproject_hooks._impl.BackendUnavailable"))
    {
        return true;
    }
    has_error_colon
        && (lower.contains("error: no matching distribution found for")
            || lower.contains("error: cannot install"))
}

fn has_solver_banner(body: &str, has_cap_error: bool) -> bool {
    if has_cap_error
        && (body.contains(SOLVER_BANNERS[0]) || body.contains(SOLVER_BANNERS[1]))
    {
        return true;
    }
    if body.contains("solv")
        && (body.contains(SOLVER_BANNERS[2]) || body.contains(SOLVER_BANNERS[3]))
    {
        return true;
    }
    body.contains(SOLVER_BANNERS[4])
}

fn has_conda_build_marker(body: &str, lower: &str, has_colon: bool, has_cap_error: bool) -> bool {
    if has_colon
        && ((has_cap_error && body.contains("Error:")) || body.contains("Exception:"))
        && CONDA_BUILD_EXACT_MARKERS.iter().any(|m| body.contains(m))
    {
        return true;
    }
    if lower.contains("package")
        && (lower.contains(CONDA_BUILD_LOWER_MARKERS[0])
            || lower.contains(CONDA_BUILD_LOWER_MARKERS[1]))
    {
        return true;
    }
    has_colon
        && lower.contains("mismatch:")
        && (lower.contains(CONDA_BUILD_LOWER_MARKERS[2])
            || lower.contains(CONDA_BUILD_LOWER_MARKERS[3]))
}

fn extract_pip_target(body: &str, lower: &str) -> String {
    if let Some(idx_imp) = body.find("Cannot import ") {
        let tok = extract_pkg_name(&body[idx_imp + 14..]);
        if !tok.is_empty() {
            return tok;
        }
    }
    for marker in [
        "no matching distribution found for ",
        "cannot install ",
        "building wheel for ",
        "could not build wheels for ",
        "failed building wheel for ",
    ] {
        if let Some(idx) = lower.find(marker) {
            let tok = extract_pkg_name(&body[idx + marker.len()..]);
            if !tok.is_empty() {
                return tok;
            }
        }
    }
    "pip".to_string()
}

fn extract_python_target(body: &str, job_target: &str) -> String {
    if let Some(idx_mod) = body.find("No module named ") {
        let tok = extract_pkg_name(&body[idx_mod + 16..]);
        if !tok.is_empty() {
            return tok;
        }
    }
    if job_target.is_empty() {
        "python".to_string()
    } else {
        job_target.to_string()
    }
}

fn classify_line_with_buf(
    line_no: usize,
    body: &str,
    lower_buf: &mut String,
) -> (bool, bool, &'static str, Option<SolverConflict>) {
    if body.starts_with("raise ") {
        return (false, false, "", None);
    }
    to_ascii_lower_into(body, lower_buf);
    let lower = lower_buf.as_str();
    let has_colon = body.as_bytes().contains(&b':');
    let has_cap_error = body.contains("Error");
    let has_error_colon = has_colon && lower.contains("error: ");

    if let Some(conflict) = parse_solver_conflict(line_no, body, lower) {
        return (true, false, "libmamba", Some(conflict));
    }
    if has_solver_banner(body, has_cap_error) {
        return (true, true, "libmamba", None);
    }
    if is_pip_summary_abort(lower, has_error_colon) {
        return (true, true, "pip", None);
    }
    if is_pip_root_error(body, lower, has_error_colon) {
        return (true, false, "pip", None);
    }
    if has_conda_build_marker(body, lower, has_colon, has_cap_error) {
        return (true, false, "conda-build", None);
    }
    if has_colon
        && has_cap_error
        && PYTHON_EXCEPTION_MARKERS.iter().any(|m| body.contains(m))
    {
        return (true, false, "python", None);
    }
    if has_colon && body.contains("build stopped: subcommand failed") {
        return (true, true, "ninja", None);
    }
    if has_cap_error {
        if body.contains("make") && body.contains("[all] Error") {
            return (true, true, "make", None);
        }
        if body.contains("*** [") && body.contains("] Error") {
            return (true, false, "make", None);
        }
    }
    if body.starts_with("FAILED:") {
        return (true, false, "ninja", None);
    }
    let has_compiler_err = (body.contains("error")
        && (body.contains(ERROR_SUBSTRINGS[0])
            || body.contains(ERROR_SUBSTRINGS[1])
            || body.contains(ERROR_SUBSTRINGS[2])))
        || body.contains(ERROR_SUBSTRINGS[3]);
    if has_compiler_err {
        let tool = if has_colon && body.contains("ninja: error:") {
            "ninja"
        } else {
            "compiler"
        };
        return (true, false, tool, None);
    }
    (false, false, "", None)
}

fn parse_error_line(
    line_no: usize,
    node_idx: usize,
    job_target: &str,
    body: &str,
    lower_buf: &mut String,
) -> (Option<ErrNode>, Option<SolverConflict>) {
    let (is_err, is_summary, tool, conflict) = classify_line_with_buf(line_no, body, lower_buf);
    if !is_err {
        return (None, None);
    }
    if matches!(tool, "libmamba" | "pip" | "conda-build" | "python") {
        let target = match tool {
            "libmamba" => conflict
                .as_ref()
                .map_or_else(|| "solver".to_string(), |c| c.package.clone()),
            "pip" => extract_pip_target(body, lower_buf.as_str()),
            "python" => extract_python_target(body, job_target),
            _ => {
                if job_target.is_empty() {
                    "conda-build".to_string()
                } else {
                    job_target.to_string()
                }
            }
        };
        let node = ErrNode {
            id: format!("E{node_idx:03}"),
            line_no,
            tool: tool.to_string(),
            target,
            produced_artifact: String::new(),
            produced_all: Vec::new(),
            missing_artifacts: Vec::new(),
            is_summary_abort: is_summary,
            message: truncate_chars(body, 160),
        };
        return (Some(node), conflict);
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
    let node = ErrNode {
        id: format!("E{node_idx:03}"),
        line_no,
        tool: tool.to_string(),
        target,
        produced_artifact: produced,
        produced_all,
        missing_artifacts: missing,
        is_summary_abort: is_summary,
        message: truncate_chars(body, 160),
    };
    (Some(node), None)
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
    if let Some(after) = body.split_once("*** [").map(|(_, a)| a) {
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

/// Compute the in-degree == 0 root mask in exact O(V) linear time.
fn filter_root_mask(nodes: &[ErrNode]) -> Vec<bool> {
    let non_summary_count = nodes.iter().filter(|n| !n.is_summary_abort).count();
    let mut producers: HashMap<&str, Producer, FnvBuildHasher> =
        HashMap::with_capacity_and_hasher(nodes.len(), FnvBuildHasher);
    for (i, node) in nodes.iter().enumerate() {
        for art in &node.produced_all {
            if art.is_empty() {
                continue;
            }
            match producers.get_mut(art.as_str()) {
                None => {
                    producers.insert(art.as_str(), Producer::Single(i));
                }
                Some(entry) if *entry != Producer::Single(i) => {
                    *entry = Producer::Multiple;
                }
                Some(_) => {}
            }
        }
    }
    nodes
        .iter()
        .enumerate()
        .map(|(j, node)| {
            if node.is_summary_abort && non_summary_count > usize::from(!node.is_summary_abort) {
                return false;
            }
            let has_direct_cause = node.missing_artifacts.iter().any(|m| {
                !m.is_empty()
                    && match producers.get(m.as_str()) {
                        Some(Producer::Multiple) => true,
                        Some(Producer::Single(i)) => *i != j,
                        None => false,
                    }
            });
            !has_direct_cause
        })
        .collect()
}

/// Filter in-degree == 0 causal root nodes in exact O(V) linear time.
fn filter_root_nodes(nodes: Vec<ErrNode>) -> Vec<ErrNode> {
    let keep = filter_root_mask(&nodes);
    nodes
        .into_iter()
        .zip(keep)
        .filter_map(|(n, is_root)| if is_root { Some(n) } else { None })
        .collect()
}

fn extract_dag_roots(clean_log: &str) -> (Vec<ErrNode>, usize, i64, Vec<SolverConflict>) {
    let mut job_targets: HashMap<String, String> = HashMap::new();
    let mut nodes: Vec<ErrNode> = Vec::new();
    let mut conflicts: Vec<SolverConflict> = Vec::new();
    let mut collapsed_notes: i64 = 0;
    let mut lower_buf = String::with_capacity(256);
    for (idx, raw_line) in clean_log.lines().enumerate() {
        let (job, raw_body) = strip_job_tag(raw_line);
        let body = strip_tree_prefix(raw_body);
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
        let (node_opt, conflict_opt) =
            parse_error_line(idx + 1, nodes.len() + 1, jt, body, &mut lower_buf);
        if let Some(node) = node_opt {
            nodes.push(node);
        }
        if let Some(conflict) = conflict_opt {
            conflicts.push(conflict);
        }
    }
    let total_nodes = nodes.len();
    (
        filter_root_nodes(nodes),
        total_nodes,
        collapsed_notes,
        conflicts,
    )
}

fn json_char_cost(ch: char) -> usize {
    let code = ch as u32;
    match ch {
        '"' | '\\' | '\x08' | '\x0c' | '\n' | '\r' | '\t' => 2,
        _ if !(0x20..=0x7E).contains(&code) => {
            if code <= 0xFFFF {
                6
            } else {
                12
            }
        }
        _ => 1,
    }
}

fn json_line_cost(line: &str) -> usize {
    if line.is_ascii()
        && line
            .bytes()
            .all(|b| (0x20..=0x7E).contains(&b) && b != b'"' && b != b'\\')
    {
        return line.len() + 2;
    }
    2 + line.chars().map(json_char_cost).sum::<usize>()
}

fn truncate_prefix_to_json_budget(line: &str, max_json_bytes: usize) -> String {
    if max_json_bytes <= 2 {
        return String::new();
    }
    if json_line_cost(line) <= max_json_bytes {
        return line.to_string();
    }
    let mut cost = 2usize;
    for (byte_idx, ch) in line.char_indices() {
        let c = json_char_cost(ch);
        if cost + c > max_json_bytes {
            return line[..byte_idx].to_string();
        }
        cost += c;
    }
    line.to_string()
}

fn truncate_suffix_to_json_budget(line: &str, max_json_bytes: usize) -> String {
    if max_json_bytes <= 2 {
        return String::new();
    }
    if json_line_cost(line) <= max_json_bytes {
        return line.to_string();
    }
    let mut cost = 2usize;
    let mut start_idx = line.len();
    for (byte_idx, ch) in line.char_indices().rev() {
        let c = json_char_cost(ch);
        if cost + c > max_json_bytes {
            break;
        }
        cost += c;
        start_idx = byte_idx;
    }
    line[start_idx..].to_string()
}

fn select_window_lines(lines: &[&str], budget: usize) -> String {
    if lines.len() == 1 {
        let only = lines[0];
        if budget >= 16 {
            let half = (budget - 4) / 2;
            let head_part = truncate_prefix_to_json_budget(only, half);
            let tail_part = truncate_suffix_to_json_budget(only, half);
            return format!("{head_part}\n{tail_part}");
        }
        return truncate_prefix_to_json_budget(only, budget);
    }

    let head_reserve = (budget / 8).min(65_536);
    let tail_reserve = (budget / 8).min(131_072);
    let diag_cap = budget.saturating_sub(head_reserve + tail_reserve);
    let mut selected: BTreeMap<usize, Cow<'_, str>> = BTreeMap::new();
    let mut used = 0usize;
    let mut last_target_idx: HashMap<String, usize> = HashMap::new();
    let mut lower_buf = String::with_capacity(256);

    for (idx, &raw_line) in lines.iter().enumerate() {
        let clean: Cow<'_, str> =
            if raw_line.is_ascii() && !raw_line.bytes().any(|b| matches!(b, 0x1b | 0x00 | b'\r')) {
                Cow::Borrowed(raw_line)
            } else {
                Cow::Owned(sanitize_build_log(raw_line).0)
            };
        let (job, raw_body) = strip_job_tag(&clean);
        let body = strip_tree_prefix(raw_body);
        if body.is_empty() || is_template_noise_line(body) {
            continue;
        }
        if detect_building_target(body).is_some() {
            last_target_idx.insert(job.to_string(), idx);
        }
        let is_diag = body.starts_with("Traceback (most recent call last):")
            || body.starts_with("File \"")
            || classify_line_with_buf(idx + 1, body, &mut lower_buf).0;
        if !is_diag {
            continue;
        }
        if let Some(&ctx_idx) = last_target_idx.get(job) {
            if ctx_idx != idx && !selected.contains_key(&ctx_idx) {
                let ctx_line = lines[ctx_idx];
                let ctx_cost = json_line_cost(ctx_line);
                if used + ctx_cost <= diag_cap {
                    selected.insert(ctx_idx, Cow::Borrowed(ctx_line));
                    used += ctx_cost;
                }
            }
        }
        let cost = json_line_cost(raw_line);
        if used + cost <= diag_cap {
            selected.insert(idx, Cow::Borrowed(raw_line));
            used += cost;
        } else if diag_cap.saturating_sub(used) >= 64 {
            let clipped = truncate_prefix_to_json_budget(raw_line, (diag_cap - used).min(4096));
            if !clipped.is_empty() {
                used += json_line_cost(&clipped);
                selected.insert(idx, Cow::Owned(clipped));
            }
        }
    }

    let head_cap = (budget.saturating_sub(used) / 3).min(262_144);
    let mut head_used = 0usize;
    for (idx, &raw_line) in lines.iter().enumerate() {
        if selected.contains_key(&idx) {
            continue;
        }
        let cost = json_line_cost(raw_line);
        if head_used + cost > head_cap || used + cost > budget {
            break;
        }
        selected.insert(idx, Cow::Borrowed(raw_line));
        head_used += cost;
        used += cost;
    }

    for idx in (0..lines.len()).rev() {
        if selected.contains_key(&idx) {
            continue;
        }
        let raw_line = lines[idx];
        let cost = json_line_cost(raw_line);
        if used + cost > budget {
            break;
        }
        selected.insert(idx, Cow::Borrowed(raw_line));
        used += cost;
    }

    if selected.is_empty() {
        if let Some(&last) = lines.last() {
            return truncate_prefix_to_json_budget(last, budget);
        }
        return String::new();
    }

    let total_bytes: usize = selected.values().map(|s| s.len()).sum::<usize>()
        + selected.len().saturating_sub(1);
    let mut out = String::with_capacity(total_bytes);
    for (pos, piece) in selected.values().enumerate() {
        if pos > 0 {
            out.push('\n');
        }
        out.push_str(piece);
    }
    out
}

fn exceeds_stdin_budget(
    raw_text: &str,
    orig_bytes: i64,
    events_val: &JsonVal,
    cells_val: &JsonVal,
    build_succeeded: bool,
) -> bool {
    if raw_text.len() > MAX_STDIN_BYTES {
        return true;
    }
    let mut shell = BTreeMap::new();
    shell.insert("cmd".to_string(), JsonVal::Str("autopsy_build".to_string()));
    shell.insert(
        "build_succeeded".to_string(),
        JsonVal::Bool(build_succeeded),
    );
    shell.insert("events".to_string(), events_val.clone());
    shell.insert("log_text".to_string(), JsonVal::Str(String::new()));
    shell.insert("log_windowed".to_string(), JsonVal::Bool(false));
    shell.insert("matrix_cells".to_string(), cells_val.clone());
    shell.insert("original_log_bytes".to_string(), JsonVal::Int(orig_bytes));
    let shell_len = to_canonical_json(&JsonVal::Obj(shell)).len();
    let text_json_len = json_line_cost(raw_text);
    shell_len
        .saturating_sub(2)
        .saturating_add(text_json_len)
        > MAX_STDIN_BYTES
}

fn resolve_log_path(
    log_path: &str,
    max_log_bytes: usize,
    wire_budget_bytes: usize,
    events_val: &JsonVal,
    cells_val: &JsonVal,
    build_succeeded: bool,
) -> Result<(String, bool, i64), String> {
    let path = Path::new(log_path);
    let meta = std::fs::metadata(path).map_err(|e| format!("log_path io error: {e}"))?;
    if !meta.is_file() {
        return Err("REJECTED_NON_REGULAR_LOG_FILE".to_string());
    }
    if meta.len() > max_log_bytes as u64 {
        return Err(format!(
            "PAYLOAD_TOO_LARGE: build_log ({} bytes > {max_log_bytes} bytes)",
            meta.len()
        ));
    }
    let file = File::open(path).map_err(|e| format!("log_path open error: {e}"))?;
    let fmeta = file
        .metadata()
        .map_err(|e| format!("log_path fstat error: {e}"))?;
    if !fmeta.is_file() {
        return Err("REJECTED_NON_REGULAR_LOG_FILE".to_string());
    }
    if fmeta.len() > max_log_bytes as u64 {
        return Err(format!(
            "PAYLOAD_TOO_LARGE: build_log ({} bytes > {max_log_bytes} bytes)",
            fmeta.len()
        ));
    }
    let cap = fmeta.len().min(max_log_bytes as u64).min(65_536) as usize;
    let mut raw_bytes = Vec::with_capacity(cap);
    file.take((max_log_bytes as u64).saturating_add(1))
        .read_to_end(&mut raw_bytes)
        .map_err(|e| format!("log_path read error: {e}"))?;
    if raw_bytes.len() > max_log_bytes {
        return Err(format!(
            "PAYLOAD_TOO_LARGE: build_log ({} bytes > {max_log_bytes} bytes)",
            raw_bytes.len()
        ));
    }
    if raw_bytes.contains(&0) {
        return Err("REJECTED_BIDI_OR_NUL".to_string());
    }
    let orig_bytes = raw_bytes.len() as i64;
    let raw_text = match String::from_utf8(raw_bytes) {
        Ok(s) => s,
        Err(e) => String::from_utf8_lossy(e.as_bytes()).into_owned(),
    };
    if exceeds_stdin_budget(
        &raw_text,
        orig_bytes,
        events_val,
        cells_val,
        build_succeeded,
    ) {
        let lines: Vec<&str> = raw_text.lines().collect();
        let windowed = select_window_lines(&lines, wire_budget_bytes);
        return Ok((windowed, true, orig_bytes));
    }
    Ok((raw_text, false, orig_bytes))
}

fn parse_events(obj: &BTreeMap<String, JsonVal>) -> Vec<ErrNode> {
    let mut nodes = Vec::new();
    for item in as_arr(obj, "events") {
        let JsonVal::Obj(m) = item else {
            continue;
        };
        let idx = nodes.len() + 1;
        let raw_id = as_str(m, "id");
        let id = if raw_id.is_empty() {
            format!("E{idx:03}")
        } else {
            raw_id.to_string()
        };
        let line_no = match m.get("line_no") {
            Some(JsonVal::Int(n)) if *n >= 0 => *n as usize,
            _ => idx,
        };
        let raw_tool = as_str(m, "tool");
        let tool = if raw_tool.is_empty() {
            "event".to_string()
        } else {
            raw_tool.to_string()
        };
        let produced = as_str(m, "produced_artifact").to_string();
        let raw_target = as_str(m, "target");
        let target = if !raw_target.is_empty() {
            raw_target.to_string()
        } else if !produced.is_empty() {
            produced.clone()
        } else {
            "unknown".to_string()
        };
        let mut produced_all: Vec<String> = as_str_vec(m, "produced_all")
            .into_iter()
            .filter(|s| !s.is_empty())
            .collect();
        if !produced.is_empty() && !produced_all.contains(&produced) {
            produced_all.push(produced.clone());
        }
        let missing_artifacts: Vec<String> = as_str_vec(m, "missing_artifacts")
            .into_iter()
            .filter(|s| !s.is_empty())
            .collect();
        let is_summary_abort = as_bool(m, "is_summary_abort", false);
        let message = truncate_chars(as_str(m, "message"), 160);
        nodes.push(ErrNode {
            id,
            line_no,
            tool,
            target,
            produced_artifact: produced,
            produced_all,
            missing_artifacts,
            is_summary_abort,
            message,
        });
    }
    nodes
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
    m.insert("tool".to_string(), JsonVal::Str(n.tool.clone()));
    m.insert("target".to_string(), JsonVal::Str(n.target.clone()));
    m.insert(
        "produced_artifact".to_string(),
        JsonVal::Str(n.produced_artifact.clone()),
    );
    m.insert("message".to_string(), JsonVal::Str(n.message.clone()));
    JsonVal::Obj(m)
}

fn conflict_to_json(sc: &SolverConflict) -> JsonVal {
    let mut m = BTreeMap::new();
    m.insert("kind".to_string(), JsonVal::Str(sc.kind.clone()));
    m.insert("line_no".to_string(), JsonVal::Int(sc.line_no as i64));
    m.insert("package".to_string(), JsonVal::Str(sc.package.clone()));
    m.insert("detail".to_string(), JsonVal::Str(sc.detail.clone()));
    JsonVal::Obj(m)
}

fn error_json(msg: &str) -> JsonVal {
    let mut m = BTreeMap::new();
    m.insert("ok".to_string(), JsonVal::Bool(false));
    m.insert("error".to_string(), JsonVal::Str(msg.to_string()));
    JsonVal::Obj(m)
}

fn finalize_autopsy(mut out: BTreeMap<String, JsonVal>) -> JsonVal {
    out.insert("ok".to_string(), JsonVal::Bool(true));
    let canonical = to_canonical_json(&JsonVal::Obj(out.clone()));
    let receipt = sha256_hex(canonical.as_bytes());
    out.insert("receipt_sha256".to_string(), JsonVal::Str(receipt));
    JsonVal::Obj(out)
}

fn finish_autopsy_verdict(
    mut out: BTreeMap<String, JsonVal>,
    verdict: &str,
    reason_code: &str,
) -> JsonVal {
    out.insert("verdict".to_string(), JsonVal::Str(verdict.to_string()));
    out.insert(
        "reason_code".to_string(),
        JsonVal::Str(reason_code.to_string()),
    );
    out.insert("tekmerion".to_string(), JsonVal::Obj(BTreeMap::new()));
    out.insert("probe_cell".to_string(), JsonVal::Obj(BTreeMap::new()));
    out.insert("tied_candidates".to_string(), JsonVal::Arr(Vec::new()));
    finalize_autopsy(out)
}

pub fn handle_autopsy_build(obj: &BTreeMap<String, JsonVal>) -> JsonVal {
    let raw_log_in = as_str(obj, "log_text");
    let raw_log_path = as_str(obj, "log_path");
    let build_succeeded = as_bool(obj, "build_succeeded", false);
    let events_val = match obj.get("events") {
        Some(v @ JsonVal::Arr(_)) => v.clone(),
        _ => JsonVal::Arr(Vec::new()),
    };
    let cells_val = match obj.get("matrix_cells") {
        Some(v @ JsonVal::Arr(_)) => v.clone(),
        _ => JsonVal::Arr(Vec::new()),
    };

    let (raw_log, log_windowed, original_log_bytes): (Cow<'_, str>, bool, i64) =
        if !raw_log_path.is_empty() && raw_log_in.is_empty() {
            let max_log_bytes = match obj.get("max_log_bytes") {
                Some(JsonVal::Int(n)) if *n >= 0 => *n as usize,
                Some(JsonVal::Int(_)) => return error_json("max_log_bytes must be non-negative"),
                _ => MAX_LOG_BYTES_DEFAULT,
            };
            let wire_budget_bytes = match obj.get("wire_budget_bytes") {
                Some(JsonVal::Int(n)) if *n > 0 && (*n as usize) <= MAX_STDIN_BYTES => *n as usize,
                Some(JsonVal::Int(_)) => {
                    return error_json("wire_budget_bytes must be in (0, 4194304]");
                }
                _ => DEFAULT_WIRE_BUDGET_BYTES,
            };
            match resolve_log_path(
                raw_log_path,
                max_log_bytes,
                wire_budget_bytes,
                &events_val,
                &cells_val,
                build_succeeded,
            ) {
                Ok((text, win, orig)) => (Cow::Owned(text), win, orig),
                Err(msg) => return error_json(&msg),
            }
        } else {
            let win = as_bool(obj, "log_windowed", false);
            let orig = match obj.get("original_log_bytes") {
                Some(JsonVal::Int(n)) if *n >= 0 => *n,
                _ => raw_log_in.len() as i64,
            };
            (Cow::Borrowed(raw_log_in), win, orig)
        };

    let mut canon_input = BTreeMap::new();
    canon_input.insert("cmd".to_string(), JsonVal::Str("autopsy_build".to_string()));
    canon_input.insert(
        "build_succeeded".to_string(),
        JsonVal::Bool(build_succeeded),
    );
    canon_input.insert("events".to_string(), events_val);
    canon_input.insert("log_text".to_string(), JsonVal::Str(raw_log.to_string()));
    canon_input.insert("log_windowed".to_string(), JsonVal::Bool(log_windowed));
    canon_input.insert("matrix_cells".to_string(), cells_val);
    canon_input.insert(
        "original_log_bytes".to_string(),
        JsonVal::Int(original_log_bytes),
    );
    let input_canonical = to_canonical_json(&JsonVal::Obj(canon_input));
    let input_sha256 = sha256_hex(input_canonical.as_bytes());

    let (clean_log, ansi_stripped, bidi_stripped) = sanitize_build_log(&raw_log);
    let event_nodes = parse_events(obj);
    let used_events = !event_nodes.is_empty();
    let (roots, total_err_nodes, collapsed_notes, solver_conflicts) = if used_events {
        let total = event_nodes.len();
        (filter_root_nodes(event_nodes), total, 0i64, Vec::new())
    } else {
        extract_dag_roots(&clean_log)
    };

    let log_status = if used_events {
        "STRUCTURED_EVENTS"
    } else if total_err_nodes > 0 {
        "PARSED_ERRORS"
    } else if raw_log.trim().is_empty() {
        "CLEAN_EMPTY"
    } else {
        "UNPARSED_LOG"
    };

    let cells = parse_matrix_cells(obj);
    let mut out = BTreeMap::new();
    out.insert(
        "schema_version".to_string(),
        JsonVal::Str(RECEIPT_SCHEMA_VERSION.to_string()),
    );
    out.insert("input_sha256".to_string(), JsonVal::Str(input_sha256));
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
    out.insert(
        "solver_conflicts".to_string(),
        JsonVal::Arr(solver_conflicts.iter().map(conflict_to_json).collect()),
    );
    out.insert(
        "log_status".to_string(),
        JsonVal::Str(log_status.to_string()),
    );
    out.insert("unparsed_log".to_string(), JsonVal::Bool(false));
    out.insert("log_windowed".to_string(), JsonVal::Bool(log_windowed));
    out.insert(
        "original_log_bytes".to_string(),
        JsonVal::Int(original_log_bytes),
    );

    if !used_events && !raw_log.trim().is_empty() && roots.is_empty() {
        if build_succeeded {
            return finish_autopsy_verdict(out, "WHITE", "WHITE_CLEAN_BUILD_LOG");
        }
        out.insert("unparsed_log".to_string(), JsonVal::Bool(true));
        return finish_autopsy_verdict(out, "BLACK", "UNPARSED_LOG");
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
        return finish_autopsy_verdict(out, "WHITE", "WHITE_AUTOPSY_ROOT_ISOLATED");
    }
    let pass_coords: BTreeSet<BTreeMap<String, String>> =
        passes.iter().map(|p| p.coords.clone()).collect();
    if let Some(flaky) = fails.iter().find(|f| pass_coords.contains(&f.coords)) {
        out.insert(
            "flaky_cell_id".to_string(),
            JsonVal::Str(flaky.cell_id.clone()),
        );
        return finish_autopsy_verdict(out, "BLACK", "BLACK_NON_DETERMINISTIC_CELL");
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
    finish_autopsy_verdict(out, "BLACK", "BLACK_NO_TRAIRUPYA_CONJUNCTION")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

    #[test]
    fn test_filter_root_nodes_linear_5000_nodes_and_self_edge_equivalence() {
        // Build a 5,000-node DAG: 1 root (a0) -> chain of 4,998 dependent nodes + 1 summary abort,
        // plus duplicate produced_all on root with self-missing to prove self-edges are ignored.
        let mut nodes = Vec::with_capacity(5000);
        nodes.push(ErrNode {
            id: "E001".to_string(),
            line_no: 1,
            tool: "compiler".to_string(),
            target: "a0.h".to_string(),
            produced_artifact: "a0.h".to_string(),
            produced_all: vec!["a0.h".to_string(), "a0.h".to_string()],
            missing_artifacts: vec!["a0.h".to_string()],
            is_summary_abort: false,
            message: "root failure".to_string(),
        });
        for i in 1..4999usize {
            nodes.push(ErrNode {
                id: format!("E{:03}", i + 1),
                line_no: i + 1,
                tool: "compiler".to_string(),
                target: format!("a{i}.o"),
                produced_artifact: format!("a{i}.o"),
                produced_all: vec![format!("a{i}.o")],
                missing_artifacts: vec![if i == 1 {
                    "a0.h".to_string()
                } else {
                    format!("a{}.o", i - 1)
                }],
                is_summary_abort: false,
                message: "cascade".to_string(),
            });
        }
        nodes.push(ErrNode {
            id: "E5000".to_string(),
            line_no: 5000,
            tool: "ninja".to_string(),
            target: "unknown".to_string(),
            produced_artifact: String::new(),
            produced_all: Vec::new(),
            missing_artifacts: Vec::new(),
            is_summary_abort: true,
            message: "ninja: build stopped: subcommand failed".to_string(),
        });

        let t0 = Instant::now();
        let mask = filter_root_mask(&nodes);
        let mask_elapsed = t0.elapsed();
        assert_eq!(mask.iter().filter(|&&b| b).count(), 1);
        assert!(mask[0]);

        let t1 = Instant::now();
        let roots = filter_root_nodes(nodes);
        let full_elapsed = t1.elapsed();
        assert_eq!(roots.len(), 1);
        assert_eq!(roots[0].id, "E001");
        eprintln!(
            "filter_root_mask(5000 nodes) = {} us; filter_root_nodes(5000 nodes) = {} us",
            mask_elapsed.as_micros(),
            full_elapsed.as_micros()
        );
        #[cfg(not(debug_assertions))]
        assert!(
            mask_elapsed.as_millis() < 5,
            "release 5000-node filter_root_mask took {}us",
            mask_elapsed.as_micros()
        );
        #[cfg(debug_assertions)]
        assert!(
            full_elapsed.as_millis() < 150,
            "took {}ms",
            full_elapsed.as_millis()
        );
    }

    #[test]
    fn test_log_path_matches_log_text_and_rejects_nul_and_oversize() {
        let tmp = std::env::temp_dir().join("probatio_autopsy_unit_test.log");
        let content = "src/a.c:4:10: fatal error: missing.h: No such file or directory\n";
        std::fs::write(&tmp, content).expect("write temp log");

        let mut obj_path = BTreeMap::new();
        obj_path.insert("cmd".to_string(), JsonVal::Str("autopsy_build".to_string()));
        obj_path.insert(
            "log_path".to_string(),
            JsonVal::Str(tmp.to_string_lossy().into_owned()),
        );
        obj_path.insert("max_log_bytes".to_string(), JsonVal::Int(1024));
        obj_path.insert("wire_budget_bytes".to_string(), JsonVal::Int(512));

        let mut obj_text = BTreeMap::new();
        obj_text.insert("cmd".to_string(), JsonVal::Str("autopsy_build".to_string()));
        obj_text.insert("log_text".to_string(), JsonVal::Str(content.to_string()));

        assert_eq!(
            handle_autopsy_build(&obj_path),
            handle_autopsy_build(&obj_text)
        );

        // Oversize check
        let mut obj_small_cap = obj_path.clone();
        obj_small_cap.insert("max_log_bytes".to_string(), JsonVal::Int(10));
        let over_json = to_canonical_json(&handle_autopsy_build(&obj_small_cap));
        assert!(over_json.contains("PAYLOAD_TOO_LARGE"));

        // NUL rejection check
        let tmp_nul = std::env::temp_dir().join("probatio_autopsy_unit_nul.log");
        std::fs::write(&tmp_nul, b"hello\x00world").expect("write nul log");
        let mut obj_nul = BTreeMap::new();
        obj_nul.insert("cmd".to_string(), JsonVal::Str("autopsy_build".to_string()));
        obj_nul.insert(
            "log_path".to_string(),
            JsonVal::Str(tmp_nul.to_string_lossy().into_owned()),
        );
        let nul_json = to_canonical_json(&handle_autopsy_build(&obj_nul));
        assert!(nul_json.contains("REJECTED_BIDI_OR_NUL"));

        // Non-regular file checks (directory + Unix /dev/null)
        let mut obj_dir = BTreeMap::new();
        obj_dir.insert("cmd".to_string(), JsonVal::Str("autopsy_build".to_string()));
        obj_dir.insert(
            "log_path".to_string(),
            JsonVal::Str(std::env::temp_dir().to_string_lossy().into_owned()),
        );
        let dir_json = to_canonical_json(&handle_autopsy_build(&obj_dir));
        assert!(dir_json.contains("REJECTED_NON_REGULAR_LOG_FILE"));

        #[cfg(unix)]
        {
            let mut obj_dev = BTreeMap::new();
            obj_dev.insert("cmd".to_string(), JsonVal::Str("autopsy_build".to_string()));
            obj_dev.insert(
                "log_path".to_string(),
                JsonVal::Str("/dev/zero".to_string()),
            );
            let dev_json = to_canonical_json(&handle_autopsy_build(&obj_dev));
            assert!(dev_json.contains("REJECTED_NON_REGULAR_LOG_FILE"));
        }

        let _ = std::fs::remove_file(&tmp);
        let _ = std::fs::remove_file(&tmp_nul);
    }
}
