//! Conda-Pip metadata bridge, RECORD integrity, entry-point closure, and CFEP-25 prover (1:1 Python parity).

use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::Read;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Component, Path};

use crate::archive::{
    format_bomb_hint, load_archive_from_path, strip_dot_slash, ArchiveLoadError,
    MAX_ARCHIVE_MEMBERS,
};
use crate::json::{as_arr, as_bool, as_int, as_str, as_str_vec, to_canonical_json, JsonVal};
use crate::payload::{is_escaping_link, is_unsafe_member_path, ArchiveMember};
use crate::recipe::{parse_version, ParsedVer};
use crate::sha256::{hex_decode, sha256_bytes, sha256_hex};

const DEFAULT_MAX_ARCHIVE_BYTES: usize = 536_870_912;
const DEFAULT_MAX_EXPANSION_RATIO: usize = 32;
const HARD_MAX_ARCHIVE_BYTES: usize = 1_073_741_824;
const RECEIPT_SCHEMA_VERSION: &str = "probatio-receipt/v2";

// ---------------------------------------------------------------------------
// PEP 503 Normalization & Built-In PyPI-to-Conda Aliases
// ---------------------------------------------------------------------------

fn normalize_pep503(name: &str) -> String {
    let low = name.trim().to_ascii_lowercase();
    let mut out = String::with_capacity(low.len());
    let mut prev_dash = false;
    for b in low.bytes() {
        if b == b'-' || b == b'_' || b == b'.' {
            if !prev_dash && !out.is_empty() {
                out.push('-');
                prev_dash = true;
            }
        } else {
            out.push(b as char);
            prev_dash = false;
        }
    }
    while out.ends_with('-') {
        out.pop();
    }
    out
}

fn builtin_pypi_to_conda(norm: &str) -> Option<&'static str> {
    match norm {
        "attrs" => Some("attrs"),
        "beautifulsoup4" => Some("beautifulsoup4"),
        "cupy-cuda11x" | "cupy-cuda12x" => Some("cupy"),
        "importlib-metadata" => Some("importlib-metadata"),
        "msgpack" => Some("msgpack-python"),
        "opencv-python" | "opencv-python-headless" => Some("opencv"),
        "pillow" => Some("pillow"),
        "pkg-resources" => Some("setuptools"),
        "psycopg2-binary" => Some("psycopg2"),
        "pyyaml" => Some("pyyaml"),
        "ruamel-yaml" => Some("ruamel-yaml"),
        "scikit-image" => Some("scikit-image"),
        "scikit-learn" => Some("scikit-learn"),
        "tensorflow-cpu" | "tensorflow-gpu" => Some("tensorflow"),
        "torch" => Some("pytorch"),
        "typing-extensions" => Some("typing-extensions"),
        _ => None,
    }
}

fn normalize_aliases_from_obj(obj: &BTreeMap<String, JsonVal>) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    if let Some(JsonVal::Obj(map)) = obj.get("name_aliases") {
        for (k, v) in map {
            if let JsonVal::Str(vs) = v {
                let nk = normalize_pep503(k);
                let nv = normalize_pep503(vs);
                if !nk.is_empty() && !nv.is_empty() {
                    out.insert(nk, nv);
                }
            }
        }
    }
    out
}

fn resolve_conda_name(pypi_name: &str, user_aliases: &BTreeMap<String, String>) -> String {
    let norm = normalize_pep503(pypi_name);
    if let Some(mapped) = user_aliases.get(&norm) {
        return mapped.clone();
    }
    if let Some(mapped) = builtin_pypi_to_conda(&norm) {
        return mapped.to_string();
    }
    norm
}

// ---------------------------------------------------------------------------
// Version Interval Algebra (1:1 Python Parity)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct Bound {
    ver: ParsedVer,
    inclusive: bool,
}

#[derive(Clone, Debug)]
struct VerInterval {
    low: Option<Bound>,
    high: Option<Bound>,
    excluded: Vec<ParsedVer>,
    impossible: bool,
}

fn bump_wildcard_upper(ver_prefix: &str) -> String {
    let mut nums: Vec<i64> = Vec::new();
    for part in ver_prefix.trim().split('.').filter(|p| !p.is_empty()) {
        let digits: String = part.chars().take_while(|c| c.is_ascii_digit()).collect();
        if digits.is_empty() {
            break;
        }
        if let Ok(n) = digits.parse::<i64>() {
            nums.push(n);
        } else {
            break;
        }
    }
    if let Some(last) = nums.last_mut() {
        *last = last.saturating_add(1);
        nums.iter()
            .map(|x| x.to_string())
            .collect::<Vec<_>>()
            .join(".")
    } else {
        "999999".to_string()
    }
}

fn bump_compatible_upper(ver_str: &str) -> String {
    let parts: Vec<&str> = ver_str.trim().split('.').filter(|p| !p.is_empty()).collect();
    if parts.len() <= 1 {
        return bump_wildcard_upper(ver_str);
    }
    bump_wildcard_upper(&parts[..parts.len() - 1].join("."))
}

fn tighter_low(a: Option<Bound>, b: Option<Bound>) -> Option<Bound> {
    match (a, b) {
        (None, x) | (x, None) => x,
        (Some(ba), Some(bb)) => {
            if bb.ver > ba.ver {
                Some(bb)
            } else if ba.ver > bb.ver {
                Some(ba)
            } else {
                Some(Bound {
                    ver: ba.ver,
                    inclusive: ba.inclusive && bb.inclusive,
                })
            }
        }
    }
}

fn tighter_high(a: Option<Bound>, b: Option<Bound>) -> Option<Bound> {
    match (a, b) {
        (None, x) | (x, None) => x,
        (Some(ba), Some(bb)) => {
            if bb.ver < ba.ver {
                Some(bb)
            } else if ba.ver < bb.ver {
                Some(ba)
            } else {
                Some(Bound {
                    ver: ba.ver,
                    inclusive: ba.inclusive && bb.inclusive,
                })
            }
        }
    }
}

fn strip_wildcard_suffix(s: &str) -> Option<&str> {
    if let Some(p) = s.strip_suffix(".*") {
        Some(p)
    } else if let Some(p) = s.strip_suffix('*') {
        Some(p)
    } else {
        None
    }
}

fn parse_version_clauses(spec_str: &str) -> VerInterval {
    let s = spec_str.trim();
    if s.is_empty() || s == "*" {
        return VerInterval {
            low: None,
            high: None,
            excluded: Vec::new(),
            impossible: false,
        };
    }
    let mut low: Option<Bound> = None;
    let mut high: Option<Bound> = None;
    let mut excluded: Vec<ParsedVer> = Vec::new();

    for raw_clause in s.split(',') {
        let c = raw_clause.trim();
        if c.is_empty() || c == "*" {
            continue;
        }
        if let Some(rest) = c.strip_prefix("===") {
            let v = parse_version(rest.trim());
            low = tighter_low(
                low,
                Some(Bound {
                    ver: v.clone(),
                    inclusive: true,
                }),
            );
            high = tighter_high(
                high,
                Some(Bound {
                    ver: v,
                    inclusive: true,
                }),
            );
        } else if let Some(rest) = c.strip_prefix("~=") {
            let v_str = rest.trim();
            let v = parse_version(v_str);
            let up = parse_version(&bump_compatible_upper(v_str));
            low = tighter_low(
                low,
                Some(Bound {
                    ver: v,
                    inclusive: true,
                }),
            );
            high = tighter_high(
                high,
                Some(Bound {
                    ver: up,
                    inclusive: false,
                }),
            );
        } else if let Some(rest) = c.strip_prefix("!=") {
            let v_str = rest.trim();
            if let Some(pref) = strip_wildcard_suffix(v_str) {
                let p = if pref.is_empty() { "0" } else { pref };
                excluded.push(parse_version(p));
            } else {
                excluded.push(parse_version(v_str));
            }
        } else if let Some(rest) = c.strip_prefix(">=") {
            let v = parse_version(rest.trim());
            low = tighter_low(
                low,
                Some(Bound {
                    ver: v,
                    inclusive: true,
                }),
            );
        } else if let Some(rest) = c.strip_prefix("<=") {
            let v = parse_version(rest.trim());
            high = tighter_high(
                high,
                Some(Bound {
                    ver: v,
                    inclusive: true,
                }),
            );
        } else if let Some(rest) = c.strip_prefix('>') {
            let v = parse_version(rest.trim());
            low = tighter_low(
                low,
                Some(Bound {
                    ver: v,
                    inclusive: false,
                }),
            );
        } else if let Some(rest) = c.strip_prefix('<') {
            let v = parse_version(rest.trim());
            high = tighter_high(
                high,
                Some(Bound {
                    ver: v,
                    inclusive: false,
                }),
            );
        } else if let Some(rest) = c.strip_prefix("==") {
            let v_str = rest.trim();
            if let Some(pref) = strip_wildcard_suffix(v_str) {
                let p = if pref.is_empty() { "0" } else { pref };
                let v = parse_version(p);
                let up = parse_version(&bump_wildcard_upper(p));
                low = tighter_low(
                    low,
                    Some(Bound {
                        ver: v,
                        inclusive: true,
                    }),
                );
                high = tighter_high(
                    high,
                    Some(Bound {
                        ver: up,
                        inclusive: false,
                    }),
                );
            } else {
                let v = parse_version(v_str);
                low = tighter_low(
                    low,
                    Some(Bound {
                        ver: v.clone(),
                        inclusive: true,
                    }),
                );
                high = tighter_high(
                    high,
                    Some(Bound {
                        ver: v,
                        inclusive: true,
                    }),
                );
            }
        } else if let Some(rest) = c.strip_prefix('=') {
            let v_str = rest.trim();
            if let Some(pref) = strip_wildcard_suffix(v_str) {
                let p = if pref.is_empty() { "0" } else { pref };
                let v = parse_version(p);
                let up = parse_version(&bump_wildcard_upper(p));
                low = tighter_low(
                    low,
                    Some(Bound {
                        ver: v,
                        inclusive: true,
                    }),
                );
                high = tighter_high(
                    high,
                    Some(Bound {
                        ver: up,
                        inclusive: false,
                    }),
                );
            } else {
                let v = parse_version(v_str);
                low = tighter_low(
                    low,
                    Some(Bound {
                        ver: v.clone(),
                        inclusive: true,
                    }),
                );
                high = tighter_high(
                    high,
                    Some(Bound {
                        ver: v,
                        inclusive: true,
                    }),
                );
            }
        } else if let Some(pref) = strip_wildcard_suffix(c) {
            let p = if pref.is_empty() { "0" } else { pref };
            let v = parse_version(p);
            let up = parse_version(&bump_wildcard_upper(p));
            low = tighter_low(
                low,
                Some(Bound {
                    ver: v,
                    inclusive: true,
                }),
            );
            high = tighter_high(
                high,
                Some(Bound {
                    ver: up,
                    inclusive: false,
                }),
            );
        } else if c.as_bytes().first().is_some_and(|b| b.is_ascii_digit()) {
            let v = parse_version(c);
            low = tighter_low(
                low,
                Some(Bound {
                    ver: v.clone(),
                    inclusive: true,
                }),
            );
            high = tighter_high(
                high,
                Some(Bound {
                    ver: v,
                    inclusive: true,
                }),
            );
        }
    }

    VerInterval {
        low,
        high,
        excluded,
        impossible: false,
    }
}

fn interval_non_empty(iv: &VerInterval) -> bool {
    if iv.impossible {
        return false;
    }
    if let (Some(ref lo), Some(ref hi)) = (&iv.low, &iv.high) {
        if lo.ver > hi.ver {
            return false;
        }
        if lo.ver == hi.ver {
            if !(lo.inclusive && hi.inclusive) {
                return false;
            }
            if iv.excluded.contains(&lo.ver) {
                return false;
            }
        }
    }
    true
}

fn intervals_intersect(a: &VerInterval, b: &VerInterval) -> bool {
    if a.impossible || b.impossible {
        return false;
    }
    let mut excluded = a.excluded.clone();
    excluded.extend(b.excluded.iter().cloned());
    let merged = VerInterval {
        low: tighter_low(a.low.clone(), b.low.clone()),
        high: tighter_high(a.high.clone(), b.high.clone()),
        excluded,
        impossible: false,
    };
    interval_non_empty(&merged)
}

fn parse_conda_spec_intervals(spec: &str) -> Vec<VerInterval> {
    let parts: Vec<&str> = spec
        .split('|')
        .map(|p| p.trim())
        .filter(|p| !p.is_empty())
        .collect();
    if parts.is_empty() {
        return vec![VerInterval {
            low: None,
            high: None,
            excluded: Vec::new(),
            impossible: false,
        }];
    }
    parts.into_iter().map(parse_version_clauses).collect()
}

fn parse_conda_dep(dep: &str) -> (String, Vec<VerInterval>) {
    let mut s = dep.trim();
    if let Some((_, after)) = s.rsplit_once("::") {
        s = after.trim();
    }
    if s.is_empty() {
        return (String::new(), Vec::new());
    }
    let toks: Vec<&str> = s.split_whitespace().collect();
    let first = toks[0];
    if let Some(idx) = first.find(['<', '>', '=', '!']) {
        let name = normalize_pep503(&first[..idx]);
        let ver_part = if toks.len() > 1 {
            format!("{} {}", &first[idx..], toks[1])
        } else {
            first[idx..].to_string()
        };
        return (name, parse_conda_spec_intervals(&ver_part));
    }
    let name = normalize_pep503(first);
    if toks.len() == 1 {
        return (
            name,
            vec![VerInterval {
                low: None,
                high: None,
                excluded: Vec::new(),
                impossible: false,
            }],
        );
    }
    (name, parse_conda_spec_intervals(toks[1]))
}

// ---------------------------------------------------------------------------
// PEP 508 Requires-Dist & Environment Marker Evaluation
// ---------------------------------------------------------------------------

fn subdir_env(subdir: &str) -> Option<BTreeMap<&'static str, &'static str>> {
    let low = subdir.trim().to_ascii_lowercase();
    if low.is_empty() || low == "noarch" {
        return None;
    }
    let mut m = BTreeMap::new();
    if low.starts_with("linux") {
        let mach = if low.contains("aarch64") || low.contains("arm64") {
            "aarch64"
        } else {
            "x86_64"
        };
        m.insert("sys_platform", "linux");
        m.insert("platform_system", "Linux");
        m.insert("os_name", "posix");
        m.insert("platform_machine", mach);
        return Some(m);
    }
    if low.starts_with("osx") || low.starts_with("macos") {
        let mach = if low.contains("arm64") || low.contains("aarch64") {
            "arm64"
        } else {
            "x86_64"
        };
        m.insert("sys_platform", "darwin");
        m.insert("platform_system", "Darwin");
        m.insert("os_name", "posix");
        m.insert("platform_machine", mach);
        return Some(m);
    }
    if low.starts_with("win") {
        let mach = if low.contains("arm64") || low.contains("aarch64") {
            "ARM64"
        } else {
            "AMD64"
        };
        m.insert("sys_platform", "win32");
        m.insert("platform_system", "Windows");
        m.insert("os_name", "nt");
        m.insert("platform_machine", mach);
        return Some(m);
    }
    None
}

fn tokenize_marker(expr: &str) -> Vec<String> {
    let bytes = expr.as_bytes();
    let n = bytes.len();
    let mut i = 0usize;
    let mut tokens = Vec::new();
    while i < n {
        let ch = bytes[i];
        if ch.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if ch == b'(' || ch == b')' {
            tokens.push((ch as char).to_string());
            i += 1;
            continue;
        }
        if ch == b'\'' || ch == b'"' {
            let q = ch;
            i += 1;
            let start = i;
            while i < n && bytes[i] != q {
                i += 1;
            }
            let inner = String::from_utf8_lossy(&bytes[start..i]);
            tokens.push(format!("'{inner}'"));
            if i < n {
                i += 1;
            }
            continue;
        }
        if i + 1 < n
            && matches!(
                &bytes[i..i + 2],
                b"==" | b"!=" | b"<=" | b">="
            )
        {
            tokens.push(String::from_utf8_lossy(&bytes[i..i + 2]).into_owned());
            i += 2;
            continue;
        }
        if ch == b'<' || ch == b'>' {
            tokens.push((ch as char).to_string());
            i += 1;
            continue;
        }
        let start = i;
        while i < n
            && !bytes[i].is_ascii_whitespace()
            && !matches!(
                bytes[i],
                b'(' | b')' | b'\'' | b'"' | b'=' | b'!' | b'<' | b'>'
            )
        {
            i += 1;
        }
        tokens.push(String::from_utf8_lossy(&bytes[start..i]).into_owned());
    }
    tokens
}

struct MarkerEval<'a> {
    tokens: &'a [String],
    pos: usize,
    env: &'a BTreeMap<&'static str, &'static str>,
}

impl<'a> MarkerEval<'a> {
    fn parse_or(&mut self) -> bool {
        let mut val = self.parse_and();
        while self.pos < self.tokens.len() && self.tokens[self.pos] == "or" {
            self.pos += 1;
            let rhs = self.parse_and();
            val = val || rhs;
        }
        val
    }

    fn parse_and(&mut self) -> bool {
        let mut val = self.parse_atom();
        while self.pos < self.tokens.len() && self.tokens[self.pos] == "and" {
            self.pos += 1;
            let rhs = self.parse_atom();
            val = val && rhs;
        }
        val
    }

    fn parse_atom(&mut self) -> bool {
        if self.pos >= self.tokens.len() {
            return true;
        }
        if self.tokens[self.pos] == "(" {
            self.pos += 1;
            let val = self.parse_or();
            if self.pos < self.tokens.len() && self.tokens[self.pos] == ")" {
                self.pos += 1;
            }
            return val;
        }
        let lhs = &self.tokens[self.pos];
        self.pos += 1;
        if self.pos >= self.tokens.len() {
            return true;
        }
        let mut op = self.tokens[self.pos].as_str();
        self.pos += 1;
        if op == "not" && self.pos < self.tokens.len() && self.tokens[self.pos] == "in" {
            self.pos += 1;
            op = "not in";
        }
        if self.pos >= self.tokens.len() {
            return true;
        }
        let rhs = &self.tokens[self.pos];
        self.pos += 1;

        let Some(&lhs_val) = self.env.get(lhs.as_str()) else {
            return true;
        };
        let rhs_str = if rhs.len() >= 2 && rhs.starts_with('\'') && rhs.ends_with('\'') {
            &rhs[1..rhs.len() - 1]
        } else {
            rhs.as_str()
        };
        match op {
            "==" => lhs_val == rhs_str,
            "!=" => lhs_val != rhs_str,
            "in" => rhs_str.contains(lhs_val),
            "not in" => !rhs_str.contains(lhs_val),
            _ => true,
        }
    }
}

fn eval_marker_for_subdir(marker: &str, subdir: &str) -> bool {
    let tokens = tokenize_marker(marker);
    if tokens.iter().any(|t| t == "extra") {
        return false;
    }
    let Some(env) = subdir_env(subdir) else {
        return !tokens.iter().any(|t| {
            matches!(
                t.as_str(),
                "sys_platform" | "platform_system" | "os_name" | "platform_machine"
            )
        });
    };
    let mut ev = MarkerEval {
        tokens: &tokens,
        pos: 0,
        env: &env,
    };
    ev.parse_or()
}

fn parse_requires_dist(line: &str) -> (String, VerInterval, String) {
    let (req_part, marker) = match line.split_once(';') {
        Some((r, m)) => (r, m.trim().to_string()),
        None => (line, String::new()),
    };
    let mut s = req_part.trim().to_string();
    if let (Some(lb), Some(rb)) = (s.find('['), s.find(']')) {
        if rb > lb {
            s = format!("{}{}", &s[..lb], &s[rb + 1..]).trim().to_string();
        }
    }
    let b = s.as_bytes();
    let mut idx = 0usize;
    while idx < b.len() && (b[idx].is_ascii_alphanumeric() || matches!(b[idx], b'-' | b'_' | b'.'))
    {
        idx += 1;
    }
    let pkg_name = s[..idx].trim().to_string();
    let mut rest = s[idx..].trim();
    if rest.starts_with('(') && rest.ends_with(')') && rest.len() >= 2 {
        rest = rest[1..rest.len() - 1].trim();
    }
    let iv = parse_version_clauses(rest);
    (pkg_name, iv, marker)
}

// ---------------------------------------------------------------------------
// Metadata, WHEEL, RECORD, and entry_points.txt Parsers
// ---------------------------------------------------------------------------

fn parse_metadata_headers(data: &[u8]) -> (String, String, String, Vec<String>) {
    let text = String::from_utf8_lossy(data);
    let mut name = String::new();
    let mut version = String::new();
    let mut requires_python = String::new();
    let mut requires_dist = Vec::new();

    for raw_line in text.lines() {
        let line = raw_line.trim_end_matches('\r');
        if line.trim().is_empty() {
            break;
        }
        if line.starts_with(|c: char| c.is_whitespace()) {
            continue;
        }
        let Some((key, val)) = line.split_once(':') else {
            continue;
        };
        let k_low = key.trim().to_ascii_lowercase();
        let v = val.trim();
        if k_low == "name" && name.is_empty() {
            name = v.to_string();
        } else if k_low == "version" && version.is_empty() {
            version = v.to_string();
        } else if k_low == "requires-python" && requires_python.is_empty() {
            requires_python = v.to_string();
        } else if k_low == "requires-dist" && !v.is_empty() {
            requires_dist.push(v.to_string());
        }
    }
    (name, version, requires_python, requires_dist)
}

fn parse_wheel_tags(data: &[u8]) -> Vec<String> {
    let text = String::from_utf8_lossy(data);
    let mut tags = Vec::new();
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        let Some((key, val)) = line.split_once(':') else {
            continue;
        };
        if key.trim().eq_ignore_ascii_case("tag") {
            let t = val.trim();
            if !t.is_empty() {
                tags.push(t.to_string());
            }
        }
    }
    tags
}

fn parse_record_csv_line(line: &str) -> Option<(String, String, String)> {
    let s = line.trim();
    if s.is_empty() {
        return None;
    }
    if let Some(after_q) = s.strip_prefix('"') {
        let bytes = after_q.as_bytes();
        let mut i = 0usize;
        let mut path = String::new();
        while i < bytes.len() {
            if bytes[i] == b'"' {
                if i + 1 < bytes.len() && bytes[i + 1] == b'"' {
                    path.push('"');
                    i += 2;
                } else {
                    i += 1;
                    break;
                }
            } else {
                path.push(bytes[i] as char);
                i += 1;
            }
        }
        let rest = &after_q[i..];
        let rest = rest.strip_prefix(',')?;
        let (h, sz) = rest.split_once(',')?;
        return Some((path, h.trim().to_string(), sz.trim().to_string()));
    }
    let mut parts = s.splitn(3, ',');
    let p = parts.next()?.trim().to_string();
    let h = parts.next()?.trim().to_string();
    let sz = parts.next()?.trim().to_string();
    Some((p, h, sz))
}

fn sha256_urlsafe_b64_nopad(data: &[u8]) -> String {
    const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let digest = sha256_bytes(data);
    let mut out = String::with_capacity(43);
    let mut i = 0usize;
    while i + 3 <= digest.len() {
        let b0 = digest[i] as usize;
        let b1 = digest[i + 1] as usize;
        let b2 = digest[i + 2] as usize;
        out.push(B64[b0 >> 2] as char);
        out.push(B64[((b0 & 0x03) << 4) | (b1 >> 4)] as char);
        out.push(B64[((b1 & 0x0f) << 2) | (b2 >> 6)] as char);
        out.push(B64[b2 & 0x3f] as char);
        i += 3;
    }
    // 32 bytes % 3 == 2 remaining bytes -> 3 base64 chars, no padding
    let b0 = digest[30] as usize;
    let b1 = digest[31] as usize;
    out.push(B64[b0 >> 2] as char);
    out.push(B64[((b0 & 0x03) << 4) | (b1 >> 4)] as char);
    out.push(B64[(b1 & 0x0f) << 2] as char);
    out
}

fn parse_entry_points(data: &[u8]) -> Vec<(String, String)> {
    let text = String::from_utf8_lossy(data);
    let mut out = Vec::new();
    let mut in_scripts = false;
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') && line.len() >= 2 {
            let sec = line[1..line.len() - 1].trim().to_ascii_lowercase();
            in_scripts = sec == "console_scripts" || sec == "gui_scripts";
            continue;
        }
        if !in_scripts {
            continue;
        }
        let Some((cmd_raw, target_raw)) = line.split_once('=') else {
            continue;
        };
        let cmd = cmd_raw.trim();
        let mut target = target_raw.trim();
        if let Some((before_extra, _)) = target.split_once('[') {
            target = before_extra.trim();
        }
        let mod_part = target.split(':').next().unwrap_or("").trim();
        if !cmd.is_empty() && !mod_part.is_empty() {
            out.push((cmd.to_string(), mod_part.to_string()));
        }
    }
    out
}

// ---------------------------------------------------------------------------
// Receipt & Core Prover
// ---------------------------------------------------------------------------

#[allow(clippy::too_many_arguments)]
fn finalize_pb_response(
    artifact_sha256: &str,
    input_sha256: &str,
    verdict: &str,
    reason_code: &str,
    dist_info_checked: i64,
    records_checked: i64,
    requires_dist_checked: i64,
    entry_points_checked: i64,
    witness: BTreeMap<String, JsonVal>,
) -> JsonVal {
    let mut base = BTreeMap::new();
    base.insert(
        "schema_version".to_string(),
        JsonVal::Str(RECEIPT_SCHEMA_VERSION.to_string()),
    );
    base.insert(
        "artifact_sha256".to_string(),
        JsonVal::Str(artifact_sha256.to_string()),
    );
    base.insert(
        "input_sha256".to_string(),
        JsonVal::Str(input_sha256.to_string()),
    );
    base.insert("verdict".to_string(), JsonVal::Str(verdict.to_string()));
    base.insert(
        "reason_code".to_string(),
        JsonVal::Str(reason_code.to_string()),
    );
    base.insert(
        "dist_info_checked".to_string(),
        JsonVal::Int(dist_info_checked),
    );
    base.insert("records_checked".to_string(), JsonVal::Int(records_checked));
    base.insert(
        "requires_dist_checked".to_string(),
        JsonVal::Int(requires_dist_checked),
    );
    base.insert(
        "entry_points_checked".to_string(),
        JsonVal::Int(entry_points_checked),
    );
    base.insert("witness".to_string(), JsonVal::Obj(witness));
    base.insert("ok".to_string(), JsonVal::Bool(true));

    let canon = to_canonical_json(&JsonVal::Obj(base.clone()));
    let receipt_sha = sha256_hex(canon.as_bytes());
    base.insert("receipt_sha256".to_string(), JsonVal::Str(receipt_sha));
    JsonVal::Obj(base)
}

fn aliases_json_obj(name_aliases: &BTreeMap<String, String>) -> JsonVal {
    let mut m = BTreeMap::new();
    for (k, v) in name_aliases {
        m.insert(k.clone(), JsonVal::Str(v.clone()));
    }
    JsonVal::Obj(m)
}

fn compute_pb_pre_ir_sha(
    artifact_sha256: &str,
    name_aliases: &BTreeMap<String, String>,
    python_min: &str,
    strict_record: bool,
) -> String {
    let mut m = BTreeMap::new();
    m.insert(
        "artifact_sha256".to_string(),
        JsonVal::Str(artifact_sha256.to_string()),
    );
    m.insert(
        "cmd".to_string(),
        JsonVal::Str("prove_pip_bridge".to_string()),
    );
    m.insert("name_aliases".to_string(), aliases_json_obj(name_aliases));
    m.insert(
        "python_min".to_string(),
        JsonVal::Str(python_min.to_string()),
    );
    m.insert("strict_record".to_string(), JsonVal::Bool(strict_record));
    sha256_hex(to_canonical_json(&JsonVal::Obj(m)).as_bytes())
}

fn compute_pb_malformed_sha(artifact_sha256: &str) -> String {
    let mut m = BTreeMap::new();
    m.insert(
        "artifact_sha256".to_string(),
        JsonVal::Str(artifact_sha256.to_string()),
    );
    m.insert(
        "cmd".to_string(),
        JsonVal::Str("prove_pip_bridge".to_string()),
    );
    m.insert("error".to_string(), JsonVal::Str("malformed_ir".to_string()));
    sha256_hex(to_canonical_json(&JsonVal::Obj(m)).as_bytes())
}

#[allow(clippy::too_many_arguments)]
fn compute_pb_input_sha(
    artifact_sha256: &str,
    conda_subdir: &str,
    conda_noarch: &str,
    conda_depends: &[String],
    name_aliases: &BTreeMap<String, String>,
    python_min: &str,
    strict_record: bool,
    members: &[ArchiveMember],
) -> String {
    let mem_arr: Vec<JsonVal> = members
        .iter()
        .map(|m| {
            let dsha = if m.digest_only {
                m.precomputed_data_sha256.clone().unwrap_or_default()
            } else {
                sha256_hex(&m.data)
            };
            let mut mm = BTreeMap::new();
            mm.insert("data_sha256".to_string(), JsonVal::Str(dsha));
            mm.insert("kind".to_string(), JsonVal::Str(m.kind.clone()));
            mm.insert(
                "link_target".to_string(),
                JsonVal::Str(m.link_target.clone()),
            );
            mm.insert("path".to_string(), JsonVal::Str(m.path.clone()));
            JsonVal::Obj(mm)
        })
        .collect();

    let mut ci = BTreeMap::new();
    ci.insert(
        "depends".to_string(),
        JsonVal::Arr(
            conda_depends
                .iter()
                .map(|s| JsonVal::Str(s.clone()))
                .collect(),
        ),
    );
    ci.insert(
        "noarch".to_string(),
        JsonVal::Str(conda_noarch.to_string()),
    );
    ci.insert(
        "subdir".to_string(),
        JsonVal::Str(conda_subdir.to_string()),
    );

    let mut root = BTreeMap::new();
    root.insert(
        "artifact_sha256".to_string(),
        JsonVal::Str(artifact_sha256.to_string()),
    );
    root.insert(
        "cmd".to_string(),
        JsonVal::Str("prove_pip_bridge".to_string()),
    );
    root.insert("conda_index".to_string(), JsonVal::Obj(ci));
    root.insert("members".to_string(), JsonVal::Arr(mem_arr));
    root.insert("name_aliases".to_string(), aliases_json_obj(name_aliases));
    root.insert(
        "python_min".to_string(),
        JsonVal::Str(python_min.to_string()),
    );
    root.insert("strict_record".to_string(), JsonVal::Bool(strict_record));
    sha256_hex(to_canonical_json(&JsonVal::Obj(root)).as_bytes())
}

fn dist_info_root_of(path: &str) -> Option<(String, String)> {
    let parts: Vec<&str> = path.split('/').collect();
    for (idx, seg) in parts.iter().enumerate() {
        if seg.ends_with(".dist-info") && idx + 1 < parts.len() {
            let di_dir = parts[..=idx].join("/");
            let sp_root = parts[..idx].join("/");
            return Some((di_dir, sp_root));
        }
    }
    None
}

fn is_compiled_ext(path: &str) -> bool {
    let low = path.to_ascii_lowercase();
    low.ends_with(".so")
        || low.ends_with(".pyd")
        || low.ends_with(".dylib")
        || low.ends_with(".dll")
        || low.contains(".so.")
}

#[allow(clippy::too_many_arguments)]
fn prove_pip_bridge_resolved(
    artifact_sha256: &str,
    conda_subdir: &str,
    conda_noarch: &str,
    conda_depends: &[String],
    has_conda_index: bool,
    name_aliases: &BTreeMap<String, String>,
    python_min: &str,
    strict_record: bool,
    members: &[ArchiveMember],
) -> JsonVal {
    let input_sha = compute_pb_input_sha(
        artifact_sha256,
        conda_subdir,
        conda_noarch,
        conda_depends,
        name_aliases,
        python_min,
        strict_record,
        members,
    );

    let mut file_members: BTreeMap<String, &[u8]> = BTreeMap::new();
    let mut all_file_paths: Vec<String> = Vec::new();
    let mut dist_info_map: BTreeMap<String, String> = BTreeMap::new();

    // (1) Archive safety dominance
    for m in members {
        if is_unsafe_member_path(&m.path) {
            let mut w = BTreeMap::new();
            w.insert("member".to_string(), JsonVal::Str(m.path.clone()));
            return finalize_pb_response(
                artifact_sha256,
                &input_sha,
                "BLACK",
                "BLACK_UNSAFE_MEMBER_PATH",
                0,
                0,
                0,
                0,
                w,
            );
        }
        let is_link = m.kind == "symlink" || m.kind == "hardlink";
        if is_link && is_escaping_link(&m.path, &m.link_target) {
            let mut w = BTreeMap::new();
            w.insert("member".to_string(), JsonVal::Str(m.path.clone()));
            w.insert(
                "link_target".to_string(),
                JsonVal::Str(m.link_target.clone()),
            );
            return finalize_pb_response(
                artifact_sha256,
                &input_sha,
                "BLACK",
                "BLACK_ESCAPING_LINK",
                0,
                0,
                0,
                0,
                w,
            );
        }

        let norm = strip_dot_slash(&m.path).trim_end_matches('/').to_string();
        if m.kind == "dir" {
            if norm.ends_with(".dist-info") {
                let parts: Vec<&str> = norm.split('/').collect();
                let sp_root = if parts.len() > 1 {
                    parts[..parts.len() - 1].join("/")
                } else {
                    String::new()
                };
                dist_info_map.insert(norm, sp_root);
            }
        } else if m.kind == "file" {
            if let Some((di_dir, sp_root)) = dist_info_root_of(&norm) {
                dist_info_map.insert(di_dir, sp_root);
            }
            file_members.insert(norm.clone(), m.data.as_slice());
            all_file_paths.push(norm);
        }
    }

    let dist_info_dirs: Vec<String> = dist_info_map.keys().cloned().collect();
    let dist_info_checked = dist_info_dirs.len() as i64;
    let mut records_checked: i64 = 0;
    let mut requires_dist_checked: i64 = 0;
    let mut entry_points_checked: i64 = 0;

    // (2) Orphan / corrupt .dist-info/
    let mut parsed_meta: BTreeMap<String, (String, String, String, Vec<String>)> = BTreeMap::new();
    let mut parsed_wheel_tags: BTreeMap<String, Vec<String>> = BTreeMap::new();

    for di_dir in &dist_info_dirs {
        let meta_path = format!("{di_dir}/METADATA");
        let wheel_path = format!("{di_dir}/WHEEL");
        let meta_bytes = file_members.get(&meta_path).copied().unwrap_or(&[]);
        if meta_bytes.is_empty() {
            let mut w = BTreeMap::new();
            w.insert(
                "detail".to_string(),
                JsonVal::Str("missing_or_empty_metadata".to_string()),
            );
            w.insert("dist_info".to_string(), JsonVal::Str(di_dir.clone()));
            return finalize_pb_response(
                artifact_sha256,
                &input_sha,
                "BLACK",
                "BLACK_ORPHAN_DIST_INFO",
                dist_info_checked,
                0,
                0,
                0,
                w,
            );
        }
        let (name, version, req_py, req_dists) = parse_metadata_headers(meta_bytes);
        if name.is_empty() || version.is_empty() {
            let mut w = BTreeMap::new();
            w.insert(
                "detail".to_string(),
                JsonVal::Str("metadata_missing_name_or_version".to_string()),
            );
            w.insert("dist_info".to_string(), JsonVal::Str(di_dir.clone()));
            return finalize_pb_response(
                artifact_sha256,
                &input_sha,
                "BLACK",
                "BLACK_ORPHAN_DIST_INFO",
                dist_info_checked,
                0,
                0,
                0,
                w,
            );
        }
        let wheel_bytes = file_members.get(&wheel_path).copied().unwrap_or(&[]);
        if wheel_bytes.is_empty() {
            let mut w = BTreeMap::new();
            w.insert(
                "detail".to_string(),
                JsonVal::Str("missing_or_empty_wheel".to_string()),
            );
            w.insert("dist_info".to_string(), JsonVal::Str(di_dir.clone()));
            return finalize_pb_response(
                artifact_sha256,
                &input_sha,
                "BLACK",
                "BLACK_ORPHAN_DIST_INFO",
                dist_info_checked,
                0,
                0,
                0,
                w,
            );
        }
        parsed_meta.insert(di_dir.clone(), (name, version, req_py, req_dists));
        parsed_wheel_tags.insert(di_dir.clone(), parse_wheel_tags(wheel_bytes));
    }

    // (3) .dist-info/RECORD integrity
    if strict_record {
        let mut sp_recorded_files: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        let mut sp_has_record: BTreeSet<String> = BTreeSet::new();

        for di_dir in &dist_info_dirs {
            let sp_root = dist_info_map.get(di_dir).cloned().unwrap_or_default();
            let rec_path = format!("{di_dir}/RECORD");
            let Some(&rec_bytes) = file_members.get(&rec_path) else {
                continue;
            };
            sp_has_record.insert(sp_root.clone());
            let rec_set = sp_recorded_files.entry(sp_root.clone()).or_default();
            let base = if sp_root.is_empty() {
                String::new()
            } else {
                format!("{sp_root}/")
            };
            let rec_text = String::from_utf8_lossy(rec_bytes);
            for raw_line in rec_text.lines() {
                let Some((rel_raw, hash_str, size_str)) = parse_record_csv_line(raw_line) else {
                    continue;
                };
                let rel_p = strip_dot_slash(&rel_raw);
                let full_p = format!("{base}{rel_p}");
                rec_set.insert(full_p.clone());
                records_checked += 1;

                let Some(&actual_bytes) = file_members.get(&full_p) else {
                    let mut w = BTreeMap::new();
                    w.insert("dist_info".to_string(), JsonVal::Str(di_dir.clone()));
                    w.insert("member".to_string(), JsonVal::Str(full_p));
                    w.insert(
                        "reason".to_string(),
                        JsonVal::Str("missing_file".to_string()),
                    );
                    return finalize_pb_response(
                        artifact_sha256,
                        &input_sha,
                        "BLACK",
                        "BLACK_RECORD_DIGEST_MISMATCH",
                        dist_info_checked,
                        records_checked,
                        0,
                        0,
                        w,
                    );
                };

                if !size_str.is_empty() {
                    let size_ok = size_str
                        .parse::<usize>()
                        .map(|exp| exp == actual_bytes.len())
                        .unwrap_or(false);
                    if !size_ok {
                        let mut w = BTreeMap::new();
                        w.insert(
                            "actual_size".to_string(),
                            JsonVal::Int(actual_bytes.len() as i64),
                        );
                        w.insert("dist_info".to_string(), JsonVal::Str(di_dir.clone()));
                        w.insert("expected_size".to_string(), JsonVal::Str(size_str));
                        w.insert("member".to_string(), JsonVal::Str(full_p));
                        w.insert(
                            "reason".to_string(),
                            JsonVal::Str("size_mismatch".to_string()),
                        );
                        return finalize_pb_response(
                            artifact_sha256,
                            &input_sha,
                            "BLACK",
                            "BLACK_RECORD_DIGEST_MISMATCH",
                            dist_info_checked,
                            records_checked,
                            0,
                            0,
                            w,
                        );
                    }
                }

                if let Some(expected_b64) = hash_str.strip_prefix("sha256=") {
                    let actual_b64 = sha256_urlsafe_b64_nopad(actual_bytes);
                    if actual_b64 != expected_b64 {
                        let mut w = BTreeMap::new();
                        w.insert("dist_info".to_string(), JsonVal::Str(di_dir.clone()));
                        w.insert("member".to_string(), JsonVal::Str(full_p));
                        w.insert(
                            "reason".to_string(),
                            JsonVal::Str("digest_mismatch".to_string()),
                        );
                        return finalize_pb_response(
                            artifact_sha256,
                            &input_sha,
                            "BLACK",
                            "BLACK_RECORD_DIGEST_MISMATCH",
                            dist_info_checked,
                            records_checked,
                            0,
                            0,
                            w,
                        );
                    }
                }
            }
        }

        let mut sorted_files = all_file_paths.clone();
        sorted_files.sort();
        for sp_root in &sp_has_record {
            let rec_set = sp_recorded_files.get(sp_root);
            let base = if sp_root.is_empty() {
                String::new()
            } else {
                format!("{sp_root}/")
            };
            for fp in &sorted_files {
                if !base.is_empty() && !fp.starts_with(&base) {
                    continue;
                }
                if fp.ends_with(".py") && !rec_set.is_some_and(|s| s.contains(fp)) {
                    let mut w = BTreeMap::new();
                    w.insert("member".to_string(), JsonVal::Str(fp.clone()));
                    w.insert(
                        "reason".to_string(),
                        JsonVal::Str("unlisted_py_file".to_string()),
                    );
                    w.insert(
                        "site_packages_root".to_string(),
                        JsonVal::Str(sp_root.clone()),
                    );
                    return finalize_pb_response(
                        artifact_sha256,
                        &input_sha,
                        "BLACK",
                        "BLACK_RECORD_DIGEST_MISMATCH",
                        dist_info_checked,
                        records_checked,
                        0,
                        0,
                        w,
                    );
                }
            }
        }
    }

    // (4) Conda depends <-> PEP 508 Requires-Dist bisimulation
    let mut conda_dep_map: BTreeMap<String, Vec<VerInterval>> = BTreeMap::new();
    let mut conda_raw_map: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for dep in conda_depends {
        let (cname, civs) = parse_conda_dep(dep);
        if !cname.is_empty() {
            conda_dep_map.entry(cname.clone()).or_default().extend(civs);
            conda_raw_map.entry(cname).or_default().push(dep.clone());
        }
    }

    if has_conda_index {
        for di_dir in &dist_info_dirs {
            if let Some((_, _, _, req_dists)) = parsed_meta.get(di_dir) {
                for raw_rd in req_dists {
                    let (pkg_name, pip_iv, marker) = parse_requires_dist(raw_rd);
                    if !marker.is_empty() && !eval_marker_for_subdir(&marker, conda_subdir) {
                        continue;
                    }
                    requires_dist_checked += 1;
                    let target_conda = resolve_conda_name(&pkg_name, name_aliases);
                    let matched = conda_dep_map
                        .get(&target_conda)
                        .map(|civs| civs.iter().any(|civ| intervals_intersect(&pip_iv, civ)))
                        .unwrap_or(false);
                    if !matched {
                        let matches_arr: Vec<JsonVal> = conda_raw_map
                            .get(&target_conda)
                            .map(|v| v.iter().map(|s| JsonVal::Str(s.clone())).collect())
                            .unwrap_or_default();
                        let mut w = BTreeMap::new();
                        w.insert("conda_matches".to_string(), JsonVal::Arr(matches_arr));
                        w.insert("dist_info".to_string(), JsonVal::Str(di_dir.clone()));
                        w.insert("normalized_name".to_string(), JsonVal::Str(target_conda));
                        w.insert("requires_dist".to_string(), JsonVal::Str(raw_rd.clone()));
                        return finalize_pb_response(
                            artifact_sha256,
                            &input_sha,
                            "BLACK",
                            "BLACK_PIP_CONDA_DEP_MISMATCH",
                            dist_info_checked,
                            records_checked,
                            requires_dist_checked,
                            0,
                            w,
                        );
                    }
                }
            }
        }
    }

    // (5) Entry-point target closure
    for di_dir in &dist_info_dirs {
        let ep_path = format!("{di_dir}/entry_points.txt");
        let Some(&ep_bytes) = file_members.get(&ep_path) else {
            continue;
        };
        let sp_root = dist_info_map.get(di_dir).cloned().unwrap_or_default();
        let base = if sp_root.is_empty() {
            String::new()
        } else {
            format!("{sp_root}/")
        };
        for (cmd, mod_path) in parse_entry_points(ep_bytes) {
            entry_points_checked += 1;
            let rel_mod = mod_path.replace('.', "/");
            let py_cand = format!("{base}{rel_mod}.py");
            let pkg_cand = format!("{base}{rel_mod}/__init__.py");
            let compiled_prefix = format!("{base}{rel_mod}.");
            let mut found =
                file_members.contains_key(&py_cand) || file_members.contains_key(&pkg_cand);
            if !found {
                for fp in &all_file_paths {
                    if fp.starts_with(&compiled_prefix)
                        && (is_compiled_ext(fp) || fp.to_ascii_lowercase().ends_with(".pyc"))
                    {
                        found = true;
                        break;
                    }
                }
            }
            if !found {
                let mut w = BTreeMap::new();
                w.insert("dist_info".to_string(), JsonVal::Str(di_dir.clone()));
                w.insert("entry_point".to_string(), JsonVal::Str(cmd));
                w.insert("expected_module".to_string(), JsonVal::Str(rel_mod));
                return finalize_pb_response(
                    artifact_sha256,
                    &input_sha,
                    "BLACK",
                    "BLACK_BROKEN_ENTRY_POINT",
                    dist_info_checked,
                    records_checked,
                    requires_dist_checked,
                    entry_points_checked,
                    w,
                );
            }
        }
    }

    // (6) CFEP-25 noarch: python purity
    let is_noarch_py = conda_noarch.trim().eq_ignore_ascii_case("python");
    if is_noarch_py || !python_min.is_empty() {
        let mut sorted_files = all_file_paths.clone();
        sorted_files.sort();
        for fp in &sorted_files {
            if is_compiled_ext(fp) {
                let mut w = BTreeMap::new();
                w.insert("member".to_string(), JsonVal::Str(fp.clone()));
                return finalize_pb_response(
                    artifact_sha256,
                    &input_sha,
                    "BLACK",
                    "BLACK_NOARCH_BINARY_LEAK",
                    dist_info_checked,
                    records_checked,
                    requires_dist_checked,
                    entry_points_checked,
                    w,
                );
            }
        }

        for di_dir in &dist_info_dirs {
            let tags = parsed_wheel_tags.get(di_dir).cloned().unwrap_or_default();
            if tags.is_empty()
                || tags
                    .iter()
                    .any(|t| !t.to_ascii_lowercase().ends_with("-none-any"))
            {
                let mut w = BTreeMap::new();
                w.insert("dist_info".to_string(), JsonVal::Str(di_dir.clone()));
                w.insert(
                    "tags".to_string(),
                    JsonVal::Arr(tags.into_iter().map(JsonVal::Str).collect()),
                );
                return finalize_pb_response(
                    artifact_sha256,
                    &input_sha,
                    "BLACK",
                    "BLACK_NOARCH_WHEEL_TAG",
                    dist_info_checked,
                    records_checked,
                    requires_dist_checked,
                    entry_points_checked,
                    w,
                );
            }
        }

        if !python_min.is_empty() {
            let py_min_ver = parse_version(python_min);
            let conda_py_ok = conda_dep_map
                .get("python")
                .map(|ivs| {
                    ivs.iter().any(|civ| {
                        interval_non_empty(civ)
                            && civ.low.as_ref().is_some_and(|b| b.ver >= py_min_ver)
                    })
                })
                .unwrap_or(false);

            let mut req_py_ok = true;
            let mut req_py_vals = Vec::new();
            let min_iv = VerInterval {
                low: Some(Bound {
                    ver: py_min_ver.clone(),
                    inclusive: true,
                }),
                high: None,
                excluded: Vec::new(),
                impossible: false,
            };
            for di_dir in &dist_info_dirs {
                if let Some((_, _, req_py, _)) = parsed_meta.get(di_dir) {
                    if !req_py.is_empty() {
                        req_py_vals.push(req_py.clone());
                        let rp_iv = parse_version_clauses(req_py);
                        if !intervals_intersect(&rp_iv, &min_iv) {
                            req_py_ok = false;
                        }
                        if rp_iv.low.as_ref().is_some_and(|b| b.ver > py_min_ver) {
                            req_py_ok = false;
                        }
                    }
                }
            }

            if !conda_py_ok || !req_py_ok {
                let conda_py_arr = conda_raw_map
                    .get("python")
                    .map(|v| v.iter().map(|s| JsonVal::Str(s.clone())).collect())
                    .unwrap_or_default();
                let mut w = BTreeMap::new();
                w.insert("conda_python".to_string(), JsonVal::Arr(conda_py_arr));
                w.insert(
                    "python_min".to_string(),
                    JsonVal::Str(python_min.to_string()),
                );
                w.insert(
                    "requires_python".to_string(),
                    JsonVal::Arr(req_py_vals.into_iter().map(JsonVal::Str).collect()),
                );
                return finalize_pb_response(
                    artifact_sha256,
                    &input_sha,
                    "BLACK",
                    "BLACK_CFEP25_PYTHON_MIN_MISMATCH",
                    dist_info_checked,
                    records_checked,
                    requires_dist_checked,
                    entry_points_checked,
                    w,
                );
            }
        }
    }

    let mut w = BTreeMap::new();
    w.insert(
        "dist_info_checked".to_string(),
        JsonVal::Int(dist_info_checked),
    );
    w.insert(
        "entry_points_checked".to_string(),
        JsonVal::Int(entry_points_checked),
    );
    w.insert("records_checked".to_string(), JsonVal::Int(records_checked));
    w.insert(
        "requires_dist_checked".to_string(),
        JsonVal::Int(requires_dist_checked),
    );
    finalize_pb_response(
        artifact_sha256,
        &input_sha,
        "WHITE",
        "WHITE_PIP_BRIDGE_VERIFIED",
        dist_info_checked,
        records_checked,
        requires_dist_checked,
        entry_points_checked,
        w,
    )
}

// ---------------------------------------------------------------------------
// Arena / IR Member Parsing & Worker Entrypoint
// ---------------------------------------------------------------------------

fn is_valid_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn load_arena_bytes(arena_path: &str, max_arena_bytes: usize) -> Result<Vec<u8>, String> {
    let path = Path::new(arena_path);
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err("invalid arena_path".to_string());
    }
    let Some(fname) = path.file_name().and_then(|n| n.to_str()) else {
        return Err("invalid arena_path".to_string());
    };
    if !fname.starts_with("probatio_arena_") {
        return Err("invalid arena_path".to_string());
    }
    let pre_meta = std::fs::symlink_metadata(path).map_err(|_| "arena open error".to_string())?;
    let ft = pre_meta.file_type();
    if ft.is_symlink() || !ft.is_file() {
        return Err("invalid arena_path".to_string());
    }
    #[cfg(unix)]
    if (pre_meta.permissions().mode() & 0o077) != 0 {
        return Err("invalid arena_path permissions".to_string());
    }
    let file = File::open(path).map_err(|_| "arena open error".to_string())?;
    let post_meta = file.metadata().map_err(|_| "arena open error".to_string())?;
    if !post_meta.is_file() {
        return Err("invalid arena_path".to_string());
    }
    #[cfg(unix)]
    if (post_meta.permissions().mode() & 0o077) != 0 {
        return Err("invalid arena_path permissions".to_string());
    }
    let cap = (max_arena_bytes as u64).saturating_add(1);
    let mut buf = Vec::new();
    file.take(cap)
        .read_to_end(&mut buf)
        .map_err(|_| "arena open error".to_string())?;
    if buf.len() > max_arena_bytes {
        return Err("arena exceeds max_archive_bytes".to_string());
    }
    Ok(buf)
}

fn slice_arena(arena: Option<&[u8]>, off_i: i64, len_i: i64) -> Result<Vec<u8>, String> {
    if off_i < 0 || len_i < 0 {
        return Err("negative arena offset or length".to_string());
    }
    let off = off_i as usize;
    let len = len_i as usize;
    if len == 0 && arena.is_none() {
        return Ok(Vec::new());
    }
    let buf = arena.ok_or_else(|| "arena_path required for offset member".to_string())?;
    let end = off
        .checked_add(len)
        .ok_or_else(|| "arena offset overflow".to_string())?;
    let slice = buf
        .get(off..end)
        .ok_or_else(|| "arena slice out of bounds".to_string())?;
    Ok(slice.to_vec())
}

fn parse_ir_members(obj: &BTreeMap<String, JsonVal>) -> Result<Vec<ArchiveMember>, String> {
    let raw_max = as_int(obj, "max_archive_bytes", DEFAULT_MAX_ARCHIVE_BYTES as i64);
    let max_arena_bytes = raw_max.clamp(1, HARD_MAX_ARCHIVE_BYTES as i64) as usize;
    let arena_path = as_str(obj, "arena_path");
    let arena_buf = if arena_path.is_empty() {
        None
    } else {
        Some(load_arena_bytes(arena_path, max_arena_bytes)?)
    };
    let arena_ref = arena_buf.as_deref();

    let raw_members = as_arr(obj, "members");
    let mut out = Vec::with_capacity(raw_members.len());
    for item in raw_members {
        if let JsonVal::Obj(m) = item {
            let (data, pre_sha, digest_only) = if m.contains_key("data_len") {
                (
                    slice_arena(arena_ref, as_int(m, "data_off", 0), as_int(m, "data_len", 0))?,
                    None,
                    false,
                )
            } else if m.contains_key("data_hex") {
                (
                    hex_decode(as_str(m, "data_hex")).map_err(|_| "invalid hex".to_string())?,
                    None,
                    false,
                )
            } else {
                let pre = as_str(m, "data_sha256");
                if !pre.is_empty() {
                    if !is_valid_sha256_hex(pre) {
                        return Err("invalid data_sha256".to_string());
                    }
                    (Vec::new(), Some(pre.to_ascii_lowercase()), true)
                } else {
                    (Vec::new(), None, false)
                }
            };
            let raw_kind = as_str(m, "kind");
            let kind = if raw_kind.is_empty() { "file" } else { raw_kind };
            out.push(ArchiveMember {
                path: as_str(m, "path").to_string(),
                kind: kind.to_string(),
                link_target: as_str(m, "link_target").to_string(),
                mode: as_int(m, "mode", 0o644),
                uid: as_int(m, "uid", 0),
                gid: as_int(m, "gid", 0),
                mtime: as_int(m, "mtime", 0),
                data,
                extra_scan: Vec::new(),
                declared_sha256: as_str(m, "declared_sha256").to_string(),
                precomputed_data_sha256: pre_sha,
                digest_only,
            });
        }
    }
    Ok(out)
}

fn error_obj(code: &str) -> JsonVal {
    let mut m = BTreeMap::new();
    m.insert("ok".to_string(), JsonVal::Bool(false));
    m.insert("error".to_string(), JsonVal::Str(code.to_string()));
    JsonVal::Obj(m)
}

fn handle_direct_archive_path(obj: &BTreeMap<String, JsonVal>, archive_path: &str) -> JsonVal {
    if let Ok(meta) = std::fs::metadata(archive_path) {
        if !meta.is_file() {
            return error_obj("REJECTED_NON_REGULAR_FILE");
        }
    }
    let name_aliases = normalize_aliases_from_obj(obj);
    let python_min = as_str(obj, "python_min");
    let strict_record = as_bool(obj, "strict_record", true);
    let max_archive_bytes = as_int(obj, "max_archive_bytes", DEFAULT_MAX_ARCHIVE_BYTES as i64)
        .clamp(1, HARD_MAX_ARCHIVE_BYTES as i64) as usize;
    let max_expansion_ratio =
        as_int(obj, "max_expansion_ratio", DEFAULT_MAX_EXPANSION_RATIO as i64).max(1) as usize;

    let loaded =
        match load_archive_from_path(archive_path, max_archive_bytes, max_expansion_ratio) {
            Ok(b) => b,
            Err(ArchiveLoadError::UnsupportedCompression) => {
                return error_obj("UNSUPPORTED_ARCHIVE_COMPRESSION");
            }
            Err(ArchiveLoadError::Bomb {
                detail,
                artifact_sha256,
            }) => {
                let in_sha = compute_pb_pre_ir_sha(
                    &artifact_sha256,
                    &name_aliases,
                    python_min,
                    strict_record,
                );
                let mut w = BTreeMap::new();
                w.insert("detail".to_string(), JsonVal::Str(detail));
                w.insert(
                    "hint".to_string(),
                    JsonVal::Str(format_bomb_hint(max_archive_bytes)),
                );
                w.insert(
                    "max_archive_bytes".to_string(),
                    JsonVal::Int(max_archive_bytes as i64),
                );
                return finalize_pb_response(
                    &artifact_sha256,
                    &in_sha,
                    "BLACK",
                    "BLACK_DECOMPRESSION_BOMB",
                    0,
                    0,
                    0,
                    0,
                    w,
                );
            }
            Err(ArchiveLoadError::Escape {
                member,
                link_target,
                artifact_sha256,
            }) => {
                let in_sha = compute_pb_pre_ir_sha(
                    &artifact_sha256,
                    &name_aliases,
                    python_min,
                    strict_record,
                );
                let rc = if link_target.is_empty() {
                    "BLACK_UNSAFE_MEMBER_PATH"
                } else {
                    "BLACK_ESCAPING_LINK"
                };
                let mut w = BTreeMap::new();
                w.insert("member".to_string(), JsonVal::Str(member));
                if !link_target.is_empty() {
                    w.insert("link_target".to_string(), JsonVal::Str(link_target));
                }
                return finalize_pb_response(
                    &artifact_sha256,
                    &in_sha,
                    "BLACK",
                    rc,
                    0,
                    0,
                    0,
                    0,
                    w,
                );
            }
            Err(ArchiveLoadError::Malformed {
                detail: _,
                artifact_sha256,
            }) => {
                let in_sha = compute_pb_pre_ir_sha(
                    &artifact_sha256,
                    &name_aliases,
                    python_min,
                    strict_record,
                );
                let mut w = BTreeMap::new();
                w.insert(
                    "detail".to_string(),
                    JsonVal::Str("malformed_archive".to_string()),
                );
                return finalize_pb_response(
                    &artifact_sha256,
                    &in_sha,
                    "BLACK",
                    "BLACK_MALFORMED_ARCHIVE",
                    0,
                    0,
                    0,
                    0,
                    w,
                );
            }
        };

    let (conda_subdir, conda_noarch, conda_depends) = if loaded.is_conda {
        (
            loaded.conda_meta.subdir,
            loaded.conda_meta.noarch,
            loaded.conda_meta.depends,
        )
    } else {
        (String::new(), String::new(), Vec::new())
    };

    prove_pip_bridge_resolved(
        &loaded.artifact_sha256,
        &conda_subdir,
        &conda_noarch,
        &conda_depends,
        loaded.is_conda,
        &name_aliases,
        python_min,
        strict_record,
        &loaded.members,
    )
}

pub fn handle_prove_pip_bridge(obj: &BTreeMap<String, JsonVal>) -> JsonVal {
    let archive_path = as_str(obj, "archive_path");
    if !archive_path.is_empty() && !obj.contains_key("members") {
        return handle_direct_archive_path(obj, archive_path);
    }

    let artifact_sha256 = as_str(obj, "artifact_sha256").to_string();
    let name_aliases = normalize_aliases_from_obj(obj);
    let python_min = as_str(obj, "python_min");
    let strict_record = as_bool(obj, "strict_record", true);

    let (has_conda_index, conda_subdir, conda_noarch, conda_depends) =
        if let Some(JsonVal::Obj(ci)) = obj.get("conda_index") {
            (
                true,
                as_str(ci, "subdir").to_string(),
                as_str(ci, "noarch").to_string(),
                as_str_vec(ci, "depends"),
            )
        } else {
            (
                obj.contains_key("conda_depends"),
                as_str(obj, "conda_subdir").to_string(),
                as_str(obj, "conda_noarch").to_string(),
                as_str_vec(obj, "conda_depends"),
            )
        };

    if as_arr(obj, "members").len() > MAX_ARCHIVE_MEMBERS {
        let max_arc = as_int(obj, "max_archive_bytes", DEFAULT_MAX_ARCHIVE_BYTES as i64)
            .clamp(1, HARD_MAX_ARCHIVE_BYTES as i64) as usize;
        let in_sha = compute_pb_pre_ir_sha(
            &artifact_sha256,
            &name_aliases,
            python_min,
            strict_record,
        );
        let mut w = BTreeMap::new();
        w.insert(
            "detail".to_string(),
            JsonVal::Str("archive_expansion_limit_exceeded".to_string()),
        );
        w.insert("hint".to_string(), JsonVal::Str(format_bomb_hint(max_arc)));
        w.insert(
            "max_archive_bytes".to_string(),
            JsonVal::Int(max_arc as i64),
        );
        return finalize_pb_response(
            &artifact_sha256,
            &in_sha,
            "BLACK",
            "BLACK_DECOMPRESSION_BOMB",
            0,
            0,
            0,
            0,
            w,
        );
    }

    let members = match parse_ir_members(obj) {
        Ok(m) => m,
        Err(e) => {
            let in_sha = compute_pb_malformed_sha(&artifact_sha256);
            let mut w = BTreeMap::new();
            w.insert("decode_error".to_string(), JsonVal::Str(e));
            return finalize_pb_response(
                &artifact_sha256,
                &in_sha,
                "BLACK",
                "BLACK_MALFORMED_PAYLOAD_IR",
                0,
                0,
                0,
                0,
                w,
            );
        }
    };

    prove_pip_bridge_resolved(
        &artifact_sha256,
        &conda_subdir,
        &conda_noarch,
        &conda_depends,
        has_conda_index,
        &name_aliases,
        python_min,
        strict_record,
        &members,
    )
}
