//! CEP-13 recipe.yaml (v1) parser, CFEP-25 checker, and v0<->v1 Galois parity prover.

use std::collections::{BTreeMap, BTreeSet};

use crate::json::{as_bool, as_str, as_str_vec, to_canonical_json, JsonVal};
use crate::recipe::{parse_version, ParsedVer};
use crate::sha256::sha256_hex;

pub const RECEIPT_SCHEMA_VERSION: &str = "probatio-receipt/v2";

const DEFAULT_PLATFORMS: [&str; 5] = [
    "linux-64",
    "linux-aarch64",
    "osx-64",
    "osx-arm64",
    "win-64",
];

const ALLOWLISTED_V1_IR_KEYS: [&str; 6] = [
    "cmd",
    "recipe_yaml",
    "platforms",
    "context_overrides",
    "enforce_cfep25",
    "legacy_rendered",
];

const STRATA_KEYS: [(&str, &str); 4] = [
    ("BUILD", "build"),
    ("HOST", "host"),
    ("RUN", "run"),
    ("RUN_CONSTRAINED", "run_constraints"),
];

const OP_TOKENS: [&str; 6] = [">=", "<=", "!=", "==", ">", "<"];

// ---------------------------------------------------------------------------
// Zero-dependency indent-aware YAML subset parser (1:1 with Python)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq)]
enum YamlVal {
    Null,
    Bool(bool),
    Int(i64),
    Str(String),
    Seq(Vec<YamlVal>),
    Map(Vec<(String, YamlVal)>),
}

impl YamlVal {
    fn as_map(&self) -> Option<&[(String, YamlVal)]> {
        match self {
            YamlVal::Map(m) => Some(m.as_slice()),
            _ => None,
        }
    }

    fn as_seq(&self) -> Option<&[YamlVal]> {
        match self {
            YamlVal::Seq(s) => Some(s.as_slice()),
            _ => None,
        }
    }

    fn get(&self, key: &str) -> Option<&YamlVal> {
        self.as_map()
            .and_then(|m| m.iter().find(|(k, _)| k == key).map(|(_, v)| v))
    }

    fn to_scalar_str(&self) -> String {
        match self {
            YamlVal::Null => String::new(),
            YamlVal::Bool(b) => {
                if *b {
                    "true".to_string()
                } else {
                    "false".to_string()
                }
            }
            YamlVal::Int(n) => n.to_string(),
            YamlVal::Str(s) => s.clone(),
            _ => String::new(),
        }
    }
}

fn find_mapping_colon(text: &str) -> Option<usize> {
    let bytes = text.as_bytes();
    let n = bytes.len();
    let mut in_sq = false;
    let mut in_dq = false;
    let mut bracket_depth: usize = 0;
    let mut brace_depth: usize = 0;
    let mut i = 0;
    while i < n {
        let ch = bytes[i];
        if in_sq {
            if ch == b'\'' {
                if i + 1 < n && bytes[i + 1] == b'\'' {
                    i += 2;
                    continue;
                }
                in_sq = false;
            }
            i += 1;
            continue;
        }
        if in_dq {
            if ch == b'\\' && i + 1 < n {
                i += 2;
                continue;
            }
            if ch == b'"' {
                in_dq = false;
            }
            i += 1;
            continue;
        }
        match ch {
            b'\'' => in_sq = true,
            b'"' => in_dq = true,
            b'[' => bracket_depth += 1,
            b']' if bracket_depth > 0 => bracket_depth -= 1,
            b'{' => brace_depth += 1,
            b'}' if brace_depth > 0 => brace_depth -= 1,
            b':' if bracket_depth == 0
                && brace_depth == 0
                && (i + 1 == n || bytes[i + 1] == b' ') =>
            {
                return Some(i);
            }
            _ => {}
        }
        i += 1;
    }
    None
}

fn strip_yaml_comment(line: &str) -> &str {
    let bytes = line.as_bytes();
    let n = bytes.len();
    let mut in_sq = false;
    let mut in_dq = false;
    let mut brace_depth: usize = 0;
    let mut i = 0;
    while i < n {
        let ch = bytes[i];
        if in_sq {
            if ch == b'\'' {
                if i + 1 < n && bytes[i + 1] == b'\'' {
                    i += 2;
                    continue;
                }
                in_sq = false;
            }
            i += 1;
            continue;
        }
        if in_dq {
            if ch == b'\\' && i + 1 < n {
                i += 2;
                continue;
            }
            if ch == b'"' {
                in_dq = false;
            }
            i += 1;
            continue;
        }
        match ch {
            b'\'' => in_sq = true,
            b'"' => in_dq = true,
            b'{' => brace_depth += 1,
            b'}' if brace_depth > 0 => brace_depth -= 1,
            b'#' if brace_depth == 0 && (i == 0 || bytes[i - 1] == b' ' || bytes[i - 1] == b'\t') => {
                return &line[..i];
            }
            _ => {}
        }
        i += 1;
    }
    line
}

fn preprocess_yaml_lines(text: &str) -> Result<Vec<(usize, String)>, String> {
    let norm = text.replace("\r\n", "\n").replace('\r', "\n");
    let mut out = Vec::new();
    for raw_line in norm.split('\n') {
        let stripped = strip_yaml_comment(raw_line).trim_end_matches(' ');
        if stripped.trim().is_empty() {
            continue;
        }
        let mut indent = 0usize;
        for b in stripped.bytes() {
            if b == b' ' {
                indent += 1;
            } else if b == b'\t' {
                return Err("tabs are not allowed in YAML indentation".to_string());
            } else {
                break;
            }
        }
        let content = &stripped[indent..];
        if content == "---" || content == "..." {
            continue;
        }
        out.push((indent, content.to_string()));
    }
    Ok(out)
}

fn unquote_scalar(s: &str) -> String {
    let bytes = s.as_bytes();
    if bytes.len() >= 2 && bytes[0] == b'\'' && bytes[bytes.len() - 1] == b'\'' {
        return s[1..s.len() - 1].replace("''", "'");
    }
    if bytes.len() >= 2 && bytes[0] == b'"' && bytes[bytes.len() - 1] == b'"' {
        let inner = &s[1..s.len() - 1];
        let ib = inner.as_bytes();
        let mut res = String::with_capacity(inner.len());
        let mut i = 0;
        while i < ib.len() {
            if ib[i] == b'\\' && i + 1 < ib.len() {
                match ib[i + 1] {
                    b'n' => res.push('\n'),
                    b't' => res.push('\t'),
                    b'r' => res.push('\r'),
                    b'"' => res.push('"'),
                    b'\\' => res.push('\\'),
                    other => res.push(other as char),
                }
                i += 2;
                continue;
            }
            if let Some(ch) = inner[i..].chars().next() {
                res.push(ch);
                i += ch.len_utf8();
            } else {
                break;
            }
        }
        return res;
    }
    s.to_string()
}

fn split_top_level_commas(text: &str) -> Vec<String> {
    let mut parts = Vec::new();
    let bytes = text.as_bytes();
    let n = bytes.len();
    let mut in_sq = false;
    let mut in_dq = false;
    let mut depth: usize = 0;
    let mut start = 0;
    let mut i = 0;
    while i < n {
        let ch = bytes[i];
        if in_sq {
            if ch == b'\'' {
                if i + 1 < n && bytes[i + 1] == b'\'' {
                    i += 2;
                    continue;
                }
                in_sq = false;
            }
        } else if in_dq {
            if ch == b'\\' && i + 1 < n {
                i += 2;
                continue;
            }
            if ch == b'"' {
                in_dq = false;
            }
        } else {
            match ch {
                b'\'' => in_sq = true,
                b'"' => in_dq = true,
                b'[' | b'{' => depth += 1,
                b']' | b'}' if depth > 0 => depth -= 1,
                b',' if depth == 0 => {
                    parts.push(text[start..i].trim().to_string());
                    start = i + 1;
                }
                _ => {}
            }
        }
        i += 1;
    }
    let tail = text[start..].trim();
    if !tail.is_empty() {
        parts.push(tail.to_string());
    }
    parts
}

fn is_ascii_int(s: &str) -> bool {
    if s.is_empty() {
        return false;
    }
    let digits = s.strip_prefix('-').unwrap_or(s);
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    if digits.len() > 1 && digits.starts_with('0') {
        return false;
    }
    true
}

fn parse_inline_yaml_val(raw: &str) -> Result<YamlVal, String> {
    let s = raw.trim();
    if s.is_empty() {
        return Ok(YamlVal::Null);
    }
    if s.starts_with('[') && s.ends_with(']') {
        let inner = s[1..s.len() - 1].trim();
        if inner.is_empty() {
            return Ok(YamlVal::Seq(Vec::new()));
        }
        let mut out = Vec::new();
        for p in split_top_level_commas(inner) {
            out.push(parse_inline_yaml_val(&p)?);
        }
        return Ok(YamlVal::Seq(out));
    }
    if s.starts_with('{') && s.ends_with('}') {
        let inner = s[1..s.len() - 1].trim();
        if inner.is_empty() {
            return Ok(YamlVal::Map(Vec::new()));
        }
        let mut out = Vec::new();
        for item in split_top_level_commas(inner) {
            let cidx = find_mapping_colon(&item)
                .ok_or_else(|| format!("invalid flow mapping entry: {item}"))?;
            let k = unquote_scalar(item[..cidx].trim());
            let v = parse_inline_yaml_val(item[cidx + 1..].trim())?;
            upsert_map_entry(&mut out, k, v);
        }
        return Ok(YamlVal::Map(out));
    }
    if (s.len() >= 2 && s.starts_with('\'') && s.ends_with('\''))
        || (s.len() >= 2 && s.starts_with('"') && s.ends_with('"'))
    {
        return Ok(YamlVal::Str(unquote_scalar(s)));
    }
    if s == "null" || s == "~" {
        return Ok(YamlVal::Null);
    }
    if s == "true" || s == "True" || s == "TRUE" {
        return Ok(YamlVal::Bool(true));
    }
    if s == "false" || s == "False" || s == "FALSE" {
        return Ok(YamlVal::Bool(false));
    }
    if is_ascii_int(s) {
        if let Ok(n) = s.parse::<i64>() {
            return Ok(YamlVal::Int(n));
        }
    }
    Ok(YamlVal::Str(s.to_string()))
}

fn upsert_map_entry(entries: &mut Vec<(String, YamlVal)>, k: String, v: YamlVal) {
    if let Some(slot) = entries.iter_mut().find(|(ek, _)| *ek == k) {
        slot.1 = v;
    } else {
        entries.push((k, v));
    }
}

struct YamlParser {
    lines: Vec<(usize, String)>,
    pos: usize,
}

impl YamlParser {
    fn new(lines: Vec<(usize, String)>) -> Self {
        Self { lines, pos: 0 }
    }

    fn parse(&mut self) -> Result<YamlVal, String> {
        if self.lines.is_empty() {
            return Ok(YamlVal::Map(Vec::new()));
        }
        let first_indent = self.lines[0].0;
        self.parse_block(first_indent)
    }

    fn parse_block(&mut self, min_indent: usize) -> Result<YamlVal, String> {
        if self.pos >= self.lines.len() {
            return Ok(YamlVal::Null);
        }
        let (indent, ref content) = self.lines[self.pos];
        if indent < min_indent {
            return Ok(YamlVal::Null);
        }
        if content == "-" || content.starts_with("- ") {
            return self.parse_seq(indent);
        }
        if find_mapping_colon(content).is_some()
            && !content.starts_with('{')
            && !content.starts_with('[')
        {
            return self.parse_map(indent);
        }
        let val = parse_inline_yaml_val(content)?;
        self.pos += 1;
        Ok(val)
    }

    fn parse_seq(&mut self, seq_indent: usize) -> Result<YamlVal, String> {
        let mut items = Vec::new();
        while self.pos < self.lines.len() {
            let (indent, content) = self.lines[self.pos].clone();
            if indent != seq_indent || (content != "-" && !content.starts_with("- ")) {
                break;
            }
            let rest = content[1..].trim_start_matches(' ');
            self.pos += 1;
            if rest.is_empty() {
                if self.pos < self.lines.len() && self.lines[self.pos].0 > seq_indent {
                    let next_indent = self.lines[self.pos].0;
                    items.push(self.parse_block(next_indent)?);
                } else {
                    items.push(YamlVal::Null);
                }
                continue;
            }
            if let Some(cidx) = find_mapping_colon(rest) {
                if !rest.starts_with('{') && !rest.starts_with('[') {
                    let k = unquote_scalar(rest[..cidx].trim());
                    let v_raw = rest[cidx + 1..].trim();
                    let v = if !v_raw.is_empty() {
                        parse_inline_yaml_val(v_raw)?
                    } else if self.pos < self.lines.len() && self.lines[self.pos].0 > seq_indent {
                        let next_indent = self.lines[self.pos].0;
                        self.parse_block(next_indent)?
                    } else {
                        YamlVal::Null
                    };
                    let mut obj = Vec::new();
                    upsert_map_entry(&mut obj, k, v);
                    if self.pos < self.lines.len() && self.lines[self.pos].0 > seq_indent {
                        let sub_indent = self.lines[self.pos].0;
                        while self.pos < self.lines.len() {
                            let (s_indent, s_content) = self.lines[self.pos].clone();
                            if s_indent != sub_indent
                                || s_content == "-"
                                || s_content.starts_with("- ")
                            {
                                break;
                            }
                            let Some(scidx) = find_mapping_colon(&s_content) else {
                                break;
                            };
                            let sk = unquote_scalar(s_content[..scidx].trim());
                            let sv_raw = s_content[scidx + 1..].trim();
                            self.pos += 1;
                            let sv = if !sv_raw.is_empty() {
                                parse_inline_yaml_val(sv_raw)?
                            } else if self.pos < self.lines.len()
                                && self.lines[self.pos].0 > sub_indent
                            {
                                let next_indent = self.lines[self.pos].0;
                                self.parse_block(next_indent)?
                            } else {
                                YamlVal::Null
                            };
                            upsert_map_entry(&mut obj, sk, sv);
                        }
                    }
                    items.push(YamlVal::Map(obj));
                    continue;
                }
            }
            items.push(parse_inline_yaml_val(rest)?);
        }
        Ok(YamlVal::Seq(items))
    }

    fn parse_map(&mut self, map_indent: usize) -> Result<YamlVal, String> {
        let mut entries = Vec::new();
        while self.pos < self.lines.len() {
            let (indent, content) = self.lines[self.pos].clone();
            if indent != map_indent || content == "-" || content.starts_with("- ") {
                break;
            }
            let cidx = find_mapping_colon(&content)
                .ok_or_else(|| format!("expected mapping key: {content}"))?;
            let k = unquote_scalar(content[..cidx].trim());
            let v_raw = content[cidx + 1..].trim();
            self.pos += 1;
            let v = if !v_raw.is_empty() {
                parse_inline_yaml_val(v_raw)?
            } else if self.pos < self.lines.len() && self.lines[self.pos].0 > map_indent {
                let next_indent = self.lines[self.pos].0;
                self.parse_block(next_indent)?
            } else {
                YamlVal::Null
            };
            upsert_map_entry(&mut entries, k, v);
        }
        Ok(YamlVal::Map(entries))
    }
}

fn parse_yaml_subset(text: &str) -> Result<YamlVal, String> {
    let lines = preprocess_yaml_lines(text)?;
    YamlParser::new(lines).parse()
}

// ---------------------------------------------------------------------------
// Context resolution, ${{ ... }} interpolation, and if/then/else selectors
// ---------------------------------------------------------------------------

struct ContextError {
    message: String,
    undefined_vars: Vec<String>,
    cycle: Vec<String>,
}

fn platform_base_vars(platform: &str) -> (BTreeMap<String, String>, BTreeMap<String, YamlVal>) {
    let p = platform.trim().to_ascii_lowercase();
    let is_linux = p.starts_with("linux");
    let is_osx = p.starts_with("osx") || p.starts_with("macos");
    let is_win = p.starts_with("win");
    let is_unix = is_linux || is_osx;
    let is_x86_64 = p.ends_with("-64");
    let is_aarch64 = p.contains("aarch64") || p.contains("arm64");

    let mut str_vars = BTreeMap::new();
    str_vars.insert("target_platform".to_string(), p.clone());
    str_vars.insert("build_platform".to_string(), p.clone());
    str_vars.insert(
        "linux".to_string(),
        if is_linux { "true" } else { "false" }.to_string(),
    );
    str_vars.insert(
        "osx".to_string(),
        if is_osx { "true" } else { "false" }.to_string(),
    );
    str_vars.insert(
        "win".to_string(),
        if is_win { "true" } else { "false" }.to_string(),
    );
    str_vars.insert(
        "unix".to_string(),
        if is_unix { "true" } else { "false" }.to_string(),
    );
    str_vars.insert(
        "x86_64".to_string(),
        if is_x86_64 { "true" } else { "false" }.to_string(),
    );
    str_vars.insert(
        "aarch64".to_string(),
        if is_aarch64 { "true" } else { "false" }.to_string(),
    );
    str_vars.insert(
        "arm64".to_string(),
        if is_aarch64 { "true" } else { "false" }.to_string(),
    );
    str_vars.insert("python_min".to_string(), "3.10".to_string());

    let mut typed_vars = BTreeMap::new();
    typed_vars.insert("target_platform".to_string(), YamlVal::Str(p.clone()));
    typed_vars.insert("build_platform".to_string(), YamlVal::Str(p));
    typed_vars.insert("linux".to_string(), YamlVal::Bool(is_linux));
    typed_vars.insert("osx".to_string(), YamlVal::Bool(is_osx));
    typed_vars.insert("win".to_string(), YamlVal::Bool(is_win));
    typed_vars.insert("unix".to_string(), YamlVal::Bool(is_unix));
    typed_vars.insert("x86_64".to_string(), YamlVal::Bool(is_x86_64));
    typed_vars.insert("aarch64".to_string(), YamlVal::Bool(is_aarch64));
    typed_vars.insert("arm64".to_string(), YamlVal::Bool(is_aarch64));
    typed_vars.insert(
        "python_min".to_string(),
        YamlVal::Str("3.10".to_string()),
    );

    (str_vars, typed_vars)
}

fn eval_builtin_expr(expr: &str, platform: &str) -> Option<String> {
    let os_fam = if platform.starts_with("osx") {
        "osx"
    } else if platform.starts_with("win") {
        "win"
    } else {
        "linux"
    };
    for fn_name in ["compiler", "stdlib"] {
        let prefix = format!("{fn_name}(");
        if expr.starts_with(&prefix) && expr.ends_with(')') {
            let arg = expr[prefix.len()..expr.len() - 1].trim();
            if arg.len() >= 2
                && ((arg.starts_with('\'') && arg.ends_with('\''))
                    || (arg.starts_with('"') && arg.ends_with('"')))
            {
                let lang = arg[1..arg.len() - 1].trim().to_ascii_lowercase();
                if fn_name == "compiler" {
                    let comp = match (os_fam, lang.as_str()) {
                        ("linux", "c") => Some("gcc"),
                        ("linux", "cxx") => Some("gxx"),
                        ("linux", "fortran") => Some("gfortran"),
                        ("osx", "c") => Some("clang"),
                        ("osx", "cxx") => Some("clangxx"),
                        ("osx", "fortran") => Some("gfortran"),
                        ("win", "c") | ("win", "cxx") => Some("vs2022"),
                        ("win", "fortran") => Some("flang"),
                        (_, "rust") => Some("rust"),
                        (_, "go") => Some("go-nocgo"),
                        ("linux", "cuda") | ("win", "cuda") => Some("cuda-nvcc"),
                        _ => None,
                    };
                    if let Some(c) = comp {
                        return Some(format!("{c}_{platform}"));
                    }
                } else if lang == "c" || lang == "cxx" {
                    let std = match os_fam {
                        "osx" => "macosx_deployment_target",
                        "win" => "vs",
                        _ => "sysroot",
                    };
                    return Some(format!("{std}_{platform}"));
                }
            }
        }
    }
    None
}

fn is_ident(s: &str) -> bool {
    let mut chars = s.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !(first.is_alphabetic() || first == '_') {
        return false;
    }
    chars.all(|c| c.is_alphanumeric() || c == '_')
}

fn interp_context_str(
    text: &str,
    platform: &str,
    raw_ctx: &[(String, YamlVal)],
    overrides: &BTreeMap<String, String>,
    base_str: &BTreeMap<String, String>,
    resolved: &mut BTreeMap<String, String>,
    visiting: &mut Vec<String>,
) -> Result<String, ContextError> {
    let mut out = String::new();
    let mut i = 0;
    while i < text.len() {
        let Some(rel_idx) = text[i..].find("${{") else {
            out.push_str(&text[i..]);
            break;
        };
        let idx = i + rel_idx;
        out.push_str(&text[i..idx]);
        let Some(rel_end) = text[idx + 3..].find("}}") else {
            return Err(ContextError {
                message: "unclosed ${{ expression".to_string(),
                undefined_vars: vec![text[idx..].to_string()],
                cycle: Vec::new(),
            });
        };
        let end = idx + 3 + rel_end;
        let expr = text[idx + 3..end].trim();
        if let Some(builtin) = eval_builtin_expr(expr, platform) {
            out.push_str(&builtin);
        } else if is_ident(expr) {
            let val = lookup_context_var(
                expr, platform, raw_ctx, overrides, base_str, resolved, visiting,
            )?;
            out.push_str(&val);
        } else {
            return Err(ContextError {
                message: format!("unsupported expression: {expr}"),
                undefined_vars: vec![expr.to_string()],
                cycle: Vec::new(),
            });
        }
        i = end + 2;
    }
    Ok(out)
}

fn lookup_context_var(
    name: &str,
    platform: &str,
    raw_ctx: &[(String, YamlVal)],
    overrides: &BTreeMap<String, String>,
    base_str: &BTreeMap<String, String>,
    resolved: &mut BTreeMap<String, String>,
    visiting: &mut Vec<String>,
) -> Result<String, ContextError> {
    if let Some(v) = overrides.get(name) {
        return Ok(v.clone());
    }
    if let Some(v) = resolved.get(name) {
        return Ok(v.clone());
    }
    if let Some((_, raw_val)) = raw_ctx.iter().find(|(k, _)| k == name) {
        if let Some(start) = visiting.iter().position(|v| v == name) {
            let mut cycle: Vec<String> = visiting[start..].to_vec();
            cycle.push(name.to_string());
            return Err(ContextError {
                message: format!("cyclic context: {}", cycle.join(" -> ")),
                undefined_vars: Vec::new(),
                cycle,
            });
        }
        visiting.push(name.to_string());
        let val_str = interp_context_str(
            &raw_val.to_scalar_str(),
            platform,
            raw_ctx,
            overrides,
            base_str,
            resolved,
            visiting,
        )?;
        visiting.pop();
        resolved.insert(name.to_string(), val_str.clone());
        return Ok(val_str);
    }
    if let Some(v) = base_str.get(name) {
        return Ok(v.clone());
    }
    Err(ContextError {
        message: format!("undefined context variable: {name}"),
        undefined_vars: vec![name.to_string()],
        cycle: Vec::new(),
    })
}

type ResolvedCtxPair = (BTreeMap<String, String>, BTreeMap<String, YamlVal>);

fn resolve_context_for_platform(
    raw_ctx: &[(String, YamlVal)],
    overrides: &BTreeMap<String, String>,
    platform: &str,
) -> Result<ResolvedCtxPair, ContextError> {
    let (base_str, base_typed) = platform_base_vars(platform);
    let mut resolved = BTreeMap::new();
    let mut visiting = Vec::new();

    for (k, _) in raw_ctx {
        lookup_context_var(
            k,
            platform,
            raw_ctx,
            overrides,
            &base_str,
            &mut resolved,
            &mut visiting,
        )?;
    }

    let mut merged_str = base_str;
    for (k, v) in &resolved {
        merged_str.insert(k.clone(), v.clone());
    }
    for (k, v) in overrides {
        merged_str.insert(k.clone(), v.clone());
    }

    let mut merged_typed = base_typed.clone();
    for (k, v) in &merged_str {
        if !base_typed.contains_key(k) || resolved.contains_key(k) || overrides.contains_key(k) {
            let tv = if v == "true" {
                YamlVal::Bool(true)
            } else if v == "false" {
                YamlVal::Bool(false)
            } else {
                YamlVal::Str(v.clone())
            };
            merged_typed.insert(k.clone(), tv);
        }
    }
    Ok((merged_str, merged_typed))
}

fn interpolate_string(
    text: &str,
    ctx_str: &BTreeMap<String, String>,
    platform: &str,
) -> Result<String, ContextError> {
    if !text.contains("${{") {
        return Ok(text.to_string());
    }
    let mut out = String::new();
    let mut i = 0;
    while i < text.len() {
        let Some(rel_idx) = text[i..].find("${{") else {
            out.push_str(&text[i..]);
            break;
        };
        let idx = i + rel_idx;
        out.push_str(&text[i..idx]);
        let Some(rel_end) = text[idx + 3..].find("}}") else {
            return Err(ContextError {
                message: "unclosed ${{ expression".to_string(),
                undefined_vars: vec![text[idx..].to_string()],
                cycle: Vec::new(),
            });
        };
        let end = idx + 3 + rel_end;
        let expr = text[idx + 3..end].trim();
        if let Some(builtin) = eval_builtin_expr(expr, platform) {
            out.push_str(&builtin);
        } else if is_ident(expr) {
            if let Some(v) = ctx_str.get(expr) {
                out.push_str(v);
            } else {
                return Err(ContextError {
                    message: format!("undefined context variable: {expr}"),
                    undefined_vars: vec![expr.to_string()],
                    cycle: Vec::new(),
                });
            }
        } else {
            return Err(ContextError {
                message: format!("undefined context variable: {expr}"),
                undefined_vars: vec![expr.to_string()],
                cycle: Vec::new(),
            });
        }
        i = end + 2;
    }
    Ok(out)
}

#[derive(Clone, Debug, PartialEq)]
enum SelTok {
    LParen,
    RParen,
    Eq,
    Ne,
    And,
    Or,
    Not,
    Bool(bool),
    Str(String),
    Ident(String),
}

fn tokenize_selector(expr: &str) -> Vec<SelTok> {
    let mut tokens = Vec::new();
    let bytes = expr.as_bytes();
    let n = bytes.len();
    let mut i = 0;
    while i < n {
        let ch = bytes[i];
        if ch.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if ch == b'(' {
            tokens.push(SelTok::LParen);
            i += 1;
            continue;
        }
        if ch == b')' {
            tokens.push(SelTok::RParen);
            i += 1;
            continue;
        }
        if i + 1 < n && &bytes[i..i + 2] == b"==" {
            tokens.push(SelTok::Eq);
            i += 2;
            continue;
        }
        if i + 1 < n && &bytes[i..i + 2] == b"!=" {
            tokens.push(SelTok::Ne);
            i += 2;
            continue;
        }
        if ch == b'\'' || ch == b'"' {
            let quote = ch;
            i += 1;
            let mut buf = String::new();
            while i < n && bytes[i] != quote {
                if bytes[i] == b'\\' && i + 1 < n && quote == b'"' {
                    buf.push(bytes[i + 1] as char);
                    i += 2;
                } else if let Some(c) = expr[i..].chars().next() {
                    buf.push(c);
                    i += c.len_utf8();
                } else {
                    break;
                }
            }
            if i < n {
                i += 1;
            }
            tokens.push(SelTok::Str(buf));
            continue;
        }
        if ch.is_ascii_alphanumeric() || ch == b'_' || ch == b'-' || ch == b'.' {
            let start = i;
            while i < n
                && (bytes[i].is_ascii_alphanumeric()
                    || bytes[i] == b'_'
                    || bytes[i] == b'-'
                    || bytes[i] == b'.')
            {
                i += 1;
            }
            let word = &expr[start..i];
            match word {
                "and" => tokens.push(SelTok::And),
                "or" => tokens.push(SelTok::Or),
                "not" => tokens.push(SelTok::Not),
                "true" | "True" => tokens.push(SelTok::Bool(true)),
                "false" | "False" => tokens.push(SelTok::Bool(false)),
                _ => tokens.push(SelTok::Ident(word.to_string())),
            }
            continue;
        }
        i += 1;
    }
    tokens
}

fn sel_val_truthy(v: &YamlVal) -> bool {
    match v {
        YamlVal::Bool(b) => *b,
        YamlVal::Int(n) => *n != 0,
        YamlVal::Str(s) => !s.is_empty(),
        YamlVal::Seq(s) => !s.is_empty(),
        YamlVal::Map(m) => !m.is_empty(),
        YamlVal::Null => false,
    }
}

struct SelectorParser<'a> {
    tokens: Vec<SelTok>,
    pos: usize,
    ctx: &'a BTreeMap<String, YamlVal>,
}

impl<'a> SelectorParser<'a> {
    fn parse(&mut self) -> bool {
        if self.tokens.is_empty() {
            return false;
        }
        let v = self.parse_or();
        sel_val_truthy(&v)
    }

    fn peek(&self) -> Option<&SelTok> {
        self.tokens.get(self.pos)
    }

    fn parse_or(&mut self) -> YamlVal {
        let mut left = self.parse_and();
        while self.peek() == Some(&SelTok::Or) {
            self.pos += 1;
            let right = self.parse_and();
            left = YamlVal::Bool(sel_val_truthy(&left) || sel_val_truthy(&right));
        }
        left
    }

    fn parse_and(&mut self) -> YamlVal {
        let mut left = self.parse_not();
        while self.peek() == Some(&SelTok::And) {
            self.pos += 1;
            let right = self.parse_not();
            left = YamlVal::Bool(sel_val_truthy(&left) && sel_val_truthy(&right));
        }
        left
    }

    fn parse_not(&mut self) -> YamlVal {
        if self.peek() == Some(&SelTok::Not) {
            self.pos += 1;
            let inner = self.parse_not();
            return YamlVal::Bool(!sel_val_truthy(&inner));
        }
        self.parse_cmp()
    }

    fn parse_cmp(&mut self) -> YamlVal {
        let left = self.parse_primary();
        if matches!(self.peek(), Some(SelTok::Eq | SelTok::Ne)) {
            let is_eq = self.peek() == Some(&SelTok::Eq);
            self.pos += 1;
            let right = self.parse_primary();
            let eq = left.to_scalar_str() == right.to_scalar_str();
            return YamlVal::Bool(if is_eq { eq } else { !eq });
        }
        left
    }

    fn parse_primary(&mut self) -> YamlVal {
        let Some(tok) = self.peek().cloned() else {
            return YamlVal::Bool(false);
        };
        if tok == SelTok::LParen {
            self.pos += 1;
            let inner = self.parse_or();
            if self.peek() == Some(&SelTok::RParen) {
                self.pos += 1;
            }
            return inner;
        }
        self.pos += 1;
        match tok {
            SelTok::Str(s) => YamlVal::Str(s),
            SelTok::Bool(b) => YamlVal::Bool(b),
            SelTok::Ident(name) => self.ctx.get(&name).cloned().unwrap_or(YamlVal::Bool(false)),
            _ => YamlVal::Bool(false),
        }
    }
}

fn eval_selector_expr(
    expr: &str,
    ctx_str: &BTreeMap<String, String>,
    ctx_typed: &BTreeMap<String, YamlVal>,
    platform: &str,
) -> Result<bool, ContextError> {
    let interp = interpolate_string(expr, ctx_str, platform)?;
    let tokens = tokenize_selector(&interp);
    let mut parser = SelectorParser {
        tokens,
        pos: 0,
        ctx: ctx_typed,
    };
    Ok(parser.parse())
}

fn eval_node(
    node: &YamlVal,
    ctx_str: &BTreeMap<String, String>,
    ctx_typed: &BTreeMap<String, YamlVal>,
    platform: &str,
) -> Result<YamlVal, ContextError> {
    match node {
        YamlVal::Str(s) => Ok(YamlVal::Str(interpolate_string(s, ctx_str, platform)?)),
        YamlVal::Seq(items) => {
            let mut out = Vec::new();
            for item in items {
                if item.get("if").is_some() {
                    let cond_raw = item.get("if").unwrap_or(&YamlVal::Null);
                    let cond_ok = match cond_raw {
                        YamlVal::Bool(b) => *b,
                        _ => eval_selector_expr(
                            &cond_raw.to_scalar_str(),
                            ctx_str,
                            ctx_typed,
                            platform,
                        )?,
                    };
                    let branch = if cond_ok {
                        item.get("then")
                    } else {
                        item.get("else")
                    };
                    let Some(b_val) = branch else {
                        continue;
                    };
                    if matches!(b_val, YamlVal::Null) {
                        continue;
                    }
                    let evaluated = eval_node(b_val, ctx_str, ctx_typed, platform)?;
                    match evaluated {
                        YamlVal::Seq(sub) => out.extend(sub),
                        YamlVal::Null => {}
                        other => out.push(other),
                    }
                } else {
                    out.push(eval_node(item, ctx_str, ctx_typed, platform)?);
                }
            }
            Ok(YamlVal::Seq(out))
        }
        YamlVal::Map(entries) => {
            if let Some(cond_raw) = node.get("if") {
                let cond_ok = match cond_raw {
                    YamlVal::Bool(b) => *b,
                    _ => eval_selector_expr(
                        &cond_raw.to_scalar_str(),
                        ctx_str,
                        ctx_typed,
                        platform,
                    )?,
                };
                let branch = if cond_ok {
                    node.get("then")
                } else {
                    node.get("else")
                };
                return match branch {
                    Some(b_val) => eval_node(b_val, ctx_str, ctx_typed, platform),
                    None => Ok(YamlVal::Null),
                };
            }
            let mut out = Vec::with_capacity(entries.len());
            for (k, v) in entries {
                out.push((k.clone(), eval_node(v, ctx_str, ctx_typed, platform)?));
            }
            Ok(YamlVal::Map(out))
        }
        other => Ok(other.clone()),
    }
}

fn eval_skip(
    raw_skip: &YamlVal,
    ctx_str: &BTreeMap<String, String>,
    ctx_typed: &BTreeMap<String, YamlVal>,
    platform: &str,
) -> Result<bool, ContextError> {
    let evaluated = eval_node(raw_skip, ctx_str, ctx_typed, platform)?;
    eval_skip_evaluated(&evaluated, ctx_str, ctx_typed, platform)
}

fn eval_skip_evaluated(
    evaluated: &YamlVal,
    ctx_str: &BTreeMap<String, String>,
    ctx_typed: &BTreeMap<String, YamlVal>,
    platform: &str,
) -> Result<bool, ContextError> {
    match evaluated {
        YamlVal::Bool(b) => Ok(*b),
        YamlVal::Null => Ok(false),
        YamlVal::Str(s) => {
            let trimmed = s.trim();
            if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("false") {
                return Ok(false);
            }
            if trimmed.eq_ignore_ascii_case("true") {
                return Ok(true);
            }
            eval_selector_expr(trimmed, ctx_str, ctx_typed, platform)
        }
        YamlVal::Seq(items) => {
            for item in items {
                if eval_skip_evaluated(item, ctx_str, ctx_typed, platform)? {
                    return Ok(true);
                }
            }
            Ok(false)
        }
        other => Ok(sel_val_truthy(other)),
    }
}

// ---------------------------------------------------------------------------
// MatchSpec & Galois 4-stratum interval helpers (1:1 with Python)
// ---------------------------------------------------------------------------

fn next_prefix_upper(ver_prefix: &str) -> String {
    let clean = ver_prefix.trim_end_matches(['*', '.']);
    if clean.is_empty() {
        return String::new();
    }
    let mut epoch_prefix = String::new();
    let mut rest = clean;
    for sep in [':', '!'] {
        if let Some(idx) = rest.find(sep) {
            let left = &rest[..idx];
            if !left.is_empty() && left.bytes().all(|b| b.is_ascii_digit()) {
                epoch_prefix = format!("{left}{sep}");
                rest = &rest[idx + 1..];
                break;
            }
        }
    }
    let mut segs = Vec::new();
    for part in rest.split('.') {
        let digits: String = part.chars().take_while(|c| c.is_ascii_digit()).collect();
        if digits.is_empty() {
            break;
        }
        if let Ok(n) = digits.parse::<i64>() {
            segs.push(n);
        }
    }
    if let Some(last) = segs.last_mut() {
        *last += 1;
    } else {
        return String::new();
    }
    let joined: Vec<String> = segs.iter().map(|x| x.to_string()).collect();
    format!("{epoch_prefix}{}", joined.join("."))
}

fn parse_single_clause(token: &str) -> Vec<(String, String)> {
    let tok = token.trim();
    if tok.is_empty() || tok == "*" {
        return vec![(">=".to_string(), "0".to_string())];
    }
    if let Some(rest) = tok.strip_prefix("~=") {
        let ver = rest.trim();
        let parts: Vec<&str> = ver.split('.').filter(|p| !p.is_empty()).collect();
        let prefix = if parts.len() > 1 {
            parts[..parts.len() - 1].join(".")
        } else {
            ver.to_string()
        };
        let hi = next_prefix_upper(&prefix);
        let mut out = vec![(">=".to_string(), ver.to_string())];
        if !hi.is_empty() {
            out.push(("<".to_string(), hi));
        }
        return out;
    }
    for op in OP_TOKENS {
        if let Some(rest) = tok.strip_prefix(op) {
            let ver = rest.trim();
            if op == "==" && ver.ends_with('*') {
                let base_raw = ver.trim_end_matches(['*', '.']);
                let base = if base_raw.is_empty() { "0" } else { base_raw };
                let hi = next_prefix_upper(ver);
                let mut out = vec![(">=".to_string(), base.to_string())];
                if !hi.is_empty() {
                    out.push(("<".to_string(), hi));
                }
                return out;
            }
            return vec![(op.to_string(), ver.to_string())];
        }
    }
    if tok.ends_with('*') {
        let base_raw = tok.trim_end_matches(['*', '.']);
        let base = if base_raw.is_empty() { "0" } else { base_raw };
        let hi = next_prefix_upper(tok);
        let mut out = vec![(">=".to_string(), base.to_string())];
        if !hi.is_empty() {
            out.push(("<".to_string(), hi));
        }
        return out;
    }
    vec![("==".to_string(), tok.to_string())]
}

fn parse_matchspec_bounds(spec: &str) -> (String, Vec<(String, String)>) {
    let cleaned = spec.trim();
    if cleaned.is_empty() {
        return (String::new(), Vec::new());
    }
    let mut split_it = cleaned.splitn(2, char::is_whitespace);
    let pkg = split_it.next().unwrap_or("").trim().to_ascii_lowercase();
    let Some(tail) = split_it.next() else {
        return (pkg, vec![(">=".to_string(), "0".to_string())]);
    };
    let mut compact = tail.trim().to_string();
    for op in OP_TOKENS {
        compact = compact.replace(&format!("{op} "), op);
    }
    compact = compact.replace(", ", ",").replace(" ,", ",");
    let ver_expr = compact.split_whitespace().next().unwrap_or("");
    if ver_expr.is_empty() {
        return (pkg, vec![(">=".to_string(), "0".to_string())]);
    }
    let primary = ver_expr.split('|').next().unwrap_or("");
    let mut bounds = Vec::new();
    for piece in primary.split(',') {
        bounds.extend(parse_single_clause(piece));
    }
    if bounds.is_empty() {
        bounds.push((">=".to_string(), "0".to_string()));
    }
    (pkg, bounds)
}

fn tighten_lower(
    cur: Option<(ParsedVer, bool)>,
    cand: (ParsedVer, bool),
) -> (ParsedVer, bool) {
    match cur {
        None => cand,
        Some((cv, cinc)) => {
            if cand.0 > cv {
                cand
            } else if cand.0 == cv {
                (cv, cinc && cand.1)
            } else {
                (cv, cinc)
            }
        }
    }
}

fn tighten_upper(
    cur: Option<(ParsedVer, bool)>,
    cand: (ParsedVer, bool),
) -> (ParsedVer, bool) {
    match cur {
        None => cand,
        Some((cv, cinc)) => {
            if cand.0 < cv {
                cand
            } else if cand.0 == cv {
                (cv, cinc && cand.1)
            } else {
                (cv, cinc)
            }
        }
    }
}

fn format_parsed_ver(pv: &ParsedVer) -> String {
    let segs: Vec<String> = pv.segments.iter().map(|x| x.to_string()).collect();
    let joined = segs.join(".");
    let base = if pv.epoch > 0 {
        format!("{}:{joined}", pv.epoch)
    } else {
        joined
    };
    if pv.pre_rank != 0 && !pv.pre_label.is_empty() {
        if pv.pre_num > 0 {
            format!("{base}{}{}", pv.pre_label, pv.pre_num)
        } else {
            format!("{base}{}", pv.pre_label)
        }
    } else {
        base
    }
}

type NormInterval = (String, bool, String, bool, Vec<String>);

fn compute_pkg_interval(bounds: &[(String, String)]) -> (bool, NormInterval) {
    let mut lower: Option<(ParsedVer, bool)> = None;
    let mut upper: Option<(ParsedVer, bool)> = None;
    let mut excluded: Vec<ParsedVer> = Vec::new();

    for (op, ver) in bounds {
        let pv = parse_version(ver);
        match op.as_str() {
            ">=" => lower = Some(tighten_lower(lower, (pv, true))),
            ">" => lower = Some(tighten_lower(lower, (pv, false))),
            "<=" => upper = Some(tighten_upper(upper, (pv, true))),
            "<" => upper = Some(tighten_upper(upper, (pv, false))),
            "==" => {
                lower = Some(tighten_lower(lower, (pv.clone(), true)));
                upper = Some(tighten_upper(upper, (pv, true)));
            }
            "!=" => {
                if !excluded.contains(&pv) {
                    excluded.push(pv);
                }
            }
            _ => return (false, (String::new(), false, String::new(), false, Vec::new())),
        }
    }

    if let (Some((lv, linc)), Some((uv, uinc))) = (&lower, &upper) {
        if lv > uv || (lv == uv && (!linc || !uinc || excluded.contains(lv))) {
            return (false, (String::new(), false, String::new(), false, Vec::new()));
        }
    }

    let (lo_str, lo_inc) = match &lower {
        Some((pv, inc)) => (format_parsed_ver(pv), *inc),
        None => ("0".to_string(), true),
    };
    let (hi_str, hi_inc) = match &upper {
        Some((pv, inc)) => (format_parsed_ver(pv), *inc),
        None => (String::new(), false),
    };
    let mut excl_strs: Vec<String> = excluded.iter().map(format_parsed_ver).collect();
    excl_strs.sort();
    (true, (lo_str, lo_inc, hi_str, hi_inc, excl_strs))
}

fn format_interval_repr(iv: &NormInterval) -> String {
    let (lo_str, lo_inc, hi_str, hi_inc, excl_strs) = iv;
    let lo_br = if *lo_inc { "[" } else { "(" };
    let hi_br = if *hi_inc { "]" } else { ")" };
    let hi_part = if hi_str.is_empty() { "inf" } else { hi_str.as_str() };
    let base = format!("{lo_br}{lo_str}, {hi_part}{hi_br}");
    if !excl_strs.is_empty() {
        format!("{base} != {}", excl_strs.join(","))
    } else {
        base
    }
}

// ---------------------------------------------------------------------------
// CFEP-25 & 4-stratum unit evaluation
// ---------------------------------------------------------------------------

fn check_cfep25_unit(
    reqs: &BTreeMap<String, Vec<String>>,
    python_min: &str,
    platform: &str,
    output_name: &str,
) -> Option<BTreeMap<String, JsonVal>> {
    let pv_min = parse_version(python_min);
    let host_py: Vec<String> = reqs
        .get("HOST")
        .map(|v| {
            v.iter()
                .filter(|s| parse_matchspec_bounds(s).0 == "python")
                .cloned()
                .collect()
        })
        .unwrap_or_default();
    let run_py: Vec<String> = reqs
        .get("RUN")
        .map(|v| {
            v.iter()
                .filter(|s| parse_matchspec_bounds(s).0 == "python")
                .cloned()
                .collect()
        })
        .unwrap_or_default();

    let mut host_ok = false;
    for spec in &host_py {
        let (_, bounds) = parse_matchspec_bounds(spec);
        let mut has_min = false;
        for (op, ver) in &bounds {
            if (op == "==" || op == ">=") && parse_version(ver) >= pv_min {
                has_min = true;
            }
        }
        if has_min {
            host_ok = true;
            break;
        }
    }

    if !host_ok {
        let mut w = BTreeMap::new();
        w.insert(
            "host_python_specs".to_string(),
            JsonVal::Arr(host_py.into_iter().map(JsonVal::Str).collect()),
        );
        w.insert(
            "missing".to_string(),
            JsonVal::Str("host_python_pin".to_string()),
        );
        w.insert("output".to_string(), JsonVal::Str(output_name.to_string()));
        w.insert("platform".to_string(), JsonVal::Str(platform.to_string()));
        w.insert(
            "python_min".to_string(),
            JsonVal::Str(python_min.to_string()),
        );
        w.insert(
            "run_python_specs".to_string(),
            JsonVal::Arr(run_py.into_iter().map(JsonVal::Str).collect()),
        );
        return Some(w);
    }

    let mut run_ok = false;
    for spec in &run_py {
        let (_, bounds) = parse_matchspec_bounds(spec);
        for (op, ver) in &bounds {
            if (op == ">=" || op == "==") && parse_version(ver) >= pv_min {
                run_ok = true;
                break;
            }
        }
        if run_ok {
            break;
        }
    }

    if !run_ok {
        let mut w = BTreeMap::new();
        w.insert(
            "host_python_specs".to_string(),
            JsonVal::Arr(host_py.into_iter().map(JsonVal::Str).collect()),
        );
        w.insert(
            "missing".to_string(),
            JsonVal::Str("run_python_lower_bound".to_string()),
        );
        w.insert("output".to_string(), JsonVal::Str(output_name.to_string()));
        w.insert("platform".to_string(), JsonVal::Str(platform.to_string()));
        w.insert(
            "python_min".to_string(),
            JsonVal::Str(python_min.to_string()),
        );
        w.insert(
            "run_python_specs".to_string(),
            JsonVal::Arr(run_py.into_iter().map(JsonVal::Str).collect()),
        );
        return Some(w);
    }
    None
}

fn collect_unit_strata(req_val: Option<&YamlVal>) -> BTreeMap<String, Vec<String>> {
    let mut out = BTreeMap::new();
    for (stratum_upper, key) in STRATA_KEYS {
        let mut items = Vec::new();
        if let Some(rm) = req_val {
            let raw_list = rm.get(key).or_else(|| {
                if key == "run_constraints" {
                    rm.get("run_constrained")
                } else {
                    None
                }
            });
            if let Some(seq) = raw_list.and_then(|v| v.as_seq()) {
                for item in seq {
                    if !matches!(item, YamlVal::Null) {
                        let s = item.to_scalar_str().trim().to_string();
                        if !s.is_empty() {
                            items.push(s);
                        }
                    }
                }
            }
        }
        out.insert(stratum_upper.to_string(), items);
    }
    out
}

type GroupedStrataBounds = BTreeMap<(String, String), (Vec<(String, String)>, Vec<String>)>;

fn group_bounds_by_stratum(strata_specs: &BTreeMap<String, Vec<String>>) -> GroupedStrataBounds {
    let mut grouped: GroupedStrataBounds = BTreeMap::new();
    for (stratum_upper, _) in STRATA_KEYS {
        if let Some(specs) = strata_specs.get(stratum_upper) {
            for spec in specs {
                let (pkg, bounds) = parse_matchspec_bounds(spec);
                if pkg.is_empty() {
                    continue;
                }
                let key = (stratum_upper.to_string(), pkg);
                let entry = grouped.entry(key).or_insert_with(|| (Vec::new(), Vec::new()));
                entry.0.extend(bounds);
                entry.1.push(spec.clone());
            }
        }
    }
    grouped
}

fn finalize_result(mut map: BTreeMap<String, JsonVal>) -> JsonVal {
    map.remove("receipt_sha256");
    map.insert("ok".to_string(), JsonVal::Bool(true));
    let digest = sha256_hex(to_canonical_json(&JsonVal::Obj(map.clone())).as_bytes());
    map.insert("receipt_sha256".to_string(), JsonVal::Str(digest));
    JsonVal::Obj(map)
}

fn make_v1_response(
    verdict: &str,
    reason_code: &str,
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
    out.insert("verdict".to_string(), JsonVal::Str(verdict.to_string()));
    out.insert(
        "reason_code".to_string(),
        JsonVal::Str(reason_code.to_string()),
    );
    out.insert("witness".to_string(), JsonVal::Obj(witness));
    finalize_result(out)
}

fn json_scalar_to_str(v: &JsonVal) -> String {
    match v {
        JsonVal::Null => String::new(),
        JsonVal::Bool(b) => {
            if *b {
                "true".to_string()
            } else {
                "false".to_string()
            }
        }
        JsonVal::Int(n) => n.to_string(),
        JsonVal::Str(s) => s.clone(),
        _ => String::new(),
    }
}

pub fn handle_prove_recipe_v1(obj: &BTreeMap<String, JsonVal>) -> JsonVal {
    let mut filtered = BTreeMap::new();
    for (k, v) in obj {
        if ALLOWLISTED_V1_IR_KEYS.contains(&k.as_str()) {
            filtered.insert(k.clone(), v.clone());
        }
    }
    filtered
        .entry("cmd".to_string())
        .or_insert_with(|| JsonVal::Str("prove_recipe_v1".to_string()));
    let ir_val = JsonVal::Obj(filtered.clone());
    let input_sha256 = sha256_hex(to_canonical_json(&ir_val).as_bytes());

    let recipe_yaml = as_str(&filtered, "recipe_yaml");
    let mut platforms = as_str_vec(&filtered, "platforms");
    if platforms.is_empty() {
        platforms = DEFAULT_PLATFORMS.iter().map(|s| s.to_string()).collect();
    }

    let mut overrides = BTreeMap::new();
    if let Some(JsonVal::Obj(ov_map)) = filtered.get("context_overrides") {
        for (k, v) in ov_map {
            overrides.insert(k.clone(), json_scalar_to_str(v));
        }
    }
    let enforce_cfep25 = as_bool(&filtered, "enforce_cfep25", true);
    let legacy_rendered = match filtered.get("legacy_rendered") {
        Some(JsonVal::Obj(m)) => Some(m),
        _ => None,
    };

    // (1) Parse & Schema Check
    let parsed = match parse_yaml_subset(recipe_yaml) {
        Ok(v) => v,
        Err(e) => {
            let mut w = BTreeMap::new();
            w.insert("error".to_string(), JsonVal::Str(e));
            return make_v1_response(
                "BLACK",
                "BLACK_RECIPE_V1_SCHEMA_INVALID",
                w,
                &input_sha256,
            );
        }
    };

    if parsed.as_map().is_none() {
        let mut w = BTreeMap::new();
        w.insert(
            "error".to_string(),
            JsonVal::Str("root must be a YAML mapping".to_string()),
        );
        return make_v1_response("BLACK", "BLACK_RECIPE_V1_SCHEMA_INVALID", w, &input_sha256);
    }

    if parsed.get("schema_version") != Some(&YamlVal::Int(1)) {
        let mut w = BTreeMap::new();
        w.insert(
            "error".to_string(),
            JsonVal::Str("schema_version must be 1".to_string()),
        );
        return make_v1_response("BLACK", "BLACK_RECIPE_V1_SCHEMA_INVALID", w, &input_sha256);
    }

    let Some(pkg_sec) = parsed.get("package").filter(|v| v.as_map().is_some()) else {
        let mut w = BTreeMap::new();
        w.insert(
            "error".to_string(),
            JsonVal::Str("missing package mapping".to_string()),
        );
        return make_v1_response("BLACK", "BLACK_RECIPE_V1_SCHEMA_INVALID", w, &input_sha256);
    };

    let raw_name = pkg_sec
        .get("name")
        .map(|v| v.to_scalar_str().trim().to_string())
        .unwrap_or_default();
    let raw_version = pkg_sec
        .get("version")
        .map(|v| v.to_scalar_str().trim().to_string())
        .unwrap_or_default();
    if raw_name.is_empty() || raw_version.is_empty() {
        let mut w = BTreeMap::new();
        w.insert(
            "error".to_string(),
            JsonVal::Str("package.name and package.version are required".to_string()),
        );
        return make_v1_response("BLACK", "BLACK_RECIPE_V1_SCHEMA_INVALID", w, &input_sha256);
    }

    let ctx_map: &[(&str, &YamlVal)] = &[];
    let _ = ctx_map;
    let raw_ctx: Vec<(String, YamlVal)> = match parsed.get("context") {
        None | Some(YamlVal::Null) => Vec::new(),
        Some(YamlVal::Map(m)) => m.clone(),
        Some(_) => {
            let mut w = BTreeMap::new();
            w.insert(
                "error".to_string(),
                JsonVal::Str("context must be a mapping".to_string()),
            );
            return make_v1_response(
                "BLACK",
                "BLACK_RECIPE_V1_SCHEMA_INVALID",
                w,
                &input_sha256,
            );
        }
    };

    // (2) Context resolution & ${{ ... }} interpolation across all platforms
    let mut evaluated_per_plat: BTreeMap<String, YamlVal> = BTreeMap::new();
    let mut ctx_per_plat: BTreeMap<String, BTreeMap<String, String>> = BTreeMap::new();
    for plat in &platforms {
        let (ctx_str, ctx_typed) = match resolve_context_for_platform(&raw_ctx, &overrides, plat) {
            Ok(pair) => pair,
            Err(e) => {
                let mut w = BTreeMap::new();
                w.insert(
                    "cycle".to_string(),
                    JsonVal::Arr(e.cycle.into_iter().map(JsonVal::Str).collect()),
                );
                w.insert("error".to_string(), JsonVal::Str(e.message));
                w.insert("platform".to_string(), JsonVal::Str(plat.clone()));
                w.insert(
                    "undefined_vars".to_string(),
                    JsonVal::Arr(e.undefined_vars.into_iter().map(JsonVal::Str).collect()),
                );
                return make_v1_response(
                    "BLACK",
                    "BLACK_RECIPE_V1_UNDEFINED_CONTEXT",
                    w,
                    &input_sha256,
                );
            }
        };
        let eval_doc = match eval_node(&parsed, &ctx_str, &ctx_typed, plat) {
            Ok(d) => d,
            Err(e) => {
                let mut w = BTreeMap::new();
                w.insert(
                    "cycle".to_string(),
                    JsonVal::Arr(e.cycle.into_iter().map(JsonVal::Str).collect()),
                );
                w.insert("error".to_string(), JsonVal::Str(e.message));
                w.insert("platform".to_string(), JsonVal::Str(plat.clone()));
                w.insert(
                    "undefined_vars".to_string(),
                    JsonVal::Arr(e.undefined_vars.into_iter().map(JsonVal::Str).collect()),
                );
                return make_v1_response(
                    "BLACK",
                    "BLACK_RECIPE_V1_UNDEFINED_CONTEXT",
                    w,
                    &input_sha256,
                );
            }
        };
        ctx_per_plat.insert(plat.clone(), ctx_str);
        evaluated_per_plat.insert(plat.clone(), eval_doc);
    }

    let first_eval = &evaluated_per_plat[&platforms[0]];
    let pkg_name = first_eval
        .get("package")
        .and_then(|p| p.get("name"))
        .map(|v| v.to_scalar_str().trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or(raw_name);
    let pkg_version = first_eval
        .get("package")
        .and_then(|p| p.get("version"))
        .map(|v| v.to_scalar_str().trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or(raw_version);

    // (3) CFEP-25 & (4) 4-stratum Galois SAT
    let mut skipped_platforms: Vec<String> = Vec::new();
    let mut checked_platforms: Vec<String> = Vec::new();
    let mut v1_platform_summary: BTreeMap<String, (bool, BTreeMap<String, Vec<String>>)> =
        BTreeMap::new();

    for plat in &platforms {
        let doc = &evaluated_per_plat[plat];
        let ctx_str = &ctx_per_plat[plat];
        let mut ctx_typed = platform_base_vars(plat).1;
        for (k, v) in ctx_str {
            let tv = if v == "true" {
                YamlVal::Bool(true)
            } else if v == "false" {
                YamlVal::Bool(false)
            } else {
                YamlVal::Str(v.clone())
            };
            ctx_typed.insert(k.clone(), tv);
        }

        let raw_skip = parsed
            .get("build")
            .and_then(|b| b.get("skip"))
            .unwrap_or(&YamlVal::Null);
        let top_skip = eval_skip(raw_skip, ctx_str, &ctx_typed, plat).unwrap_or(false);
        let doc_bld = doc.get("build");
        let top_noarch = doc_bld
            .and_then(|b| b.get("noarch"))
            .map(|v| v.to_scalar_str().trim().to_ascii_lowercase())
            .unwrap_or_default();
        let top_strata = collect_unit_strata(doc.get("requirements"));

        v1_platform_summary.insert(plat.clone(), (top_skip, top_strata.clone()));

        if top_skip {
            skipped_platforms.push(plat.clone());
            continue;
        }
        checked_platforms.push(plat.clone());

        let mut units: Vec<(String, String, BTreeMap<String, Vec<String>>)> =
            vec![(pkg_name.clone(), top_noarch.clone(), top_strata)];
        if let Some(raw_outputs) = doc.get("outputs").and_then(|v| v.as_seq()) {
            for (idx, out_obj) in raw_outputs.iter().enumerate() {
                if out_obj.as_map().is_none() {
                    continue;
                }
                let out_bld = out_obj.get("build");
                let out_skip_val = out_bld
                    .and_then(|b| b.get("skip"))
                    .or_else(|| out_obj.get("skip"))
                    .unwrap_or(&YamlVal::Null);
                if eval_skip(out_skip_val, ctx_str, &ctx_typed, plat).unwrap_or(false) {
                    continue;
                }
                let out_name = out_obj
                    .get("name")
                    .map(|v| v.to_scalar_str().trim().to_string())
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| format!("output_{idx}"));
                let out_noarch = out_bld
                    .and_then(|b| b.get("noarch"))
                    .or_else(|| out_obj.get("noarch"))
                    .map(|v| v.to_scalar_str().trim().to_ascii_lowercase())
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| top_noarch.clone());
                units.push((
                    out_name,
                    out_noarch,
                    collect_unit_strata(out_obj.get("requirements")),
                ));
            }
        }

        let python_min = ctx_str
            .get("python_min")
            .map(|s| s.as_str())
            .unwrap_or("3.10");

        for (unit_name, unit_noarch, unit_strata) in &units {
            if enforce_cfep25 && unit_noarch == "python" {
                if let Some(cfep_w) = check_cfep25_unit(unit_strata, python_min, plat, unit_name) {
                    return make_v1_response(
                        "BLACK",
                        "BLACK_RECIPE_V1_CFEP25_VIOLATION",
                        cfep_w,
                        &input_sha256,
                    );
                }
            }

            let grouped = group_bounds_by_stratum(unit_strata);
            for ((stratum, pkg), (bounds, clauses)) in grouped {
                let (is_sat, _) = compute_pkg_interval(&bounds);
                if !is_sat {
                    let mut w = BTreeMap::new();
                    w.insert(
                        "clauses".to_string(),
                        JsonVal::Arr(clauses.into_iter().map(JsonVal::Str).collect()),
                    );
                    w.insert("output".to_string(), JsonVal::Str(unit_name.clone()));
                    w.insert("pkg".to_string(), JsonVal::Str(pkg));
                    w.insert("platform".to_string(), JsonVal::Str(plat.clone()));
                    w.insert("stratum".to_string(), JsonVal::Str(stratum));
                    return make_v1_response(
                        "BLACK",
                        "BLACK_RECIPE_V1_UNSAT_CONSTRAINTS",
                        w,
                        &input_sha256,
                    );
                }
            }
        }
    }

    // (5) v0 <-> v1 migration equivalence
    let migration_checked = legacy_rendered.is_some();
    if let Some(leg_map) = legacy_rendered {
        for plat in &platforms {
            let Some(JsonVal::Obj(v0_plat)) = leg_map.get(plat) else {
                continue;
            };
            let v0_skip = as_bool(v0_plat, "skip", false);
            let (v1_skip, ref v1_strata) = v1_platform_summary[plat];
            if v0_skip != v1_skip {
                let mut w = BTreeMap::new();
                w.insert("platform".to_string(), JsonVal::Str(plat.clone()));
                w.insert(
                    "reason".to_string(),
                    JsonVal::Str("skip_mismatch".to_string()),
                );
                w.insert("v0_skip".to_string(), JsonVal::Bool(v0_skip));
                w.insert("v1_skip".to_string(), JsonVal::Bool(v1_skip));
                return make_v1_response(
                    "BLACK",
                    "BLACK_RECIPE_V1_MIGRATION_DRIFT",
                    w,
                    &input_sha256,
                );
            }
            if v0_skip {
                continue;
            }

            let mut v0_strata = BTreeMap::new();
            v0_strata.insert("BUILD".to_string(), as_str_vec(v0_plat, "build"));
            v0_strata.insert("HOST".to_string(), as_str_vec(v0_plat, "host"));
            v0_strata.insert("RUN".to_string(), as_str_vec(v0_plat, "run"));
            v0_strata.insert(
                "RUN_CONSTRAINED".to_string(),
                as_str_vec(v0_plat, "run_constrained"),
            );

            let v0_grouped = group_bounds_by_stratum(&v0_strata);
            let v1_grouped = group_bounds_by_stratum(v1_strata);

            let mut v0_ivs: BTreeMap<(String, String), NormInterval> = BTreeMap::new();
            for (k, (bounds, _)) in &v0_grouped {
                v0_ivs.insert(k.clone(), compute_pkg_interval(bounds).1);
            }
            let mut v1_ivs: BTreeMap<(String, String), NormInterval> = BTreeMap::new();
            for (k, (bounds, _)) in &v1_grouped {
                v1_ivs.insert(k.clone(), compute_pkg_interval(bounds).1);
            }

            let mut all_keys: BTreeSet<(String, String)> = BTreeSet::new();
            all_keys.extend(v0_ivs.keys().cloned());
            all_keys.extend(v1_ivs.keys().cloned());

            let mut diffs: Vec<JsonVal> = Vec::new();
            for key in all_keys {
                let iv0 = v0_ivs.get(&key);
                let iv1 = v1_ivs.get(&key);
                if iv0 != iv1 {
                    let mut d = BTreeMap::new();
                    d.insert("pkg".to_string(), JsonVal::Str(key.1));
                    d.insert("stratum".to_string(), JsonVal::Str(key.0));
                    d.insert(
                        "v0".to_string(),
                        JsonVal::Str(
                            iv0.map(format_interval_repr)
                                .unwrap_or_else(|| "absent".to_string()),
                        ),
                    );
                    d.insert(
                        "v1".to_string(),
                        JsonVal::Str(
                            iv1.map(format_interval_repr)
                                .unwrap_or_else(|| "absent".to_string()),
                        ),
                    );
                    diffs.push(JsonVal::Obj(d));
                }
            }
            if !diffs.is_empty() {
                let mut w = BTreeMap::new();
                w.insert("diffs".to_string(), JsonVal::Arr(diffs));
                w.insert("platform".to_string(), JsonVal::Str(plat.clone()));
                w.insert(
                    "reason".to_string(),
                    JsonVal::Str("interval_drift".to_string()),
                );
                return make_v1_response(
                    "BLACK",
                    "BLACK_RECIPE_V1_MIGRATION_DRIFT",
                    w,
                    &input_sha256,
                );
            }
        }
    }

    // (6) WHITE
    let mut w = BTreeMap::new();
    w.insert(
        "cfep25_checked".to_string(),
        JsonVal::Bool(enforce_cfep25),
    );
    w.insert(
        "migration_checked".to_string(),
        JsonVal::Bool(migration_checked),
    );
    w.insert("package_name".to_string(), JsonVal::Str(pkg_name));
    w.insert("package_version".to_string(), JsonVal::Str(pkg_version));
    w.insert(
        "platforms_checked".to_string(),
        JsonVal::Arr(checked_platforms.into_iter().map(JsonVal::Str).collect()),
    );
    w.insert(
        "skipped_platforms".to_string(),
        JsonVal::Arr(skipped_platforms.into_iter().map(JsonVal::Str).collect()),
    );
    make_v1_response("WHITE", "WHITE_RECIPE_V1_VERIFIED", w, &input_sha256)
}
