//! Build-script hermeticity prover (POSIX shell & Windows batch, O(N) zero-regex).

use std::collections::{BTreeMap, BTreeSet};

use crate::json::{as_arr, as_bool, as_str, to_canonical_json, JsonVal};
use crate::sha256::sha256_hex;

pub const MAX_SCRIPT_BYTES: usize = 1_048_576;
pub const RECEIPT_SCHEMA_VERSION: &str = "probatio-receipt/v2";
const MAX_EMBEDDED_DEPTH: usize = 4;

const PLANE_CWE78: &str = "CWE78_AND_SECRET_HYGIENE";
const PLANE_NETWORK: &str = "OFFLINE_NETWORK_HERMETICITY";
const PLANE_PIPE: &str = "PIPE_DEADLOCK_AND_BUFFERED_RUNNER";
const PLANE_PREFIX: &str = "BUILD_PREFIX_QUARANTINE";
const PLANE_EXIT: &str = "FAIL_CLOSED_EXIT_DISCIPLINE";

const ALL_PLANES: [&str; 5] = [
    PLANE_CWE78,
    PLANE_NETWORK,
    PLANE_PIPE,
    PLANE_PREFIX,
    PLANE_EXIT,
];

const SECRET_SUBSTRINGS: [&str; 5] = [
    "SECRET",
    "TOKEN",
    "PASSWORD",
    "API_KEY",
    "PRIVATE_KEY",
];

const POSIX_PRIMARY_BUILD_CMDS: [&str; 8] = [
    "cmake", "make", "gmake", "ninja", "cargo", "pip", "pip3", "pytest",
];

const BAT_PRIMARY_BUILD_CMDS: [&str; 11] = [
    "cmake",
    "nmake",
    "ninja",
    "msbuild",
    "cargo",
    "pip",
    "pip3",
    "python",
    "python3",
    "%python%",
    "!python!",
];

const POSIX_TRANSFER_CMDS: [&str; 5] = ["cp", "install", "mv", "ln", "rsync"];
const BAT_TRANSFER_CMDS: [&str; 5] = ["copy", "xcopy", "robocopy", "move", "mklink"];

const DIRECT_NET_CMDS: [&str; 8] = [
    "curl",
    "wget",
    "aria2c",
    "svn",
    "invoke-webrequest",
    "iwr",
    "invoke-restmethod",
    "irm",
];

const GIT_NET_SUBCMDS: [&str; 3] = ["clone", "fetch", "pull"];
const CARGO_NET_SUBCMDS: [&str; 3] = ["build", "install", "test"];
const NPM_NET_SUBCMDS: [&str; 3] = ["install", "i", "ci"];
const PNPM_NET_SUBCMDS: [&str; 3] = ["install", "i", "add"];
const FIFO_IGNORE_CMDS: [&str; 10] = [
    "mkfifo", "mknod", "rm", "unlink", "ls", "stat", "chmod", "test", "[", "[[",
];

const RPATH_MARKERS: [&str; 7] = [
    "-wl,-rpath",
    "-rpath",
    "install_rpath",
    "cmake_install_rpath",
    "--set-rpath",
    "--add-rpath",
    "-add_rpath",
];

const RPATH_FLAG_ONLY: [&str; 5] = [
    "-wl,-rpath",
    "-rpath",
    "--set-rpath",
    "--add-rpath",
    "-add_rpath",
];

#[derive(Clone, Debug)]
struct Tok {
    text: String,
    expandable: String,
    quoted: bool,
    single_quoted: bool,
    line_no: i64,
}

#[derive(Clone, Debug)]
struct Cmd {
    line_no: i64,
    env_assigns: Vec<Tok>,
    words: Vec<Tok>,
    redirs: Vec<(String, String)>,
    heredocs: Vec<String>,
    in_cond: bool,
    in_pipeline: bool,
    negated: bool,
    backgrounded: bool,
    sep_before: String,
    sep_after: String,
}

impl Cmd {
    fn new(line_no: i64, in_cond: bool, sep_before: String) -> Self {
        Self {
            line_no,
            env_assigns: Vec::new(),
            words: Vec::new(),
            redirs: Vec::new(),
            heredocs: Vec::new(),
            in_cond,
            in_pipeline: false,
            negated: false,
            backgrounded: false,
            sep_before,
            sep_after: String::new(),
        }
    }
}

#[derive(Clone, Debug)]
struct Violation {
    plane: &'static str,
    reason_code: &'static str,
    script: String,
    line_no: i64,
    command: String,
    detail: String,
}

impl Violation {
    fn to_json(&self) -> JsonVal {
        let mut m = BTreeMap::new();
        m.insert("command".to_string(), JsonVal::Str(self.command.clone()));
        m.insert("detail".to_string(), JsonVal::Str(self.detail.clone()));
        m.insert("line_no".to_string(), JsonVal::Int(self.line_no));
        m.insert("plane".to_string(), JsonVal::Str(self.plane.to_string()));
        m.insert(
            "reason_code".to_string(),
            JsonVal::Str(self.reason_code.to_string()),
        );
        m.insert("script".to_string(), JsonVal::Str(self.script.clone()));
        JsonVal::Obj(m)
    }
}

fn plane_priority(plane: &str) -> u8 {
    match plane {
        PLANE_CWE78 => 1,
        PLANE_NETWORK => 2,
        PLANE_PIPE => 3,
        PLANE_PREFIX => 4,
        PLANE_EXIT => 5,
        _ => 99,
    }
}

fn plane_reason_code(plane: &str) -> &'static str {
    match plane {
        PLANE_CWE78 => "BLACK_SCRIPT_UNSAFE_EVAL_OR_SECRET",
        PLANE_NETWORK => "BLACK_SCRIPT_NETWORK_EGRESS",
        PLANE_PIPE => "BLACK_SCRIPT_PIPE_DEADLOCK_RISK",
        PLANE_PREFIX => "BLACK_SCRIPT_BUILD_PREFIX_LEAK",
        PLANE_EXIT => "BLACK_SCRIPT_FAIL_OPEN",
        _ => "BLACK_SCRIPT_FAIL_OPEN",
    }
}

fn detect_dialect(requested: &str, name: &str, content: &str) -> &'static str {
    let req = requested.trim().to_ascii_lowercase();
    if matches!(req.as_str(), "posix" | "sh" | "bash") {
        return "posix";
    }
    if matches!(req.as_str(), "bat" | "cmd" | "batch" | "windows") {
        return "bat";
    }
    let low_name = name.trim().to_ascii_lowercase();
    if low_name.ends_with(".bat") || low_name.ends_with(".cmd") {
        return "bat";
    }
    if low_name.ends_with(".sh")
        || low_name.ends_with(".bash")
        || low_name.ends_with(".zsh")
        || low_name.ends_with(".ksh")
        || low_name.ends_with(".ash")
    {
        return "posix";
    }
    for raw_line in content.lines() {
        let stripped = raw_line.trim();
        if stripped.is_empty() {
            continue;
        }
        let low_line = stripped.to_ascii_lowercase();
        if stripped.starts_with("#!") {
            return "posix";
        }
        if low_line.starts_with("@echo")
            || low_line.starts_with("rem ")
            || low_line == "rem"
            || stripped.starts_with("::")
        {
            return "bat";
        }
        break;
    }
    let low_all = content.to_ascii_lowercase();
    let bat_markers = [
        "%prefix%",
        "%build_prefix%",
        "%python%",
        "%sp_dir%",
        "%src_dir%",
        "%errorlevel%",
        "if errorlevel",
        "exit /b",
        "nmake",
        "msbuild",
        "xcopy",
        "robocopy",
    ];
    let posix_markers = [
        "$prefix",
        "${prefix}",
        "$build_prefix",
        "${build_prefix}",
        "$python",
        "${python}",
        "set -e",
        "set -o pipefail",
        "#!/",
    ];
    let has_bat = bat_markers.iter().any(|m| low_all.contains(m));
    let has_posix = posix_markers.iter().any(|m| low_all.contains(m));
    if has_bat && !has_posix {
        return "bat";
    }
    "posix"
}

fn is_ident_start(ch: char) -> bool {
    ch == '_' || ch.is_ascii_alphabetic()
}

fn is_ident_char(ch: char) -> bool {
    ch == '_' || ch.is_ascii_alphanumeric()
}

fn is_env_assign_str(text: &str) -> bool {
    let Some(eq) = text.find('=') else {
        return false;
    };
    if eq == 0 {
        return false;
    }
    let name = &text[..eq];
    let mut chars = name.chars();
    match chars.next() {
        Some(first) if is_ident_start(first) => chars.all(is_ident_char),
        _ => false,
    }
}

fn cmd_basename(raw: &str, is_bat: bool) -> String {
    let mut s = raw.trim();
    if is_bat {
        s = s.trim_start_matches('@').trim_matches('"').trim_matches('\'');
    }
    let slash = s.rfind(['/', '\\']);
    let base = match slash {
        Some(pos) => &s[pos + 1..],
        None => s,
    };
    if is_bat {
        let mut low = base.to_ascii_lowercase();
        for ext in [".exe", ".bat", ".cmd", ".com"] {
            if low.ends_with(ext) && low.len() > ext.len() {
                low.truncate(low.len() - ext.len());
                break;
            }
        }
        return low;
    }
    base.to_string()
}

fn is_python_invoker(raw: &str, is_bat: bool) -> bool {
    if is_bat {
        let s = raw
            .trim()
            .trim_start_matches('@')
            .trim_matches('"')
            .trim_matches('\'')
            .to_ascii_lowercase();
        if matches!(s.as_str(), "%python%" | "!python!" | "python" | "python3" | "py") {
            return true;
        }
        let base = cmd_basename(&s, true);
        if matches!(base.as_str(), "python" | "python3") {
            return true;
        }
        if let Some(rest) = base.strip_prefix("python3.") {
            let digits = rest.replace('.', "");
            return !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit());
        }
        return false;
    }
    let s = raw.trim();
    if matches!(s, "$PYTHON" | "${PYTHON}" | "$PYTHON3" | "${PYTHON3}") {
        return true;
    }
    let base = cmd_basename(s, false).to_ascii_lowercase();
    if matches!(base.as_str(), "python" | "python3") {
        return true;
    }
    if let Some(rest) = base.strip_prefix("python3.") {
        let digits = rest.replace('.', "");
        return !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit());
    }
    false
}

fn is_pip_invoker(raw: &str, is_bat: bool) -> bool {
    let base = cmd_basename(raw, is_bat).to_ascii_lowercase();
    if matches!(base.as_str(), "pip" | "pip3") {
        return true;
    }
    if let Some(rest) = base.strip_prefix("pip3.") {
        let digits = rest.replace('.', "");
        return !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit());
    }
    false
}

fn has_env_var_ref(text: &str, var_name: &str, is_bat: bool) -> bool {
    if text.is_empty() {
        return false;
    }
    if is_bat {
        let low = text.to_ascii_lowercase();
        let vlow = var_name.to_ascii_lowercase();
        if low.contains(&format!("%{vlow}%")) || low.contains(&format!("!{vlow}!")) {
            return true;
        }
    }
    let chars: Vec<char> = text.chars().collect();
    let vchars: Vec<char> = var_name.chars().collect();
    let n = chars.len();
    let vlen = vchars.len();
    let mut i = 0;
    while i < n {
        if chars[i] == '$' {
            let start = if i + 1 < n && chars[i + 1] == '{' {
                i + 2
            } else {
                i + 1
            };
            let end = start + vlen;
            if end <= n
                && chars[start..end] == vchars[..]
                && (end == n || !is_ident_char(chars[end]))
            {
                return true;
            }
        }
        i += 1;
    }
    false
}

fn has_build_prefix(text: &str, is_bat: bool) -> bool {
    has_env_var_ref(text, "BUILD_PREFIX", is_bat)
}

fn has_host_target_prefix(text: &str, is_bat: bool) -> bool {
    has_env_var_ref(text, "PREFIX", is_bat)
        || has_env_var_ref(text, "SP_DIR", is_bat)
        || has_env_var_ref(text, "STDLIB_DIR", is_bat)
}

fn extract_var_names(text: &str, is_bat: bool) -> Vec<String> {
    let mut found = Vec::new();
    let chars: Vec<char> = text.chars().collect();
    let n = chars.len();
    let mut i = 0;
    if is_bat {
        while i < n {
            let ch = chars[i];
            if ch == '%' || ch == '!' {
                let mut close = None;
                let mut j = i + 1;
                while j < n {
                    if chars[j] == ch {
                        close = Some(j);
                        break;
                    }
                    j += 1;
                }
                if let Some(cidx) = close {
                    if cidx > i + 1 {
                        let inner: String = chars[i + 1..cidx].iter().collect();
                        let name = match inner.find(':') {
                            Some(col) => &inner[..col],
                            None => inner.as_str(),
                        };
                        if !name.is_empty() && name.chars().all(is_ident_char) {
                            found.push(name.to_string());
                        }
                        i = cidx + 1;
                        continue;
                    }
                }
            }
            i += 1;
        }
        return found;
    }

    while i < n {
        if chars[i] == '$' {
            if i + 1 < n && chars[i + 1] == '{' {
                let mut j = i + 2;
                if j < n && (chars[j] == '#' || chars[j] == '!') {
                    j += 1;
                }
                let start = j;
                while j < n && is_ident_char(chars[j]) {
                    j += 1;
                }
                if j > start {
                    found.push(chars[start..j].iter().collect());
                }
                i = j;
                continue;
            }
            let mut j = i + 1;
            if j < n && is_ident_start(chars[j]) {
                let start = j;
                while j < n && is_ident_char(chars[j]) {
                    j += 1;
                }
                found.push(chars[start..j].iter().collect());
                i = j;
                continue;
            }
        }
        i += 1;
    }
    found
}

fn is_secret_var_name(var_name: &str) -> bool {
    let up = var_name.to_ascii_uppercase();
    SECRET_SUBSTRINGS.iter().any(|sub| up.contains(sub))
}

fn extract_dollar_paren_snippets(text: &str) -> Vec<String> {
    let mut snippets = Vec::new();
    let chars: Vec<char> = text.chars().collect();
    let n = chars.len();
    let mut i = 0;
    while i + 1 < n {
        if chars[i] == '$' && chars[i + 1] == '(' {
            if i + 2 < n && chars[i + 2] == '(' {
                i += 3;
                continue;
            }
            let mut depth = 1usize;
            let mut j = i + 2;
            let mut in_sq = false;
            let mut in_dq = false;
            while j < n && depth > 0 {
                let ch = chars[j];
                if ch == '\\' && !in_sq && j + 1 < n {
                    j += 2;
                    continue;
                }
                if ch == '\'' && !in_dq {
                    in_sq = !in_sq;
                } else if ch == '"' && !in_sq {
                    in_dq = !in_dq;
                } else if !in_sq && !in_dq {
                    if ch == '(' {
                        depth += 1;
                    } else if ch == ')' {
                        depth -= 1;
                    }
                }
                j += 1;
            }
            if depth == 0 && j >= i + 3 {
                let inner: String = chars[i + 2..j - 1].iter().collect();
                let trimmed = inner.trim();
                if !trimmed.is_empty() {
                    snippets.push(trimmed.to_string());
                }
                i = j;
                continue;
            }
        }
        i += 1;
    }
    snippets
}

fn format_cmd_summary(words: &[Tok], env_assigns: &[Tok]) -> String {
    let mut parts: Vec<&str> = Vec::with_capacity(env_assigns.len() + words.len());
    for t in env_assigns {
        parts.push(t.text.as_str());
    }
    for t in words {
        parts.push(t.text.as_str());
    }
    let joined = parts.join(" ").replace('\n', " ");
    let trimmed = joined.trim();
    if trimmed.chars().count() > 120 {
        let mut s: String = trimmed.chars().take(117).collect();
        s.push_str("...");
        s
    } else {
        trimmed.to_string()
    }
}

// ---------------------------------------------------------------------------
// Inline Python PIPE + .wait() deadlock detector (O(N), zero-regex)
// ---------------------------------------------------------------------------

fn strip_python_comments(code: &str) -> String {
    let chars: Vec<char> = code.chars().collect();
    let n = chars.len();
    let mut out = String::with_capacity(code.len());
    let mut i = 0;
    while i < n {
        let ch = chars[i];
        if ch == '\'' || ch == '"' {
            if i + 2 < n && chars[i + 1] == ch && chars[i + 2] == ch {
                out.push(ch);
                out.push(ch);
                out.push(ch);
                i += 3;
                while i < n {
                    if chars[i] == '\\' && i + 1 < n {
                        out.push(chars[i]);
                        out.push(chars[i + 1]);
                        i += 2;
                        continue;
                    }
                    if i + 2 < n && chars[i] == ch && chars[i + 1] == ch && chars[i + 2] == ch {
                        out.push(ch);
                        out.push(ch);
                        out.push(ch);
                        i += 3;
                        break;
                    }
                    out.push(chars[i]);
                    i += 1;
                }
                continue;
            }
            out.push(ch);
            i += 1;
            while i < n {
                if chars[i] == '\\' && i + 1 < n {
                    out.push(chars[i]);
                    out.push(chars[i + 1]);
                    i += 2;
                    continue;
                }
                out.push(chars[i]);
                if chars[i] == ch || chars[i] == '\n' {
                    i += 1;
                    break;
                }
                i += 1;
            }
            continue;
        }
        if ch == '#' {
            while i < n && chars[i] != '\n' {
                i += 1;
            }
            continue;
        }
        out.push(ch);
        i += 1;
    }
    out
}

fn has_pipe_kwarg(compact: &str) -> bool {
    for kw in ["stdout=", "stderr="] {
        let mut pos = 0;
        while let Some(rel) = compact[pos..].find(kw) {
            let tail = &compact[pos + rel + kw.len()..];
            if tail.starts_with("PIPE")
                || tail.starts_with("subprocess.PIPE")
                || tail.starts_with("sp.PIPE")
            {
                return true;
            }
            pos += rel + kw.len();
        }
    }
    false
}

fn inline_python_has_wait_pipe_deadlock(code: &str) -> bool {
    let stripped = strip_python_comments(code);
    let Some(popen_idx) = stripped.find("Popen(") else {
        return false;
    };
    let after_popen = &stripped[popen_idx..];
    let compact: String = after_popen
        .chars()
        .filter(|&c| c != ' ' && c != '\t' && c != '\r')
        .collect();
    if !has_pipe_kwarg(&compact) {
        return false;
    }
    let Some(wait_idx) = after_popen.find(".wait(") else {
        return false;
    };
    let drain_markers = [
        ".communicate(",
        ".stdout.read(",
        ".stderr.read(",
        ".stdout.readline(",
        ".stderr.readline(",
        ".stdout.readlines(",
        ".stderr.readlines(",
        "in ",
    ];
    let mut min_drain: Option<usize> = None;
    for marker in drain_markers {
        if let Some(pos) = after_popen.find(marker) {
            let valid = if marker == "in " {
                let tail = &after_popen[pos..];
                let seg = match tail.find('\n') {
                    Some(nl) => &tail[..nl],
                    None => tail,
                };
                seg.contains(".stdout") || seg.contains(".stderr")
            } else {
                true
            };
            if valid {
                min_drain = Some(match min_drain {
                    Some(cur) => cur.min(pos),
                    None => pos,
                });
            }
        }
    }
    match min_drain {
        None => true,
        Some(drain_pos) => wait_idx < drain_pos,
    }
}

// ---------------------------------------------------------------------------
// POSIX tokenizer & analyzer (O(N), zero-regex)
// ---------------------------------------------------------------------------

enum RawItem {
    Word(Tok),
    Op(String, i64),
}

fn parse_shebang_errexit(content: &str) -> bool {
    if !content.starts_with("#!") {
        return false;
    }
    let first = match content.find('\n') {
        Some(nl) => &content[..nl],
        None => content,
    };
    let parts: Vec<&str> = first[2..].split_whitespace().collect();
    for part in parts.iter().skip(1) {
        if part.starts_with('-') && !part.starts_with("--") && part[1..].contains('e') {
            return true;
        }
    }
    false
}

fn consume_heredocs(
    chars: &[char],
    i: &mut usize,
    line_no: &mut i64,
    pending: &mut Vec<(bool, String, usize)>,
    bodies: &mut BTreeMap<usize, Vec<String>>,
) {
    if pending.is_empty() {
        return;
    }
    let queue = std::mem::take(pending);
    let n = chars.len();
    for (strip_tabs, delim, target_idx) in queue {
        let mut lines: Vec<String> = Vec::new();
        while *i < n {
            let start = *i;
            while *i < n && chars[*i] != '\n' {
                *i += 1;
            }
            let raw_l: String = chars[start..*i].iter().collect();
            if *i < n && chars[*i] == '\n' {
                *i += 1;
                *line_no += 1;
            }
            let cmp_l = if strip_tabs {
                raw_l.trim_start_matches('\t')
            } else {
                raw_l.as_str()
            };
            if cmp_l == delim {
                break;
            }
            lines.push(raw_l);
        }
        bodies.entry(target_idx).or_default().push(lines.join("\n"));
    }
}

fn tokenize_posix(content: &str) -> Vec<Cmd> {
    let text = content.replace("\r\n", "\n").replace('\r', "\n");
    let chars: Vec<char> = text.chars().collect();
    let n = chars.len();
    let mut i = 0usize;
    let mut line_no = 1i64;

    let mut items: Vec<RawItem> = Vec::new();
    let mut pending_heredocs: Vec<(bool, String, usize)> = Vec::new();
    let mut heredoc_bodies: BTreeMap<usize, Vec<String>> = BTreeMap::new();
    let mut last_op = String::new();

    while i < n {
        let ch = chars[i];
        if ch == ' ' || ch == '\t' {
            i += 1;
            continue;
        }
        if ch == '\n' {
            items.push(RawItem::Op("\n".to_string(), line_no));
            last_op = "\n".to_string();
            i += 1;
            line_no += 1;
            consume_heredocs(
                &chars,
                &mut i,
                &mut line_no,
                &mut pending_heredocs,
                &mut heredoc_bodies,
            );
            continue;
        }
        if ch == '\\' && i + 1 < n && chars[i + 1] == '\n' {
            i += 2;
            line_no += 1;
            continue;
        }
        if ch == '#' {
            while i < n && chars[i] != '\n' {
                i += 1;
            }
            continue;
        }
        if i + 2 < n && chars[i] == '<' && chars[i + 1] == '<' && chars[i + 2] == '-' {
            items.push(RawItem::Op("<<-".to_string(), line_no));
            last_op = "<<-".to_string();
            i += 3;
            continue;
        }
        if i + 1 < n {
            let two: String = [chars[i], chars[i + 1]].iter().collect();
            if matches!(
                two.as_str(),
                "&&" | "||" | "|&" | ";;" | "<<" | ">>" | "<>" | "<&" | ">&" | "&>"
            ) {
                items.push(RawItem::Op(two.clone(), line_no));
                last_op = two;
                i += 2;
                continue;
            }
        }
        if matches!(ch, ';' | '|' | '&' | '<' | '>' | '(' | ')') {
            let op_s = ch.to_string();
            items.push(RawItem::Op(op_s.clone(), line_no));
            last_op = op_s;
            i += 1;
            continue;
        }

        let tok_line = line_no;
        let mut txt_buf = String::new();
        let mut exp_buf = String::new();
        let mut has_sq = false;
        let mut has_dq = false;
        let mut has_unquoted = false;

        while i < n {
            let c = chars[i];
            if matches!(c, ' ' | '\t' | '\n' | ';' | '|' | '&' | '<' | '>' | '(' | ')') {
                break;
            }
            if c == '\\' && i + 1 < n {
                let nxt = chars[i + 1];
                if nxt == '\n' {
                    i += 2;
                    line_no += 1;
                    continue;
                }
                txt_buf.push(nxt);
                if nxt != '$' {
                    exp_buf.push(nxt);
                }
                has_unquoted = true;
                i += 2;
                continue;
            }
            if c == '\'' {
                has_sq = true;
                i += 1;
                while i < n && chars[i] != '\'' {
                    if chars[i] == '\n' {
                        line_no += 1;
                    }
                    txt_buf.push(chars[i]);
                    i += 1;
                }
                if i < n && chars[i] == '\'' {
                    i += 1;
                }
                continue;
            }
            if c == '"' {
                has_dq = true;
                i += 1;
                while i < n && chars[i] != '"' {
                    let dc = chars[i];
                    if dc == '\\' && i + 1 < n {
                        let dnxt = chars[i + 1];
                        if dnxt == '\n' {
                            i += 2;
                            line_no += 1;
                            continue;
                        }
                        if matches!(dnxt, '"' | '\\' | '$' | '`') {
                            txt_buf.push(dnxt);
                            if dnxt != '$' {
                                exp_buf.push(dnxt);
                            }
                            i += 2;
                            continue;
                        }
                    }
                    if dc == '\n' {
                        line_no += 1;
                    }
                    txt_buf.push(dc);
                    exp_buf.push(dc);
                    i += 1;
                }
                if i < n && chars[i] == '"' {
                    i += 1;
                }
                continue;
            }
            if c == '$' && i + 1 < n && chars[i + 1] == '(' {
                has_unquoted = true;
                let mut depth = 1usize;
                txt_buf.push_str("$(");
                exp_buf.push_str("$(");
                i += 2;
                let mut sub_sq = false;
                let mut sub_dq = false;
                while i < n && depth > 0 {
                    let sc = chars[i];
                    if sc == '\\' && !sub_sq && i + 1 < n {
                        if chars[i + 1] == '\n' {
                            line_no += 1;
                        }
                        txt_buf.push(sc);
                        txt_buf.push(chars[i + 1]);
                        exp_buf.push(sc);
                        exp_buf.push(chars[i + 1]);
                        i += 2;
                        continue;
                    }
                    if sc == '\'' && !sub_dq {
                        sub_sq = !sub_sq;
                    } else if sc == '"' && !sub_sq {
                        sub_dq = !sub_dq;
                    } else if !sub_sq && !sub_dq {
                        if sc == '(' {
                            depth += 1;
                        } else if sc == ')' {
                            depth -= 1;
                        }
                    }
                    if sc == '\n' {
                        line_no += 1;
                    }
                    txt_buf.push(sc);
                    exp_buf.push(sc);
                    i += 1;
                }
                continue;
            }
            has_unquoted = true;
            txt_buf.push(c);
            exp_buf.push(c);
            i += 1;
        }

        if !has_sq
            && !has_dq
            && txt_buf.len() == 1
            && txt_buf.bytes().all(|b| b.is_ascii_digit())
            && i < n
            && (chars[i] == '<' || chars[i] == '>')
        {
            if i + 1 < n {
                let two: String = [chars[i], chars[i + 1]].iter().collect();
                if matches!(two.as_str(), ">>" | "<>" | "<&" | ">&") {
                    let op = format!("{txt_buf}{two}");
                    items.push(RawItem::Op(op.clone(), tok_line));
                    last_op = op;
                    i += 2;
                    continue;
                }
            }
            let op = format!("{txt_buf}{}", chars[i]);
            items.push(RawItem::Op(op.clone(), tok_line));
            last_op = op;
            i += 1;
            continue;
        }

        let tok = Tok {
            text: txt_buf.clone(),
            expandable: exp_buf,
            quoted: (has_sq || has_dq) && !has_unquoted,
            single_quoted: has_sq && !has_dq && !has_unquoted,
            line_no: tok_line,
        };
        if (last_op == "<<" || last_op == "<<-") && !txt_buf.is_empty() {
            pending_heredocs.push((last_op == "<<-", txt_buf, items.len()));
        }
        items.push(RawItem::Word(tok));
        last_op.clear();
    }

    let mut cmds: Vec<Cmd> = Vec::new();
    let mut cur: Option<Cmd> = None;
    let mut cond_depth = 0usize;
    let mut subshell_stack: Vec<usize> = Vec::new();
    let mut pipeline_start: Option<usize> = None;
    let mut last_sep = String::new();
    let mut skip_until_sep = false;

    let flush_cmd = |sep: &str,
                     cmds: &mut Vec<Cmd>,
                     cur: &mut Option<Cmd>,
                     pipeline_start: &mut Option<usize>,
                     last_sep: &mut String,
                     skip_until_sep: &mut bool| {
        if let Some(mut c) = cur.take() {
            if !c.words.is_empty() || !c.env_assigns.is_empty() || !c.redirs.is_empty() {
                c.sep_after = sep.to_string();
                if sep == "&" {
                    c.backgrounded = true;
                }
                if sep == "|" || sep == "|&" {
                    c.in_pipeline = true;
                    if pipeline_start.is_none() {
                        *pipeline_start = Some(cmds.len());
                    }
                } else if let Some(pstart) = *pipeline_start {
                    c.in_pipeline = true;
                    if sep == "&" {
                        for item in cmds.iter_mut().skip(pstart) {
                            item.backgrounded = true;
                        }
                    }
                    *pipeline_start = None;
                }
                cmds.push(c);
            } else if sep != "|" && sep != "|&" {
                if let Some(pstart) = *pipeline_start {
                    if sep == "&" {
                        for item in cmds.iter_mut().skip(pstart) {
                            item.backgrounded = true;
                        }
                    }
                }
                *pipeline_start = None;
            }
        } else if sep != "|" && sep != "|&" {
            if let Some(pstart) = *pipeline_start {
                if sep == "&" {
                    for item in cmds.iter_mut().skip(pstart) {
                        item.backgrounded = true;
                    }
                }
            }
            *pipeline_start = None;
        }
        *last_sep = sep.to_string();
        if matches!(sep, "\n" | ";" | "&&" | "||" | "&") {
            *skip_until_sep = false;
        }
    };

    let mut idx = 0usize;
    let num_items = items.len();
    while idx < num_items {
        match &items[idx] {
            RawItem::Op(op_s, ln) => {
                let op_str = op_s.clone();
                let line = *ln;
                if matches!(
                    op_str.as_str(),
                    "\n" | ";" | "&&" | "||" | "|" | "|&" | "&" | ";;"
                ) {
                    flush_cmd(
                        &op_str,
                        &mut cmds,
                        &mut cur,
                        &mut pipeline_start,
                        &mut last_sep,
                        &mut skip_until_sep,
                    );
                    idx += 1;
                    continue;
                }
                if op_str == "(" {
                    flush_cmd(
                        "(",
                        &mut cmds,
                        &mut cur,
                        &mut pipeline_start,
                        &mut last_sep,
                        &mut skip_until_sep,
                    );
                    subshell_stack.push(cmds.len());
                    idx += 1;
                    continue;
                }
                if op_str == ")" {
                    flush_cmd(
                        ")",
                        &mut cmds,
                        &mut cur,
                        &mut pipeline_start,
                        &mut last_sep,
                        &mut skip_until_sep,
                    );
                    if let Some(start_idx) = subshell_stack.pop() {
                        if let Some(RawItem::Op(next_op, _)) = items.get(idx + 1) {
                            if next_op == "&" {
                                for item in cmds.iter_mut().skip(start_idx) {
                                    item.backgrounded = true;
                                }
                            }
                        }
                    }
                    idx += 1;
                    continue;
                }
                let cmd_ref = cur.get_or_insert_with(|| {
                    Cmd::new(line, cond_depth > 0, last_sep.clone())
                });
                let mut target = String::new();
                if let Some(RawItem::Word(next_tok)) = items.get(idx + 1) {
                    target = next_tok.text.clone();
                    if let Some(hdocs) = heredoc_bodies.get(&(idx + 1)) {
                        cmd_ref.heredocs.extend(hdocs.iter().cloned());
                    }
                    idx += 2;
                } else {
                    idx += 1;
                }
                cmd_ref.redirs.push((op_str, target));
            }
            RawItem::Word(tok_w) => {
                if skip_until_sep {
                    idx += 1;
                    continue;
                }
                let is_cmd_start = match &cur {
                    None => true,
                    Some(c) => c.words.is_empty() && c.env_assigns.is_empty(),
                };
                if is_cmd_start && !tok_w.quoted {
                    match tok_w.text.as_str() {
                        "if" | "elif" | "while" | "until" => {
                            cond_depth += 1;
                            idx += 1;
                            continue;
                        }
                        "then" | "do" => {
                            cond_depth = cond_depth.saturating_sub(1);
                            idx += 1;
                            continue;
                        }
                        "else" | "fi" | "done" | "esac" | "{" | "}" => {
                            idx += 1;
                            continue;
                        }
                        "for" | "case" => {
                            skip_until_sep = true;
                            idx += 1;
                            continue;
                        }
                        "!" => {
                            let cmd_ref = cur.get_or_insert_with(|| {
                                Cmd::new(tok_w.line_no, cond_depth > 0, last_sep.clone())
                            });
                            cmd_ref.negated = true;
                            idx += 1;
                            continue;
                        }
                        _ => {}
                    }
                }
                let cmd_ref = cur.get_or_insert_with(|| {
                    Cmd::new(tok_w.line_no, cond_depth > 0, last_sep.clone())
                });
                if cmd_ref.words.is_empty()
                    && !tok_w.single_quoted
                    && is_env_assign_str(&tok_w.text)
                {
                    cmd_ref.env_assigns.push(tok_w.clone());
                } else {
                    cmd_ref.words.push(tok_w.clone());
                }
                idx += 1;
            }
        }
    }

    flush_cmd(
        "",
        &mut cmds,
        &mut cur,
        &mut pipeline_start,
        &mut last_sep,
        &mut skip_until_sep,
    );
    cmds
}

fn check_rpath_tokens(tokens: &[String], is_bat: bool) -> Option<String> {
    let mut expanded: Vec<&str> = Vec::new();
    for tok in tokens {
        for piece in tok.split_whitespace() {
            expanded.push(piece);
        }
    }
    for (i, piece) in expanded.iter().enumerate() {
        let low = piece.to_ascii_lowercase();
        if RPATH_MARKERS.iter().any(|m| low.contains(m)) && has_build_prefix(piece, is_bat) {
            return Some(format!("BUILD_PREFIX embedded in RPATH flag ({piece})"));
        }
        if RPATH_FLAG_ONLY.contains(&low.as_str()) {
            if let Some(&nxt) = expanded.get(i + 1) {
                if has_build_prefix(nxt, is_bat) {
                    return Some(format!(
                        "BUILD_PREFIX embedded in RPATH argument ({piece} {nxt})"
                    ));
                }
            }
        }
    }
    None
}

fn is_destructive_posix_rm_target(tok: &Tok) -> Option<String> {
    let raw = tok.text.trim();
    if raw == "/" || raw == "/*" {
        return Some("destructive recursive rm targeting root filesystem".to_string());
    }
    if tok.quoted || tok.single_quoted {
        return None;
    }
    if let Some(body) = raw.strip_prefix('$') {
        if let Some(after_brace) = body.strip_prefix('{') {
            if let Some(close) = after_brace.find('}') {
                if close > 0 {
                    let tail = &after_brace[close + 1..];
                    if tail == "/" || tail == "/*" {
                        return Some(format!(
                            "unquoted destructive variable expansion in rm ({raw})"
                        ));
                    }
                }
            }
        } else {
            let chars: Vec<char> = body.chars().collect();
            let mut j = 0;
            while j < chars.len() && is_ident_char(chars[j]) {
                j += 1;
            }
            if j > 0 {
                let tail: String = chars[j..].iter().collect();
                if tail == "/" || tail == "/*" {
                    return Some(format!(
                        "unquoted destructive variable expansion in rm ({raw})"
                    ));
                }
            }
        }
    }
    None
}

fn check_posix_rm_destructive(words: &[Tok]) -> Option<String> {
    let mut recursive = false;
    let mut force = false;
    let mut after_dd = false;
    let mut targets: Vec<&Tok> = Vec::new();
    for tok in words.iter().skip(1) {
        let t = tok.text.as_str();
        if !after_dd && t == "--" {
            after_dd = true;
            continue;
        }
        if !after_dd && t.starts_with("--") {
            if t == "--recursive" {
                recursive = true;
            } else if t == "--force" {
                force = true;
            }
            continue;
        }
        if !after_dd && t.starts_with('-') && t.len() > 1 {
            let flags = &t[1..];
            if flags.contains('r') || flags.contains('R') {
                recursive = true;
            }
            if flags.contains('f') {
                force = true;
            }
            continue;
        }
        targets.push(tok);
    }
    if !recursive {
        return None;
    }
    for target in targets {
        let raw = target.text.trim();
        if raw == "/" || raw == "/*" {
            return Some("destructive recursive rm targeting root filesystem".to_string());
        }
        if force {
            if let Some(msg) = is_destructive_posix_rm_target(target) {
                return Some(msg);
            }
        }
    }
    None
}

fn is_bare_posix_env(words: &[Tok]) -> bool {
    let mut idx = 1usize;
    let n = words.len();
    while idx < n {
        let arg = words[idx].text.as_str();
        if matches!(arg, "-i" | "-0" | "--null" | "--ignore-environment") {
            idx += 1;
            continue;
        }
        if matches!(arg, "-u" | "--unset" | "-C" | "--chdir") && idx + 1 < n {
            idx += 2;
            continue;
        }
        if arg.starts_with("--unset=") || arg.starts_with("--chdir=") {
            idx += 1;
            continue;
        }
        if is_env_assign_str(arg) {
            idx += 1;
            continue;
        }
        return false;
    }
    true
}

fn git_subcommand(args: &[String]) -> String {
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        if matches!(a, "-C" | "-c" | "--git-dir" | "--work-tree" | "--namespace") {
            i += 2;
            continue;
        }
        if a.starts_with('-') {
            i += 1;
            continue;
        }
        return a.to_ascii_lowercase();
    }
    String::new()
}

fn cargo_subcommand(args_low: &[String]) -> &str {
    for a in args_low {
        if a.starts_with('+') || a.starts_with('-') {
            continue;
        }
        return a.as_str();
    }
    ""
}

fn first_non_flag(args_low: &[String]) -> &str {
    for a in args_low {
        if a.starts_with('-') {
            continue;
        }
        return a.as_str();
    }
    ""
}

fn has_adjacent_pair(args_low: &[String], first: &str, second: &str) -> bool {
    for pair in args_low.windows(2) {
        if pair[0] == first && pair[1] == second {
            return true;
        }
    }
    false
}

fn extract_python_m_pip_args(args_low: &[String]) -> Option<Vec<String>> {
    let mut i = 0;
    while i < args_low.len() {
        let a = args_low[i].as_str();
        if a == "-m" {
            if args_low.get(i + 1).map(String::as_str) == Some("pip") {
                return Some(args_low[i + 2..].to_vec());
            }
            return None;
        }
        if matches!(a, "-c" | "-W" | "-X") {
            return None;
        }
        if a.starts_with('-') {
            i += 1;
            continue;
        }
        return None;
    }
    None
}

fn extract_python_m_module(args_low: &[String]) -> &str {
    let mut i = 0;
    while i < args_low.len() {
        let a = args_low[i].as_str();
        if a == "-m" {
            return args_low.get(i + 1).map(String::as_str).unwrap_or("");
        }
        if matches!(a, "-c" | "-W" | "-X") {
            return "";
        }
        if a.starts_with('-') {
            i += 1;
            continue;
        }
        return "";
    }
    ""
}

fn extract_python_c_code(words: &[Tok]) -> Option<String> {
    let mut i = 1usize;
    while i < words.len() {
        let a = words[i].text.as_str();
        if a == "-c" {
            return words.get(i + 1).map(|t| t.text.clone());
        }
        if let Some(rest) = a.strip_prefix("-c") {
            if !rest.is_empty() {
                return Some(rest.to_string());
            }
        }
        if a == "-m" {
            return None;
        }
        if a.starts_with('-') {
            i += 1;
            continue;
        }
        return None;
    }
    None
}

fn check_network_command(words: &[Tok], is_bat: bool, goproxy_off: bool) -> Option<String> {
    let first = words.first()?;
    let head_raw = first.text.as_str();
    let head = cmd_basename(head_raw, is_bat);
    let head_low = head.to_ascii_lowercase();
    let args: Vec<String> = words.iter().skip(1).map(|w| w.text.clone()).collect();
    let args_low: Vec<String> = args.iter().map(|a| a.to_ascii_lowercase()).collect();

    if head_low == "call" && is_bat && words.len() > 1 {
        return check_network_command(&words[1..], is_bat, goproxy_off);
    }

    if DIRECT_NET_CMDS.contains(&head_low.as_str()) {
        return Some(format!(
            "disallowed network command {head_low} during offline build"
        ));
    }

    if head_low == "powershell" || head_low == "pwsh" {
        let joined = format!(" {} ", args_low.join(" "));
        for marker in ["invoke-webrequest", "invoke-restmethod", " iwr ", " irm "] {
            if joined.contains(marker) {
                return Some(
                    "disallowed PowerShell network request during offline build".to_string(),
                );
            }
        }
    }

    if head_low == "certutil"
        && args_low
            .iter()
            .any(|a| a == "-urlcache" || a == "/urlcache")
    {
        return Some("disallowed certutil -urlcache download during offline build".to_string());
    }

    if head_low == "git" {
        let sub = git_subcommand(&args);
        if GIT_NET_SUBCMDS.contains(&sub.as_str()) {
            return Some(format!(
                "disallowed network command git {sub} during offline build"
            ));
        }
    }

    let pip_args = if is_pip_invoker(head_raw, is_bat) {
        Some(args_low.clone())
    } else if is_python_invoker(head_raw, is_bat) {
        extract_python_m_pip_args(&args_low)
    } else {
        None
    };

    if let Some(pargs) = pip_args {
        if first_non_flag(&pargs) == "install" {
            let has_no_deps = pargs
                .iter()
                .any(|a| a == "--no-deps" || a == "--no-dependencies");
            let has_isolated = pargs
                .iter()
                .any(|a| a == "--no-build-isolation" || a == "--no-index");
            if !(has_no_deps && has_isolated) {
                return Some(
                    "pip install requires --no-deps and either --no-build-isolation or --no-index"
                        .to_string(),
                );
            }
        }
    }

    if head_low == "cargo" {
        let sub = cargo_subcommand(&args_low);
        if CARGO_NET_SUBCMDS.contains(&sub)
            && !args_low.iter().any(|a| a == "--offline" || a == "--frozen")
        {
            return Some(format!("cargo {sub} requires --offline or --frozen"));
        }
    }

    if head_low == "npm" {
        let sub = first_non_flag(&args_low);
        if NPM_NET_SUBCMDS.contains(&sub) && !args_low.iter().any(|a| a == "--offline") {
            return Some(format!("npm {sub} requires --offline"));
        }
    }

    if head_low == "yarn" {
        let sub = first_non_flag(&args_low);
        if matches!(sub, "" | "install" | "add")
            && !args_low.iter().any(|a| a == "--offline")
            && !args_low
                .iter()
                .any(|a| matches!(a.as_str(), "--version" | "-v" | "--help" | "-h"))
        {
            return Some("yarn install requires --offline".to_string());
        }
    }

    if head_low == "pnpm" {
        let sub = first_non_flag(&args_low);
        if PNPM_NET_SUBCMDS.contains(&sub) && !args_low.iter().any(|a| a == "--offline") {
            return Some(format!("pnpm {sub} requires --offline"));
        }
    }

    if head_low == "go" && !goproxy_off {
        let sub = first_non_flag(&args_low);
        if sub == "get" {
            return Some("go get is disallowed unless GOPROXY=off".to_string());
        }
        if matches!(sub, "build" | "install") {
            let has_vendor = args_low.iter().any(|a| a == "-mod=vendor")
                || has_adjacent_pair(&args_low, "-mod", "vendor");
            if !has_vendor {
                return Some(format!("go {sub} requires -mod=vendor or GOPROXY=off"));
            }
        }
    }

    None
}

fn check_transfer_prefix_leak(words: &[Tok], is_bat: bool) -> Option<String> {
    if words.len() < 3 {
        return None;
    }
    let head = cmd_basename(&words[0].text, is_bat).to_ascii_lowercase();
    if is_bat {
        if !BAT_TRANSFER_CMDS.contains(&head.as_str()) {
            return None;
        }
        let non_flags: Vec<&str> = words
            .iter()
            .skip(1)
            .map(|w| w.text.as_str())
            .filter(|t| !t.starts_with('/'))
            .collect();
        if non_flags.len() < 2 {
            return None;
        }
        if head == "mklink" {
            let dst = non_flags[0];
            let src = non_flags[1];
            if has_build_prefix(src, true) && has_host_target_prefix(dst, true) {
                return Some("mklink links BUILD_PREFIX artifact into PREFIX/SP_DIR".to_string());
            }
            return None;
        }
        let dst = non_flags[non_flags.len() - 1];
        let srcs = &non_flags[..non_flags.len() - 1];
        if has_host_target_prefix(dst, true) && srcs.iter().any(|s| has_build_prefix(s, true)) {
            return Some(format!(
                "{head} copies BUILD_PREFIX artifact into PREFIX/SP_DIR"
            ));
        }
        return None;
    }

    if !POSIX_TRANSFER_CMDS.contains(&head.as_str()) {
        return None;
    }
    let mut target_dir = String::new();
    let mut non_flags: Vec<&str> = Vec::new();
    let mut i = 1usize;
    while i < words.len() {
        let t = words[i].text.as_str();
        if (t == "-t" || t == "--target-directory") && i + 1 < words.len() {
            target_dir = words[i + 1].text.clone();
            i += 2;
            continue;
        }
        if let Some(rest) = t.strip_prefix("--target-directory=") {
            target_dir = rest.to_string();
            i += 1;
            continue;
        }
        if matches!(t, "-m" | "-o" | "-g" | "-S") && i + 1 < words.len() {
            i += 2;
            continue;
        }
        if t.starts_with('-') && t != "-" {
            i += 1;
            continue;
        }
        non_flags.push(t);
        i += 1;
    }

    if !target_dir.is_empty() {
        if has_host_target_prefix(&target_dir, false)
            && non_flags.iter().any(|s| has_build_prefix(s, false))
        {
            return Some(format!(
                "{head} transfers BUILD_PREFIX artifact into PREFIX/SP_DIR"
            ));
        }
        return None;
    }
    if non_flags.len() < 2 {
        return None;
    }
    let dst = non_flags[non_flags.len() - 1];
    let srcs = &non_flags[..non_flags.len() - 1];
    if has_host_target_prefix(dst, false) && srcs.iter().any(|s| has_build_prefix(s, false)) {
        return Some(format!(
            "{head} transfers BUILD_PREFIX artifact into PREFIX/SP_DIR"
        ));
    }
    None
}

fn update_posix_set_flags(words: &[Tok], mut errexit_on: bool, mut pipefail_on: bool) -> (bool, bool) {
    let mut i = 1usize;
    while i < words.len() {
        let arg = words[i].text.as_str();
        if arg == "--" {
            break;
        }
        if arg == "-o" && i + 1 < words.len() {
            match words[i + 1].text.as_str() {
                "pipefail" => pipefail_on = true,
                "errexit" => errexit_on = true,
                _ => {}
            }
            i += 2;
            continue;
        }
        if arg == "+o" && i + 1 < words.len() {
            match words[i + 1].text.as_str() {
                "pipefail" => pipefail_on = false,
                "errexit" => errexit_on = false,
                _ => {}
            }
            i += 2;
            continue;
        }
        if arg.starts_with('-') && arg.len() > 1 && !arg.starts_with("--") {
            let flags = &arg[1..];
            if flags.contains('e') {
                errexit_on = true;
            }
            if flags.ends_with('o') && i + 1 < words.len() {
                match words[i + 1].text.as_str() {
                    "pipefail" => pipefail_on = true,
                    "errexit" => errexit_on = true,
                    _ => {}
                }
                i += 2;
                continue;
            }
        } else if arg.starts_with('+') && arg.len() > 1 {
            let flags = &arg[1..];
            if flags.contains('e') {
                errexit_on = false;
            }
            if flags.ends_with('o') && i + 1 < words.len() {
                match words[i + 1].text.as_str() {
                    "pipefail" => pipefail_on = false,
                    "errexit" => errexit_on = false,
                    _ => {}
                }
                i += 2;
                continue;
            }
        }
        i += 1;
    }
    (errexit_on, pipefail_on)
}

fn is_posix_primary_build_cmd(words: &[Tok]) -> bool {
    let Some(first) = words.first() else {
        return false;
    };
    let head = cmd_basename(&first.text, false).to_ascii_lowercase();
    if POSIX_PRIMARY_BUILD_CMDS.contains(&head.as_str()) {
        return true;
    }
    if is_python_invoker(&first.text, false) {
        let args_low: Vec<String> = words
            .iter()
            .skip(1)
            .map(|w| w.text.to_ascii_lowercase())
            .collect();
        let mod_name = extract_python_m_module(&args_low);
        if mod_name == "pip" || mod_name == "pytest" {
            return true;
        }
    }
    false
}

fn is_pure_infallible_assign(cmd: &Cmd) -> bool {
    if !cmd.redirs.is_empty() {
        return false;
    }
    if cmd.words.is_empty() && !cmd.env_assigns.is_empty() {
        return cmd
            .env_assigns
            .iter()
            .all(|t| !t.expandable.contains("$(") && !t.expandable.contains('`'));
    }
    if let Some(first) = cmd.words.first() {
        if matches!(
            first.text.as_str(),
            "export" | "local" | "declare" | "typeset" | "readonly"
        ) {
            if cmd.words.len() <= 1 {
                return false;
            }
            for tok in cmd.words.iter().skip(1) {
                if tok.text.starts_with('-') {
                    continue;
                }
                if tok.expandable.contains("$(") || tok.expandable.contains('`') {
                    return false;
                }
            }
            return true;
        }
    }
    false
}

fn analyze_posix_script(
    script_name: &str,
    content: &str,
    allow_network: bool,
    depth: usize,
    base_line: i64,
) -> Vec<Violation> {
    let mut violations: Vec<Violation> = Vec::new();
    let cmds = tokenize_posix(content);
    let mut errexit_on = if depth == 0 {
        parse_shebang_errexit(content)
    } else {
        true
    };
    let mut pipefail_on = false;
    let mut goproxy_off = false;
    let mut created_fifos: BTreeSet<String> = BTreeSet::new();
    let mut fifo_bg_seen: BTreeSet<String> = BTreeSet::new();
    let mut fifo_flagged: BTreeSet<String> = BTreeSet::new();

    let mut statement_count = 0usize;
    let mut first_unguarded: Option<(i64, String)> = None;

    let push_v = |violations: &mut Vec<Violation>,
                  plane: &'static str,
                  line_no: i64,
                  cmd_s: &str,
                  detail: String| {
        violations.push(Violation {
            plane,
            reason_code: plane_reason_code(plane),
            script: script_name.to_string(),
            line_no: base_line + line_no,
            command: cmd_s.to_string(),
            detail,
        });
    };

    let num_cmds = cmds.len();
    for (idx, cmd) in cmds.iter().enumerate() {
        let cmd_summary = format_cmd_summary(&cmd.words, &cmd.env_assigns);

        let mut cmd_goproxy_off = goproxy_off;
        for asgn in &cmd.env_assigns {
            if let Some(eq) = asgn.text.find('=') {
                if &asgn.text[..eq] == "GOPROXY" {
                    let val = asgn.text[eq + 1..].trim().to_ascii_lowercase();
                    if cmd.words.is_empty() {
                        goproxy_off = val == "off";
                    }
                    cmd_goproxy_off = val == "off";
                }
            }
        }
        if cmd.words.first().map(|t| t.text.as_str()) == Some("export") {
            for tok in cmd.words.iter().skip(1) {
                if let Some(eq) = tok.text.find('=') {
                    if &tok.text[..eq] == "GOPROXY" {
                        goproxy_off = tok.text[eq + 1..].trim().eq_ignore_ascii_case("off");
                        cmd_goproxy_off = goproxy_off;
                    }
                }
            }
        }

        if depth < MAX_EMBEDDED_DEPTH {
            for tok in cmd.env_assigns.iter().chain(cmd.words.iter()) {
                for snippet in extract_dollar_paren_snippets(&tok.expandable) {
                    let sub_v = analyze_posix_script(
                        script_name,
                        &snippet,
                        allow_network,
                        depth + 1,
                        base_line + tok.line_no - 1,
                    );
                    violations.extend(sub_v);
                }
            }
        }

        let all_raw_texts: Vec<String> = cmd
            .env_assigns
            .iter()
            .chain(cmd.words.iter())
            .map(|t| t.text.clone())
            .collect();
        if let Some(detail) = check_rpath_tokens(&all_raw_texts, false) {
            push_v(&mut violations, PLANE_PREFIX, cmd.line_no, &cmd_summary, detail);
        }

        let mut start_word = 0usize;
        while cmd.words.len().saturating_sub(start_word) > 1
            && matches!(
                cmd.words[start_word].text.as_str(),
                "exec" | "command" | "builtin" | "time"
            )
        {
            start_word += 1;
        }
        let eff_words = &cmd.words[start_word..];
        let head_raw = eff_words.first().map(|w| w.text.as_str()).unwrap_or("");
        let head_base = if head_raw.is_empty() {
            String::new()
        } else {
            cmd_basename(head_raw, false)
        };

        // Plane 1: CWE-78 and secret hygiene
        if head_base == "eval" {
            push_v(
                &mut violations,
                PLANE_CWE78,
                cmd.line_no,
                &cmd_summary,
                "posix eval executes dynamic shell code (CWE-78)".to_string(),
            );
        } else if head_base == "rm" {
            if let Some(detail) = check_posix_rm_destructive(eff_words) {
                push_v(&mut violations, PLANE_CWE78, cmd.line_no, &cmd_summary, detail);
            }
        } else if head_base == "printenv" {
            let non_flag_args: Vec<&str> = eff_words
                .iter()
                .skip(1)
                .map(|w| w.text.as_str())
                .filter(|t| !t.starts_with('-'))
                .collect();
            if non_flag_args.is_empty() {
                push_v(
                    &mut violations,
                    PLANE_CWE78,
                    cmd.line_no,
                    &cmd_summary,
                    "standalone printenv dumps full process environment".to_string(),
                );
            } else {
                for var_arg in non_flag_args {
                    if is_secret_var_name(var_arg) {
                        push_v(
                            &mut violations,
                            PLANE_CWE78,
                            cmd.line_no,
                            &cmd_summary,
                            format!("printenv exposes sensitive environment variable {var_arg}"),
                        );
                        break;
                    }
                }
            }
        } else if head_base == "env" {
            if is_bare_posix_env(eff_words) {
                push_v(
                    &mut violations,
                    PLANE_CWE78,
                    cmd.line_no,
                    &cmd_summary,
                    "bare env dumps full process environment".to_string(),
                );
            }
        } else if head_base == "echo" || head_base == "printf" {
            for arg_tok in eff_words.iter().skip(1) {
                let mut secret_hit: Option<String> = None;
                for vname in extract_var_names(&arg_tok.expandable, false) {
                    if is_secret_var_name(&vname) {
                        secret_hit = Some(vname);
                        break;
                    }
                }
                if let Some(vname) = secret_hit {
                    push_v(
                        &mut violations,
                        PLANE_CWE78,
                        cmd.line_no,
                        &cmd_summary,
                        format!("echoing sensitive environment variable {vname}"),
                    );
                    break;
                }
            }
        }

        // Plane 2: Offline network hermeticity
        if !allow_network && !eff_words.is_empty() {
            if let Some(detail) = check_network_command(eff_words, false, cmd_goproxy_off) {
                push_v(&mut violations, PLANE_NETWORK, cmd.line_no, &cmd_summary, detail);
            }
        }

        // Plane 3: Pipe deadlock & buffered runner
        if head_base == "conda" && eff_words.len() >= 2 {
            let sub_args: Vec<String> = eff_words.iter().skip(1).map(|w| w.text.clone()).collect();
            let sub_low: Vec<String> = sub_args.iter().map(|a| a.to_ascii_lowercase()).collect();
            if first_non_flag(&sub_low) == "run"
                && !sub_args.iter().any(|a| a == "--no-capture-output")
            {
                push_v(
                    &mut violations,
                    PLANE_PIPE,
                    cmd.line_no,
                    &cmd_summary,
                    "conda run without --no-capture-output risks buffered pipe deadlock"
                        .to_string(),
                );
            }
        }

        if head_base == "mkfifo" {
            let mut k = 1usize;
            while k < eff_words.len() {
                let a = eff_words[k].text.as_str();
                if (a == "-m" || a == "--mode") && k + 1 < eff_words.len() {
                    k += 2;
                    continue;
                }
                if a.starts_with('-') {
                    k += 1;
                    continue;
                }
                created_fifos.insert(a.to_string());
                k += 1;
            }
        } else if !created_fifos.is_empty() && !FIFO_IGNORE_CMDS.contains(&head_base.as_str()) {
            let fifos_snapshot: Vec<String> = created_fifos.iter().cloned().collect();
            for fifo in fifos_snapshot {
                let mut reads = false;
                let mut writes = false;
                let mut bidir = false;
                let mut used_arg = false;
                for (rop, rtarget) in &cmd.redirs {
                    if rtarget == &fifo {
                        if rop.contains("<>") {
                            bidir = true;
                        } else if rop.contains('<') {
                            reads = true;
                        } else if rop.contains('>') {
                            writes = true;
                        }
                    }
                }
                for wtok in eff_words.iter().skip(1) {
                    if wtok.text == fifo {
                        used_arg = true;
                    }
                }
                if !(bidir || reads || writes || used_arg) {
                    continue;
                }
                if (bidir || (reads && writes)) && !cmd.backgrounded {
                    if !fifo_flagged.contains(&fifo) {
                        fifo_flagged.insert(fifo.clone());
                        push_v(
                            &mut violations,
                            PLANE_PIPE,
                            cmd.line_no,
                            &cmd_summary,
                            format!("single-process bidirectional open on FIFO {fifo} without &"),
                        );
                    }
                } else if cmd.backgrounded {
                    fifo_bg_seen.insert(fifo);
                } else if !fifo_bg_seen.contains(&fifo) && !fifo_flagged.contains(&fifo) {
                    fifo_flagged.insert(fifo.clone());
                    push_v(
                        &mut violations,
                        PLANE_PIPE,
                        cmd.line_no,
                        &cmd_summary,
                        format!("synchronous FIFO open on {fifo} without background peer (&)"),
                    );
                }
            }
        }

        if let Some(first_tok) = eff_words.first() {
            if is_python_invoker(&first_tok.text, false) {
                let mut py_snippets: Vec<String> = Vec::new();
                if let Some(c_code) = extract_python_c_code(eff_words) {
                    py_snippets.push(c_code);
                }
                py_snippets.extend(cmd.heredocs.iter().cloned());
                for py_code in py_snippets {
                    if inline_python_has_wait_pipe_deadlock(&py_code) {
                        push_v(
                            &mut violations,
                            PLANE_PIPE,
                            cmd.line_no,
                            &cmd_summary,
                            "inline Python calls .wait() before draining piped stdout/stderr"
                                .to_string(),
                        );
                        break;
                    }
                }
            }
        }

        // Plane 4a: BUILD_PREFIX transfer leak
        if !eff_words.is_empty() {
            if let Some(detail) = check_transfer_prefix_leak(eff_words, false) {
                push_v(&mut violations, PLANE_PREFIX, cmd.line_no, &cmd_summary, detail);
            }
        }

        // Plane 5: Fail-closed exit discipline (top-level only)
        if depth == 0 {
            if head_base == "set" {
                let updated = update_posix_set_flags(eff_words, errexit_on, pipefail_on);
                errexit_on = updated.0;
                pipefail_on = updated.1;
            } else {
                if (cmd.sep_after == "|" || cmd.sep_after == "|&")
                    && cmd.sep_before != "|"
                    && cmd.sep_before != "|&"
                    && !cmd.in_cond
                    && !pipefail_on
                {
                    push_v(
                        &mut violations,
                        PLANE_EXIT,
                        cmd.line_no,
                        &cmd_summary,
                        "unguarded posix pipeline without set -o pipefail".to_string(),
                    );
                }

                if cmd.sep_after == "||" && is_posix_primary_build_cmd(eff_words) {
                    if let Some(nxt_cmd) = cmds.get(idx + 1) {
                        if let Some(nxt_head) = nxt_cmd.words.first() {
                            if nxt_head.text == "true" || nxt_head.text == ":" {
                                push_v(
                                    &mut violations,
                                    PLANE_EXIT,
                                    cmd.line_no,
                                    &cmd_summary,
                                    "primary build/install command masked by || true".to_string(),
                                );
                            }
                        }
                    }
                }

                let is_stmt_start =
                    !matches!(cmd.sep_before.as_str(), "&&" | "||" | "|" | "|&");
                if is_stmt_start && !is_pure_infallible_assign(cmd) {
                    statement_count += 1;
                    let mut end_idx = idx;
                    while end_idx < num_cmds
                        && matches!(
                            cmds[end_idx].sep_after.as_str(),
                            "|" | "|&" | "&&" | "||"
                        )
                    {
                        end_idx += 1;
                    }
                    let mut chain_guarded = errexit_on || cmd.in_cond || cmd.negated;
                    if !chain_guarded && end_idx > idx {
                        if let Some(last_cmd) = cmds.get(end_idx) {
                            if last_cmd.sep_before == "||" {
                                if let Some(lh) = last_cmd.words.first() {
                                    if lh.text == "exit" || lh.text == "return" {
                                        chain_guarded = true;
                                    }
                                }
                            }
                        }
                    }
                    if !chain_guarded && first_unguarded.is_none() {
                        first_unguarded = Some((cmd.line_no, cmd_summary));
                    }
                }
            }
        }
    }

    if depth == 0 && statement_count >= 2 {
        if let Some((ln, cmd_s)) = first_unguarded {
            push_v(
                &mut violations,
                PLANE_EXIT,
                ln,
                &cmd_s,
                "multi-command posix script lacks set -e fail-fast discipline".to_string(),
            );
        }
    }

    violations
}

// ---------------------------------------------------------------------------
// Windows BAT tokenizer & analyzer (O(N), zero-regex)
// ---------------------------------------------------------------------------

fn join_bat_continuations(content: &str) -> Vec<(i64, String)> {
    let text = content.replace("\r\n", "\n").replace('\r', "\n");
    let raw_lines: Vec<&str> = text.split('\n').collect();
    let mut logical: Vec<(i64, String)> = Vec::new();
    let mut i = 0usize;
    let n = raw_lines.len();
    while i < n {
        let start_ln = (i + 1) as i64;
        let mut cur = raw_lines[i].to_string();
        while i + 1 < n {
            let trimmed = cur.trim_end_matches([' ', '\t']);
            if !trimmed.ends_with('^') {
                break;
            }
            let carets = trimmed.chars().rev().take_while(|&c| c == '^').count();
            if carets % 2 == 0 {
                break;
            }
            i += 1;
            let without_caret = &trimmed[..trimmed.len() - 1];
            cur = format!("{without_caret}{}", raw_lines[i]);
        }
        logical.push((start_ln, cur));
        i += 1;
    }
    logical
}

fn split_bat_line_segments(line: &str) -> Vec<(String, String)> {
    let mut segs: Vec<(String, String)> = Vec::new();
    let chars: Vec<char> = line.chars().collect();
    let n = chars.len();
    let mut cur = String::new();
    let mut in_dq = false;
    let mut i = 0usize;
    while i < n {
        let ch = chars[i];
        if ch == '^' && !in_dq && i + 1 < n {
            cur.push(ch);
            cur.push(chars[i + 1]);
            i += 2;
            continue;
        }
        if ch == '"' {
            in_dq = !in_dq;
            cur.push(ch);
            i += 1;
            continue;
        }
        if !in_dq {
            if i + 1 < n && ((ch == '&' && chars[i + 1] == '&') || (ch == '|' && chars[i + 1] == '|')) {
                let op: String = [ch, chars[i + 1]].iter().collect();
                segs.push((std::mem::take(&mut cur), op));
                i += 2;
                continue;
            }
            if ch == '&' || ch == '|' {
                segs.push((std::mem::take(&mut cur), ch.to_string()));
                i += 1;
                continue;
            }
        }
        cur.push(ch);
        i += 1;
    }
    if !cur.trim().is_empty() || !segs.is_empty() {
        segs.push((cur, String::new()));
    }
    segs
}

fn tokenize_bat_segment(seg: &str, line_no: i64) -> Vec<Tok> {
    let mut words: Vec<Tok> = Vec::new();
    let mut s = seg.trim();
    if let Some(rest) = s.strip_prefix('@') {
        s = rest.trim_start();
    }
    if s.is_empty() || s.starts_with("::") || s.starts_with(':') {
        return words;
    }
    let low_s = s.to_ascii_lowercase();
    if low_s == "rem" || low_s.starts_with("rem ") || low_s.starts_with("rem\t") {
        return words;
    }

    let chars: Vec<char> = s.chars().collect();
    let n = chars.len();
    let mut i = 0usize;
    while i < n {
        while i < n && (chars[i] == ' ' || chars[i] == '\t') {
            i += 1;
        }
        if i >= n {
            break;
        }
        let mut buf = String::new();
        let mut has_dq = false;
        let mut has_unq = false;
        while i < n && chars[i] != ' ' && chars[i] != '\t' {
            let c = chars[i];
            if c == '^' && i + 1 < n {
                buf.push(chars[i + 1]);
                has_unq = true;
                i += 2;
                continue;
            }
            if c == '"' {
                has_dq = true;
                i += 1;
                while i < n && chars[i] != '"' {
                    buf.push(chars[i]);
                    i += 1;
                }
                if i < n && chars[i] == '"' {
                    i += 1;
                }
                continue;
            }
            has_unq = true;
            buf.push(c);
            i += 1;
        }
        if !buf.is_empty() {
            words.push(Tok {
                expandable: buf.clone(),
                text: buf,
                quoted: has_dq && !has_unq,
                single_quoted: false,
                line_no,
            });
        }
    }
    words
}

fn tokenize_bat(content: &str) -> Vec<Cmd> {
    let mut cmds: Vec<Cmd> = Vec::new();
    for (ln, raw_line) in join_bat_continuations(content) {
        let stripped = raw_line.trim();
        if stripped.is_empty() || stripped.starts_with("::") {
            continue;
        }
        let no_at = match stripped.strip_prefix('@') {
            Some(r) => r.trim_start(),
            None => stripped,
        };
        let low = no_at.to_ascii_lowercase();
        if low == "rem" || low.starts_with("rem ") || low.starts_with("rem\t") || no_at.starts_with(':') {
            continue;
        }

        let segs = split_bat_line_segments(&raw_line);
        let mut prev_sep = String::new();
        for (seg_text, sep_after) in segs {
            let words = tokenize_bat_segment(&seg_text, ln);
            if words.is_empty() {
                let seg_clean = seg_text
                    .trim()
                    .trim_start_matches('@')
                    .trim_start()
                    .to_ascii_lowercase();
                if seg_clean == "rem"
                    || seg_clean.starts_with("rem ")
                    || seg_clean.starts_with("rem\t")
                {
                    break;
                }
                prev_sep = sep_after;
                continue;
            }
            let mut c = Cmd::new(ln, false, prev_sep);
            c.words = words;
            c.sep_after = sep_after.clone();
            cmds.push(c);
            prev_sep = sep_after;
        }
    }
    cmds
}

fn is_bat_errorlevel_exit_guard(cmds: &[Cmd], idx: usize) -> bool {
    let Some(cmd) = cmds.get(idx) else {
        return false;
    };
    let words = &cmd.words;
    let lows: Vec<String> = words.iter().map(|w| w.text.to_ascii_lowercase()).collect();
    if lows.first().map(String::as_str) != Some("if") {
        return false;
    }
    if !lows.iter().any(|w| w.contains("errorlevel")) {
        return false;
    }
    for (pos, w) in lows.iter().enumerate() {
        if w.contains("errorlevel") && pos > 0 && lows[pos - 1] == "not" {
            return false;
        }
    }
    let has_eq0 = lows.iter().any(|w| w == "equ" || w == "==" || w == "==0");
    if has_eq0 && !lows.iter().any(|w| w == "neq") {
        let joined = lows.join(" ");
        if joined.contains("equ 0") || joined.contains("== 0") || joined.contains("==0") {
            return false;
        }
    }

    for w in words {
        let stripped = w.text.trim_start_matches('(').trim_end_matches(')');
        if !stripped.is_empty() && cmd_basename(stripped, true) == "exit" {
            return true;
        }
    }

    let mut depth: i32 = 0;
    for tok in words {
        if !tok.quoted {
            for ch in tok.text.chars() {
                if ch == '(' {
                    depth += 1;
                } else if ch == ')' {
                    depth -= 1;
                    if depth < 0 {
                        return false;
                    }
                }
            }
        }
    }
    if depth <= 0 {
        return false;
    }

    for c in cmds.iter().skip(idx + 1) {
        if c.words.is_empty() {
            continue;
        }
        let mut head_tok = String::new();
        let mut depth_at_head = depth;
        for tok in &c.words {
            if !tok.quoted && tok.text.chars().all(|ch| ch == '(') {
                depth_at_head += tok.text.chars().count() as i32;
                continue;
            }
            let mut raw = tok.text.as_str();
            if !tok.quoted {
                while let Some(rest) = raw.strip_prefix('(') {
                    depth_at_head += 1;
                    raw = rest;
                }
                raw = raw.trim_end_matches(')');
            }
            head_tok = raw.to_string();
            break;
        }

        if !head_tok.is_empty() && depth_at_head == 1 && cmd_basename(&head_tok, true) == "exit" {
            return true;
        }

        for tok in &c.words {
            if !tok.quoted {
                for ch in tok.text.chars() {
                    if ch == '(' {
                        depth += 1;
                    } else if ch == ')' {
                        depth -= 1;
                        if depth == 0 {
                            return false;
                        }
                    }
                }
            }
        }
    }
    false
}

fn is_bat_primary_build_cmd(words: &[Tok]) -> bool {
    let Some(first) = words.first() else {
        return false;
    };
    let head = cmd_basename(&first.text, true);
    if head == "call" && words.len() > 1 {
        return is_bat_primary_build_cmd(&words[1..]);
    }
    if BAT_PRIMARY_BUILD_CMDS.contains(&head.as_str()) {
        return true;
    }
    is_python_invoker(&first.text, true) || is_pip_invoker(&first.text, true)
}

fn analyze_bat_script(script_name: &str, content: &str, allow_network: bool) -> Vec<Violation> {
    let mut violations: Vec<Violation> = Vec::new();
    let cmds = tokenize_bat(content);
    let mut goproxy_off = false;

    let push_v = |violations: &mut Vec<Violation>,
                  plane: &'static str,
                  line_no: i64,
                  cmd_s: &str,
                  detail: String| {
        violations.push(Violation {
            plane,
            reason_code: plane_reason_code(plane),
            script: script_name.to_string(),
            line_no,
            command: cmd_s.to_string(),
            detail,
        });
    };

    let num_cmds = cmds.len();
    for (idx, cmd) in cmds.iter().enumerate() {
        let words = &cmd.words;
        if words.is_empty() {
            continue;
        }
        let cmd_summary = format_cmd_summary(words, &[]);
        let head = cmd_basename(&words[0].text, true);

        if head == "set" {
            if words.len() == 1 {
                push_v(
                    &mut violations,
                    PLANE_CWE78,
                    cmd.line_no,
                    &cmd_summary,
                    "bare set dumps full process environment".to_string(),
                );
            } else {
                let joined_assign: String = words
                    .iter()
                    .skip(1)
                    .map(|w| w.text.as_str())
                    .collect::<Vec<_>>()
                    .join(" ");
                if let Some(eq) = joined_assign.find('=') {
                    let k = joined_assign[..eq].trim().trim_matches('"').to_ascii_lowercase();
                    let v = joined_assign[eq + 1..]
                        .trim()
                        .trim_matches('"')
                        .to_ascii_lowercase();
                    if k == "goproxy" {
                        goproxy_off = v == "off";
                    }
                }
            }
        }

        let word_texts: Vec<String> = words.iter().map(|w| w.text.clone()).collect();
        if let Some(detail) = check_rpath_tokens(&word_texts, true) {
            push_v(&mut violations, PLANE_PREFIX, cmd.line_no, &cmd_summary, detail);
        }

        if matches!(head.as_str(), "rmdir" | "rd" | "del") {
            let has_rec = words
                .iter()
                .skip(1)
                .any(|w| w.text.eq_ignore_ascii_case("/s"));
            if has_rec {
                for tok in words.iter().skip(1) {
                    let t = tok.text.trim();
                    if t.starts_with('/') {
                        continue;
                    }
                    let tlow = t.to_ascii_lowercase();
                    if matches!(tlow.as_str(), "\\" | "c:\\" | "c:\\*" | "\\*") {
                        push_v(
                            &mut violations,
                            PLANE_CWE78,
                            cmd.line_no,
                            &cmd_summary,
                            format!("destructive recursive {head} targeting root filesystem"),
                        );
                        break;
                    }
                    if !tok.quoted && t.starts_with('%') && t.ends_with("%\\") {
                        push_v(
                            &mut violations,
                            PLANE_CWE78,
                            cmd.line_no,
                            &cmd_summary,
                            format!("unquoted destructive variable expansion in {head} ({t})"),
                        );
                        break;
                    }
                }
            }
        } else if head == "echo" || head.starts_with("echo.") || head.starts_with("echo:") {
            let mut rest_texts: Vec<String> = words.iter().skip(1).map(|w| w.text.clone()).collect();
            if head.starts_with("echo.") || head.starts_with("echo:") {
                let raw_no_at = words[0].text.trim_start_matches('@');
                let tail: String = raw_no_at.chars().skip(5).collect();
                if !tail.is_empty() {
                    rest_texts.insert(0, tail);
                }
            }
            let is_on_off = rest_texts.len() == 1
                && matches!(
                    rest_texts[0].to_ascii_lowercase().as_str(),
                    "on" | "off"
                );
            if !is_on_off {
                for txt in &rest_texts {
                    let mut secret_hit: Option<String> = None;
                    for vname in extract_var_names(txt, true) {
                        if is_secret_var_name(&vname) {
                            secret_hit = Some(vname);
                            break;
                        }
                    }
                    if let Some(vname) = secret_hit {
                        push_v(
                            &mut violations,
                            PLANE_CWE78,
                            cmd.line_no,
                            &cmd_summary,
                            format!("echoing sensitive environment variable {vname}"),
                        );
                        break;
                    }
                }
            }
        }

        if !allow_network {
            if let Some(detail) = check_network_command(words, true, goproxy_off) {
                push_v(&mut violations, PLANE_NETWORK, cmd.line_no, &cmd_summary, detail);
            }
        }

        if head == "conda" && words.len() >= 2 {
            let sub_low: Vec<String> = words
                .iter()
                .skip(1)
                .map(|w| w.text.to_ascii_lowercase())
                .collect();
            if first_non_flag(&sub_low) == "run"
                && !sub_low.iter().any(|a| a == "--no-capture-output")
            {
                push_v(
                    &mut violations,
                    PLANE_PIPE,
                    cmd.line_no,
                    &cmd_summary,
                    "conda run without --no-capture-output risks buffered pipe deadlock"
                        .to_string(),
                );
            }
        }

        if is_python_invoker(&words[0].text, true) {
            if let Some(c_code) = extract_python_c_code(words) {
                if inline_python_has_wait_pipe_deadlock(&c_code) {
                    push_v(
                        &mut violations,
                        PLANE_PIPE,
                        cmd.line_no,
                        &cmd_summary,
                        "inline Python calls .wait() before draining piped stdout/stderr"
                            .to_string(),
                    );
                }
            }
        }

        if let Some(detail) = check_transfer_prefix_leak(words, true) {
            push_v(&mut violations, PLANE_PREFIX, cmd.line_no, &cmd_summary, detail);
        }

        if is_bat_primary_build_cmd(words) {
            let mut end_idx = idx;
            while end_idx < num_cmds && cmds[end_idx].sep_after == "&&" {
                end_idx += 1;
            }
            let mut guarded = false;
            if let Some(end_cmd) = cmds.get(end_idx) {
                if end_cmd.sep_after == "||" {
                    if let Some(nxt) = cmds.get(end_idx + 1) {
                        if let Some(nw) = nxt.words.first() {
                            if cmd_basename(&nw.text, true) == "exit" {
                                guarded = true;
                            }
                        }
                    }
                }
            }
            if !guarded && is_bat_errorlevel_exit_guard(&cmds, end_idx + 1) {
                guarded = true;
            }
            if !guarded {
                push_v(
                    &mut violations,
                    PLANE_EXIT,
                    cmd.line_no,
                    &cmd_summary,
                    "bat primary build command not followed by errorlevel exit guard".to_string(),
                );
            }
        }
    }

    violations
}

// ---------------------------------------------------------------------------
// Public worker handler
// ---------------------------------------------------------------------------

fn finalize_script_receipt(mut base: BTreeMap<String, JsonVal>) -> JsonVal {
    base.insert("ok".to_string(), JsonVal::Bool(true));
    let digest = sha256_hex(to_canonical_json(&JsonVal::Obj(base.clone())).as_bytes());
    base.insert("receipt_sha256".to_string(), JsonVal::Str(digest));
    JsonVal::Obj(base)
}

pub fn handle_prove_script(obj: &BTreeMap<String, JsonVal>) -> JsonVal {
    let allow_network = as_bool(obj, "allow_network", false);
    let raw_scripts = as_arr(obj, "scripts");

    let mut clean_scripts_json: Vec<JsonVal> = Vec::with_capacity(raw_scripts.len());
    let mut parsed_scripts: Vec<(String, &'static str, String)> =
        Vec::with_capacity(raw_scripts.len());

    for (idx, item) in raw_scripts.iter().enumerate() {
        let JsonVal::Obj(sm) = item else {
            continue;
        };
        let raw_name = as_str(sm, "name");
        let name = if raw_name.is_empty() {
            format!("script_{idx}")
        } else {
            raw_name.to_string()
        };
        let content = as_str(sm, "content").to_string();
        let raw_dial = as_str(sm, "dialect");
        let dial = detect_dialect(if raw_dial.is_empty() { "auto" } else { raw_dial }, &name, &content);

        let mut entry = BTreeMap::new();
        entry.insert("content".to_string(), JsonVal::Str(content.clone()));
        entry.insert("dialect".to_string(), JsonVal::Str(dial.to_string()));
        entry.insert("name".to_string(), JsonVal::Str(name.clone()));
        clean_scripts_json.push(JsonVal::Obj(entry));
        parsed_scripts.push((name, dial, content));
    }

    let mut canon = BTreeMap::new();
    canon.insert(
        "allow_network".to_string(),
        JsonVal::Bool(allow_network),
    );
    canon.insert("cmd".to_string(), JsonVal::Str("prove_script".to_string()));
    canon.insert("scripts".to_string(), JsonVal::Arr(clean_scripts_json));
    let input_sha256 = sha256_hex(to_canonical_json(&JsonVal::Obj(canon)).as_bytes());

    let mut script_names: Vec<JsonVal> = Vec::with_capacity(parsed_scripts.len());
    let mut all_violations: Vec<Violation> = Vec::new();
    for (name, dial, content) in &parsed_scripts {
        script_names.push(JsonVal::Str(name.clone()));
        if content.len() > MAX_SCRIPT_BYTES {
            let mut witness = BTreeMap::new();
            witness.insert("allow_network".to_string(), JsonVal::Bool(allow_network));
            witness.insert(
                "max_script_bytes".to_string(),
                JsonVal::Int(MAX_SCRIPT_BYTES as i64),
            );
            witness.insert("oversized_script".to_string(), JsonVal::Str(name.clone()));
            witness.insert("scripts".to_string(), JsonVal::Arr(script_names));

            let mut resp = BTreeMap::new();
            resp.insert(
                "schema_version".to_string(),
                JsonVal::Str(RECEIPT_SCHEMA_VERSION.to_string()),
            );
            resp.insert("input_sha256".to_string(), JsonVal::Str(input_sha256));
            resp.insert("verdict".to_string(), JsonVal::Str("BLACK".to_string()));
            resp.insert(
                "reason_code".to_string(),
                JsonVal::Str("BLACK_SCRIPT_SIZE_EXCEEDED".to_string()),
            );
            resp.insert(
                "scripts_checked".to_string(),
                JsonVal::Int(parsed_scripts.len() as i64),
            );
            resp.insert("violations".to_string(), JsonVal::Arr(Vec::new()));
            resp.insert("witness".to_string(), JsonVal::Obj(witness));
            return finalize_script_receipt(resp);
        }
        if *dial == "bat" {
            all_violations.extend(analyze_bat_script(name, content, allow_network));
        } else {
            all_violations.extend(analyze_posix_script(name, content, allow_network, 0, 0));
        }
    }

    all_violations.sort_by(|a, b| {
        (
            plane_priority(a.plane),
            &a.script,
            a.line_no,
            &a.command,
            &a.detail,
        )
            .cmp(&(
                plane_priority(b.plane),
                &b.script,
                b.line_no,
                &b.command,
                &b.detail,
            ))
    });

    let mut deduped: Vec<Violation> = Vec::with_capacity(all_violations.len());
    let mut seen: BTreeSet<(&'static str, String, i64, String, String)> = BTreeSet::new();
    for v in all_violations {
        let key = (
            v.plane,
            v.script.clone(),
            v.line_no,
            v.command.clone(),
            v.detail.clone(),
        );
        if seen.insert(key) {
            deduped.push(v);
        }
    }

    let planes_checked: Vec<JsonVal> = ALL_PLANES
        .iter()
        .filter(|&&p| !(allow_network && p == PLANE_NETWORK))
        .map(|&p| JsonVal::Str(p.to_string()))
        .collect();

    let mut violated_planes: Vec<String> = Vec::new();
    for v in &deduped {
        if !violated_planes.iter().any(|p| p == v.plane) {
            violated_planes.push(v.plane.to_string());
        }
    }

    let (verdict, reason_code) = match deduped.first() {
        Some(v) => ("BLACK", v.reason_code),
        None => ("WHITE", "WHITE_SCRIPT_HERMETIC"),
    };

    let mut witness = BTreeMap::new();
    witness.insert("allow_network".to_string(), JsonVal::Bool(allow_network));
    witness.insert("planes_checked".to_string(), JsonVal::Arr(planes_checked));
    witness.insert("scripts".to_string(), JsonVal::Arr(script_names));
    witness.insert(
        "violated_planes".to_string(),
        JsonVal::Arr(violated_planes.into_iter().map(JsonVal::Str).collect()),
    );
    witness.insert(
        "violation_count".to_string(),
        JsonVal::Int(deduped.len() as i64),
    );

    let mut resp = BTreeMap::new();
    resp.insert(
        "schema_version".to_string(),
        JsonVal::Str(RECEIPT_SCHEMA_VERSION.to_string()),
    );
    resp.insert("input_sha256".to_string(), JsonVal::Str(input_sha256));
    resp.insert("verdict".to_string(), JsonVal::Str(verdict.to_string()));
    resp.insert(
        "reason_code".to_string(),
        JsonVal::Str(reason_code.to_string()),
    );
    resp.insert(
        "scripts_checked".to_string(),
        JsonVal::Int(parsed_scripts.len() as i64),
    );
    resp.insert(
        "violations".to_string(),
        JsonVal::Arr(deduped.iter().map(Violation::to_json).collect()),
    );
    resp.insert("witness".to_string(), JsonVal::Obj(witness));
    finalize_script_receipt(resp)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_req(name: &str, dialect: &str, content: &str, allow_network: bool) -> BTreeMap<String, JsonVal> {
        let mut s = BTreeMap::new();
        s.insert("name".to_string(), JsonVal::Str(name.to_string()));
        s.insert("dialect".to_string(), JsonVal::Str(dialect.to_string()));
        s.insert("content".to_string(), JsonVal::Str(content.to_string()));

        let mut req = BTreeMap::new();
        req.insert("cmd".to_string(), JsonVal::Str("prove_script".to_string()));
        req.insert("allow_network".to_string(), JsonVal::Bool(allow_network));
        req.insert("scripts".to_string(), JsonVal::Arr(vec![JsonVal::Obj(s)]));
        req
    }

    fn get_str_field<'a>(val: &'a JsonVal, key: &str) -> &'a str {
        match val {
            JsonVal::Obj(m) => as_str(m, key),
            _ => "",
        }
    }

    #[test]
    fn clean_posix_script_is_white() {
        let script = "#!/usr/bin/env bash\nset -euo pipefail\n$BUILD_PREFIX/bin/cmake -S . -B build -DCMAKE_INSTALL_PREFIX=$PREFIX\ncmake --build build | tee build.log\n$PYTHON -m pip install . --no-deps --no-build-isolation\n";
        let resp = handle_prove_script(&make_req("build.sh", "posix", script, false));
        assert_eq!(get_str_field(&resp, "verdict"), "WHITE");
        assert_eq!(get_str_field(&resp, "reason_code"), "WHITE_SCRIPT_HERMETIC");
    }

    #[test]
    fn eval_and_secret_echo_fail_plane1() {
        let script = "set -euo pipefail\neval \"$CMD\"\n";
        let resp = handle_prove_script(&make_req("build.sh", "posix", script, false));
        assert_eq!(get_str_field(&resp, "verdict"), "BLACK");
        assert_eq!(
            get_str_field(&resp, "reason_code"),
            "BLACK_SCRIPT_UNSAFE_EVAL_OR_SECRET"
        );

        let secret = "set -euo pipefail\necho \"$MY_API_KEY\"\n";
        let resp2 = handle_prove_script(&make_req("build.sh", "posix", secret, false));
        assert_eq!(
            get_str_field(&resp2, "reason_code"),
            "BLACK_SCRIPT_UNSAFE_EVAL_OR_SECRET"
        );
    }

    #[test]
    fn network_egress_and_allow_network_override() {
        let script = "set -euo pipefail\ncurl -fsSL https://example.com/a.tar.gz -o a.tar.gz\n";
        let blocked = handle_prove_script(&make_req("build.sh", "posix", script, false));
        assert_eq!(
            get_str_field(&blocked, "reason_code"),
            "BLACK_SCRIPT_NETWORK_EGRESS"
        );
        let allowed = handle_prove_script(&make_req("build.sh", "posix", script, true));
        assert_eq!(get_str_field(&allowed, "verdict"), "WHITE");
    }

    #[test]
    fn pipe_deadlock_and_rpath_leak_and_fail_open() {
        let conda_run = "set -euo pipefail\nconda run -n env pytest\n";
        let r1 = handle_prove_script(&make_req("build.sh", "posix", conda_run, false));
        assert_eq!(
            get_str_field(&r1, "reason_code"),
            "BLACK_SCRIPT_PIPE_DEADLOCK_RISK"
        );

        let leak = "set -euo pipefail\ncp $BUILD_PREFIX/lib/libfoo.so $PREFIX/lib/\n";
        let r2 = handle_prove_script(&make_req("build.sh", "posix", leak, false));
        assert_eq!(
            get_str_field(&r2, "reason_code"),
            "BLACK_SCRIPT_BUILD_PREFIX_LEAK"
        );

        let bat_open = "cmake -S . -B build\nninja -C build\n";
        let r3 = handle_prove_script(&make_req("bld.bat", "bat", bat_open, false));
        assert_eq!(get_str_field(&r3, "reason_code"), "BLACK_SCRIPT_FAIL_OPEN");

        let bat_clean = "cmake -S . -B build\nif errorlevel 1 exit 1\nninja -C build || exit /b 1\n";
        let r4 = handle_prove_script(&make_req("bld.bat", "bat", bat_clean, false));
        assert_eq!(get_str_field(&r4, "verdict"), "WHITE");

        let bat_block = "\"%PYTHON%\" -m build --wheel --no-isolation ^\n  -Cbuilddir=builddir\nif errorlevel 1 (\n  type builddir\\meson-logs\\meson-log.txt\n  exit /b 1\n)\n";
        let r5 = handle_prove_script(&make_req("bld.bat", "bat", bat_block, false));
        assert_eq!(get_str_field(&r5, "verdict"), "WHITE");

        let bat_else_trap = "\"%PYTHON%\" -m build --wheel --no-isolation\nif errorlevel 1 (\n  echo failed\n) else (\n  exit /b 1\n)\n";
        let r6 = handle_prove_script(&make_req("bld.bat", "bat", bat_else_trap, false));
        assert_eq!(get_str_field(&r6, "reason_code"), "BLACK_SCRIPT_FAIL_OPEN");
    }
}
