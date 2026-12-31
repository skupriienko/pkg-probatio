//! Dynamic-loader (dlopen/ctypes/LoadLibrary) and RPATH-lattice closure prover (1:1 Python parity).

use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::Read;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Component, Path};

use crate::archive::{
    derive_conda_metadata, format_bomb_hint, load_archive_from_path, strip_dot_slash,
    ArchiveLoadError, DEFAULT_SYS_ALLOWLIST, MAX_ARCHIVE_MEMBERS,
};
use crate::inflate::extract_pyc_zlib_payloads;
use crate::json::{as_arr, as_bool, as_int, as_str, as_str_vec, to_canonical_json, JsonVal};
use crate::payload::{is_escaping_link, is_unsafe_member_path, ArchiveMember};
use crate::sha256::{hex_decode, sha256_hex};

const DEFAULT_MAX_ARCHIVE_BYTES: usize = 536_870_912;
const DEFAULT_MAX_EXPANSION_RATIO: usize = 32;
const HARD_MAX_ARCHIVE_BYTES: usize = 1_073_741_824;
const RECEIPT_SCHEMA_VERSION: &str = "probatio-receipt/v2";
const MAX_PREFIX_SET_SIZE: usize = 32;
const MAX_BINARY_SYMBOLS: usize = 65_536;

const DLOPEN_EXTRA_SYS_ALLOWLIST: &[&str] = &[
    "libc.so",
    "libm.so",
    "libdl.so",
    "libpthread.so",
    "librt.so",
    "libutil.so",
    "libutil.so.1",
    "libresolv.so",
    "libresolv.so.2",
    "libnsl.so.1",
    "ld64.so.2",
    "ld64.so.1",
    "libsystem.dylib",
    "libc.dylib",
    "libm.dylib",
    "libdl.dylib",
    "libpthread.dylib",
    "libresolv.dylib",
    "libutil.dylib",
    "libobjc.a.dylib",
    "libz.1.dylib",
    "corefoundation",
    "foundation",
    "security",
    "systemconfiguration",
    "accelerate",
    "metal",
    "iokit",
    "cfnetwork",
    "user32.dll",
    "shell32.dll",
    "ole32.dll",
    "oleaut32.dll",
    "bcrypt.dll",
    "crypt32.dll",
    "shlwapi.dll",
    "rpcrt4.dll",
    "secur32.dll",
    "psapi.dll",
    "iphlpapi.dll",
    "userenv.dll",
    "dbghelp.dll",
    "version.dll",
    "netapi32.dll",
    "gdi32.dll",
    "comctl32.dll",
    "winhttp.dll",
    "wininet.dll",
    "api-ms-win-crt-runtime-l1-1-0.dll",
    "api-ms-win-crt-heap-l1-1-0.dll",
    "api-ms-win-crt-stdio-l1-1-0.dll",
    "api-ms-win-crt-string-l1-1-0.dll",
    "api-ms-win-crt-math-l1-1-0.dll",
    "api-ms-win-crt-convert-l1-1-0.dll",
    "api-ms-win-crt-locale-l1-1-0.dll",
    "api-ms-win-crt-time-l1-1-0.dll",
    "api-ms-win-crt-filesystem-l1-1-0.dll",
    "api-ms-win-crt-environment-l1-1-0.dll",
    "api-ms-win-crt-utility-l1-1-0.dll",
    "api-ms-win-crt-process-l1-1-0.dll",
    "api-ms-win-crt-conio-l1-1-0.dll",
    "api-ms-win-crt-multibyte-l1-1-0.dll",
];

fn merge_dlopen_sys_allowlist(base: Vec<String>) -> Vec<String> {
    let mut merged = Vec::new();
    let mut seen = BTreeSet::new();
    for item in base.into_iter().chain(
        DEFAULT_SYS_ALLOWLIST
            .iter()
            .chain(DLOPEN_EXTRA_SYS_ALLOWLIST.iter())
            .map(|s| (*s).to_string()),
    ) {
        let low = item.to_ascii_lowercase();
        if !low.is_empty() && seen.insert(low) {
            merged.push(item);
        }
    }
    merged
}

fn is_shipped_test_member(path: &str) -> bool {
    let replaced = path.replace('\\', "/");
    let norm = strip_dot_slash(&replaced).to_ascii_lowercase();
    let segs: Vec<&str> = norm
        .split('/')
        .filter(|s| !s.is_empty() && *s != ".")
        .collect();
    if segs.is_empty() {
        return false;
    }
    if segs[..segs.len() - 1]
        .iter()
        .any(|seg| *seg == "tests" || *seg == "test")
    {
        return true;
    }
    let base = segs[segs.len() - 1];
    if base == "conftest.py" {
        return true;
    }
    if [".py", ".c", ".cc", ".cpp", ".cxx", ".rs"]
        .iter()
        .any(|ext| base.ends_with(ext))
    {
        if base.starts_with("test_") || base.starts_with("tests_") {
            return true;
        }
        let stem = base.rsplit_once('.').map_or(base, |(s, _)| s);
        return stem.ends_with("_test") || stem.ends_with("_tests");
    }
    if base.ends_with(".pyc") {
        let stem = base.split_once('.').map_or(base, |(s, _)| s);
        return stem == "conftest"
            || stem.starts_with("test_")
            || stem.starts_with("tests_")
            || stem.ends_with("_test")
            || stem.ends_with("_tests");
    }
    false
}

// ---------------------------------------------------------------------------
// 4-Level Constant-Folding Lattice
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
enum LatticeVal {
    Bottom,
    Const(String),
    PrefixSet(Vec<String>),
    Top,
}

fn l_prefix_set(items: Vec<String>) -> LatticeVal {
    let uniq: Vec<String> = items
        .into_iter()
        .filter(|s| !s.is_empty())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    if uniq.is_empty() {
        return LatticeVal::Bottom;
    }
    if uniq.len() > MAX_PREFIX_SET_SIZE {
        return LatticeVal::Top;
    }
    if uniq.len() == 1 {
        if let Some(only) = uniq.first() {
            if !only.ends_with('*') {
                return LatticeVal::Const(only.clone());
            }
        }
    }
    LatticeVal::PrefixSet(uniq)
}

fn l_join(a: LatticeVal, b: LatticeVal) -> LatticeVal {
    match (a, b) {
        (LatticeVal::Bottom, x) | (x, LatticeVal::Bottom) => x,
        (LatticeVal::Top, _) | (_, LatticeVal::Top) => LatticeVal::Top,
        (LatticeVal::Const(x), LatticeVal::Const(y)) => {
            if x == y {
                LatticeVal::Const(x)
            } else {
                l_prefix_set(vec![x, y])
            }
        }
        (LatticeVal::Const(x), LatticeVal::PrefixSet(mut ps))
        | (LatticeVal::PrefixSet(mut ps), LatticeVal::Const(x)) => {
            ps.push(x);
            l_prefix_set(ps)
        }
        (LatticeVal::PrefixSet(mut p1), LatticeVal::PrefixSet(p2)) => {
            p1.extend(p2);
            l_prefix_set(p1)
        }
    }
}

fn has_specific_lib_prefix(raw_prefix: &str) -> bool {
    let norm = raw_prefix.replace('\\', "/");
    let base = norm.rsplit('/').next().unwrap_or("");
    if base.is_empty() {
        return false;
    }
    let low = base.to_ascii_lowercase();
    let stem = low.strip_prefix("lib").unwrap_or(&low);
    stem.chars().filter(|c| c.is_alphanumeric()).count() >= 2
}

fn make_dynamic_prefix(raw_prefix: &str) -> LatticeVal {
    if has_specific_lib_prefix(raw_prefix) {
        LatticeVal::PrefixSet(vec![format!("{raw_prefix}*")])
    } else {
        LatticeVal::Top
    }
}

fn l_concat(a: LatticeVal, b: LatticeVal) -> LatticeVal {
    match (a, b) {
        (LatticeVal::Bottom, x) | (x, LatticeVal::Bottom) => x,
        (LatticeVal::Const(x), LatticeVal::Const(y)) => LatticeVal::Const(format!("{x}{y}")),
        (LatticeVal::Const(x), LatticeVal::PrefixSet(ys)) => {
            l_prefix_set(ys.into_iter().map(|y| format!("{x}{y}")).collect())
        }
        (LatticeVal::PrefixSet(xs), LatticeVal::Const(y)) => l_prefix_set(
            xs.into_iter()
                .map(|x| if x.ends_with('*') { x } else { format!("{x}{y}") })
                .collect(),
        ),
        (LatticeVal::Const(x), LatticeVal::Top) => make_dynamic_prefix(&x),
        (LatticeVal::PrefixSet(xs), LatticeVal::Top) => {
            let mut out = Vec::with_capacity(xs.len());
            for p in xs {
                let clean = p.strip_suffix('*').unwrap_or(&p);
                if !has_specific_lib_prefix(clean) {
                    return LatticeVal::Top;
                }
                out.push(format!("{clean}*"));
            }
            l_prefix_set(out)
        }
        (LatticeVal::Top, LatticeVal::Const(y)) => {
            let norm = y.replace('\\', "/");
            if norm.contains('/') {
                let tail = norm.rsplit('/').next().unwrap_or("");
                if is_shared_lib_literal(tail) {
                    return LatticeVal::Const(tail.to_string());
                }
            }
            LatticeVal::Top
        }
        _ => LatticeVal::Top,
    }
}

fn posix_parent(path: &str) -> String {
    let norm = strip_dot_slash(&path.replace('\\', "/")).to_string();
    match norm.rsplit_once('/') {
        Some((p, _)) => p.to_string(),
        None => String::new(),
    }
}

fn posix_join_two(left: &str, right: &str) -> String {
    let r = right.replace('\\', "/");
    if left.is_empty() || r.starts_with('/') {
        return r;
    }
    let l_clean = left.trim_end_matches('/');
    let r_clean = r.trim_start_matches('/');
    if r_clean.is_empty() {
        return l_clean.to_string();
    }
    format!("{l_clean}/{r_clean}")
}

fn l_path_join(a: LatticeVal, b: LatticeVal) -> LatticeVal {
    match (a, b) {
        (LatticeVal::Bottom, x) | (x, LatticeVal::Bottom) => x,
        (LatticeVal::Const(x), LatticeVal::Const(y)) => LatticeVal::Const(posix_join_two(&x, &y)),
        (LatticeVal::Const(x), LatticeVal::PrefixSet(ys)) => {
            l_prefix_set(ys.into_iter().map(|y| posix_join_two(&x, &y)).collect())
        }
        (_, LatticeVal::Const(y)) if is_shared_lib_literal(&y) => LatticeVal::Const(y),
        (_, LatticeVal::PrefixSet(ys)) => LatticeVal::PrefixSet(ys),
        _ => LatticeVal::Top,
    }
}

fn glob_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let mut pi = 0usize;
    let mut ti = 0usize;
    let mut star_idx: Option<usize> = None;
    let mut match_idx = 0usize;
    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_idx = Some(pi);
            match_idx = ti;
            pi += 1;
        } else if let Some(si) = star_idx {
            pi = si + 1;
            match_idx += 1;
            ti = match_idx;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

// ---------------------------------------------------------------------------
// Shared-Library Literal & RPATH Escape Rules
// ---------------------------------------------------------------------------

fn is_valid_lib_char(ch: char) -> bool {
    ch.is_alphanumeric() || matches!(ch, '.' | '_' | '+' | '-')
}

fn is_shared_lib_literal(raw: &str) -> bool {
    let s = raw.trim();
    if s.len() < 4 || s.len() > 256 {
        return false;
    }
    if s.chars().any(|c| {
        matches!(
            c,
            ' ' | '\t' | '\n' | '\r' | '*' | '?' | '<' | '>' | '|' | '\'' | '"' | '%'
        )
    }) {
        return false;
    }
    let norm = s.replace('\\', "/");
    let base = norm.rsplit('/').next().unwrap_or("");
    if base.len() < 4 || base.starts_with('.') {
        return false;
    }
    if !base.chars().all(is_valid_lib_char) {
        return false;
    }
    let low = base.to_ascii_lowercase();
    if low.ends_with(".dylib") && base.len() > 6 {
        return true;
    }
    if low.ends_with(".dll") && base.len() > 4 {
        return true;
    }
    if base.starts_with("lib") {
        if base.ends_with(".so") && base.len() > 6 {
            return true;
        }
        if let Some(idx) = base.find(".so.") {
            if idx > 3 {
                let ver = &base[idx + 4..];
                if !ver.is_empty()
                    && ver.as_bytes().last().is_some_and(u8::is_ascii_digit)
                    && ver.bytes().all(|b| b.is_ascii_digit() || b == b'.')
                    && !ver.contains("..")
                {
                    return true;
                }
            }
        }
    }
    false
}

fn strip_rpath_token(entry: &str) -> Option<&str> {
    for tok in ["${ORIGIN}", "$ORIGIN", "@loader_path", "@executable_path"] {
        if entry == tok {
            return Some("");
        }
        if let Some(rest) = entry.strip_prefix(tok) {
            if let Some(after) = rest.strip_prefix('/').or_else(|| rest.strip_prefix('\\')) {
                return Some(after);
            }
        }
    }
    None
}

fn resolve_rpath_entry(member_path: &str, entry: &str) -> (bool, Option<String>) {
    let norm_member = strip_dot_slash(&member_path.replace('\\', "/")).to_string();
    let parent = posix_parent(&norm_member);
    let base_parts: Vec<String> = parent
        .split('/')
        .filter(|s| !s.is_empty() && *s != ".")
        .map(String::from)
        .collect();

    if let Some(suffix) = strip_rpath_token(entry) {
        let mut parts = base_parts;
        for seg in suffix.replace('\\', "/").split('/') {
            if seg == ".." {
                if parts.is_empty() {
                    return (true, None);
                }
                parts.pop();
            } else if !seg.is_empty() && seg != "." {
                parts.push(seg.to_string());
            }
        }
        return (false, Some(parts.join("/")));
    }

    if !entry.is_empty()
        && !entry.starts_with(['/', '\\', '@', '$'])
        && entry.replace('\\', "/").split('/').any(|s| s == "..")
    {
        let mut parts = base_parts;
        for seg in entry.replace('\\', "/").split('/') {
            if seg == ".." {
                if parts.is_empty() {
                    return (true, None);
                }
                parts.pop();
            } else if !seg.is_empty() && seg != "." {
                parts.push(seg.to_string());
            }
        }
        return (false, Some(parts.join("/")));
    }

    (false, None)
}

// ---------------------------------------------------------------------------
// Bounds-Safe ELF / Mach-O / PE Parser
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Default)]
struct ParsedDlopenBinary {
    needed: Vec<String>,
    rpaths: Vec<String>,
    sonames: Vec<String>,
    imported_symbols: Vec<String>,
    ro_strings: Vec<String>,
}

fn read_u16(buf: &[u8], off: usize, le: bool) -> Option<u16> {
    let s = buf.get(off..off.checked_add(2)?)?;
    Some(if le {
        u16::from_le_bytes([s[0], s[1]])
    } else {
        u16::from_be_bytes([s[0], s[1]])
    })
}

fn read_u32(buf: &[u8], off: usize, le: bool) -> Option<u32> {
    let s = buf.get(off..off.checked_add(4)?)?;
    Some(if le {
        u32::from_le_bytes([s[0], s[1], s[2], s[3]])
    } else {
        u32::from_be_bytes([s[0], s[1], s[2], s[3]])
    })
}

fn read_u64(buf: &[u8], off: usize, le: bool) -> Option<u64> {
    let s = buf.get(off..off.checked_add(8)?)?;
    Some(if le {
        u64::from_le_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]])
    } else {
        u64::from_be_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]])
    })
}

fn read_cstr(buf: &[u8], off: usize) -> Option<String> {
    let tail = buf.get(off..)?;
    let end = tail.iter().position(|&b| b == 0).unwrap_or(tail.len());
    std::str::from_utf8(&tail[..end]).ok().map(String::from)
}

fn extract_ascii_cstrings(blob: &[u8], out: &mut BTreeSet<String>) {
    let mut start: Option<usize> = None;
    for (idx, &b) in blob.iter().enumerate() {
        if (0x20..=0x7E).contains(&b) {
            if start.is_none() {
                start = Some(idx);
            }
        } else if let Some(st) = start {
            let len = idx - st;
            if (4..=256).contains(&len) {
                if let Ok(s) = std::str::from_utf8(&blob[st..idx]) {
                    if is_shared_lib_literal(s) {
                        out.insert(s.to_string());
                    }
                }
            }
            start = None;
        }
    }
    if let Some(st) = start {
        let len = blob.len() - st;
        if (4..=256).contains(&len) {
            if let Ok(s) = std::str::from_utf8(&blob[st..]) {
                if is_shared_lib_literal(s) {
                    out.insert(s.to_string());
                }
            }
        }
    }
}

fn extract_utf16le_lib_strings(blob: &[u8], out: &mut BTreeSet<String>) {
    let n = blob.len();
    let mut i = 0usize;
    while i + 1 < n {
        if (0x20..=0x7E).contains(&blob[i]) && blob[i + 1] == 0 {
            let mut chars = Vec::new();
            let mut j = i;
            while j + 1 < n
                && (0x20..=0x7E).contains(&blob[j])
                && blob[j + 1] == 0
                && chars.len() < 257
            {
                chars.push(blob[j]);
                j += 2;
            }
            if (4..=256).contains(&chars.len()) {
                if let Ok(s) = std::str::from_utf8(&chars) {
                    if is_shared_lib_literal(s) {
                        out.insert(s.to_string());
                    }
                }
            }
            i = j + 2;
        } else {
            i += 1;
        }
    }
}

fn map_vaddr(vaddr: u64, segments: &[(u64, u64, u64)]) -> Option<usize> {
    for &(lv, loff, lsz) in segments {
        if vaddr >= lv && vaddr < lv.saturating_add(lsz) {
            return Some((loff + (vaddr - lv)) as usize);
        }
    }
    None
}

fn has_upx_signature(data: &[u8]) -> bool {
    data.windows(4).any(|w| w == b"UPX!")
}

fn is_binary_dlopen_sym(sym: &str) -> bool {
    matches!(
        sym,
        "dlopen"
            | "dlmopen"
            | "_dlopen"
            | "_dlmopen"
            | "LoadLibraryA"
            | "LoadLibraryW"
            | "LoadLibraryExA"
            | "LoadLibraryExW"
    )
}

fn parse_elf_sections(
    data: &[u8],
    is64: bool,
    le: bool,
    shoff: usize,
    shentsize: usize,
    shnum: usize,
    shstrndx: usize,
) -> Result<(Vec<String>, BTreeSet<String>), &'static str> {
    let min_sh = if is64 { 64 } else { 40 };
    if shnum == 0 || shoff == 0 {
        return Ok((Vec::new(), BTreeSet::new()));
    }
    let tbl_end = shnum.saturating_mul(shentsize).saturating_add(shoff);
    if shentsize < min_sh || tbl_end > data.len() {
        return Err("malformed_elf_header");
    }
    let mut sections: Vec<(usize, u32, usize, usize, usize, usize)> = Vec::with_capacity(shnum);
    for i in 0..shnum {
        let base = shoff + i * shentsize;
        let sh_name = read_u32(data, base, le).unwrap_or(0) as usize;
        let sh_type = read_u32(data, base + 4, le).unwrap_or(0);
        let (sh_offset, sh_size, sh_link, sh_entsize) = if is64 {
            (
                read_u64(data, base + 24, le).unwrap_or(0) as usize,
                read_u64(data, base + 32, le).unwrap_or(0) as usize,
                read_u32(data, base + 40, le).unwrap_or(0) as usize,
                read_u64(data, base + 56, le).unwrap_or(0) as usize,
            )
        } else {
            (
                read_u32(data, base + 16, le).unwrap_or(0) as usize,
                read_u32(data, base + 20, le).unwrap_or(0) as usize,
                read_u32(data, base + 24, le).unwrap_or(0) as usize,
                read_u32(data, base + 36, le).unwrap_or(0) as usize,
            )
        };
        if sh_type != 8 && sh_offset.saturating_add(sh_size) > data.len() {
            return Err("malformed_elf_header");
        }
        sections.push((sh_name, sh_type, sh_offset, sh_size, sh_link, sh_entsize));
    }

    let shstr_slice: &[u8] = if let Some(&(_, stype, soff, ssz, _, _)) = sections.get(shstrndx) {
        if stype != 8 {
            data.get(soff..soff.saturating_add(ssz)).unwrap_or(&[])
        } else {
            &[]
        }
    } else {
        &[]
    };

    let mut imported = Vec::new();
    let mut ro_strings = BTreeSet::new();
    let sym_min = if is64 { 24 } else { 16 };

    for &(sh_name, sh_type, sh_offset, sh_size, sh_link, sh_entsize) in &sections {
        let sec_name = if shstr_slice.is_empty() {
            String::new()
        } else {
            read_cstr(shstr_slice, sh_name).unwrap_or_default()
        };
        if matches!(sh_type, 2 | 11) {
            if let Some(&(_, ltype, loff, lsz, _, _)) = sections.get(sh_link) {
                let step = if sh_entsize >= sym_min {
                    sh_entsize
                } else {
                    sym_min
                };
                if ltype != 8 && step > 0 {
                    let str_slice = data.get(loff..loff.saturating_add(lsz)).unwrap_or(&[]);
                    let count = (sh_size / step).min(MAX_BINARY_SYMBOLS);
                    for idx in 0..count {
                        let pos = sh_offset + idx * step;
                        let st_name = read_u32(data, pos, le).unwrap_or(0) as usize;
                        let st_shndx = if is64 {
                            read_u16(data, pos + 6, le).unwrap_or(0)
                        } else {
                            read_u16(data, pos + 14, le).unwrap_or(0)
                        };
                        if st_shndx == 0 && st_name > 0 {
                            if let Some(sname) = read_cstr(str_slice, st_name) {
                                if !sname.is_empty() {
                                    imported.push(sname);
                                }
                            }
                        }
                    }
                }
            }
        } else if sh_type != 8 && (sec_name == ".rodata" || sec_name.starts_with(".rodata.")) {
            if let Some(slice) = data.get(sh_offset..sh_offset.saturating_add(sh_size)) {
                extract_ascii_cstrings(slice, &mut ro_strings);
            }
        }
    }

    Ok((imported, ro_strings))
}

fn parse_elf_dlopen(data: &[u8]) -> Result<ParsedDlopenBinary, &'static str> {
    if data.len() < 52 || !matches!(data[4], 1 | 2) || !matches!(data[5], 1 | 2) {
        return Err("malformed_elf_header");
    }
    let is64 = data[4] == 2;
    let le = data[5] == 1;
    let (phoff, shoff, phentsize, phnum, shentsize, shnum, shstrndx) = if is64 {
        if data.len() < 64 {
            return Err("malformed_elf_header");
        }
        (
            read_u64(data, 32, le).ok_or("malformed_elf_header")? as usize,
            read_u64(data, 40, le).ok_or("malformed_elf_header")? as usize,
            read_u16(data, 54, le).ok_or("malformed_elf_header")? as usize,
            read_u16(data, 56, le).ok_or("malformed_elf_header")? as usize,
            read_u16(data, 58, le).ok_or("malformed_elf_header")? as usize,
            read_u16(data, 60, le).ok_or("malformed_elf_header")? as usize,
            read_u16(data, 62, le).ok_or("malformed_elf_header")? as usize,
        )
    } else {
        (
            read_u32(data, 28, le).ok_or("malformed_elf_header")? as usize,
            read_u32(data, 32, le).ok_or("malformed_elf_header")? as usize,
            read_u16(data, 42, le).ok_or("malformed_elf_header")? as usize,
            read_u16(data, 44, le).ok_or("malformed_elf_header")? as usize,
            read_u16(data, 46, le).ok_or("malformed_elf_header")? as usize,
            read_u16(data, 48, le).ok_or("malformed_elf_header")? as usize,
            read_u16(data, 50, le).ok_or("malformed_elf_header")? as usize,
        )
    };

    let min_ph = if is64 { 56 } else { 32 };
    let ph_end = phnum.saturating_mul(phentsize).saturating_add(phoff);
    if (phnum > 0 && phentsize < min_ph) || ph_end > data.len() {
        return Err("malformed_elf_header");
    }

    let mut loads: Vec<(u64, u64, u64)> = Vec::new();
    let mut ro_loads: Vec<(usize, usize)> = Vec::new();
    let mut dyn_range: Option<(usize, usize)> = None;

    for i in 0..phnum {
        let base = phoff + i * phentsize;
        let p_type = read_u32(data, base, le).unwrap_or(0);
        let (p_flags, p_offset, p_vaddr, p_filesz) = if is64 {
            (
                read_u32(data, base + 4, le).unwrap_or(0),
                read_u64(data, base + 8, le).unwrap_or(0),
                read_u64(data, base + 16, le).unwrap_or(0),
                read_u64(data, base + 32, le).unwrap_or(0),
            )
        } else {
            (
                read_u32(data, base + 24, le).unwrap_or(0),
                read_u32(data, base + 4, le).unwrap_or(0) as u64,
                read_u32(data, base + 8, le).unwrap_or(0) as u64,
                read_u32(data, base + 16, le).unwrap_or(0) as u64,
            )
        };
        let end = (p_offset as usize).saturating_add(p_filesz as usize);
        if end > data.len() {
            return Err("malformed_elf_header");
        }
        if p_type == 1 {
            loads.push((p_vaddr, p_offset, p_filesz));
            if (p_flags & 2) == 0 {
                ro_loads.push((p_offset as usize, end));
            }
        } else if p_type == 2 {
            dyn_range = Some((p_offset as usize, end));
        }
    }

    let mut needed = Vec::new();
    let mut rpaths = Vec::new();
    let mut sonames = Vec::new();
    let mut dyn_imported = Vec::new();
    let mut dyn_strtab_range: Option<(usize, usize)> = None;

    if let Some((ds, de)) = dyn_range {
        let dyn_slice = &data[ds..de];
        let step = if is64 { 16 } else { 8 };
        let mut needed_offs = Vec::new();
        let mut rpath_offs = Vec::new();
        let mut soname_offs = Vec::new();
        let mut strtab_vaddr: Option<u64> = None;
        let mut strsz = 0usize;
        let mut symtab_vaddr: Option<u64> = None;
        let mut syment = if is64 { 24usize } else { 16usize };
        let mut hash_vaddr: Option<u64> = None;
        let mut pos = 0usize;
        while pos + step <= dyn_slice.len() {
            let (tag, val) = if is64 {
                (
                    read_u64(dyn_slice, pos, le).unwrap_or(0),
                    read_u64(dyn_slice, pos + 8, le).unwrap_or(0),
                )
            } else {
                (
                    read_u32(dyn_slice, pos, le).unwrap_or(0) as u64,
                    read_u32(dyn_slice, pos + 4, le).unwrap_or(0) as u64,
                )
            };
            match tag {
                0 => break,
                1 => needed_offs.push(val as usize),
                14 => soname_offs.push(val as usize),
                15 | 29 => rpath_offs.push(val as usize),
                5 => strtab_vaddr = Some(val),
                10 => strsz = val as usize,
                6 => symtab_vaddr = Some(val),
                11 if (val as usize) >= (if is64 { 24 } else { 16 }) => syment = val as usize,
                4 => hash_vaddr = Some(val),
                _ => {}
            }
            pos += step;
        }
        if let Some(sv) = strtab_vaddr {
            let str_off = map_vaddr(sv, &loads).unwrap_or(sv as usize);
            let str_end = str_off.saturating_add(strsz);
            let strtab = data.get(str_off..str_end).ok_or("malformed_elf_header")?;
            dyn_strtab_range = Some((str_off, str_end));
            for o in needed_offs {
                if let Some(s) = read_cstr(strtab, o) {
                    if !s.is_empty() {
                        needed.push(s);
                    }
                }
            }
            for o in soname_offs {
                if let Some(s) = read_cstr(strtab, o) {
                    if !s.is_empty() {
                        sonames.push(s);
                    }
                }
            }
            for o in rpath_offs {
                if let Some(s) = read_cstr(strtab, o) {
                    for part in s.split(':') {
                        if !part.is_empty() {
                            rpaths.push(part.to_string());
                        }
                    }
                }
            }
            if let Some(sym_v) = symtab_vaddr {
                if shnum == 0 || shoff == 0 {
                    let sym_off = map_vaddr(sym_v, &loads).unwrap_or(sym_v as usize);
                    let nsyms = if let Some(hv) = hash_vaddr {
                        let h_off = map_vaddr(hv, &loads).unwrap_or(hv as usize);
                        read_u32(data, h_off + 4, le)
                            .map_or(0, |n| (n as usize).min(MAX_BINARY_SYMBOLS))
                    } else if sym_off < str_off && syment > 0 {
                        ((str_off - sym_off) / syment).min(MAX_BINARY_SYMBOLS)
                    } else {
                        0
                    };
                    for idx in 0..nsyms {
                        let sp = sym_off + idx * syment;
                        if sp + syment > data.len() {
                            break;
                        }
                        let st_name = read_u32(data, sp, le).unwrap_or(0) as usize;
                        let st_shndx = if is64 {
                            read_u16(data, sp + 6, le).unwrap_or(0)
                        } else {
                            read_u16(data, sp + 14, le).unwrap_or(0)
                        };
                        if st_shndx == 0 && st_name > 0 {
                            if let Some(sname) = read_cstr(strtab, st_name) {
                                if !sname.is_empty() {
                                    dyn_imported.push(sname);
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    let (sec_imported, mut ro_strings) =
        parse_elf_sections(data, is64, le, shoff, shentsize, shnum, shstrndx)?;

    if shnum == 0 || shoff == 0 {
        for &(seg_s, seg_e) in &ro_loads {
            if let Some((ds, de)) = dyn_strtab_range {
                if seg_s < ds {
                    extract_ascii_cstrings(&data[seg_s..seg_e.min(ds)], &mut ro_strings);
                }
                if seg_e > de {
                    extract_ascii_cstrings(&data[seg_s.max(de)..seg_e], &mut ro_strings);
                }
            } else {
                extract_ascii_cstrings(&data[seg_s..seg_e], &mut ro_strings);
            }
        }
    }

    let mut imp_set = BTreeSet::new();
    for s in sec_imported {
        imp_set.insert(s);
    }
    for s in dyn_imported {
        imp_set.insert(s);
    }

    Ok(ParsedDlopenBinary {
        needed,
        rpaths,
        sonames,
        imported_symbols: imp_set.into_iter().collect(),
        ro_strings: ro_strings.into_iter().collect(),
    })
}

fn macho_layout(magic: u32) -> Option<(usize, bool, bool)> {
    match magic {
        0xFEEDFACE => Some((28, false, false)),
        0xCEFAEDFE => Some((28, true, false)),
        0xFEEDFACF => Some((32, false, true)),
        0xCFFAEDFE => Some((32, true, true)),
        _ => None,
    }
}

fn parse_macho_dlopen(data: &[u8]) -> Result<ParsedDlopenBinary, &'static str> {
    let magic = read_u32(data, 0, false).ok_or("malformed_macho_header")?;
    let (hdr_sz, le, is64) = macho_layout(magic).ok_or("malformed_macho_header")?;
    let ncmds = read_u32(data, 16, le).ok_or("malformed_macho_header")? as usize;
    let sizeofcmds = read_u32(data, 20, le).ok_or("malformed_macho_header")? as usize;
    let cmds_end = hdr_sz.saturating_add(sizeofcmds);
    if data.len() < hdr_sz || cmds_end > data.len() {
        return Err("malformed_macho_header");
    }

    let mut pos = hdr_sz;
    let mut needed = Vec::new();
    let mut rpaths = Vec::new();
    let mut sonames = Vec::new();
    let mut imported = BTreeSet::new();
    let mut ro_strings = BTreeSet::new();

    for _ in 0..ncmds {
        let cmd = read_u32(data, pos, le).ok_or("malformed_macho_header")?;
        let cmdsize = read_u32(data, pos + 4, le).ok_or("malformed_macho_header")? as usize;
        if cmdsize < 8 || pos.saturating_add(cmdsize) > cmds_end {
            return Err("malformed_macho_header");
        }
        let cslice = &data[pos..pos + cmdsize];
        if matches!(cmd, 0x0C | 0x80000018 | 0x8000001F | 0x20) {
            let soff = read_u32(cslice, 8, le).ok_or("malformed_macho_header")? as usize;
            let raw = read_cstr(cslice, soff).ok_or("malformed_macho_header")?;
            let base = raw.rsplit('/').next().unwrap_or(&raw);
            if !base.is_empty() {
                needed.push(base.to_string());
            }
        } else if cmd == 0x0D {
            let soff = read_u32(cslice, 8, le).ok_or("malformed_macho_header")? as usize;
            let raw = read_cstr(cslice, soff).ok_or("malformed_macho_header")?;
            let base = raw.rsplit('/').next().unwrap_or(&raw);
            if !base.is_empty() {
                sonames.push(base.to_string());
            }
        } else if cmd == 0x8000001C {
            let soff = read_u32(cslice, 8, le).ok_or("malformed_macho_header")? as usize;
            let raw = read_cstr(cslice, soff).ok_or("malformed_macho_header")?;
            if !raw.is_empty() {
                rpaths.push(raw);
            }
        } else if cmd == 0x02 {
            if cmdsize < 24 {
                return Err("malformed_macho_header");
            }
            let symoff = read_u32(cslice, 8, le).unwrap_or(0) as usize;
            let nsyms = read_u32(cslice, 12, le).unwrap_or(0) as usize;
            let stroff = read_u32(cslice, 16, le).unwrap_or(0) as usize;
            let strsize = read_u32(cslice, 20, le).unwrap_or(0) as usize;
            let nlist_sz = if is64 { 16 } else { 12 };
            if symoff.saturating_add(nsyms.saturating_mul(nlist_sz)) > data.len()
                || stroff.saturating_add(strsize) > data.len()
            {
                return Err("malformed_macho_header");
            }
            let strtab = &data[stroff..stroff + strsize];
            for idx in 0..nsyms.min(MAX_BINARY_SYMBOLS) {
                let sp = symoff + idx * nlist_sz;
                let n_strx = read_u32(data, sp, le).unwrap_or(0) as usize;
                let n_type = data[sp + 4];
                let n_sect = data[sp + 5];
                let is_stab = (n_type & 0xE0) != 0;
                let is_undef = (n_type & 0x0E) == 0 && n_sect == 0;
                if !is_stab && is_undef && n_strx > 0 {
                    if let Some(sname) = read_cstr(strtab, n_strx) {
                        if !sname.is_empty() {
                            imported.insert(sname);
                        }
                    }
                }
            }
        } else if (cmd == 0x19 && is64) || (cmd == 0x01 && !is64) {
            let seg_hdr = if is64 { 72 } else { 56 };
            let sect_sz = if is64 { 80 } else { 68 };
            if cmdsize < seg_hdr {
                return Err("malformed_macho_header");
            }
            let nsects = read_u32(cslice, if is64 { 64 } else { 48 }, le).unwrap_or(0) as usize;
            if seg_hdr.saturating_add(nsects.saturating_mul(sect_sz)) > cmdsize {
                return Err("malformed_macho_header");
            }
            for idx in 0..nsects {
                let sb = seg_hdr + idx * sect_sz;
                let sect_raw = &cslice[sb..sb + 16];
                let sect_end = sect_raw.iter().position(|&b| b == 0).unwrap_or(16);
                let sectname = String::from_utf8_lossy(&sect_raw[..sect_end]);
                let seg_raw = &cslice[sb + 16..sb + 32];
                let seg_end = seg_raw.iter().position(|&b| b == 0).unwrap_or(16);
                let segname = String::from_utf8_lossy(&seg_raw[..seg_end]);
                let (size, offset, flags) = if is64 {
                    (
                        read_u64(cslice, sb + 40, le).unwrap_or(0) as usize,
                        read_u32(cslice, sb + 48, le).unwrap_or(0) as usize,
                        read_u32(cslice, sb + 64, le).unwrap_or(0),
                    )
                } else {
                    (
                        read_u32(cslice, sb + 36, le).unwrap_or(0) as usize,
                        read_u32(cslice, sb + 40, le).unwrap_or(0) as usize,
                        read_u32(cslice, sb + 56, le).unwrap_or(0),
                    )
                };
                if (flags & 0xFF) != 1 && size > 0 {
                    let end = offset.saturating_add(size);
                    if end > data.len() {
                        return Err("malformed_macho_header");
                    }
                    if sectname == "__cstring" || (segname == "__TEXT" && sectname == "__const") {
                        extract_ascii_cstrings(&data[offset..end], &mut ro_strings);
                    }
                }
            }
        }
        pos += cmdsize;
    }

    Ok(ParsedDlopenBinary {
        needed,
        rpaths,
        sonames,
        imported_symbols: imported.into_iter().collect(),
        ro_strings: ro_strings.into_iter().collect(),
    })
}

fn is_non_text_byte(b: u8) -> bool {
    b == 0 || (b < 0x20 && !matches!(b, b'\t' | b'\n' | b'\r')) || b > 0x7E
}

fn is_pe_candidate(path: &str, data: &[u8]) -> bool {
    if data.get(0..2) != Some(b"MZ") {
        return false;
    }
    let low = path.to_ascii_lowercase();
    if [".exe", ".dll", ".pyd", ".sys"]
        .iter()
        .any(|e| low.ends_with(e))
    {
        return true;
    }
    data[..data.len().min(64)]
        .iter()
        .copied()
        .any(is_non_text_byte)
}

fn normalize_pe_sym(sym: &str) -> String {
    let mut s = sym;
    if s.starts_with('_') && !s.starts_with("__") {
        s = &s[1..];
    }
    if let Some((head, tail)) = s.split_once('@') {
        if !head.is_empty() && !tail.is_empty() && tail.bytes().all(|b| b.is_ascii_digit()) {
            s = head;
        }
    }
    s.to_string()
}

fn parse_pe_dlopen(data: &[u8]) -> Result<ParsedDlopenBinary, &'static str> {
    let pe_off = read_u32(data, 0x3C, true).ok_or("malformed_pe_header")? as usize;
    if data.len() < 64 || data.get(pe_off..pe_off + 4) != Some(b"PE\0\0") {
        return Err("malformed_pe_header");
    }
    let coff_off = pe_off + 4;
    let num_sec = read_u16(data, coff_off + 2, true).ok_or("malformed_pe_header")? as usize;
    let opt_sz = read_u16(data, coff_off + 16, true).ok_or("malformed_pe_header")? as usize;
    let opt_off = coff_off + 20;
    let sec_off = opt_off.saturating_add(opt_sz);
    if opt_sz < 2 || sec_off.saturating_add(num_sec.saturating_mul(40)) > data.len() {
        return Err("malformed_pe_header");
    }
    let (is64, dd_off) = match read_u16(data, opt_off, true) {
        Some(0x10B) => (false, opt_off + 96),
        Some(0x20B) => (true, opt_off + 112),
        _ => return Err("malformed_pe_header"),
    };

    let mut sections: Vec<(u64, u64, u64)> = Vec::with_capacity(num_sec);
    let mut ro_strings = BTreeSet::new();
    for i in 0..num_sec {
        let b = sec_off + i * 40;
        let name_raw = &data[b..b + 8];
        let name_end = name_raw.iter().position(|&c| c == 0).unwrap_or(8);
        let sec_name = String::from_utf8_lossy(&name_raw[..name_end]);
        let vsz = read_u32(data, b + 8, true).unwrap_or(0) as u64;
        let vaddr = read_u32(data, b + 12, true).unwrap_or(0) as u64;
        let rsz = read_u32(data, b + 16, true).unwrap_or(0) as u64;
        let roff = read_u32(data, b + 20, true).unwrap_or(0) as u64;
        let end = (roff as usize).saturating_add(rsz as usize);
        if end > data.len() {
            return Err("malformed_pe_header");
        }
        sections.push((vaddr, roff, vsz.max(rsz)));
        if sec_name == ".rdata" || sec_name == ".rodata" {
            let slice = &data[roff as usize..end];
            extract_ascii_cstrings(slice, &mut ro_strings);
            extract_utf16le_lib_strings(slice, &mut ro_strings);
        }
    }

    let mut needed = Vec::new();
    let mut imported = BTreeSet::new();
    if dd_off + 16 <= opt_off + opt_sz {
        let imp_rva = read_u32(data, dd_off + 8, true).unwrap_or(0) as u64;
        let imp_sz = read_u32(data, dd_off + 12, true).unwrap_or(0);
        if imp_rva != 0 && imp_sz != 0 {
            let mut pos = map_vaddr(imp_rva, &sections).ok_or("malformed_pe_header")?;
            let thunk_step = if is64 { 8usize } else { 4usize };
            let ord_mask: u64 = if is64 { 1u64 << 63 } else { 1u64 << 31 };
            while pos + 20 <= data.len() {
                let oft = read_u32(data, pos, true).unwrap_or(0) as u64;
                let name_rva = read_u32(data, pos + 12, true).unwrap_or(0) as u64;
                let ft = read_u32(data, pos + 16, true).unwrap_or(0) as u64;
                if name_rva == 0 && ft == 0 {
                    break;
                }
                let noff = map_vaddr(name_rva, &sections).ok_or("malformed_pe_header")?;
                let dll = read_cstr(data, noff).ok_or("malformed_pe_header")?;
                if !dll.is_empty() {
                    needed.push(dll);
                }
                let thunk_rva = if oft != 0 { oft } else { ft };
                if thunk_rva != 0 {
                    if let Some(mut tpos) = map_vaddr(thunk_rva, &sections) {
                        for _ in 0..MAX_BINARY_SYMBOLS {
                            if tpos + thunk_step > data.len() {
                                break;
                            }
                            let entry = if is64 {
                                read_u64(data, tpos, true)
                            } else {
                                read_u32(data, tpos, true).map(u64::from)
                            };
                            let Some(val) = entry else { break };
                            if val == 0 {
                                break;
                            }
                            if (val & ord_mask) == 0 {
                                if let Some(hn_off) = map_vaddr(val & 0x7FFF_FFFF, &sections) {
                                    if hn_off + 2 <= data.len() {
                                        if let Some(fn_name) = read_cstr(data, hn_off + 2) {
                                            if !fn_name.is_empty() {
                                                imported.insert(normalize_pe_sym(&fn_name));
                                            }
                                        }
                                    }
                                }
                            }
                            tpos += thunk_step;
                        }
                    }
                }
                pos += 20;
            }
        }
    }

    Ok(ParsedDlopenBinary {
        needed,
        rpaths: Vec::new(),
        sonames: Vec::new(),
        imported_symbols: imported.into_iter().collect(),
        ro_strings: ro_strings.into_iter().collect(),
    })
}

enum BinaryInspect {
    None,
    Ok(ParsedDlopenBinary),
    Upx,
    Err(&'static str),
}

fn inspect_binary_dlopen(m: &ArchiveMember) -> BinaryInspect {
    if m.digest_only || m.kind != "file" || m.data.is_empty() {
        return BinaryInspect::None;
    }
    let data = &m.data;
    if data.starts_with(b"\x7fELF") {
        if has_upx_signature(data) {
            return BinaryInspect::Upx;
        }
        return match parse_elf_dlopen(data) {
            Ok(b) => BinaryInspect::Ok(b),
            Err(e) => BinaryInspect::Err(e),
        };
    }
    if read_u32(data, 0, false).and_then(macho_layout).is_some() {
        if has_upx_signature(data) {
            return BinaryInspect::Upx;
        }
        return match parse_macho_dlopen(data) {
            Ok(b) => BinaryInspect::Ok(b),
            Err(e) => BinaryInspect::Err(e),
        };
    }
    if is_pe_candidate(&m.path, data) {
        if has_upx_signature(data) {
            return BinaryInspect::Upx;
        }
        return match parse_pe_dlopen(data) {
            Ok(b) => BinaryInspect::Ok(b),
            Err(e) => BinaryInspect::Err(e),
        };
    }
    BinaryInspect::None
}

// ---------------------------------------------------------------------------
// Deterministic Zero-Regex Tokenizers & Lattice Evaluators (Python + C/C++/Rust)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
enum TokKind {
    Ident,
    Str,
    FStr,
    Punct,
    Nl,
}

#[derive(Clone, Debug)]
struct Tok {
    kind: TokKind,
    text: String,
    line: i64,
}

#[derive(Clone, Debug)]
struct Callsite {
    member: String,
    line: i64,
    sink: String,
    is_find_library: bool,
    rpath_dirs: Vec<String>,
    val: LatticeVal,
}

fn decode_escape(ch: char) -> char {
    match ch {
        'n' => '\n',
        't' => '\t',
        'r' => '\r',
        other => other,
    }
}

fn read_py_string(chars: &[char], mut pos: usize, quote: char, is_raw: bool, mut line: i64) -> (String, usize, i64) {
    let n = chars.len();
    let triple = pos + 2 < n && chars[pos] == quote && chars[pos + 1] == quote && chars[pos + 2] == quote;
    pos += if triple { 3 } else { 1 };
    let mut out = String::new();
    while pos < n {
        if triple && pos + 2 < n && chars[pos] == quote && chars[pos + 1] == quote && chars[pos + 2] == quote {
            return (out, pos + 3, line);
        }
        if !triple && chars[pos] == quote {
            return (out, pos + 1, line);
        }
        let ch = chars[pos];
        if ch == '\n' {
            line += 1;
        }
        if ch == '\\' && !is_raw && pos + 1 < n {
            let nxt = chars[pos + 1];
            if nxt == '\n' {
                line += 1;
                pos += 2;
                continue;
            }
            out.push(decode_escape(nxt));
            pos += 2;
            continue;
        }
        if ch == '\\' && is_raw && pos + 1 < n && (chars[pos + 1] == quote || chars[pos + 1] == '\\') {
            out.push(ch);
            out.push(chars[pos + 1]);
            pos += 2;
            continue;
        }
        out.push(ch);
        pos += 1;
    }
    (out, pos, line)
}

fn tokenize_py(src: &str) -> Vec<Tok> {
    let chars: Vec<char> = src.chars().collect();
    let n = chars.len();
    let mut tokens = Vec::new();
    let mut pos = 0usize;
    let mut line = 1i64;

    while pos < n {
        let ch = chars[pos];
        if matches!(ch, ' ' | '\t' | '\r') {
            pos += 1;
            continue;
        }
        if ch == '\\' {
            if pos + 1 < n && chars[pos + 1] == '\n' {
                line += 1;
                pos += 2;
            } else {
                pos += 1;
            }
            continue;
        }
        if ch == '\n' {
            tokens.push(Tok {
                kind: TokKind::Nl,
                text: "\n".to_string(),
                line,
            });
            line += 1;
            pos += 1;
            continue;
        }
        if ch == '#' {
            while pos < n && chars[pos] != '\n' {
                pos += 1;
            }
            continue;
        }
        if ch == '\'' || ch == '"' {
            let (s, next_pos, next_line) = read_py_string(&chars, pos, ch, false, line);
            pos = next_pos;
            line = next_line;
            tokens.push(Tok {
                kind: TokKind::Str,
                text: s,
                line,
            });
            continue;
        }
        if ch.is_alphabetic() || ch == '_' {
            let start = pos;
            while pos < n && (chars[pos].is_alphanumeric() || chars[pos] == '_') {
                pos += 1;
            }
            let ident: String = chars[start..pos].iter().collect();
            if pos < n && (chars[pos] == '\'' || chars[pos] == '"') && ident.len() <= 2 {
                let low_p = ident.to_ascii_lowercase();
                if low_p.chars().all(|c| matches!(c, 'r' | 'f' | 'b' | 'u')) {
                    let is_raw = low_p.contains('r');
                    let is_f = low_p.contains('f');
                    let (s, next_pos, next_line) =
                        read_py_string(&chars, pos, chars[pos], is_raw, line);
                    pos = next_pos;
                    line = next_line;
                    tokens.push(Tok {
                        kind: if is_f { TokKind::FStr } else { TokKind::Str },
                        text: s,
                        line,
                    });
                    continue;
                }
            }
            tokens.push(Tok {
                kind: TokKind::Ident,
                text: ident,
                line,
            });
            continue;
        }
        if ch.is_ascii_digit() {
            while pos < n && (chars[pos].is_alphanumeric() || matches!(chars[pos], '.' | '_')) {
                pos += 1;
            }
            tokens.push(Tok {
                kind: TokKind::Punct,
                text: "0".to_string(),
                line,
            });
            continue;
        }
        if matches!(ch, '=' | '!' | '<' | '>') && pos + 1 < n && chars[pos + 1] == '=' {
            tokens.push(Tok {
                kind: TokKind::Punct,
                text: format!("{ch}="),
                line,
            });
            pos += 2;
            continue;
        }
        if matches!(
            ch,
            '(' | ')' | '[' | ']' | '{' | '}' | ',' | '.' | '=' | '+' | '/' | ':' | ';'
        ) {
            tokens.push(Tok {
                kind: TokKind::Punct,
                text: ch.to_string(),
                line,
            });
        }
        pos += 1;
    }
    tokens
}

fn find_matching_close(tokens: &[Tok], open_idx: usize, open_ch: &str, close_ch: &str) -> usize {
    let mut depth = 0usize;
    for (idx, t) in tokens.iter().enumerate().skip(open_idx) {
        if t.kind == TokKind::Punct {
            if t.text == open_ch {
                depth += 1;
            } else if t.text == close_ch {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return idx;
                }
            }
        }
    }
    tokens.len().saturating_sub(1)
}

fn split_top_level(tokens: &[Tok], sep: &str) -> Vec<Vec<Tok>> {
    let mut parts = Vec::new();
    let mut cur = Vec::new();
    let mut depth = 0usize;
    for t in tokens {
        if t.kind == TokKind::Nl {
            continue;
        }
        if t.kind == TokKind::Punct {
            if matches!(t.text.as_str(), "(" | "[" | "{") {
                depth += 1;
            } else if matches!(t.text.as_str(), ")" | "]" | "}") {
                depth = depth.saturating_sub(1);
            } else if t.text == sep && depth == 0 {
                parts.push(std::mem::take(&mut cur));
                continue;
            }
        }
        cur.push(t.clone());
    }
    if !cur.is_empty() || !parts.is_empty() {
        parts.push(cur);
    }
    parts
}

fn parse_fstring_parts(raw: &str) -> Vec<(bool, String)> {
    let chars: Vec<char> = raw.chars().collect();
    let n = chars.len();
    let mut parts = Vec::new();
    let mut buf = String::new();
    let mut i = 0usize;
    while i < n {
        let ch = chars[i];
        if ch == '{' && i + 1 < n && chars[i + 1] == '{' {
            buf.push('{');
            i += 2;
            continue;
        }
        if ch == '}' && i + 1 < n && chars[i + 1] == '}' {
            buf.push('}');
            i += 2;
            continue;
        }
        if ch == '{' {
            if !buf.is_empty() {
                parts.push((false, std::mem::take(&mut buf)));
            }
            let mut depth = 1usize;
            let mut j = i + 1;
            while j < n && depth > 0 {
                if chars[j] == '{' {
                    depth += 1;
                } else if chars[j] == '}' {
                    depth -= 1;
                }
                j += 1;
            }
            let inner_slice = if depth == 0 {
                &chars[i + 1..j - 1]
            } else {
                &chars[i + 1..]
            };
            let mut cut = inner_slice.len();
            let mut in_d = 0usize;
            for (k, &ic) in inner_slice.iter().enumerate() {
                if matches!(ic, '(' | '[' | '{') {
                    in_d += 1;
                } else if matches!(ic, ')' | ']' | '}') {
                    in_d = in_d.saturating_sub(1);
                } else if in_d == 0 && matches!(ic, ':' | '!') {
                    cut = k;
                    break;
                }
            }
            let expr_str: String = inner_slice[..cut].iter().collect();
            parts.push((true, expr_str.trim().to_string()));
            i = j;
            continue;
        }
        buf.push(ch);
        i += 1;
    }
    if !buf.is_empty() {
        parts.push((false, buf));
    }
    parts
}

fn eval_fstring(raw: &str, env: &BTreeMap<String, LatticeVal>, depth: usize) -> LatticeVal {
    let parts = parse_fstring_parts(raw);
    if parts.is_empty() {
        return LatticeVal::Const(String::new());
    }
    let mut acc = LatticeVal::Const(String::new());
    for (is_expr, content) in parts {
        if !is_expr {
            acc = l_concat(acc, LatticeVal::Const(content));
        } else {
            let etoks = tokenize_py(&content);
            acc = l_concat(acc, eval_py_expr(&etoks, env, depth + 1));
        }
    }
    acc
}

fn is_dotted_ident_chain(toks: &[Tok]) -> bool {
    !toks.is_empty()
        && toks.iter().enumerate().all(|(i, ct)| {
            (i % 2 == 0 && ct.kind == TokKind::Ident)
                || (i % 2 == 1 && ct.kind == TokKind::Punct && ct.text == ".")
        })
}

fn eval_py_expr(tokens: &[Tok], env: &BTreeMap<String, LatticeVal>, depth: usize) -> LatticeVal {
    if depth > 12 {
        return LatticeVal::Top;
    }
    let toks: Vec<Tok> = tokens
        .iter()
        .filter(|t| t.kind != TokKind::Nl)
        .cloned()
        .collect();
    if toks.is_empty() {
        return LatticeVal::Bottom;
    }

    if toks.len() >= 2 && toks[0].kind == TokKind::Punct && matches!(toks[0].text.as_str(), "(" | "[")
    {
        let open_ch = toks[0].text.as_str();
        let close_ch = if open_ch == "(" { ")" } else { "]" };
        if find_matching_close(&toks, 0, open_ch, close_ch) == toks.len() - 1 {
            let inner = &toks[1..toks.len() - 1];
            if inner.is_empty() {
                return LatticeVal::Bottom;
            }
            let items = split_top_level(inner, ",");
            if items.len() > 1 || open_ch == "[" {
                let mut acc = LatticeVal::Bottom;
                for item in items {
                    if !item.is_empty() {
                        acc = l_join(acc, eval_py_expr(&item, env, depth + 1));
                    }
                }
                return acc;
            }
            return eval_py_expr(inner, env, depth + 1);
        }
    }

    let plus_parts = split_top_level(&toks, "+");
    if plus_parts.len() > 1 {
        let mut acc = eval_py_expr(&plus_parts[0], env, depth + 1);
        for part in &plus_parts[1..] {
            acc = l_concat(acc, eval_py_expr(part, env, depth + 1));
        }
        return acc;
    }

    let slash_parts = split_top_level(&toks, "/");
    if slash_parts.len() > 1 {
        let mut acc = eval_py_expr(&slash_parts[0], env, depth + 1);
        for part in &slash_parts[1..] {
            acc = l_path_join(acc, eval_py_expr(part, env, depth + 1));
        }
        return acc;
    }

    if toks.len() >= 3
        && toks[toks.len() - 2].kind == TokKind::Punct
        && toks[toks.len() - 2].text == "."
        && toks[toks.len() - 1].kind == TokKind::Ident
        && toks[toks.len() - 1].text == "parent"
    {
        return match eval_py_expr(&toks[..toks.len() - 2], env, depth + 1) {
            LatticeVal::Const(v) => LatticeVal::Const(posix_parent(&v)),
            _ => LatticeVal::Top,
        };
    }

    if toks
        .iter()
        .all(|t| matches!(t.kind, TokKind::Str | TokKind::FStr))
    {
        let mut acc = LatticeVal::Const(String::new());
        for t in &toks {
            if t.kind == TokKind::Str {
                acc = l_concat(acc, LatticeVal::Const(t.text.clone()));
            } else {
                acc = l_concat(acc, eval_fstring(&t.text, env, depth + 1));
            }
        }
        return acc;
    }

    if toks.len() == 1 {
        if toks[0].kind == TokKind::Ident {
            if toks[0].text == "None" {
                return LatticeVal::Bottom;
            }
            return env.get(&toks[0].text).cloned().unwrap_or(LatticeVal::Top);
        }
        return LatticeVal::Top;
    }

    if let Some(open_idx) = toks
        .iter()
        .position(|t| t.kind == TokKind::Punct && t.text == "(")
    {
        if open_idx > 0 && find_matching_close(&toks, open_idx, "(", ")") == toks.len() - 1 {
            let callee_toks = &toks[..open_idx];
            if is_dotted_ident_chain(callee_toks) {
                let callee: String = callee_toks.iter().map(|t| t.text.as_str()).collect();
                let args: Vec<Vec<Tok>> = split_top_level(&toks[open_idx + 1..toks.len() - 1], ",")
                    .into_iter()
                    .filter(|a| !a.is_empty())
                    .collect();
                if let Some(first_a) = args.first() {
                    if matches!(
                        callee.as_str(),
                        "str" | "os.fspath" | "fspath" | "Path" | "pathlib.Path"
                    ) {
                        return eval_py_expr(first_a, env, depth + 1);
                    }
                    if matches!(callee.as_str(), "os.path.dirname" | "dirname") {
                        return match eval_py_expr(first_a, env, depth + 1) {
                            LatticeVal::Const(v) => LatticeVal::Const(posix_parent(&v)),
                            _ => LatticeVal::Top,
                        };
                    }
                    if matches!(callee.as_str(), "os.path.join" | "join") {
                        let mut acc = eval_py_expr(first_a, env, depth + 1);
                        for a in &args[1..] {
                            acc = l_path_join(acc, eval_py_expr(a, env, depth + 1));
                        }
                        return acc;
                    }
                }
            }
        }
    }

    LatticeVal::Top
}

fn split_py_statements(tokens: &[Tok]) -> Vec<Vec<Tok>> {
    let mut stmts = Vec::new();
    let mut cur = Vec::new();
    let mut depth = 0usize;
    for t in tokens {
        if t.kind == TokKind::Punct {
            if matches!(t.text.as_str(), "(" | "[" | "{") {
                depth += 1;
            } else if matches!(t.text.as_str(), ")" | "]" | "}") {
                depth = depth.saturating_sub(1);
            }
        }
        if depth == 0 && (t.kind == TokKind::Nl || (t.kind == TokKind::Punct && t.text == ";")) {
            if !cur.is_empty() {
                stmts.push(std::mem::take(&mut cur));
            }
            continue;
        }
        if t.kind != TokKind::Nl {
            cur.push(t.clone());
        }
    }
    if !cur.is_empty() {
        stmts.push(cur);
    }
    stmts
}

fn match_py_sink(callee: &str) -> (bool, bool) {
    if matches!(
        callee,
        "ctypes.util.find_library" | "util.find_library" | "find_library"
    ) {
        return (true, true);
    }
    if matches!(
        callee,
        "ctypes.CDLL"
            | "CDLL"
            | "ctypes.WinDLL"
            | "WinDLL"
            | "ctypes.PyDLL"
            | "PyDLL"
            | "ctypes.OleDLL"
            | "OleDLL"
            | "ctypes.cdll.LoadLibrary"
            | "cdll.LoadLibrary"
            | "ctypes.windll.LoadLibrary"
            | "windll.LoadLibrary"
            | "ctypes.pydll.LoadLibrary"
            | "pydll.LoadLibrary"
            | "ctypes.oledll.LoadLibrary"
            | "oledll.LoadLibrary"
    ) {
        return (true, false);
    }
    if callee.ends_with(".dlopen") || callee == "dlopen" {
        return (true, false);
    }
    (false, false)
}

fn extract_first_call_arg(arg_toks: &[Tok]) -> Vec<Tok> {
    let args: Vec<Vec<Tok>> = split_top_level(arg_toks, ",")
        .into_iter()
        .filter(|a| !a.is_empty())
        .collect();
    if args.is_empty() {
        return Vec::new();
    }
    for a in &args {
        if a.len() >= 3
            && a[0].kind == TokKind::Ident
            && a[0].text == "name"
            && a[1].kind == TokKind::Punct
            && a[1].text == "="
        {
            return a[2..].to_vec();
        }
    }
    let first = &args[0];
    if first.len() >= 3
        && first[0].kind == TokKind::Ident
        && first[1].kind == TokKind::Punct
        && first[1].text == "="
    {
        return first[2..].to_vec();
    }
    first.clone()
}

fn is_direct_find_library_call(toks: &[Tok]) -> Option<Vec<Tok>> {
    let open_idx = toks
        .iter()
        .position(|t| t.kind == TokKind::Punct && t.text == "(")?;
    if open_idx == 0 || find_matching_close(toks, open_idx, "(", ")") != toks.len() - 1 {
        return None;
    }
    let callee_toks = &toks[..open_idx];
    if !is_dotted_ident_chain(callee_toks) {
        return None;
    }
    let callee: String = callee_toks.iter().map(|t| t.text.as_str()).collect();
    if matches!(
        callee.as_str(),
        "ctypes.util.find_library" | "util.find_library" | "find_library"
    ) {
        return Some(extract_first_call_arg(&toks[open_idx + 1..toks.len() - 1]));
    }
    None
}

fn scan_py_source(member_path: &str, data: &[u8]) -> Vec<Callsite> {
    let text = String::from_utf8_lossy(data);
    let tokens = tokenize_py(&text);
    let stmts = split_py_statements(&tokens);
    let norm_path = strip_dot_slash(member_path).to_string();
    let parent = posix_parent(&norm_path);
    let rpath_dirs = if parent.is_empty() {
        Vec::new()
    } else {
        vec![parent]
    };

    let mut env: BTreeMap<String, LatticeVal> = BTreeMap::new();
    env.insert("__file__".to_string(), LatticeVal::Const(norm_path));
    let mut callsites = Vec::new();

    for stmt in &stmts {
        if stmt.len() >= 5
            && stmt[0].kind == TokKind::Ident
            && stmt[0].text == "for"
            && stmt[1].kind == TokKind::Ident
            && stmt[2].kind == TokKind::Ident
            && stmt[2].text == "in"
        {
            let mut colon_idx: Option<usize> = None;
            let mut depth = 0usize;
            for (idx, t) in stmt.iter().enumerate().skip(3) {
                if t.kind == TokKind::Punct {
                    if matches!(t.text.as_str(), "(" | "[" | "{") {
                        depth += 1;
                    } else if matches!(t.text.as_str(), ")" | "]" | "}") {
                        depth = depth.saturating_sub(1);
                    } else if t.text == ":" && depth == 0 {
                        colon_idx = Some(idx);
                        break;
                    }
                }
            }
            let rhs = match colon_idx {
                Some(ci) if ci > 3 => &stmt[3..ci],
                _ => &stmt[3..],
            };
            let val = eval_py_expr(rhs, &env, 0);
            let var_name = stmt[1].text.clone();
            let merged = match env.get(&var_name) {
                Some(prev) => l_join(prev.clone(), val),
                None => val,
            };
            env.insert(var_name, merged);
        }

        if stmt.len() >= 3
            && stmt[0].kind == TokKind::Ident
            && stmt[1].kind == TokKind::Punct
            && stmt[1].text == "="
        {
            let var_name = stmt[0].text.clone();
            let rhs = &stmt[2..];
            let val = eval_py_expr(rhs, &env, 0);
            let rhs_refs_self = rhs
                .iter()
                .any(|t| t.kind == TokKind::Ident && t.text == var_name);
            let merged = if !rhs_refs_self {
                match env.get(&var_name) {
                    Some(prev) => l_join(prev.clone(), val),
                    None => val,
                }
            } else {
                val
            };
            env.insert(var_name, merged);
        }

        let mut i = 0usize;
        let slen = stmt.len();
        while i < slen {
            if stmt[i].kind != TokKind::Ident {
                i += 1;
                continue;
            }
            if i > 0
                && stmt[i - 1].kind == TokKind::Ident
                && matches!(stmt[i - 1].text.as_str(), "def" | "class")
            {
                i += 1;
                continue;
            }
            let mut j = i;
            while j + 2 < slen
                && stmt[j + 1].kind == TokKind::Punct
                && stmt[j + 1].text == "."
                && stmt[j + 2].kind == TokKind::Ident
            {
                j += 2;
            }
            if j + 1 < slen && stmt[j + 1].kind == TokKind::Punct && stmt[j + 1].text == "(" {
                let callee: String = stmt[i..=j].iter().map(|t| t.text.as_str()).collect();
                let close_idx = find_matching_close(stmt, j + 1, "(", ")");
                let (is_sink, is_find_lib) = match_py_sink(&callee);
                if is_sink {
                    let arg_toks = &stmt[j + 2..close_idx];
                    let first_arg = extract_first_call_arg(arg_toks);
                    if !is_find_lib {
                        if let Some(fl_arg) = is_direct_find_library_call(&first_arg) {
                            let val = eval_py_expr(&fl_arg, &env, 0);
                            if val != LatticeVal::Bottom {
                                callsites.push(Callsite {
                                    member: member_path.to_string(),
                                    line: stmt[i].line,
                                    sink: "find_library".to_string(),
                                    is_find_library: true,
                                    rpath_dirs: rpath_dirs.clone(),
                                    val,
                                });
                            }
                            i = close_idx + 1;
                            continue;
                        }
                    }
                    let val = if first_arg.is_empty() {
                        LatticeVal::Bottom
                    } else {
                        eval_py_expr(&first_arg, &env, 0)
                    };
                    if val != LatticeVal::Bottom {
                        callsites.push(Callsite {
                            member: member_path.to_string(),
                            line: stmt[i].line,
                            sink: callee,
                            is_find_library: is_find_lib,
                            rpath_dirs: rpath_dirs.clone(),
                            val,
                        });
                    }
                    i = close_idx + 1;
                    continue;
                }
                if close_idx + 3 < slen
                    && stmt[close_idx + 1].kind == TokKind::Punct
                    && stmt[close_idx + 1].text == "."
                    && stmt[close_idx + 2].kind == TokKind::Ident
                    && stmt[close_idx + 2].text == "dlopen"
                    && stmt[close_idx + 3].kind == TokKind::Punct
                    && stmt[close_idx + 3].text == "("
                {
                    let dl_close = find_matching_close(stmt, close_idx + 3, "(", ")");
                    let first_arg = extract_first_call_arg(&stmt[close_idx + 4..dl_close]);
                    let val = if first_arg.is_empty() {
                        LatticeVal::Bottom
                    } else {
                        eval_py_expr(&first_arg, &env, 0)
                    };
                    if val != LatticeVal::Bottom {
                        callsites.push(Callsite {
                            member: member_path.to_string(),
                            line: stmt[close_idx + 2].line,
                            sink: "ffi.dlopen".to_string(),
                            is_find_library: false,
                            rpath_dirs: rpath_dirs.clone(),
                            val,
                        });
                    }
                    i = dl_close + 1;
                    continue;
                }
            }
            i += 1;
        }
    }

    callsites
}

// ---------------------------------------------------------------------------
// C / C++ / Rust Source Scanner
// ---------------------------------------------------------------------------

fn tokenize_c_rs(src: &str) -> Vec<Tok> {
    let chars: Vec<char> = src.chars().collect();
    let n = chars.len();
    let mut tokens = Vec::new();
    let mut pos = 0usize;
    let mut line = 1i64;

    while pos < n {
        let ch = chars[pos];
        if matches!(ch, ' ' | '\t' | '\r') {
            pos += 1;
            continue;
        }
        if ch == '\n' {
            tokens.push(Tok {
                kind: TokKind::Nl,
                text: "\n".to_string(),
                line,
            });
            line += 1;
            pos += 1;
            continue;
        }
        if ch == '/' && pos + 1 < n && chars[pos + 1] == '/' {
            while pos < n && chars[pos] != '\n' {
                pos += 1;
            }
            continue;
        }
        if ch == '/' && pos + 1 < n && chars[pos + 1] == '*' {
            pos += 2;
            while pos + 1 < n && !(chars[pos] == '*' && chars[pos + 1] == '/') {
                if chars[pos] == '\n' {
                    line += 1;
                }
                pos += 1;
            }
            pos = (pos + 2).min(n);
            continue;
        }
        if ch == '"' {
            let (s, next_pos, next_line) = read_py_string(&chars, pos, '"', false, line);
            pos = next_pos;
            line = next_line;
            tokens.push(Tok {
                kind: TokKind::Str,
                text: s,
                line,
            });
            continue;
        }
        if ch == '\'' {
            pos += 1;
            if pos < n && chars[pos] == '\\' {
                pos += 2;
            } else if pos < n {
                pos += 1;
            }
            if pos < n && chars[pos] == '\'' {
                pos += 1;
            }
            continue;
        }
        if ch == 'r' && pos + 1 < n && matches!(chars[pos + 1], '"' | '#') {
            let mut j = pos + 1;
            let mut hashes = 0usize;
            while j < n && chars[j] == '#' {
                hashes += 1;
                j += 1;
            }
            if j < n && chars[j] == '"' {
                j += 1;
                let mut found = None;
                let mut k = j;
                while k < n {
                    if chars[k] == '"' {
                        let mut ok = true;
                        for h in 0..hashes {
                            if k + 1 + h >= n || chars[k + 1 + h] != '#' {
                                ok = false;
                                break;
                            }
                        }
                        if ok {
                            found = Some(k);
                            break;
                        }
                    }
                    k += 1;
                }
                if let Some(end_idx) = found {
                    let s: String = chars[j..end_idx].iter().collect();
                    line += s.chars().filter(|&c| c == '\n').count() as i64;
                    tokens.push(Tok {
                        kind: TokKind::Str,
                        text: s,
                        line,
                    });
                    pos = end_idx + 1 + hashes;
                    continue;
                }
            }
        }
        if ch.is_alphabetic() || ch == '_' {
            let start = pos;
            while pos < n && (chars[pos].is_alphanumeric() || chars[pos] == '_') {
                pos += 1;
            }
            let ident: String = chars[start..pos].iter().collect();
            if matches!(ident.as_str(), "L" | "u8" | "u" | "U") && pos < n && chars[pos] == '"' {
                let (s, next_pos, next_line) = read_py_string(&chars, pos, '"', false, line);
                pos = next_pos;
                line = next_line;
                tokens.push(Tok {
                    kind: TokKind::Str,
                    text: s,
                    line,
                });
                continue;
            }
            tokens.push(Tok {
                kind: TokKind::Ident,
                text: ident,
                line,
            });
            continue;
        }
        if ch.is_ascii_digit() {
            let start = pos;
            while pos < n && (chars[pos].is_alphanumeric() || matches!(chars[pos], '.' | '_')) {
                pos += 1;
            }
            tokens.push(Tok {
                kind: TokKind::Ident,
                text: chars[start..pos].iter().collect(),
                line,
            });
            continue;
        }
        if ch == ':' && pos + 1 < n && chars[pos + 1] == ':' {
            tokens.push(Tok {
                kind: TokKind::Punct,
                text: "::".to_string(),
                line,
            });
            pos += 2;
            continue;
        }
        if matches!(
            ch,
            '(' | ')' | '[' | ']' | '{' | '}' | ',' | '.' | '=' | '+' | ';' | '#' | '*' | '!' | '&' | ':'
        ) {
            tokens.push(Tok {
                kind: TokKind::Punct,
                text: ch.to_string(),
                line,
            });
        }
        pos += 1;
    }
    tokens
}

fn is_c_type_keyword(s: &str) -> bool {
    matches!(
        s,
        "const"
            | "char"
            | "void"
            | "int"
            | "unsigned"
            | "signed"
            | "long"
            | "short"
            | "struct"
            | "wchar_t"
            | "LPCSTR"
            | "LPCWSTR"
            | "LPCTSTR"
            | "Lmid_t"
            | "HMODULE"
            | "HANDLE"
    )
}

fn eval_c_rs_arg(toks: &[Tok], env: &BTreeMap<String, LatticeVal>) -> LatticeVal {
    let mut cleaned: Vec<Tok> = toks
        .iter()
        .filter(|t| t.kind != TokKind::Nl)
        .cloned()
        .collect();
    while cleaned
        .first()
        .is_some_and(|t| t.kind == TokKind::Punct && t.text == "&")
    {
        cleaned.remove(0);
    }
    if cleaned.is_empty() {
        return LatticeVal::Bottom;
    }
    if cleaned.len() == 1 && cleaned[0].kind == TokKind::Ident {
        let ident = cleaned[0].text.as_str();
        if matches!(ident, "NULL" | "nullptr" | "0" | "None") {
            return LatticeVal::Bottom;
        }
        return env.get(ident).cloned().unwrap_or(LatticeVal::Top);
    }
    if cleaned.iter().all(|t| t.kind == TokKind::Str) {
        let joined: String = cleaned.iter().map(|t| t.text.as_str()).collect();
        return LatticeVal::Const(joined);
    }
    if cleaned.len() >= 4
        && cleaned[0].kind == TokKind::Ident
        && cleaned[0].text == "format"
        && cleaned[1].kind == TokKind::Punct
        && cleaned[1].text == "!"
        && cleaned[2].kind == TokKind::Punct
        && cleaned[2].text == "("
    {
        let c_end = find_matching_close(&cleaned, 2, "(", ")");
        let fargs: Vec<Vec<Tok>> = split_top_level(&cleaned[3..c_end], ",")
            .into_iter()
            .filter(|a| !a.is_empty())
            .collect();
        if let Some(first_a) = fargs.first() {
            if first_a.len() == 1 && first_a[0].kind == TokKind::Str {
                let fmt = &first_a[0].text;
                let Some(brace) = fmt.find('{') else {
                    return LatticeVal::Const(fmt.clone());
                };
                let prefix = &fmt[..brace];
                if fargs.len() == 2 {
                    if let LatticeVal::Const(arg_v) = eval_c_rs_arg(&fargs[1], env) {
                        if let Some(rel_close) = fmt[brace..].find('}') {
                            let close_b = brace + rel_close;
                            if !fmt[close_b + 1..].contains('{') {
                                return LatticeVal::Const(format!(
                                    "{prefix}{arg_v}{}",
                                    &fmt[close_b + 1..]
                                ));
                            }
                        }
                    }
                }
                return make_dynamic_prefix(prefix);
            }
        }
    }
    if cleaned.len() >= 4
        && cleaned[0].kind == TokKind::Ident
        && cleaned[1].kind == TokKind::Punct
        && cleaned[1].text == "."
        && cleaned[2].kind == TokKind::Ident
        && matches!(cleaned[2].text.as_str(), "c_str" | "as_str" | "as_ptr")
    {
        return env
            .get(&cleaned[0].text)
            .cloned()
            .unwrap_or(LatticeVal::Top);
    }
    let plus_parts = split_top_level(&cleaned, "+");
    if plus_parts.len() > 1 {
        let mut acc = eval_c_rs_arg(&plus_parts[0], env);
        for part in &plus_parts[1..] {
            acc = l_concat(acc, eval_c_rs_arg(part, env));
        }
        return acc;
    }
    LatticeVal::Top
}

fn scan_c_rs_source(member_path: &str, data: &[u8]) -> Vec<Callsite> {
    let text = String::from_utf8_lossy(data);
    let tokens = tokenize_c_rs(&text);
    let norm_path = strip_dot_slash(member_path).to_string();
    let parent = posix_parent(&norm_path);
    let rpath_dirs = if parent.is_empty() {
        Vec::new()
    } else {
        vec![parent]
    };

    let mut env: BTreeMap<String, LatticeVal> = BTreeMap::new();
    let n = tokens.len();
    let mut i = 0usize;
    while i < n {
        let t = &tokens[i];
        if t.kind == TokKind::Punct
            && t.text == "#"
            && i + 3 < n
            && tokens[i + 1].kind == TokKind::Ident
            && tokens[i + 1].text == "define"
            && tokens[i + 2].kind == TokKind::Ident
        {
            let name = tokens[i + 2].text.clone();
            let mut j = i + 3;
            let mut s_parts = String::new();
            while j < n && tokens[j].kind == TokKind::Str {
                s_parts.push_str(&tokens[j].text);
                j += 1;
            }
            if !s_parts.is_empty() {
                let val = LatticeVal::Const(s_parts);
                let merged = match env.get(&name) {
                    Some(prev) => l_join(prev.clone(), val),
                    None => val,
                };
                env.insert(name, merged);
            }
            i = j;
            continue;
        }
        if t.kind == TokKind::Ident
            && i + 2 < n
            && tokens[i + 1].kind == TokKind::Punct
            && tokens[i + 1].text == "="
            && tokens[i + 2].kind == TokKind::Str
        {
            let name = t.text.clone();
            let mut j = i + 2;
            let mut s_parts = String::new();
            while j < n && tokens[j].kind == TokKind::Str {
                s_parts.push_str(&tokens[j].text);
                j += 1;
            }
            let val = LatticeVal::Const(s_parts);
            let merged = match env.get(&name) {
                Some(prev) => l_join(prev.clone(), val),
                None => val,
            };
            env.insert(name, merged);
            i = j;
            continue;
        }
        if t.kind == TokKind::Ident
            && i + 4 < n
            && tokens[i + 1].kind == TokKind::Punct
            && tokens[i + 1].text == "["
        {
            let c_idx = find_matching_close(&tokens, i + 1, "[", "]");
            if c_idx + 2 < n
                && tokens[c_idx + 1].kind == TokKind::Punct
                && tokens[c_idx + 1].text == "="
                && tokens[c_idx + 2].kind == TokKind::Str
            {
                let name = t.text.clone();
                let mut j = c_idx + 2;
                let mut s_parts = String::new();
                while j < n && tokens[j].kind == TokKind::Str {
                    s_parts.push_str(&tokens[j].text);
                    j += 1;
                }
                let val = LatticeVal::Const(s_parts);
                let merged = match env.get(&name) {
                    Some(prev) => l_join(prev.clone(), val),
                    None => val,
                };
                env.insert(name, merged);
                i = j;
                continue;
            }
        }
        if t.kind == TokKind::Ident
            && matches!(t.text.as_str(), "const" | "static" | "let")
            && i + 3 < n
            && tokens[i + 1].kind == TokKind::Ident
            && tokens[i + 2].kind == TokKind::Punct
            && tokens[i + 2].text == ":"
        {
            let name = tokens[i + 1].text.clone();
            let mut j = i + 3;
            while j < n
                && tokens[j].kind != TokKind::Nl
                && !(tokens[j].kind == TokKind::Punct
                    && matches!(tokens[j].text.as_str(), "=" | ";"))
            {
                j += 1;
            }
            if j + 1 < n
                && tokens[j].kind == TokKind::Punct
                && tokens[j].text == "="
                && tokens[j + 1].kind == TokKind::Str
            {
                let mut k = j + 1;
                let mut s_parts = String::new();
                while k < n && tokens[k].kind == TokKind::Str {
                    s_parts.push_str(&tokens[k].text);
                    k += 1;
                }
                let val = LatticeVal::Const(s_parts);
                let merged = match env.get(&name) {
                    Some(prev) => l_join(prev.clone(), val),
                    None => val,
                };
                env.insert(name, merged);
                i = k;
                continue;
            }
        }
        i += 1;
    }

    let non_nl: Vec<Tok> = tokens
        .into_iter()
        .filter(|t| t.kind != TokKind::Nl)
        .collect();
    let m = non_nl.len();
    let mut callsites = Vec::new();
    let mut idx = 0usize;
    while idx < m {
        let t = &non_nl[idx];
        let mut sink = "";
        let mut arg_index = 0usize;
        let mut open_idx: Option<usize> = None;

        if t.kind == TokKind::Ident
            && matches!(
                t.text.as_str(),
                "dlopen"
                    | "dlmopen"
                    | "LoadLibraryA"
                    | "LoadLibraryW"
                    | "LoadLibraryExA"
                    | "LoadLibraryExW"
            )
            && idx + 1 < m
            && non_nl[idx + 1].kind == TokKind::Punct
            && non_nl[idx + 1].text == "("
        {
            let prev_is_decl = idx > 0
                && non_nl[idx - 1].kind == TokKind::Ident
                && matches!(
                    non_nl[idx - 1].text.as_str(),
                    "fn" | "extern" | "typedef" | "define"
                );
            if !prev_is_decl {
                sink = t.text.as_str();
                arg_index = if sink == "dlmopen" { 1 } else { 0 };
                open_idx = Some(idx + 1);
            }
        } else if t.kind == TokKind::Ident
            && t.text == "Library"
            && idx + 3 < m
            && non_nl[idx + 1].kind == TokKind::Punct
            && non_nl[idx + 1].text == "::"
            && non_nl[idx + 2].kind == TokKind::Ident
            && non_nl[idx + 2].text == "new"
            && non_nl[idx + 3].kind == TokKind::Punct
            && non_nl[idx + 3].text == "("
        {
            sink = "Library::new";
            arg_index = 0;
            open_idx = Some(idx + 3);
        }

        if let Some(oi) = open_idx {
            let close_idx = find_matching_close(&non_nl, oi, "(", ")");
            let args: Vec<Vec<Tok>> = split_top_level(&non_nl[oi + 1..close_idx], ",")
                .into_iter()
                .filter(|a| !a.is_empty())
                .collect();
            if let Some(target_arg) = args.get(arg_index) {
                if target_arg
                    .first()
                    .is_some_and(|ft| ft.kind == TokKind::Ident && is_c_type_keyword(&ft.text))
                {
                    idx = close_idx + 1;
                    continue;
                }
                let val = eval_c_rs_arg(target_arg, &env);
                if val != LatticeVal::Bottom {
                    callsites.push(Callsite {
                        member: member_path.to_string(),
                        line: t.line,
                        sink: sink.to_string(),
                        is_find_library: false,
                        rpath_dirs: rpath_dirs.clone(),
                        val,
                    });
                }
            }
            idx = close_idx + 1;
            continue;
        }
        idx += 1;
    }

    callsites
}

// ---------------------------------------------------------------------------
// Plane 4: .pyc Extracted Zlib / Bytecode Scanner
// ---------------------------------------------------------------------------

fn is_pyc_trigger(word: &str) -> bool {
    matches!(
        word,
        "CDLL"
            | "WinDLL"
            | "PyDLL"
            | "OleDLL"
            | "LoadLibrary"
            | "LoadLibraryA"
            | "LoadLibraryW"
            | "LoadLibraryExA"
            | "LoadLibraryExW"
            | "dlopen"
            | "dlmopen"
            | "find_library"
    )
}

fn is_path_tok_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'.' | b'-' | b'+' | b'_' | b'/' | b'\\' | b'@' | b'$' | b'{' | b'}'
        )
}

fn scan_pyc_member(m: &ArchiveMember) -> Vec<Callsite> {
    if m.kind != "file" || !m.path.to_ascii_lowercase().ends_with(".pyc") {
        return Vec::new();
    }
    let extra = if m.extra_scan.is_empty() && !m.data.is_empty() {
        extract_pyc_zlib_payloads(&m.path, &m.data)
    } else {
        m.extra_scan.clone()
    };
    let mut combined = extra;
    if m.data.len() > 16 {
        combined.extend_from_slice(&m.data[16..]);
    }
    if combined.is_empty() {
        return Vec::new();
    }

    let n = combined.len();
    let mut has_trigger = false;
    let mut idx = 0usize;
    while idx < n {
        let b = combined[idx];
        if b.is_ascii_alphabetic() || b == b'_' {
            let start = idx;
            while idx < n && (combined[idx].is_ascii_alphanumeric() || combined[idx] == b'_') {
                idx += 1;
            }
            if idx - start <= 32 {
                if let Ok(word) = std::str::from_utf8(&combined[start..idx]) {
                    if is_pyc_trigger(word) {
                        has_trigger = true;
                        break;
                    }
                }
            }
        } else {
            idx += 1;
        }
    }
    if !has_trigger {
        return Vec::new();
    }

    let mut lib_lits = BTreeSet::new();
    idx = 0;
    while idx < n {
        if is_path_tok_byte(combined[idx]) {
            let start = idx;
            while idx < n && is_path_tok_byte(combined[idx]) {
                idx += 1;
            }
            let len = idx - start;
            if (4..=256).contains(&len) {
                if let Ok(cand) = std::str::from_utf8(&combined[start..idx]) {
                    if is_shared_lib_literal(cand) {
                        lib_lits.insert(cand.to_string());
                    }
                }
            }
        } else {
            idx += 1;
        }
    }

    let parent = posix_parent(strip_dot_slash(&m.path));
    let rpath_dirs = if parent.is_empty() {
        Vec::new()
    } else {
        vec![parent]
    };
    lib_lits
        .into_iter()
        .map(|lit| Callsite {
            member: m.path.clone(),
            line: 0,
            sink: "pyc_dlopen".to_string(),
            is_find_library: false,
            rpath_dirs: rpath_dirs.clone(),
            val: LatticeVal::Const(lit),
        })
        .collect()
}

// ---------------------------------------------------------------------------
// Candidate Resolution & Core Kernel (1:1 Python Parity)
// ---------------------------------------------------------------------------

fn match_find_library(stem: &str, allowed_libs: &BTreeSet<String>) -> bool {
    let low = stem.trim().to_ascii_lowercase();
    if low.is_empty() {
        return false;
    }
    if allowed_libs.contains(&low) {
        return true;
    }
    let norm = low.replace('\\', "/");
    let base = norm.rsplit('/').next().unwrap_or("");
    if allowed_libs.contains(base) {
        return true;
    }
    let prefixes: Vec<String> = if base.starts_with("lib") {
        vec![base.to_string()]
    } else {
        vec![format!("lib{base}"), base.to_string()]
    };
    for pref in &prefixes {
        if allowed_libs.contains(&format!("{pref}.so"))
            || allowed_libs.contains(&format!("{pref}.dylib"))
            || allowed_libs.contains(&format!("{pref}.dll"))
        {
            return true;
        }
        let so_dot = format!("{pref}.so.");
        let dot = format!("{pref}.");
        for lib in allowed_libs {
            if lib.starts_with(&so_dot) || (lib.starts_with(&dot) && lib.ends_with(".dylib")) {
                return true;
            }
        }
    }
    false
}

fn resolve_const_candidate(
    member_path: &str,
    candidate: &str,
    is_find_library: bool,
    rpath_dirs: &[String],
    provided_paths: &BTreeSet<String>,
    allowed_libs: &BTreeSet<String>,
) -> bool {
    if is_find_library {
        return match_find_library(candidate, allowed_libs);
    }
    let norm_cand = candidate.replace('\\', "/");
    if allowed_libs.contains(&norm_cand.to_ascii_lowercase()) {
        return true;
    }
    if provided_paths.contains(&strip_dot_slash(&norm_cand).to_ascii_lowercase()) {
        return true;
    }
    if strip_rpath_token(&norm_cand).is_some() {
        let (escaped, resolved_rel) = resolve_rpath_entry(member_path, &norm_cand);
        if !escaped {
            if let Some(rel) = resolved_rel {
                if provided_paths.contains(&rel.to_ascii_lowercase()) {
                    return true;
                }
            }
        }
    }
    if let Some(sub) = norm_cand.strip_prefix("@rpath/") {
        for rdir in rpath_dirs {
            let joined = posix_join_two(rdir, sub);
            if provided_paths.contains(&strip_dot_slash(&joined).to_ascii_lowercase()) {
                return true;
            }
        }
    }
    let base = norm_cand.rsplit('/').next().unwrap_or("");
    if allowed_libs.contains(&base.to_ascii_lowercase()) {
        return true;
    }
    for rdir in rpath_dirs {
        let joined = posix_join_two(rdir, base);
        if provided_paths.contains(&strip_dot_slash(&joined).to_ascii_lowercase()) {
            return true;
        }
    }
    false
}

fn resolve_prefix_item(
    member_path: &str,
    item: &str,
    is_find_library: bool,
    rpath_dirs: &[String],
    provided_paths: &BTreeSet<String>,
    allowed_libs: &BTreeSet<String>,
) -> bool {
    if let Some(raw) = item.strip_suffix('*') {
        let norm = raw.replace('\\', "/");
        let base_pref = norm.rsplit('/').next().unwrap_or("").to_ascii_lowercase();
        if base_pref.is_empty() {
            return false;
        }
        if allowed_libs.iter().any(|lib| lib.starts_with(&base_pref)) {
            return true;
        }
        if is_find_library {
            let lib_pref = if base_pref.starts_with("lib") {
                base_pref
            } else {
                format!("lib{base_pref}")
            };
            return allowed_libs.iter().any(|lib| lib.starts_with(&lib_pref));
        }
        return false;
    }
    resolve_const_candidate(
        member_path,
        item,
        is_find_library,
        rpath_dirs,
        provided_paths,
        allowed_libs,
    )
}

fn str_vec_to_json(items: &[String]) -> JsonVal {
    JsonVal::Arr(items.iter().cloned().map(JsonVal::Str).collect())
}

fn compute_pre_ir_sha(
    artifact_sha256: &str,
    declared_run_exports: &[String],
    dlopen_allowlist: &[String],
    allow_top_patterns: &[String],
    exclude_tests: bool,
) -> String {
    let mut m = BTreeMap::new();
    m.insert(
        "allow_top_patterns".to_string(),
        str_vec_to_json(allow_top_patterns),
    );
    m.insert(
        "artifact_sha256".to_string(),
        JsonVal::Str(artifact_sha256.to_string()),
    );
    m.insert("cmd".to_string(), JsonVal::Str("prove_dlopen".to_string()));
    m.insert(
        "declared_run_exports".to_string(),
        str_vec_to_json(declared_run_exports),
    );
    m.insert(
        "dlopen_allowlist".to_string(),
        str_vec_to_json(dlopen_allowlist),
    );
    if exclude_tests {
        m.insert("exclude_tests".to_string(), JsonVal::Bool(true));
    }
    sha256_hex(to_canonical_json(&JsonVal::Obj(m)).as_bytes())
}

fn compute_malformed_sha(artifact_sha256: &str) -> String {
    let mut m = BTreeMap::new();
    m.insert(
        "artifact_sha256".to_string(),
        JsonVal::Str(artifact_sha256.to_string()),
    );
    m.insert("cmd".to_string(), JsonVal::Str("prove_dlopen".to_string()));
    m.insert("error".to_string(), JsonVal::Str("malformed_ir".to_string()));
    sha256_hex(to_canonical_json(&JsonVal::Obj(m)).as_bytes())
}

#[allow(clippy::too_many_arguments)]
fn compute_input_sha(
    artifact_sha256: &str,
    declared_run_exports: &[String],
    dlopen_allowlist: &[String],
    allow_top_patterns: &[String],
    sys_allowlist: &[String],
    provided_libs: &[String],
    members: &[ArchiveMember],
    member_data_shas: &[String],
    exclude_tests: bool,
) -> String {
    let mut mem_arr = Vec::with_capacity(members.len());
    for (m, dsha) in members.iter().zip(member_data_shas.iter()) {
        let mut mo = BTreeMap::new();
        mo.insert("data_sha256".to_string(), JsonVal::Str(dsha.clone()));
        mo.insert(
            "extra_scan_sha256".to_string(),
            JsonVal::Str(sha256_hex(&m.extra_scan)),
        );
        mo.insert("kind".to_string(), JsonVal::Str(m.kind.clone()));
        mo.insert(
            "link_target".to_string(),
            JsonVal::Str(m.link_target.clone()),
        );
        mo.insert("path".to_string(), JsonVal::Str(m.path.clone()));
        mem_arr.push(JsonVal::Obj(mo));
    }
    let mut root = BTreeMap::new();
    root.insert(
        "allow_top_patterns".to_string(),
        str_vec_to_json(allow_top_patterns),
    );
    root.insert(
        "artifact_sha256".to_string(),
        JsonVal::Str(artifact_sha256.to_string()),
    );
    root.insert("cmd".to_string(), JsonVal::Str("prove_dlopen".to_string()));
    root.insert(
        "declared_run_exports".to_string(),
        str_vec_to_json(declared_run_exports),
    );
    root.insert(
        "dlopen_allowlist".to_string(),
        str_vec_to_json(dlopen_allowlist),
    );
    if exclude_tests {
        root.insert("exclude_tests".to_string(), JsonVal::Bool(true));
    }
    root.insert("members".to_string(), JsonVal::Arr(mem_arr));
    root.insert("provided_libs".to_string(), str_vec_to_json(provided_libs));
    root.insert("sys_allowlist".to_string(), str_vec_to_json(sys_allowlist));
    sha256_hex(to_canonical_json(&JsonVal::Obj(root)).as_bytes())
}

fn finalize_dlopen_response(
    artifact_sha256: &str,
    input_sha256: &str,
    verdict: &str,
    reason_code: &str,
    witness: BTreeMap<String, JsonVal>,
) -> JsonVal {
    let mut out = BTreeMap::new();
    out.insert(
        "artifact_sha256".to_string(),
        JsonVal::Str(artifact_sha256.to_string()),
    );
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
    out.insert(
        "receipt_sha256".to_string(),
        JsonVal::Str(sha256_hex(canonical.as_bytes())),
    );
    JsonVal::Obj(out)
}

fn is_c_source_path(low_path: &str) -> bool {
    [".c", ".cc", ".cpp", ".h", ".hpp", ".cxx", ".rs"]
        .iter()
        .any(|ext| low_path.ends_with(ext))
}

fn is_bad_path_or_link(m: &ArchiveMember) -> bool {
    let is_link = m.kind == "symlink" || m.kind == "hardlink";
    is_unsafe_member_path(&m.path) || (is_link && is_escaping_link(&m.path, &m.link_target))
}

#[allow(clippy::too_many_arguments)]
fn prove_dlopen_resolved(
    artifact_sha256: &str,
    members: &[ArchiveMember],
    declared_run_exports: &[String],
    dlopen_allowlist: &[String],
    allow_top_patterns: &[String],
    sys_allowlist: &[String],
    provided_libs: &[String],
    exclude_tests: bool,
) -> JsonVal {
    let member_data_shas: Vec<String> = members
        .iter()
        .map(|m| {
            m.precomputed_data_sha256
                .clone()
                .unwrap_or_else(|| sha256_hex(&m.data))
        })
        .collect();
    let input_sha = compute_input_sha(
        artifact_sha256,
        declared_run_exports,
        dlopen_allowlist,
        allow_top_patterns,
        sys_allowlist,
        provided_libs,
        members,
        &member_data_shas,
        exclude_tests,
    );

    // Hard Security Dominance Gate (Pass 1): path/link escapes NEVER overridable.
    for m in members {
        if is_bad_path_or_link(m) {
            let mut w = BTreeMap::new();
            w.insert("member".to_string(), JsonVal::Str(m.path.clone()));
            w.insert("link_target".to_string(), JsonVal::Str(m.link_target.clone()));
            return finalize_dlopen_response(
                artifact_sha256,
                &input_sha,
                "BLACK",
                "BLACK_ARCHIVE_LINK_OR_PATH_ESCAPE",
                w,
            );
        }
    }

    let mut allowed_libs: BTreeSet<String> = BTreeSet::new();
    for group in [
        sys_allowlist,
        declared_run_exports,
        dlopen_allowlist,
        provided_libs,
    ] {
        for item in group {
            if !item.is_empty() {
                allowed_libs.insert(item.to_ascii_lowercase());
            }
        }
    }
    let mut provided_paths: BTreeSet<String> = BTreeSet::new();
    for m in members {
        if is_unsafe_member_path(&m.path) {
            continue;
        }
        let is_link = m.kind == "symlink" || m.kind == "hardlink";
        if m.kind == "file" || (is_link && !is_escaping_link(&m.path, &m.link_target)) {
            let norm = strip_dot_slash(&m.path);
            if !norm.is_empty() {
                provided_paths.insert(norm.to_ascii_lowercase());
            }
            let base = norm.rsplit('/').next().unwrap_or(norm);
            if !base.is_empty() {
                allowed_libs.insert(base.to_ascii_lowercase());
            }
        }
    }

    // Hard Security Dominance Gate (Pass 2): binary header, UPX, and RPATH escape.
    let mut parsed_bins: Vec<Option<ParsedDlopenBinary>> = Vec::with_capacity(members.len());
    let mut resolved_rpath_map: Vec<Vec<String>> = Vec::with_capacity(members.len());
    for m in members {
        match inspect_binary_dlopen(m) {
            BinaryInspect::Upx => {
                let mut w = BTreeMap::new();
                w.insert("member".to_string(), JsonVal::Str(m.path.clone()));
                return finalize_dlopen_response(
                    artifact_sha256,
                    &input_sha,
                    "BLACK",
                    "BLACK_PACKED_BINARY",
                    w,
                );
            }
            BinaryInspect::Err(detail) => {
                let mut w = BTreeMap::new();
                w.insert("member".to_string(), JsonVal::Str(m.path.clone()));
                w.insert("detail".to_string(), JsonVal::Str(detail.to_string()));
                return finalize_dlopen_response(
                    artifact_sha256,
                    &input_sha,
                    "BLACK",
                    "BLACK_MALFORMED_BINARY_HEADER",
                    w,
                );
            }
            BinaryInspect::Ok(pbin) => {
                for sn in &pbin.sonames {
                    let norm = sn.replace('\\', "/");
                    let base = norm.rsplit('/').next().unwrap_or(&norm);
                    if !base.is_empty() {
                        allowed_libs.insert(base.to_ascii_lowercase());
                    }
                }
                let mut rdirs = Vec::new();
                for rp in &pbin.rpaths {
                    let (escaped, rdir) = resolve_rpath_entry(&m.path, rp);
                    if escaped {
                        let mut w = BTreeMap::new();
                        w.insert("member".to_string(), JsonVal::Str(m.path.clone()));
                        w.insert("rpath".to_string(), JsonVal::Str(rp.clone()));
                        return finalize_dlopen_response(
                            artifact_sha256,
                            &input_sha,
                            "BLACK",
                            "BLACK_RPATH_ESCAPE",
                            w,
                        );
                    }
                    if let Some(d) = rdir {
                        if !rdirs.contains(&d) {
                            rdirs.push(d);
                        }
                    }
                }
                parsed_bins.push(Some(pbin));
                resolved_rpath_map.push(rdirs);
            }
            BinaryInspect::None => {
                parsed_bins.push(None);
                resolved_rpath_map.push(Vec::new());
            }
        }
    }

    // Collect callsites across all 4 planes.
    let mut callsites: Vec<Callsite> = Vec::new();
    let mut excluded_test_members: usize = 0;
    for ((m, pbin), rdirs) in members
        .iter()
        .zip(parsed_bins.iter())
        .zip(resolved_rpath_map.iter())
    {
        if m.kind != "file" {
            continue;
        }
        if exclude_tests && is_shipped_test_member(&m.path) {
            excluded_test_members += 1;
            continue;
        }
        let low = m.path.to_ascii_lowercase();
        if low.ends_with(".py") && !m.data.is_empty() {
            callsites.extend(scan_py_source(&m.path, &m.data));
        } else if is_c_source_path(&low) && !m.data.is_empty() {
            callsites.extend(scan_c_rs_source(&m.path, &m.data));
        } else if low.ends_with(".pyc") {
            callsites.extend(scan_pyc_member(m));
        } else if let Some(bin) = pbin {
            let matched_sym = bin
                .imported_symbols
                .iter()
                .find(|s| is_binary_dlopen_sym(s));
            if let Some(sink) = matched_sym {
                let mut static_known = BTreeSet::new();
                for x in bin.needed.iter().chain(bin.sonames.iter()) {
                    let norm = x.replace('\\', "/");
                    let base = norm.rsplit('/').next().unwrap_or(&norm);
                    static_known.insert(base.to_ascii_lowercase());
                }
                let cands: Vec<&String> = bin
                    .ro_strings
                    .iter()
                    .filter(|lit| {
                        let norm = lit.replace('\\', "/");
                        let base = norm.rsplit('/').next().unwrap_or(&norm);
                        !static_known.contains(&base.to_ascii_lowercase())
                    })
                    .collect();
                if cands.is_empty() {
                    callsites.push(Callsite {
                        member: m.path.clone(),
                        line: 0,
                        sink: sink.clone(),
                        is_find_library: false,
                        rpath_dirs: rdirs.clone(),
                        val: LatticeVal::Top,
                    });
                } else {
                    for cand in cands {
                        callsites.push(Callsite {
                            member: m.path.clone(),
                            line: 0,
                            sink: sink.clone(),
                            is_find_library: false,
                            rpath_dirs: rdirs.clone(),
                            val: LatticeVal::Const(cand.clone()),
                        });
                    }
                }
            }
        }
    }

    let mut resolved_count = 0i64;
    let mut unresolved: Vec<(String, i64, String, String, &'static str)> = Vec::new();
    let mut unbounded: Vec<(String, i64, String)> = Vec::new();

    for cs in &callsites {
        match &cs.val {
            LatticeVal::Bottom => {}
            LatticeVal::Const(cand) => {
                if strip_rpath_token(cand).is_some() {
                    let (escaped, _) = resolve_rpath_entry(&cs.member, cand);
                    if escaped {
                        let mut w = BTreeMap::new();
                        w.insert("member".to_string(), JsonVal::Str(cs.member.clone()));
                        w.insert("rpath".to_string(), JsonVal::Str(cand.clone()));
                        return finalize_dlopen_response(
                            artifact_sha256,
                            &input_sha,
                            "BLACK",
                            "BLACK_RPATH_ESCAPE",
                            w,
                        );
                    }
                }
                if resolve_const_candidate(
                    &cs.member,
                    cand,
                    cs.is_find_library,
                    &cs.rpath_dirs,
                    &provided_paths,
                    &allowed_libs,
                ) {
                    resolved_count += 1;
                } else {
                    unresolved.push((
                        cs.member.clone(),
                        cs.line,
                        cs.sink.clone(),
                        cand.clone(),
                        "Const",
                    ));
                }
            }
            LatticeVal::PrefixSet(items) => {
                let mut bad = Vec::new();
                for item in items {
                    if !resolve_prefix_item(
                        &cs.member,
                        item,
                        cs.is_find_library,
                        &cs.rpath_dirs,
                        &provided_paths,
                        &allowed_libs,
                    ) {
                        bad.push(item.clone());
                    }
                }
                if bad.is_empty() {
                    resolved_count += 1;
                } else {
                    for item in bad {
                        unresolved.push((
                            cs.member.clone(),
                            cs.line,
                            cs.sink.clone(),
                            item,
                            "PrefixSet",
                        ));
                    }
                }
            }
            LatticeVal::Top => {
                let norm_m = strip_dot_slash(&cs.member);
                let tagged = format!("{norm_m}:{}", cs.sink);
                let allowed = allow_top_patterns
                    .iter()
                    .any(|pat| glob_match(pat, norm_m) || glob_match(pat, &tagged));
                if allowed {
                    resolved_count += 1;
                } else {
                    unbounded.push((cs.member.clone(), cs.line, cs.sink.clone()));
                }
            }
        }
    }

    unresolved.sort_by(|a, b| {
        a.0.cmp(&b.0)
            .then_with(|| a.1.cmp(&b.1))
            .then_with(|| a.2.cmp(&b.2))
            .then_with(|| a.3.cmp(&b.3))
    });
    unbounded.sort_by(|a, b| {
        a.0.cmp(&b.0)
            .then_with(|| a.1.cmp(&b.1))
            .then_with(|| a.2.cmp(&b.2))
    });

    let unresolved_json: Vec<JsonVal> = unresolved
        .iter()
        .map(|(member, line, sink, cand, lat)| {
            let mut o = BTreeMap::new();
            o.insert("candidate".to_string(), JsonVal::Str(cand.clone()));
            o.insert("lattice".to_string(), JsonVal::Str((*lat).to_string()));
            o.insert("line".to_string(), JsonVal::Int(*line));
            o.insert("member".to_string(), JsonVal::Str(member.clone()));
            o.insert("sink".to_string(), JsonVal::Str(sink.clone()));
            JsonVal::Obj(o)
        })
        .collect();
    let unbounded_json: Vec<JsonVal> = unbounded
        .iter()
        .map(|(member, line, sink)| {
            let mut o = BTreeMap::new();
            o.insert("lattice".to_string(), JsonVal::Str("Top".to_string()));
            o.insert("line".to_string(), JsonVal::Int(*line));
            o.insert("member".to_string(), JsonVal::Str(member.clone()));
            o.insert("sink".to_string(), JsonVal::Str(sink.clone()));
            JsonVal::Obj(o)
        })
        .collect();

    let members_scanned = members.len().saturating_sub(excluded_test_members) as i64;

    if let Some((first_m, _, first_s, first_c, _)) = unresolved.first() {
        let mut w = BTreeMap::new();
        w.insert("candidate".to_string(), JsonVal::Str(first_c.clone()));
        if exclude_tests {
            w.insert(
                "excluded_test_members".to_string(),
                JsonVal::Int(excluded_test_members as i64),
            );
        }
        w.insert("member".to_string(), JsonVal::Str(first_m.clone()));
        w.insert("members_scanned".to_string(), JsonVal::Int(members_scanned));
        w.insert("resolved_count".to_string(), JsonVal::Int(resolved_count));
        w.insert("sink".to_string(), JsonVal::Str(first_s.clone()));
        w.insert("unbounded".to_string(), JsonVal::Arr(unbounded_json));
        w.insert("unresolved".to_string(), JsonVal::Arr(unresolved_json));
        return finalize_dlopen_response(
            artifact_sha256,
            &input_sha,
            "BLACK",
            "BLACK_SHADOW_DEP_UNDECLARED",
            w,
        );
    }
    if let Some((first_m, _, first_s)) = unbounded.first() {
        let mut w = BTreeMap::new();
        if exclude_tests {
            w.insert(
                "excluded_test_members".to_string(),
                JsonVal::Int(excluded_test_members as i64),
            );
        }
        w.insert("member".to_string(), JsonVal::Str(first_m.clone()));
        w.insert("members_scanned".to_string(), JsonVal::Int(members_scanned));
        w.insert("resolved_count".to_string(), JsonVal::Int(resolved_count));
        w.insert("sink".to_string(), JsonVal::Str(first_s.clone()));
        w.insert("unbounded".to_string(), JsonVal::Arr(unbounded_json));
        w.insert("unresolved".to_string(), JsonVal::Arr(unresolved_json));
        return finalize_dlopen_response(
            artifact_sha256,
            &input_sha,
            "BLACK",
            "BLACK_UNBOUNDED_DYNAMIC_LOAD",
            w,
        );
    }
    let mut w = BTreeMap::new();
    if exclude_tests {
        w.insert(
            "excluded_test_members".to_string(),
            JsonVal::Int(excluded_test_members as i64),
        );
    }
    w.insert("members_scanned".to_string(), JsonVal::Int(members_scanned));
    w.insert("resolved_count".to_string(), JsonVal::Int(resolved_count));
    w.insert("unbounded".to_string(), JsonVal::Arr(Vec::new()));
    w.insert("unresolved".to_string(), JsonVal::Arr(Vec::new()));
    finalize_dlopen_response(
        artifact_sha256,
        &input_sha,
        "WHITE",
        "WHITE_DLOPEN_CLOSED",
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
            let extra_scan = if m.contains_key("extra_len") {
                slice_arena(
                    arena_ref,
                    as_int(m, "extra_off", 0),
                    as_int(m, "extra_len", 0),
                )?
            } else {
                hex_decode(as_str(m, "extra_scan_hex")).map_err(|_| "invalid hex".to_string())?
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
                extra_scan,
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
    let declared_run_exports = as_str_vec(obj, "declared_run_exports");
    let dlopen_allowlist = as_str_vec(obj, "dlopen_allowlist");
    let allow_top_patterns = as_str_vec(obj, "allow_top_patterns");
    let exclude_tests = as_bool(obj, "exclude_tests", false);
    let max_archive_bytes = as_int(obj, "max_archive_bytes", DEFAULT_MAX_ARCHIVE_BYTES as i64)
        .clamp(1, HARD_MAX_ARCHIVE_BYTES as i64) as usize;
    let max_expansion_ratio =
        as_int(obj, "max_expansion_ratio", DEFAULT_MAX_EXPANSION_RATIO as i64).max(1) as usize;

    let mut loaded =
        match load_archive_from_path(archive_path, max_archive_bytes, max_expansion_ratio) {
            Ok(b) => b,
            Err(ArchiveLoadError::UnsupportedCompression) => {
                return error_obj("UNSUPPORTED_ARCHIVE_COMPRESSION");
            }
            Err(ArchiveLoadError::Bomb {
                detail,
                artifact_sha256,
            }) => {
                let in_sha = compute_pre_ir_sha(
                    &artifact_sha256,
                    &declared_run_exports,
                    &dlopen_allowlist,
                    &allow_top_patterns,
                    exclude_tests,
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
                return finalize_dlopen_response(
                    &artifact_sha256,
                    &in_sha,
                    "BLACK",
                    "BLACK_DECOMPRESSION_BOMB",
                    w,
                );
            }
            Err(ArchiveLoadError::Escape {
                member,
                link_target,
                artifact_sha256,
            }) => {
                let in_sha = compute_pre_ir_sha(
                    &artifact_sha256,
                    &declared_run_exports,
                    &dlopen_allowlist,
                    &allow_top_patterns,
                    exclude_tests,
                );
                let mut w = BTreeMap::new();
                w.insert("member".to_string(), JsonVal::Str(member));
                w.insert("link_target".to_string(), JsonVal::Str(link_target));
                return finalize_dlopen_response(
                    &artifact_sha256,
                    &in_sha,
                    "BLACK",
                    "BLACK_ARCHIVE_LINK_OR_PATH_ESCAPE",
                    w,
                );
            }
            Err(ArchiveLoadError::Malformed {
                detail,
                artifact_sha256,
            }) => {
                let in_sha = compute_pre_ir_sha(
                    &artifact_sha256,
                    &declared_run_exports,
                    &dlopen_allowlist,
                    &allow_top_patterns,
                    exclude_tests,
                );
                let mut w = BTreeMap::new();
                w.insert("detail".to_string(), JsonVal::Str(detail));
                return finalize_dlopen_response(
                    &artifact_sha256,
                    &in_sha,
                    "BLACK",
                    "BLACK_MALFORMED_ARCHIVE",
                    w,
                );
            }
        };

    let (eff_exports, sys_allow) = if loaded.is_conda {
        let (_, exps, sys_a) = derive_conda_metadata(&mut loaded, &[], &declared_run_exports, None);
        (exps, merge_dlopen_sys_allowlist(sys_a))
    } else {
        (declared_run_exports, merge_dlopen_sys_allowlist(Vec::new()))
    };

    prove_dlopen_resolved(
        &loaded.artifact_sha256,
        &loaded.members,
        &eff_exports,
        &dlopen_allowlist,
        &allow_top_patterns,
        &sys_allow,
        &[],
        exclude_tests,
    )
}

pub fn handle_prove_dlopen(obj: &BTreeMap<String, JsonVal>) -> JsonVal {
    let archive_path = as_str(obj, "archive_path");
    if !archive_path.is_empty() && !obj.contains_key("members") {
        return handle_direct_archive_path(obj, archive_path);
    }

    let artifact_sha256 = as_str(obj, "artifact_sha256").to_string();
    let declared_run_exports = as_str_vec(obj, "declared_run_exports");
    let dlopen_allowlist = as_str_vec(obj, "dlopen_allowlist");
    let allow_top_patterns = as_str_vec(obj, "allow_top_patterns");
    let provided_libs = as_str_vec(obj, "provided_libs");
    let exclude_tests = as_bool(obj, "exclude_tests", false);
    let sys_allowlist = if obj.contains_key("sys_allowlist") {
        as_str_vec(obj, "sys_allowlist")
    } else {
        merge_dlopen_sys_allowlist(Vec::new())
    };

    if as_arr(obj, "members").len() > MAX_ARCHIVE_MEMBERS {
        let max_arc = as_int(obj, "max_archive_bytes", DEFAULT_MAX_ARCHIVE_BYTES as i64)
            .clamp(1, HARD_MAX_ARCHIVE_BYTES as i64) as usize;
        let in_sha = compute_pre_ir_sha(
            &artifact_sha256,
            &declared_run_exports,
            &dlopen_allowlist,
            &allow_top_patterns,
            exclude_tests,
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
        return finalize_dlopen_response(
            &artifact_sha256,
            &in_sha,
            "BLACK",
            "BLACK_DECOMPRESSION_BOMB",
            w,
        );
    }

    let members = match parse_ir_members(obj) {
        Ok(m) => m,
        Err(e) => {
            let in_sha = compute_malformed_sha(&artifact_sha256);
            let mut w = BTreeMap::new();
            w.insert("decode_error".to_string(), JsonVal::Str(e));
            return finalize_dlopen_response(
                &artifact_sha256,
                &in_sha,
                "BLACK",
                "BLACK_MALFORMED_PAYLOAD_IR",
                w,
            );
        }
    };

    prove_dlopen_resolved(
        &artifact_sha256,
        &members,
        &declared_run_exports,
        &dlopen_allowlist,
        &allow_top_patterns,
        &sys_allowlist,
        &provided_libs,
        exclude_tests,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::json::JsonParser;
    use crate::sha256::hex_encode;

    fn parse_obj(raw: &str) -> BTreeMap<String, JsonVal> {
        let mut p = JsonParser::new(raw);
        match p.parse_root().expect("valid json") {
            JsonVal::Obj(m) => m,
            _ => panic!("expected object"),
        }
    }

    #[test]
    fn test_py_lattice_const_prefix_top_and_allow_top() {
        let py_src = b"import ctypes\nLIB = 'libshadow.so.1'\nctypes.CDLL(LIB)\n";
        let req = format!(
            r#"{{"cmd":"prove_dlopen","members":[{{"path":"pkg/a.py","kind":"file","data_hex":"{}"}}]}}"#,
            hex_encode(py_src)
        );
        let res = handle_prove_dlopen(&parse_obj(&req));
        let JsonVal::Obj(ref m) = res else { panic!("obj") };
        assert_eq!(as_str(m, "verdict"), "BLACK");
        assert_eq!(as_str(m, "reason_code"), "BLACK_SHADOW_DEP_UNDECLARED");

        let req_ok = format!(
            r#"{{"cmd":"prove_dlopen","dlopen_allowlist":["libshadow.so.1"],"members":[{{"path":"pkg/a.py","kind":"file","data_hex":"{}"}}]}}"#,
            hex_encode(py_src)
        );
        let res_ok = handle_prove_dlopen(&parse_obj(&req_ok));
        let JsonVal::Obj(ref mok) = res_ok else { panic!("obj") };
        assert_eq!(as_str(mok, "verdict"), "WHITE");
        assert_eq!(as_str(mok, "reason_code"), "WHITE_DLOPEN_CLOSED");

        let top_src = b"import ctypes, os\nctypes.CDLL(os.environ['USER_LIB'])\n";
        let req_top = format!(
            r#"{{"cmd":"prove_dlopen","members":[{{"path":"pkg/dyn.py","kind":"file","data_hex":"{}"}}]}}"#,
            hex_encode(top_src)
        );
        let res_top = handle_prove_dlopen(&parse_obj(&req_top));
        let JsonVal::Obj(ref mt) = res_top else { panic!("obj") };
        assert_eq!(as_str(mt, "reason_code"), "BLACK_UNBOUNDED_DYNAMIC_LOAD");

        let req_top_ok = format!(
            r#"{{"cmd":"prove_dlopen","allow_top_patterns":["pkg/dyn.py"],"members":[{{"path":"pkg/dyn.py","kind":"file","data_hex":"{}"}}]}}"#,
            hex_encode(top_src)
        );
        let res_top_ok = handle_prove_dlopen(&parse_obj(&req_top_ok));
        let JsonVal::Obj(ref mtok) = res_top_ok else { panic!("obj") };
        assert_eq!(as_str(mtok, "verdict"), "WHITE");
    }

    #[test]
    fn test_rpath_escape_dominates_allowlists() {
        let (esc, _) = resolve_rpath_entry("lib/mod.so", "$ORIGIN/../../etc");
        assert!(esc);
        let (esc2, dir2) = resolve_rpath_entry("bin/app", "$ORIGIN/../lib");
        assert!(!esc2);
        assert_eq!(dir2.as_deref(), Some("lib"));
    }

    #[test]
    fn test_exclude_tests_and_os_sys_allowlist() {
        let test_py = b"import ctypes\nctypes.CDLL('libtestonly_fixture.so.1')\n";
        let os_py = b"import ctypes\nctypes.CDLL('libm.so')\nctypes.CDLL('libm.dylib')\nctypes.CDLL('api-ms-win-crt-math-l1-1-0.dll')\n";
        let req_default = format!(
            r#"{{"cmd":"prove_dlopen","members":[{{"path":"pkg/sub/tests/test_custom.py","kind":"file","data_hex":"{}"}},{{"path":"pkg/sub/core.py","kind":"file","data_hex":"{}"}}]}}"#,
            hex_encode(test_py),
            hex_encode(os_py)
        );
        let res_def = handle_prove_dlopen(&parse_obj(&req_default));
        let JsonVal::Obj(ref md) = res_def else { panic!("obj") };
        assert_eq!(as_str(md, "verdict"), "BLACK");
        assert_eq!(as_str(md, "reason_code"), "BLACK_SHADOW_DEP_UNDECLARED");

        let req_excl = format!(
            r#"{{"cmd":"prove_dlopen","exclude_tests":true,"members":[{{"path":"pkg/sub/tests/test_custom.py","kind":"file","data_hex":"{}"}},{{"path":"pkg/sub/core.py","kind":"file","data_hex":"{}"}}]}}"#,
            hex_encode(test_py),
            hex_encode(os_py)
        );
        let res_excl = handle_prove_dlopen(&parse_obj(&req_excl));
        let JsonVal::Obj(ref me) = res_excl else { panic!("obj") };
        assert_eq!(as_str(me, "verdict"), "WHITE");
        assert_eq!(as_str(me, "reason_code"), "WHITE_DLOPEN_CLOSED");
    }
}
