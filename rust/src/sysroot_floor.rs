//! Binary sysroot floor prover (glibc, macOS SDK, CUDA SM, CXXABI, PT_GNU_STACK, arch).
//! 1:1 Python parity with `pkg_probatio.sysroot_floor`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::Read;
use std::path::Path;

use crate::archive::{
    format_bomb_hint, load_archive_from_path, ArchiveLoadError, MAX_ARCHIVE_MEMBERS,
};
use crate::json::{
    as_arr, as_bool, as_int, as_str, as_str_vec, to_canonical_json, JsonParser, JsonVal,
};
use crate::payload::{is_escaping_link, is_unsafe_member_path, ArchiveMember};
use crate::sha256::{hex_decode, sha256_hex};

const DEFAULT_MAX_ARCHIVE_BYTES: usize = 536_870_912;
const DEFAULT_MAX_EXPANSION_RATIO: usize = 32;
const HARD_MAX_ARCHIVE_BYTES: usize = 1_073_741_824;
const MAX_SYSROOT_MEMBERS: usize = 4096;
const MAX_HEADERS: usize = 4096;
const RECEIPT_SCHEMA_VERSION: &str = "probatio-receipt/v2";

const GCC_TO_CXXABI: &[(u64, &str, &str)] = &[
    (14, "3.4.33", "1.3.15"),
    (13, "3.4.32", "1.3.15"),
    (12, "3.4.30", "1.3.13"),
    (11, "3.4.29", "1.3.13"),
    (10, "3.4.28", "1.3.12"),
    (9, "3.4.28", "1.3.12"),
    (8, "3.4.25", "1.3.11"),
    (7, "3.4.24", "1.3.11"),
    (6, "3.4.22", "1.3.10"),
    (5, "3.4.21", "1.3.9"),
    (4, "3.4.20", "1.3.8"),
];

type VerTuple = (u64, u64, u64);

fn parse_ver_tuple(raw: &str) -> Option<VerTuple> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    let parts: Vec<&str> = s.split('.').collect();
    if parts.is_empty() || parts.len() > 3 {
        return None;
    }
    let mut nums = [0u64; 3];
    for (idx, p) in parts.iter().enumerate() {
        if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        nums[idx] = p.parse::<u64>().ok()?;
    }
    Some((nums[0], nums[1], nums[2]))
}

fn format_ver_u32(val: u32) -> String {
    let major = (val >> 16) & 0xFFFF;
    let minor = (val >> 8) & 0xFF;
    let patch = val & 0xFF;
    if patch == 0 {
        format!("{major}.{minor}")
    } else {
        format!("{major}.{minor}.{patch}")
    }
}

fn extract_dep_pkg_name(spec: &str) -> String {
    let mut s = spec.trim();
    if let Some((_, after)) = s.rsplit_once("::") {
        s = after;
    }
    let mut tok = s.split_whitespace().next().unwrap_or("");
    for sep in ['<', '>', '=', '!', '~'] {
        if let Some((head, _)) = tok.split_once(sep) {
            tok = head;
        }
    }
    tok.trim().to_ascii_lowercase()
}

fn extract_dep_lower_bound(spec: &str) -> String {
    let trimmed = spec.trim();
    let mut parts = trimmed.split_whitespace();
    let _pkg = parts.next();
    let ver_expr = match parts.next() {
        Some(v) => v,
        None => return String::new(),
    };
    for clause in ver_expr.split(',') {
        let c = clause.trim();
        if let Some(rest) = c.strip_prefix(">=") {
            let cand = rest.trim().trim_end_matches(".*");
            if parse_ver_tuple(cand).is_some() {
                return cand.to_string();
            }
        } else if let Some(rest) = c.strip_prefix("==") {
            let cand = rest.trim().trim_end_matches(".*");
            if parse_ver_tuple(cand).is_some() {
                return cand.to_string();
            }
        } else if c.as_bytes().first().is_some_and(|b| b.is_ascii_digit()) {
            let cand = c.trim_end_matches(".*");
            if parse_ver_tuple(cand).is_some() {
                return cand.to_string();
            }
        }
    }
    String::new()
}

fn map_gcc_ver_to_cxxabi(ver_str: &str) -> String {
    let Some(vt) = parse_ver_tuple(ver_str) else {
        return String::new();
    };
    if vt.0 == 3 && vt.1 == 4 {
        return format!("GLIBCXX_{ver_str}");
    }
    for &(gcc_major, glibcxx, cxxabi) in GCC_TO_CXXABI {
        if vt.0 >= gcc_major {
            return format!("GLIBCXX_{glibcxx},CXXABI_{cxxabi}");
        }
    }
    "GLIBCXX_3.4.20,CXXABI_1.3.8".to_string()
}

fn parse_declared_cxxabi(raw: &str) -> (Option<VerTuple>, Option<VerTuple>) {
    let mut max_glibcxx = None;
    let mut max_cxxabi = None;
    for part in raw.split(',') {
        let tok = part.trim();
        if tok.is_empty() {
            continue;
        }
        let upper = tok.to_ascii_uppercase();
        if upper.starts_with("GLIBCXX_") {
            if let Some(vt) = parse_ver_tuple(&tok[8..]) {
                max_glibcxx = Some(vt);
            }
        } else if upper.starts_with("CXXABI_") {
            if let Some(vt) = parse_ver_tuple(&tok[7..]) {
                max_cxxabi = Some(vt);
            }
        } else if let Some(vt) = parse_ver_tuple(tok) {
            if vt.0 == 3 {
                max_glibcxx = Some(vt);
            } else if vt.0 == 1 {
                max_cxxabi = Some(vt);
            }
        }
    }
    (max_glibcxx, max_cxxabi)
}

fn cuda_min_for_sm(sm: u64) -> VerTuple {
    if sm >= 100 {
        (12, 8, 0)
    } else if sm >= 89 {
        (11, 8, 0)
    } else if sm >= 87 {
        (11, 4, 0)
    } else if sm >= 86 {
        (11, 1, 0)
    } else if sm >= 80 {
        (11, 0, 0)
    } else if sm >= 75 {
        (10, 0, 0)
    } else if sm >= 70 {
        (9, 0, 0)
    } else if sm >= 60 {
        (8, 0, 0)
    } else if sm >= 50 {
        (7, 0, 0)
    } else {
        (6, 5, 0)
    }
}

fn normalize_cuda_arch(raw: &str) -> Option<u64> {
    let mut s = raw.trim().to_ascii_lowercase();
    if let Some(rest) = s.strip_prefix("sm_") {
        s = rest.to_string();
    } else if let Some(rest) = s.strip_prefix("compute_") {
        s = rest.to_string();
    }
    let s = s.trim_end_matches('a');
    if !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) {
        s.parse::<u64>().ok()
    } else {
        None
    }
}

fn extract_index_json_from_members(members: &[ArchiveMember]) -> (String, Vec<String>) {
    for m in members {
        if m.kind != "file" || m.data.is_empty() {
            continue;
        }
        let norm = m.path.trim_start_matches("./");
        if norm == "info/index.json" {
            let text = String::from_utf8_lossy(&m.data);
            let mut parser = JsonParser::new(&text);
            if let Ok(JsonVal::Obj(doc)) = parser.parse_root() {
                let mut subdir = as_str(&doc, "subdir").to_string();
                if subdir.is_empty() && !as_str(&doc, "noarch").is_empty() {
                    subdir = "noarch".to_string();
                }
                let deps = as_str_vec(&doc, "depends");
                return (subdir, deps);
            }
            return (String::new(), Vec::new());
        }
    }
    (String::new(), Vec::new())
}

fn resolve_sysroot_policy(
    declared_glibc: &str,
    declared_osx: &str,
    declared_cuda: &str,
    declared_cxxabi: &str,
    target_subdir: &str,
    conda_subdir: &str,
    conda_depends: &[String],
) -> (String, String, String, String, String) {
    let eff_subdir = if !target_subdir.trim().is_empty() {
        target_subdir.trim().to_ascii_lowercase()
    } else {
        conda_subdir.trim().to_ascii_lowercase()
    };
    let mut eff_glibc = declared_glibc.trim().to_string();
    let mut eff_osx = declared_osx.trim().to_string();
    let mut eff_cuda = declared_cuda.trim().to_string();
    let mut eff_cxxabi = declared_cxxabi.trim().to_string();

    for dep in conda_depends {
        let pkg = extract_dep_pkg_name(dep);
        if pkg == "__glibc" && eff_glibc.is_empty() {
            eff_glibc = extract_dep_lower_bound(dep);
        } else if pkg == "__osx" && eff_osx.is_empty() {
            eff_osx = extract_dep_lower_bound(dep);
        } else if pkg == "__cuda" && eff_cuda.is_empty() {
            eff_cuda = extract_dep_lower_bound(dep);
        } else if (pkg == "libstdcxx-ng" || pkg == "libstdcxx") && eff_cxxabi.is_empty() {
            let lb = extract_dep_lower_bound(dep);
            if !lb.is_empty() {
                let mapped = map_gcc_ver_to_cxxabi(&lb);
                if !mapped.is_empty() {
                    eff_cxxabi = mapped;
                }
            }
        }
    }
    (eff_subdir, eff_glibc, eff_osx, eff_cuda, eff_cxxabi)
}

// ---------------------------------------------------------------------------
// Bounded Binary Parsers (ELF, Mach-O, PE, CUDA Fatbin/PTX)
// ---------------------------------------------------------------------------

fn read_u16(data: &[u8], off: usize, le: bool) -> Option<u16> {
    let slice = data.get(off..off.checked_add(2)?)?;
    let arr: [u8; 2] = slice.try_into().ok()?;
    Some(if le {
        u16::from_le_bytes(arr)
    } else {
        u16::from_be_bytes(arr)
    })
}

fn read_u32(data: &[u8], off: usize, le: bool) -> Option<u32> {
    let slice = data.get(off..off.checked_add(4)?)?;
    let arr: [u8; 4] = slice.try_into().ok()?;
    Some(if le {
        u32::from_le_bytes(arr)
    } else {
        u32::from_be_bytes(arr)
    })
}

fn read_u64(data: &[u8], off: usize, le: bool) -> Option<u64> {
    let slice = data.get(off..off.checked_add(8)?)?;
    let arr: [u8; 8] = slice.try_into().ok()?;
    Some(if le {
        u64::from_le_bytes(arr)
    } else {
        u64::from_be_bytes(arr)
    })
}

fn read_cstr(data: &[u8], off: usize, limit: usize) -> String {
    if off >= data.len() {
        return String::new();
    }
    let max_end = data.len().min(off.saturating_add(limit));
    let mut end = off;
    while end < max_end && data[end] != 0 {
        end += 1;
    }
    data[off..end]
        .iter()
        .filter(|&&b| b.is_ascii())
        .map(|&b| b as char)
        .collect()
}

struct ElfInfo {
    e_machine: u16,
    exec_stack_flags: Option<u32>,
    verneed_strings: Vec<String>,
}

fn scan_version_tokens(data: &[u8], prefix: &[u8], require_three: bool, out: &mut Vec<String>) {
    let mut i = 0usize;
    while i + prefix.len() < data.len() {
        if &data[i..i + prefix.len()] == prefix {
            let v_start = i + prefix.len();
            let mut cur = v_start;
            let mut dots = 0usize;
            let mut seg_digits = 0usize;
            let mut valid = true;
            while cur < data.len() && cur - v_start < 24 {
                let b = data[cur];
                if b.is_ascii_digit() {
                    seg_digits += 1;
                    cur += 1;
                } else if b == b'.' && seg_digits > 0 && dots < 2 {
                    dots += 1;
                    seg_digits = 0;
                    cur += 1;
                } else {
                    break;
                }
            }
            if seg_digits == 0 || (require_three && dots != 2) || (!require_three && dots == 0) {
                valid = false;
            }
            if valid {
                let full = String::from_utf8_lossy(&data[i..cur]).into_owned();
                out.push(full);
            }
            i = cur.max(i + 1);
        } else {
            i += 1;
        }
    }
}

fn parse_elf_info(data: &[u8]) -> Option<ElfInfo> {
    if data.len() < 20 || &data[0..4] != b"\x7fELF" {
        return None;
    }
    let ei_class = data[4];
    let ei_data = data[5];
    if (ei_class != 1 && ei_class != 2) || (ei_data != 1 && ei_data != 2) {
        return None;
    }
    let le = ei_data == 1;
    let is_64 = ei_class == 2;
    let e_machine = read_u16(data, 18, le)?;

    let (e_phoff, e_shoff, e_phentsize, e_phnum, e_shentsize, e_shnum) = if is_64 {
        (
            read_u64(data, 32, le).unwrap_or(0) as usize,
            read_u64(data, 40, le).unwrap_or(0) as usize,
            read_u16(data, 54, le).unwrap_or(0) as usize,
            read_u16(data, 56, le).unwrap_or(0) as usize,
            read_u16(data, 58, le).unwrap_or(0) as usize,
            read_u16(data, 60, le).unwrap_or(0) as usize,
        )
    } else {
        (
            read_u32(data, 28, le).unwrap_or(0) as usize,
            read_u32(data, 32, le).unwrap_or(0) as usize,
            read_u16(data, 42, le).unwrap_or(0) as usize,
            read_u16(data, 44, le).unwrap_or(0) as usize,
            read_u16(data, 46, le).unwrap_or(0) as usize,
            read_u16(data, 48, le).unwrap_or(0) as usize,
        )
    };

    let mut exec_stack_flags = None;
    let min_ph_size = if is_64 { 56 } else { 32 };
    if e_phoff > 0 && e_phentsize >= min_ph_size {
        for idx in 0..e_phnum.min(MAX_HEADERS) {
            let Some(off) = e_phoff.checked_add(idx.saturating_mul(e_phentsize)) else {
                break;
            };
            if off.saturating_add(e_phentsize) > data.len() {
                break;
            }
            if read_u32(data, off, le) == Some(0x6474_E551) {
                let flags_off = off + if is_64 { 4 } else { 24 };
                if let Some(p_flags) = read_u32(data, flags_off, le) {
                    if (p_flags & 1) != 0 {
                        exec_stack_flags = Some(p_flags);
                        break;
                    }
                }
            }
        }
    }

    let mut verneed_strings = Vec::new();
    let min_sh_size = if is_64 { 64 } else { 40 };
    if e_shoff > 0 && e_shentsize >= min_sh_size && e_shnum > 0 {
        let sh_limit = e_shnum.min(MAX_HEADERS);
        let mut sections = Vec::with_capacity(sh_limit);
        for idx in 0..sh_limit {
            let Some(off) = e_shoff.checked_add(idx.saturating_mul(e_shentsize)) else {
                break;
            };
            if off.saturating_add(e_shentsize) > data.len() {
                break;
            }
            let sh_type = read_u32(data, off + 4, le).unwrap_or(0);
            let (sh_offset, sh_size, sh_link) = if is_64 {
                (
                    read_u64(data, off + 24, le).unwrap_or(0) as usize,
                    read_u64(data, off + 32, le).unwrap_or(0) as usize,
                    read_u32(data, off + 40, le).unwrap_or(0) as usize,
                )
            } else {
                (
                    read_u32(data, off + 16, le).unwrap_or(0) as usize,
                    read_u32(data, off + 20, le).unwrap_or(0) as usize,
                    read_u32(data, off + 24, le).unwrap_or(0) as usize,
                )
            };
            sections.push((sh_type, sh_offset, sh_size, sh_link));
        }

        for &(sh_type, sh_offset, sh_size, sh_link) in &sections {
            if sh_type != 0x6FFF_FFFE || sh_link >= sections.len() {
                continue;
            }
            let (_, str_off, str_size, _) = sections[sh_link];
            if str_off >= data.len() || sh_offset >= data.len() {
                continue;
            }
            let str_end = data.len().min(str_off.saturating_add(str_size));
            let ver_end = data.len().min(sh_offset.saturating_add(sh_size));
            let mut cur = sh_offset;
            for _ in 0..MAX_HEADERS {
                if cur.saturating_add(16) > ver_end {
                    break;
                }
                let vn_cnt = read_u16(data, cur + 2, le).unwrap_or(0) as usize;
                let vn_aux = read_u32(data, cur + 8, le).unwrap_or(0) as usize;
                let vn_next = read_u32(data, cur + 12, le).unwrap_or(0) as usize;
                let mut aux_cur = cur.saturating_add(vn_aux);
                for _ in 0..vn_cnt.min(MAX_HEADERS) {
                    if aux_cur.saturating_add(16) > ver_end {
                        break;
                    }
                    let vna_name = read_u32(data, aux_cur + 8, le).unwrap_or(0) as usize;
                    let vna_next = read_u32(data, aux_cur + 12, le).unwrap_or(0) as usize;
                    if let Some(name_pos) = str_off.checked_add(vna_name) {
                        if name_pos < str_end {
                            let s = read_cstr(data, name_pos, 256);
                            if !s.is_empty() {
                                verneed_strings.push(s);
                            }
                        }
                    }
                    if vna_next == 0 {
                        break;
                    }
                    aux_cur = aux_cur.saturating_add(vna_next);
                }
                if vn_next == 0 {
                    break;
                }
                cur = cur.saturating_add(vn_next);
            }
        }
    }

    if verneed_strings.is_empty() && e_shnum == 0 {
        scan_version_tokens(data, b"GLIBC_", false, &mut verneed_strings);
        scan_version_tokens(data, b"GLIBCXX_", true, &mut verneed_strings);
        scan_version_tokens(data, b"CXXABI_", false, &mut verneed_strings);
    }

    Some(ElfInfo {
        e_machine,
        exec_stack_flags,
        verneed_strings,
    })
}

fn macho_layout(magic_be: u32) -> Option<(usize, bool)> {
    match magic_be {
        0xFEED_FACE => Some((28, false)),
        0xCEFA_EDFE => Some((28, true)),
        0xFEED_FACF => Some((32, false)),
        0xCFFA_EDFE => Some((32, true)),
        _ => None,
    }
}

fn parse_macho_slice(data: &[u8], offset: usize) -> Option<(u32, Vec<u32>)> {
    let magic_be = read_u32(data, offset, false)?;
    let (hdr_size, le) = macho_layout(magic_be)?;
    if offset.checked_add(hdr_size)? > data.len() {
        return None;
    }
    let cputype = read_u32(data, offset + 4, le)?;
    let ncmds = read_u32(data, offset + 16, le)? as usize;
    let mut osx_versions = Vec::new();
    let mut cur = offset + hdr_size;
    for _ in 0..ncmds.min(MAX_HEADERS) {
        if cur.saturating_add(8) > data.len() {
            break;
        }
        let Some(cmd) = read_u32(data, cur, le) else {
            break;
        };
        let Some(cmdsize) = read_u32(data, cur + 4, le) else {
            break;
        };
        let cmdsize = cmdsize as usize;
        if cmdsize < 8 || cur.saturating_add(cmdsize) > data.len() {
            break;
        }
        if cmd == 0x24 && cmdsize >= 16 {
            if let Some(ver) = read_u32(data, cur + 8, le) {
                if ver > 0 {
                    osx_versions.push(ver);
                }
            }
        } else if cmd == 0x32 && cmdsize >= 24 {
            let platform = read_u32(data, cur + 8, le).unwrap_or(0);
            if platform == 1 {
                if let Some(minos) = read_u32(data, cur + 12, le) {
                    if minos > 0 {
                        osx_versions.push(minos);
                    }
                }
            }
        }
        cur = cur.saturating_add(cmdsize);
    }
    Some((cputype, osx_versions))
}

fn parse_macho_info(data: &[u8]) -> Option<(Vec<u32>, Vec<u32>)> {
    let magic_be = read_u32(data, 0, false)?;
    if macho_layout(magic_be).is_some() {
        let (cpu, vers) = parse_macho_slice(data, 0)?;
        return Some((vec![cpu], vers));
    }
    if magic_be == 0xCAFE_BABE || magic_be == 0xCAFE_BABF {
        let nfat = read_u32(data, 4, false)? as usize;
        if nfat == 0 || nfat > 16 {
            return None;
        }
        let entry_size = if magic_be == 0xCAFE_BABF { 32 } else { 20 };
        if 8usize.saturating_add(nfat.saturating_mul(entry_size)) > data.len() {
            return None;
        }
        let mut cputypes = Vec::new();
        let mut versions = Vec::new();
        for idx in 0..nfat {
            let eoff = 8 + idx * entry_size;
            let slice_off = if magic_be == 0xCAFE_BABF {
                read_u64(data, eoff + 8, false).unwrap_or(0) as usize
            } else {
                read_u32(data, eoff + 8, false).unwrap_or(0) as usize
            };
            if let Some((cpu, vers)) = parse_macho_slice(data, slice_off) {
                cputypes.push(cpu);
                versions.extend(vers);
            }
        }
        if !cputypes.is_empty() {
            return Some((cputypes, versions));
        }
    }
    None
}

fn parse_pe_machine(data: &[u8]) -> Option<u16> {
    if data.len() < 64 || &data[0..2] != b"MZ" {
        return None;
    }
    let pe_off = read_u32(data, 0x3C, true)? as usize;
    if pe_off.checked_add(6)? > data.len() {
        return None;
    }
    if &data[pe_off..pe_off + 4] != b"PE\x00\x00" {
        return None;
    }
    read_u16(data, pe_off + 4, true)
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return true;
    }
    haystack.windows(needle.len()).any(|w| w == needle)
}

fn extract_cuda_sms(path: &str, data: &[u8]) -> Vec<u64> {
    let mut sms = Vec::new();
    let low_path = path.to_ascii_lowercase();
    let has_fatbin = contains_subslice(data, b"\x50\xed\x55\xba");
    let is_ptx = low_path.ends_with(".ptx");
    if is_ptx
        || has_fatbin
        || contains_subslice(data, b".target sm_")
        || contains_subslice(data, b".target compute_")
    {
        let mut i = 0usize;
        while i + 10 < data.len() {
            if &data[i..i + 7] == b".target" && data[i + 7].is_ascii_whitespace() {
                let mut cur = i + 8;
                while cur < data.len() && data[cur].is_ascii_whitespace() {
                    cur += 1;
                }
                let prefix_len = if data[cur..].starts_with(b"sm_") {
                    3
                } else if data[cur..].starts_with(b"compute_") {
                    8
                } else {
                    0
                };
                if prefix_len > 0 {
                    let d_start = cur + prefix_len;
                    let mut d_end = d_start;
                    while d_end < data.len() && data[d_end].is_ascii_digit() {
                        d_end += 1;
                    }
                    if d_end > d_start {
                        if let Ok(s) = std::str::from_utf8(&data[d_start..d_end]) {
                            if let Ok(v) = s.parse::<u64>() {
                                sms.push(v);
                            }
                        }
                    }
                }
                i = cur.max(i + 1);
            } else {
                i += 1;
            }
        }
    }
    if data.len() >= 52 && &data[0..4] == b"\x7fELF" {
        let le = data[5] == 1;
        if read_u16(data, 18, le) == Some(0xBE) {
            let e_flags = read_u32(data, if data[4] == 2 { 48 } else { 36 }, le).unwrap_or(0);
            let sm = (e_flags & 0xFF) as u64;
            if sm > 0 {
                sms.push(sm);
            }
        }
    }
    sms
}

// ---------------------------------------------------------------------------
// Input SHA-256 & Receipt Helpers (1:1 Python Parity)
// ---------------------------------------------------------------------------

fn str_vec_to_json(items: &[String]) -> JsonVal {
    JsonVal::Arr(items.iter().map(|s| JsonVal::Str(s.clone())).collect())
}

fn compute_sysroot_pre_ir_sha(
    artifact_sha256: &str,
    declared_glibc: &str,
    declared_osx: &str,
    declared_cuda: &str,
    declared_cxxabi: &str,
    target_subdir: &str,
    allow_executable_stack: bool,
) -> String {
    let mut m = BTreeMap::new();
    m.insert(
        "allow_executable_stack".to_string(),
        JsonVal::Bool(allow_executable_stack),
    );
    m.insert(
        "artifact_sha256".to_string(),
        JsonVal::Str(artifact_sha256.to_string()),
    );
    m.insert("cmd".to_string(), JsonVal::Str("prove_sysroot".to_string()));
    m.insert(
        "declared_cuda".to_string(),
        JsonVal::Str(declared_cuda.to_string()),
    );
    m.insert(
        "declared_cxxabi".to_string(),
        JsonVal::Str(declared_cxxabi.to_string()),
    );
    m.insert(
        "declared_glibc".to_string(),
        JsonVal::Str(declared_glibc.to_string()),
    );
    m.insert(
        "declared_osx".to_string(),
        JsonVal::Str(declared_osx.to_string()),
    );
    m.insert(
        "target_subdir".to_string(),
        JsonVal::Str(target_subdir.to_string()),
    );
    sha256_hex(to_canonical_json(&JsonVal::Obj(m)).as_bytes())
}

fn compute_sysroot_malformed_sha(artifact_sha256: &str) -> String {
    let mut m = BTreeMap::new();
    m.insert(
        "artifact_sha256".to_string(),
        JsonVal::Str(artifact_sha256.to_string()),
    );
    m.insert("cmd".to_string(), JsonVal::Str("prove_sysroot".to_string()));
    m.insert("error".to_string(), JsonVal::Str("malformed_ir".to_string()));
    sha256_hex(to_canonical_json(&JsonVal::Obj(m)).as_bytes())
}

#[allow(clippy::too_many_arguments)]
fn compute_sysroot_input_sha(
    artifact_sha256: &str,
    declared_glibc: &str,
    declared_osx: &str,
    declared_cuda: &str,
    declared_cxxabi: &str,
    target_subdir: &str,
    allow_executable_stack: bool,
    required_cuda_archs: &[String],
    conda_subdir: &str,
    conda_depends: &[String],
    members: &[ArchiveMember],
    member_data_shas: &[String],
) -> String {
    let mut mem_arr = Vec::with_capacity(members.len());
    for (m, dsha) in members.iter().zip(member_data_shas.iter()) {
        let mut mo = BTreeMap::new();
        mo.insert("data_sha256".to_string(), JsonVal::Str(dsha.clone()));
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
        "allow_executable_stack".to_string(),
        JsonVal::Bool(allow_executable_stack),
    );
    root.insert(
        "artifact_sha256".to_string(),
        JsonVal::Str(artifact_sha256.to_string()),
    );
    root.insert("cmd".to_string(), JsonVal::Str("prove_sysroot".to_string()));
    root.insert(
        "conda_depends".to_string(),
        str_vec_to_json(conda_depends),
    );
    root.insert(
        "conda_subdir".to_string(),
        JsonVal::Str(conda_subdir.to_string()),
    );
    root.insert(
        "declared_cuda".to_string(),
        JsonVal::Str(declared_cuda.to_string()),
    );
    root.insert(
        "declared_cxxabi".to_string(),
        JsonVal::Str(declared_cxxabi.to_string()),
    );
    root.insert(
        "declared_glibc".to_string(),
        JsonVal::Str(declared_glibc.to_string()),
    );
    root.insert(
        "declared_osx".to_string(),
        JsonVal::Str(declared_osx.to_string()),
    );
    root.insert("members".to_string(), JsonVal::Arr(mem_arr));
    root.insert(
        "required_cuda_archs".to_string(),
        str_vec_to_json(required_cuda_archs),
    );
    root.insert(
        "target_subdir".to_string(),
        JsonVal::Str(target_subdir.to_string()),
    );
    sha256_hex(to_canonical_json(&JsonVal::Obj(root)).as_bytes())
}

#[allow(clippy::too_many_arguments)]
fn finalize_sysroot_response(
    artifact_sha256: &str,
    input_sha256: &str,
    target_subdir: &str,
    declared_glibc: &str,
    declared_osx: &str,
    declared_cuda: &str,
    declared_cxxabi: &str,
    binaries_checked: i64,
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
        "binaries_checked".to_string(),
        JsonVal::Int(binaries_checked),
    );
    out.insert(
        "declared_cuda".to_string(),
        JsonVal::Str(declared_cuda.to_string()),
    );
    out.insert(
        "declared_cxxabi".to_string(),
        JsonVal::Str(declared_cxxabi.to_string()),
    );
    out.insert(
        "declared_glibc".to_string(),
        JsonVal::Str(declared_glibc.to_string()),
    );
    out.insert(
        "declared_osx".to_string(),
        JsonVal::Str(declared_osx.to_string()),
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
    out.insert(
        "target_subdir".to_string(),
        JsonVal::Str(target_subdir.to_string()),
    );
    out.insert("verdict".to_string(), JsonVal::Str(verdict.to_string()));
    out.insert("witness".to_string(), JsonVal::Obj(witness));
    let digest = sha256_hex(to_canonical_json(&JsonVal::Obj(out.clone())).as_bytes());
    out.insert("receipt_sha256".to_string(), JsonVal::Str(digest));
    JsonVal::Obj(out)
}

// ---------------------------------------------------------------------------
// Core Prover
// ---------------------------------------------------------------------------

#[allow(clippy::too_many_arguments)]
fn prove_sysroot_resolved(
    artifact_sha256: &str,
    declared_glibc: &str,
    declared_osx: &str,
    declared_cuda: &str,
    declared_cxxabi: &str,
    target_subdir: &str,
    allow_executable_stack: bool,
    required_cuda_archs: &[String],
    conda_subdir_in: &str,
    conda_depends_in: &[String],
    members: &[ArchiveMember],
    max_archive_bytes: usize,
) -> JsonVal {
    let member_data_shas: Vec<String> = members
        .iter()
        .map(|m| {
            m.precomputed_data_sha256
                .clone()
                .unwrap_or_else(|| sha256_hex(&m.data))
        })
        .collect();
    let input_sha = compute_sysroot_input_sha(
        artifact_sha256,
        declared_glibc,
        declared_osx,
        declared_cuda,
        declared_cxxabi,
        target_subdir,
        allow_executable_stack,
        required_cuda_archs,
        conda_subdir_in,
        conda_depends_in,
        members,
        &member_data_shas,
    );

    let mut conda_subdir = conda_subdir_in.to_string();
    let mut conda_depends = conda_depends_in.to_vec();
    if conda_subdir.is_empty() && conda_depends.is_empty() {
        let (idx_sub, idx_deps) = extract_index_json_from_members(members);
        if !idx_sub.is_empty() {
            conda_subdir = idx_sub;
        }
        if !idx_deps.is_empty() {
            conda_depends = idx_deps;
        }
    }

    let (eff_subdir, eff_glibc, eff_osx, eff_cuda, eff_cxxabi) = resolve_sysroot_policy(
        declared_glibc,
        declared_osx,
        declared_cuda,
        declared_cxxabi,
        target_subdir,
        &conda_subdir,
        &conda_depends,
    );

    let fail = |reason_code: &str, witness: BTreeMap<String, JsonVal>, checked: i64| -> JsonVal {
        finalize_sysroot_response(
            artifact_sha256,
            &input_sha,
            &eff_subdir,
            &eff_glibc,
            &eff_osx,
            &eff_cuda,
            &eff_cxxabi,
            checked,
            "BLACK",
            reason_code,
            witness,
        )
    };

    if members.len() > MAX_SYSROOT_MEMBERS {
        let mut w = BTreeMap::new();
        w.insert(
            "detail".to_string(),
            JsonVal::Str("sysroot_member_limit_exceeded".to_string()),
        );
        w.insert(
            "hint".to_string(),
            JsonVal::Str(format_bomb_hint(max_archive_bytes)),
        );
        w.insert(
            "max_archive_bytes".to_string(),
            JsonVal::Int(max_archive_bytes as i64),
        );
        w.insert(
            "member_count".to_string(),
            JsonVal::Int(members.len() as i64),
        );
        return fail("BLACK_DECOMPRESSION_BOMB", w, 0);
    }

    // Check (1): Archive safety dominance
    for m in members {
        if is_unsafe_member_path(&m.path) {
            let mut w = BTreeMap::new();
            w.insert("member".to_string(), JsonVal::Str(m.path.clone()));
            return fail("BLACK_UNSAFE_MEMBER_PATH", w, 0);
        }
        if (m.kind == "symlink" || m.kind == "hardlink")
            && is_escaping_link(&m.path, &m.link_target)
        {
            let mut w = BTreeMap::new();
            w.insert("member".to_string(), JsonVal::Str(m.path.clone()));
            w.insert("link_target".to_string(), JsonVal::Str(m.link_target.clone()));
            return fail("BLACK_ESCAPING_LINK", w, 0);
        }
    }

    let glibc_floor = if eff_glibc.is_empty() {
        None
    } else {
        parse_ver_tuple(&eff_glibc)
    };
    let osx_floor = if eff_osx.is_empty() {
        None
    } else {
        parse_ver_tuple(&eff_osx)
    };
    let cuda_floor = if eff_cuda.is_empty() {
        None
    } else {
        parse_ver_tuple(&eff_cuda)
    };
    let (glibcxx_floor, cxxabi_floor) = if eff_cxxabi.is_empty() {
        (None, None)
    } else {
        parse_declared_cxxabi(&eff_cxxabi)
    };
    let req_cuda_set: BTreeSet<u64> = required_cuda_archs
        .iter()
        .filter_map(|raw| normalize_cuda_arch(raw))
        .collect();

    let mut binaries_checked: i64 = 0;
    for m in members {
        if m.kind != "file" || m.data.is_empty() {
            continue;
        }
        let elf = parse_elf_info(&m.data);
        let macho = if elf.is_none() {
            parse_macho_info(&m.data)
        } else {
            None
        };
        let pe_machine = if elf.is_none() && macho.is_none() {
            parse_pe_machine(&m.data)
        } else {
            None
        };
        let cuda_sms = extract_cuda_sms(&m.path, &m.data);

        let is_native = elf.is_some() || macho.is_some() || pe_machine.is_some();
        if is_native || !cuda_sms.is_empty() {
            binaries_checked += 1;
        }

        // Check (2): ELF PT_GNU_STACK executable stack
        if let Some(ref e) = elf {
            if let Some(p_flags) = e.exec_stack_flags {
                if !allow_executable_stack {
                    let mut w = BTreeMap::new();
                    w.insert("member".to_string(), JsonVal::Str(m.path.clone()));
                    w.insert("p_flags".to_string(), JsonVal::Int(p_flags as i64));
                    return fail("BLACK_EXECUTABLE_STACK", w, binaries_checked);
                }
            }
        }

        // Check (3): Target subdir vs binary arch mismatch
        if !eff_subdir.is_empty() && is_native {
            if eff_subdir == "noarch" {
                let mut w = BTreeMap::new();
                w.insert("member".to_string(), JsonVal::Str(m.path.clone()));
                w.insert(
                    "target_subdir".to_string(),
                    JsonVal::Str("noarch".to_string()),
                );
                w.insert(
                    "detected_format".to_string(),
                    JsonVal::Str("native".to_string()),
                );
                return fail("BLACK_SUBDIR_ARCH_MISMATCH", w, binaries_checked);
            }
            let expected = match eff_subdir.as_str() {
                "linux-64" => Some(("ELF", 0x3Eu32, "x86_64")),
                "linux-aarch64" => Some(("ELF", 0xB7u32, "aarch64")),
                "linux-ppc64le" => Some(("ELF", 0x15u32, "ppc64le")),
                "osx-64" => Some(("MACHO", 0x0100_0007u32, "x86_64")),
                "osx-arm64" => Some(("MACHO", 0x0100_000Cu32, "arm64")),
                "win-64" => Some(("PE", 0x8664u32, "amd64")),
                "win-arm64" => Some(("PE", 0xAA64u32, "arm64")),
                _ => None,
            };
            if let Some((exp_fmt, exp_arch, exp_name)) = expected {
                match exp_fmt {
                    "ELF" => match elf {
                        None => {
                            let mut w = BTreeMap::new();
                            w.insert("member".to_string(), JsonVal::Str(m.path.clone()));
                            w.insert(
                                "target_subdir".to_string(),
                                JsonVal::Str(eff_subdir.clone()),
                            );
                            w.insert(
                                "expected_arch".to_string(),
                                JsonVal::Str(exp_name.to_string()),
                            );
                            w.insert(
                                "detected_format".to_string(),
                                JsonVal::Str(
                                    if macho.is_some() { "MACHO" } else { "PE" }.to_string(),
                                ),
                            );
                            return fail("BLACK_SUBDIR_ARCH_MISMATCH", w, binaries_checked);
                        }
                        Some(ref e) if e.e_machine != 0xBE && (e.e_machine as u32) != exp_arch => {
                            let mut w = BTreeMap::new();
                            w.insert("member".to_string(), JsonVal::Str(m.path.clone()));
                            w.insert(
                                "target_subdir".to_string(),
                                JsonVal::Str(eff_subdir.clone()),
                            );
                            w.insert(
                                "expected_arch".to_string(),
                                JsonVal::Str(exp_name.to_string()),
                            );
                            w.insert(
                                "detected_e_machine".to_string(),
                                JsonVal::Int(e.e_machine as i64),
                            );
                            return fail("BLACK_SUBDIR_ARCH_MISMATCH", w, binaries_checked);
                        }
                        _ => {}
                    },
                    "MACHO" => {
                        let ok = macho
                            .as_ref()
                            .is_some_and(|(cpus, _)| cpus.contains(&exp_arch));
                        if !ok {
                            let mut w = BTreeMap::new();
                            w.insert("member".to_string(), JsonVal::Str(m.path.clone()));
                            w.insert(
                                "target_subdir".to_string(),
                                JsonVal::Str(eff_subdir.clone()),
                            );
                            w.insert(
                                "expected_arch".to_string(),
                                JsonVal::Str(exp_name.to_string()),
                            );
                            let fmt = if elf.is_some() {
                                "ELF"
                            } else if pe_machine.is_some() {
                                "PE"
                            } else {
                                "MACHO"
                            };
                            w.insert(
                                "detected_format".to_string(),
                                JsonVal::Str(fmt.to_string()),
                            );
                            return fail("BLACK_SUBDIR_ARCH_MISMATCH", w, binaries_checked);
                        }
                    }
                    "PE" if pe_machine.map(|v| v as u32) != Some(exp_arch) => {
                        let mut w = BTreeMap::new();
                        w.insert("member".to_string(), JsonVal::Str(m.path.clone()));
                        w.insert(
                            "target_subdir".to_string(),
                            JsonVal::Str(eff_subdir.clone()),
                        );
                        w.insert(
                            "expected_arch".to_string(),
                            JsonVal::Str(exp_name.to_string()),
                        );
                        w.insert(
                            "detected_machine".to_string(),
                            JsonVal::Int(pe_machine.unwrap_or(0) as i64),
                        );
                        return fail("BLACK_SUBDIR_ARCH_MISMATCH", w, binaries_checked);
                    }
                    _ => {}
                }
            }
        }

        // Check (4): ELF GLIBC / GLIBCXX / CXXABI floor
        if let Some(ref e) = elf {
            for vstr in &e.verneed_strings {
                if let Some(rest) = vstr.strip_prefix("GLIBC_") {
                    if let Some(floor) = glibc_floor {
                        if let Some(vt) = parse_ver_tuple(rest) {
                            if vt > floor {
                                let mut w = BTreeMap::new();
                                w.insert("member".to_string(), JsonVal::Str(m.path.clone()));
                                w.insert("found_version".to_string(), JsonVal::Str(vstr.clone()));
                                w.insert(
                                    "declared_glibc".to_string(),
                                    JsonVal::Str(eff_glibc.clone()),
                                );
                                return fail("BLACK_GLIBC_FLOOR_EXCEEDED", w, binaries_checked);
                            }
                        }
                    }
                } else if let Some(rest) = vstr.strip_prefix("GLIBCXX_") {
                    if let Some(floor) = glibcxx_floor {
                        if let Some(vt) = parse_ver_tuple(rest) {
                            if vt > floor {
                                let mut w = BTreeMap::new();
                                w.insert("member".to_string(), JsonVal::Str(m.path.clone()));
                                w.insert("found_version".to_string(), JsonVal::Str(vstr.clone()));
                                w.insert(
                                    "declared_cxxabi".to_string(),
                                    JsonVal::Str(eff_cxxabi.clone()),
                                );
                                return fail("BLACK_CXXABI_FLOOR_EXCEEDED", w, binaries_checked);
                            }
                        }
                    }
                } else if let Some(rest) = vstr.strip_prefix("CXXABI_") {
                    if let Some(floor) = cxxabi_floor {
                        if let Some(vt) = parse_ver_tuple(rest) {
                            if vt > floor {
                                let mut w = BTreeMap::new();
                                w.insert("member".to_string(), JsonVal::Str(m.path.clone()));
                                w.insert("found_version".to_string(), JsonVal::Str(vstr.clone()));
                                w.insert(
                                    "declared_cxxabi".to_string(),
                                    JsonVal::Str(eff_cxxabi.clone()),
                                );
                                return fail("BLACK_CXXABI_FLOOR_EXCEEDED", w, binaries_checked);
                            }
                        }
                    }
                }
            }
        }

        // Check (5): Mach-O minos / LC_VERSION_MIN_MACOSX
        if let Some((_, ref vers)) = macho {
            if let Some(floor) = osx_floor {
                for &raw_ver in vers {
                    let ver_s = format_ver_u32(raw_ver);
                    if let Some(vt) = parse_ver_tuple(&ver_s) {
                        if vt > floor {
                            let mut w = BTreeMap::new();
                            w.insert("member".to_string(), JsonVal::Str(m.path.clone()));
                            w.insert("found_version".to_string(), JsonVal::Str(ver_s));
                            w.insert(
                                "declared_osx".to_string(),
                                JsonVal::Str(eff_osx.clone()),
                            );
                            return fail("BLACK_OSX_SDK_FLOOR_EXCEEDED", w, binaries_checked);
                        }
                    }
                }
            }
        }

        // Check (6): CUDA fatbin / PTX SM floor
        if !cuda_sms.is_empty() {
            for sm in cuda_sms {
                if !req_cuda_set.is_empty() && !req_cuda_set.contains(&sm) {
                    let mut w = BTreeMap::new();
                    w.insert("member".to_string(), JsonVal::Str(m.path.clone()));
                    w.insert("found_sm".to_string(), JsonVal::Str(format!("sm_{sm}")));
                    w.insert(
                        "required_cuda_archs".to_string(),
                        str_vec_to_json(required_cuda_archs),
                    );
                    return fail("BLACK_CUDA_ARCH_FLOOR_MISMATCH", w, binaries_checked);
                }
                if let Some(floor) = cuda_floor {
                    let need = cuda_min_for_sm(sm);
                    if need > floor {
                        let mut w = BTreeMap::new();
                        w.insert("member".to_string(), JsonVal::Str(m.path.clone()));
                        w.insert("found_sm".to_string(), JsonVal::Str(format!("sm_{sm}")));
                        w.insert(
                            "min_cuda".to_string(),
                            JsonVal::Str(format!("{}.{}", need.0, need.1)),
                        );
                        w.insert(
                            "declared_cuda".to_string(),
                            JsonVal::Str(eff_cuda.clone()),
                        );
                        return fail("BLACK_CUDA_ARCH_FLOOR_MISMATCH", w, binaries_checked);
                    }
                }
            }
        }
    }

    let mut w = BTreeMap::new();
    w.insert(
        "binaries_checked".to_string(),
        JsonVal::Int(binaries_checked),
    );
    w.insert(
        "target_subdir".to_string(),
        JsonVal::Str(eff_subdir.clone()),
    );
    finalize_sysroot_response(
        artifact_sha256,
        &input_sha,
        &eff_subdir,
        &eff_glibc,
        &eff_osx,
        &eff_cuda,
        &eff_cxxabi,
        binaries_checked,
        "WHITE",
        "WHITE_SYSROOT_FLOOR_VERIFIED",
        w,
    )
}

// ---------------------------------------------------------------------------
// IR / Arena & Direct Archive Entrypoint
// ---------------------------------------------------------------------------

fn load_arena_bytes(arena_path: &str, max_bytes: usize) -> Result<Vec<u8>, String> {
    let p = Path::new(arena_path);
    if !p.is_file() {
        return Err("arena_path is not a regular file".to_string());
    }
    let mut f = File::open(p).map_err(|_| "cannot open arena_path".to_string())?;
    let mut buf = Vec::new();
    let mut limited = f.by_ref().take((max_bytes as u64).saturating_add(1));
    limited
        .read_to_end(&mut buf)
        .map_err(|_| "cannot read arena_path".to_string())?;
    if buf.len() > max_bytes {
        return Err("arena_path exceeds max_archive_bytes".to_string());
    }
    Ok(buf)
}

fn slice_arena(arena: Option<&[u8]>, off: i64, len: i64) -> Result<Vec<u8>, String> {
    if len == 0 {
        return Ok(Vec::new());
    }
    let buf = arena.ok_or_else(|| "missing arena_path for data_len".to_string())?;
    if off < 0 || len < 0 {
        return Err("negative arena offset or length".to_string());
    }
    let start = off as usize;
    let end = start
        .checked_add(len as usize)
        .ok_or_else(|| "arena slice overflow".to_string())?;
    if end > buf.len() {
        return Err("arena slice out of bounds".to_string());
    }
    Ok(buf[start..end].to_vec())
}

fn is_valid_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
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
    let declared_glibc = as_str(obj, "declared_glibc");
    let declared_osx = as_str(obj, "declared_osx");
    let declared_cuda = as_str(obj, "declared_cuda");
    let declared_cxxabi = as_str(obj, "declared_cxxabi");
    let target_subdir = as_str(obj, "target_subdir");
    let allow_executable_stack = as_bool(obj, "allow_executable_stack", false);
    let required_cuda_archs = as_str_vec(obj, "required_cuda_archs");
    let max_archive_bytes = as_int(obj, "max_archive_bytes", DEFAULT_MAX_ARCHIVE_BYTES as i64)
        .clamp(1, HARD_MAX_ARCHIVE_BYTES as i64) as usize;
    let max_expansion_ratio =
        as_int(obj, "max_expansion_ratio", DEFAULT_MAX_EXPANSION_RATIO as i64).max(1) as usize;

    let loaded = match load_archive_from_path(archive_path, max_archive_bytes, max_expansion_ratio)
    {
        Ok(b) => b,
        Err(ArchiveLoadError::UnsupportedCompression) => {
            return error_obj("UNSUPPORTED_ARCHIVE_COMPRESSION");
        }
        Err(ArchiveLoadError::Bomb {
            detail,
            artifact_sha256,
        }) => {
            let in_sha = compute_sysroot_pre_ir_sha(
                &artifact_sha256,
                declared_glibc,
                declared_osx,
                declared_cuda,
                declared_cxxabi,
                target_subdir,
                allow_executable_stack,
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
            return finalize_sysroot_response(
                &artifact_sha256,
                &in_sha,
                &target_subdir.trim().to_ascii_lowercase(),
                declared_glibc.trim(),
                declared_osx.trim(),
                declared_cuda.trim(),
                declared_cxxabi.trim(),
                0,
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
            let in_sha = compute_sysroot_pre_ir_sha(
                &artifact_sha256,
                declared_glibc,
                declared_osx,
                declared_cuda,
                declared_cxxabi,
                target_subdir,
                allow_executable_stack,
            );
            let is_unsafe = is_unsafe_member_path(&member);
            let mut w = BTreeMap::new();
            w.insert("member".to_string(), JsonVal::Str(member));
            let reason = if is_unsafe {
                "BLACK_UNSAFE_MEMBER_PATH"
            } else {
                w.insert("link_target".to_string(), JsonVal::Str(link_target));
                "BLACK_ESCAPING_LINK"
            };
            return finalize_sysroot_response(
                &artifact_sha256,
                &in_sha,
                &target_subdir.trim().to_ascii_lowercase(),
                declared_glibc.trim(),
                declared_osx.trim(),
                declared_cuda.trim(),
                declared_cxxabi.trim(),
                0,
                "BLACK",
                reason,
                w,
            );
        }
        Err(ArchiveLoadError::Malformed {
            detail,
            artifact_sha256,
        }) => {
            let in_sha = compute_sysroot_pre_ir_sha(
                &artifact_sha256,
                declared_glibc,
                declared_osx,
                declared_cuda,
                declared_cxxabi,
                target_subdir,
                allow_executable_stack,
            );
            let mut w = BTreeMap::new();
            w.insert("detail".to_string(), JsonVal::Str(detail));
            return finalize_sysroot_response(
                &artifact_sha256,
                &in_sha,
                &target_subdir.trim().to_ascii_lowercase(),
                declared_glibc.trim(),
                declared_osx.trim(),
                declared_cuda.trim(),
                declared_cxxabi.trim(),
                0,
                "BLACK",
                "BLACK_MALFORMED_ARCHIVE",
                w,
            );
        }
    };

    let (conda_subdir, conda_depends) = if loaded.is_conda {
        let sub = if !loaded.conda_meta.subdir.is_empty() {
            loaded.conda_meta.subdir
        } else if !loaded.conda_meta.noarch.is_empty() {
            "noarch".to_string()
        } else {
            String::new()
        };
        (sub, loaded.conda_meta.depends)
    } else {
        (String::new(), Vec::new())
    };

    prove_sysroot_resolved(
        &loaded.artifact_sha256,
        declared_glibc,
        declared_osx,
        declared_cuda,
        declared_cxxabi,
        target_subdir,
        allow_executable_stack,
        &required_cuda_archs,
        &conda_subdir,
        &conda_depends,
        &loaded.members,
        max_archive_bytes,
    )
}

pub fn handle_prove_sysroot(obj: &BTreeMap<String, JsonVal>) -> JsonVal {
    let archive_path = as_str(obj, "archive_path");
    if !archive_path.is_empty() && !obj.contains_key("members") {
        return handle_direct_archive_path(obj, archive_path);
    }

    let artifact_sha256 = as_str(obj, "artifact_sha256");
    let declared_glibc = as_str(obj, "declared_glibc");
    let declared_osx = as_str(obj, "declared_osx");
    let declared_cuda = as_str(obj, "declared_cuda");
    let declared_cxxabi = as_str(obj, "declared_cxxabi");
    let target_subdir = as_str(obj, "target_subdir");
    let allow_executable_stack = as_bool(obj, "allow_executable_stack", false);
    let required_cuda_archs = as_str_vec(obj, "required_cuda_archs");
    let conda_subdir = as_str(obj, "conda_subdir");
    let conda_depends = as_str_vec(obj, "conda_depends");
    let max_arc = as_int(obj, "max_archive_bytes", DEFAULT_MAX_ARCHIVE_BYTES as i64)
        .clamp(1, HARD_MAX_ARCHIVE_BYTES as i64) as usize;

    if as_arr(obj, "members").len() > MAX_ARCHIVE_MEMBERS {
        let in_sha = compute_sysroot_pre_ir_sha(
            artifact_sha256,
            declared_glibc,
            declared_osx,
            declared_cuda,
            declared_cxxabi,
            target_subdir,
            allow_executable_stack,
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
        return finalize_sysroot_response(
            artifact_sha256,
            &in_sha,
            &target_subdir.trim().to_ascii_lowercase(),
            declared_glibc.trim(),
            declared_osx.trim(),
            declared_cuda.trim(),
            declared_cxxabi.trim(),
            0,
            "BLACK",
            "BLACK_DECOMPRESSION_BOMB",
            w,
        );
    }

    let members = match parse_ir_members(obj) {
        Ok(m) => m,
        Err(e) => {
            let in_sha = compute_sysroot_malformed_sha(artifact_sha256);
            let mut w = BTreeMap::new();
            w.insert("decode_error".to_string(), JsonVal::Str(e));
            return finalize_sysroot_response(
                artifact_sha256,
                &in_sha,
                &target_subdir.trim().to_ascii_lowercase(),
                declared_glibc.trim(),
                declared_osx.trim(),
                declared_cuda.trim(),
                declared_cxxabi.trim(),
                0,
                "BLACK",
                "BLACK_MALFORMED_PAYLOAD_IR",
                w,
            );
        }
    };

    prove_sysroot_resolved(
        artifact_sha256,
        declared_glibc,
        declared_osx,
        declared_cuda,
        declared_cxxabi,
        target_subdir,
        allow_executable_stack,
        &required_cuda_archs,
        conda_subdir,
        &conda_depends,
        &members,
        max_arc,
    )
}
