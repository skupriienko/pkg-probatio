//! Python free-threaded (cp313t/cp314t/cp315t) ABI and lock-order static prover (1:1 Python parity).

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
use crate::sha256::{hex_decode, sha256_hex};

const DEFAULT_MAX_ARCHIVE_BYTES: usize = 536_870_912;
const DEFAULT_MAX_EXPANSION_RATIO: usize = 32;
const HARD_MAX_ARCHIVE_BYTES: usize = 1_073_741_824;
const RECEIPT_SCHEMA_VERSION: &str = "probatio-receipt/v2";
const MAX_BINARY_SYMBOLS: usize = 65_536;

// ---------------------------------------------------------------------------
// ABI Tag Normalization & Auto-Detection
// ---------------------------------------------------------------------------

fn normalize_target_abi(raw: &str) -> String {
    let s = raw.trim().to_ascii_lowercase();
    if s.is_empty() || s == "auto" {
        return "auto".to_string();
    }
    if let Some(rest) = s.strip_prefix("py3") {
        if !rest.is_empty() {
            return format!("cp3{rest}");
        }
    }
    if let Some(rest) = s.strip_prefix("3.") {
        if !rest.is_empty() {
            return format!("cp3{rest}");
        }
    }
    s
}

fn parse_abi_spec(abi: &str) -> (bool, Option<String>) {
    let low = abi.trim().to_ascii_lowercase();
    if low == "abi3t" {
        return (true, None);
    }
    if let Some(rest) = low.strip_prefix("cp3") {
        let (digits, is_ft) = match rest.strip_suffix('t') {
            Some(d) => (d, true),
            None => (rest, false),
        };
        if !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()) {
            return (is_ft, Some(digits.to_string()));
        }
    }
    (low.ends_with('t') && low.starts_with("cp3"), None)
}

fn find_py_build_tag(s: &str) -> Option<(String, bool)> {
    let b = s.as_bytes();
    let n = b.len();
    let mut i = 0usize;
    while i + 3 < n {
        let is_py = (b[i] == b'p' || b[i] == b'P') && (b[i + 1] == b'y' || b[i + 1] == b'Y');
        let is_cp = (b[i] == b'c' || b[i] == b'C') && (b[i + 1] == b'p' || b[i + 1] == b'P');
        if (is_py || is_cp) && b[i + 2] == b'3' {
            let d_start = i + 3;
            let mut d_end = d_start;
            while d_end < n && b[d_end].is_ascii_digit() {
                d_end += 1;
            }
            if d_end > d_start {
                let (has_t, after) = if d_end < n && (b[d_end] == b't' || b[d_end] == b'T') {
                    (true, d_end + 1)
                } else {
                    (false, d_end)
                };
                let valid_tail = if after >= n {
                    true
                } else {
                    let c = b[after];
                    if c == b'_' || !c.is_ascii_alphanumeric() {
                        true
                    } else if c == b'h' || c == b'H' {
                        let hex_cnt = b[after + 1..]
                            .iter()
                            .take_while(|x| x.is_ascii_hexdigit())
                            .count();
                        hex_cnt >= 4
                    } else {
                        false
                    }
                };
                if valid_tail {
                    let minor = String::from_utf8_lossy(&b[d_start..d_end]).into_owned();
                    return Some((minor, has_t));
                }
            }
        }
        i += 1;
    }
    None
}

fn parse_site_pkg_dir(path: &str) -> Option<(String, bool)> {
    let low = strip_dot_slash(path).to_ascii_lowercase();
    let rest = low.strip_prefix("lib/python3.")?;
    let d_end = rest.bytes().take_while(|b| b.is_ascii_digit()).count();
    if d_end == 0 {
        return None;
    }
    let minor = &rest[..d_end];
    let tail = &rest[d_end..];
    if tail.starts_with("t/site-packages/") {
        return Some((minor.to_string(), true));
    }
    if tail.starts_with("/site-packages/") {
        return Some((minor.to_string(), false));
    }
    None
}

fn find_ext_tag(path: &str, prefix: &str) -> Option<(String, bool)> {
    let low = strip_dot_slash(path).to_ascii_lowercase();
    let idx = low.find(prefix)?;
    let rest = &low[idx + prefix.len()..];
    let d_end = rest.bytes().take_while(|b| b.is_ascii_digit()).count();
    if d_end == 0 {
        return None;
    }
    let minor = &rest[..d_end];
    let tail = &rest[d_end..];
    if tail.starts_with("t-") || tail.starts_with("t.") {
        return Some((minor.to_string(), true));
    }
    if tail.starts_with('-') || tail.starts_with('.') {
        return Some((minor.to_string(), false));
    }
    None
}

fn is_abi3t_path(low: &str) -> bool {
    [".abi3t.so", ".abi3t.pyd", ".abi3t.dylib", ".abi3t-"]
        .iter()
        .any(|tok| low.contains(tok))
}

fn is_abi3_path(low: &str) -> bool {
    if is_abi3t_path(low) {
        return false;
    }
    [".abi3.so", ".abi3.pyd", ".abi3.dylib", ".abi3-"]
        .iter()
        .any(|tok| low.contains(tok))
}

fn is_compiled_extension_member(low_path: &str) -> bool {
    low_path.ends_with(".so")
        || low_path.ends_with(".pyd")
        || low_path.ends_with(".dll")
        || low_path.ends_with(".dylib")
        || low_path.contains(".so.")
}

fn extract_dep_pkg_name_ft(spec: &str) -> String {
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

fn resolve_target_abi(
    req_abi: &str,
    conda_build: &str,
    conda_depends: &[String],
    members: &[ArchiveMember],
) -> (String, bool, Option<String>) {
    let norm_req = normalize_target_abi(req_abi);
    if norm_req != "auto" {
        let (is_ft, minor) = parse_abi_spec(&norm_req);
        return (norm_req, is_ft, minor);
    }

    let build_tag = if conda_build.is_empty() {
        None
    } else {
        find_py_build_tag(conda_build)
    };
    let build_minor = build_tag.as_ref().map(|(m, _)| m.clone());
    let build_has_t = build_tag.as_ref().is_some_and(|(_, t)| *t);

    for dep in conda_depends {
        let pkg_name = extract_dep_pkg_name_ft(dep);
        let low = dep.to_ascii_lowercase();
        if low.contains("python-freethreading") || pkg_name.contains("freethreading") {
            if let Some(pos) = low.find("3.") {
                let digits: String = low[pos + 2..]
                    .chars()
                    .take_while(|c| c.is_ascii_digit())
                    .collect();
                if !digits.is_empty() {
                    return (format!("cp3{digits}t"), true, Some(digits));
                }
            }
            if let Some(ref bm) = build_minor {
                return (format!("cp3{bm}t"), true, Some(bm.clone()));
            }
            return ("cp313t".to_string(), true, None);
        }
        if pkg_name == "python_abi" {
            if let Some((minor, is_ft)) = find_py_build_tag(&low) {
                let abi = if is_ft {
                    format!("cp3{minor}t")
                } else {
                    format!("cp3{minor}")
                };
                return (abi, is_ft, Some(minor));
            }
        }
        if pkg_name == "python" {
            let parts: Vec<&str> = low.split_whitespace().collect();
            if parts.len() >= 3 {
                if let Some((minor, is_ft)) = find_py_build_tag(parts[2]) {
                    let abi = if is_ft {
                        format!("cp3{minor}t")
                    } else {
                        format!("cp3{minor}")
                    };
                    return (abi, is_ft, Some(minor));
                }
            }
        }
    }

    if let Some(ref bm) = build_minor {
        if build_has_t {
            return (format!("cp3{bm}t"), true, Some(bm.clone()));
        }
    }

    let mut sorted_paths: Vec<&str> = members.iter().map(|m| strip_dot_slash(&m.path)).collect();
    sorted_paths.sort();

    for &p in &sorted_paths {
        if let Some((minor, true)) = parse_site_pkg_dir(p) {
            return (format!("cp3{minor}t"), true, Some(minor));
        }
        let low = p.to_ascii_lowercase();
        if is_compiled_extension_member(&low) {
            if let Some((minor, true)) = find_ext_tag(p, ".cpython-3") {
                return (format!("cp3{minor}t"), true, Some(minor));
            }
            if low.ends_with(".pyd") {
                if let Some((minor, true)) = find_ext_tag(p, ".cp3") {
                    return (format!("cp3{minor}t"), true, Some(minor));
                }
            }
            if is_abi3t_path(&low) {
                return ("abi3t".to_string(), true, None);
            }
        }
    }

    for &p in &sorted_paths {
        if let Some((minor, false)) = parse_site_pkg_dir(p) {
            return (format!("cp3{minor}"), false, Some(minor));
        }
        let low = p.to_ascii_lowercase();
        if is_compiled_extension_member(&low) {
            if let Some((minor, false)) = find_ext_tag(p, ".cpython-3") {
                return (format!("cp3{minor}"), false, Some(minor));
            }
            if low.ends_with(".pyd") {
                if let Some((minor, false)) = find_ext_tag(p, ".cp3") {
                    return (format!("cp3{minor}"), false, Some(minor));
                }
            }
        }
    }

    if let Some(bm) = build_minor {
        return (format!("cp3{bm}"), false, Some(bm));
    }

    ("auto".to_string(), false, None)
}

// ---------------------------------------------------------------------------
// Bounds-Safe ELF / Mach-O / PE Parser for C-Extension Symbols & GIL Slots
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct ParsedExtBinary {
    is64: bool,
    le: bool,
    imported_symbols: Vec<String>,
    exported_symbols: Vec<String>,
    slot_sections: Vec<Vec<u8>>,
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

fn normalize_py_sym(sym: &str) -> String {
    let mut s = sym;
    if s.starts_with("_Py") {
        s = &s[1..];
    }
    if let Some((head, tail)) = s.split_once('@') {
        if !head.is_empty() && !tail.is_empty() && tail.bytes().all(|b| b.is_ascii_digit()) {
            s = head;
        }
    }
    s.to_string()
}

fn is_elf_slot_section(name: &str) -> bool {
    matches!(name, ".data" | ".data.rel.ro" | ".data.rel.ro.local" | ".rodata")
        || name.starts_with(".rodata.")
}

fn parse_elf_ext(data: &[u8]) -> Result<ParsedExtBinary, &'static str> {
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
    if (phnum > 0 && phentsize < min_ph)
        || phnum.saturating_mul(phentsize).saturating_add(phoff) > data.len()
    {
        return Err("malformed_elf_header");
    }

    let mut loads: Vec<(u64, u64, u64)> = Vec::new();
    let mut dyn_range: Option<(usize, usize)> = None;
    for i in 0..phnum {
        let base = phoff + i * phentsize;
        let p_type = read_u32(data, base, le).unwrap_or(0);
        let (p_offset, p_vaddr, p_filesz) = if is64 {
            (
                read_u64(data, base + 8, le).unwrap_or(0),
                read_u64(data, base + 16, le).unwrap_or(0),
                read_u64(data, base + 32, le).unwrap_or(0),
            )
        } else {
            (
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
        } else if p_type == 2 {
            dyn_range = Some((p_offset as usize, end));
        }
    }

    let mut imported = BTreeSet::new();
    let mut exported = BTreeSet::new();
    let mut slot_sections = Vec::new();

    if shnum > 0 && shoff > 0 {
        let min_sh = if is64 { 64 } else { 40 };
        if shentsize < min_sh
            || shnum.saturating_mul(shentsize).saturating_add(shoff) > data.len()
        {
            return Err("malformed_elf_header");
        }
        let mut sections: Vec<(usize, u32, usize, usize, usize, usize)> =
            Vec::with_capacity(shnum);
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

        let shstr: &[u8] = if let Some(&(_, stype, soff, ssz, _, _)) = sections.get(shstrndx) {
            if stype != 8 {
                data.get(soff..soff.saturating_add(ssz)).unwrap_or(&[])
            } else {
                &[]
            }
        } else {
            &[]
        };

        let sym_min = if is64 { 24 } else { 16 };
        for &(sh_name, sh_type, sh_offset, sh_size, sh_link, sh_entsize) in &sections {
            let sname = if shstr.is_empty() {
                String::new()
            } else {
                read_cstr(shstr, sh_name).unwrap_or_default()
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
                        for idx in 0..(sh_size / step).min(MAX_BINARY_SYMBOLS) {
                            let pos = sh_offset + idx * step;
                            let st_name = read_u32(data, pos, le).unwrap_or(0) as usize;
                            let st_shndx = if is64 {
                                read_u16(data, pos + 6, le).unwrap_or(0)
                            } else {
                                read_u16(data, pos + 14, le).unwrap_or(0)
                            };
                            if st_name > 0 {
                                if let Some(sym) = read_cstr(str_slice, st_name) {
                                    if !sym.is_empty() {
                                        let norm_s = normalize_py_sym(&sym);
                                        if st_shndx == 0 {
                                            imported.insert(norm_s);
                                        } else {
                                            exported.insert(norm_s);
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            } else if sh_type != 8 && sh_size > 0 && is_elf_slot_section(&sname) {
                if let Some(slice) = data.get(sh_offset..sh_offset.saturating_add(sh_size)) {
                    slot_sections.push(slice.to_vec());
                }
            }
        }
    } else {
        for &(_, loff, lsz) in &loads {
            if lsz > 0 {
                let s = loff as usize;
                let e = s.saturating_add(lsz as usize);
                if let Some(slice) = data.get(s..e) {
                    slot_sections.push(slice.to_vec());
                }
            }
        }
        if let Some((ds, de)) = dyn_range {
            let dyn_slice = &data[ds..de];
            let step = if is64 { 16 } else { 8 };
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
                    5 => strtab_vaddr = Some(val),
                    10 => strsz = val as usize,
                    6 => symtab_vaddr = Some(val),
                    11 if (val as usize) >= (if is64 { 24 } else { 16 }) => syment = val as usize,
                    4 => hash_vaddr = Some(val),
                    _ => {}
                }
                pos += step;
            }
            if let (Some(sv), Some(symv)) = (strtab_vaddr, symtab_vaddr) {
                let str_off = map_vaddr(sv, &loads).unwrap_or(sv as usize);
                let strtab = data
                    .get(str_off..str_off.saturating_add(strsz))
                    .ok_or("malformed_elf_header")?;
                let sym_off = map_vaddr(symv, &loads).unwrap_or(symv as usize);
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
                    if st_name > 0 {
                        if let Some(sym) = read_cstr(strtab, st_name) {
                            if !sym.is_empty() {
                                let norm_s = normalize_py_sym(&sym);
                                if st_shndx == 0 {
                                    imported.insert(norm_s);
                                } else {
                                    exported.insert(norm_s);
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    Ok(ParsedExtBinary {
        is64,
        le,
        imported_symbols: imported.into_iter().collect(),
        exported_symbols: exported.into_iter().collect(),
        slot_sections,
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

fn parse_macho_ext(data: &[u8]) -> Result<ParsedExtBinary, &'static str> {
    let magic = read_u32(data, 0, false).ok_or("malformed_macho_header")?;
    let (hdr_sz, le, is64) = macho_layout(magic).ok_or("malformed_macho_header")?;
    let ncmds = read_u32(data, 16, le).ok_or("malformed_macho_header")? as usize;
    let sizeofcmds = read_u32(data, 20, le).ok_or("malformed_macho_header")? as usize;
    let cmds_end = hdr_sz.saturating_add(sizeofcmds);
    if data.len() < hdr_sz || cmds_end > data.len() {
        return Err("malformed_macho_header");
    }

    let mut pos = hdr_sz;
    let mut imported = BTreeSet::new();
    let mut exported = BTreeSet::new();
    let mut slot_sections = Vec::new();

    for _ in 0..ncmds {
        let cmd = read_u32(data, pos, le).ok_or("malformed_macho_header")?;
        let cmdsize = read_u32(data, pos + 4, le).ok_or("malformed_macho_header")? as usize;
        if cmdsize < 8 || pos.saturating_add(cmdsize) > cmds_end {
            return Err("malformed_macho_header");
        }
        let cslice = &data[pos..pos + cmdsize];
        if cmd == 0x02 {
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
                if (n_type & 0xE0) != 0 || n_strx == 0 {
                    continue;
                }
                if let Some(sname) = read_cstr(strtab, n_strx) {
                    if !sname.is_empty() {
                        let norm_s = normalize_py_sym(&sname);
                        if (n_type & 0x0E) == 0 && n_sect == 0 {
                            imported.insert(norm_s);
                        } else if n_sect != 0 {
                            exported.insert(norm_s);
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
                    if segname.starts_with("__DATA")
                        || (segname == "__TEXT" && sectname == "__const")
                    {
                        slot_sections.push(data[offset..end].to_vec());
                    }
                }
            }
        }
        pos += cmdsize;
    }

    Ok(ParsedExtBinary {
        is64,
        le,
        imported_symbols: imported.into_iter().collect(),
        exported_symbols: exported.into_iter().collect(),
        slot_sections,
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

fn parse_pe_ext(data: &[u8]) -> Result<ParsedExtBinary, &'static str> {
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
    let mut slot_sections = Vec::new();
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
        if matches!(sec_name.as_ref(), ".data" | ".rdata" | ".rodata") && rsz > 0 {
            slot_sections.push(data[roff as usize..end].to_vec());
        }
    }

    let mut imported = BTreeSet::new();
    let mut exported = BTreeSet::new();

    if dd_off + 8 <= opt_off + opt_sz {
        let exp_rva = read_u32(data, dd_off, true).unwrap_or(0) as u64;
        let exp_sz = read_u32(data, dd_off + 4, true).unwrap_or(0);
        if exp_rva != 0 && exp_sz != 0 {
            if let Some(epos) = map_vaddr(exp_rva, &sections) {
                if epos + 40 <= data.len() {
                    let num_names = read_u32(data, epos + 24, true).unwrap_or(0) as usize;
                    let names_rva = read_u32(data, epos + 32, true).unwrap_or(0) as u64;
                    if names_rva != 0 {
                        if let Some(npos) = map_vaddr(names_rva, &sections) {
                            for idx in 0..num_names.min(MAX_BINARY_SYMBOLS) {
                                let Some(nrva) = read_u32(data, npos + idx * 4, true) else {
                                    break;
                                };
                                if let Some(noff) = map_vaddr(u64::from(nrva), &sections) {
                                    if let Some(en) = read_cstr(data, noff) {
                                        if !en.is_empty() {
                                            exported.insert(normalize_py_sym(&en));
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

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
                                                imported.insert(normalize_py_sym(&fn_name));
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

    Ok(ParsedExtBinary {
        is64,
        le: true,
        imported_symbols: imported.into_iter().collect(),
        exported_symbols: exported.into_iter().collect(),
        slot_sections,
    })
}

enum ExtInspect {
    None,
    Ok(ParsedExtBinary),
    Upx,
    Err(&'static str),
}

fn inspect_binary_ext(m: &ArchiveMember) -> ExtInspect {
    if m.digest_only || m.kind != "file" || m.data.is_empty() {
        return ExtInspect::None;
    }
    let data = &m.data;
    if data.starts_with(b"\x7fELF") {
        if has_upx_signature(data) {
            return ExtInspect::Upx;
        }
        return match parse_elf_ext(data) {
            Ok(b) => ExtInspect::Ok(b),
            Err(e) => ExtInspect::Err(e),
        };
    }
    if read_u32(data, 0, false).and_then(macho_layout).is_some() {
        if has_upx_signature(data) {
            return ExtInspect::Upx;
        }
        return match parse_macho_ext(data) {
            Ok(b) => ExtInspect::Ok(b),
            Err(e) => ExtInspect::Err(e),
        };
    }
    if is_pe_candidate(&m.path, data) {
        if has_upx_signature(data) {
            return ExtInspect::Upx;
        }
        return match parse_pe_ext(data) {
            Ok(b) => ExtInspect::Ok(b),
            Err(e) => ExtInspect::Err(e),
        };
    }
    ExtInspect::None
}

fn scan_py_mod_gil_slots(bin: &ParsedExtBinary) -> (bool, bool) {
    let mut found_not_used = false;
    let mut found_used = false;
    let align = if bin.is64 { 8usize } else { 4usize };
    let entry_sz = if bin.is64 { 16usize } else { 8usize };

    for sec in &bin.slot_sections {
        let slen = sec.len();
        if slen < entry_sz {
            continue;
        }
        let mut off = 0usize;
        while off + entry_sz <= slen {
            let slot = read_u32(sec, off, bin.le).unwrap_or(0);
            let (pad, val) = if bin.is64 {
                (
                    read_u32(sec, off + 4, bin.le).unwrap_or(0),
                    read_u64(sec, off + 8, bin.le).unwrap_or(0),
                )
            } else {
                (0u32, read_u32(sec, off + 4, bin.le).unwrap_or(0) as u64)
            };
            if slot == 4 && pad == 0 && (val == 0 || val == 1) {
                let mut valid_table = false;
                for step in 1..=8usize {
                    let nxt = off + step * entry_sz;
                    if nxt == slen {
                        valid_table = true;
                        break;
                    }
                    if nxt + entry_sz > slen {
                        break;
                    }
                    let ns = read_u32(sec, nxt, bin.le).unwrap_or(0);
                    let (npad, nval) = if bin.is64 {
                        (
                            read_u32(sec, nxt + 4, bin.le).unwrap_or(0),
                            read_u64(sec, nxt + 8, bin.le).unwrap_or(0),
                        )
                    } else {
                        (0u32, read_u32(sec, nxt + 4, bin.le).unwrap_or(0) as u64)
                    };
                    if ns == 0 && npad == 0 && nval == 0 {
                        valid_table = true;
                        break;
                    }
                    if (1..=5).contains(&ns) && npad == 0 {
                        continue;
                    }
                    break;
                }
                if valid_table {
                    if val == 1 {
                        found_not_used = true;
                    } else {
                        found_used = true;
                    }
                }
            }
            off += align;
        }
    }
    (found_not_used, found_used)
}

fn is_python_extension(path: &str, pbin: &ParsedExtBinary, is_ft_target: bool) -> bool {
    if pbin.exported_symbols.iter().any(|s| s.starts_with("PyInit_")) {
        return true;
    }
    let low = strip_dot_slash(path).to_ascii_lowercase();
    if is_abi3_path(&low) || is_abi3t_path(&low) {
        return true;
    }
    if let Some((_, is_t)) = find_ext_tag(&low, ".cpython-3") {
        if is_t || is_ft_target {
            return true;
        }
    }
    if low.ends_with(".pyd") {
        if let Some((_, is_t)) = find_ext_tag(&low, ".cp3") {
            if is_t || is_ft_target {
                return true;
            }
        }
    }
    false
}

fn is_legacy_gil_api(s: &str) -> bool {
    matches!(
        s,
        "PyEval_InitThreads" | "PyEval_AcquireLock" | "PyEval_ReleaseLock"
    )
}

fn is_borrowed_ref_api(s: &str) -> bool {
    matches!(
        s,
        "PyDict_GetItem"
            | "PyDict_GetItemString"
            | "PyDict_GetItemWithError"
            | "PyList_GetItem"
            | "PyTuple_GetItem"
            | "PyWeakref_GetObject"
    )
}

fn is_mitigation_api(s: &str) -> bool {
    matches!(
        s,
        "PyCriticalSection_Begin"
            | "PyCriticalSection2_Begin"
            | "PyDict_GetItemRef"
            | "PyList_GetItemRef"
            | "PyMutex_Lock"
    )
}

// ---------------------------------------------------------------------------
// Plane 4: Deterministic Indentation/Token Python Lock-Across-Import Analyzer
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct CodeLine {
    line_no: i64,
    indent: usize,
    code: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Hazard {
    reason_code: String,
    member: String,
    line: i64,
    detail: String,
}

fn preprocess_py_lines(src: &str) -> Vec<CodeLine> {
    let mut out = Vec::new();
    let mut in_triple: Option<&'static str> = None;

    for (idx, raw_line) in src.split('\n').enumerate() {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        let chars: Vec<char> = line.chars().collect();
        let n = chars.len();
        let mut indent = 0usize;
        let mut pos = 0usize;
        while pos < n && matches!(chars[pos], ' ' | '\t') {
            indent += if chars[pos] == '\t' { 4 } else { 1 };
            pos += 1;
        }
        let mut buf = String::new();
        let mut i = pos;
        while i < n {
            if let Some(mark) = in_triple {
                let q = if mark == "\"\"\"" { '"' } else { '\'' };
                if i + 2 < n && chars[i] == q && chars[i + 1] == q && chars[i + 2] == q {
                    in_triple = None;
                    i += 3;
                } else {
                    i += 1;
                }
                continue;
            }
            let ch = chars[i];
            if ch == '#' {
                break;
            }
            if i + 2 < n && ch == '"' && chars[i + 1] == '"' && chars[i + 2] == '"' {
                in_triple = Some("\"\"\"");
                buf.push_str("\"\"");
                i += 3;
                continue;
            }
            if i + 2 < n && ch == '\'' && chars[i + 1] == '\'' && chars[i + 2] == '\'' {
                in_triple = Some("'''");
                buf.push_str("\"\"");
                i += 3;
                continue;
            }
            if ch == '"' || ch == '\'' {
                let q = ch;
                buf.push_str("\"\"");
                i += 1;
                while i < n {
                    if chars[i] == '\\' {
                        i += 2;
                        continue;
                    }
                    if chars[i] == q {
                        i += 1;
                        break;
                    }
                    i += 1;
                }
                continue;
            }
            buf.push(ch);
            i += 1;
        }
        let cleaned = buf.trim().to_string();
        if !cleaned.is_empty() {
            out.push(CodeLine {
                line_no: (idx + 1) as i64,
                indent,
                code: cleaned,
            });
        }
    }
    out
}

fn is_ident_char(ch: char) -> bool {
    ch.is_alphanumeric() || ch == '_'
}

fn is_py_keyword(s: &str) -> bool {
    matches!(
        s,
        "and"
            | "as"
            | "assert"
            | "async"
            | "await"
            | "break"
            | "class"
            | "continue"
            | "def"
            | "del"
            | "elif"
            | "else"
            | "except"
            | "finally"
            | "for"
            | "from"
            | "global"
            | "if"
            | "import"
            | "in"
            | "is"
            | "lambda"
            | "nonlocal"
            | "not"
            | "or"
            | "pass"
            | "raise"
            | "return"
            | "try"
            | "while"
            | "with"
            | "yield"
    )
}

fn is_lock_ident(ident: &str) -> bool {
    let low = ident.to_ascii_lowercase();
    for p in low.split('_').filter(|s| !s.is_empty()) {
        if matches!(
            p,
            "lock" | "locks" | "rlock" | "mutex" | "semaphore" | "rwlock" | "spinlock" | "flock"
        ) {
            return true;
        }
        if p.ends_with("mutex") {
            return true;
        }
        let non_lock = matches!(
            p,
            "block"
                | "blocks"
                | "clock"
                | "clocks"
                | "unlock"
                | "deadlock"
                | "warlock"
                | "padlock"
                | "airlock"
                | "interlock"
                | "gridlock"
                | "headlock"
                | "wedlock"
                | "hemlock"
                | "shylock"
        );
        if p.ends_with("lock") && !non_lock && !p.ends_with("block") && !p.ends_with("clock") {
            return true;
        }
    }
    false
}

fn extract_call_names(code: &str) -> Vec<String> {
    let chars: Vec<char> = code.chars().collect();
    let n = chars.len();
    let mut names = Vec::new();
    let mut i = 0usize;
    while i < n {
        let ch = chars[i];
        if ch.is_alphabetic() || ch == '_' {
            let start = i;
            while i < n && is_ident_char(chars[i]) {
                i += 1;
            }
            let ident: String = chars[start..i].iter().collect();
            let mut j = i;
            while j < n && chars[j] == ' ' {
                j += 1;
            }
            if j < n && chars[j] == '(' && !is_py_keyword(&ident) {
                if start == 0 || chars[start - 1] != '.' {
                    names.push(ident);
                } else if start >= 2 {
                    let mut k = start - 1;
                    while k > 0 && is_ident_char(chars[k - 1]) {
                        k -= 1;
                    }
                    let recv: String = chars[k..start - 1].iter().collect();
                    if recv == "self" || recv == "cls" {
                        names.push(ident);
                    }
                }
            }
        } else {
            i += 1;
        }
    }
    names
}

fn has_bare_call(code: &str, func_name: &str) -> bool {
    let bytes = code.as_bytes();
    let flen = func_name.len();
    let mut start = 0usize;
    while let Some(rel) = code[start..].find(func_name) {
        let pos = start + rel;
        let before_ok = pos == 0
            || !code[..pos]
                .chars()
                .next_back()
                .is_some_and(is_ident_char);
        let mut after = pos + flen;
        while after < bytes.len() && bytes[after] == b' ' {
            after += 1;
        }
        if before_ok && after < bytes.len() && bytes[after] == b'(' {
            return true;
        }
        start = pos + 1;
    }
    false
}

fn detect_direct_import(code: &str) -> Option<&'static str> {
    for seg in code.split(';') {
        let s = seg.trim();
        if s.is_empty() {
            continue;
        }
        if s.starts_with("import ") || s.starts_with("import\t") {
            return Some("import_stmt");
        }
        if s.starts_with("from ") && s.contains(" import ") {
            return Some("from_import_stmt");
        }
        if s.contains("importlib.import_module(") || has_bare_call(s, "import_module") {
            return Some("importlib.import_module");
        }
        if has_bare_call(s, "__import__") {
            return Some("__import__");
        }
    }
    None
}

fn strip_tail_ident(expr: &str) -> String {
    let mut s = expr.trim();
    if s.ends_with(')') {
        if let Some(open_p) = s.rfind('(') {
            if open_p > 0 {
                s = s[..open_p].trim();
            }
        }
    }
    if let Some((_, tail)) = s.rsplit_once('.') {
        s = tail.trim();
    }
    s.to_string()
}

fn split_top_level_commas(text: &str) -> Vec<String> {
    let mut parts = Vec::new();
    let mut cur = String::new();
    let mut depth = 0usize;
    for ch in text.chars() {
        match ch {
            '(' | '[' | '{' => {
                depth += 1;
                cur.push(ch);
            }
            ')' | ']' | '}' => {
                depth = depth.saturating_sub(1);
                cur.push(ch);
            }
            ',' if depth == 0 => {
                parts.push(cur.trim().to_string());
                cur.clear();
            }
            _ => cur.push(ch),
        }
    }
    let tail = cur.trim();
    if !tail.is_empty() {
        parts.push(tail.to_string());
    }
    parts
}

fn find_top_level_colon(text: &str) -> Option<usize> {
    let mut depth = 0usize;
    for (byte_idx, ch) in text.char_indices() {
        match ch {
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => depth = depth.saturating_sub(1),
            ':' if depth == 0 => return Some(byte_idx),
            _ => {}
        }
    }
    None
}

fn extract_method_receiver(code: &str, method: &str) -> Option<String> {
    let needle = format!(".{method}(");
    let pos = code.find(&needle)?;
    if pos == 0 {
        return None;
    }
    let prefix = &code[..pos];
    let mut start_byte = pos;
    for (bidx, ch) in prefix.char_indices().rev() {
        if is_ident_char(ch) || matches!(ch, '.' | '[' | ']') {
            start_byte = bidx;
        } else {
            break;
        }
    }
    let recv = code[start_byte..pos].trim();
    if recv.is_empty() {
        None
    } else {
        Some(recv.to_string())
    }
}

const LOCK_CONSTRUCTORS: &[&str] = &[
    "Lock",
    "RLock",
    "Semaphore",
    "BoundedSemaphore",
    "Condition",
    "Barrier",
    "allocate_lock",
];

fn has_lock_ctor(s: &str) -> bool {
    LOCK_CONSTRUCTORS
        .iter()
        .any(|ctor| has_bare_call(s, ctor) || s.contains(&format!(".{ctor}(")))
}

fn collect_known_locks(lines: &[CodeLine]) -> BTreeSet<String> {
    let mut locks = BTreeSet::new();
    for cl in lines {
        let code = cl.code.as_str();
        for meth in ["acquire", "release"] {
            if let Some(recv) = extract_method_receiver(code, meth) {
                let tail = strip_tail_ident(&recv);
                locks.insert(recv);
                if !tail.is_empty() {
                    locks.insert(tail);
                }
            }
        }
        if let Some(eq_idx) = code.find('=') {
            let prev_bad = eq_idx > 0
                && matches!(code.as_bytes()[eq_idx - 1], b'!' | b'<' | b'>' | b':');
            let next_eq = code.as_bytes().get(eq_idx + 1) == Some(&b'=');
            if eq_idx > 0 && !prev_bad && !next_eq {
                let lhs = code[..eq_idx].trim();
                let rhs = code[eq_idx + 1..].trim();
                if has_lock_ctor(rhs) && !lhs.is_empty() {
                    let tail = strip_tail_ident(lhs);
                    locks.insert(lhs.to_string());
                    if !tail.is_empty() {
                        locks.insert(tail);
                    }
                }
            }
        }
    }
    locks
}

fn match_lock_in_with(ctx_header: &str, known_locks: &BTreeSet<String>) -> Option<String> {
    for item in split_top_level_commas(ctx_header) {
        let expr = match item.find(" as ") {
            Some(pos) => item[..pos].trim(),
            None => item.trim(),
        };
        if expr.is_empty() {
            continue;
        }
        if known_locks.contains(expr) {
            return Some(expr.to_string());
        }
        let tail = strip_tail_ident(expr);
        if known_locks.contains(&tail) {
            return Some(expr.to_string());
        }
        if has_lock_ctor(expr) {
            return Some(expr.to_string());
        }
        if !tail.is_empty() && is_lock_ident(&tail) {
            return Some(expr.to_string());
        }
    }
    None
}

fn parse_def_name(code: &str) -> Option<String> {
    let rest = code
        .strip_prefix("async def ")
        .or_else(|| code.strip_prefix("def "))?;
    let name: String = rest.chars().take_while(|&c| is_ident_char(c)).collect();
    if name.is_empty() {
        None
    } else {
        Some(name)
    }
}

fn analyze_py_lock_across_import(member_path: &str, data: &[u8]) -> Vec<Hazard> {
    let text = String::from_utf8_lossy(data);
    let lines = preprocess_py_lines(&text);
    if lines.is_empty() {
        return Vec::new();
    }

    let known_locks = collect_known_locks(&lines);

    // Pass 1: collect same-file function direct imports & intra-file call graph.
    let mut direct_import: BTreeMap<String, String> = BTreeMap::new();
    let mut func_calls: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut def_stack: Vec<(usize, String)> = Vec::new();

    for cl in &lines {
        while def_stack.last().is_some_and(|&(di, _)| cl.indent <= di) {
            def_stack.pop();
        }
        if let Some(fname) = parse_def_name(&cl.code) {
            func_calls.entry(fname.clone()).or_default();
            def_stack.push((cl.indent, fname));
            continue;
        }
        if let Some((_, cur_fn)) = def_stack.last() {
            if !direct_import.contains_key(cur_fn) {
                if let Some(imp) = detect_direct_import(&cl.code) {
                    direct_import.insert(cur_fn.clone(), imp.to_string());
                }
            }
            if let Some(set) = func_calls.get_mut(cur_fn) {
                for callee in extract_call_names(&cl.code) {
                    if &callee != cur_fn {
                        set.insert(callee);
                    }
                }
            }
        }
    }

    // Fixed-point propagation.
    let mut importing_funcs: BTreeMap<String, String> = direct_import;
    let mut changed = true;
    while changed {
        changed = false;
        let fnames: Vec<String> = func_calls.keys().cloned().collect();
        for fname in fnames {
            if importing_funcs.contains_key(&fname) {
                continue;
            }
            if let Some(callees) = func_calls.get(&fname) {
                for callee in callees {
                    if importing_funcs.contains_key(callee) {
                        importing_funcs.insert(fname.clone(), format!("helper:{callee}"));
                        changed = true;
                        break;
                    }
                }
            }
        }
    }

    // Pass 2: track LockHeld scopes.
    let mut hazards = Vec::new();
    let mut with_stack: Vec<(usize, String)> = Vec::new();
    let mut acq_stack: Vec<(i64, String)> = Vec::new();
    let mut func_indent_stack: Vec<usize> = Vec::new();
    let mut nested_def_indent: Option<usize> = None;

    for cl in &lines {
        if let Some(ndi) = nested_def_indent {
            if cl.indent <= ndi {
                nested_def_indent = None;
            }
        }
        while with_stack.last().is_some_and(|&(wi, _)| cl.indent <= wi) {
            with_stack.pop();
        }
        while func_indent_stack.last().is_some_and(|&fi| cl.indent <= fi) {
            if let Some(exited) = func_indent_stack.pop() {
                let ex_i = exited as i64;
                acq_stack.retain(|(fi, _)| *fi != ex_i);
            }
        }

        if nested_def_indent.is_some() {
            continue;
        }

        let code = cl.code.as_str();
        if parse_def_name(code).is_some() {
            if !with_stack.is_empty() || !acq_stack.is_empty() {
                nested_def_indent = Some(cl.indent);
            } else {
                func_indent_stack.push(cl.indent);
            }
            continue;
        }

        let with_rest = code
            .strip_prefix("with ")
            .or_else(|| code.strip_prefix("async with "));
        if let Some(rest) = with_rest {
            let (header, inline_body) = match find_top_level_colon(rest) {
                Some(col) => (&rest[..col], rest[col + 1..].trim()),
                None => (rest, ""),
            };
            if let Some(lock_expr) = match_lock_in_with(header, &known_locks) {
                if !inline_body.is_empty() {
                    if let Some(imp) = detect_direct_import(inline_body) {
                        hazards.push(Hazard {
                            reason_code: "BLACK_LOCK_ACROSS_IMPORT_HAZARD".to_string(),
                            member: member_path.to_string(),
                            line: cl.line_no,
                            detail: format!("lock={lock_expr};import={imp}"),
                        });
                    } else {
                        for callee in extract_call_names(inline_body) {
                            if importing_funcs.contains_key(&callee) {
                                hazards.push(Hazard {
                                    reason_code: "BLACK_LOCK_ACROSS_IMPORT_HAZARD".to_string(),
                                    member: member_path.to_string(),
                                    line: cl.line_no,
                                    detail: format!("lock={lock_expr};helper={callee}"),
                                });
                                break;
                            }
                        }
                    }
                } else {
                    with_stack.push((cl.indent, lock_expr));
                }
            }
            continue;
        }

        if let Some(acq_recv) = extract_method_receiver(code, "acquire") {
            if code.starts_with("if ") {
                with_stack.push((cl.indent, acq_recv));
            } else {
                let owner_fi = func_indent_stack.last().map_or(-1i64, |&v| v as i64);
                acq_stack.push((owner_fi, acq_recv));
            }
            continue;
        }

        if let Some(rel_recv) = extract_method_receiver(code, "release") {
            let rel_tail = strip_tail_ident(&rel_recv);
            for ridx in (0..acq_stack.len()).rev() {
                if acq_stack[ridx].1 == rel_recv
                    || strip_tail_ident(&acq_stack[ridx].1) == rel_tail
                {
                    acq_stack.remove(ridx);
                    break;
                }
            }
            continue;
        }

        let active_lock = with_stack
            .last()
            .map(|(_, l)| l.as_str())
            .or_else(|| acq_stack.last().map(|(_, l)| l.as_str()));
        if let Some(lock_expr) = active_lock {
            if let Some(imp) = detect_direct_import(code) {
                hazards.push(Hazard {
                    reason_code: "BLACK_LOCK_ACROSS_IMPORT_HAZARD".to_string(),
                    member: member_path.to_string(),
                    line: cl.line_no,
                    detail: format!("lock={lock_expr};import={imp}"),
                });
            } else {
                for callee in extract_call_names(code) {
                    if importing_funcs.contains_key(&callee) {
                        hazards.push(Hazard {
                            reason_code: "BLACK_LOCK_ACROSS_IMPORT_HAZARD".to_string(),
                            member: member_path.to_string(),
                            line: cl.line_no,
                            detail: format!("lock={lock_expr};helper={callee}"),
                        });
                        break;
                    }
                }
            }
        }
    }

    hazards
}

// ---------------------------------------------------------------------------
// Core Kernel & Receipt Binding (1:1 Python Parity)
// ---------------------------------------------------------------------------

fn hazard_priority(code: &str) -> u8 {
    match code {
        "BLACK_FREETHREAD_LAYOUT_MISMATCH" => 1,
        "BLACK_FREETHREAD_ABI3_INCOMPATIBLE" => 2,
        "BLACK_FREETHREAD_LEGACY_GIL_API" => 3,
        "BLACK_FREETHREAD_GIL_FALLBACK" => 4,
        "BLACK_UNSAFE_BORROWED_REF" => 5,
        "BLACK_LOCK_ACROSS_IMPORT_HAZARD" => 6,
        _ => 99,
    }
}

fn str_vec_to_json(items: &[String]) -> JsonVal {
    JsonVal::Arr(items.iter().cloned().map(JsonVal::Str).collect())
}

fn compute_pre_ir_sha(
    artifact_sha256: &str,
    target_abi: &str,
    allow_pep803_abi3t: bool,
    allow_borrowed_ref_apis: bool,
) -> String {
    let mut m = BTreeMap::new();
    m.insert(
        "allow_borrowed_ref_apis".to_string(),
        JsonVal::Bool(allow_borrowed_ref_apis),
    );
    m.insert(
        "allow_pep803_abi3t".to_string(),
        JsonVal::Bool(allow_pep803_abi3t),
    );
    m.insert(
        "artifact_sha256".to_string(),
        JsonVal::Str(artifact_sha256.to_string()),
    );
    m.insert(
        "cmd".to_string(),
        JsonVal::Str("prove_freethread".to_string()),
    );
    m.insert("target_abi".to_string(), JsonVal::Str(target_abi.to_string()));
    sha256_hex(to_canonical_json(&JsonVal::Obj(m)).as_bytes())
}

fn compute_malformed_sha(artifact_sha256: &str) -> String {
    let mut m = BTreeMap::new();
    m.insert(
        "artifact_sha256".to_string(),
        JsonVal::Str(artifact_sha256.to_string()),
    );
    m.insert(
        "cmd".to_string(),
        JsonVal::Str("prove_freethread".to_string()),
    );
    m.insert("error".to_string(), JsonVal::Str("malformed_ir".to_string()));
    sha256_hex(to_canonical_json(&JsonVal::Obj(m)).as_bytes())
}

#[allow(clippy::too_many_arguments)]
fn compute_input_sha(
    artifact_sha256: &str,
    target_abi: &str,
    allow_pep803_abi3t: bool,
    allow_borrowed_ref_apis: bool,
    conda_build: &str,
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
        "allow_borrowed_ref_apis".to_string(),
        JsonVal::Bool(allow_borrowed_ref_apis),
    );
    root.insert(
        "allow_pep803_abi3t".to_string(),
        JsonVal::Bool(allow_pep803_abi3t),
    );
    root.insert(
        "artifact_sha256".to_string(),
        JsonVal::Str(artifact_sha256.to_string()),
    );
    root.insert(
        "cmd".to_string(),
        JsonVal::Str("prove_freethread".to_string()),
    );
    root.insert(
        "conda_build".to_string(),
        JsonVal::Str(conda_build.to_string()),
    );
    root.insert("conda_depends".to_string(), str_vec_to_json(conda_depends));
    root.insert("members".to_string(), JsonVal::Arr(mem_arr));
    root.insert("target_abi".to_string(), JsonVal::Str(target_abi.to_string()));
    sha256_hex(to_canonical_json(&JsonVal::Obj(root)).as_bytes())
}

#[allow(clippy::too_many_arguments)]
fn finalize_ft_response(
    artifact_sha256: &str,
    input_sha256: &str,
    target_abi: &str,
    extensions_checked: i64,
    python_files_checked: i64,
    verdict: &str,
    reason_code: &str,
    hazards: Vec<JsonVal>,
    witness: BTreeMap<String, JsonVal>,
) -> JsonVal {
    let mut out = BTreeMap::new();
    out.insert(
        "artifact_sha256".to_string(),
        JsonVal::Str(artifact_sha256.to_string()),
    );
    out.insert(
        "extensions_checked".to_string(),
        JsonVal::Int(extensions_checked),
    );
    out.insert("hazards".to_string(), JsonVal::Arr(hazards));
    out.insert(
        "input_sha256".to_string(),
        JsonVal::Str(input_sha256.to_string()),
    );
    out.insert("ok".to_string(), JsonVal::Bool(true));
    out.insert(
        "python_files_checked".to_string(),
        JsonVal::Int(python_files_checked),
    );
    out.insert(
        "reason_code".to_string(),
        JsonVal::Str(reason_code.to_string()),
    );
    out.insert(
        "schema_version".to_string(),
        JsonVal::Str(RECEIPT_SCHEMA_VERSION.to_string()),
    );
    out.insert("target_abi".to_string(), JsonVal::Str(target_abi.to_string()));
    out.insert("verdict".to_string(), JsonVal::Str(verdict.to_string()));
    out.insert("witness".to_string(), JsonVal::Obj(witness));
    let canonical = to_canonical_json(&JsonVal::Obj(out.clone()));
    out.insert(
        "receipt_sha256".to_string(),
        JsonVal::Str(sha256_hex(canonical.as_bytes())),
    );
    JsonVal::Obj(out)
}

fn is_bad_path_or_link(m: &ArchiveMember) -> bool {
    let is_link = m.kind == "symlink" || m.kind == "hardlink";
    is_unsafe_member_path(&m.path) || (is_link && is_escaping_link(&m.path, &m.link_target))
}

fn prove_freethread_resolved(
    artifact_sha256: &str,
    target_abi_req: &str,
    allow_pep803_abi3t: bool,
    allow_borrowed_ref_apis: bool,
    conda_build: &str,
    conda_depends: &[String],
    members: &[ArchiveMember],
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
        target_abi_req,
        allow_pep803_abi3t,
        allow_borrowed_ref_apis,
        conda_build,
        conda_depends,
        members,
        &member_data_shas,
    );

    let norm_req = normalize_target_abi(target_abi_req);

    // Hard Security Dominance Gate (Pass 1): path/link escapes.
    for m in members {
        if is_bad_path_or_link(m) {
            let mut w = BTreeMap::new();
            w.insert("member".to_string(), JsonVal::Str(m.path.clone()));
            w.insert("link_target".to_string(), JsonVal::Str(m.link_target.clone()));
            return finalize_ft_response(
                artifact_sha256,
                &input_sha,
                &norm_req,
                0,
                0,
                "BLACK",
                "BLACK_ARCHIVE_LINK_OR_PATH_ESCAPE",
                Vec::new(),
                w,
            );
        }
    }

    // Hard Security Dominance Gate (Pass 2): binary header & UPX validation.
    let mut parsed_bins: Vec<Option<ParsedExtBinary>> = Vec::with_capacity(members.len());
    for m in members {
        match inspect_binary_ext(m) {
            ExtInspect::Upx => {
                let mut w = BTreeMap::new();
                w.insert("member".to_string(), JsonVal::Str(m.path.clone()));
                return finalize_ft_response(
                    artifact_sha256,
                    &input_sha,
                    &norm_req,
                    0,
                    0,
                    "BLACK",
                    "BLACK_PACKED_BINARY",
                    Vec::new(),
                    w,
                );
            }
            ExtInspect::Err(detail) => {
                let mut w = BTreeMap::new();
                w.insert("member".to_string(), JsonVal::Str(m.path.clone()));
                w.insert("detail".to_string(), JsonVal::Str(detail.to_string()));
                return finalize_ft_response(
                    artifact_sha256,
                    &input_sha,
                    &norm_req,
                    0,
                    0,
                    "BLACK",
                    "BLACK_MALFORMED_BINARY_HEADER",
                    Vec::new(),
                    w,
                );
            }
            ExtInspect::Ok(b) => parsed_bins.push(Some(b)),
            ExtInspect::None => parsed_bins.push(None),
        }
    }

    let (effective_abi, is_ft_target, expected_minor) =
        resolve_target_abi(target_abi_req, conda_build, conda_depends, members);

    let mut hazards: Vec<Hazard> = Vec::new();
    let mut extensions_checked = 0i64;
    let mut python_files_checked = 0i64;

    for (m, pbin) in members.iter().zip(parsed_bins.iter()) {
        let norm = strip_dot_slash(&m.path);
        let low = norm.to_ascii_lowercase();

        // Plane 1: Free-threaded ABI & layout alignment.
        if is_ft_target {
            if let Some((obs_minor, obs_t)) = parse_site_pkg_dir(norm) {
                if !obs_t {
                    hazards.push(Hazard {
                        reason_code: "BLACK_FREETHREAD_LAYOUT_MISMATCH".to_string(),
                        member: m.path.clone(),
                        line: 0,
                        detail: "gil_site_packages_in_freethread_package".to_string(),
                    });
                } else if expected_minor.as_deref().is_some_and(|em| em != obs_minor) {
                    hazards.push(Hazard {
                        reason_code: "BLACK_FREETHREAD_LAYOUT_MISMATCH".to_string(),
                        member: m.path.clone(),
                        line: 0,
                        detail: "python_minor_version_mismatch".to_string(),
                    });
                }
            }
            if is_compiled_extension_member(&low) {
                if let Some((obs_minor, obs_t)) = find_ext_tag(norm, ".cpython-3") {
                    if !obs_t {
                        hazards.push(Hazard {
                            reason_code: "BLACK_FREETHREAD_LAYOUT_MISMATCH".to_string(),
                            member: m.path.clone(),
                            line: 0,
                            detail: "gil_extension_tag_in_freethread_package".to_string(),
                        });
                    } else if expected_minor.as_deref().is_some_and(|em| em != obs_minor) {
                        hazards.push(Hazard {
                            reason_code: "BLACK_FREETHREAD_LAYOUT_MISMATCH".to_string(),
                            member: m.path.clone(),
                            line: 0,
                            detail: "extension_minor_version_mismatch".to_string(),
                        });
                    }
                }
                if low.ends_with(".pyd") {
                    if let Some((obs_minor, obs_t)) = find_ext_tag(norm, ".cp3") {
                        if !obs_t {
                            hazards.push(Hazard {
                                reason_code: "BLACK_FREETHREAD_LAYOUT_MISMATCH".to_string(),
                                member: m.path.clone(),
                                line: 0,
                                detail: "gil_extension_tag_in_freethread_package".to_string(),
                            });
                        } else if expected_minor.as_deref().is_some_and(|em| em != obs_minor) {
                            hazards.push(Hazard {
                                reason_code: "BLACK_FREETHREAD_LAYOUT_MISMATCH".to_string(),
                                member: m.path.clone(),
                                line: 0,
                                detail: "extension_minor_version_mismatch".to_string(),
                            });
                        }
                    }
                }
                if is_abi3t_path(&low) {
                    if !allow_pep803_abi3t {
                        hazards.push(Hazard {
                            reason_code: "BLACK_FREETHREAD_ABI3_INCOMPATIBLE".to_string(),
                            member: m.path.clone(),
                            line: 0,
                            detail: "pep803_abi3t_requires_allow_pep803_abi3t".to_string(),
                        });
                    }
                } else if is_abi3_path(&low) {
                    hazards.push(Hazard {
                        reason_code: "BLACK_FREETHREAD_ABI3_INCOMPATIBLE".to_string(),
                        member: m.path.clone(),
                        line: 0,
                        detail: "abi3_incompatible_with_freethreaded_python".to_string(),
                    });
                }
            }
        }

        // Plane 2 & 3: Binary C-extension GIL slot, legacy GIL API, and borrowed refs.
        if m.kind == "file" {
            if let Some(bin) = pbin {
                if is_python_extension(&m.path, bin, is_ft_target) {
                    extensions_checked += 1;
                    let legacy: Vec<&str> = bin
                        .imported_symbols
                        .iter()
                        .map(String::as_str)
                        .filter(|s| is_legacy_gil_api(s))
                        .collect();
                    if !legacy.is_empty() {
                        hazards.push(Hazard {
                            reason_code: "BLACK_FREETHREAD_LEGACY_GIL_API".to_string(),
                            member: m.path.clone(),
                            line: 0,
                            detail: legacy.join(","),
                        });
                    }
                    let has_set_gil = bin
                        .imported_symbols
                        .iter()
                        .any(|s| s == "PyUnstable_Module_SetGIL");
                    let (has_not_used, has_used) = scan_py_mod_gil_slots(bin);
                    if has_used {
                        hazards.push(Hazard {
                            reason_code: "BLACK_FREETHREAD_GIL_FALLBACK".to_string(),
                            member: m.path.clone(),
                            line: 0,
                            detail: "explicit_py_mod_gil_used_slot".to_string(),
                        });
                    } else if !(has_set_gil || has_not_used) {
                        hazards.push(Hazard {
                            reason_code: "BLACK_FREETHREAD_GIL_FALLBACK".to_string(),
                            member: m.path.clone(),
                            line: 0,
                            detail: "missing_py_mod_gil_not_used_declaration".to_string(),
                        });
                    }
                    if !allow_borrowed_ref_apis {
                        let borrowed: Vec<&str> = bin
                            .imported_symbols
                            .iter()
                            .map(String::as_str)
                            .filter(|s| is_borrowed_ref_api(s))
                            .collect();
                        let mitigated = bin
                            .imported_symbols
                            .iter()
                            .any(|s| is_mitigation_api(s));
                        if !borrowed.is_empty() && !mitigated {
                            hazards.push(Hazard {
                                reason_code: "BLACK_UNSAFE_BORROWED_REF".to_string(),
                                member: m.path.clone(),
                                line: 0,
                                detail: borrowed.join(","),
                            });
                        }
                    }
                }
            }
        }

        // Plane 4: Python lock-across-import analyzer.
        if m.kind == "file" && low.ends_with(".py") {
            python_files_checked += 1;
            if !m.data.is_empty() {
                hazards.extend(analyze_py_lock_across_import(&m.path, &m.data));
            }
        }
    }

    let mut seen: BTreeSet<(String, String, i64, String)> = BTreeSet::new();
    let mut uniq_hazards: Vec<Hazard> = Vec::new();
    for h in hazards {
        let key = (
            h.reason_code.clone(),
            h.member.clone(),
            h.line,
            h.detail.clone(),
        );
        if seen.insert(key) {
            uniq_hazards.push(h);
        }
    }
    uniq_hazards.sort_by(|a, b| {
        hazard_priority(&a.reason_code)
            .cmp(&hazard_priority(&b.reason_code))
            .then_with(|| a.member.cmp(&b.member))
            .then_with(|| a.line.cmp(&b.line))
            .then_with(|| a.reason_code.cmp(&b.reason_code))
            .then_with(|| a.detail.cmp(&b.detail))
    });

    let hazards_json: Vec<JsonVal> = uniq_hazards
        .iter()
        .map(|h| {
            let mut o = BTreeMap::new();
            o.insert("detail".to_string(), JsonVal::Str(h.detail.clone()));
            o.insert("line".to_string(), JsonVal::Int(h.line));
            o.insert("member".to_string(), JsonVal::Str(h.member.clone()));
            o.insert("reason_code".to_string(), JsonVal::Str(h.reason_code.clone()));
            JsonVal::Obj(o)
        })
        .collect();

    if let Some(first) = uniq_hazards.first() {
        let mut w = BTreeMap::new();
        w.insert("detail".to_string(), JsonVal::Str(first.detail.clone()));
        w.insert(
            "hazard_count".to_string(),
            JsonVal::Int(uniq_hazards.len() as i64),
        );
        w.insert("line".to_string(), JsonVal::Int(first.line));
        w.insert("member".to_string(), JsonVal::Str(first.member.clone()));
        return finalize_ft_response(
            artifact_sha256,
            &input_sha,
            &effective_abi,
            extensions_checked,
            python_files_checked,
            "BLACK",
            &first.reason_code,
            hazards_json,
            w,
        );
    }

    let mut w = BTreeMap::new();
    w.insert(
        "extensions_checked".to_string(),
        JsonVal::Int(extensions_checked),
    );
    w.insert("hazard_count".to_string(), JsonVal::Int(0));
    w.insert(
        "python_files_checked".to_string(),
        JsonVal::Int(python_files_checked),
    );
    w.insert("target_abi".to_string(), JsonVal::Str(effective_abi.clone()));
    finalize_ft_response(
        artifact_sha256,
        &input_sha,
        &effective_abi,
        extensions_checked,
        python_files_checked,
        "WHITE",
        "WHITE_FREETHREAD_SAFE",
        Vec::new(),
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
    let raw_abi = as_str(obj, "target_abi");
    let target_abi_req = if raw_abi.is_empty() { "auto" } else { raw_abi };
    let norm_req = normalize_target_abi(target_abi_req);
    let allow_pep803_abi3t = as_bool(obj, "allow_pep803_abi3t", false);
    let allow_borrowed_ref_apis = as_bool(obj, "allow_borrowed_ref_apis", false);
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
                let in_sha = compute_pre_ir_sha(
                    &artifact_sha256,
                    target_abi_req,
                    allow_pep803_abi3t,
                    allow_borrowed_ref_apis,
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
                return finalize_ft_response(
                    &artifact_sha256,
                    &in_sha,
                    &norm_req,
                    0,
                    0,
                    "BLACK",
                    "BLACK_DECOMPRESSION_BOMB",
                    Vec::new(),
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
                    target_abi_req,
                    allow_pep803_abi3t,
                    allow_borrowed_ref_apis,
                );
                let mut w = BTreeMap::new();
                w.insert("member".to_string(), JsonVal::Str(member));
                w.insert("link_target".to_string(), JsonVal::Str(link_target));
                return finalize_ft_response(
                    &artifact_sha256,
                    &in_sha,
                    &norm_req,
                    0,
                    0,
                    "BLACK",
                    "BLACK_ARCHIVE_LINK_OR_PATH_ESCAPE",
                    Vec::new(),
                    w,
                );
            }
            Err(ArchiveLoadError::Malformed {
                detail,
                artifact_sha256,
            }) => {
                let in_sha = compute_pre_ir_sha(
                    &artifact_sha256,
                    target_abi_req,
                    allow_pep803_abi3t,
                    allow_borrowed_ref_apis,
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
                return finalize_ft_response(
                    &artifact_sha256,
                    &in_sha,
                    &norm_req,
                    0,
                    0,
                    "BLACK",
                    "BLACK_MALFORMED_ARCHIVE",
                    Vec::new(),
                    w,
                );
            }
        };

    let (conda_build, conda_depends) = if loaded.is_conda {
        (loaded.conda_meta.build, loaded.conda_meta.depends)
    } else {
        (String::new(), Vec::new())
    };

    prove_freethread_resolved(
        &loaded.artifact_sha256,
        target_abi_req,
        allow_pep803_abi3t,
        allow_borrowed_ref_apis,
        &conda_build,
        &conda_depends,
        &loaded.members,
    )
}

pub fn handle_prove_freethread(obj: &BTreeMap<String, JsonVal>) -> JsonVal {
    let archive_path = as_str(obj, "archive_path");
    if !archive_path.is_empty() && !obj.contains_key("members") {
        return handle_direct_archive_path(obj, archive_path);
    }

    let artifact_sha256 = as_str(obj, "artifact_sha256").to_string();
    let raw_abi = as_str(obj, "target_abi");
    let target_abi_req = if raw_abi.is_empty() { "auto" } else { raw_abi };
    let norm_req = normalize_target_abi(target_abi_req);
    let allow_pep803_abi3t = as_bool(obj, "allow_pep803_abi3t", false);
    let allow_borrowed_ref_apis = as_bool(obj, "allow_borrowed_ref_apis", false);
    let conda_build = as_str(obj, "conda_build").to_string();
    let conda_depends = as_str_vec(obj, "conda_depends");

    if as_arr(obj, "members").len() > MAX_ARCHIVE_MEMBERS {
        let max_arc = as_int(obj, "max_archive_bytes", DEFAULT_MAX_ARCHIVE_BYTES as i64)
            .clamp(1, HARD_MAX_ARCHIVE_BYTES as i64) as usize;
        let in_sha = compute_pre_ir_sha(
            &artifact_sha256,
            target_abi_req,
            allow_pep803_abi3t,
            allow_borrowed_ref_apis,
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
        return finalize_ft_response(
            &artifact_sha256,
            &in_sha,
            &norm_req,
            0,
            0,
            "BLACK",
            "BLACK_DECOMPRESSION_BOMB",
            Vec::new(),
            w,
        );
    }

    let members = match parse_ir_members(obj) {
        Ok(m) => m,
        Err(e) => {
            let in_sha = compute_malformed_sha(&artifact_sha256);
            let mut w = BTreeMap::new();
            w.insert("decode_error".to_string(), JsonVal::Str(e));
            return finalize_ft_response(
                &artifact_sha256,
                &in_sha,
                &norm_req,
                0,
                0,
                "BLACK",
                "BLACK_MALFORMED_PAYLOAD_IR",
                Vec::new(),
                w,
            );
        }
    };

    prove_freethread_resolved(
        &artifact_sha256,
        target_abi_req,
        allow_pep803_abi3t,
        allow_borrowed_ref_apis,
        &conda_build,
        &conda_depends,
        &members,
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
    fn test_lock_across_import_direct_and_helper() {
        let bad_py = b"import threading\n_lock = threading.Lock()\ndef _load():\n    import json\n    return json\ndef run():\n    with _lock:\n        return _load()\n";
        let req = format!(
            r#"{{"cmd":"prove_freethread","target_abi":"cp314t","members":[{{"path":"lib/python3.14t/site-packages/pkg/a.py","kind":"file","data_hex":"{}"}}]}}"#,
            hex_encode(bad_py)
        );
        let res = handle_prove_freethread(&parse_obj(&req));
        let JsonVal::Obj(ref m) = res else { panic!("obj") };
        assert_eq!(as_str(m, "verdict"), "BLACK");
        assert_eq!(as_str(m, "reason_code"), "BLACK_LOCK_ACROSS_IMPORT_HAZARD");

        let ok_py = b"import threading\nimport json\n_lock = threading.Lock()\ndef run():\n    with _lock:\n        return json.dumps({})\n";
        let req_ok = format!(
            r#"{{"cmd":"prove_freethread","target_abi":"cp314t","members":[{{"path":"lib/python3.14t/site-packages/pkg/a.py","kind":"file","data_hex":"{}"}}]}}"#,
            hex_encode(ok_py)
        );
        let res_ok = handle_prove_freethread(&parse_obj(&req_ok));
        let JsonVal::Obj(ref mok) = res_ok else { panic!("obj") };
        assert_eq!(as_str(mok, "verdict"), "WHITE");
        assert_eq!(as_str(mok, "reason_code"), "WHITE_FREETHREAD_SAFE");
    }

    #[test]
    fn test_layout_and_abi3_checks() {
        let req_layout = r#"{"cmd":"prove_freethread","target_abi":"cp314t","members":[{"path":"lib/python3.14/site-packages/pkg/mod.py","kind":"file","data_hex":"783d31"}]}"#;
        let res = handle_prove_freethread(&parse_obj(req_layout));
        let JsonVal::Obj(ref m) = res else { panic!("obj") };
        assert_eq!(as_str(m, "reason_code"), "BLACK_FREETHREAD_LAYOUT_MISMATCH");

        let req_abi3 = r#"{"cmd":"prove_freethread","target_abi":"cp314t","members":[{"path":"lib/python3.14t/site-packages/pkg/ext.abi3.so","kind":"file","data_hex":""}]}"#;
        let res2 = handle_prove_freethread(&parse_obj(req_abi3));
        let JsonVal::Obj(ref m2) = res2 else { panic!("obj") };
        assert_eq!(as_str(m2, "reason_code"), "BLACK_FREETHREAD_ABI3_INCOMPATIBLE");
    }

    #[test]
    fn test_pyc_cache_files_ignored_for_extension_tag_check() {
        let req = r#"{"cmd":"prove_freethread","target_abi":"auto","conda_build":"py314h5748e39_1","conda_depends":["python >=3.14,<3.15.0a0","python_abi 3.14.* *_cp314t"],"members":[{"path":"lib/python3.14t/site-packages/numcore/__pycache__/__config__.cpython-314.pyc","kind":"file","data_hex":"cb0d0d0a"},{"path":"lib/python3.14t/site-packages/numcore/__init__.py","kind":"file","data_hex":"783d31"}]}"#;
        let res = handle_prove_freethread(&parse_obj(req));
        let JsonVal::Obj(ref m) = res else { panic!("obj") };
        assert_eq!(as_str(m, "verdict"), "WHITE");
        assert_eq!(as_str(m, "reason_code"), "WHITE_FREETHREAD_SAFE");
        assert_eq!(as_str(m, "target_abi"), "cp314t");
    }
}
