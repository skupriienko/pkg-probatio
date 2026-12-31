//! Hermetic package archive relocation, bounds-safe ELF/Mach-O/PE closure, and normal-form prover.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::Read;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Component, Path};

use crate::archive::{
    derive_conda_metadata, format_bomb_hint, load_archive_from_path, verify_conda_variant_witness,
    ArchiveLoadError, DEFAULT_SYS_ALLOWLIST, MAX_ARCHIVE_MEMBERS,
};
use crate::json::{as_arr, as_bool, as_int, as_str, as_str_vec, to_canonical_json, JsonVal};
use crate::sha256::{hex_decode, sha256_hex};

const DEFAULT_MAX_ARCHIVE_BYTES: usize = 536_870_912;
const DEFAULT_MAX_EXPANSION_RATIO: usize = 32;
const HARD_MAX_ARCHIVE_BYTES: usize = 1_073_741_824;
const RECEIPT_SCHEMA_VERSION: &str = "probatio-receipt/v2";

#[derive(Clone, Debug)]
pub(crate) struct ArchiveMember {
    pub path: String,
    pub kind: String,
    pub link_target: String,
    pub mode: i64,
    pub uid: i64,
    pub gid: i64,
    pub mtime: i64,
    pub data: Vec<u8>,
    pub extra_scan: Vec<u8>,
    pub declared_sha256: String,
    pub precomputed_data_sha256: Option<String>,
    pub digest_only: bool,
}

#[derive(Clone, Debug)]
pub(crate) struct RelocSlot {
    pub member: String,
    pub start: usize,
    pub length: usize,
}

#[derive(Clone, Debug)]
struct ParsedBinary {
    needed: Vec<String>,
    rpaths: Vec<String>,
    sonames: Vec<String>,
}

#[derive(Clone, Debug)]
struct ReceiptCtx {
    artifact_sha256: String,
    profile: String,
    input_sha256: String,
}

struct CompiledPrefixPattern {
    needle: Vec<u8>,
    prefix: String,
    encoding: &'static str,
    pyc_encoding: &'static str,
    shift: [usize; 256],
}

fn compile_prefix_patterns(prefixes: &[String]) -> Vec<CompiledPrefixPattern> {
    let mut out = Vec::new();
    for p in prefixes.iter().filter(|s| !s.is_empty()) {
        let fwd = p.replace('\\', "/");
        let bwd = p.replace('/', "\\");
        let specs: [(Vec<u8>, &'static str, &'static str); 4] = [
            (fwd.as_bytes().to_vec(), "utf-8", "pyc-utf-8"),
            (bwd.as_bytes().to_vec(), "utf-8", "pyc-utf-8"),
            (encode_utf16le(&fwd), "utf-16le", "pyc-utf-16le"),
            (encode_utf16le(&bwd), "utf-16le", "pyc-utf-16le"),
        ];
        for (needle, encoding, pyc_encoding) in specs {
            let nlen = needle.len();
            if nlen == 0 {
                continue;
            }
            if out
                .iter()
                .any(|existing: &CompiledPrefixPattern| {
                    existing.prefix == *p
                        && existing.encoding == encoding
                        && existing.needle == needle
                })
            {
                continue;
            }
            let mut shift = [nlen; 256];
            if nlen > 1 {
                for (i, &b) in needle[..nlen - 1].iter().enumerate() {
                    shift[b as usize] = nlen - 1 - i;
                }
            }
            out.push(CompiledPrefixPattern {
                needle,
                prefix: p.clone(),
                encoding,
                pyc_encoding,
                shift,
            });
        }
    }
    out
}

fn normalize_profile(raw: &str) -> String {
    if raw == "conda" {
        "conda".to_string()
    } else {
        "strict".to_string()
    }
}

fn has_drive_prefix(p: &str) -> bool {
    p.len() >= 2 && p.as_bytes()[1] == b':'
}

pub(crate) fn is_unsafe_member_path(path: &str) -> bool {
    if path.is_empty() || path.starts_with(['/', '\\']) || path.contains('\\') {
        return true;
    }
    has_drive_prefix(path) || path.split('/').any(|seg| seg == "..")
}

fn parent_depth(member_path: &str) -> i64 {
    member_path
        .rsplit_once('/')
        .map(|(dir, _)| dir.split('/').filter(|s| !s.is_empty() && *s != ".").count() as i64)
        .unwrap_or(0)
}

pub(crate) fn is_escaping_link(member_path: &str, target: &str) -> bool {
    if target.is_empty() || target.starts_with(['/', '\\']) || has_drive_prefix(target) {
        return true;
    }
    let mut depth = parent_depth(member_path);
    for seg in target.split('/') {
        if seg == ".." {
            depth -= 1;
            if depth < 0 {
                return true;
            }
        } else if !seg.is_empty() && seg != "." {
            depth += 1;
        }
    }
    false
}

fn encode_utf16le(s: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len() * 2);
    for unit in s.encode_utf16() {
        out.extend_from_slice(&unit.to_le_bytes());
    }
    out
}

#[inline]
fn in_member_slots(slots: &[(usize, usize)], pos: usize, pat_len: usize) -> bool {
    slots
        .iter()
        .any(|&(st, ln)| pos >= st && pos + pat_len <= st.saturating_add(ln))
}

fn find_compiled_outside_slots(
    haystack: &[u8],
    pat: &CompiledPrefixPattern,
    member_slots: &[(usize, usize)],
    enforce_slots: bool,
) -> Option<usize> {
    let needle = &pat.needle;
    let nlen = needle.len();
    if nlen == 0 || haystack.len() < nlen {
        return None;
    }
    let limit = haystack.len() - nlen;
    let check_slots = enforce_slots && !member_slots.is_empty();
    if nlen == 1 {
        let b0 = needle[0];
        for (pos, &b) in haystack.iter().enumerate() {
            if b == b0 && !(check_slots && in_member_slots(member_slots, pos, 1)) {
                return Some(pos);
            }
        }
        return None;
    }
    let last_idx = nlen - 1;
    let last_byte = needle[last_idx];
    let mut pos = 0usize;
    while pos <= limit {
        let tail = haystack[pos + last_idx];
        if tail == last_byte && &haystack[pos..pos + nlen] == needle.as_slice() {
            if !(check_slots && in_member_slots(member_slots, pos, nlen)) {
                return Some(pos);
            }
            pos += 1;
        } else {
            pos += pat.shift[tail as usize];
        }
    }
    None
}

fn scan_member_prefixes(
    m: &ArchiveMember,
    compiled: &[CompiledPrefixPattern],
    slot_map: &BTreeMap<&str, Vec<(usize, usize)>>,
) -> Option<(usize, String, String)> {
    if compiled.is_empty() || (m.data.is_empty() && m.extra_scan.is_empty()) {
        return None;
    }
    let empty_slots: &[(usize, usize)] = &[];
    let member_slots = slot_map.get(m.path.as_str()).map_or(empty_slots, Vec::as_slice);
    for pat in compiled {
        if let Some(off) = find_compiled_outside_slots(&m.data, pat, member_slots, true) {
            return Some((off, pat.prefix.clone(), pat.encoding.to_string()));
        }
        if let Some(off) = find_compiled_outside_slots(&m.extra_scan, pat, empty_slots, false) {
            return Some((off, pat.prefix.clone(), pat.pyc_encoding.to_string()));
        }
    }
    None
}

fn read_u16(buf: &[u8], off: usize, le: bool) -> Option<u16> {
    let s = buf.get(off..off + 2)?;
    let arr = [s[0], s[1]];
    Some(if le { u16::from_le_bytes(arr) } else { u16::from_be_bytes(arr) })
}

fn read_u32(buf: &[u8], off: usize, le: bool) -> Option<u32> {
    let s = buf.get(off..off + 4)?;
    let arr = [s[0], s[1], s[2], s[3]];
    Some(if le { u32::from_le_bytes(arr) } else { u32::from_be_bytes(arr) })
}

fn read_u64(buf: &[u8], off: usize, le: bool) -> Option<u64> {
    let s = buf.get(off..off + 8)?;
    let arr = [s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]];
    Some(if le { u64::from_le_bytes(arr) } else { u64::from_be_bytes(arr) })
}

fn read_cstr(buf: &[u8], off: usize) -> Option<String> {
    let tail = buf.get(off..)?;
    let end = tail.iter().position(|&b| b == 0).unwrap_or(tail.len());
    std::str::from_utf8(&tail[..end]).ok().map(String::from)
}

fn is_pe_ext(lower: &str) -> bool {
    [".exe", ".dll", ".pyd", ".sys"].iter().any(|e| lower.ends_with(e))
}

fn is_non_text_byte(b: u8) -> bool {
    b == 0 || (b < 0x20 && !matches!(b, b'\t' | b'\n' | b'\r')) || b > 0x7E
}

fn is_pe_candidate(path: &str, data: &[u8]) -> bool {
    if data.get(0..2) != Some(b"MZ") {
        return false;
    }
    if is_pe_ext(&path.to_ascii_lowercase()) {
        return true;
    }
    data[..data.len().min(64)].iter().copied().any(is_non_text_byte)
}

fn has_upx_signature(data: &[u8]) -> bool {
    if data.len() < 4 {
        return false;
    }
    let limit = data.len() - 4;
    let mut i = 0usize;
    while i <= limit {
        let last = data[i + 3];
        if last == b'!' && data[i] == b'U' && data[i + 1] == b'P' && data[i + 2] == b'X' {
            return true;
        }
        i += match last {
            b'X' => 1,
            b'P' => 2,
            b'U' => 3,
            _ => 4,
        };
    }
    false
}

fn read_elf_layout(data: &[u8], is64: bool, le: bool) -> Option<(usize, usize, usize)> {
    if is64 {
        if data.len() < 64 {
            return None;
        }
        Some((
            read_u64(data, 32, le)? as usize,
            read_u16(data, 54, le)? as usize,
            read_u16(data, 56, le)? as usize,
        ))
    } else {
        Some((
            read_u32(data, 28, le)? as usize,
            read_u16(data, 42, le)? as usize,
            read_u16(data, 44, le)? as usize,
        ))
    }
}

fn parse_elf(data: &[u8]) -> Result<ParsedBinary, &'static str> {
    if data.len() < 52 {
        return Err("truncated ELF header");
    }
    let class = data[4];
    let endian = data[5];
    if !matches!(class, 1 | 2) || !matches!(endian, 1 | 2) {
        return Err("invalid ELF class or endian");
    }
    let is64 = class == 2;
    let le = endian == 1;
    let (phoff, phentsize, phnum) =
        read_elf_layout(data, is64, le).ok_or("truncated ELF layout")?;
    parse_elf_phdrs(data, is64, le, phoff, phentsize, phnum)
}

fn read_one_phdr(data: &[u8], base: usize, is64: bool, le: bool) -> Option<(u32, u64, u64, u64)> {
    let p_type = read_u32(data, base, le)?;
    if is64 {
        Some((
            p_type,
            read_u64(data, base + 8, le)?,
            read_u64(data, base + 16, le)?,
            read_u64(data, base + 32, le)?,
        ))
    } else {
        Some((
            p_type,
            read_u32(data, base + 4, le)? as u64,
            read_u32(data, base + 8, le)? as u64,
            read_u32(data, base + 16, le)? as u64,
        ))
    }
}

fn check_phdr_table_bounds(
    data_len: usize,
    is64: bool,
    phoff: usize,
    phentsize: usize,
    phnum: usize,
) -> Result<(), &'static str> {
    let min_ent = if is64 { 56 } else { 32 };
    let end_tbl = phnum.saturating_mul(phentsize).saturating_add(phoff);
    if (phnum > 0 && phentsize < min_ent) || end_tbl > data_len {
        return Err("ELF phdr table out of bounds");
    }
    Ok(())
}

fn parse_elf_phdrs(
    data: &[u8],
    is64: bool,
    le: bool,
    phoff: usize,
    phentsize: usize,
    phnum: usize,
) -> Result<ParsedBinary, &'static str> {
    check_phdr_table_bounds(data.len(), is64, phoff, phentsize, phnum)?;
    let mut loads: Vec<(u64, u64, u64)> = Vec::new();
    let mut dyn_range: Option<(usize, usize)> = None;
    for i in 0..phnum {
        let (pt, poff, pv, pfsz) =
            read_one_phdr(data, phoff + i * phentsize, is64, le).ok_or("ELF phdr read")?;
        let seg_end = (poff as usize).saturating_add(pfsz as usize);
        if seg_end > data.len() {
            return Err("ELF segment out of bounds");
        }
        if pt == 1 {
            loads.push((pv, poff, pfsz));
        } else if pt == 2 {
            dyn_range = Some((poff as usize, seg_end));
        }
    }
    match dyn_range {
        Some((ds, de)) => extract_elf_dynamic(data, is64, le, &loads, &data[ds..de]),
        None => Ok(ParsedBinary {
            needed: Vec::new(),
            rpaths: Vec::new(),
            sonames: Vec::new(),
        }),
    }
}

fn read_dyn_pair(dyn_slice: &[u8], pos: usize, is64: bool, le: bool) -> (u64, u64) {
    if is64 {
        (
            read_u64(dyn_slice, pos, le).unwrap_or(0),
            read_u64(dyn_slice, pos + 8, le).unwrap_or(0),
        )
    } else {
        (
            read_u32(dyn_slice, pos, le).unwrap_or(0) as u64,
            read_u32(dyn_slice, pos + 4, le).unwrap_or(0) as u64,
        )
    }
}

struct DynTags {
    needed_offs: Vec<u64>,
    rpath_offs: Vec<u64>,
    soname_offs: Vec<u64>,
    strtab_vaddr: Option<u64>,
    strsz: usize,
}

fn scan_dyn_tags(dyn_slice: &[u8], is64: bool, le: bool) -> DynTags {
    let step = if is64 { 16 } else { 8 };
    let mut needed_offs = Vec::new();
    let mut rpath_offs = Vec::new();
    let mut soname_offs = Vec::new();
    let mut strtab_vaddr = None;
    let mut strsz = 0usize;
    let mut pos = 0;
    while pos + step <= dyn_slice.len() {
        let (tag, val) = read_dyn_pair(dyn_slice, pos, is64, le);
        match tag {
            0 => break,
            1 => needed_offs.push(val),
            14 => soname_offs.push(val),
            15 | 29 => rpath_offs.push(val),
            5 => strtab_vaddr = Some(val),
            10 => strsz = val as usize,
            _ => {}
        }
        pos += step;
    }
    DynTags {
        needed_offs,
        rpath_offs,
        soname_offs,
        strtab_vaddr,
        strsz,
    }
}

fn extract_elf_dynamic(
    data: &[u8],
    is64: bool,
    le: bool,
    loads: &[(u64, u64, u64)],
    dyn_slice: &[u8],
) -> Result<ParsedBinary, &'static str> {
    let tags = scan_dyn_tags(dyn_slice, is64, le);
    let Some(svaddr) = tags.strtab_vaddr else {
        return Ok(ParsedBinary {
            needed: Vec::new(),
            rpaths: Vec::new(),
            sonames: Vec::new(),
        });
    };
    let str_off = map_vaddr(svaddr, loads).unwrap_or(svaddr as usize);
    let strtab = data
        .get(str_off..str_off.saturating_add(tags.strsz))
        .ok_or("ELF strtab out of bounds")?;
    let needed = tags
        .needed_offs
        .into_iter()
        .filter_map(|o| read_cstr(strtab, o as usize))
        .filter(|s| !s.is_empty())
        .collect();
    let sonames = tags
        .soname_offs
        .into_iter()
        .filter_map(|o| read_cstr(strtab, o as usize))
        .filter(|s| !s.is_empty())
        .collect();
    let rpaths = tags
        .rpath_offs
        .into_iter()
        .filter_map(|o| read_cstr(strtab, o as usize))
        .flat_map(|s| s.split(':').map(String::from).collect::<Vec<_>>())
        .filter(|s| !s.is_empty())
        .collect();
    Ok(ParsedBinary { needed, rpaths, sonames })
}

fn map_vaddr(vaddr: u64, loads: &[(u64, u64, u64)]) -> Option<usize> {
    for &(lv, loff, lsz) in loads {
        if vaddr >= lv && vaddr < lv.saturating_add(lsz) {
            return Some((loff + (vaddr - lv)) as usize);
        }
    }
    None
}

fn macho_layout(magic: u32) -> Option<(usize, bool)> {
    match magic {
        0xFEEDFACE => Some((28, false)),
        0xCEFAEDFE => Some((28, true)),
        0xFEEDFACF => Some((32, false)),
        0xCFFAEDFE => Some((32, true)),
        _ => None,
    }
}

fn parse_macho_cmd(
    cmd_slice: &[u8],
    cmd: u32,
    le: bool,
    out: &mut ParsedBinary,
) -> Result<(), &'static str> {
    if matches!(cmd, 0x0C | 0x80000018 | 0x8000001F) {
        let str_off = read_u32(cmd_slice, 8, le).ok_or("dylib str_off")? as usize;
        let raw = read_cstr(cmd_slice, str_off).ok_or("dylib name out of bounds")?;
        let base = raw.rsplit('/').next().unwrap_or(&raw);
        if !base.is_empty() {
            out.needed.push(base.to_string());
        }
    } else if cmd == 0x0D {
        let str_off = read_u32(cmd_slice, 8, le).ok_or("dylib id str_off")? as usize;
        let raw = read_cstr(cmd_slice, str_off).ok_or("dylib id out of bounds")?;
        let base = raw.rsplit('/').next().unwrap_or(&raw);
        if !base.is_empty() {
            out.sonames.push(base.to_string());
        }
    } else if cmd == 0x8000001C {
        let str_off = read_u32(cmd_slice, 8, le).ok_or("rpath str_off")? as usize;
        let raw = read_cstr(cmd_slice, str_off).ok_or("rpath out of bounds")?;
        if !raw.is_empty() {
            out.rpaths.push(raw);
        }
    }
    Ok(())
}

fn read_macho_bounds(data: &[u8]) -> Result<(usize, bool, usize, usize), &'static str> {
    let magic = read_u32(data, 0, false).ok_or("truncated Mach-O magic")?;
    let (hdr_sz, le) = macho_layout(magic).ok_or("unknown Mach-O magic")?;
    let ncmds = read_u32(data, 16, le).ok_or("truncated Mach-O header")? as usize;
    let sizeofcmds = read_u32(data, 20, le).ok_or("truncated Mach-O header")? as usize;
    let cmds_end = hdr_sz.saturating_add(sizeofcmds);
    if data.len() < hdr_sz || cmds_end > data.len() {
        return Err("Mach-O load commands out of bounds");
    }
    Ok((hdr_sz, le, ncmds, cmds_end))
}

fn parse_macho(data: &[u8]) -> Result<ParsedBinary, &'static str> {
    let (mut pos, le, ncmds, cmds_end) = read_macho_bounds(data)?;
    let mut out = ParsedBinary {
        needed: Vec::new(),
        rpaths: Vec::new(),
        sonames: Vec::new(),
    };
    for _ in 0..ncmds {
        let cmd = read_u32(data, pos, le).ok_or("truncated Mach-O load command")?;
        let cmdsize = read_u32(data, pos + 4, le).ok_or("truncated Mach-O cmdsize")? as usize;
        if cmdsize < 8 || pos.saturating_add(cmdsize) > cmds_end {
            return Err("invalid Mach-O cmdsize");
        }
        parse_macho_cmd(&data[pos..pos + cmdsize], cmd, le, &mut out)?;
        pos += cmdsize;
    }
    Ok(out)
}

fn parse_pe(data: &[u8]) -> Result<ParsedBinary, &'static str> {
    let pe_off = read_u32(data, 0x3C, true).ok_or("truncated DOS header")? as usize;
    if data.len() < 64 || data.get(pe_off..pe_off + 4) != Some(b"PE\0\0") {
        return Err("missing PE signature");
    }
    let coff_off = pe_off + 4;
    let num_sec = read_u16(data, coff_off + 2, true).ok_or("truncated COFF header")? as usize;
    let opt_sz = read_u16(data, coff_off + 16, true).ok_or("truncated COFF header")? as usize;
    let opt_off = coff_off + 20;
    let sec_off = opt_off.saturating_add(opt_sz);
    if opt_sz < 2 || sec_off.saturating_add(num_sec.saturating_mul(40)) > data.len() {
        return Err("PE optional/section headers out of bounds");
    }
    parse_pe_imports(data, opt_off, opt_sz, sec_off, num_sec)
}

fn read_pe_sections(
    data: &[u8],
    sec_off: usize,
    num_sections: usize,
) -> Result<Vec<(u32, u32, u32)>, &'static str> {
    let mut sections = Vec::with_capacity(num_sections);
    for i in 0..num_sections {
        let b = sec_off + i * 40;
        let vsz = read_u32(data, b + 8, true).unwrap_or(0);
        let vaddr = read_u32(data, b + 12, true).unwrap_or(0);
        let rsz = read_u32(data, b + 16, true).unwrap_or(0);
        let roff = read_u32(data, b + 20, true).unwrap_or(0);
        if (roff as usize).saturating_add(rsz as usize) > data.len() {
            return Err("PE section raw data out of bounds");
        }
        sections.push((vaddr, vsz.max(rsz), roff));
    }
    Ok(sections)
}

fn scan_pe_import_table(
    data: &[u8],
    mut pos: usize,
    sections: &[(u32, u32, u32)],
) -> Result<Vec<String>, &'static str> {
    let mut needed = Vec::new();
    while pos + 20 <= data.len() {
        let name_rva = read_u32(data, pos + 12, true).unwrap_or(0);
        let ft = read_u32(data, pos + 16, true).unwrap_or(0);
        if name_rva == 0 && ft == 0 {
            break;
        }
        let name_off = map_pe_rva(name_rva, sections).ok_or("PE DLL name RVA unmapped")?;
        let dll = read_cstr(data, name_off).ok_or("PE DLL name invalid")?;
        if !dll.is_empty() {
            needed.push(dll);
        }
        pos += 20;
    }
    Ok(needed)
}

fn parse_pe_imports(
    data: &[u8],
    opt_off: usize,
    opt_size: usize,
    sec_off: usize,
    num_sections: usize,
) -> Result<ParsedBinary, &'static str> {
    let dd_off = match read_u16(data, opt_off, true) {
        Some(0x10B) => opt_off + 96,
        Some(0x20B) => opt_off + 112,
        _ => return Err("unknown PE optional magic"),
    };
    let sections = read_pe_sections(data, sec_off, num_sections)?;
    if dd_off + 16 > opt_off + opt_size {
        return Ok(ParsedBinary {
            needed: Vec::new(),
            rpaths: Vec::new(),
            sonames: Vec::new(),
        });
    }
    let imp_rva = read_u32(data, dd_off + 8, true).unwrap_or(0);
    let imp_sz = read_u32(data, dd_off + 12, true).unwrap_or(0);
    if imp_rva == 0 || imp_sz == 0 {
        return Ok(ParsedBinary {
            needed: Vec::new(),
            rpaths: Vec::new(),
            sonames: Vec::new(),
        });
    }
    let pos = map_pe_rva(imp_rva, &sections).ok_or("PE import RVA unmapped")?;
    let needed = scan_pe_import_table(data, pos, &sections)?;
    Ok(ParsedBinary {
        needed,
        rpaths: Vec::new(),
        sonames: Vec::new(),
    })
}

fn map_pe_rva(rva: u32, sections: &[(u32, u32, u32)]) -> Option<usize> {
    for &(va, sz, roff) in sections {
        if rva >= va && rva < va.saturating_add(sz) {
            return Some((roff + (rva - va)) as usize);
        }
    }
    None
}

fn check_not_upx(data: &[u8]) -> Result<(), &'static str> {
    if has_upx_signature(data) {
        Err("UPX_PACKED")
    } else {
        Ok(())
    }
}

fn inspect_binary_member(m: &ArchiveMember) -> Result<Option<ParsedBinary>, &'static str> {
    if m.digest_only || m.kind != "file" || m.data.is_empty() {
        return Ok(None);
    }
    if m.data.starts_with(b"\x7fELF") {
        check_not_upx(&m.data)?;
        return parse_elf(&m.data).map(Some).map_err(|_| "malformed_elf_header");
    }
    let magic = read_u32(&m.data, 0, false).unwrap_or(0);
    if macho_layout(magic).is_some() {
        check_not_upx(&m.data)?;
        return parse_macho(&m.data).map(Some).map_err(|_| "malformed_macho_header");
    }
    if is_pe_candidate(&m.path, &m.data) {
        check_not_upx(&m.data)?;
        return parse_pe(&m.data).map(Some).map_err(|_| "malformed_pe_header");
    }
    Ok(None)
}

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
    let end = off.checked_add(len).ok_or_else(|| "arena offset overflow".to_string())?;
    let slice = buf
        .get(off..end)
        .ok_or_else(|| "arena slice out of bounds".to_string())?;
    Ok(slice.to_vec())
}

fn decode_chunks(
    chunks: &[JsonVal],
    arena: Option<&[u8]>,
    max_bytes: usize,
) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    for item in chunks {
        let part = match item {
            JsonVal::Str(hex) => hex_decode(hex).map_err(|_| "invalid hex".to_string())?,
            JsonVal::Obj(cobj) => {
                if cobj.contains_key("len") || cobj.contains_key("off") {
                    slice_arena(arena, as_int(cobj, "off", 0), as_int(cobj, "len", 0))?
                } else {
                    hex_decode(as_str(cobj, "data_hex")).map_err(|_| "invalid hex".to_string())?
                }
            }
            _ => return Err("invalid chunk entry".to_string()),
        };
        if out.len().saturating_add(part.len()) > max_bytes {
            return Err("chunk exceeds max_archive_bytes".to_string());
        }
        out.extend_from_slice(&part);
    }
    Ok(out)
}

fn resolve_member_data(
    m: &BTreeMap<String, JsonVal>,
    arena: Option<&[u8]>,
    max_arena_bytes: usize,
) -> Result<(Vec<u8>, Option<String>, bool), String> {
    if m.contains_key("data_len") {
        let data = slice_arena(arena, as_int(m, "data_off", 0), as_int(m, "data_len", 0))?;
        return Ok((data, None, false));
    }
    if let Some(JsonVal::Arr(chunks)) = m.get("chunks") {
        let data = decode_chunks(chunks, arena, max_arena_bytes)?;
        return Ok((data, None, false));
    }
    if m.contains_key("data_hex") {
        let data = hex_decode(as_str(m, "data_hex")).map_err(|_| "invalid hex".to_string())?;
        return Ok((data, None, false));
    }
    let pre = as_str(m, "data_sha256");
    if !pre.is_empty() {
        if !is_valid_sha256_hex(pre) {
            return Err("invalid data_sha256".to_string());
        }
        return Ok((Vec::new(), Some(pre.to_ascii_lowercase()), true));
    }
    Ok((Vec::new(), None, false))
}

fn resolve_member_extra(
    m: &BTreeMap<String, JsonVal>,
    arena: Option<&[u8]>,
) -> Result<Vec<u8>, String> {
    if m.contains_key("extra_len") {
        return slice_arena(arena, as_int(m, "extra_off", 0), as_int(m, "extra_len", 0));
    }
    hex_decode(as_str(m, "extra_scan_hex")).map_err(|_| "invalid hex".to_string())
}

fn parse_members(obj: &BTreeMap<String, JsonVal>) -> Result<Vec<ArchiveMember>, String> {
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
    if raw_members.len() > MAX_ARCHIVE_MEMBERS {
        return Err("member count exceeds MAX_ARCHIVE_MEMBERS".to_string());
    }
    let mut out = Vec::new();
    for item in raw_members {
        if let JsonVal::Obj(m) = item {
            let (data, pre_sha, digest_only) = resolve_member_data(m, arena_ref, max_arena_bytes)?;
            let extra_scan = resolve_member_extra(m, arena_ref)?;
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

fn parse_slots(obj: &BTreeMap<String, JsonVal>) -> Vec<RelocSlot> {
    let mut out = Vec::new();
    for item in as_arr(obj, "relocation_slots") {
        if let JsonVal::Obj(m) = item {
            out.push(RelocSlot {
                member: as_str(m, "member").to_string(),
                start: as_int(m, "start", 0).max(0) as usize,
                length: as_int(m, "length", 0).max(0) as usize,
            });
        }
    }
    out
}

fn str_vec_to_json(items: &[String]) -> JsonVal {
    JsonVal::Arr(items.iter().cloned().map(JsonVal::Str).collect())
}

fn compute_malformed_input_sha256(artifact_sha256: &str, profile: &str, sde: i64) -> String {
    let mut m = BTreeMap::new();
    m.insert("artifact_sha256".to_string(), JsonVal::Str(artifact_sha256.to_string()));
    m.insert("cmd".to_string(), JsonVal::Str("prove_payload".to_string()));
    m.insert("error".to_string(), JsonVal::Str("malformed_ir".to_string()));
    m.insert("profile".to_string(), JsonVal::Str(profile.to_string()));
    m.insert("source_date_epoch".to_string(), JsonVal::Int(sde));
    sha256_hex(to_canonical_json(&JsonVal::Obj(m)).as_bytes())
}

fn compute_pre_ir_input_sha256(artifact_sha256: &str, profile: &str, sde: i64) -> String {
    let mut m = BTreeMap::new();
    m.insert("artifact_sha256".to_string(), JsonVal::Str(artifact_sha256.to_string()));
    m.insert("cmd".to_string(), JsonVal::Str("prove_payload".to_string()));
    m.insert("profile".to_string(), JsonVal::Str(profile.to_string()));
    m.insert("source_date_epoch".to_string(), JsonVal::Int(sde));
    sha256_hex(to_canonical_json(&JsonVal::Obj(m)).as_bytes())
}

#[allow(clippy::too_many_arguments)]
fn compute_input_sha256(
    artifact_sha256: &str,
    profile: &str,
    sde: i64,
    prefixes: &[String],
    slots: &[RelocSlot],
    declared_run_exports: &[String],
    sys_allowlist: &[String],
    provided_libs: &[String],
    members: &[ArchiveMember],
    member_data_shas: &[String],
) -> String {
    let mut mem_arr = Vec::with_capacity(members.len());
    for (m, dsha) in members.iter().zip(member_data_shas.iter()) {
        let mut mo = BTreeMap::new();
        mo.insert("data_sha256".to_string(), JsonVal::Str(dsha.clone()));
        mo.insert("declared_sha256".to_string(), JsonVal::Str(m.declared_sha256.clone()));
        mo.insert("extra_scan_sha256".to_string(), JsonVal::Str(sha256_hex(&m.extra_scan)));
        mo.insert("gid".to_string(), JsonVal::Int(m.gid));
        mo.insert("kind".to_string(), JsonVal::Str(m.kind.clone()));
        mo.insert("link_target".to_string(), JsonVal::Str(m.link_target.clone()));
        mo.insert("mode".to_string(), JsonVal::Int(m.mode & 0o7777));
        mo.insert("mtime".to_string(), JsonVal::Int(m.mtime));
        mo.insert("path".to_string(), JsonVal::Str(m.path.clone()));
        mo.insert("uid".to_string(), JsonVal::Int(m.uid));
        mem_arr.push(JsonVal::Obj(mo));
    }
    let slot_arr: Vec<JsonVal> = slots
        .iter()
        .map(|sl| {
            let mut so = BTreeMap::new();
            so.insert("length".to_string(), JsonVal::Int(sl.length as i64));
            so.insert("member".to_string(), JsonVal::Str(sl.member.clone()));
            so.insert("start".to_string(), JsonVal::Int(sl.start as i64));
            JsonVal::Obj(so)
        })
        .collect();
    let mut root = BTreeMap::new();
    root.insert("artifact_sha256".to_string(), JsonVal::Str(artifact_sha256.to_string()));
    root.insert("cmd".to_string(), JsonVal::Str("prove_payload".to_string()));
    root.insert("declared_run_exports".to_string(), str_vec_to_json(declared_run_exports));
    root.insert("forbidden_prefixes".to_string(), str_vec_to_json(prefixes));
    root.insert("members".to_string(), JsonVal::Arr(mem_arr));
    root.insert("profile".to_string(), JsonVal::Str(profile.to_string()));
    root.insert("provided_libs".to_string(), str_vec_to_json(provided_libs));
    root.insert("relocation_slots".to_string(), JsonVal::Arr(slot_arr));
    root.insert("source_date_epoch".to_string(), JsonVal::Int(sde));
    root.insert("sys_allowlist".to_string(), str_vec_to_json(sys_allowlist));
    sha256_hex(to_canonical_json(&JsonVal::Obj(root)).as_bytes())
}

fn finalize_payload_response(
    ctx: &ReceiptCtx,
    verdict: &str,
    reason_code: &str,
    normal_form_sha256: &str,
    witness: BTreeMap<String, JsonVal>,
) -> JsonVal {
    let mut out = BTreeMap::new();
    out.insert("artifact_sha256".to_string(), JsonVal::Str(ctx.artifact_sha256.clone()));
    out.insert("input_sha256".to_string(), JsonVal::Str(ctx.input_sha256.clone()));
    out.insert(
        "normal_form_sha256".to_string(),
        JsonVal::Str(normal_form_sha256.to_string()),
    );
    out.insert("ok".to_string(), JsonVal::Bool(true));
    out.insert("profile".to_string(), JsonVal::Str(ctx.profile.clone()));
    out.insert("reason_code".to_string(), JsonVal::Str(reason_code.to_string()));
    out.insert(
        "schema_version".to_string(),
        JsonVal::Str(RECEIPT_SCHEMA_VERSION.to_string()),
    );
    out.insert("verdict".to_string(), JsonVal::Str(verdict.to_string()));
    out.insert("witness".to_string(), JsonVal::Obj(witness));
    let canonical = to_canonical_json(&JsonVal::Obj(out.clone()));
    let receipt = sha256_hex(canonical.as_bytes());
    out.insert("receipt_sha256".to_string(), JsonVal::Str(receipt));
    JsonVal::Obj(out)
}

#[allow(clippy::too_many_arguments)]
fn prove_resolved_members(
    artifact_sha256: String,
    profile: String,
    sde: i64,
    members: &[ArchiveMember],
    prefixes: &[String],
    slots: &[RelocSlot],
    declared_run_exports: &[String],
    sys_allowlist: &[String],
    provided_libs: &[String],
) -> JsonVal {
    let member_data_shas: Vec<String> = members
        .iter()
        .map(|m| {
            m.precomputed_data_sha256
                .clone()
                .unwrap_or_else(|| sha256_hex(&m.data))
        })
        .collect();

    let input_sha256 = compute_input_sha256(
        &artifact_sha256,
        &profile,
        sde,
        prefixes,
        slots,
        declared_run_exports,
        sys_allowlist,
        provided_libs,
        members,
        &member_data_shas,
    );
    let ctx = ReceiptCtx {
        artifact_sha256,
        profile,
        input_sha256,
    };

    let mut allowed_libs: BTreeSet<String> = BTreeSet::new();
    for list in [declared_run_exports, sys_allowlist, provided_libs] {
        for item in list {
            allowed_libs.insert(item.to_ascii_lowercase());
        }
    }
    for m in members {
        if is_unsafe_member_path(&m.path) {
            continue;
        }
        let is_link = m.kind == "symlink" || m.kind == "hardlink";
        if m.kind == "file" || (is_link && !is_escaping_link(&m.path, &m.link_target)) {
            let base = m.path.rsplit('/').next().unwrap_or(&m.path);
            if !base.is_empty() {
                allowed_libs.insert(base.to_ascii_lowercase());
            }
        }
    }

    // Pre-pass: harvest ELF DT_SONAME and Mach-O LC_ID_DYLIB from valid members.
    let mut parsed_bins: Vec<Result<Option<ParsedBinary>, &'static str>> =
        Vec::with_capacity(members.len());
    for m in members {
        let inspected = inspect_binary_member(m);
        if !is_unsafe_member_path(&m.path) {
            if let Ok(Some(ref bin)) = inspected {
                for sn in &bin.sonames {
                    let base = sn.rsplit(['/', '\\']).next().unwrap_or(sn);
                    if !base.is_empty() {
                        allowed_libs.insert(base.to_ascii_lowercase());
                    }
                }
            }
        }
        parsed_bins.push(inspected);
    }

    let compiled_patterns = compile_prefix_patterns(prefixes);
    let mut slot_map: BTreeMap<&str, Vec<(usize, usize)>> = BTreeMap::new();
    for sl in slots {
        slot_map
            .entry(sl.member.as_str())
            .or_default()
            .push((sl.start, sl.length));
    }

    audit_members(
        &ctx,
        members,
        &member_data_shas,
        &parsed_bins,
        prefixes,
        &compiled_patterns,
        &slot_map,
        &allowed_libs,
        sde,
    )
}

fn handle_direct_archive_path(obj: &BTreeMap<String, JsonVal>, archive_path: &str) -> JsonVal {
    let raw_profile = as_str(obj, "profile");
    let req_profile = if raw_profile.is_empty() { "auto" } else { raw_profile };
    let fallback_profile = normalize_profile(req_profile);
    let sde = as_int(obj, "source_date_epoch", -1);
    let max_archive_bytes = as_int(obj, "max_archive_bytes", DEFAULT_MAX_ARCHIVE_BYTES as i64)
        .clamp(1, HARD_MAX_ARCHIVE_BYTES as i64) as usize;
    let max_expansion_ratio =
        as_int(obj, "max_expansion_ratio", DEFAULT_MAX_EXPANSION_RATIO as i64).max(1) as usize;
    let auto_conda = as_bool(obj, "auto_conda_metadata", true);
    let verify_variant = as_bool(obj, "verify_variant", false);

    let mut loaded = match load_archive_from_path(archive_path, max_archive_bytes, max_expansion_ratio)
    {
        Ok(b) => b,
        Err(ArchiveLoadError::UnsupportedCompression) => {
            let mut m = BTreeMap::new();
            m.insert("ok".to_string(), JsonVal::Bool(false));
            m.insert(
                "error".to_string(),
                JsonVal::Str("UNSUPPORTED_ARCHIVE_COMPRESSION".to_string()),
            );
            return JsonVal::Obj(m);
        }
        Err(ArchiveLoadError::Bomb {
            detail,
            artifact_sha256,
        }) => {
            let ctx = ReceiptCtx {
                input_sha256: compute_pre_ir_input_sha256(&artifact_sha256, &fallback_profile, sde),
                artifact_sha256,
                profile: fallback_profile,
            };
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
            return finalize_payload_response(&ctx, "BLACK", "BLACK_DECOMPRESSION_BOMB", "", w);
        }
        Err(ArchiveLoadError::Escape {
            member,
            link_target,
            artifact_sha256,
        }) => {
            let esc_prof = if req_profile == "auto" {
                "conda".to_string()
            } else {
                fallback_profile
            };
            let ctx = ReceiptCtx {
                input_sha256: compute_pre_ir_input_sha256(&artifact_sha256, &esc_prof, sde),
                artifact_sha256,
                profile: esc_prof,
            };
            let mut w = BTreeMap::new();
            w.insert("member".to_string(), JsonVal::Str(member));
            w.insert("link_target".to_string(), JsonVal::Str(link_target));
            return finalize_payload_response(
                &ctx,
                "BLACK",
                "BLACK_ARCHIVE_LINK_OR_PATH_ESCAPE",
                "",
                w,
            );
        }
        Err(ArchiveLoadError::Malformed {
            detail,
            artifact_sha256,
        }) => {
            let ctx = ReceiptCtx {
                input_sha256: compute_pre_ir_input_sha256(&artifact_sha256, &fallback_profile, sde),
                artifact_sha256,
                profile: fallback_profile,
            };
            let mut w = BTreeMap::new();
            w.insert("detail".to_string(), JsonVal::Str(detail));
            return finalize_payload_response(&ctx, "BLACK", "BLACK_MALFORMED_ARCHIVE", "", w);
        }
    };

    let effective_profile = if req_profile == "auto" {
        if loaded.is_conda {
            "conda".to_string()
        } else {
            "strict".to_string()
        }
    } else {
        normalize_profile(req_profile)
    };

    let prefixes = as_str_vec(obj, "forbidden_prefixes");
    let raw_slots = parse_slots(obj);
    let raw_exports = as_str_vec(obj, "declared_run_exports");
    let provided_libs = as_str_vec(obj, "provided_libs");
    let caller_sys: Option<Vec<String>> = if obj.contains_key("sys_allowlist") {
        Some(as_str_vec(obj, "sys_allowlist"))
    } else {
        None
    };

    let (slots, declared_run_exports, sys_allowlist) = if loaded.is_conda && auto_conda {
        derive_conda_metadata(&mut loaded, &raw_slots, &raw_exports, caller_sys.as_deref())
    } else {
        let allow = caller_sys.unwrap_or_else(|| {
            DEFAULT_SYS_ALLOWLIST
                .iter()
                .map(|s| (*s).to_string())
                .collect()
        });
        (raw_slots, raw_exports, allow)
    };

    if verify_variant && (loaded.is_conda || effective_profile == "conda") {
        let has_escape = loaded.members.iter().any(is_bad_path_or_link);
        if !has_escape {
            if let Some(vw) = verify_conda_variant_witness(&loaded.conda_meta, &loaded.members) {
                let member_shas: Vec<String> =
                    loaded.members.iter().map(|m| sha256_hex(&m.data)).collect();
                let inp_sha = compute_input_sha256(
                    &loaded.artifact_sha256,
                    &effective_profile,
                    sde,
                    &prefixes,
                    &slots,
                    &declared_run_exports,
                    &sys_allowlist,
                    &provided_libs,
                    &loaded.members,
                    &member_shas,
                );
                let ctx = ReceiptCtx {
                    artifact_sha256: loaded.artifact_sha256,
                    profile: effective_profile,
                    input_sha256: inp_sha,
                };
                return finalize_payload_response(
                    &ctx,
                    "BLACK",
                    "BLACK_CONDA_VARIANT_LAYOUT_MISMATCH",
                    "",
                    vw,
                );
            }
        }
    }

    prove_resolved_members(
        loaded.artifact_sha256,
        effective_profile,
        sde,
        &loaded.members,
        &prefixes,
        &slots,
        &declared_run_exports,
        &sys_allowlist,
        &provided_libs,
    )
}

pub fn handle_prove_payload(obj: &BTreeMap<String, JsonVal>) -> JsonVal {
    let archive_path = as_str(obj, "archive_path");
    if !archive_path.is_empty() && !obj.contains_key("members") {
        return handle_direct_archive_path(obj, archive_path);
    }

    let artifact_sha256 = as_str(obj, "artifact_sha256").to_string();
    let profile = normalize_profile(as_str(obj, "profile"));
    let sde = as_int(obj, "source_date_epoch", -1);

    let members = match parse_members(obj) {
        Ok(m) => m,
        Err(e) => {
            let ctx = ReceiptCtx {
                input_sha256: compute_malformed_input_sha256(&artifact_sha256, &profile, sde),
                artifact_sha256,
                profile,
            };
            let mut w = BTreeMap::new();
            w.insert("decode_error".to_string(), JsonVal::Str(e));
            return finalize_payload_response(&ctx, "BLACK", "BLACK_MALFORMED_PAYLOAD_IR", "", w);
        }
    };
    let prefixes = as_str_vec(obj, "forbidden_prefixes");
    let slots = parse_slots(obj);
    let declared_run_exports = as_str_vec(obj, "declared_run_exports");
    let sys_allowlist = as_str_vec(obj, "sys_allowlist");
    let provided_libs = as_str_vec(obj, "provided_libs");

    prove_resolved_members(
        artifact_sha256,
        profile,
        sde,
        &members,
        &prefixes,
        &slots,
        &declared_run_exports,
        &sys_allowlist,
        &provided_libs,
    )
}

fn is_bad_path_or_link(m: &ArchiveMember) -> bool {
    let is_link = m.kind == "symlink" || m.kind == "hardlink";
    is_unsafe_member_path(&m.path) || (is_link && is_escaping_link(&m.path, &m.link_target))
}

#[allow(clippy::too_many_arguments)]
fn audit_members(
    ctx: &ReceiptCtx,
    members: &[ArchiveMember],
    member_data_shas: &[String],
    parsed_bins: &[Result<Option<ParsedBinary>, &'static str>],
    prefixes: &[String],
    compiled_patterns: &[CompiledPrefixPattern],
    slot_map: &BTreeMap<&str, Vec<(usize, usize)>>,
    allowed_libs: &BTreeSet<String>,
    sde: i64,
) -> JsonVal {
    for (idx, m) in members.iter().enumerate() {
        if is_bad_path_or_link(m) {
            let mut w = BTreeMap::new();
            w.insert("member".to_string(), JsonVal::Str(m.path.clone()));
            w.insert("link_target".to_string(), JsonVal::Str(m.link_target.clone()));
            return finalize_payload_response(
                ctx,
                "BLACK",
                "BLACK_ARCHIVE_LINK_OR_PATH_ESCAPE",
                "",
                w,
            );
        }
        if let Some((off, leaked, enc)) = scan_member_prefixes(m, compiled_patterns, slot_map) {
            let mut w = BTreeMap::new();
            w.insert("member".to_string(), JsonVal::Str(m.path.clone()));
            w.insert("byte_offset_hex".to_string(), JsonVal::Str(format!("0x{off:08x}")));
            w.insert("leaked_prefix".to_string(), JsonVal::Str(leaked));
            w.insert("encoding".to_string(), JsonVal::Str(enc));
            return finalize_payload_response(ctx, "BLACK", "BLACK_BUILD_PREFIX_LEAK", "", w);
        }
        if let Some(resp) = audit_binary_step(ctx, m, &parsed_bins[idx], prefixes, allowed_libs) {
            return resp;
        }
    }
    check_normal_form(ctx, members, member_data_shas, sde)
}

fn audit_binary_step(
    ctx: &ReceiptCtx,
    m: &ArchiveMember,
    parsed: &Result<Option<ParsedBinary>, &'static str>,
    prefixes: &[String],
    allowed_libs: &BTreeSet<String>,
) -> Option<JsonVal> {
    match parsed {
        Err("UPX_PACKED") => {
            let mut w = BTreeMap::new();
            w.insert("member".to_string(), JsonVal::Str(m.path.clone()));
            Some(finalize_payload_response(ctx, "BLACK", "BLACK_PACKED_BINARY", "", w))
        }
        Err(reason) => {
            let mut w = BTreeMap::new();
            w.insert("member".to_string(), JsonVal::Str(m.path.clone()));
            w.insert("detail".to_string(), JsonVal::Str((*reason).to_string()));
            Some(finalize_payload_response(
                ctx,
                "BLACK",
                "BLACK_MALFORMED_BINARY_HEADER",
                "",
                w,
            ))
        }
        Ok(Some(bin)) => check_binary_closure(ctx, &m.path, bin, prefixes, allowed_libs),
        Ok(None) => None,
    }
}

fn check_binary_closure(
    ctx: &ReceiptCtx,
    member_path: &str,
    bin: &ParsedBinary,
    prefixes: &[String],
    allowed_libs: &BTreeSet<String>,
) -> Option<JsonVal> {
    for rp in &bin.rpaths {
        for p in prefixes.iter().filter(|s| !s.is_empty()) {
            if rp.contains(p) {
                let mut w = BTreeMap::new();
                w.insert("member".to_string(), JsonVal::Str(member_path.to_string()));
                w.insert("rpath".to_string(), JsonVal::Str(rp.clone()));
                w.insert("leaked_prefix".to_string(), JsonVal::Str(p.clone()));
                return Some(finalize_payload_response(
                    ctx,
                    "BLACK",
                    "BLACK_BUILD_PREFIX_LEAK",
                    "",
                    w,
                ));
            }
        }
    }
    for lib in &bin.needed {
        let base = lib.rsplit(['/', '\\']).next().unwrap_or(lib);
        if !allowed_libs.contains(&base.to_ascii_lowercase()) {
            let mut w = BTreeMap::new();
            w.insert("member".to_string(), JsonVal::Str(member_path.to_string()));
            w.insert("undeclared_needed".to_string(), JsonVal::Str(base.to_string()));
            return Some(finalize_payload_response(
                ctx,
                "BLACK",
                "BLACK_UNDECLARED_DYNAMIC_NEED",
                "",
                w,
            ));
        }
    }
    None
}

fn single_field_witness(field: &str, member: &str) -> BTreeMap<String, JsonVal> {
    let mut w = BTreeMap::new();
    w.insert("field".to_string(), JsonVal::Str(field.to_string()));
    w.insert("member".to_string(), JsonVal::Str(member.to_string()));
    w
}

fn validate_strict_meta(
    idx: usize,
    prev_path: &str,
    m: &ArchiveMember,
    sde: i64,
    actual_sha: &str,
) -> Option<BTreeMap<String, JsonVal>> {
    if idx > 0 && m.path.as_str() < prev_path {
        let mut w = BTreeMap::new();
        w.insert("field".to_string(), JsonVal::Str("entry_order".to_string()));
        w.insert("prev_member".to_string(), JsonVal::Str(prev_path.to_string()));
        w.insert("member".to_string(), JsonVal::Str(m.path.clone()));
        return Some(w);
    }
    if m.uid != 0 || m.gid != 0 {
        return Some(single_field_witness("uid_gid", &m.path));
    }
    let perm = m.mode & 0o7777;
    if perm != 0o644 && perm != 0o755 {
        let mut w = single_field_witness("mode", &m.path);
        w.insert("observed_mode".to_string(), JsonVal::Int(perm));
        return Some(w);
    }
    if sde >= 0 && m.mtime > sde {
        return Some(single_field_witness("mtime", &m.path));
    }
    if !m.declared_sha256.is_empty() && m.declared_sha256.to_ascii_lowercase() != actual_sha {
        return Some(single_field_witness("manifest_digest", &m.path));
    }
    None
}

fn validate_conda_meta(
    seen_paths: &mut BTreeSet<String>,
    m: &ArchiveMember,
    sde: i64,
    actual_sha: &str,
) -> Option<BTreeMap<String, JsonVal>> {
    if !seen_paths.insert(m.path.clone()) {
        return Some(single_field_witness("duplicate_path", &m.path));
    }
    let perm = m.mode & 0o7777;
    let bad_mode = if m.kind == "symlink" {
        (perm & 0o7000) != 0 || perm == 0
    } else {
        (perm & 0o7002) != 0 || perm == 0
    };
    if bad_mode {
        let mut w = single_field_witness("mode", &m.path);
        w.insert("observed_mode".to_string(), JsonVal::Int(perm));
        return Some(w);
    }
    if sde >= 0 && m.mtime > sde {
        return Some(single_field_witness("mtime", &m.path));
    }
    if !m.declared_sha256.is_empty() && m.declared_sha256.to_ascii_lowercase() != actual_sha {
        return Some(single_field_witness("manifest_digest", &m.path));
    }
    None
}

fn check_normal_form(
    ctx: &ReceiptCtx,
    members: &[ArchiveMember],
    member_data_shas: &[String],
    sde: i64,
) -> JsonVal {
    if ctx.profile == "conda" {
        let mut seen_paths = BTreeSet::new();
        let mut normalized: Vec<(&str, &str, i64, &str, &str)> = Vec::with_capacity(members.len());
        for (m, actual_sha) in members.iter().zip(member_data_shas.iter()) {
            if let Some(w) = validate_conda_meta(&mut seen_paths, m, sde, actual_sha) {
                return finalize_payload_response(
                    ctx,
                    "BLACK",
                    "BLACK_NON_CANONICAL_NORMAL_FORM",
                    "",
                    w,
                );
            }
            let perm = m.mode & 0o7777;
            let norm_perm = if (perm & 0o111) != 0 { 0o755 } else { 0o644 };
            normalized.push((&m.path, &m.kind, norm_perm, &m.link_target, actual_sha));
        }
        normalized.sort_by(|a, b| a.0.cmp(b.0));
        let mut digest_acc = String::new();
        for (path, kind, norm_perm, ltarget, actual_sha) in normalized {
            digest_acc.push_str(&format!(
                "{path}:{kind}:{norm_perm:o}:{ltarget}:{actual_sha}\n"
            ));
        }
        let nf_sha = sha256_hex(digest_acc.as_bytes());
        let mut w = BTreeMap::new();
        w.insert("member_count".to_string(), JsonVal::Int(members.len() as i64));
        return finalize_payload_response(ctx, "WHITE", "WHITE_PAYLOAD_CLOSURE_PROVEN", &nf_sha, w);
    }

    let mut prev_path = String::new();
    let mut digest_acc = String::new();
    for (idx, (m, actual_sha)) in members.iter().zip(member_data_shas.iter()).enumerate() {
        if let Some(w) = validate_strict_meta(idx, &prev_path, m, sde, actual_sha) {
            return finalize_payload_response(
                ctx,
                "BLACK",
                "BLACK_NON_CANONICAL_NORMAL_FORM",
                "",
                w,
            );
        }
        prev_path = m.path.clone();
        let perm = m.mode & 0o7777;
        digest_acc.push_str(&format!(
            "{}:{}:{:o}:{}:{}\n",
            m.path, m.kind, perm, m.link_target, actual_sha
        ));
    }
    let nf_sha = sha256_hex(digest_acc.as_bytes());
    let mut w = BTreeMap::new();
    w.insert("member_count".to_string(), JsonVal::Int(members.len() as i64));
    finalize_payload_response(ctx, "WHITE", "WHITE_PAYLOAD_CLOSURE_PROVEN", &nf_sha, w)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::json::JsonParser;
    use std::io::Write;

    fn parse_obj(raw: &str) -> BTreeMap<String, JsonVal> {
        let mut p = JsonParser::new(raw);
        match p.parse_root().expect("valid json") {
            JsonVal::Obj(m) => m,
            _ => panic!("expected json object"),
        }
    }

    #[test]
    fn test_conda_profile_modes_and_quotient_hash() {
        let raw_conda = r#"{"cmd":"prove_payload","profile":"conda","members":[
            {"path":"z.py","kind":"file","mode":436,"uid":1000,"gid":1000,"data_hex":"61"},
            {"path":"a.sh","kind":"file","mode":509,"uid":1000,"gid":1000,"data_hex":"62"},
            {"path":"l.so","kind":"symlink","link_target":"a.sh","mode":511,"uid":1000,"gid":1000,"data_hex":""}
        ]}"#;
        let res_conda = handle_prove_payload(&parse_obj(raw_conda));
        let JsonVal::Obj(ref mc) = res_conda else { panic!("obj") };
        assert_eq!(as_str(mc, "verdict"), "WHITE");
        assert_eq!(as_str(mc, "profile"), "conda");
        assert_eq!(as_str(mc, "schema_version"), "probatio-receipt/v2");
        assert_eq!(as_str(mc, "input_sha256").len(), 64);

        let raw_strict = r#"{"cmd":"prove_payload","profile":"strict","members":[
            {"path":"a.sh","kind":"file","mode":493,"uid":0,"gid":0,"data_hex":"62"},
            {"path":"l.so","kind":"symlink","link_target":"a.sh","mode":493,"uid":0,"gid":0,"data_hex":""},
            {"path":"z.py","kind":"file","mode":420,"uid":0,"gid":0,"data_hex":"61"}
        ]}"#;
        let res_strict = handle_prove_payload(&parse_obj(raw_strict));
        let JsonVal::Obj(ref ms) = res_strict else { panic!("obj") };
        assert_eq!(as_str(ms, "verdict"), "WHITE");
        assert_eq!(as_str(mc, "normal_form_sha256"), as_str(ms, "normal_form_sha256"));

        for bad_mode in [0o4755, 0o2755, 0o1755, 0o666, 0o777, 0o000] {
            let bad = format!(
                r#"{{"cmd":"prove_payload","profile":"conda","members":[{{"path":"f","kind":"file","mode":{bad_mode},"data_hex":"61"}}]}}"#
            );
            let r = handle_prove_payload(&parse_obj(&bad));
            let JsonVal::Obj(ref mr) = r else { panic!("obj") };
            assert_eq!(as_str(mr, "verdict"), "BLACK");
            assert_eq!(as_str(mr, "reason_code"), "BLACK_NON_CANONICAL_NORMAL_FORM");
        }
    }

    #[test]
    fn test_arena_transport_matches_data_hex_and_chunks() {
        let payload = b"hermetic-arena-payload-bytes";
        let path = std::env::temp_dir().join(format!(
            "probatio_arena_rs_test_{}.bin",
            std::process::id()
        ));
        {
            let mut f = File::create(&path).expect("create arena");
            f.write_all(payload).expect("write arena");
        }
        #[cfg(unix)]
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).expect("chmod");
        let hex_str = crate::sha256::hex_encode(payload);
        let p_str = path.to_string_lossy().replace('\\', "\\\\");
        let r_arena = handle_prove_payload(&parse_obj(&format!(
            r#"{{"cmd":"prove_payload","arena_path":"{p_str}","members":[{{"path":"a.bin","kind":"file","mode":420,"data_off":0,"data_len":{}}}]}}"#,
            payload.len()
        )));
        let r_hex = handle_prove_payload(&parse_obj(&format!(
            r#"{{"cmd":"prove_payload","members":[{{"path":"a.bin","kind":"file","mode":420,"data_hex":"{hex_str}"}}]}}"#
        )));
        let r_digest = handle_prove_payload(&parse_obj(&format!(
            r#"{{"cmd":"prove_payload","members":[{{"path":"a.bin","kind":"file","mode":420,"data_sha256":"{}"}}]}}"#,
            sha256_hex(payload)
        )));
        let _ = std::fs::remove_file(&path);
        assert_eq!(r_arena, r_hex);
        assert_eq!(r_arena, r_digest);
    }
}
