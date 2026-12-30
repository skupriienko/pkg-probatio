//! Hermetic package archive relocation, bounds-safe ELF/Mach-O/PE closure, and normal-form prover.

use std::collections::{BTreeMap, BTreeSet};

use crate::json::{as_arr, as_int, as_str, as_str_vec, to_canonical_json, JsonVal};
use crate::sha256::{hex_decode, sha256_hex};

#[derive(Clone, Debug)]
struct ArchiveMember {
    path: String,
    kind: String,
    link_target: String,
    mode: i64,
    uid: i64,
    gid: i64,
    mtime: i64,
    data: Vec<u8>,
    extra_scan: Vec<u8>,
    declared_sha256: String,
}

#[derive(Clone, Debug)]
struct RelocSlot {
    member: String,
    start: usize,
    length: usize,
}

#[derive(Clone, Debug)]
struct ParsedBinary {
    needed: Vec<String>,
    rpaths: Vec<String>,
}

fn has_drive_prefix(p: &str) -> bool {
    p.len() >= 2 && p.as_bytes()[1] == b':'
}

fn is_unsafe_member_path(path: &str) -> bool {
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

fn is_escaping_link(member_path: &str, target: &str) -> bool {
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

fn in_reloc_slot(slots: &[RelocSlot], member: &str, pos: usize, pat_len: usize) -> bool {
    slots.iter().any(|sl| {
        sl.member == member && pos >= sl.start && pos + pat_len <= sl.start.saturating_add(sl.length)
    })
}

fn find_subslice_outside_slots(
    haystack: &[u8],
    needle: &[u8],
    slots: &[RelocSlot],
    member: &str,
    enforce_slots: bool,
) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    let limit = haystack.len() - needle.len();
    for pos in 0..=limit {
        if &haystack[pos..pos + needle.len()] == needle
            && !(enforce_slots && in_reloc_slot(slots, member, pos, needle.len()))
        {
            return Some(pos);
        }
    }
    None
}

fn scan_member_prefixes(
    m: &ArchiveMember,
    prefixes: &[String],
    slots: &[RelocSlot],
) -> Option<(usize, String, String)> {
    for p in prefixes.iter().filter(|s| !s.is_empty()) {
        let fwd = p.replace('\\', "/");
        let bwd = p.replace('/', "\\");
        let patterns: [(Vec<u8>, &str); 4] = [
            (fwd.as_bytes().to_vec(), "utf-8"),
            (bwd.as_bytes().to_vec(), "utf-8"),
            (encode_utf16le(&fwd), "utf-16le"),
            (encode_utf16le(&bwd), "utf-16le"),
        ];
        for (pat, enc) in patterns {
            if let Some(off) = find_subslice_outside_slots(&m.data, &pat, slots, &m.path, true) {
                return Some((off, p.clone(), enc.to_string()));
            }
            if let Some(off) =
                find_subslice_outside_slots(&m.extra_scan, &pat, slots, &m.path, false)
            {
                return Some((off, p.clone(), format!("pyc-{enc}")));
            }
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
    data.windows(4).any(|w| w == b"UPX!")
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
        None => Ok(ParsedBinary { needed: Vec::new(), rpaths: Vec::new() }),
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

fn scan_dyn_tags(
    dyn_slice: &[u8],
    is64: bool,
    le: bool,
) -> (Vec<u64>, Vec<u64>, Option<u64>, usize) {
    let step = if is64 { 16 } else { 8 };
    let mut needed_offs = Vec::new();
    let mut rpath_offs = Vec::new();
    let mut strtab_vaddr = None;
    let mut strsz = 0usize;
    let mut pos = 0;
    while pos + step <= dyn_slice.len() {
        let (tag, val) = read_dyn_pair(dyn_slice, pos, is64, le);
        match tag {
            0 => break,
            1 => needed_offs.push(val),
            15 | 29 => rpath_offs.push(val),
            5 => strtab_vaddr = Some(val),
            10 => strsz = val as usize,
            _ => {}
        }
        pos += step;
    }
    (needed_offs, rpath_offs, strtab_vaddr, strsz)
}

fn extract_elf_dynamic(
    data: &[u8],
    is64: bool,
    le: bool,
    loads: &[(u64, u64, u64)],
    dyn_slice: &[u8],
) -> Result<ParsedBinary, &'static str> {
    let (needed_offs, rpath_offs, strtab_vaddr, strsz) = scan_dyn_tags(dyn_slice, is64, le);
    let Some(svaddr) = strtab_vaddr else {
        return Ok(ParsedBinary { needed: Vec::new(), rpaths: Vec::new() });
    };
    let str_off = map_vaddr(svaddr, loads).unwrap_or(svaddr as usize);
    let strtab = data
        .get(str_off..str_off.saturating_add(strsz))
        .ok_or("ELF strtab out of bounds")?;
    let needed = needed_offs
        .into_iter()
        .filter_map(|o| read_cstr(strtab, o as usize))
        .filter(|s| !s.is_empty())
        .collect();
    let rpaths = rpath_offs
        .into_iter()
        .filter_map(|o| read_cstr(strtab, o as usize))
        .flat_map(|s| s.split(':').map(String::from).collect::<Vec<_>>())
        .filter(|s| !s.is_empty())
        .collect();
    Ok(ParsedBinary { needed, rpaths })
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
    let mut out = ParsedBinary { needed: Vec::new(), rpaths: Vec::new() };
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
        return Ok(ParsedBinary { needed: Vec::new(), rpaths: Vec::new() });
    }
    let imp_rva = read_u32(data, dd_off + 8, true).unwrap_or(0);
    let imp_sz = read_u32(data, dd_off + 12, true).unwrap_or(0);
    if imp_rva == 0 || imp_sz == 0 {
        return Ok(ParsedBinary { needed: Vec::new(), rpaths: Vec::new() });
    }
    let pos = map_pe_rva(imp_rva, &sections).ok_or("PE import RVA unmapped")?;
    let needed = scan_pe_import_table(data, pos, &sections)?;
    Ok(ParsedBinary { needed, rpaths: Vec::new() })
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

fn parse_members(obj: &BTreeMap<String, JsonVal>) -> Result<Vec<ArchiveMember>, String> {
    let mut out = Vec::new();
    for item in as_arr(obj, "members") {
        if let JsonVal::Obj(m) = item {
            out.push(ArchiveMember {
                path: as_str(m, "path").to_string(),
                kind: as_str(m, "kind").to_string(),
                link_target: as_str(m, "link_target").to_string(),
                mode: as_int(m, "mode", 0o644),
                uid: as_int(m, "uid", 0),
                gid: as_int(m, "gid", 0),
                mtime: as_int(m, "mtime", 0),
                data: hex_decode(as_str(m, "data_hex"))?,
                extra_scan: hex_decode(as_str(m, "extra_scan_hex"))?,
                declared_sha256: as_str(m, "declared_sha256").to_string(),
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

fn finalize_payload_response(
    verdict: &str,
    reason_code: &str,
    normal_form_sha256: &str,
    witness: BTreeMap<String, JsonVal>,
) -> JsonVal {
    let mut out = BTreeMap::new();
    out.insert("ok".to_string(), JsonVal::Bool(true));
    out.insert("verdict".to_string(), JsonVal::Str(verdict.to_string()));
    out.insert("reason_code".to_string(), JsonVal::Str(reason_code.to_string()));
    out.insert(
        "normal_form_sha256".to_string(),
        JsonVal::Str(normal_form_sha256.to_string()),
    );
    out.insert("witness".to_string(), JsonVal::Obj(witness));
    let canonical = to_canonical_json(&JsonVal::Obj(out.clone()));
    let receipt = sha256_hex(canonical.as_bytes());
    out.insert("receipt_sha256".to_string(), JsonVal::Str(receipt));
    JsonVal::Obj(out)
}

pub fn handle_prove_payload(obj: &BTreeMap<String, JsonVal>) -> JsonVal {
    let members = match parse_members(obj) {
        Ok(m) => m,
        Err(e) => {
            let mut w = BTreeMap::new();
            w.insert("decode_error".to_string(), JsonVal::Str(e));
            return finalize_payload_response("BLACK", "BLACK_MALFORMED_PAYLOAD_IR", "", w);
        }
    };
    let prefixes = as_str_vec(obj, "forbidden_prefixes");
    let slots = parse_slots(obj);
    let sde = as_int(obj, "source_date_epoch", -1);
    let mut allowed_libs: BTreeSet<String> = BTreeSet::new();
    for key in ["declared_run_exports", "sys_allowlist", "provided_libs"] {
        for item in as_str_vec(obj, key) {
            allowed_libs.insert(item.to_ascii_lowercase());
        }
    }
    for m in members.iter().filter(|x| x.kind == "file") {
        let base = m.path.rsplit('/').next().unwrap_or(&m.path);
        allowed_libs.insert(base.to_ascii_lowercase());
    }
    audit_members(&members, &prefixes, &slots, &allowed_libs, sde)
}

fn is_bad_path_or_link(m: &ArchiveMember) -> bool {
    let is_link = m.kind == "symlink" || m.kind == "hardlink";
    is_unsafe_member_path(&m.path) || (is_link && is_escaping_link(&m.path, &m.link_target))
}

fn audit_members(
    members: &[ArchiveMember],
    prefixes: &[String],
    slots: &[RelocSlot],
    allowed_libs: &BTreeSet<String>,
    sde: i64,
) -> JsonVal {
    for m in members {
        if is_bad_path_or_link(m) {
            let mut w = BTreeMap::new();
            w.insert("member".to_string(), JsonVal::Str(m.path.clone()));
            w.insert("link_target".to_string(), JsonVal::Str(m.link_target.clone()));
            return finalize_payload_response("BLACK", "BLACK_ARCHIVE_LINK_OR_PATH_ESCAPE", "", w);
        }
        if let Some((off, leaked, enc)) = scan_member_prefixes(m, prefixes, slots) {
            let mut w = BTreeMap::new();
            w.insert("member".to_string(), JsonVal::Str(m.path.clone()));
            w.insert("byte_offset_hex".to_string(), JsonVal::Str(format!("0x{off:08x}")));
            w.insert("leaked_prefix".to_string(), JsonVal::Str(leaked));
            w.insert("encoding".to_string(), JsonVal::Str(enc));
            return finalize_payload_response("BLACK", "BLACK_BUILD_PREFIX_LEAK", "", w);
        }
        if let Some(resp) = audit_binary_step(m, prefixes, allowed_libs) {
            return resp;
        }
    }
    check_normal_form(members, sde)
}

fn audit_binary_step(
    m: &ArchiveMember,
    prefixes: &[String],
    allowed_libs: &BTreeSet<String>,
) -> Option<JsonVal> {
    match inspect_binary_member(m) {
        Err("UPX_PACKED") => {
            let mut w = BTreeMap::new();
            w.insert("member".to_string(), JsonVal::Str(m.path.clone()));
            Some(finalize_payload_response("BLACK", "BLACK_PACKED_BINARY", "", w))
        }
        Err(reason) => {
            let mut w = BTreeMap::new();
            w.insert("member".to_string(), JsonVal::Str(m.path.clone()));
            w.insert("detail".to_string(), JsonVal::Str(reason.to_string()));
            Some(finalize_payload_response("BLACK", "BLACK_MALFORMED_BINARY_HEADER", "", w))
        }
        Ok(Some(bin)) => check_binary_closure(&m.path, &bin, prefixes, allowed_libs),
        Ok(None) => None,
    }
}

fn check_binary_closure(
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
                return Some(finalize_payload_response("BLACK", "BLACK_BUILD_PREFIX_LEAK", "", w));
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
                "BLACK",
                "BLACK_UNDECLARED_DYNAMIC_NEED",
                "",
                w,
            ));
        }
    }
    None
}

fn validate_member_perms_and_time(
    m: &ArchiveMember,
    sde: i64,
    actual_sha: &str,
) -> Option<BTreeMap<String, JsonVal>> {
    let perm = m.mode & 0o777;
    if perm != 0o644 && perm != 0o755 {
        let mut w = single_field_witness("mode", &m.path);
        w.insert("observed_mode".to_string(), JsonVal::Int(perm));
        return Some(w);
    }
    if sde >= 0 && m.mtime > sde {
        return Some(single_field_witness("mtime", &m.path));
    }
    if !m.declared_sha256.is_empty() && m.declared_sha256 != actual_sha {
        return Some(single_field_witness("manifest_digest", &m.path));
    }
    None
}

fn validate_member_meta(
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
    validate_member_perms_and_time(m, sde, actual_sha)
}

fn single_field_witness(field: &str, member: &str) -> BTreeMap<String, JsonVal> {
    let mut w = BTreeMap::new();
    w.insert("field".to_string(), JsonVal::Str(field.to_string()));
    w.insert("member".to_string(), JsonVal::Str(member.to_string()));
    w
}

fn check_normal_form(members: &[ArchiveMember], sde: i64) -> JsonVal {
    let mut prev_path = String::new();
    let mut digest_acc = String::new();
    for (idx, m) in members.iter().enumerate() {
        let actual_sha = sha256_hex(&m.data);
        if let Some(w) = validate_member_meta(idx, &prev_path, m, sde, &actual_sha) {
            return finalize_payload_response("BLACK", "BLACK_NON_CANONICAL_NORMAL_FORM", "", w);
        }
        prev_path = m.path.clone();
        let perm = m.mode & 0o777;
        digest_acc.push_str(&format!(
            "{}:{}:{:o}:{}:{}\n",
            m.path, m.kind, perm, m.link_target, actual_sha
        ));
    }
    let nf_sha = sha256_hex(digest_acc.as_bytes());
    let mut w = BTreeMap::new();
    w.insert("member_count".to_string(), JsonVal::Int(members.len() as i64));
    finalize_payload_response("WHITE", "WHITE_PAYLOAD_CLOSURE_PROVEN", &nf_sha, w)
}
