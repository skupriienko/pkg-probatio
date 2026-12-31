//! 4-stratum Quotient-Normal-Form dual-build reproducibility bisector (1:1 Python parity).

use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::Read;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Component, Path};

use crate::archive::{
    format_bomb_hint, load_archive_from_path, strip_dot_slash, ArchiveLoadError, CondaMeta,
    MAX_ARCHIVE_MEMBERS,
};
use crate::inflate::{inflate_gzip, inflate_raw};
use crate::json::{
    as_arr, as_bool, as_int, as_str, as_str_vec, json_escape, to_canonical_json, JsonVal,
};
use crate::payload::{is_escaping_link, is_unsafe_member_path};
use crate::sha256::{hex_decode, sha256_hex};
use crate::zstd::{decompress_zstd, is_zstd_frame};

const RECEIPT_SCHEMA_VERSION: &str = "probatio-receipt/v2";
const DEFAULT_MAX_ARCHIVE_BYTES: usize = 536_870_912;
const DEFAULT_MAX_EXPANSION_RATIO: usize = 32;
const HARD_MAX_ARCHIVE_BYTES: usize = 1_073_741_824;

const BUILD_ROOT_PLACEHOLDER: &str = "<PROBATIO_BUILD_ROOT>";
const ELF_SHF_ALLOC: u64 = 0x2;
const ELF_SHT_NOBITS: u32 = 8;
const ELF_PT_LOAD: u32 = 1;

#[derive(Clone, Debug)]
struct BuildMember {
    path: String,
    kind: String,
    link_target: String,
    mode: i64,
    uid: i64,
    gid: i64,
    mtime: i64,
    data: Vec<u8>,
    placeholders: Vec<String>,
}

#[derive(Clone, Debug)]
struct MerkleNode {
    digest: String,
    left: Option<Box<MerkleNode>>,
    right: Option<Box<MerkleNode>>,
    leaf_idx: Option<usize>,
}

#[derive(Clone, Debug)]
struct SectionSpan {
    name: String,
    offset: usize,
    size: usize,
    is_q2_zero: bool,
    is_q3_semantic: bool,
}

// ---------------------------------------------------------------------------
// Low-Level Bounds-Safe Binary Readers & Format Parsers
// ---------------------------------------------------------------------------

fn read_u16(buf: &[u8], off: usize, le: bool) -> Option<u16> {
    let s = buf.get(off..off.checked_add(2)?)?;
    let arr = [s[0], s[1]];
    Some(if le {
        u16::from_le_bytes(arr)
    } else {
        u16::from_be_bytes(arr)
    })
}

fn read_u32(buf: &[u8], off: usize, le: bool) -> Option<u32> {
    let s = buf.get(off..off.checked_add(4)?)?;
    let arr = [s[0], s[1], s[2], s[3]];
    Some(if le {
        u32::from_le_bytes(arr)
    } else {
        u32::from_be_bytes(arr)
    })
}

fn read_u64(buf: &[u8], off: usize, le: bool) -> Option<u64> {
    let s = buf.get(off..off.checked_add(8)?)?;
    let arr = [s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]];
    Some(if le {
        u64::from_le_bytes(arr)
    } else {
        u64::from_be_bytes(arr)
    })
}

fn read_cstr_lossy(buf: &[u8], off: usize) -> String {
    let Some(tail) = buf.get(off..) else {
        return String::new();
    };
    let end = tail.iter().position(|&b| b == 0).unwrap_or(tail.len());
    String::from_utf8_lossy(&tail[..end]).into_owned()
}

fn trim_nul_name(raw: &[u8]) -> String {
    let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
    String::from_utf8_lossy(&raw[..end]).into_owned()
}

fn is_non_text_byte(b: u8) -> bool {
    b == 0 || (b < 0x20 && !matches!(b, b'\t' | b'\n' | b'\r')) || b > 0x7E
}

fn is_pe_ext(lower: &str) -> bool {
    [".exe", ".dll", ".pyd", ".sys"]
        .iter()
        .any(|ext| lower.ends_with(ext))
}

fn is_pe_candidate(path: &str, data: &[u8]) -> bool {
    if data.get(0..2) != Some(b"MZ") {
        return false;
    }
    if is_pe_ext(&path.to_ascii_lowercase()) {
        return true;
    }
    data[..data.len().min(64)]
        .iter()
        .copied()
        .any(is_non_text_byte)
}

fn macho_magic_info(data: &[u8]) -> Option<(bool, bool)> {
    match data.get(0..4) {
        Some(b"\xcf\xfa\xed\xfe") => Some((true, true)),
        Some(b"\xfe\xed\xfa\xcf") => Some((true, false)),
        Some(b"\xce\xfa\xed\xfe") => Some((false, true)),
        Some(b"\xfe\xed\xfa\xce") => Some((false, false)),
        _ => None,
    }
}

fn detect_binary_format(path: &str, data: &[u8]) -> &'static str {
    if data.starts_with(b"\x7fELF") {
        return "elf";
    }
    if macho_magic_info(data).is_some() {
        return "macho";
    }
    if is_pe_candidate(path, data) {
        return "pe";
    }
    ""
}

fn is_pe_semantic_section(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        ".text" | ".rdata" | ".data" | ".idata" | ".edata"
    )
}

fn is_conda_volatile_json(path: &str) -> bool {
    matches!(
        strip_dot_slash(path).to_ascii_lowercase().as_str(),
        "info/index.json" | "info/about.json" | "info/paths.json"
    )
}

fn checked_range_ok(off: usize, sz: usize, len: usize) -> bool {
    off.checked_add(sz).is_some_and(|end| end <= len)
}

fn parse_elf_sections(data: &[u8]) -> Result<Vec<SectionSpan>, &'static str> {
    if data.len() < 52 || !matches!(data[4], 1 | 2) || !matches!(data[5], 1 | 2) {
        return Err("invalid or truncated ELF header");
    }
    let is64 = data[4] == 2;
    let le = data[5] == 1;
    let (phoff, shoff, phent, phnum, shent, shnum, shstrndx) = if is64 {
        if data.len() < 64 {
            return Err("truncated ELF64 header");
        }
        (
            read_u64(data, 32, le).ok_or("truncated ELF layout")? as usize,
            read_u64(data, 40, le).ok_or("truncated ELF layout")? as usize,
            read_u16(data, 54, le).ok_or("truncated ELF layout")? as usize,
            read_u16(data, 56, le).ok_or("truncated ELF layout")? as usize,
            read_u16(data, 58, le).ok_or("truncated ELF layout")? as usize,
            read_u16(data, 60, le).ok_or("truncated ELF layout")? as usize,
            read_u16(data, 62, le).ok_or("truncated ELF layout")? as usize,
        )
    } else {
        (
            read_u32(data, 28, le).ok_or("truncated ELF layout")? as usize,
            read_u32(data, 32, le).ok_or("truncated ELF layout")? as usize,
            read_u16(data, 42, le).ok_or("truncated ELF layout")? as usize,
            read_u16(data, 44, le).ok_or("truncated ELF layout")? as usize,
            read_u16(data, 46, le).ok_or("truncated ELF layout")? as usize,
            read_u16(data, 48, le).ok_or("truncated ELF layout")? as usize,
            read_u16(data, 50, le).ok_or("truncated ELF layout")? as usize,
        )
    };

    let min_phent = if is64 { 56 } else { 32 };
    if phnum > 0 {
        let ph_bytes = phnum
            .checked_mul(phent)
            .ok_or("out-of-bounds ELF program header table")?;
        if phent < min_phent || !checked_range_ok(phoff, ph_bytes, data.len()) {
            return Err("out-of-bounds ELF program header table");
        }
        for i in 0..phnum {
            let base = phoff + i * phent;
            let p_type = read_u32(data, base, le).unwrap_or(0);
            let p_off = if is64 {
                read_u64(data, base + 8, le).unwrap_or(0) as usize
            } else {
                read_u32(data, base + 4, le).unwrap_or(0) as usize
            };
            let p_fsz = if is64 {
                read_u64(data, base + 32, le).unwrap_or(0) as usize
            } else {
                read_u32(data, base + 16, le).unwrap_or(0) as usize
            };
            if p_type == ELF_PT_LOAD && p_fsz > 0 && !checked_range_ok(p_off, p_fsz, data.len()) {
                return Err("out-of-bounds ELF PT_LOAD segment");
            }
        }
    }

    if shnum == 0 {
        let mut spans = Vec::new();
        let mut load_idx = 0usize;
        for i in 0..phnum {
            let base = phoff + i * phent;
            let p_type = read_u32(data, base, le).unwrap_or(0);
            if p_type != ELF_PT_LOAD {
                continue;
            }
            let p_off = if is64 {
                read_u64(data, base + 8, le).unwrap_or(0) as usize
            } else {
                read_u32(data, base + 4, le).unwrap_or(0) as usize
            };
            let p_fsz = if is64 {
                read_u64(data, base + 32, le).unwrap_or(0) as usize
            } else {
                read_u32(data, base + 16, le).unwrap_or(0) as usize
            };
            if p_fsz > 0 {
                spans.push(SectionSpan {
                    name: format!("PT_LOAD#{load_idx}"),
                    offset: p_off,
                    size: p_fsz,
                    is_q2_zero: false,
                    is_q3_semantic: true,
                });
                load_idx += 1;
            }
        }
        return Ok(spans);
    }

    let min_shent = if is64 { 64 } else { 40 };
    let sh_bytes = shnum
        .checked_mul(shent)
        .ok_or("out-of-bounds ELF section header table")?;
    if shent < min_shent || !checked_range_ok(shoff, sh_bytes, data.len()) {
        return Err("out-of-bounds ELF section header table");
    }

    let strtab: &[u8] = if shstrndx < shnum {
        let sbase = shoff + shstrndx * shent;
        let st_off = if is64 {
            read_u64(data, sbase + 24, le).unwrap_or(0) as usize
        } else {
            read_u32(data, sbase + 16, le).unwrap_or(0) as usize
        };
        let st_sz = if is64 {
            read_u64(data, sbase + 32, le).unwrap_or(0) as usize
        } else {
            read_u32(data, sbase + 20, le).unwrap_or(0) as usize
        };
        if !checked_range_ok(st_off, st_sz, data.len()) {
            return Err("out-of-bounds ELF shstrtab");
        }
        &data[st_off..st_off + st_sz]
    } else {
        &[]
    };

    let mut spans = Vec::with_capacity(shnum);
    for i in 0..shnum {
        let base = shoff + i * shent;
        let sh_name = read_u32(data, base, le).unwrap_or(0) as usize;
        let sh_type = read_u32(data, base + 4, le).unwrap_or(0);
        let sh_flags = if is64 {
            read_u64(data, base + 8, le).unwrap_or(0)
        } else {
            u64::from(read_u32(data, base + 8, le).unwrap_or(0))
        };
        let sh_off = if is64 {
            read_u64(data, base + 24, le).unwrap_or(0) as usize
        } else {
            read_u32(data, base + 16, le).unwrap_or(0) as usize
        };
        let sh_sz = if is64 {
            read_u64(data, base + 32, le).unwrap_or(0) as usize
        } else {
            read_u32(data, base + 20, le).unwrap_or(0) as usize
        };
        if sh_type == ELF_SHT_NOBITS || sh_sz == 0 {
            continue;
        }
        if !checked_range_ok(sh_off, sh_sz, data.len()) {
            return Err("out-of-bounds ELF section");
        }
        let name = if strtab.is_empty() {
            format!("sec#{i}")
        } else {
            read_cstr_lossy(strtab, sh_name)
        };
        let is_alloc = (sh_flags & ELF_SHF_ALLOC) != 0;
        let is_build_or_comment = name == ".note.gnu.build-id" || name == ".comment";
        let is_debug = !is_alloc
            && (name.starts_with(".debug_")
                || name.starts_with(".zdebug_")
                || name == ".gnu_debuglink");
        spans.push(SectionSpan {
            name,
            offset: sh_off,
            size: sh_sz,
            is_q2_zero: is_build_or_comment || is_debug,
            is_q3_semantic: is_alloc && !is_build_or_comment,
        });
    }
    Ok(spans)
}

#[allow(clippy::type_complexity)]
fn parse_pe_sections(
    data: &[u8],
) -> Result<(Vec<(&'static str, usize, usize)>, Vec<SectionSpan>), &'static str> {
    if data.len() < 64 {
        return Err("truncated PE DOS header");
    }
    let pe_off = read_u32(data, 0x3C, true).ok_or("truncated PE DOS header")? as usize;
    if !checked_range_ok(pe_off, 24, data.len()) || data.get(pe_off..pe_off + 4) != Some(b"PE\x00\x00")
    {
        return Err("invalid or truncated PE signature");
    }
    let sec_cnt = read_u16(data, pe_off + 6, true).ok_or("truncated PE COFF header")? as usize;
    let opt_sz = read_u16(data, pe_off + 20, true).ok_or("truncated PE COFF header")? as usize;
    let opt_off = pe_off + 24;
    let sec_table = opt_off
        .checked_add(opt_sz)
        .ok_or("out-of-bounds PE section table")?;
    let sec_bytes = sec_cnt
        .checked_mul(40)
        .ok_or("out-of-bounds PE section table")?;
    if !checked_range_ok(sec_table, sec_bytes, data.len()) {
        return Err("out-of-bounds PE section table");
    }

    let mut q2_fields = vec![("coff_timestamp", pe_off + 8, 4usize)];
    if opt_sz >= 68 {
        if let Some(magic) = read_u16(data, opt_off, true) {
            if matches!(magic, 0x010B | 0x020B) {
                q2_fields.push(("optional_checksum", opt_off + 64, 4usize));
            }
        }
    }

    let mut spans = Vec::with_capacity(sec_cnt);
    for i in 0..sec_cnt {
        let base = sec_table + i * 40;
        let name = trim_nul_name(&data[base..base + 8]);
        let raw_sz = read_u32(data, base + 16, true).unwrap_or(0) as usize;
        let raw_ptr = read_u32(data, base + 20, true).unwrap_or(0) as usize;
        if raw_sz == 0 || raw_ptr == 0 {
            continue;
        }
        if !checked_range_ok(raw_ptr, raw_sz, data.len()) {
            return Err("out-of-bounds PE section data");
        }
        let is_sem = is_pe_semantic_section(&name);
        spans.push(SectionSpan {
            name,
            offset: raw_ptr,
            size: raw_sz,
            is_q2_zero: false,
            is_q3_semantic: is_sem,
        });
    }
    Ok((q2_fields, spans))
}

fn parse_macho_sections(
    data: &[u8],
    ignore_code_signatures: bool,
) -> Result<Vec<SectionSpan>, &'static str> {
    let (is64, le) = macho_magic_info(data).ok_or("invalid Mach-O magic")?;
    let hdr_sz = if is64 { 32usize } else { 28usize };
    if data.len() < hdr_sz {
        return Err("truncated Mach-O header");
    }
    let ncmds = read_u32(data, 16, le).ok_or("truncated Mach-O header")? as usize;
    let sizeofcmds = read_u32(data, 20, le).ok_or("truncated Mach-O header")? as usize;
    if !checked_range_ok(hdr_sz, sizeofcmds, data.len()) {
        return Err("out-of-bounds Mach-O load commands");
    }

    let mut pos = hdr_sz;
    let end_cmds = hdr_sz + sizeofcmds;
    let mut spans = Vec::new();
    for _ in 0..ncmds {
        if pos + 8 > end_cmds {
            return Err("truncated Mach-O load command");
        }
        let cmd = read_u32(data, pos, le).unwrap_or(0);
        let cmdsize = read_u32(data, pos + 4, le).unwrap_or(0) as usize;
        if cmdsize < 8 || !checked_range_ok(pos, cmdsize, end_cmds) {
            return Err("out-of-bounds Mach-O load command size");
        }
        if cmd == 0x1B {
            if cmdsize < 24 {
                return Err("truncated Mach-O LC_UUID");
            }
            spans.push(SectionSpan {
                name: "LC_UUID".to_string(),
                offset: pos + 8,
                size: 16,
                is_q2_zero: true,
                is_q3_semantic: false,
            });
        } else if cmd == 0x1D {
            if cmdsize < 16 {
                return Err("truncated Mach-O LC_CODE_SIGNATURE");
            }
            let d_off = read_u32(data, pos + 8, le).unwrap_or(0) as usize;
            let d_sz = read_u32(data, pos + 12, le).unwrap_or(0) as usize;
            if d_sz > 0 {
                if !checked_range_ok(d_off, d_sz, data.len()) {
                    return Err("out-of-bounds Mach-O LC_CODE_SIGNATURE");
                }
                spans.push(SectionSpan {
                    name: "LC_CODE_SIGNATURE".to_string(),
                    offset: d_off,
                    size: d_sz,
                    is_q2_zero: ignore_code_signatures,
                    is_q3_semantic: false,
                });
            }
        } else if (cmd == 0x19 && is64) || (cmd == 0x01 && !is64) {
            let seg_hdr = if is64 { 72usize } else { 56usize };
            let sec_ent = if is64 { 80usize } else { 68usize };
            if cmdsize < seg_hdr {
                return Err("truncated Mach-O segment command");
            }
            let segname = trim_nul_name(&data[pos + 8..pos + 24]);
            let fileoff = if is64 {
                read_u64(data, pos + 40, le).unwrap_or(0) as usize
            } else {
                read_u32(data, pos + 32, le).unwrap_or(0) as usize
            };
            let filesz = if is64 {
                read_u64(data, pos + 48, le).unwrap_or(0) as usize
            } else {
                read_u32(data, pos + 36, le).unwrap_or(0) as usize
            };
            let nsects = if is64 {
                read_u32(data, pos + 64, le).unwrap_or(0) as usize
            } else {
                read_u32(data, pos + 48, le).unwrap_or(0) as usize
            };
            if filesz > 0 && !checked_range_ok(fileoff, filesz, data.len()) {
                return Err("out-of-bounds Mach-O segment range");
            }
            let secs_bytes = nsects
                .checked_mul(sec_ent)
                .ok_or("out-of-bounds Mach-O section list")?;
            if !checked_range_ok(seg_hdr, secs_bytes, cmdsize) {
                return Err("out-of-bounds Mach-O section list");
            }
            if segname == "__DWARF" && filesz > 0 {
                spans.push(SectionSpan {
                    name: "__DWARF".to_string(),
                    offset: fileoff,
                    size: filesz,
                    is_q2_zero: true,
                    is_q3_semantic: false,
                });
            }
            if nsects == 0
                && filesz > 0
                && (segname == "__TEXT" || segname.starts_with("__DATA"))
            {
                spans.push(SectionSpan {
                    name: format!("{segname},*"),
                    offset: fileoff,
                    size: filesz,
                    is_q2_zero: false,
                    is_q3_semantic: true,
                });
            }
            for k in 0..nsects {
                let sbase = pos + seg_hdr + k * sec_ent;
                let sectname = trim_nul_name(&data[sbase..sbase + 16]);
                let raw_sseg = trim_nul_name(&data[sbase + 16..sbase + 32]);
                let sseg = if raw_sseg.is_empty() {
                    segname.clone()
                } else {
                    raw_sseg
                };
                let s_sz = if is64 {
                    read_u64(data, sbase + 40, le).unwrap_or(0) as usize
                } else {
                    read_u32(data, sbase + 36, le).unwrap_or(0) as usize
                };
                let s_off = if is64 {
                    read_u32(data, sbase + 48, le).unwrap_or(0) as usize
                } else {
                    read_u32(data, sbase + 40, le).unwrap_or(0) as usize
                };
                let s_flags = if is64 {
                    read_u32(data, sbase + 64, le).unwrap_or(0)
                } else {
                    read_u32(data, sbase + 56, le).unwrap_or(0)
                };
                let is_zerofill = matches!(s_flags & 0xFF, 0x1 | 0xC | 0x12);
                if is_zerofill || s_sz == 0 {
                    continue;
                }
                if !checked_range_ok(s_off, s_sz, data.len()) {
                    return Err("out-of-bounds Mach-O section range");
                }
                let is_dwarf = sseg == "__DWARF" || sectname.starts_with("__debug_");
                let is_sem = !is_dwarf && (sseg == "__TEXT" || sseg.starts_with("__DATA"));
                spans.push(SectionSpan {
                    name: format!("{sseg},{sectname}"),
                    offset: s_off,
                    size: s_sz,
                    is_q2_zero: is_dwarf,
                    is_q3_semantic: is_sem,
                });
            }
        }
        pos += cmdsize;
    }
    Ok(spans)
}

fn validate_binary_member(path: &str, data: &[u8]) -> Option<&'static str> {
    match detect_binary_format(path, data) {
        "elf" => parse_elf_sections(data).err(),
        "pe" => parse_pe_sections(data).err(),
        "macho" => parse_macho_sections(data, false).err(),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// Idempotent 4-Stratum Quotient Projection (1:1 Python Parity)
// ---------------------------------------------------------------------------

fn encode_utf16le(s: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len() * 2);
    for unit in s.encode_utf16() {
        out.extend_from_slice(&unit.to_le_bytes());
    }
    out
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || haystack.len() < needle.len() {
        return false;
    }
    haystack.windows(needle.len()).any(|w| w == needle)
}

fn replace_all_bytes(data: &[u8], needle: &[u8], replacement: &[u8]) -> Vec<u8> {
    let nlen = needle.len();
    if nlen == 0 || data.len() < nlen {
        return data.to_vec();
    }
    let mut out = Vec::with_capacity(data.len());
    let mut i = 0usize;
    let limit = data.len() - nlen;
    while i <= limit {
        if &data[i..i + nlen] == needle {
            out.extend_from_slice(replacement);
            i += nlen;
        } else {
            out.push(data[i]);
            i += 1;
        }
    }
    if i < data.len() {
        out.extend_from_slice(&data[i..]);
    }
    out
}

fn replace_build_prefixes(data: &[u8], build_prefixes: &[String]) -> Vec<u8> {
    if data.is_empty() || build_prefixes.is_empty() {
        return data.to_vec();
    }
    let mut unique: Vec<String> = build_prefixes
        .iter()
        .filter(|p| !p.is_empty() && !BUILD_ROOT_PLACEHOLDER.contains(p.as_str()))
        .cloned()
        .collect();
    unique.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
    unique.dedup();
    if unique.is_empty() {
        return data.to_vec();
    }
    let repl_utf8 = BUILD_ROOT_PLACEHOLDER.as_bytes();
    let repl_utf16 = encode_utf16le(BUILD_ROOT_PLACEHOLDER);
    let mut out = data.to_vec();
    for p in &unique {
        let fwd = p.replace('\\', "/");
        let bwd = p.replace('/', "\\");
        let fwd_u8 = fwd.as_bytes();
        if contains_subslice(&out, fwd_u8) {
            out = replace_all_bytes(&out, fwd_u8, repl_utf8);
        }
        if bwd != fwd {
            let bwd_u8 = bwd.as_bytes();
            if contains_subslice(&out, bwd_u8) {
                out = replace_all_bytes(&out, bwd_u8, repl_utf8);
            }
        }
        let fwd_u16 = encode_utf16le(&fwd);
        if contains_subslice(&out, &fwd_u16) {
            out = replace_all_bytes(&out, &fwd_u16, &repl_utf16);
        }
        if bwd != fwd {
            let bwd_u16 = encode_utf16le(&bwd);
            if contains_subslice(&out, &bwd_u16) {
                out = replace_all_bytes(&out, &bwd_u16, &repl_utf16);
            }
        }
    }
    out
}

// Tolerant RFC 8259 JSON parser/serializer supporting ints & floats for Conda info/*.json.
#[derive(Clone, Debug)]
enum FlexJson {
    Null,
    Bool(bool),
    Num(String),
    Str(String),
    Arr(Vec<FlexJson>),
    Obj(BTreeMap<String, FlexJson>),
}

struct FlexParser<'a> {
    b: &'a [u8],
    pos: usize,
    depth: usize,
}

impl<'a> FlexParser<'a> {
    fn parse(input: &'a str) -> Result<FlexJson, ()> {
        let mut p = Self {
            b: input.as_bytes(),
            pos: 0,
            depth: 0,
        };
        let v = p.val()?;
        p.ws();
        if p.pos != p.b.len() {
            return Err(());
        }
        Ok(v)
    }

    fn ws(&mut self) {
        while self.pos < self.b.len() && matches!(self.b[self.pos], b' ' | b'\t' | b'\n' | b'\r') {
            self.pos += 1;
        }
    }

    fn val(&mut self) -> Result<FlexJson, ()> {
        if self.depth > 64 {
            return Err(());
        }
        self.ws();
        let ch = *self.b.get(self.pos).ok_or(())?;
        match ch {
            b'{' => self.obj(),
            b'[' => self.arr(),
            b'"' => self.parse_str().map(FlexJson::Str),
            b't' => self.lit(b"true").map(|()| FlexJson::Bool(true)),
            b'f' => self.lit(b"false").map(|()| FlexJson::Bool(false)),
            b'n' => self.lit(b"null").map(|()| FlexJson::Null),
            b'-' | b'0'..=b'9' => self.num(),
            _ => Err(()),
        }
    }

    fn lit(&mut self, expected: &[u8]) -> Result<(), ()> {
        if self.b.get(self.pos..self.pos + expected.len()) == Some(expected) {
            self.pos += expected.len();
            Ok(())
        } else {
            Err(())
        }
    }

    fn num(&mut self) -> Result<FlexJson, ()> {
        let start = self.pos;
        if self.b.get(self.pos) == Some(&b'-') {
            self.pos += 1;
        }
        let d0 = self.pos;
        while self.pos < self.b.len() && self.b[self.pos].is_ascii_digit() {
            self.pos += 1;
        }
        if self.pos == d0 {
            return Err(());
        }
        if self.b.get(self.pos) == Some(&b'.') {
            self.pos += 1;
            let f0 = self.pos;
            while self.pos < self.b.len() && self.b[self.pos].is_ascii_digit() {
                self.pos += 1;
            }
            if self.pos == f0 {
                return Err(());
            }
        }
        if matches!(self.b.get(self.pos), Some(b'e' | b'E')) {
            self.pos += 1;
            if matches!(self.b.get(self.pos), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            let e0 = self.pos;
            while self.pos < self.b.len() && self.b[self.pos].is_ascii_digit() {
                self.pos += 1;
            }
            if self.pos == e0 {
                return Err(());
            }
        }
        let raw = std::str::from_utf8(&self.b[start..self.pos]).map_err(|_| ())?;
        Ok(FlexJson::Num(raw.to_string()))
    }

    fn read_hex4(&mut self) -> Result<u32, ()> {
        let sl = self.b.get(self.pos..self.pos + 4).ok_or(())?;
        let s = std::str::from_utf8(sl).map_err(|_| ())?;
        self.pos += 4;
        u32::from_str_radix(s, 16).map_err(|_| ())
    }

    fn parse_str(&mut self) -> Result<String, ()> {
        self.pos += 1;
        let mut out = String::new();
        while self.pos < self.b.len() {
            let b = self.b[self.pos];
            if b == b'"' {
                self.pos += 1;
                return Ok(out);
            }
            if b == b'\\' {
                self.pos += 1;
                let esc = *self.b.get(self.pos).ok_or(())?;
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\x08'),
                    b'f' => out.push('\x0c'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        let code = self.read_hex4()?;
                        if (0xD800..=0xDBFF).contains(&code) {
                            if self.b.get(self.pos..self.pos + 2) != Some(b"\\u") {
                                return Err(());
                            }
                            self.pos += 2;
                            let lo = self.read_hex4()?;
                            if !(0xDC00..=0xDFFF).contains(&lo) {
                                return Err(());
                            }
                            let full = 0x10000 + (((code - 0xD800) << 10) | (lo - 0xDC00));
                            out.push(char::from_u32(full).ok_or(())?);
                        } else {
                            out.push(char::from_u32(code).ok_or(())?);
                        }
                    }
                    _ => return Err(()),
                }
            } else if b < 0x80 {
                out.push(b as char);
                self.pos += 1;
            } else {
                let width = match b {
                    0xC0..=0xDF => 2,
                    0xE0..=0xEF => 3,
                    0xF0..=0xF7 => 4,
                    _ => return Err(()),
                };
                let sl = self.b.get(self.pos..self.pos + width).ok_or(())?;
                let s = std::str::from_utf8(sl).map_err(|_| ())?;
                let ch = s.chars().next().ok_or(())?;
                out.push(ch);
                self.pos += width;
            }
        }
        Err(())
    }

    fn arr(&mut self) -> Result<FlexJson, ()> {
        self.depth += 1;
        self.pos += 1;
        let mut items = Vec::new();
        self.ws();
        if self.b.get(self.pos) == Some(&b']') {
            self.pos += 1;
            self.depth -= 1;
            return Ok(FlexJson::Arr(items));
        }
        loop {
            items.push(self.val()?);
            self.ws();
            match self.b.get(self.pos) {
                Some(&b',') => self.pos += 1,
                Some(&b']') => {
                    self.pos += 1;
                    self.depth -= 1;
                    return Ok(FlexJson::Arr(items));
                }
                _ => return Err(()),
            }
        }
    }

    fn obj(&mut self) -> Result<FlexJson, ()> {
        self.depth += 1;
        self.pos += 1;
        let mut map = BTreeMap::new();
        self.ws();
        if self.b.get(self.pos) == Some(&b'}') {
            self.pos += 1;
            self.depth -= 1;
            return Ok(FlexJson::Obj(map));
        }
        loop {
            self.ws();
            if self.b.get(self.pos) != Some(&b'"') {
                return Err(());
            }
            let key = self.parse_str()?;
            self.ws();
            if self.b.get(self.pos) != Some(&b':') {
                return Err(());
            }
            self.pos += 1;
            let v = self.val()?;
            map.insert(key, v);
            self.ws();
            match self.b.get(self.pos) {
                Some(&b',') => self.pos += 1,
                Some(&b'}') => {
                    self.pos += 1;
                    self.depth -= 1;
                    return Ok(FlexJson::Obj(map));
                }
                _ => return Err(()),
            }
        }
    }
}

fn strip_volatile_timestamps(v: FlexJson) -> FlexJson {
    match v {
        FlexJson::Obj(map) => {
            let mut out = BTreeMap::new();
            for (k, val) in map {
                if k != "timestamp" && k != "_timestamp" {
                    out.insert(k, strip_volatile_timestamps(val));
                }
            }
            FlexJson::Obj(out)
        }
        FlexJson::Arr(items) => {
            FlexJson::Arr(items.into_iter().map(strip_volatile_timestamps).collect())
        }
        other => other,
    }
}

fn flex_to_canonical_json(v: &FlexJson) -> String {
    match v {
        FlexJson::Null => "null".to_string(),
        FlexJson::Bool(b) => if *b { "true" } else { "false" }.to_string(),
        FlexJson::Num(s) => s.clone(),
        FlexJson::Str(s) => json_escape(s),
        FlexJson::Arr(items) => {
            let parts: Vec<String> = items.iter().map(flex_to_canonical_json).collect();
            format!("[{}]", parts.join(","))
        }
        FlexJson::Obj(map) => {
            let parts: Vec<String> = map
                .iter()
                .map(|(k, val)| format!("{}:{}", json_escape(k), flex_to_canonical_json(val)))
                .collect();
            format!("{{{}}}", parts.join(","))
        }
    }
}

fn normalize_conda_json_q3(data: &[u8]) -> Vec<u8> {
    let Ok(txt) = std::str::from_utf8(data) else {
        return data.to_vec();
    };
    let Ok(parsed) = FlexParser::parse(txt) else {
        return data.to_vec();
    };
    let cleaned = strip_volatile_timestamps(parsed);
    flex_to_canonical_json(&cleaned).into_bytes()
}

fn zero_binary_q2_in_place(
    data: &[u8],
    member_path: &str,
    ignore_code_signatures: bool,
) -> Vec<u8> {
    let fmt = detect_binary_format(member_path, data);
    if fmt.is_empty() {
        return data.to_vec();
    }
    let repl_u8 = BUILD_ROOT_PLACEHOLDER.as_bytes();
    let repl_u16 = encode_utf16le(BUILD_ROOT_PLACEHOLDER);
    if contains_subslice(data, repl_u8) || contains_subslice(data, &repl_u16) {
        return data.to_vec();
    }
    let mut buf = data.to_vec();
    match fmt {
        "elf" => {
            if let Ok(spans) = parse_elf_sections(data) {
                for sp in spans {
                    if sp.is_q2_zero {
                        if let Some(sl) = buf.get_mut(sp.offset..sp.offset + sp.size) {
                            sl.fill(0);
                        }
                    }
                }
            }
        }
        "pe" => {
            if let Ok((q2_fields, _)) = parse_pe_sections(data) {
                for (_, off, sz) in q2_fields {
                    if let Some(sl) = buf.get_mut(off..off + sz) {
                        sl.fill(0);
                    }
                }
            }
        }
        "macho" => {
            if let Ok(spans) = parse_macho_sections(data, ignore_code_signatures) {
                for sp in spans {
                    if sp.is_q2_zero {
                        if let Some(sl) = buf.get_mut(sp.offset..sp.offset + sp.size) {
                            sl.fill(0);
                        }
                    }
                }
            }
        }
        _ => {}
    }
    buf
}

#[allow(clippy::type_complexity)]
fn extract_q3_semantic_sections(
    data: &[u8],
    member_path: &str,
    build_prefixes: &[String],
    ignore_code_signatures: bool,
) -> Option<(&'static str, Vec<(String, usize, Vec<u8>)>)> {
    let fmt = detect_binary_format(member_path, data);
    if fmt.is_empty() {
        return None;
    }
    let (tag, spans) = match fmt {
        "elf" => ("PROBATIO_Q3_ELF", parse_elf_sections(data).ok()?),
        "pe" => ("PROBATIO_Q3_PE", parse_pe_sections(data).ok()?.1),
        "macho" => (
            "PROBATIO_Q3_MACHO",
            parse_macho_sections(data, ignore_code_signatures).ok()?,
        ),
        _ => return None,
    };
    let mut sections = Vec::new();
    for sp in spans {
        if sp.is_q3_semantic {
            if let Some(slice) = data.get(sp.offset..sp.offset + sp.size) {
                let norm = replace_build_prefixes(slice, build_prefixes);
                sections.push((sp.name, sp.offset, norm));
            }
        }
    }
    Some((tag, sections))
}

pub fn project_quotient_stratum(
    data: &[u8],
    stratum: &str,
    build_prefixes: &[String],
    ignore_code_signatures: bool,
    member_path: &str,
) -> Result<Vec<u8>, &'static str> {
    match stratum {
        "Q0" | "Q1" => Ok(data.to_vec()),
        "Q2" => {
            let norm_path = strip_dot_slash(member_path);
            let low_path = norm_path.to_ascii_lowercase();
            if low_path.ends_with(".pyc") && data.len() >= 16 {
                let mut out = Vec::with_capacity(data.len());
                out.extend_from_slice(&data[0..4]);
                out.extend_from_slice(&[0u8; 12]);
                let body = replace_build_prefixes(&data[16..], build_prefixes);
                out.extend_from_slice(&body);
                return Ok(out);
            }
            let zeroed = zero_binary_q2_in_place(data, norm_path, ignore_code_signatures);
            Ok(replace_build_prefixes(&zeroed, build_prefixes))
        }
        "Q3" => {
            let norm_path = strip_dot_slash(member_path);
            if let Some((tag, sections)) = extract_q3_semantic_sections(
                data,
                norm_path,
                build_prefixes,
                ignore_code_signatures,
            ) {
                let mut rows: Vec<(String, String)> = sections
                    .iter()
                    .map(|(name, _, bytes)| (name.clone(), sha256_hex(bytes)))
                    .collect();
                rows.sort();
                let mut out = format!("{tag}\n");
                for (name, dig) in rows {
                    out.push_str(&format!("{name}:{dig}\n"));
                }
                return Ok(out.into_bytes());
            }
            let q2_bytes = project_quotient_stratum(
                data,
                "Q2",
                build_prefixes,
                ignore_code_signatures,
                norm_path,
            )?;
            if is_conda_volatile_json(norm_path) {
                return Ok(normalize_conda_json_q3(&q2_bytes));
            }
            Ok(q2_bytes)
        }
        _ => Err("unsupported stratum"),
    }
}

// ---------------------------------------------------------------------------
// Balanced Binary SHA-256 Merkle Tree & O(log2 N) Top-Down Bisection
// ---------------------------------------------------------------------------

fn norm_mode(kind: &str, mode: i64) -> i64 {
    if kind == "symlink" {
        0o777
    } else if (mode & 0o111) != 0 {
        0o755
    } else {
        0o644
    }
}

fn build_merkle_rec(leaves: &[String], lo: usize, hi: usize) -> MerkleNode {
    if hi - lo == 1 {
        return MerkleNode {
            digest: leaves[lo].clone(),
            left: None,
            right: None,
            leaf_idx: Some(lo),
        };
    }
    let mid = lo + (hi - lo) / 2;
    let left_n = build_merkle_rec(leaves, lo, mid);
    let right_n = build_merkle_rec(leaves, mid, hi);
    let digest = sha256_hex(format!("NODE:{}:{}\n", left_n.digest, right_n.digest).as_bytes());
    MerkleNode {
        digest,
        left: Some(Box::new(left_n)),
        right: Some(Box::new(right_n)),
        leaf_idx: None,
    }
}

fn build_merkle_tree(leaves: &[String], stratum: &str) -> MerkleNode {
    if leaves.is_empty() {
        return MerkleNode {
            digest: sha256_hex(format!("EMPTY:{stratum}\n").as_bytes()),
            left: None,
            right: None,
            leaf_idx: None,
        };
    }
    build_merkle_rec(leaves, 0, leaves.len())
}

fn bisect_merkle(left_root: &MerkleNode, right_root: &MerkleNode) -> (Option<usize>, usize) {
    if left_root.digest == right_root.digest {
        return (None, 0);
    }
    let mut steps = 0usize;
    let mut cur_l = left_root;
    let mut cur_r = right_root;
    while cur_l.leaf_idx.is_none() {
        steps += 1;
        let (Some(ll), Some(lr), Some(rl), Some(rr)) = (
            cur_l.left.as_deref(),
            cur_l.right.as_deref(),
            cur_r.left.as_deref(),
            cur_r.right.as_deref(),
        ) else {
            break;
        };
        if ll.digest != rl.digest {
            cur_l = ll;
            cur_r = rl;
        } else {
            cur_l = lr;
            cur_r = rr;
        }
    }
    steps += 1;
    (cur_l.leaf_idx, steps)
}

fn first_diff_offset(a: &[u8], b: &[u8]) -> Option<usize> {
    let limit = a.len().min(b.len());
    for i in 0..limit {
        if a[i] != b[i] {
            return Some(i);
        }
    }
    if a.len() != b.len() {
        Some(limit)
    } else {
        None
    }
}

fn member_leaf_digest(
    stratum: &str,
    path: &str,
    member: Option<&BuildMember>,
    proj_bytes: &[u8],
) -> (String, String) {
    let Some(m) = member else {
        return (
            sha256_hex(format!("ABSENT:{stratum}:{path}\n").as_bytes()),
            String::new(),
        );
    };
    let content_sha = if m.kind == "file" {
        sha256_hex(proj_bytes)
    } else {
        sha256_hex(&[])
    };
    let nm = norm_mode(&m.kind, m.mode);
    let leaf = sha256_hex(
        format!(
            "LEAF:{stratum}:{path}:{}:{nm:o}:{}:{content_sha}\n",
            m.kind, m.link_target
        )
        .as_bytes(),
    );
    (leaf, content_sha)
}

type MemberSortKey = (String, String, i64, String, String);
type Q2CacheEntry = (Vec<u8>, Vec<u8>, Vec<String>, Vec<String>);

fn align_members<'a>(
    left_members: &'a [BuildMember],
    right_members: &'a [BuildMember],
) -> Vec<(String, Option<&'a BuildMember>, Option<&'a BuildMember>)> {
    fn group<'b>(items: &'b [BuildMember]) -> BTreeMap<(String, usize), &'b BuildMember> {
        let mut sorted: Vec<(MemberSortKey, &'b BuildMember)> = items
            .iter()
            .map(|m| {
                (
                    (
                        m.path.clone(),
                        m.kind.clone(),
                        norm_mode(&m.kind, m.mode),
                        m.link_target.clone(),
                        sha256_hex(&m.data),
                    ),
                    m,
                )
            })
            .collect();
        sorted.sort_by(|a, b| a.0.cmp(&b.0));
        let mut counts: BTreeMap<String, usize> = BTreeMap::new();
        let mut out = BTreeMap::new();
        for (_, m) in sorted {
            let entry = counts.entry(m.path.clone()).or_insert(0);
            let occ = *entry;
            *entry += 1;
            out.insert((m.path.clone(), occ), m);
        }
        out
    }

    let lmap = group(left_members);
    let rmap = group(right_members);
    let mut all_keys: BTreeSet<(String, usize)> = BTreeSet::new();
    for k in lmap.keys() {
        all_keys.insert(k.clone());
    }
    for k in rmap.keys() {
        all_keys.insert(k.clone());
    }
    all_keys
        .into_iter()
        .map(|k| {
            let path = k.0.clone();
            let lm = lmap.get(&k).copied();
            let rm = rmap.get(&k).copied();
            (path, lm, rm)
        })
        .collect()
}

fn classify_q1_to_q2_diff(
    path: &str,
    lm: &BuildMember,
    rm: &BuildMember,
    ignore_code_signatures: bool,
) -> (String, String, Option<usize>) {
    let off = first_diff_offset(&lm.data, &rm.data);
    if path.to_ascii_lowercase().ends_with(".pyc")
        && lm.data.len() >= 16
        && rm.data.len() >= 16
        && lm.data[..4] == rm.data[..4]
        && lm.data[16..] == rm.data[16..]
    {
        return (
            "PYC_HEADER_TIMESTAMP_OR_HASH".to_string(),
            "pyc_header".to_string(),
            off,
        );
    }
    let fmt = detect_binary_format(path, &lm.data);
    if fmt == "elf" && detect_binary_format(path, &rm.data) == "elf" {
        if let (Ok(spans), Some(o)) = (parse_elf_sections(&lm.data), off) {
            for sp in spans {
                if sp.is_q2_zero && o >= sp.offset && o < sp.offset + sp.size {
                    let cause = if sp.name == ".note.gnu.build-id" {
                        "ELF_BUILD_ID"
                    } else if sp.name == ".comment" {
                        "ELF_COMPILER_COMMENT"
                    } else {
                        "ELF_DEBUG_INFO"
                    };
                    return (cause.to_string(), sp.name, off);
                }
            }
        }
        return ("BUILD_PREFIX_EMBEDDED".to_string(), String::new(), off);
    }
    if fmt == "pe" && detect_binary_format(path, &rm.data) == "pe" {
        if let (Ok((q2_fields, _)), Some(o)) = (parse_pe_sections(&lm.data), off) {
            for (fname, foff, fsz) in q2_fields {
                if o >= foff && o < foff + fsz {
                    let cause = if fname == "coff_timestamp" {
                        "PE_TIMESTAMP"
                    } else {
                        "PE_CHECKSUM"
                    };
                    return (cause.to_string(), fname.to_string(), off);
                }
            }
        }
        return ("BUILD_PREFIX_EMBEDDED".to_string(), String::new(), off);
    }
    if fmt == "macho" && detect_binary_format(path, &rm.data) == "macho" {
        if let (Ok(spans), Some(o)) = (
            parse_macho_sections(&lm.data, ignore_code_signatures),
            off,
        ) {
            for sp in spans {
                if sp.is_q2_zero && o >= sp.offset && o < sp.offset + sp.size {
                    let cause = if sp.name == "LC_UUID" {
                        "MACHO_UUID"
                    } else if sp.name == "LC_CODE_SIGNATURE" {
                        "MACHO_CODE_SIGNATURE"
                    } else {
                        "MACHO_DWARF"
                    };
                    return (cause.to_string(), sp.name, off);
                }
            }
        }
        return ("BUILD_PREFIX_EMBEDDED".to_string(), String::new(), off);
    }
    ("BUILD_PREFIX_EMBEDDED".to_string(), String::new(), off)
}

#[allow(clippy::too_many_arguments)]
fn classify_q3_semantic_diff(
    path: &str,
    lm: Option<&BuildMember>,
    rm: Option<&BuildMember>,
    q2_l: &[u8],
    q2_r: &[u8],
    prefixes_l: &[String],
    prefixes_r: &[String],
    ignore_code_signatures: bool,
) -> (String, String, Option<usize>) {
    let (Some(l), Some(r)) = (lm, rm) else {
        return ("MISSING_OR_EXTRA_MEMBER".to_string(), String::new(), None);
    };
    if l.kind != r.kind
        || norm_mode(&l.kind, l.mode) != norm_mode(&r.kind, r.mode)
        || l.link_target != r.link_target
    {
        return (
            "MEMBER_METADATA_SEMANTIC_DIFF".to_string(),
            String::new(),
            None,
        );
    }
    let sem_l = extract_q3_semantic_sections(&l.data, path, prefixes_l, ignore_code_signatures);
    let sem_r = extract_q3_semantic_sections(&r.data, path, prefixes_r, ignore_code_signatures);
    if let (Some((_, secs_l)), Some((_, secs_r))) = (sem_l, sem_r) {
        let mut map_l: BTreeMap<String, (usize, Vec<u8>)> = BTreeMap::new();
        for (name, off, bytes) in secs_l {
            map_l.entry(name).or_insert((off, bytes));
        }
        let mut map_r: BTreeMap<String, (usize, Vec<u8>)> = BTreeMap::new();
        for (name, off, bytes) in secs_r {
            map_r.entry(name).or_insert((off, bytes));
        }
        let mut names: BTreeSet<String> = BTreeSet::new();
        for k in map_l.keys() {
            names.insert(k.clone());
        }
        for k in map_r.keys() {
            names.insert(k.clone());
        }
        for sname in names {
            match (map_l.get(&sname), map_r.get(&sname)) {
                (Some((off_l, bl)), Some((_, br))) => {
                    if bl != br {
                        let rel = first_diff_offset(bl, br).unwrap_or(0);
                        return (
                            "BINARY_SEMANTIC_CODE_OR_DATA".to_string(),
                            sname,
                            Some(off_l.saturating_add(rel)),
                        );
                    }
                }
                _ => {
                    return ("BINARY_SEMANTIC_CODE_OR_DATA".to_string(), sname, Some(0));
                }
            }
        }
        return (
            "BINARY_SEMANTIC_CODE_OR_DATA".to_string(),
            String::new(),
            first_diff_offset(q2_l, q2_r),
        );
    }
    if path.to_ascii_lowercase().ends_with(".pyc") {
        return (
            "PYC_BYTECODE_DIVERGENCE".to_string(),
            "pyc_bytecode".to_string(),
            first_diff_offset(q2_l, q2_r),
        );
    }
    (
        "SEMANTIC_CONTENT_DIVERGENCE".to_string(),
        String::new(),
        first_diff_offset(q2_l, q2_r),
    )
}

fn classify_q0_container_diff(
    left_raw: &[BuildMember],
    right_raw: &[BuildMember],
) -> (String, String) {
    if left_raw.len() != right_raw.len() {
        return ("CONTAINER_COMPRESSION_OR_HEADER".to_string(), String::new());
    }
    for (lm, rm) in left_raw.iter().zip(right_raw.iter()) {
        if lm.path != rm.path {
            return ("CONTAINER_ENTRY_ORDER".to_string(), lm.path.clone());
        }
    }
    for (lm, rm) in left_raw.iter().zip(right_raw.iter()) {
        if lm.mtime != rm.mtime {
            return ("CONTAINER_MTIME".to_string(), lm.path.clone());
        }
        if lm.uid != rm.uid || lm.gid != rm.gid {
            return ("CONTAINER_UID_GID".to_string(), lm.path.clone());
        }
        if (lm.mode & 0o7777) != (rm.mode & 0o7777) {
            return ("CONTAINER_MODE".to_string(), lm.path.clone());
        }
    }
    ("CONTAINER_COMPRESSION_OR_HEADER".to_string(), String::new())
}

// ---------------------------------------------------------------------------
// Receipt Helpers, Input Normalization, & Archive / Arena Loaders
// ---------------------------------------------------------------------------

fn error_json(msg: &str) -> JsonVal {
    let mut m = BTreeMap::new();
    m.insert("ok".to_string(), JsonVal::Bool(false));
    m.insert("error".to_string(), JsonVal::Str(msg.to_string()));
    JsonVal::Obj(m)
}

fn canonical_member_summary(m: &BuildMember) -> JsonVal {
    let mut mo = BTreeMap::new();
    mo.insert("data_sha256".to_string(), JsonVal::Str(sha256_hex(&m.data)));
    mo.insert("gid".to_string(), JsonVal::Int(m.gid));
    mo.insert("kind".to_string(), JsonVal::Str(m.kind.clone()));
    mo.insert(
        "link_target".to_string(),
        JsonVal::Str(m.link_target.clone()),
    );
    mo.insert("mode".to_string(), JsonVal::Int(m.mode & 0o7777));
    mo.insert("mtime".to_string(), JsonVal::Int(m.mtime));
    mo.insert("path".to_string(), JsonVal::Str(m.path.clone()));
    mo.insert(
        "placeholders".to_string(),
        JsonVal::Arr(m.placeholders.iter().cloned().map(JsonVal::Str).collect()),
    );
    mo.insert("uid".to_string(), JsonVal::Int(m.uid));
    JsonVal::Obj(mo)
}

fn compute_dict_raw_sha256(members: &[BuildMember]) -> String {
    let arr: Vec<JsonVal> = members
        .iter()
        .map(|m| {
            let mut mo = BTreeMap::new();
            mo.insert("data_sha256".to_string(), JsonVal::Str(sha256_hex(&m.data)));
            mo.insert("gid".to_string(), JsonVal::Int(m.gid));
            mo.insert("kind".to_string(), JsonVal::Str(m.kind.clone()));
            mo.insert(
                "link_target".to_string(),
                JsonVal::Str(m.link_target.clone()),
            );
            mo.insert("mode".to_string(), JsonVal::Int(m.mode & 0o7777));
            mo.insert("mtime".to_string(), JsonVal::Int(m.mtime));
            mo.insert("path".to_string(), JsonVal::Str(m.path.clone()));
            mo.insert("uid".to_string(), JsonVal::Int(m.uid));
            JsonVal::Obj(mo)
        })
        .collect();
    sha256_hex(to_canonical_json(&JsonVal::Arr(arr)).as_bytes())
}

fn compute_bisect_input_sha256(
    policy: &str,
    build_prefixes: &[String],
    ignore_code_signatures: bool,
    raw_sha256_left: &str,
    raw_sha256_right: &str,
    left_members: Option<&[BuildMember]>,
    right_members: Option<&[BuildMember]>,
) -> String {
    let mut root = BTreeMap::new();
    root.insert("cmd".to_string(), JsonVal::Str("bisect_builds".to_string()));
    root.insert("policy".to_string(), JsonVal::Str(policy.to_string()));
    root.insert(
        "build_prefixes".to_string(),
        JsonVal::Arr(build_prefixes.iter().cloned().map(JsonVal::Str).collect()),
    );
    root.insert(
        "ignore_code_signatures".to_string(),
        JsonVal::Bool(ignore_code_signatures),
    );
    root.insert(
        "raw_sha256_left".to_string(),
        JsonVal::Str(raw_sha256_left.to_string()),
    );
    root.insert(
        "raw_sha256_right".to_string(),
        JsonVal::Str(raw_sha256_right.to_string()),
    );
    if let (Some(lm), Some(rm)) = (left_members, right_members) {
        root.insert(
            "left_members".to_string(),
            JsonVal::Arr(lm.iter().map(canonical_member_summary).collect()),
        );
        root.insert(
            "right_members".to_string(),
            JsonVal::Arr(rm.iter().map(canonical_member_summary).collect()),
        );
    }
    sha256_hex(to_canonical_json(&JsonVal::Obj(root)).as_bytes())
}

fn finalize_bisect_obj(mut out: BTreeMap<String, JsonVal>) -> JsonVal {
    out.insert("ok".to_string(), JsonVal::Bool(true));
    let canonical = to_canonical_json(&JsonVal::Obj(out.clone()));
    let receipt = sha256_hex(canonical.as_bytes());
    out.insert("receipt_sha256".to_string(), JsonVal::Str(receipt));
    JsonVal::Obj(out)
}

fn empty_merkle_roots_json() -> JsonVal {
    let mut mr = BTreeMap::new();
    for s in ["Q1", "Q2", "Q3"] {
        let mut pair = BTreeMap::new();
        pair.insert("left".to_string(), JsonVal::Str(String::new()));
        pair.insert("right".to_string(), JsonVal::Str(String::new()));
        mr.insert(s.to_string(), JsonVal::Obj(pair));
    }
    JsonVal::Obj(mr)
}

#[allow(clippy::too_many_arguments)]
fn make_bisect_error_resp(
    policy: &str,
    build_prefixes: &[String],
    ignore_code_signatures: bool,
    raw_sha256_left: &str,
    raw_sha256_right: &str,
    reason_code: &str,
    witness: BTreeMap<String, JsonVal>,
    left_members: Option<&[BuildMember]>,
    right_members: Option<&[BuildMember]>,
) -> JsonVal {
    let inp_sha = compute_bisect_input_sha256(
        policy,
        build_prefixes,
        ignore_code_signatures,
        raw_sha256_left,
        raw_sha256_right,
        left_members,
        right_members,
    );
    let member_str = match witness.get("member") {
        Some(JsonVal::Str(s)) => s.clone(),
        _ => String::new(),
    };
    let mut out = BTreeMap::new();
    out.insert(
        "schema_version".to_string(),
        JsonVal::Str(RECEIPT_SCHEMA_VERSION.to_string()),
    );
    out.insert("input_sha256".to_string(), JsonVal::Str(inp_sha));
    out.insert("policy".to_string(), JsonVal::Str(policy.to_string()));
    out.insert("verdict".to_string(), JsonVal::Str("BLACK".to_string()));
    out.insert(
        "reason_code".to_string(),
        JsonVal::Str(reason_code.to_string()),
    );
    out.insert(
        "raw_sha256_left".to_string(),
        JsonVal::Str(raw_sha256_left.to_string()),
    );
    out.insert(
        "raw_sha256_right".to_string(),
        JsonVal::Str(raw_sha256_right.to_string()),
    );
    out.insert("merkle_roots".to_string(), empty_merkle_roots_json());
    out.insert(
        "equivalent_at_stratum".to_string(),
        JsonVal::Str("NONE".to_string()),
    );
    out.insert(
        "divergence_stratum".to_string(),
        JsonVal::Str("Q0".to_string()),
    );
    out.insert(
        "cause_class".to_string(),
        JsonVal::Str(reason_code.to_string()),
    );
    out.insert("member_path".to_string(), JsonVal::Str(member_str));
    out.insert("section_name".to_string(), JsonVal::Str(String::new()));
    out.insert("first_divergent_offset".to_string(), JsonVal::Null);
    out.insert("bisection_steps".to_string(), JsonVal::Int(0));
    out.insert(
        "left_member_sha256".to_string(),
        JsonVal::Str(String::new()),
    );
    out.insert(
        "right_member_sha256".to_string(),
        JsonVal::Str(String::new()),
    );
    out.insert(
        "member_count_left".to_string(),
        JsonVal::Int(left_members.map_or(0, |m| m.len() as i64)),
    );
    out.insert(
        "member_count_right".to_string(),
        JsonVal::Int(right_members.map_or(0, |m| m.len() as i64)),
    );
    out.insert("witness".to_string(), JsonVal::Obj(witness));
    finalize_bisect_obj(out)
}

fn shlex_split_simple(line: &str) -> Vec<String> {
    let mut parts = Vec::new();
    let mut cur = String::new();
    let mut in_token = false;
    let mut quote: Option<char> = None;
    let mut chars = line.chars();
    while let Some(ch) = chars.next() {
        match quote {
            Some(q) => {
                if ch == q {
                    quote = None;
                } else if q == '"' && ch == '\\' {
                    if let Some(next_ch) = chars.next() {
                        cur.push(next_ch);
                    }
                } else {
                    cur.push(ch);
                }
            }
            None => {
                if ch.is_whitespace() {
                    if in_token {
                        parts.push(std::mem::take(&mut cur));
                        in_token = false;
                    }
                } else if ch == '\'' || ch == '"' {
                    quote = Some(ch);
                    in_token = true;
                } else if ch == '\\' {
                    in_token = true;
                    if let Some(next_ch) = chars.next() {
                        cur.push(next_ch);
                    }
                } else {
                    in_token = true;
                    cur.push(ch);
                }
            }
        }
    }
    if in_token {
        parts.push(cur);
    }
    parts
}

fn placeholders_from_conda_meta(meta: &CondaMeta) -> BTreeMap<String, Vec<String>> {
    let mut out = meta.paths_placeholders.clone();
    if !meta.has_prefix.is_empty() {
        for raw_line in meta.has_prefix.lines() {
            let line = raw_line.trim();
            if line.is_empty() {
                continue;
            }
            let parts = shlex_split_simple(line);
            if parts.len() >= 3 {
                out.entry(strip_dot_slash(&parts[2]).to_string())
                    .or_default()
                    .push(parts[0].clone());
            } else if parts.len() == 1 {
                out.entry(strip_dot_slash(&parts[0]).to_string())
                    .or_default()
                    .push("/opt/anaconda1anaconda2anaconda3".to_string());
            }
        }
    }
    for vals in out.values_mut() {
        let mut seen: BTreeSet<String> = BTreeSet::new();
        vals.retain(|p| !p.is_empty() && seen.insert(p.clone()));
        vals.sort();
    }
    out
}

fn tar_cstr_q(field: &[u8]) -> String {
    let end = field.iter().position(|&b| b == 0).unwrap_or(field.len());
    String::from_utf8_lossy(&field[..end]).into_owned()
}

fn tar_octal_or_base256(field: &[u8]) -> i64 {
    if field.is_empty() {
        return 0;
    }
    if (field[0] & 0x80) != 0 {
        let neg = (field[0] & 0x40) != 0;
        let mut val: i128 = if neg { -1 } else { 0 };
        for (idx, &b) in field.iter().enumerate() {
            let byte = if idx == 0 {
                if neg { b | 0x80 } else { b & 0x7F }
            } else {
                b
            };
            val = (val << 8) | (byte as i128);
        }
        return val.clamp(i64::MIN as i128, i64::MAX as i128) as i64;
    }
    let s = tar_cstr_q(field);
    let trimmed = s.trim_matches(|c: char| c == ' ' || c == '\0');
    if trimmed.is_empty() {
        return 0;
    }
    i64::from_str_radix(trimmed, 8).unwrap_or(0)
}

fn parse_pax_records_q(body: &[u8], out: &mut BTreeMap<String, String>) {
    let mut pos = 0usize;
    while pos < body.len() {
        let Some(sp_rel) = body[pos..].iter().position(|&b| b == b' ') else {
            break;
        };
        let len_s = String::from_utf8_lossy(&body[pos..pos + sp_rel]);
        let Ok(rec_len) = len_s.parse::<usize>() else {
            break;
        };
        if rec_len == 0 || pos + rec_len > body.len() {
            break;
        }
        let rec = &body[pos + sp_rel + 1..pos + rec_len];
        let rec = rec.strip_suffix(b"\n").unwrap_or(rec);
        if let Some(eq) = rec.iter().position(|&b| b == b'=') {
            let k = String::from_utf8_lossy(&rec[..eq]).into_owned();
            let v = String::from_utf8_lossy(&rec[eq + 1..]).into_owned();
            out.insert(k, v);
        }
        pos += rec_len;
    }
}

fn parse_tar_info_members_q(
    raw_blob: &[u8],
    max_archive_bytes: usize,
    max_expansion_ratio: usize,
    only_info_prefix: bool,
) -> Vec<BuildMember> {
    let decomp_opt = if is_zstd_frame(raw_blob) {
        decompress_zstd(
            raw_blob,
            max_archive_bytes,
            max_expansion_ratio,
            Some(raw_blob.len().max(1)),
        )
        .ok()
    } else if raw_blob.len() >= 2 && raw_blob[0] == 0x1F && raw_blob[1] == 0x8B {
        inflate_gzip(
            raw_blob,
            max_archive_bytes,
            max_expansion_ratio,
            raw_blob.len().max(1),
        )
        .ok()
    } else {
        None
    };
    let tar_buf: &[u8] = decomp_opt.as_deref().unwrap_or(raw_blob);
    let mut out = Vec::new();
    let mut pos = 0usize;
    let mut global_pax: BTreeMap<String, String> = BTreeMap::new();
    let mut next_pax: BTreeMap<String, String> = BTreeMap::new();
    let mut gnu_longname: Option<String> = None;
    let mut gnu_longlink: Option<String> = None;

    while pos + 512 <= tar_buf.len() {
        let hdr = &tar_buf[pos..pos + 512];
        pos += 512;
        if hdr.iter().all(|&b| b == 0) {
            break;
        }
        let typeflag = hdr[156];
        let mut size_i = tar_octal_or_base256(&hdr[124..136]).max(0);
        if let Some(sz) = next_pax.get("size").or_else(|| global_pax.get("size")) {
            if let Ok(v) = sz.parse::<i64>() {
                size_i = v.max(0);
            }
        }
        let size = size_i as usize;
        let Some(body_end) = pos.checked_add(size) else {
            break;
        };
        if body_end > tar_buf.len() {
            break;
        }
        let body = &tar_buf[pos..body_end];
        let padded = (size + 511) & !511;
        pos = pos.saturating_add(padded);

        match typeflag {
            b'g' => {
                parse_pax_records_q(body, &mut global_pax);
                continue;
            }
            b'x' => {
                parse_pax_records_q(body, &mut next_pax);
                continue;
            }
            b'L' => {
                let s = String::from_utf8_lossy(body)
                    .trim_end_matches('\0')
                    .to_string();
                gnu_longname = Some(s);
                continue;
            }
            b'K' => {
                let s = String::from_utf8_lossy(body)
                    .trim_end_matches('\0')
                    .to_string();
                gnu_longlink = Some(s);
                continue;
            }
            _ => {}
        }

        let mut name = tar_cstr_q(&hdr[0..100]);
        if hdr[257..262] == *b"ustar" {
            let prefix = tar_cstr_q(&hdr[345..500]);
            if !prefix.is_empty() {
                name = format!("{prefix}/{name}");
            }
        }
        let mut linkname = tar_cstr_q(&hdr[157..257]);
        let mode_i = tar_octal_or_base256(&hdr[100..108]);
        let mut uid_i = tar_octal_or_base256(&hdr[108..116]);
        let mut gid_i = tar_octal_or_base256(&hdr[116..124]);
        let mut mtime_i = tar_octal_or_base256(&hdr[136..148]);
        if let Some(ln) = gnu_longname.take() {
            name = ln;
        }
        if let Some(ll) = gnu_longlink.take() {
            linkname = ll;
        }
        if let Some(p) = next_pax.get("path").or_else(|| global_pax.get("path")) {
            name = p.clone();
        }
        if let Some(lp) = next_pax
            .get("linkpath")
            .or_else(|| global_pax.get("linkpath"))
        {
            linkname = lp.clone();
        }
        if let Some(mt) = next_pax.get("mtime").or_else(|| global_pax.get("mtime")) {
            if let Ok(v) = mt.split('.').next().unwrap_or(mt).parse::<i64>() {
                mtime_i = v;
            }
        }
        if let Some(u) = next_pax.get("uid").or_else(|| global_pax.get("uid")) {
            if let Ok(v) = u.parse::<i64>() {
                uid_i = v;
            }
        }
        if let Some(g) = next_pax.get("gid").or_else(|| global_pax.get("gid")) {
            if let Ok(v) = g.parse::<i64>() {
                gid_i = v;
            }
        }
        next_pax.clear();

        let is_dir =
            typeflag == b'5' || ((typeflag == b'0' || typeflag == 0) && name.ends_with('/'));
        if is_dir {
            continue;
        }
        let norm = strip_dot_slash(&name).to_string();
        if only_info_prefix && !norm.starts_with("info/") {
            continue;
        }
        let (kind, link_target, data) = match typeflag {
            b'2' => ("symlink".to_string(), linkname, Vec::new()),
            b'1' => ("hardlink".to_string(), linkname, Vec::new()),
            _ => ("file".to_string(), String::new(), body.to_vec()),
        };
        out.push(BuildMember {
            path: norm,
            kind,
            link_target,
            mode: mode_i & 0o7777,
            uid: uid_i,
            gid: gid_i,
            mtime: mtime_i,
            data,
            placeholders: Vec::new(),
        });
    }
    out
}

fn load_conda_info_members_rs(
    path: &str,
    max_archive_bytes: usize,
    max_expansion_ratio: usize,
) -> Vec<BuildMember> {
    let Ok(file) = File::open(path) else {
        return Vec::new();
    };
    let mut raw = Vec::new();
    let cap = (max_archive_bytes as u64).saturating_add(1);
    if file.take(cap).read_to_end(&mut raw).is_err() || raw.len() > max_archive_bytes {
        return Vec::new();
    }
    if !(raw.starts_with(b"PK\x03\x04") || raw.starts_with(b"PK\x05\x06")) {
        return parse_tar_info_members_q(&raw, max_archive_bytes, max_expansion_ratio, true);
    }
    if raw.len() < 22 {
        return Vec::new();
    }
    let min_pos = raw.len().saturating_sub(65_557);
    let mut eocd_opt = None;
    let mut p = raw.len() - 22;
    loop {
        if read_u32(&raw, p, true) == Some(0x0605_4B50) {
            let clen = read_u16(&raw, p + 20, true).unwrap_or(0) as usize;
            if p + 22 + clen == raw.len() {
                eocd_opt = Some(p);
                break;
            }
        }
        if p == min_pos {
            break;
        }
        p -= 1;
    }
    let Some(eocd) = eocd_opt else {
        return Vec::new();
    };
    let mut num_entries = read_u16(&raw, eocd + 10, true).unwrap_or(0) as usize;
    let mut cd_pos = read_u32(&raw, eocd + 16, true).unwrap_or(0) as usize;
    if (num_entries == 0xFFFF || cd_pos == 0xFFFF_FFFF)
        && eocd >= 20
        && read_u32(&raw, eocd - 20, true) == Some(0x0706_4B50)
    {
        if let Some(z64_off) = read_u64(&raw, eocd - 12, true).map(|v| v as usize) {
            if read_u32(&raw, z64_off, true) == Some(0x0606_4B50) {
                num_entries = read_u64(&raw, z64_off + 32, true).unwrap_or(0) as usize;
                cd_pos = read_u64(&raw, z64_off + 48, true).unwrap_or(0) as usize;
            }
        }
    }

    let mut out = Vec::new();
    for _ in 0..num_entries {
        if read_u32(&raw, cd_pos, true) != Some(0x0201_4B50) {
            break;
        }
        let Some(method) = read_u16(&raw, cd_pos + 10, true) else {
            break;
        };
        let mut comp_sz = read_u32(&raw, cd_pos + 20, true).unwrap_or(0) as u64;
        let uncomp_sz = read_u32(&raw, cd_pos + 24, true).unwrap_or(0) as u64;
        let name_len = read_u16(&raw, cd_pos + 28, true).unwrap_or(0) as usize;
        let extra_len = read_u16(&raw, cd_pos + 30, true).unwrap_or(0) as usize;
        let comment_len = read_u16(&raw, cd_pos + 32, true).unwrap_or(0) as usize;
        let ext_attr = read_u32(&raw, cd_pos + 38, true).unwrap_or(0);
        let mut local_off = read_u32(&raw, cd_pos + 42, true).unwrap_or(0) as u64;
        let name_start = cd_pos + 46;
        let extra_start = name_start + name_len;
        let next_pos = extra_start + extra_len + comment_len;
        if next_pos > raw.len() {
            break;
        }
        let filename = String::from_utf8_lossy(&raw[name_start..extra_start]).into_owned();
        if comp_sz == 0xFFFF_FFFF || uncomp_sz == 0xFFFF_FFFF || local_off == 0xFFFF_FFFF {
            let extra = &raw[extra_start..extra_start + extra_len];
            let mut ep = 0usize;
            while ep + 4 <= extra.len() {
                let hid = read_u16(extra, ep, true).unwrap_or(0);
                let hsz = read_u16(extra, ep + 2, true).unwrap_or(0) as usize;
                let body = extra.get(ep + 4..ep + 4 + hsz).unwrap_or(&[]);
                if hid == 0x0001 {
                    let mut bp = 0usize;
                    if uncomp_sz == 0xFFFF_FFFF && bp + 8 <= body.len() {
                        bp += 8;
                    }
                    if comp_sz == 0xFFFF_FFFF && bp + 8 <= body.len() {
                        comp_sz = read_u64(body, bp, true).unwrap_or(comp_sz);
                        bp += 8;
                    }
                    if local_off == 0xFFFF_FFFF && bp + 8 <= body.len() {
                        local_off = read_u64(body, bp, true).unwrap_or(local_off);
                    }
                    break;
                }
                ep = ep.saturating_add(4 + hsz);
            }
        }
        cd_pos = next_pos;

        let is_dir = filename.ends_with('/');
        let is_sym = ((ext_attr >> 16) & 0o170000) == 0o120000;
        if is_dir || is_sym || !filename.starts_with("info-") || !filename.contains(".tar") {
            continue;
        }
        let loff = local_off as usize;
        if read_u32(&raw, loff, true) != Some(0x0403_4B50) {
            continue;
        }
        let l_nlen = read_u16(&raw, loff + 26, true).unwrap_or(0) as usize;
        let l_elen = read_u16(&raw, loff + 28, true).unwrap_or(0) as usize;
        let data_start = loff + 30 + l_nlen + l_elen;
        let Some(data_end) = data_start.checked_add(comp_sz as usize) else {
            continue;
        };
        let Some(comp_slice) = raw.get(data_start..data_end) else {
            continue;
        };
        let blob_opt = match method {
            0 => Some(comp_slice.to_vec()),
            8 => inflate_raw(
                comp_slice,
                max_archive_bytes,
                max_expansion_ratio,
                raw.len().max(1),
            )
            .ok(),
            _ => None,
        };
        if let Some(blob) = blob_opt {
            out.extend(parse_tar_info_members_q(
                &blob,
                max_archive_bytes,
                max_expansion_ratio,
                false,
            ));
        }
    }
    out
}

fn assert_regular_file(path: &str) -> Result<(), &'static str> {
    if let Ok(meta) = std::fs::metadata(path) {
        if !meta.is_file() {
            return Err("REJECTED_NON_REGULAR_FILE");
        }
    }
    Ok(())
}

fn load_arena_bytes(arena_path: &str, max_arena_bytes: usize) -> Result<Vec<u8>, &'static str> {
    let path = Path::new(arena_path);
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err("invalid arena_path");
    }
    let Some(fname) = path.file_name().and_then(|n| n.to_str()) else {
        return Err("invalid arena_path");
    };
    if !fname.starts_with("probatio_arena_") {
        return Err("invalid arena_path");
    }
    let pre_meta = std::fs::symlink_metadata(path).map_err(|_| "arena open error")?;
    let ft = pre_meta.file_type();
    if ft.is_symlink() || !ft.is_file() {
        return Err("invalid arena_path");
    }
    #[cfg(unix)]
    if (pre_meta.permissions().mode() & 0o077) != 0 {
        return Err("invalid arena_path permissions");
    }
    let file = File::open(path).map_err(|_| "arena open error")?;
    let post_meta = file.metadata().map_err(|_| "arena open error")?;
    if !post_meta.is_file() {
        return Err("invalid arena_path");
    }
    #[cfg(unix)]
    if (post_meta.permissions().mode() & 0o077) != 0 {
        return Err("invalid arena_path permissions");
    }
    let cap = (max_arena_bytes as u64).saturating_add(1);
    let mut buf = Vec::new();
    file.take(cap)
        .read_to_end(&mut buf)
        .map_err(|_| "arena open error")?;
    if buf.len() > max_arena_bytes {
        return Err("arena exceeds max_archive_bytes");
    }
    Ok(buf)
}

fn slice_arena(arena: Option<&[u8]>, off_i: i64, len_i: i64) -> Result<Vec<u8>, &'static str> {
    if off_i < 0 || len_i < 0 {
        return Err("negative arena offset or length");
    }
    let off = off_i as usize;
    let len = len_i as usize;
    if len == 0 && arena.is_none() {
        return Ok(Vec::new());
    }
    let buf = arena.ok_or("arena_path required for offset member")?;
    let end = off.checked_add(len).ok_or("arena offset overflow")?;
    let slice = buf.get(off..end).ok_or("arena slice out of bounds")?;
    Ok(slice.to_vec())
}

fn parse_ir_members(
    raw_items: &[JsonVal],
    arena: Option<&[u8]>,
) -> Result<Vec<BuildMember>, &'static str> {
    if raw_items.len() > MAX_ARCHIVE_MEMBERS {
        return Err("archive_expansion_limit_exceeded");
    }
    let mut out = Vec::with_capacity(raw_items.len());
    for item in raw_items {
        let JsonVal::Obj(m) = item else {
            continue;
        };
        let data = if m.contains_key("data_len") {
            slice_arena(arena, as_int(m, "data_off", 0), as_int(m, "data_len", 0))?
        } else {
            hex_decode(as_str(m, "data_hex")).map_err(|_| "invalid hex")?
        };
        let raw_kind = as_str(m, "kind");
        let kind = if raw_kind.is_empty() { "file" } else { raw_kind };
        let placeholders: Vec<String> = as_str_vec(m, "placeholders")
            .into_iter()
            .filter(|s| !s.is_empty())
            .collect();
        out.push(BuildMember {
            path: strip_dot_slash(as_str(m, "path")).to_string(),
            kind: kind.to_string(),
            link_target: as_str(m, "link_target").to_string(),
            mode: as_int(m, "mode", 0o644),
            uid: as_int(m, "uid", 0),
            gid: as_int(m, "gid", 0),
            mtime: as_int(m, "mtime", 0),
            data,
            placeholders,
        });
    }
    Ok(out)
}

fn load_side_archive(
    path: &str,
    max_archive_bytes: usize,
    max_expansion_ratio: usize,
) -> Result<(String, Vec<BuildMember>), ArchiveLoadError> {
    let loaded = load_archive_from_path(path, max_archive_bytes, max_expansion_ratio)?;
    let ph_map = if loaded.is_conda {
        placeholders_from_conda_meta(&loaded.conda_meta)
    } else {
        BTreeMap::new()
    };
    let mut all_phs_set: BTreeSet<String> = BTreeSet::new();
    for vals in ph_map.values() {
        for p in vals {
            if !p.is_empty() {
                all_phs_set.insert(p.clone());
            }
        }
    }
    let all_phs: Vec<String> = all_phs_set.into_iter().collect();

    let mut members: Vec<BuildMember> = loaded
        .members
        .into_iter()
        .map(|m| {
            let norm = strip_dot_slash(&m.path).to_string();
            let phs = if norm == "info/paths.json" || norm == "info/has_prefix" {
                all_phs.clone()
            } else {
                ph_map.get(&norm).cloned().unwrap_or_default()
            };
            BuildMember {
                path: norm,
                kind: m.kind,
                link_target: m.link_target,
                mode: m.mode,
                uid: m.uid,
                gid: m.gid,
                mtime: m.mtime,
                data: m.data,
                placeholders: phs,
            }
        })
        .collect();
    if loaded.is_conda {
        for mut im in load_conda_info_members_rs(path, max_archive_bytes, max_expansion_ratio) {
            im.placeholders = if im.path == "info/paths.json" || im.path == "info/has_prefix" {
                all_phs.clone()
            } else {
                ph_map.get(&im.path).cloned().unwrap_or_default()
            };
            members.push(im);
        }
    }
    Ok((loaded.artifact_sha256, members))
}

#[allow(clippy::too_many_arguments)]
fn evaluate_bisect_core(
    policy: &str,
    build_prefixes: &[String],
    ignore_code_signatures: bool,
    raw_sha256_left: &str,
    raw_sha256_right: &str,
    left_members: &[BuildMember],
    right_members: &[BuildMember],
) -> JsonVal {
    for (side, members) in [("left", left_members), ("right", right_members)] {
        for m in members {
            let is_link = m.kind == "symlink" || m.kind == "hardlink";
            if is_unsafe_member_path(&m.path) || (is_link && is_escaping_link(&m.path, &m.link_target))
            {
                let mut w = BTreeMap::new();
                w.insert("side".to_string(), JsonVal::Str(side.to_string()));
                w.insert("member".to_string(), JsonVal::Str(m.path.clone()));
                w.insert(
                    "link_target".to_string(),
                    JsonVal::Str(m.link_target.clone()),
                );
                return make_bisect_error_resp(
                    policy,
                    build_prefixes,
                    ignore_code_signatures,
                    raw_sha256_left,
                    raw_sha256_right,
                    "BLACK_ARCHIVE_LINK_OR_PATH_ESCAPE",
                    w,
                    Some(left_members),
                    Some(right_members),
                );
            }
            if m.kind == "file" {
                if let Some(detail) = validate_binary_member(&m.path, &m.data) {
                    let mut w = BTreeMap::new();
                    w.insert("side".to_string(), JsonVal::Str(side.to_string()));
                    w.insert("member".to_string(), JsonVal::Str(m.path.clone()));
                    w.insert("detail".to_string(), JsonVal::Str(detail.to_string()));
                    return make_bisect_error_resp(
                        policy,
                        build_prefixes,
                        ignore_code_signatures,
                        raw_sha256_left,
                        raw_sha256_right,
                        "BLACK_MALFORMED_BINARY_HEADER",
                        w,
                        Some(left_members),
                        Some(right_members),
                    );
                }
            }
        }
    }

    let inp_sha = compute_bisect_input_sha256(
        policy,
        build_prefixes,
        ignore_code_signatures,
        raw_sha256_left,
        raw_sha256_right,
        Some(left_members),
        Some(right_members),
    );

    let aligned = align_members(left_members, right_members);
    let n = aligned.len();
    let mut q1_leaves_l = Vec::with_capacity(n);
    let mut q1_leaves_r = Vec::with_capacity(n);
    let mut q2_leaves_l = Vec::with_capacity(n);
    let mut q2_leaves_r = Vec::with_capacity(n);
    let mut q3_leaves_l = Vec::with_capacity(n);
    let mut q3_leaves_r = Vec::with_capacity(n);

    let mut q1_sha_l = Vec::with_capacity(n);
    let mut q1_sha_r = Vec::with_capacity(n);
    let mut q2_sha_l = Vec::with_capacity(n);
    let mut q2_sha_r = Vec::with_capacity(n);
    let mut q3_sha_l = Vec::with_capacity(n);
    let mut q3_sha_r = Vec::with_capacity(n);
    let mut q2_cache: Vec<Q2CacheEntry> = Vec::with_capacity(n);

    for (path, lm, rm) in &aligned {
        let mut p_l = build_prefixes.to_vec();
        if let Some(m) = lm {
            p_l.extend(m.placeholders.iter().cloned());
        }
        let mut p_r = build_prefixes.to_vec();
        if let Some(m) = rm {
            p_r.extend(m.placeholders.iter().cloned());
        }

        let b1_l: &[u8] = match lm {
            Some(m) if m.kind == "file" => &m.data,
            _ => &[],
        };
        let b1_r: &[u8] = match rm {
            Some(m) if m.kind == "file" => &m.data,
            _ => &[],
        };
        let (l1, s1_l) = member_leaf_digest("Q1", path, *lm, b1_l);
        let (r1, s1_r) = member_leaf_digest("Q1", path, *rm, b1_r);
        q1_leaves_l.push(l1);
        q1_leaves_r.push(r1);
        q1_sha_l.push(s1_l);
        q1_sha_r.push(s1_r);

        let b2_l = if lm.is_some_and(|m| m.kind == "file") {
            project_quotient_stratum(b1_l, "Q2", &p_l, ignore_code_signatures, path)
                .unwrap_or_else(|_| b1_l.to_vec())
        } else {
            Vec::new()
        };
        let b2_r = if rm.is_some_and(|m| m.kind == "file") {
            project_quotient_stratum(b1_r, "Q2", &p_r, ignore_code_signatures, path)
                .unwrap_or_else(|_| b1_r.to_vec())
        } else {
            Vec::new()
        };
        let (l2, s2_l) = member_leaf_digest("Q2", path, *lm, &b2_l);
        let (r2, s2_r) = member_leaf_digest("Q2", path, *rm, &b2_r);
        q2_leaves_l.push(l2);
        q2_leaves_r.push(r2);
        q2_sha_l.push(s2_l);
        q2_sha_r.push(s2_r);

        let b3_l = if lm.is_some_and(|m| m.kind == "file") {
            project_quotient_stratum(b1_l, "Q3", &p_l, ignore_code_signatures, path)
                .unwrap_or_else(|_| b2_l.clone())
        } else {
            Vec::new()
        };
        let b3_r = if rm.is_some_and(|m| m.kind == "file") {
            project_quotient_stratum(b1_r, "Q3", &p_r, ignore_code_signatures, path)
                .unwrap_or_else(|_| b2_r.clone())
        } else {
            Vec::new()
        };
        let (l3, s3_l) = member_leaf_digest("Q3", path, *lm, &b3_l);
        let (r3, s3_r) = member_leaf_digest("Q3", path, *rm, &b3_r);
        q3_leaves_l.push(l3);
        q3_leaves_r.push(r3);
        q3_sha_l.push(s3_l);
        q3_sha_r.push(s3_r);
        q2_cache.push((b2_l, b2_r, p_l, p_r));
    }

    let t1_l = build_merkle_tree(&q1_leaves_l, "Q1");
    let t1_r = build_merkle_tree(&q1_leaves_r, "Q1");
    let t2_l = build_merkle_tree(&q2_leaves_l, "Q2");
    let t2_r = build_merkle_tree(&q2_leaves_r, "Q2");
    let t3_l = build_merkle_tree(&q3_leaves_l, "Q3");
    let t3_r = build_merkle_tree(&q3_leaves_r, "Q3");

    let eq_q0 = !raw_sha256_left.is_empty() && raw_sha256_left == raw_sha256_right;
    let eq_q1 = t1_l.digest == t1_r.digest;
    let eq_q2 = t2_l.digest == t2_r.digest;
    let eq_q3 = t3_l.digest == t3_r.digest;

    let mut member_path = String::new();
    let mut section_name = String::new();
    let mut first_off: Option<usize> = None;
    let mut steps = 0usize;
    let mut left_m_sha = String::new();
    let mut right_m_sha = String::new();

    let (eq_stratum, div_stratum, cause_class) = if eq_q0 {
        ("Q0", "", "IDENTICAL_Q0".to_string())
    } else if eq_q1 {
        let (cc, mp) = classify_q0_container_diff(left_members, right_members);
        steps = usize::from(!mp.is_empty());
        member_path = mp;
        ("Q1", "Q0", cc)
    } else if eq_q2 {
        let (idx_opt, st) = bisect_merkle(&t1_l, &t1_r);
        steps = st;
        let cc = if let Some(idx) = idx_opt {
            let (p, lm, rm) = &aligned[idx];
            member_path = p.clone();
            left_m_sha = q1_sha_l[idx].clone();
            right_m_sha = q1_sha_r[idx].clone();
            if let (Some(l), Some(r)) = (lm, rm) {
                let (c, sec, off) = classify_q1_to_q2_diff(p, l, r, ignore_code_signatures);
                section_name = sec;
                first_off = off;
                c
            } else {
                "MISSING_OR_EXTRA_MEMBER".to_string()
            }
        } else {
            "Q1_DIVERGENCE".to_string()
        };
        ("Q2", "Q1", cc)
    } else if eq_q3 {
        let (idx_opt, st) = bisect_merkle(&t2_l, &t2_r);
        steps = st;
        let cc = if let Some(idx) = idx_opt {
            let (p, lm, _) = &aligned[idx];
            member_path = p.clone();
            left_m_sha = q2_sha_l[idx].clone();
            right_m_sha = q2_sha_r[idx].clone();
            let (b2_l, b2_r, _, _) = &q2_cache[idx];
            first_off = first_diff_offset(b2_l, b2_r);
            if is_conda_volatile_json(p) {
                section_name = p.clone();
                "CONDA_METADATA_TIMESTAMP".to_string()
            } else if lm.is_some_and(|m| !detect_binary_format(p, &m.data).is_empty()) {
                section_name = "binary_layout".to_string();
                "BINARY_NON_SEMANTIC_LAYOUT".to_string()
            } else {
                "NON_SEMANTIC_METADATA".to_string()
            }
        } else {
            "Q2_DIVERGENCE".to_string()
        };
        ("Q3", "Q2", cc)
    } else {
        let (idx_opt, st) = bisect_merkle(&t3_l, &t3_r);
        steps = st;
        let cc = if let Some(idx) = idx_opt {
            let (p, lm, rm) = &aligned[idx];
            member_path = p.clone();
            left_m_sha = q3_sha_l[idx].clone();
            right_m_sha = q3_sha_r[idx].clone();
            let (b2_l, b2_r, p_l, p_r) = &q2_cache[idx];
            let (c, sec, off) = classify_q3_semantic_diff(
                p,
                *lm,
                *rm,
                b2_l,
                b2_r,
                p_l,
                p_r,
                ignore_code_signatures,
            );
            section_name = sec;
            first_off = off;
            c
        } else {
            "SEMANTIC_CONTENT_DIVERGENCE".to_string()
        };
        ("NONE", "Q3", cc)
    };

    let stratum_rank = match eq_stratum {
        "Q0" => 0u8,
        "Q1" => 1,
        "Q2" => 2,
        "Q3" => 3,
        _ => 99,
    };
    let policy_max = match policy {
        "strict_q0" => 0u8,
        "allow_q1" => 1,
        "allow_q2" => 2,
        _ => 3,
    };
    let passed = stratum_rank <= policy_max;
    let verdict = if passed { "WHITE" } else { "BLACK" };
    let reason_code = if passed {
        format!("WHITE_REPRODUCIBLE_AT_{eq_stratum}")
    } else {
        "BLACK_REPRODUCIBILITY_DIVERGENCE".to_string()
    };

    let off_val = first_off.map_or(JsonVal::Null, |o| JsonVal::Int(o as i64));
    let mut witness = BTreeMap::new();
    witness.insert(
        "equivalent_at_stratum".to_string(),
        JsonVal::Str(eq_stratum.to_string()),
    );
    witness.insert(
        "divergence_stratum".to_string(),
        JsonVal::Str(div_stratum.to_string()),
    );
    witness.insert("cause_class".to_string(), JsonVal::Str(cause_class.clone()));
    witness.insert("member_path".to_string(), JsonVal::Str(member_path.clone()));
    witness.insert(
        "section_name".to_string(),
        JsonVal::Str(section_name.clone()),
    );
    witness.insert("first_divergent_offset".to_string(), off_val.clone());
    witness.insert("bisection_steps".to_string(), JsonVal::Int(steps as i64));
    witness.insert(
        "left_member_sha256".to_string(),
        JsonVal::Str(left_m_sha.clone()),
    );
    witness.insert(
        "right_member_sha256".to_string(),
        JsonVal::Str(right_m_sha.clone()),
    );

    let mut mr = BTreeMap::new();
    for (label, rl, rr) in [
        ("Q1", &t1_l.digest, &t1_r.digest),
        ("Q2", &t2_l.digest, &t2_r.digest),
        ("Q3", &t3_l.digest, &t3_r.digest),
    ] {
        let mut pair = BTreeMap::new();
        pair.insert("left".to_string(), JsonVal::Str(rl.clone()));
        pair.insert("right".to_string(), JsonVal::Str(rr.clone()));
        mr.insert(label.to_string(), JsonVal::Obj(pair));
    }

    let mut out = BTreeMap::new();
    out.insert(
        "schema_version".to_string(),
        JsonVal::Str(RECEIPT_SCHEMA_VERSION.to_string()),
    );
    out.insert("input_sha256".to_string(), JsonVal::Str(inp_sha));
    out.insert("policy".to_string(), JsonVal::Str(policy.to_string()));
    out.insert("verdict".to_string(), JsonVal::Str(verdict.to_string()));
    out.insert("reason_code".to_string(), JsonVal::Str(reason_code));
    out.insert(
        "raw_sha256_left".to_string(),
        JsonVal::Str(raw_sha256_left.to_string()),
    );
    out.insert(
        "raw_sha256_right".to_string(),
        JsonVal::Str(raw_sha256_right.to_string()),
    );
    out.insert("merkle_roots".to_string(), JsonVal::Obj(mr));
    out.insert(
        "equivalent_at_stratum".to_string(),
        JsonVal::Str(eq_stratum.to_string()),
    );
    out.insert(
        "divergence_stratum".to_string(),
        JsonVal::Str(div_stratum.to_string()),
    );
    out.insert("cause_class".to_string(), JsonVal::Str(cause_class));
    out.insert("member_path".to_string(), JsonVal::Str(member_path));
    out.insert("section_name".to_string(), JsonVal::Str(section_name));
    out.insert("first_divergent_offset".to_string(), off_val);
    out.insert("bisection_steps".to_string(), JsonVal::Int(steps as i64));
    out.insert("left_member_sha256".to_string(), JsonVal::Str(left_m_sha));
    out.insert("right_member_sha256".to_string(), JsonVal::Str(right_m_sha));
    out.insert(
        "member_count_left".to_string(),
        JsonVal::Int(left_members.len() as i64),
    );
    out.insert(
        "member_count_right".to_string(),
        JsonVal::Int(right_members.len() as i64),
    );
    out.insert("witness".to_string(), JsonVal::Obj(witness));
    finalize_bisect_obj(out)
}

pub fn handle_bisect_builds(obj: &BTreeMap<String, JsonVal>) -> JsonVal {
    let raw_policy = as_str(obj, "policy");
    let policy = if raw_policy.is_empty() {
        "allow_q1"
    } else {
        raw_policy
    };
    if !matches!(policy, "strict_q0" | "allow_q1" | "allow_q2" | "semantic_q3") {
        return error_json(&format!("unsupported policy: {policy}"));
    }
    let build_prefixes: Vec<String> = as_str_vec(obj, "build_prefixes")
        .into_iter()
        .filter(|s| !s.is_empty())
        .collect();
    let ignore_code_signatures = as_bool(obj, "ignore_code_signatures", false);
    let max_archive_bytes = as_int(obj, "max_archive_bytes", DEFAULT_MAX_ARCHIVE_BYTES as i64)
        .clamp(1, HARD_MAX_ARCHIVE_BYTES as i64) as usize;
    let max_expansion_ratio =
        as_int(obj, "max_expansion_ratio", DEFAULT_MAX_EXPANSION_RATIO as i64).max(1) as usize;

    let left_arc = as_str(obj, "left_archive_path");
    let right_arc = as_str(obj, "right_archive_path");

    let (raw_sha_l, left_members, raw_sha_r, right_members) =
        if !left_arc.is_empty() || !right_arc.is_empty() {
            if !left_arc.is_empty() {
                if let Err(e) = assert_regular_file(left_arc) {
                    return error_json(e);
                }
            }
            if !right_arc.is_empty() {
                if let Err(e) = assert_regular_file(right_arc) {
                    return error_json(e);
                }
            }
            let (l_sha, l_mems) =
                match load_side_archive(left_arc, max_archive_bytes, max_expansion_ratio) {
                    Ok(v) => v,
                    Err(ArchiveLoadError::UnsupportedCompression) => {
                        return error_json("UNSUPPORTED_ARCHIVE_COMPRESSION");
                    }
                    Err(ArchiveLoadError::Bomb { detail, .. }) => {
                        let mut w = BTreeMap::new();
                        w.insert("side".to_string(), JsonVal::Str("left".to_string()));
                        w.insert("detail".to_string(), JsonVal::Str(detail));
                        w.insert(
                            "hint".to_string(),
                            JsonVal::Str(format_bomb_hint(max_archive_bytes)),
                        );
                        w.insert(
                            "max_archive_bytes".to_string(),
                            JsonVal::Int(max_archive_bytes as i64),
                        );
                        return make_bisect_error_resp(
                            policy,
                            &build_prefixes,
                            ignore_code_signatures,
                            "",
                            "",
                            "BLACK_DECOMPRESSION_BOMB",
                            w,
                            None,
                            None,
                        );
                    }
                    Err(ArchiveLoadError::Escape {
                        member,
                        link_target,
                        ..
                    }) => {
                        let mut w = BTreeMap::new();
                        w.insert("side".to_string(), JsonVal::Str("left".to_string()));
                        w.insert("member".to_string(), JsonVal::Str(member));
                        w.insert("link_target".to_string(), JsonVal::Str(link_target));
                        return make_bisect_error_resp(
                            policy,
                            &build_prefixes,
                            ignore_code_signatures,
                            "",
                            "",
                            "BLACK_ARCHIVE_LINK_OR_PATH_ESCAPE",
                            w,
                            None,
                            None,
                        );
                    }
                    Err(ArchiveLoadError::Malformed { detail, .. }) => {
                        let mut w = BTreeMap::new();
                        w.insert("side".to_string(), JsonVal::Str("left".to_string()));
                        w.insert("detail".to_string(), JsonVal::Str(detail));
                        return make_bisect_error_resp(
                            policy,
                            &build_prefixes,
                            ignore_code_signatures,
                            "",
                            "",
                            "BLACK_MALFORMED_ARCHIVE",
                            w,
                            None,
                            None,
                        );
                    }
                };
            let (r_sha, r_mems) =
                match load_side_archive(right_arc, max_archive_bytes, max_expansion_ratio) {
                    Ok(v) => v,
                    Err(ArchiveLoadError::UnsupportedCompression) => {
                        return error_json("UNSUPPORTED_ARCHIVE_COMPRESSION");
                    }
                    Err(ArchiveLoadError::Bomb { detail, .. }) => {
                        let mut w = BTreeMap::new();
                        w.insert("side".to_string(), JsonVal::Str("right".to_string()));
                        w.insert("detail".to_string(), JsonVal::Str(detail));
                        w.insert(
                            "hint".to_string(),
                            JsonVal::Str(format_bomb_hint(max_archive_bytes)),
                        );
                        w.insert(
                            "max_archive_bytes".to_string(),
                            JsonVal::Int(max_archive_bytes as i64),
                        );
                        return make_bisect_error_resp(
                            policy,
                            &build_prefixes,
                            ignore_code_signatures,
                            &l_sha,
                            "",
                            "BLACK_DECOMPRESSION_BOMB",
                            w,
                            None,
                            None,
                        );
                    }
                    Err(ArchiveLoadError::Escape {
                        member,
                        link_target,
                        ..
                    }) => {
                        let mut w = BTreeMap::new();
                        w.insert("side".to_string(), JsonVal::Str("right".to_string()));
                        w.insert("member".to_string(), JsonVal::Str(member));
                        w.insert("link_target".to_string(), JsonVal::Str(link_target));
                        return make_bisect_error_resp(
                            policy,
                            &build_prefixes,
                            ignore_code_signatures,
                            &l_sha,
                            "",
                            "BLACK_ARCHIVE_LINK_OR_PATH_ESCAPE",
                            w,
                            None,
                            None,
                        );
                    }
                    Err(ArchiveLoadError::Malformed { detail, .. }) => {
                        let mut w = BTreeMap::new();
                        w.insert("side".to_string(), JsonVal::Str("right".to_string()));
                        w.insert("detail".to_string(), JsonVal::Str(detail));
                        return make_bisect_error_resp(
                            policy,
                            &build_prefixes,
                            ignore_code_signatures,
                            &l_sha,
                            "",
                            "BLACK_MALFORMED_ARCHIVE",
                            w,
                            None,
                            None,
                        );
                    }
                };
            (l_sha, l_mems, r_sha, r_mems)
        } else {
            let arena_path = as_str(obj, "arena_path");
            let arena_cap = max_archive_bytes.saturating_mul(2).min(HARD_MAX_ARCHIVE_BYTES);
            let arena_buf = if arena_path.is_empty() {
                None
            } else {
                match load_arena_bytes(arena_path, arena_cap) {
                    Ok(buf) => Some(buf),
                    Err(e) => return error_json(e),
                }
            };
            let l_mems = match parse_ir_members(as_arr(obj, "left_members"), arena_buf.as_deref()) {
                Ok(m) => m,
                Err("archive_expansion_limit_exceeded") => {
                    let mut w = BTreeMap::new();
                    w.insert("side".to_string(), JsonVal::Str("left".to_string()));
                    w.insert(
                        "detail".to_string(),
                        JsonVal::Str("archive_expansion_limit_exceeded".to_string()),
                    );
                    return make_bisect_error_resp(
                        policy,
                        &build_prefixes,
                        ignore_code_signatures,
                        "",
                        "",
                        "BLACK_DECOMPRESSION_BOMB",
                        w,
                        None,
                        None,
                    );
                }
                Err(e) => return error_json(e),
            };
            let r_mems = match parse_ir_members(as_arr(obj, "right_members"), arena_buf.as_deref())
            {
                Ok(m) => m,
                Err("archive_expansion_limit_exceeded") => {
                    let mut w = BTreeMap::new();
                    w.insert("side".to_string(), JsonVal::Str("right".to_string()));
                    w.insert(
                        "detail".to_string(),
                        JsonVal::Str("archive_expansion_limit_exceeded".to_string()),
                    );
                    return make_bisect_error_resp(
                        policy,
                        &build_prefixes,
                        ignore_code_signatures,
                        "",
                        "",
                        "BLACK_DECOMPRESSION_BOMB",
                        w,
                        None,
                        None,
                    );
                }
                Err(e) => return error_json(e),
            };
            let raw_l = as_str(obj, "raw_sha256_left");
            let l_sha = if raw_l.is_empty() {
                compute_dict_raw_sha256(&l_mems)
            } else {
                raw_l.to_string()
            };
            let raw_r = as_str(obj, "raw_sha256_right");
            let r_sha = if raw_r.is_empty() {
                compute_dict_raw_sha256(&r_mems)
            } else {
                raw_r.to_string()
            };
            (l_sha, l_mems, r_sha, r_mems)
        };

    evaluate_bisect_core(
        policy,
        &build_prefixes,
        ignore_code_signatures,
        &raw_sha_l,
        &raw_sha_r,
        &left_members,
        &right_members,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_elf64_with_sections(
        text: &[u8],
        build_id: &[u8],
        debug_info: &[u8],
        comment: &[u8],
    ) -> Vec<u8> {
        let mut shstrtab = Vec::new();
        shstrtab.push(0);
        let off_text_name = shstrtab.len() as u32;
        shstrtab.extend_from_slice(b".text\0");
        let off_bid_name = shstrtab.len() as u32;
        shstrtab.extend_from_slice(b".note.gnu.build-id\0");
        let off_dbg_name = shstrtab.len() as u32;
        shstrtab.extend_from_slice(b".debug_info\0");
        let off_cmt_name = shstrtab.len() as u32;
        shstrtab.extend_from_slice(b".comment\0");
        let off_shstr_name = shstrtab.len() as u32;
        shstrtab.extend_from_slice(b".shstrtab\0");

        let mut blob = vec![0u8; 64];
        let text_off = blob.len() as u64;
        blob.extend_from_slice(text);
        let bid_off = blob.len() as u64;
        blob.extend_from_slice(build_id);
        let dbg_off = blob.len() as u64;
        blob.extend_from_slice(debug_info);
        let cmt_off = blob.len() as u64;
        blob.extend_from_slice(comment);
        let shstr_off = blob.len() as u64;
        blob.extend_from_slice(&shstrtab);
        let shoff = blob.len() as u64;

        let push_shdr = |out: &mut Vec<u8>,
                         name: u32,
                         stype: u32,
                         flags: u64,
                         off: u64,
                         sz: u64| {
            out.extend_from_slice(&name.to_le_bytes());
            out.extend_from_slice(&stype.to_le_bytes());
            out.extend_from_slice(&flags.to_le_bytes());
            out.extend_from_slice(&0u64.to_le_bytes());
            out.extend_from_slice(&off.to_le_bytes());
            out.extend_from_slice(&sz.to_le_bytes());
            out.extend_from_slice(&[0u8; 24]);
        };
        push_shdr(&mut blob, 0, 0, 0, 0, 0);
        push_shdr(
            &mut blob,
            off_text_name,
            1,
            ELF_SHF_ALLOC | 0x4,
            text_off,
            text.len() as u64,
        );
        push_shdr(
            &mut blob,
            off_bid_name,
            7,
            ELF_SHF_ALLOC,
            bid_off,
            build_id.len() as u64,
        );
        push_shdr(&mut blob, off_dbg_name, 1, 0, dbg_off, debug_info.len() as u64);
        push_shdr(&mut blob, off_cmt_name, 1, 0, cmt_off, comment.len() as u64);
        push_shdr(
            &mut blob,
            off_shstr_name,
            3,
            0,
            shstr_off,
            shstrtab.len() as u64,
        );

        blob[0..4].copy_from_slice(b"\x7fELF");
        blob[4] = 2;
        blob[5] = 1;
        blob[6] = 1;
        blob[16..18].copy_from_slice(&3u16.to_le_bytes());
        blob[18..20].copy_from_slice(&0x3Eu16.to_le_bytes());
        blob[20..24].copy_from_slice(&1u32.to_le_bytes());
        blob[40..48].copy_from_slice(&shoff.to_le_bytes());
        blob[52..54].copy_from_slice(&64u16.to_le_bytes());
        blob[58..60].copy_from_slice(&64u16.to_le_bytes());
        blob[60..62].copy_from_slice(&6u16.to_le_bytes());
        blob[62..64].copy_from_slice(&5u16.to_le_bytes());
        blob
    }

    #[test]
    fn test_quotient_idempotence_and_semantic_tamper_detection() {
        let elf_a = build_elf64_with_sections(b"\x90\x90\xc3\x00", b"BID_AAAA", b"DBG_111", b"GCC1");
        let elf_b = build_elf64_with_sections(b"\x90\x90\xc3\x00", b"BID_BBBB", b"DBG_222", b"GCC2");
        let elf_tampered =
            build_elf64_with_sections(b"\x90\x91\xc3\x00", b"BID_AAAA", b"DBG_111", b"GCC1");

        let prefixes = vec!["/build/slot_a".to_string()];
        for s in ["Q0", "Q1", "Q2", "Q3"] {
            let p1 = project_quotient_stratum(&elf_a, s, &prefixes, false, "lib/libdemo.so");
            assert!(p1.is_ok());
            if let Ok(once) = p1 {
                let p2 = project_quotient_stratum(&once, s, &prefixes, false, "lib/libdemo.so");
                assert_eq!(Ok(once), p2);
            }
        }

        let q2_a = project_quotient_stratum(&elf_a, "Q2", &[], false, "lib/libdemo.so");
        let q2_b = project_quotient_stratum(&elf_b, "Q2", &[], false, "lib/libdemo.so");
        assert_eq!(q2_a, q2_b);

        let q3_a = project_quotient_stratum(&elf_a, "Q3", &[], false, "lib/libdemo.so");
        let q3_t = project_quotient_stratum(&elf_tampered, "Q3", &[], false, "lib/libdemo.so");
        assert_ne!(q3_a, q3_t);
    }

    #[test]
    fn test_merkle_bisection_log2_bound_on_256_members() {
        let mut left = Vec::with_capacity(256);
        let mut right = Vec::with_capacity(256);
        for i in 0..256usize {
            let data_l = format!("payload-{i:03}").into_bytes();
            let mut data_r = data_l.clone();
            if i == 173 {
                data_r[0] ^= 1;
            }
            left.push(BuildMember {
                path: format!("pkg/m_{i:03}.py"),
                kind: "file".to_string(),
                link_target: String::new(),
                mode: 0o644,
                uid: 0,
                gid: 0,
                mtime: 0,
                data: data_l,
                placeholders: Vec::new(),
            });
            right.push(BuildMember {
                path: format!("pkg/m_{i:03}.py"),
                kind: "file".to_string(),
                link_target: String::new(),
                mode: 0o644,
                uid: 0,
                gid: 0,
                mtime: 0,
                data: data_r,
                placeholders: Vec::new(),
            });
        }
        let res = evaluate_bisect_core("semantic_q3", &[], false, "aa", "bb", &left, &right);
        let json = to_canonical_json(&res);
        assert!(json.contains("\"verdict\":\"BLACK\""));
        assert!(json.contains("\"member_path\":\"pkg/m_173.py\""));
        assert!(json.contains("\"bisection_steps\":9"));
    }
}
