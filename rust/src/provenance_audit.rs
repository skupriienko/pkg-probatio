//! Hermetic package provenance auditor: archive safety, zero-fuzz patch anchoring, and license closure.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::Read;

use crate::archive::{strip_dot_slash, ArchiveLoadError, MAX_ARCHIVE_MEMBERS};
use crate::inflate::{check_expansion_bounds, inflate_gzip, inflate_raw, InflateError};
use crate::json::{as_arr, as_bool, as_int, as_str, as_str_vec, to_canonical_json, JsonVal};
use crate::payload::{is_escaping_link, is_unsafe_member_path};
use crate::sha256::{hex_decode, sha256_hex};
use crate::zstd::{decompress_zstd, is_zstd_frame, ZstdError};

const DEFAULT_MAX_ARCHIVE_BYTES: usize = 536_870_912;
const DEFAULT_MAX_EXPANSION_RATIO: usize = 32;
const HARD_MAX_ARCHIVE_BYTES: usize = 1_073_741_824;
const RECEIPT_SCHEMA_VERSION: &str = "probatio-receipt/v2";

const PERMISSIVE_TOKENS: &[&str] = &[
    "MIT",
    "MIT-0",
    "BSD",
    "APACHE-2.0",
    "APACHE2",
    "ISC",
    "ZLIB",
    "0BSD",
    "UNLICENSE",
    "CC0-1.0",
];

const STRONG_COPYLEFT_MARKERS: &[&str] = &[
    "GNU GENERAL PUBLIC LICENSE",
    "GNU AFFERO GENERAL PUBLIC LICENSE",
    "SERVER SIDE PUBLIC LICENSE",
    "AGPL-3",
    "GPL-3",
    "GPL-2",
];

const STRONG_COPYLEFT_EXEMPTIONS: &[&str] = &[
    "CLASSPATH EXCEPTION",
    "GCC RUNTIME LIBRARY EXCEPTION",
];

#[derive(Clone, Debug)]
struct ProvMember {
    path: String,
    kind: String,
    link_target: String,
    data: Vec<u8>,
    data_sha256: String,
}

fn basename(path: &str) -> &str {
    let norm = strip_dot_slash(path);
    norm.rsplit_once('/').map(|(_, b)| b).unwrap_or(norm)
}

fn non_ws_len(data: &[u8]) -> usize {
    data.iter()
        .filter(|&&b| !matches!(b, b' ' | b'\t' | b'\r' | b'\n' | 0x0b | 0x0c))
        .count()
}

fn has_drive_prefix(p: &str) -> bool {
    p.len() >= 2 && p.as_bytes()[1] == b':'
}

fn compute_pre_ir_input_sha256(
    artifact_sha256: &str,
    declared_license: &str,
    require_thirdparty_on_static: bool,
) -> String {
    let mut m = BTreeMap::new();
    m.insert(
        "artifact_sha256".to_string(),
        JsonVal::Str(artifact_sha256.to_string()),
    );
    m.insert(
        "cmd".to_string(),
        JsonVal::Str("prove_provenance".to_string()),
    );
    m.insert(
        "declared_license".to_string(),
        JsonVal::Str(declared_license.to_string()),
    );
    m.insert(
        "require_thirdparty_on_static".to_string(),
        JsonVal::Bool(require_thirdparty_on_static),
    );
    sha256_hex(to_canonical_json(&JsonVal::Obj(m)).as_bytes())
}

fn make_provenance_resp(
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
    let receipt = sha256_hex(to_canonical_json(&JsonVal::Obj(out.clone())).as_bytes());
    out.insert("receipt_sha256".to_string(), JsonVal::Str(receipt));
    JsonVal::Obj(out)
}

// ---------------------------------------------------------------------------
// Bounded archive loader preserving both info/* and pkg/* members
// ---------------------------------------------------------------------------

fn le_u16(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([b[off], b[off + 1]])
}

fn le_u32(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

struct ZipCdEntry {
    name: String,
    method: u16,
    comp_size: usize,
    uncomp_size: usize,
    is_symlink: bool,
    local_hdr_off: usize,
}

fn parse_zip_cd(raw: &[u8]) -> Result<Vec<ZipCdEntry>, String> {
    let min_off = raw.len().saturating_sub(65_557);
    let mut eocd_off = None;
    let mut i = raw.len().saturating_sub(22);
    loop {
        if raw.get(i..i + 4) == Some(b"PK\x05\x06") {
            let clen = le_u16(raw, i + 20) as usize;
            if i + 22 + clen == raw.len() {
                eocd_off = Some(i);
                break;
            }
        }
        if i <= min_off {
            break;
        }
        i -= 1;
    }
    let eocd = eocd_off.ok_or_else(|| "missing zip EOCD".to_string())?;
    let total_entries = le_u16(raw, eocd + 10) as usize;
    let cd_off = le_u32(raw, eocd + 16) as usize;
    let cd_size = le_u32(raw, eocd + 12) as usize;
    if cd_off.saturating_add(cd_size) > raw.len() {
        return Err("truncated zip central dir".to_string());
    }
    let mut entries = Vec::with_capacity(total_entries.min(MAX_ARCHIVE_MEMBERS));
    let mut pos = cd_off;
    for _ in 0..total_entries {
        if pos + 46 > raw.len() || raw.get(pos..pos + 4) != Some(b"PK\x01\x02") {
            return Err("invalid zip CD header".to_string());
        }
        let method = le_u16(raw, pos + 10);
        let comp_size = le_u32(raw, pos + 20) as usize;
        let uncomp_size = le_u32(raw, pos + 24) as usize;
        let nlen = le_u16(raw, pos + 28) as usize;
        let xlen = le_u16(raw, pos + 30) as usize;
        let clen = le_u16(raw, pos + 32) as usize;
        let ext_attr = le_u32(raw, pos + 38);
        let local_hdr_off = le_u32(raw, pos + 42) as usize;
        let n_start = pos + 46;
        let n_end = n_start + nlen;
        if n_end + xlen + clen > raw.len() {
            return Err("truncated zip CD entry".to_string());
        }
        let name = String::from_utf8_lossy(&raw[n_start..n_end]).to_string();
        let attr_hi = ext_attr >> 16;
        let is_symlink = (attr_hi & 0o170000) == 0o120000;
        entries.push(ZipCdEntry {
            name,
            method,
            comp_size,
            uncomp_size,
            is_symlink,
            local_hdr_off,
        });
        pos = n_end + xlen + clen;
    }
    Ok(entries)
}

fn read_zip_entry(
    raw: &[u8],
    ent: &ZipCdEntry,
    max_bytes: usize,
    max_ratio: usize,
) -> Result<Vec<u8>, ArchiveLoadError> {
    let l = ent.local_hdr_off;
    if l + 30 > raw.len() || raw.get(l..l + 4) != Some(b"PK\x03\x04") {
        return Err(ArchiveLoadError::Malformed {
            detail: "malformed_archive".to_string(),
            artifact_sha256: String::new(),
        });
    }
    let nlen = le_u16(raw, l + 26) as usize;
    let xlen = le_u16(raw, l + 28) as usize;
    let d_start = l + 30 + nlen + xlen;
    let d_end = d_start.saturating_add(ent.comp_size);
    if d_end > raw.len() {
        return Err(ArchiveLoadError::Malformed {
            detail: "malformed_archive".to_string(),
            artifact_sha256: String::new(),
        });
    }
    let comp = &raw[d_start..d_end];
    match ent.method {
        0 => {
            if comp.len() > max_bytes {
                return Err(ArchiveLoadError::Bomb {
                    detail: "archive_expansion_limit_exceeded".to_string(),
                    artifact_sha256: String::new(),
                });
            }
            Ok(comp.to_vec())
        }
        8 => inflate_raw(comp, comp.len().max(1), max_bytes, max_ratio).map_err(|e| match e {
            InflateError::Bomb(d) => ArchiveLoadError::Bomb {
                detail: d,
                artifact_sha256: String::new(),
            },
            InflateError::Format(_) => ArchiveLoadError::Malformed {
                detail: "malformed_archive".to_string(),
                artifact_sha256: String::new(),
            },
        }),
        _ => Err(ArchiveLoadError::Malformed {
            detail: "malformed_archive".to_string(),
            artifact_sha256: String::new(),
        }),
    }
}

fn tar_parse_num(field: &[u8]) -> Result<u64, ()> {
    if field.first().copied() == Some(0x80) {
        let mut acc = 0u64;
        for &b in &field[1..] {
            acc = (acc << 8) | (b as u64);
        }
        return Ok(acc);
    }
    let s = std::str::from_utf8(field)
        .map_err(|_| ())?
        .trim_matches(|c: char| c == '\0' || c == ' ');
    if s.is_empty() {
        return Ok(0);
    }
    u64::from_str_radix(s, 8).map_err(|_| ())
}

fn parse_pax_headers(raw: &[u8]) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    let mut pos = 0usize;
    while pos < raw.len() {
        let Some(sp) = raw[pos..].iter().position(|&b| b == b' ') else {
            break;
        };
        let Ok(len_s) = std::str::from_utf8(&raw[pos..pos + sp]) else {
            break;
        };
        let Ok(rec_len) = len_s.parse::<usize>() else {
            break;
        };
        if rec_len == 0 || pos + rec_len > raw.len() {
            break;
        }
        let rec = &raw[pos + sp + 1..pos + rec_len];
        let trimmed = rec.strip_suffix(b"\n").unwrap_or(rec);
        if let Some(eq) = trimmed.iter().position(|&b| b == b'=') {
            let k = String::from_utf8_lossy(&trimmed[..eq]).to_string();
            let v = String::from_utf8_lossy(&trimmed[eq + 1..]).to_string();
            out.insert(k, v);
        }
        pos += rec_len;
    }
    out
}

fn load_tar_all_members(
    raw_archive: &[u8],
    comp_ref: usize,
    max_bytes: usize,
    max_ratio: usize,
    art_sha: &str,
    cum_bytes: &mut usize,
    cum_members: &mut usize,
) -> Result<Vec<ProvMember>, ArchiveLoadError> {
    let rem_bytes = max_bytes.saturating_sub(*cum_bytes);
    let tar_bytes: Vec<u8> = if is_zstd_frame(raw_archive) {
        decompress_zstd(raw_archive, rem_bytes, max_ratio, Some(comp_ref)).map_err(|e| match e {
            ZstdError::Bomb(d) => ArchiveLoadError::Bomb {
                detail: d,
                artifact_sha256: art_sha.to_string(),
            },
            ZstdError::Format(_) => ArchiveLoadError::Malformed {
                detail: "malformed_archive".to_string(),
                artifact_sha256: art_sha.to_string(),
            },
        })?
    } else if raw_archive.starts_with(b"\x1f\x8b") {
        inflate_gzip(raw_archive, comp_ref, rem_bytes, max_ratio).map_err(|e| match e {
            InflateError::Bomb(d) => ArchiveLoadError::Bomb {
                detail: d,
                artifact_sha256: art_sha.to_string(),
            },
            InflateError::Format(_) => ArchiveLoadError::Malformed {
                detail: "malformed_archive".to_string(),
                artifact_sha256: art_sha.to_string(),
            },
        })?
    } else if raw_archive.starts_with(b"BZh") || raw_archive.starts_with(b"\xfd7zXZ\x00") {
        return Err(ArchiveLoadError::UnsupportedCompression);
    } else {
        raw_archive.to_vec()
    };

    *cum_bytes = cum_bytes.saturating_add(tar_bytes.len());
    if *cum_bytes > max_bytes {
        return Err(ArchiveLoadError::Bomb {
            detail: "archive_expansion_limit_exceeded".to_string(),
            artifact_sha256: art_sha.to_string(),
        });
    }

    if tar_bytes.len() < 512 {
        return Err(ArchiveLoadError::Malformed {
            detail: "malformed_archive".to_string(),
            artifact_sha256: art_sha.to_string(),
        });
    }

    let mut members = Vec::new();
    let mut pos = 0usize;
    let mut running = 0usize;
    let mut pax_next: BTreeMap<String, String> = BTreeMap::new();
    let mut gnu_longname: Option<String> = None;
    let mut gnu_longlink: Option<String> = None;

    while pos + 512 <= tar_bytes.len() {
        let hdr = &tar_bytes[pos..pos + 512];
        pos += 512;
        if hdr.iter().all(|&b| b == 0) {
            break;
        }
        let Ok(size_u) = tar_parse_num(&hdr[124..136]) else {
            return Err(ArchiveLoadError::Malformed {
                detail: "malformed_archive".to_string(),
                artifact_sha256: art_sha.to_string(),
            });
        };
        let size = size_u as usize;
        let blocks = size.div_ceil(512);
        let data_end = pos.saturating_add(size);
        let next_pos = pos.saturating_add(blocks.saturating_mul(512));
        if next_pos > tar_bytes.len() {
            return Err(ArchiveLoadError::Malformed {
                detail: "malformed_archive".to_string(),
                artifact_sha256: art_sha.to_string(),
            });
        }
        let typeflag = hdr[156];
        let payload = &tar_bytes[pos..data_end];
        pos = next_pos;

        if typeflag == b'x' {
            pax_next.extend(parse_pax_headers(payload));
            continue;
        }
        if typeflag == b'g' {
            continue;
        }
        if typeflag == b'L' {
            gnu_longname = Some(
                String::from_utf8_lossy(payload)
                    .trim_end_matches('\0')
                    .to_string(),
            );
            continue;
        }
        if typeflag == b'K' {
            gnu_longlink = Some(
                String::from_utf8_lossy(payload)
                    .trim_end_matches('\0')
                    .to_string(),
            );
            continue;
        }

        let name_raw = std::str::from_utf8(&hdr[0..100])
            .unwrap_or("")
            .trim_end_matches('\0');
        let prefix_raw = std::str::from_utf8(&hdr[345..500])
            .unwrap_or("")
            .trim_end_matches('\0');
        let mut name = if prefix_raw.is_empty() {
            name_raw.to_string()
        } else {
            format!("{prefix_raw}/{name_raw}")
        };
        if let Some(ln) = gnu_longname.take() {
            name = ln;
        }
        if let Some(pn) = pax_next.remove("path") {
            name = pn;
        }
        let mut linkname = std::str::from_utf8(&hdr[157..257])
            .unwrap_or("")
            .trim_end_matches('\0')
            .to_string();
        if let Some(ll) = gnu_longlink.take() {
            linkname = ll;
        }
        if let Some(pl) = pax_next.remove("linkpath") {
            linkname = pl;
        }
        pax_next.clear();

        if typeflag == b'5' {
            continue;
        }

        *cum_members += 1;
        if *cum_members > MAX_ARCHIVE_MEMBERS {
            return Err(ArchiveLoadError::Bomb {
                detail: "archive_expansion_limit_exceeded".to_string(),
                artifact_sha256: art_sha.to_string(),
            });
        }
        check_expansion_bounds(size, comp_ref, max_bytes, max_ratio).map_err(|e| match e {
            InflateError::Bomb(d) => ArchiveLoadError::Bomb {
                detail: d,
                artifact_sha256: art_sha.to_string(),
            },
            InflateError::Format(_) => ArchiveLoadError::Malformed {
                detail: "malformed_archive".to_string(),
                artifact_sha256: art_sha.to_string(),
            },
        })?;

        let (kind, link_target, data) = if typeflag == b'2' || typeflag == b'1' {
            let k = if typeflag == b'2' { "symlink" } else { "hardlink" };
            (k.to_string(), linkname, Vec::new())
        } else {
            running = running.saturating_add(payload.len());
            check_expansion_bounds(running, comp_ref, max_bytes, max_ratio).map_err(|e| match e {
                InflateError::Bomb(d) => ArchiveLoadError::Bomb {
                    detail: d,
                    artifact_sha256: art_sha.to_string(),
                },
                InflateError::Format(_) => ArchiveLoadError::Malformed {
                    detail: "malformed_archive".to_string(),
                    artifact_sha256: art_sha.to_string(),
                },
            })?;
            ("file".to_string(), String::new(), payload.to_vec())
        };

        let dsha = sha256_hex(&data);
        members.push(ProvMember {
            path: name,
            kind,
            link_target,
            data,
            data_sha256: dsha,
        });
    }
    Ok(members)
}

fn load_all_archive_members_from_path(
    path: &str,
    max_archive_bytes: usize,
    max_expansion_ratio: usize,
) -> Result<(String, Vec<ProvMember>), ArchiveLoadError> {
    let pre_meta = std::fs::metadata(path).map_err(|_| ArchiveLoadError::Malformed {
        detail: "malformed_archive".to_string(),
        artifact_sha256: String::new(),
    })?;
    if !pre_meta.is_file() {
        return Err(ArchiveLoadError::Malformed {
            detail: "malformed_archive".to_string(),
            artifact_sha256: String::new(),
        });
    }
    let file = File::open(path).map_err(|_| ArchiveLoadError::Malformed {
        detail: "malformed_archive".to_string(),
        artifact_sha256: String::new(),
    })?;
    let post_meta = file.metadata().map_err(|_| ArchiveLoadError::Malformed {
        detail: "malformed_archive".to_string(),
        artifact_sha256: String::new(),
    })?;
    if !post_meta.is_file() {
        return Err(ArchiveLoadError::Malformed {
            detail: "malformed_archive".to_string(),
            artifact_sha256: String::new(),
        });
    }
    let mut raw = Vec::new();
    let cap = (max_archive_bytes as u64).saturating_add(1);
    file.take(cap)
        .read_to_end(&mut raw)
        .map_err(|_| ArchiveLoadError::Malformed {
            detail: "malformed_archive".to_string(),
            artifact_sha256: String::new(),
        })?;
    if raw.len() > max_archive_bytes {
        return Err(ArchiveLoadError::Bomb {
            detail: "archive_size_limit_exceeded".to_string(),
            artifact_sha256: String::new(),
        });
    }
    let art_sha = sha256_hex(&raw);

    if raw.starts_with(b"!<arch>\n") {
        let mut pos = 8usize;
        while pos + 60 <= raw.len() {
            let hdr = &raw[pos..pos + 60];
            let name = String::from_utf8_lossy(&hdr[..16])
                .trim()
                .trim_end_matches('/')
                .to_string();
            let size = String::from_utf8_lossy(&hdr[48..58])
                .trim()
                .parse::<usize>()
                .unwrap_or(0);
            let body_start = pos + 60;
            let body_end = body_start.saturating_add(size).min(raw.len());
            if name.starts_with("data.tar") {
                let slice = &raw[body_start..body_end];
                let mut cb = 0usize;
                let mut cm = 0usize;
                let members = load_tar_all_members(
                    slice,
                    slice.len().max(1),
                    max_archive_bytes,
                    max_expansion_ratio,
                    &art_sha,
                    &mut cb,
                    &mut cm,
                )?;
                return Ok((art_sha, members));
            }
            pos = body_end + (body_end % 2);
        }
        return Ok((art_sha, Vec::new()));
    }

    if raw.starts_with(b"PK\x03\x04") || raw.starts_with(b"PK\x05\x06") {
        let entries = parse_zip_cd(&raw).map_err(|_| ArchiveLoadError::Malformed {
            detail: "malformed_archive".to_string(),
            artifact_sha256: art_sha.clone(),
        })?;
        let is_conda_v2 = entries.iter().any(|e| e.name == "metadata.json")
            && entries
                .iter()
                .any(|e| e.name.starts_with("pkg-") && e.name.contains(".tar"));
        let comp_total = raw.len().max(1);
        let mut running = 0usize;

        if is_conda_v2 {
            let mut info_blobs = Vec::new();
            let mut pkg_blobs = Vec::new();
            for ent in &entries {
                if ent.name.ends_with('/') {
                    continue;
                }
                if is_unsafe_member_path(&ent.name) {
                    return Err(ArchiveLoadError::Escape {
                        member: ent.name.clone(),
                        link_target: String::new(),
                        artifact_sha256: art_sha,
                    });
                }
                check_expansion_bounds(
                    ent.uncomp_size,
                    ent.comp_size.max(1),
                    max_archive_bytes,
                    max_expansion_ratio,
                )
                .map_err(|_| ArchiveLoadError::Bomb {
                    detail: "archive_expansion_limit_exceeded".to_string(),
                    artifact_sha256: art_sha.clone(),
                })?;
                let blob =
                    read_zip_entry(&raw, ent, max_archive_bytes, max_expansion_ratio).map_err(
                        |e| match e {
                            ArchiveLoadError::Bomb { detail, .. } => ArchiveLoadError::Bomb {
                                detail,
                                artifact_sha256: art_sha.clone(),
                            },
                            _ => ArchiveLoadError::Malformed {
                                detail: "malformed_archive".to_string(),
                                artifact_sha256: art_sha.clone(),
                            },
                        },
                    )?;
                running = running.saturating_add(blob.len());
                check_expansion_bounds(running, comp_total, max_archive_bytes, max_expansion_ratio)
                    .map_err(|_| ArchiveLoadError::Bomb {
                        detail: "archive_expansion_limit_exceeded".to_string(),
                        artifact_sha256: art_sha.clone(),
                    })?;
                if ent.is_symlink {
                    let ltarget = String::from_utf8_lossy(&blob).to_string();
                    if is_escaping_link(&ent.name, &ltarget) {
                        return Err(ArchiveLoadError::Escape {
                            member: ent.name.clone(),
                            link_target: ltarget,
                            artifact_sha256: art_sha,
                        });
                    }
                    continue;
                }
                if ent.name.starts_with("info-") && ent.name.contains(".tar") {
                    info_blobs.push(blob);
                } else if ent.name.starts_with("pkg-") && ent.name.contains(".tar") {
                    pkg_blobs.push(blob);
                }
            }
            let mut cb = 0usize;
            let mut cm = 0usize;
            let mut all_members = Vec::new();
            for blob in info_blobs.into_iter().chain(pkg_blobs) {
                let part = load_tar_all_members(
                    &blob,
                    blob.len().max(1),
                    max_archive_bytes,
                    max_expansion_ratio,
                    &art_sha,
                    &mut cb,
                    &mut cm,
                )?;
                all_members.extend(part);
            }
            return Ok((art_sha, all_members));
        }

        let mut out_members = Vec::new();
        for ent in &entries {
            if ent.name.ends_with('/') {
                continue;
            }
            if out_members.len() >= MAX_ARCHIVE_MEMBERS {
                return Err(ArchiveLoadError::Bomb {
                    detail: "archive_expansion_limit_exceeded".to_string(),
                    artifact_sha256: art_sha,
                });
            }
            if is_unsafe_member_path(&ent.name) {
                return Err(ArchiveLoadError::Escape {
                    member: ent.name.clone(),
                    link_target: String::new(),
                    artifact_sha256: art_sha,
                });
            }
            check_expansion_bounds(
                ent.uncomp_size,
                ent.comp_size.max(1),
                max_archive_bytes,
                max_expansion_ratio,
            )
            .map_err(|_| ArchiveLoadError::Bomb {
                detail: "archive_expansion_limit_exceeded".to_string(),
                artifact_sha256: art_sha.clone(),
            })?;
            let blob =
                read_zip_entry(&raw, ent, max_archive_bytes, max_expansion_ratio).map_err(
                    |e| match e {
                        ArchiveLoadError::Bomb { detail, .. } => ArchiveLoadError::Bomb {
                            detail,
                            artifact_sha256: art_sha.clone(),
                        },
                        _ => ArchiveLoadError::Malformed {
                            detail: "malformed_archive".to_string(),
                            artifact_sha256: art_sha.clone(),
                        },
                    },
                )?;
            running = running.saturating_add(blob.len());
            check_expansion_bounds(running, comp_total, max_archive_bytes, max_expansion_ratio)
                .map_err(|_| ArchiveLoadError::Bomb {
                    detail: "archive_expansion_limit_exceeded".to_string(),
                    artifact_sha256: art_sha.clone(),
                })?;
            if ent.is_symlink {
                let ltarget = String::from_utf8_lossy(&blob).to_string();
                if is_escaping_link(&ent.name, &ltarget) {
                    return Err(ArchiveLoadError::Escape {
                        member: ent.name.clone(),
                        link_target: ltarget,
                        artifact_sha256: art_sha,
                    });
                }
                out_members.push(ProvMember {
                    path: ent.name.clone(),
                    kind: "symlink".to_string(),
                    link_target: ltarget,
                    data: Vec::new(),
                    data_sha256: sha256_hex(&[]),
                });
            } else {
                let dsha = sha256_hex(&blob);
                out_members.push(ProvMember {
                    path: ent.name.clone(),
                    kind: "file".to_string(),
                    link_target: String::new(),
                    data: blob,
                    data_sha256: dsha,
                });
            }
        }
        return Ok((art_sha, out_members));
    }

    let mut cb = 0usize;
    let mut cm = 0usize;
    let members = load_tar_all_members(
        &raw,
        raw.len().max(1),
        max_archive_bytes,
        max_expansion_ratio,
        &art_sha,
        &mut cb,
        &mut cm,
    )?;
    Ok((art_sha, members))
}

// ---------------------------------------------------------------------------
// Tolerant JSON string extractor for info/about.json & info/index.json
// ---------------------------------------------------------------------------

fn extract_json_license_field(text: &str) -> String {
    let b = text.as_bytes();
    let mut pos = 0usize;
    let skip_ws = |p: &mut usize| {
        while *p < b.len() && matches!(b[*p], b' ' | b'\t' | b'\n' | b'\r') {
            *p += 1;
        }
    };
    skip_ws(&mut pos);
    if b.get(pos) != Some(&b'{') {
        return String::new();
    }
    pos += 1;
    let mut depth = 1usize;
    let mut in_str = false;
    let mut esc = false;
    while pos < b.len() && depth > 0 {
        let ch = b[pos];
        if in_str {
            if esc {
                esc = false;
            } else if ch == b'\\' {
                esc = true;
            } else if ch == b'"' {
                in_str = false;
            }
            pos += 1;
            continue;
        }
        match ch {
            b'"' => {
                if depth == 1 {
                    if let Some((key, next_p)) = parse_json_str(b, pos) {
                        pos = next_p;
                        skip_ws(&mut pos);
                        if b.get(pos) == Some(&b':') {
                            pos += 1;
                            skip_ws(&mut pos);
                            if key == "license" && b.get(pos) == Some(&b'"') {
                                if let Some((val, _)) = parse_json_str(b, pos) {
                                    return val.trim().to_string();
                                }
                            }
                            continue;
                        }
                        continue;
                    }
                }
                in_str = true;
                pos += 1;
            }
            b'{' | b'[' => {
                depth += 1;
                pos += 1;
            }
            b'}' | b']' => {
                depth -= 1;
                pos += 1;
            }
            _ => pos += 1,
        }
    }
    String::new()
}

fn parse_json_str(b: &[u8], start: usize) -> Option<(String, usize)> {
    if b.get(start) != Some(&b'"') {
        return None;
    }
    let mut pos = start + 1;
    let mut out = String::new();
    while pos < b.len() {
        let ch = b[pos];
        pos += 1;
        match ch {
            b'"' => return Some((out, pos)),
            b'\\' => {
                let esc = *b.get(pos)?;
                pos += 1;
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
                        let hex = std::str::from_utf8(b.get(pos..pos + 4)?).ok()?;
                        let code = u32::from_str_radix(hex, 16).ok()?;
                        pos += 4;
                        if let Some(c) = char::from_u32(code) {
                            out.push(c);
                        }
                    }
                    _ => return None,
                }
            }
            c => out.push(c as char),
        }
    }
    None
}

fn extract_declared_license_from_members(members: &[ProvMember]) -> String {
    for target in ["info/about.json", "info/index.json"] {
        for m in members {
            if m.kind == "file" && strip_dot_slash(&m.path) == target {
                if let Ok(txt) = std::str::from_utf8(&m.data) {
                    let lic = extract_json_license_field(txt);
                    if !lic.is_empty() {
                        return lic;
                    }
                }
            }
        }
    }
    String::new()
}

// ---------------------------------------------------------------------------
// Checks (2) - (7)
// ---------------------------------------------------------------------------

fn is_patch_path_unsafe(raw_path: &str) -> bool {
    if raw_path.is_empty() || raw_path == "/dev/null" {
        return false;
    }
    if raw_path.starts_with(['/', '\\']) || raw_path.contains('\\') || has_drive_prefix(raw_path) {
        return true;
    }
    raw_path.split('/').any(|seg| seg == "..")
}

fn strip_diff_ab_prefix(raw_path: &str) -> String {
    let p = raw_path.split('\t').next().unwrap_or("").trim();
    if p == "/dev/null" {
        return p.to_string();
    }
    if let Some(rest) = p.strip_prefix("a/").or_else(|| p.strip_prefix("b/")) {
        return rest.to_string();
    }
    p.to_string()
}

fn is_git_symlink_mode_line(line: &str) -> bool {
    for prefix in ["new file mode ", "old mode ", "new mode "] {
        if let Some(rest) = line.strip_prefix(prefix) {
            if rest.split_whitespace().next() == Some("120000") {
                return true;
            }
        }
    }
    if let Some(rest) = line.strip_prefix("index ") {
        let mut parts = rest.split_whitespace();
        let first = parts.next().unwrap_or("");
        let second = parts.next().unwrap_or("");
        if first.contains("..") && second == "120000" {
            return true;
        }
    }
    false
}

fn check_patch_traversal(patches: &[(String, String)]) -> Option<BTreeMap<String, JsonVal>> {
    for (patch_name, patch_text) in patches {
        for line in patch_text.lines() {
            if is_git_symlink_mode_line(line) {
                let mut w = BTreeMap::new();
                w.insert(
                    "detail".to_string(),
                    JsonVal::Str("symlink_mode_120000_forbidden".to_string()),
                );
                w.insert("path".to_string(), JsonVal::Str(line.trim().to_string()));
                w.insert("patch".to_string(), JsonVal::Str(patch_name.clone()));
                return Some(w);
            }
            if let Some(rest) = line.strip_prefix("diff --git ") {
                for part in rest.split_whitespace().take(2) {
                    let stripped = strip_diff_ab_prefix(part);
                    if is_patch_path_unsafe(&stripped) {
                        let mut w = BTreeMap::new();
                        w.insert(
                            "detail".to_string(),
                            JsonVal::Str("unsafe_diff_header_path".to_string()),
                        );
                        w.insert("path".to_string(), JsonVal::Str(part.to_string()));
                        w.insert("patch".to_string(), JsonVal::Str(patch_name.clone()));
                        return Some(w);
                    }
                }
            } else if line.starts_with("--- ") || line.starts_with("+++ ") {
                let raw_target = &line[4..];
                let stripped = strip_diff_ab_prefix(raw_target);
                if is_patch_path_unsafe(&stripped) {
                    let display = raw_target.split('\t').next().unwrap_or("").trim();
                    let mut w = BTreeMap::new();
                    w.insert(
                        "detail".to_string(),
                        JsonVal::Str("unsafe_patch_path".to_string()),
                    );
                    w.insert("path".to_string(), JsonVal::Str(display.to_string()));
                    w.insert("patch".to_string(), JsonVal::Str(patch_name.clone()));
                    return Some(w);
                }
            } else {
                for prefix in ["rename from ", "rename to ", "copy from ", "copy to "] {
                    if let Some(rest) = line.strip_prefix(prefix) {
                        let raw_target = rest.trim();
                        if is_patch_path_unsafe(raw_target) {
                            let mut w = BTreeMap::new();
                            w.insert(
                                "detail".to_string(),
                                JsonVal::Str("unsafe_rename_or_copy_path".to_string()),
                            );
                            w.insert("path".to_string(), JsonVal::Str(raw_target.to_string()));
                            w.insert("patch".to_string(), JsonVal::Str(patch_name.clone()));
                            return Some(w);
                        }
                    }
                }
            }
        }
    }
    None
}

fn check_unreferenced_patches(
    patches: &[(String, String)],
    disk_patch_names: &[String],
) -> Option<BTreeMap<String, JsonVal>> {
    let referenced: BTreeSet<&str> = patches.iter().map(|(n, _)| n.as_str()).collect();
    let referenced_list: Vec<JsonVal> = referenced
        .iter()
        .map(|s| JsonVal::Str((*s).to_string()))
        .collect();
    for dname in disk_patch_names {
        if !referenced.contains(dname.as_str()) {
            let mut w = BTreeMap::new();
            w.insert("patch".to_string(), JsonVal::Str(dname.clone()));
            w.insert(
                "referenced_patches".to_string(),
                JsonVal::Arr(referenced_list),
            );
            return Some(w);
        }
    }
    None
}

fn split_source_lines(text: &str) -> Vec<&str> {
    if text.is_empty() {
        return Vec::new();
    }
    let mut lines: Vec<&str> = text.split('\n').collect();
    if lines.last() == Some(&"") {
        lines.pop();
    }
    for ln in &mut lines {
        if let Some(stripped) = ln.strip_suffix('\r') {
            *ln = stripped;
        }
    }
    lines
}

fn parse_hunk_pair(part: &str, prefix: char) -> Option<(i64, i64)> {
    let rest = part.strip_prefix(prefix)?;
    if let Some((a, b)) = rest.split_once(',') {
        let start = a.parse::<i64>().ok()?;
        let count = b.parse::<i64>().ok()?;
        Some((start, count))
    } else {
        let start = rest.parse::<i64>().ok()?;
        Some((start, 1))
    }
}

fn parse_hunk_header(line: &str) -> Option<(i64, i64, i64, i64)> {
    let rest = line.strip_prefix("@@ ")?;
    let end = rest.find(" @@")?;
    let inner = &rest[..end];
    let mut parts = inner.split(' ');
    let old_part = parts.next()?;
    let new_part = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    let (old_start, old_count) = parse_hunk_pair(old_part, '-')?;
    let (new_start, new_count) = parse_hunk_pair(new_part, '+')?;
    Some((old_start, old_count, new_start, new_count))
}

fn check_patch_hunk_anchoring(
    patches: &[(String, String)],
    source_files: &BTreeMap<String, String>,
) -> Option<BTreeMap<String, JsonVal>> {
    if source_files.is_empty() || patches.is_empty() {
        return None;
    }
    for (patch_name, patch_text) in patches {
        let lines = split_source_lines(patch_text);
        let mut i = 0usize;
        let mut old_path = String::new();
        let mut new_path = String::new();
        let mut cumulative_delta = 0i64;

        while i < lines.len() {
            let ln = lines[i];
            if let Some(rest) = ln.strip_prefix("--- ") {
                old_path = strip_dot_slash(&strip_diff_ab_prefix(rest)).to_string();
                cumulative_delta = 0;
                i += 1;
                continue;
            }
            if let Some(rest) = ln.strip_prefix("+++ ") {
                new_path = strip_dot_slash(&strip_diff_ab_prefix(rest)).to_string();
                cumulative_delta = 0;
                i += 1;
                continue;
            }
            let Some((old_start, old_count, new_start, new_count)) = parse_hunk_header(ln) else {
                i += 1;
                continue;
            };
            let target = if !old_path.is_empty() && old_path != "/dev/null" {
                old_path.as_str()
            } else {
                new_path.as_str()
            };
            if target.is_empty() || target == "/dev/null" {
                i += 1;
                continue;
            }
            let Some(src_text) = source_files.get(target) else {
                if old_path != "/dev/null" {
                    let mut w = BTreeMap::new();
                    w.insert(
                        "detail".to_string(),
                        JsonVal::Str("missing_source_file".to_string()),
                    );
                    w.insert("hunk".to_string(), JsonVal::Str(ln.to_string()));
                    w.insert("patch".to_string(), JsonVal::Str(patch_name.clone()));
                    w.insert("target".to_string(), JsonVal::Str(target.to_string()));
                    return Some(w);
                }
                i += 1;
                continue;
            };

            if old_count > 0 && new_count > 0 && new_start != old_start + cumulative_delta {
                let mut w = BTreeMap::new();
                w.insert(
                    "detail".to_string(),
                    JsonVal::Str("hunk_header_offset_drift".to_string()),
                );
                w.insert(
                    "expected_new_start".to_string(),
                    JsonVal::Int(old_start + cumulative_delta),
                );
                w.insert("hunk".to_string(), JsonVal::Str(ln.to_string()));
                w.insert("new_start".to_string(), JsonVal::Int(new_start));
                w.insert("patch".to_string(), JsonVal::Str(patch_name.clone()));
                w.insert("target".to_string(), JsonVal::Str(target.to_string()));
                return Some(w);
            }

            let src_lines = split_source_lines(src_text);
            let mut src_idx = if old_count == 0 {
                old_start
            } else {
                old_start - 1
            };
            if src_idx < 0 || (src_idx as usize) > src_lines.len() {
                let mut w = BTreeMap::new();
                w.insert(
                    "detail".to_string(),
                    JsonVal::Str("hunk_start_out_of_bounds".to_string()),
                );
                w.insert("hunk".to_string(), JsonVal::Str(ln.to_string()));
                w.insert("patch".to_string(), JsonVal::Str(patch_name.clone()));
                w.insert("target".to_string(), JsonVal::Str(target.to_string()));
                return Some(w);
            }

            let mut seen_old = 0i64;
            let mut seen_new = 0i64;
            let mut j = i + 1;
            while j < lines.len() && (seen_old < old_count || seen_new < new_count) {
                let hline = lines[j];
                if hline.starts_with('\\') {
                    j += 1;
                    continue;
                }
                if hline.is_empty() {
                    let mut w = BTreeMap::new();
                    w.insert(
                        "detail".to_string(),
                        JsonVal::Str("unexpected_empty_hunk_line".to_string()),
                    );
                    w.insert("hunk".to_string(), JsonVal::Str(ln.to_string()));
                    w.insert("patch".to_string(), JsonVal::Str(patch_name.clone()));
                    w.insert("target".to_string(), JsonVal::Str(target.to_string()));
                    return Some(w);
                }
                let tag = hline.as_bytes()[0];
                let body = &hline[1..];
                if tag == b' ' {
                    let idx_u = src_idx as usize;
                    if idx_u >= src_lines.len() || src_lines[idx_u] != body {
                        let mut w = BTreeMap::new();
                        w.insert(
                            "detail".to_string(),
                            JsonVal::Str("context_line_mismatch".to_string()),
                        );
                        w.insert("hunk".to_string(), JsonVal::Str(ln.to_string()));
                        w.insert("line_number".to_string(), JsonVal::Int(src_idx + 1));
                        w.insert("patch".to_string(), JsonVal::Str(patch_name.clone()));
                        w.insert("target".to_string(), JsonVal::Str(target.to_string()));
                        return Some(w);
                    }
                    src_idx += 1;
                    seen_old += 1;
                    seen_new += 1;
                } else if tag == b'-' {
                    let idx_u = src_idx as usize;
                    if idx_u >= src_lines.len() || src_lines[idx_u] != body {
                        let mut w = BTreeMap::new();
                        w.insert(
                            "detail".to_string(),
                            JsonVal::Str("deletion_line_mismatch".to_string()),
                        );
                        w.insert("hunk".to_string(), JsonVal::Str(ln.to_string()));
                        w.insert("line_number".to_string(), JsonVal::Int(src_idx + 1));
                        w.insert("patch".to_string(), JsonVal::Str(patch_name.clone()));
                        w.insert("target".to_string(), JsonVal::Str(target.to_string()));
                        return Some(w);
                    }
                    src_idx += 1;
                    seen_old += 1;
                } else if tag == b'+' {
                    seen_new += 1;
                } else {
                    break;
                }
                j += 1;
            }

            if seen_old != old_count || seen_new != new_count {
                let mut w = BTreeMap::new();
                w.insert(
                    "detail".to_string(),
                    JsonVal::Str("hunk_line_count_mismatch".to_string()),
                );
                w.insert("hunk".to_string(), JsonVal::Str(ln.to_string()));
                w.insert("patch".to_string(), JsonVal::Str(patch_name.clone()));
                w.insert("target".to_string(), JsonVal::Str(target.to_string()));
                return Some(w);
            }
            cumulative_delta += new_count - old_count;
            i = j;
        }
    }
    None
}

fn is_primary_license_path(path: &str) -> bool {
    let norm = strip_dot_slash(path);
    let lower = norm.to_ascii_lowercase();
    let base = basename(norm).to_ascii_lowercase();
    if lower.starts_with("info/licenses/") && !lower.ends_with('/') {
        return true;
    }
    if lower.contains(".dist-info/licenses/") && !lower.ends_with('/') {
        return true;
    }
    base.starts_with("license")
        || base.starts_with("licence")
        || base == "copying"
        || base.starts_with("copying.")
}

fn is_thirdparty_notice_path(path: &str) -> bool {
    let base = basename(path).to_ascii_lowercase();
    base.starts_with("thirdparty")
        || base.starts_with("third_party")
        || base.starts_with("third-party")
        || base.starts_with("notice")
        || base.starts_with("bundle_licenses")
}

fn is_apache_2(declared_license: &str) -> bool {
    let low = declared_license.to_ascii_lowercase();
    low.contains("apache-2.0") || low.contains("apache 2.0")
}

fn is_purely_permissive_license(declared_license: &str) -> bool {
    let raw = declared_license.trim().to_ascii_uppercase();
    if raw.is_empty() {
        return false;
    }
    for bad in ["GPL", "AGPL", "LGPL", "SSPL", "MPL", "COPYLEFT", "EPL", "CDDL"] {
        if raw.contains(bad) {
            return false;
        }
    }
    let mut tokens = Vec::new();
    let mut cur = String::new();
    for ch in raw.chars() {
        if matches!(ch, '(' | ')' | ',' | '/') {
            let t = cur.trim();
            if !t.is_empty() {
                tokens.push(t.to_string());
            }
            cur.clear();
        } else if ch.is_ascii_whitespace() {
            let t = cur.trim();
            if !t.is_empty() {
                if !matches!(t, "AND" | "OR" | "WITH") {
                    tokens.push(t.to_string());
                }
                cur.clear();
            }
        } else {
            cur.push(ch);
        }
    }
    let tail = cur.trim();
    if !tail.is_empty() && !matches!(tail, "AND" | "OR" | "WITH") {
        tokens.push(tail.to_string());
    }
    if tokens.is_empty() {
        return false;
    }
    for tok in &tokens {
        if PERMISSIVE_TOKENS.contains(&tok.as_str()) || tok.starts_with("BSD") {
            continue;
        }
        return false;
    }
    true
}

fn find_strong_copyleft_marker(text_upper: &str) -> Option<&'static str> {
    if STRONG_COPYLEFT_EXEMPTIONS
        .iter()
        .any(|ex| text_upper.contains(ex))
    {
        return None;
    }
    for &marker in STRONG_COPYLEFT_MARKERS {
        let mut search_from = 0usize;
        while let Some(rel) = text_upper[search_from..].find(marker) {
            let idx = search_from + rel;
            if (marker == "GPL-2" || marker == "GPL-3")
                && idx > 0
                && text_upper.as_bytes()[idx - 1] == b'L'
            {
                search_from = idx + 1;
                continue;
            }
            return Some(marker);
        }
    }
    None
}

fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return true;
    }
    haystack.windows(needle.len()).any(|w| w == needle)
}

fn detect_static_bundle(members: &[ProvMember]) -> Option<(&'static str, String)> {
    for m in members {
        let norm = strip_dot_slash(&m.path);
        if norm.contains(".cargo/registry/src/") {
            return Some(("cargo_registry_path", m.path.clone()));
        }
        if norm.contains("rustc/") {
            return Some(("rustc_path", m.path.clone()));
        }
        if norm == "go.mod" || norm.ends_with("/go.mod") {
            return Some(("go_mod_path", m.path.clone()));
        }
        if norm.ends_with(".a") {
            return Some(("static_archive_a", m.path.clone()));
        }
        if m.kind == "file" && !m.data.is_empty() {
            if contains_bytes(&m.data, b".cargo/registry/src/") {
                return Some(("cargo_registry_bytes", m.path.clone()));
            }
            if contains_bytes(&m.data, b"rustc/") {
                return Some(("rustc_bytes", m.path.clone()));
            }
            if contains_bytes(&m.data, b"\xff Go buildinf:") {
                return Some(("go_buildinf_bytes", m.path.clone()));
            }
        }
    }
    None
}

#[allow(clippy::too_many_arguments)]
fn audit_provenance_ir(
    artifact_sha256: &str,
    input_sha256: &str,
    members: &[ProvMember],
    explicit_license_files: &[ProvMember],
    declared_license: &str,
    patches: &[(String, String)],
    source_files: &BTreeMap<String, String>,
    disk_patch_names: &[String],
    require_thirdparty_on_static: bool,
) -> JsonVal {
    // (1) Archive safety dominance
    for m in members {
        if is_unsafe_member_path(&m.path) {
            let mut w = BTreeMap::new();
            w.insert("link_target".to_string(), JsonVal::Str(m.link_target.clone()));
            w.insert("member".to_string(), JsonVal::Str(m.path.clone()));
            return make_provenance_resp(
                artifact_sha256,
                input_sha256,
                "BLACK",
                "BLACK_UNSAFE_MEMBER_PATH",
                w,
            );
        }
        if (m.kind == "symlink" || m.kind == "hardlink") && is_escaping_link(&m.path, &m.link_target)
        {
            let mut w = BTreeMap::new();
            w.insert("link_target".to_string(), JsonVal::Str(m.link_target.clone()));
            w.insert("member".to_string(), JsonVal::Str(m.path.clone()));
            return make_provenance_resp(
                artifact_sha256,
                input_sha256,
                "BLACK",
                "BLACK_ESCAPING_LINK",
                w,
            );
        }
    }

    // (2) Patch path traversal
    if let Some(w) = check_patch_traversal(patches) {
        return make_provenance_resp(
            artifact_sha256,
            input_sha256,
            "BLACK",
            "BLACK_PATCH_PATH_TRAVERSAL",
            w,
        );
    }

    // (3) Unreferenced disk patches
    if let Some(w) = check_unreferenced_patches(patches, disk_patch_names) {
        return make_provenance_resp(
            artifact_sha256,
            input_sha256,
            "BLACK",
            "BLACK_UNREFERENCED_PATCH",
            w,
        );
    }

    // (4) Exact zero-fuzz unified-diff hunk anchoring
    if let Some(w) = check_patch_hunk_anchoring(patches, source_files) {
        return make_provenance_resp(
            artifact_sha256,
            input_sha256,
            "BLACK",
            "BLACK_PATCH_FUZZ_OR_DRIFT",
            w,
        );
    }

    // Collect primary license files
    let mut primary_licenses: Vec<&ProvMember> = Vec::new();
    let mut seen_lic_paths: BTreeSet<String> = BTreeSet::new();
    for m in explicit_license_files {
        let norm = strip_dot_slash(&m.path).to_string();
        if seen_lic_paths.insert(norm) {
            primary_licenses.push(m);
        }
    }
    for m in members {
        if m.kind == "file" && is_primary_license_path(&m.path) {
            let norm = strip_dot_slash(&m.path).to_string();
            if seen_lic_paths.insert(norm) {
                primary_licenses.push(m);
            }
        }
    }

    // (5) Primary license completeness
    let complete_count = primary_licenses
        .iter()
        .filter(|m| non_ws_len(&m.data) >= 64)
        .count();
    if complete_count == 0 {
        let mut w = BTreeMap::new();
        w.insert(
            "declared_license".to_string(),
            JsonVal::Str(declared_license.to_string()),
        );
        w.insert(
            "detail".to_string(),
            JsonVal::Str("no_complete_license_file_ge_64_bytes".to_string()),
        );
        w.insert(
            "license_files".to_string(),
            JsonVal::Arr(
                primary_licenses
                    .iter()
                    .map(|m| JsonVal::Str(m.path.clone()))
                    .collect(),
            ),
        );
        return make_provenance_resp(
            artifact_sha256,
            input_sha256,
            "BLACK",
            "BLACK_LICENSE_INCOMPLETE",
            w,
        );
    }
    if is_apache_2(declared_license) {
        let apache_ok = primary_licenses.iter().any(|m| {
            let txt = String::from_utf8_lossy(&m.data);
            txt.contains("END OF TERMS AND CONDITIONS")
                || (txt.contains("Apache License")
                    && txt.contains("Version 2.0")
                    && m.data.len() >= 500)
        });
        if !apache_ok {
            let mut w = BTreeMap::new();
            w.insert(
                "declared_license".to_string(),
                JsonVal::Str(declared_license.to_string()),
            );
            w.insert(
                "detail".to_string(),
                JsonVal::Str("apache_2_0_text_incomplete".to_string()),
            );
            w.insert(
                "license_files".to_string(),
                JsonVal::Arr(
                    primary_licenses
                        .iter()
                        .map(|m| JsonVal::Str(m.path.clone()))
                        .collect(),
                ),
            );
            return make_provenance_resp(
                artifact_sha256,
                input_sha256,
                "BLACK",
                "BLACK_LICENSE_INCOMPLETE",
                w,
            );
        }
    }

    // (6) Static-bundle third-party attribution
    let static_hit = detect_static_bundle(members);
    let mut info_license_paths: BTreeSet<String> = BTreeSet::new();
    for m in members.iter().chain(explicit_license_files.iter()) {
        let norm = strip_dot_slash(&m.path);
        if m.kind == "file" && norm.to_ascii_lowercase().starts_with("info/licenses/") {
            info_license_paths.insert(norm.to_string());
        }
    }
    if let Some((indicator, ref offending_member)) = static_hit {
        if require_thirdparty_on_static {
            let has_notice = members
                .iter()
                .chain(explicit_license_files.iter())
                .any(|m| m.kind == "file" && is_thirdparty_notice_path(&m.path) && !m.data.is_empty());
            if !has_notice && info_license_paths.len() < 2 {
                let mut w = BTreeMap::new();
                w.insert("indicator".to_string(), JsonVal::Str(indicator.to_string()));
                w.insert(
                    "info_license_count".to_string(),
                    JsonVal::Int(info_license_paths.len() as i64),
                );
                w.insert("member".to_string(), JsonVal::Str(offending_member.clone()));
                return make_provenance_resp(
                    artifact_sha256,
                    input_sha256,
                    "BLACK",
                    "BLACK_UNATTRIBUTED_STATIC_BUNDLE",
                    w,
                );
            }
        }
    }

    // (7) License reciprocity conflict
    if is_purely_permissive_license(declared_license) {
        let mut audit_docs: Vec<&ProvMember> = primary_licenses.clone();
        let mut seen_doc: BTreeSet<String> = primary_licenses
            .iter()
            .map(|m| strip_dot_slash(&m.path).to_string())
            .collect();
        for m in members {
            let norm = strip_dot_slash(&m.path).to_string();
            if m.kind == "file" && !seen_doc.contains(&norm) && is_thirdparty_notice_path(&m.path) {
                seen_doc.insert(norm);
                audit_docs.push(m);
            }
        }
        for doc in audit_docs {
            let txt_upper = String::from_utf8_lossy(&doc.data).to_ascii_uppercase();
            if let Some(marker) = find_strong_copyleft_marker(&txt_upper) {
                let mut w = BTreeMap::new();
                w.insert(
                    "declared_license".to_string(),
                    JsonVal::Str(declared_license.to_string()),
                );
                w.insert(
                    "matched_copyleft".to_string(),
                    JsonVal::Str(marker.to_string()),
                );
                w.insert("member".to_string(), JsonVal::Str(doc.path.clone()));
                return make_provenance_resp(
                    artifact_sha256,
                    input_sha256,
                    "BLACK",
                    "BLACK_LICENSE_RECIPROCITY_CONFLICT",
                    w,
                );
            }
        }
    }

    // (8) Verified WHITE
    let mut w = BTreeMap::new();
    w.insert(
        "declared_license".to_string(),
        JsonVal::Str(declared_license.to_string()),
    );
    w.insert(
        "license_file_count".to_string(),
        JsonVal::Int(primary_licenses.len() as i64),
    );
    w.insert("member_count".to_string(), JsonVal::Int(members.len() as i64));
    w.insert("patch_count".to_string(), JsonVal::Int(patches.len() as i64));
    w.insert(
        "static_bundle_detected".to_string(),
        JsonVal::Bool(static_hit.is_some()),
    );
    make_provenance_resp(
        artifact_sha256,
        input_sha256,
        "WHITE",
        "WHITE_PROVENANCE_VERIFIED",
        w,
    )
}

#[allow(clippy::too_many_arguments)]
fn compute_ir_input_sha256(
    artifact_sha256: &str,
    declared_license: &str,
    members: &[ProvMember],
    explicit_license_files: &[ProvMember],
    patches: &[(String, String)],
    source_files: &BTreeMap<String, String>,
    disk_patch_names: &[String],
    require_thirdparty_on_static: bool,
) -> String {
    let mem_ir: Vec<JsonVal> = members
        .iter()
        .map(|m| {
            let mut mo = BTreeMap::new();
            mo.insert("data_sha256".to_string(), JsonVal::Str(m.data_sha256.clone()));
            mo.insert("kind".to_string(), JsonVal::Str(m.kind.clone()));
            mo.insert("link_target".to_string(), JsonVal::Str(m.link_target.clone()));
            mo.insert("path".to_string(), JsonVal::Str(m.path.clone()));
            mo.insert("size".to_string(), JsonVal::Int(m.data.len() as i64));
            JsonVal::Obj(mo)
        })
        .collect();
    let lic_ir: Vec<JsonVal> = explicit_license_files
        .iter()
        .map(|m| {
            let mut lo = BTreeMap::new();
            lo.insert("data_sha256".to_string(), JsonVal::Str(m.data_sha256.clone()));
            lo.insert("path".to_string(), JsonVal::Str(m.path.clone()));
            lo.insert("size".to_string(), JsonVal::Int(m.data.len() as i64));
            JsonVal::Obj(lo)
        })
        .collect();
    let patch_ir: Vec<JsonVal> = patches
        .iter()
        .map(|(name, txt)| {
            let mut po = BTreeMap::new();
            po.insert("name".to_string(), JsonVal::Str(name.clone()));
            po.insert("sha256".to_string(), JsonVal::Str(sha256_hex(txt.as_bytes())));
            JsonVal::Obj(po)
        })
        .collect();
    let src_ir: Vec<JsonVal> = source_files
        .iter()
        .map(|(k, v)| {
            let mut so = BTreeMap::new();
            so.insert("path".to_string(), JsonVal::Str(k.clone()));
            so.insert("sha256".to_string(), JsonVal::Str(sha256_hex(v.as_bytes())));
            JsonVal::Obj(so)
        })
        .collect();
    let disk_ir: Vec<JsonVal> = disk_patch_names
        .iter()
        .map(|s| JsonVal::Str(s.clone()))
        .collect();

    let mut root = BTreeMap::new();
    root.insert(
        "artifact_sha256".to_string(),
        JsonVal::Str(artifact_sha256.to_string()),
    );
    root.insert(
        "cmd".to_string(),
        JsonVal::Str("prove_provenance".to_string()),
    );
    root.insert(
        "declared_license".to_string(),
        JsonVal::Str(declared_license.to_string()),
    );
    root.insert("disk_patch_names".to_string(), JsonVal::Arr(disk_ir));
    root.insert("license_files".to_string(), JsonVal::Arr(lic_ir));
    root.insert("members".to_string(), JsonVal::Arr(mem_ir));
    root.insert("patches".to_string(), JsonVal::Arr(patch_ir));
    root.insert(
        "require_thirdparty_on_static".to_string(),
        JsonVal::Bool(require_thirdparty_on_static),
    );
    root.insert("source_files".to_string(), JsonVal::Arr(src_ir));
    sha256_hex(to_canonical_json(&JsonVal::Obj(root)).as_bytes())
}

fn parse_patches_arg(obj: &BTreeMap<String, JsonVal>) -> Vec<(String, String)> {
    let mut out = Vec::new();
    match obj.get("patches") {
        Some(JsonVal::Obj(map)) => {
            for (k, v) in map {
                if let JsonVal::Str(s) = v {
                    out.push((k.clone(), s.clone()));
                }
            }
        }
        Some(JsonVal::Arr(items)) => {
            for (idx, item) in items.iter().enumerate() {
                match item {
                    JsonVal::Obj(m) => {
                        let name = match m.get("name") {
                            Some(JsonVal::Str(s)) => s.clone(),
                            _ => format!("patch_{idx}.patch"),
                        };
                        let content = match m.get("content").or_else(|| m.get("diff")).or_else(|| m.get("text")) {
                            Some(JsonVal::Str(s)) => s.clone(),
                            _ => String::new(),
                        };
                        out.push((name, content));
                    }
                    JsonVal::Str(s) => {
                        out.push((format!("patch_{idx}.patch"), s.clone()));
                    }
                    _ => {}
                }
            }
        }
        _ => {}
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
}

fn parse_source_files_arg(obj: &BTreeMap<String, JsonVal>) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    if let Some(JsonVal::Obj(map)) = obj.get("source_files") {
        for (k, v) in map {
            if let JsonVal::Str(s) = v {
                out.insert(strip_dot_slash(k).to_string(), s.clone());
            }
        }
    }
    out
}

fn parse_ir_members_arg(obj: &BTreeMap<String, JsonVal>) -> Vec<ProvMember> {
    let mut out = Vec::new();
    for item in as_arr(obj, "members") {
        let JsonVal::Obj(m) = item else {
            continue;
        };
        let path = as_str(m, "path").to_string();
        let raw_kind = as_str(m, "kind");
        let kind = if raw_kind.is_empty() {
            "file".to_string()
        } else {
            raw_kind.to_string()
        };
        let link_target = as_str(m, "link_target").to_string();
        let data = if let Some(JsonVal::Str(hex_s)) = m.get("data_hex") {
            if !hex_s.is_empty() {
                hex_decode(hex_s).unwrap_or_default()
            } else {
                Vec::new()
            }
        } else if let Some(JsonVal::Str(txt)) = m.get("text") {
            txt.as_bytes().to_vec()
        } else {
            Vec::new()
        };
        let raw_sha = as_str(m, "data_sha256");
        let dsha = if raw_sha.is_empty() {
            sha256_hex(&data)
        } else {
            raw_sha.to_string()
        };
        out.push(ProvMember {
            path,
            kind,
            link_target,
            data,
            data_sha256: dsha,
        });
    }
    out
}

fn parse_explicit_license_files_arg(obj: &BTreeMap<String, JsonVal>) -> Vec<ProvMember> {
    let mut out = Vec::new();
    match obj.get("license_files") {
        Some(JsonVal::Obj(map)) => {
            for (k, v) in map {
                if let JsonVal::Str(s) = v {
                    let data = s.as_bytes().to_vec();
                    let dsha = sha256_hex(&data);
                    out.push(ProvMember {
                        path: k.clone(),
                        kind: "file".to_string(),
                        link_target: String::new(),
                        data,
                        data_sha256: dsha,
                    });
                }
            }
        }
        Some(JsonVal::Arr(items)) => {
            for (idx, item) in items.iter().enumerate() {
                match item {
                    JsonVal::Obj(m) => {
                        let path = match m.get("path") {
                            Some(JsonVal::Str(s)) => s.clone(),
                            _ => format!("LICENSE_{idx}"),
                        };
                        let txt = match m.get("text").or_else(|| m.get("content")) {
                            Some(JsonVal::Str(s)) => s.clone(),
                            _ => String::new(),
                        };
                        let data = txt.as_bytes().to_vec();
                        let dsha = sha256_hex(&data);
                        out.push(ProvMember {
                            path,
                            kind: "file".to_string(),
                            link_target: String::new(),
                            data,
                            data_sha256: dsha,
                        });
                    }
                    JsonVal::Str(s) => {
                        let data = s.as_bytes().to_vec();
                        let dsha = sha256_hex(&data);
                        out.push(ProvMember {
                            path: format!("LICENSE_{idx}"),
                            kind: "file".to_string(),
                            link_target: String::new(),
                            data,
                            data_sha256: dsha,
                        });
                    }
                    _ => {}
                }
            }
        }
        _ => {}
    }
    out
}

pub fn handle_prove_provenance(obj: &BTreeMap<String, JsonVal>) -> JsonVal {
    let raw_declared = as_str(obj, "declared_license").trim().to_string();
    let patches = parse_patches_arg(obj);
    let source_files = parse_source_files_arg(obj);
    let disk_patch_names = as_str_vec(obj, "disk_patch_names");
    let require_tp = as_bool(obj, "require_thirdparty_on_static", true);

    let archive_path = as_str(obj, "archive_path");
    if !archive_path.is_empty() && !obj.contains_key("members") {
        let max_archive_bytes = as_int(obj, "max_archive_bytes", DEFAULT_MAX_ARCHIVE_BYTES as i64)
            .clamp(1, HARD_MAX_ARCHIVE_BYTES as i64)
            as usize;
        let max_expansion_ratio =
            as_int(obj, "max_expansion_ratio", DEFAULT_MAX_EXPANSION_RATIO as i64).max(1) as usize;
        let (art_sha, members) = match load_all_archive_members_from_path(
            archive_path,
            max_archive_bytes,
            max_expansion_ratio,
        ) {
            Ok(pair) => pair,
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
                let inp = compute_pre_ir_input_sha256(&artifact_sha256, &raw_declared, require_tp);
                let mut w = BTreeMap::new();
                w.insert("detail".to_string(), JsonVal::Str(detail));
                w.insert(
                    "max_archive_bytes".to_string(),
                    JsonVal::Int(max_archive_bytes as i64),
                );
                return make_provenance_resp(
                    &artifact_sha256,
                    &inp,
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
                let inp = compute_pre_ir_input_sha256(&artifact_sha256, &raw_declared, require_tp);
                let rc = if is_unsafe_member_path(&member) {
                    "BLACK_UNSAFE_MEMBER_PATH"
                } else {
                    "BLACK_ESCAPING_LINK"
                };
                let mut w = BTreeMap::new();
                w.insert("link_target".to_string(), JsonVal::Str(link_target));
                w.insert("member".to_string(), JsonVal::Str(member));
                return make_provenance_resp(&artifact_sha256, &inp, "BLACK", rc, w);
            }
            Err(ArchiveLoadError::Malformed {
                detail,
                artifact_sha256,
            }) => {
                let inp = compute_pre_ir_input_sha256(&artifact_sha256, &raw_declared, require_tp);
                let mut w = BTreeMap::new();
                w.insert("detail".to_string(), JsonVal::Str(detail));
                return make_provenance_resp(
                    &artifact_sha256,
                    &inp,
                    "BLACK",
                    "BLACK_MALFORMED_ARCHIVE",
                    w,
                );
            }
        };

        let eff_lic = if !raw_declared.is_empty() {
            raw_declared
        } else {
            extract_declared_license_from_members(&members)
        };
        let inp_sha = compute_ir_input_sha256(
            &art_sha,
            &eff_lic,
            &members,
            &[],
            &patches,
            &source_files,
            &disk_patch_names,
            require_tp,
        );
        return audit_provenance_ir(
            &art_sha,
            &inp_sha,
            &members,
            &[],
            &eff_lic,
            &patches,
            &source_files,
            &disk_patch_names,
            require_tp,
        );
    }

    let art_sha = as_str(obj, "artifact_sha256").to_string();
    let members = parse_ir_members_arg(obj);
    let explicit_lics = parse_explicit_license_files_arg(obj);

    let mut eff_lic = raw_declared;
    if eff_lic.is_empty() {
        if let Some(JsonVal::Obj(about)) = obj.get("about").or_else(|| obj.get("about_json")) {
            let l = as_str(about, "license").trim();
            if !l.is_empty() {
                eff_lic = l.to_string();
            }
        }
    }
    if eff_lic.is_empty() {
        if let Some(JsonVal::Obj(index)) = obj.get("index").or_else(|| obj.get("index_json")) {
            let l = as_str(index, "license").trim();
            if !l.is_empty() {
                eff_lic = l.to_string();
            }
        }
    }
    if eff_lic.is_empty() {
        eff_lic = extract_declared_license_from_members(&members);
    }

    let inp_sha = compute_ir_input_sha256(
        &art_sha,
        &eff_lic,
        &members,
        &explicit_lics,
        &patches,
        &source_files,
        &disk_patch_names,
        require_tp,
    );
    audit_provenance_ir(
        &art_sha,
        &inp_sha,
        &members,
        &explicit_lics,
        &eff_lic,
        &patches,
        &source_files,
        &disk_patch_names,
        require_tp,
    )
}
