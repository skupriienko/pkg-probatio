#![forbid(unsafe_code)]
//! Pure Safe Rust worker binary (`pkg-probatio-worker`) over bounded JSON stdio.

mod archive;
mod autopsy;
mod dlopen;
mod freethread;
mod inflate;
mod json;
mod notary;
mod payload;
mod pip_bridge;
mod provenance_audit;
mod quotient;
mod recipe;
mod recipe_v1_parity;
mod revdep;
mod script;
mod sha256;
mod split_clobber;
mod sysroot_floor;
mod wave_pinch;
mod zstd;

use std::io::{self, BufRead, BufReader, BufWriter, Read, Write};

use crate::autopsy::handle_autopsy_build;
use crate::dlopen::handle_prove_dlopen;
use crate::freethread::handle_prove_freethread;
use crate::json::{as_str, json_escape, to_canonical_json, val_has_bidi_or_nul, JsonParser, JsonVal};
use crate::notary::handle_notarize_release;
use crate::payload::handle_prove_payload;
use crate::pip_bridge::handle_prove_pip_bridge;
use crate::provenance_audit::handle_prove_provenance;
use crate::quotient::handle_bisect_builds;
use crate::recipe::handle_prove_recipe;
use crate::recipe_v1_parity::handle_prove_recipe_v1;
use crate::revdep::handle_prove_revdep;
use crate::script::handle_prove_script;
use crate::split_clobber::handle_prove_clobber;
use crate::sysroot_floor::handle_prove_sysroot;
use crate::wave_pinch::handle_prove_waves;
use crate::zstd::handle_decompress_zstd;

pub const MAX_STDIN_BYTES: usize = 4_194_304;

pub fn dispatch(input: &str) -> String {
    if input.bytes().any(|b| b == 0) {
        return "{\"error\":\"REJECTED_BIDI_OR_NUL\",\"ok\":false}".to_string();
    }
    let mut parser = JsonParser::new(input);
    let val = match parser.parse_root() {
        Ok(v) => v,
        Err(e) => return format!("{{\"error\":{},\"ok\":false}}", json_escape(&e)),
    };
    let JsonVal::Obj(obj) = &val else {
        return "{\"error\":\"expected json object\",\"ok\":false}".to_string();
    };
    let cmd = as_str(obj, "cmd");
    let skip_bidi_key = if cmd == "autopsy_build" {
        Some("log_text")
    } else {
        None
    };
    if val_has_bidi_or_nul(&val, skip_bidi_key) {
        return "{\"error\":\"REJECTED_BIDI_OR_NUL\",\"ok\":false}".to_string();
    }
    match cmd {
        "ping" => {
            "{\"ok\":true,\"protocol\":\"json-stdio-v1\",\"worker\":\"pkg-probatio-worker\"}"
                .to_string()
        }
        "prove_recipe" => to_canonical_json(&handle_prove_recipe(obj)),
        "prove_payload" => to_canonical_json(&handle_prove_payload(obj)),
        "autopsy_build" => to_canonical_json(&handle_autopsy_build(obj)),
        "prove_revdep" => to_canonical_json(&handle_prove_revdep(obj)),
        "notarize_release" => to_canonical_json(&handle_notarize_release(obj)),
        "decompress_zstd" => to_canonical_json(&handle_decompress_zstd(obj)),
        "prove_dlopen" => to_canonical_json(&handle_prove_dlopen(obj)),
        "prove_freethread" => to_canonical_json(&handle_prove_freethread(obj)),
        "prove_waves" => to_canonical_json(&handle_prove_waves(obj)),
        "prove_script" => to_canonical_json(&handle_prove_script(obj)),
        "bisect_builds" => to_canonical_json(&handle_bisect_builds(obj)),
        "prove_sysroot" => to_canonical_json(&handle_prove_sysroot(obj)),
        "prove_pip_bridge" => to_canonical_json(&handle_prove_pip_bridge(obj)),
        "prove_recipe_v1" => to_canonical_json(&handle_prove_recipe_v1(obj)),
        "prove_clobber" => to_canonical_json(&handle_prove_clobber(obj)),
        "prove_provenance" => to_canonical_json(&handle_prove_provenance(obj)),
        other => format!(
            "{{\"error\":{},\"ok\":false}}",
            json_escape(&format!("unknown cmd: {other}"))
        ),
    }
}

fn read_bounded_line<R: BufRead>(
    reader: &mut R,
    line_buf: &mut Vec<u8>,
) -> io::Result<(bool, bool)> {
    line_buf.clear();
    let mut oversized = false;
    let mut saw_any = false;
    loop {
        let avail = reader.fill_buf()?;
        if avail.is_empty() {
            return Ok((!saw_any, oversized));
        }
        saw_any = true;
        if let Some(nl) = avail.iter().position(|&b| b == b'\n') {
            if !oversized {
                if line_buf.len() + nl > MAX_STDIN_BYTES {
                    oversized = true;
                    line_buf.clear();
                } else {
                    line_buf.extend_from_slice(&avail[..nl]);
                }
            }
            reader.consume(nl + 1);
            return Ok((false, oversized));
        }
        let n = avail.len();
        if !oversized {
            if line_buf.len() + n > MAX_STDIN_BYTES {
                oversized = true;
                line_buf.clear();
            } else {
                line_buf.extend_from_slice(avail);
            }
        }
        reader.consume(n);
    }
}

fn run_worker_loop() {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut reader = BufReader::with_capacity(65_536, stdin.lock());
    let mut writer = BufWriter::with_capacity(65_536, stdout.lock());
    let mut line_buf = Vec::with_capacity(4096);

    while let Ok((eof, oversized)) = read_bounded_line(&mut reader, &mut line_buf) {
        if eof {
            break;
        }
        if !oversized && line_buf.last() == Some(&b'\r') {
            line_buf.pop();
        }
        let response = if oversized {
            "{\"error\":\"PAYLOAD_TOO_LARGE\",\"ok\":false}".to_string()
        } else if line_buf.is_empty() {
            continue;
        } else {
            match std::str::from_utf8(&line_buf) {
                Ok(input) => dispatch(input),
                Err(_) => "{\"error\":\"invalid utf-8\",\"ok\":false}".to_string(),
            }
        };
        if writer.write_all(response.as_bytes()).is_err()
            || writer.write_all(b"\n").is_err()
            || writer.flush().is_err()
        {
            break;
        }
    }
}

fn main() {
    if std::env::args().any(|a| a == "--worker-loop") {
        run_worker_loop();
        return;
    }
    let mut buf = Vec::new();
    let mut handle = io::stdin().take((MAX_STDIN_BYTES + 1) as u64);
    if handle.read_to_end(&mut buf).is_err() {
        println!("{{\"error\":\"stdin read error\",\"ok\":false}}");
        return;
    }
    if buf.len() > MAX_STDIN_BYTES {
        println!("{{\"error\":\"PAYLOAD_TOO_LARGE\",\"ok\":false}}");
        return;
    }
    let Ok(input) = String::from_utf8(buf) else {
        println!("{{\"error\":\"invalid utf-8\",\"ok\":false}}");
        return;
    };
    println!("{}", dispatch(&input));
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::notary::{to_casefold_nfc, CANONICAL_STAGES};
    use crate::recipe::{parse_version, quickxplain, Clause};
    use crate::sha256::{hmac_sha256_hex, sha256_hex};

    #[test]
    fn test_ping_and_bidi_guard() {
        let ok = dispatch("{\"cmd\":\"ping\"}");
        assert!(ok.contains("\"ok\":true"));
        let bad = dispatch("{\"cmd\":\"ping\",\"x\":\"\\u202e\"}");
        assert!(bad.contains("REJECTED_BIDI_OR_NUL"));
    }

    #[test]
    fn test_epoch_prerelease_and_quickxplain_minimality() {
        assert!(parse_version("1:1.0.0") > parse_version("2.5.0"));
        assert!(parse_version("1.0.0-alpha.1") < parse_version("1.0.0-rc.1"));
        assert!(parse_version("1.0.0-rc.1") < parse_version("1.0.0"));
        let clauses = vec![
            Clause {
                id: "c1".into(),
                stratum: "RUN".into(),
                pkg: "zlib".into(),
                op: ">=".into(),
                ver: "1.2.0".into(),
                scheme: "conda".into(),
                selector: String::new(),
            },
            Clause {
                id: "c2".into(),
                stratum: "RUN".into(),
                pkg: "zlib".into(),
                op: ">=".into(),
                ver: "2.0.0".into(),
                scheme: "conda".into(),
                selector: String::new(),
            },
            Clause {
                id: "c3".into(),
                stratum: "RUN".into(),
                pkg: "zlib".into(),
                op: "<".into(),
                ver: "1.3.0".into(),
                scheme: "conda".into(),
                selector: String::new(),
            },
        ];
        let mus = quickxplain(&clauses);
        let ids: Vec<String> = mus.into_iter().map(|c| c.id).collect();
        assert_eq!(ids, vec!["c2".to_string(), "c3".to_string()]);
    }

    #[test]
    fn test_truncated_elf_macho_pe_never_panics() {
        let elf_out = dispatch(
            "{\"cmd\":\"prove_payload\",\"members\":[{\"path\":\"bin/a\",\"kind\":\"file\",\"data_hex\":\"7f454c460201\"}]}",
        );
        assert!(elf_out.contains("BLACK_MALFORMED_BINARY_HEADER"));
        let macho_out = dispatch(
            "{\"cmd\":\"prove_payload\",\"members\":[{\"path\":\"bin/b\",\"kind\":\"file\",\"data_hex\":\"feedfacf0000\"}]}",
        );
        assert!(macho_out.contains("BLACK_MALFORMED_BINARY_HEADER"));
        let pe_out = dispatch(
            "{\"cmd\":\"prove_payload\",\"members\":[{\"path\":\"bin/c.dll\",\"kind\":\"file\",\"data_hex\":\"4d5a9000\"}]}",
        );
        assert!(pe_out.contains("BLACK_MALFORMED_BINARY_HEADER"));
    }

    #[test]
    fn test_autopsy_confounded_emits_orthogonal_probe() {
        let out = dispatch(
            "{\"cmd\":\"autopsy_build\",\"log_text\":\"\\u001b[31msrc/a.c:4:10: fatal error: missing.h: No such file or directory\\u001b[0m\",\"matrix_cells\":[{\"cell_id\":\"f1\",\"coords\":{\"arch\":\"aarch64\",\"os\":\"macos\"},\"failed\":true},{\"cell_id\":\"p1\",\"coords\":{\"arch\":\"x86_64\",\"os\":\"linux\"},\"failed\":false}]}",
        );
        assert!(out.contains("BLACK_CONFOUNDED_AXES"));
        assert!(out.contains("\"probe_cell\":{\"arch\":\"aarch64\",\"os\":\"linux\"}"));
    }

    #[test]
    fn test_notary_nfc_casefold_and_hmac() {
        assert_eq!(to_casefold_nfc("Caf\u{00E9}.m4"), to_casefold_nfc("cafe\u{0301}.M4"));
        assert_eq!(CANONICAL_STAGES.len(), 8);
        let h = sha256_hex(b"abc");
        assert_eq!(
            h,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        let mac = hmac_sha256_hex(b"key", b"The quick brown fox jumps over the lazy dog");
        assert_eq!(
            mac,
            "f7bc83f430538424b13298e6aa6fb143ef4d59a14946175997479dbc2d1a3cd8"
        );
    }
}
