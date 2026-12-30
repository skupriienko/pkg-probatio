#![forbid(unsafe_code)]
//! Pure Safe Rust worker binary (`pkg-probatio-worker`) over bounded JSON stdio.

mod autopsy;
mod json;
mod notary;
mod payload;
mod recipe;
mod revdep;
mod sha256;

use std::io::{self, Read};

use crate::autopsy::handle_autopsy_build;
use crate::json::{as_str, json_escape, to_canonical_json, val_has_bidi_or_nul, JsonParser, JsonVal};
use crate::notary::handle_notarize_release;
use crate::payload::handle_prove_payload;
use crate::recipe::handle_prove_recipe;
use crate::revdep::handle_prove_revdep;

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
        other => format!(
            "{{\"error\":{},\"ok\":false}}",
            json_escape(&format!("unknown cmd: {other}"))
        ),
    }
}

fn main() {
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
