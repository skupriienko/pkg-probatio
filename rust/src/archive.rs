//! Pure Safe Rust native archive loader (.conda v2, .tar.zst, .tar.gz, .tar, .whl/.zip, .deb),
//! conda metadata auto-derivation, and conda artifact variant verifier (1:1 Python parity).

use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::Read;

use crate::inflate::{
    check_expansion_bounds, crc32, extract_pyc_zlib_payloads, inflate_gzip, inflate_raw,
    InflateError,
};
use crate::json::JsonVal;
use crate::payload::{
    is_escaping_link, is_unsafe_member_path, ArchiveMember, RelocSlot,
};
use crate::sha256::sha256_hex;
use crate::zstd::{decompress_zstd, is_zstd_frame, ZstdError};

pub const MAX_ARCHIVE_MEMBERS: usize = 32_768;

pub const DEFAULT_SYS_ALLOWLIST: &[&str] = &[
    "libc.so.6",
    "libm.so.6",
    "libdl.so.2",
    "libpthread.so.0",
    "librt.so.1",
    "libgcc_s.so.1",
    "libstdc++.so.6",
    "ld-linux-x86-64.so.2",
    "ld-linux-aarch64.so.1",
    "libsystem.b.dylib",
    "libc++.1.dylib",
    "kernel32.dll",
    "ntdll.dll",
    "ucrtbase.dll",
    "msvcrt.dll",
    "advapi32.dll",
    "ws2_32.dll",
];

const LINUX_SYS_ALLOWLIST: &[&str] = &[
    "libc.so.6",
    "libm.so.6",
    "libdl.so.2",
    "libpthread.so.0",
    "librt.so.1",
    "libutil.so.1",
    "libresolv.so.2",
    "libnsl.so.1",
    "libgcc_s.so.1",
    "libstdc++.so.6",
    "ld-linux-x86-64.so.2",
    "ld-linux-aarch64.so.1",
    "ld64.so.2",
    "ld64.so.1",
];

const OSX_SYS_ALLOWLIST: &[&str] = &[
    "libsystem.b.dylib",
    "libc++.1.dylib",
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
];

const WIN_SYS_ALLOWLIST: &[&str] = &[
    "kernel32.dll",
    "ntdll.dll",
    "ucrtbase.dll",
    "msvcrt.dll",
    "advapi32.dll",
    "ws2_32.dll",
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
];

const PYTHON_RUNTIME_LIBS: &[&str] = &[
    "libpython3.8.so.1.0", "libpython3.8t.so.1.0", "libpython3.8.dylib", "libpython3.8t.dylib", "python38.dll", "python38t.dll",
    "libpython3.9.so.1.0", "libpython3.9t.so.1.0", "libpython3.9.dylib", "libpython3.9t.dylib", "python39.dll", "python39t.dll",
    "libpython3.10.so.1.0", "libpython3.10t.so.1.0", "libpython3.10.dylib", "libpython3.10t.dylib", "python310.dll", "python310t.dll",
    "libpython3.11.so.1.0", "libpython3.11t.so.1.0", "libpython3.11.dylib", "libpython3.11t.dylib", "python311.dll", "python311t.dll",
    "libpython3.12.so.1.0", "libpython3.12t.so.1.0", "libpython3.12.dylib", "libpython3.12t.dylib", "python312.dll", "python312t.dll",
    "libpython3.13.so.1.0", "libpython3.13t.so.1.0", "libpython3.13.dylib", "libpython3.13t.dylib", "python313.dll", "python313t.dll",
    "libpython3.14.so.1.0", "libpython3.14t.so.1.0", "libpython3.14.dylib", "libpython3.14t.dylib", "python314.dll", "python314t.dll",
    "libpython3.15.so.1.0", "libpython3.15t.so.1.0", "libpython3.15.dylib", "libpython3.15t.dylib", "python315.dll", "python315t.dll",
    "libpython3.so", "python3.dll",
];

fn conda_dep_libs(pkg: &str) -> &'static [&'static str] {
    match pkg {
        "libgcc" | "libgcc-ng" => &["libgcc_s.so.1", "libatomic.so.1", "libgomp.so.1", "libquadmath.so.0"],
        "libstdcxx" | "libstdcxx-ng" => &["libstdc++.so.6"],
        "libcxx" => &["libc++.1.dylib", "libc++abi.1.dylib", "libc++.so.1"],
        "libgfortran" | "libgfortran-ng" => &[
            "libgfortran.so.5", "libgfortran.so.4", "libgfortran.so.3",
            "libgfortran.5.dylib", "libquadmath.so.0", "libquadmath.0.dylib",
        ],
        "libgfortran5" => &[
            "libgfortran.so.5", "libgfortran.5.dylib", "libquadmath.so.0", "libquadmath.0.dylib",
        ],
        "libgomp" => &["libgomp.so.1"],
        "_openmp_mutex" => &["libgomp.so.1", "libomp.dylib", "libiomp5.so"],
        "llvm-openmp" => &["libomp.dylib", "libomp.so"],
        "intel-openmp" => &["libiomp5.so", "libiomp5.dylib", "libiomp5md.dll"],
        "zlib" | "libzlib" => &["libz.so.1", "libz.1.dylib", "zlib.dll", "zlib1.dll", "z.dll"],
        "openssl" => &[
            "libssl.so.3", "libcrypto.so.3", "libssl.so.1.1", "libcrypto.so.1.1",
            "libssl.3.dylib", "libcrypto.3.dylib", "libssl.1.1.dylib", "libcrypto.1.1.dylib",
            "libssl-3-x64.dll", "libcrypto-3-x64.dll", "libssl-3.dll", "libcrypto-3.dll",
        ],
        "libopenssl" => &[
            "libssl.so.3", "libcrypto.so.3", "libssl.3.dylib", "libcrypto.3.dylib",
            "libssl-3-x64.dll", "libcrypto-3-x64.dll",
        ],
        "bzip2" | "libbzip2" => &["libbz2.so.1.0", "libbz2.so.1", "libbz2.dylib", "libbz2.1.0.dylib", "libbz2.dll"],
        "xz" | "liblzma" => &["liblzma.so.5", "liblzma.5.dylib", "liblzma.dll"],
        "zstd" | "libzstd" => &["libzstd.so.1", "libzstd.1.dylib", "zstd.dll", "libzstd.dll"],
        "lz4-c" | "liblz4" => &["liblz4.so.1", "liblz4.1.dylib", "lz4.dll", "liblz4.dll"],
        "libffi" => &[
            "libffi.so.8", "libffi.so.7", "libffi.so.6", "libffi.8.dylib", "libffi.7.dylib",
            "ffi-8.dll", "ffi-7.dll", "ffi.dll",
        ],
        "sqlite" | "libsqlite" => &["libsqlite3.so.0", "libsqlite3.0.dylib", "sqlite3.dll"],
        "ncurses" => &[
            "libncursesw.so.6", "libtinfow.so.6", "libpanelw.so.6", "libformw.so.6", "libmenuw.so.6",
            "libncurses.so.6", "libtinfo.so.6", "libpanel.so.6", "libncurses.6.dylib", "libncursesw.6.dylib",
        ],
        "libmpdec" => &["libmpdec.so.4", "libmpdec.so.3", "libmpdec.4.dylib", "libmpdec.3.dylib"],
        "tk" => &["libtk8.6.so", "libtcl8.6.so", "libtk8.6.dylib", "libtcl8.6.dylib", "tk86t.dll", "tcl86t.dll"],
        "libxcrypt" => &["libcrypt.so.2", "libcrypt.so.1"],
        "libnsl" => &["libnsl.so.3", "libnsl.so.2", "libnsl.so.1"],
        "gdbm" => &["libgdbm.so.6", "libgdbm_compat.so.4"],
        "libbrotlidec" => &["libbrotlidec.so.1", "libbrotlicommon.so.1", "libbrotlidec.1.dylib"],
        "brotli" => &["libbrotlidec.so.1", "libbrotlicommon.so.1", "libbrotlienc.so.1"],
        "harfbuzz" => &["libharfbuzz.so.0", "libharfbuzz.0.dylib", "harfbuzz.dll"],
        "libssh2" => &["libssh2.so.1", "libssh2.1.dylib", "libssh2.dll"],
        "krb5" => &[
            "libkrb5.so.3", "libgssapi_krb5.so.2", "libk5crypto.so.3", "libcom_err.so.3",
            "libkrb5support.so.0", "libkrb5.3.dylib", "libgssapi_krb5.2.dylib",
        ],
        "libnghttp2" => &["libnghttp2.so.14", "libnghttp2.14.dylib", "nghttp2.dll"],
        "c-ares" => &["libcares.so.2", "libcares.2.dylib", "cares.dll"],
        "readline" => &["libreadline.so.8", "libreadline.8.dylib", "libhistory.so.8"],
        "libcurl" | "curl" => &["libcurl.so.4", "libcurl.4.dylib", "libcurl.dll"],
        "libxml2" => &["libxml2.so.2", "libxml2.so.16", "libxml2.2.dylib", "libxml2.dll"],
        "libxslt" => &["libxslt.so.1", "libexslt.so.0", "libxslt.1.dylib", "libxslt.dll"],
        "libpng" => &["libpng16.so.16", "libpng16.16.dylib", "libpng16.dll"],
        "libjpeg-turbo" | "jpeg" => &["libjpeg.so.8", "libjpeg.so.9", "libjpeg.8.dylib", "jpeg8.dll"],
        "libtiff" => &["libtiff.so.6", "libtiff.so.5", "libtiff.6.dylib", "tiff.dll"],
        "libwebp-base" | "libwebp" => &["libwebp.so.7", "libwebpdemux.so.2", "libwebpmux.so.3", "libwebp.7.dylib"],
        "freetype" => &["libfreetype.so.6", "libfreetype.6.dylib", "freetype.dll"],
        "expat" | "libexpat" => &["libexpat.so.1", "libexpat.1.dylib", "expat.dll", "libexpat.dll"],
        "libiconv" => &["libiconv.so.2", "libiconv.2.dylib", "iconv.dll"],
        "mkl" => &[
            "libmkl_rt.so.2", "libmkl_rt.so.1", "libmkl_rt.so", "libmkl_intel_lp64.so.2",
            "libmkl_core.so.2", "libmkl_gnu_thread.so.2", "libmkl_intel_thread.so.2",
            "libmkl_sequential.so.2", "libmkl_rt.2.dylib", "libmkl_rt.dylib", "mkl_rt.2.dll", "mkl_rt.dll",
        ],
        "mkl-service" => &["libmkl_rt.so.2", "libmkl_rt.so.1", "libmkl_rt.2.dylib", "mkl_rt.2.dll"],
        "libblas" => &["libblas.so.3", "libblas.3.dylib", "blas.dll"],
        "libcblas" => &["libcblas.so.3", "libcblas.3.dylib", "cblas.dll"],
        "liblapack" => &["liblapack.so.3", "liblapack.3.dylib", "lapack.dll"],
        "liblapacke" => &["liblapacke.so.3", "liblapacke.3.dylib"],
        "openblas" | "libopenblas" => &["libopenblas.so.0", "libopenblas.0.dylib", "openblas.dll"],
        "blas" => &["libblas.so.3", "libcblas.so.3", "liblapack.so.3", "libopenblas.so.0"],
        "gmp" => &["libgmp.so.10", "libgmpxx.so.4", "libgmp.10.dylib"],
        "mpfr" => &["libmpfr.so.6", "libmpfr.6.dylib"],
        "mpc" => &["libmpc.so.3", "libmpc.3.dylib"],
        "hdf5" => &["libhdf5.so.310", "libhdf5_hl.so.310", "libhdf5.310.dylib", "hdf5.dll"],
        "libyaml" | "yaml" => &["libyaml-0.so.2", "libyaml-0.2.dylib", "yaml.dll"],
        "libuuid" => &["libuuid.so.1"],
        "python" | "python_abi" => PYTHON_RUNTIME_LIBS,
        "vc" => &[
            "vcruntime140.dll", "vcruntime140_1.dll", "msvcp140.dll",
            "msvcp140_1.dll", "concrt140.dll", "ucrtbase.dll",
        ],
        "ucrt" => &[
            "ucrtbase.dll", "api-ms-win-crt-runtime-l1-1-0.dll", "api-ms-win-crt-heap-l1-1-0.dll",
            "api-ms-win-crt-stdio-l1-1-0.dll", "api-ms-win-crt-string-l1-1-0.dll",
            "api-ms-win-crt-math-l1-1-0.dll", "api-ms-win-crt-convert-l1-1-0.dll",
            "api-ms-win-crt-locale-l1-1-0.dll", "api-ms-win-crt-time-l1-1-0.dll",
            "api-ms-win-crt-filesystem-l1-1-0.dll", "api-ms-win-crt-environment-l1-1-0.dll",
            "api-ms-win-crt-utility-l1-1-0.dll", "api-ms-win-crt-process-l1-1-0.dll",
            "api-ms-win-crt-conio-l1-1-0.dll", "api-ms-win-crt-multibyte-l1-1-0.dll",
        ],
        "vs2015_runtime" | "vs2022_runtime" | "vc14_runtime" => &[
            "vcruntime140.dll", "vcruntime140_1.dll", "msvcp140.dll", "msvcp140_1.dll", "concrt140.dll",
        ],
        "cuda-cudart" | "cudatoolkit" => &["libcudart.so.12", "libcudart.so.11.0", "libcuda.so.1", "cudart64_12.dll"],
        _ => &[],
    }
}

#[derive(Clone, Debug)]
pub enum ArchiveLoadError {
    Bomb { detail: String, artifact_sha256: String },
    Escape { member: String, link_target: String, artifact_sha256: String },
    Malformed { detail: String, artifact_sha256: String },
    UnsupportedCompression,
}

#[derive(Clone, Debug, Default)]
pub struct CondaMeta {
    pub subdir: String,
    pub build: String,
    pub noarch: String,
    pub depends: Vec<String>,
    pub paths_sha: BTreeMap<String, String>,
    pub paths_placeholders: BTreeMap<String, Vec<String>>,
    pub has_prefix: String,
}

#[derive(Clone, Debug)]
pub struct LoadedArchive {
    pub members: Vec<ArchiveMember>,
    pub artifact_sha256: String,
    pub is_conda: bool,
    pub conda_meta: CondaMeta,
}

pub fn strip_dot_slash(mut path: &str) -> &str {
    while let Some(rest) = path.strip_prefix("./") {
        path = rest;
    }
    path
}

// ---------------------------------------------------------------------------
// Tolerant RFC 8259 JSON parser for Conda info/*.json (supports floats!)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
enum MetaJson {
    Null,
    Bool,
    Num,
    Str(String),
    Arr(Vec<MetaJson>),
    Obj(BTreeMap<String, MetaJson>),
}

struct MetaJsonParser<'a> {
    b: &'a [u8],
    pos: usize,
    depth: usize,
}

impl<'a> MetaJsonParser<'a> {
    fn parse(input: &'a str) -> Result<MetaJson, String> {
        let mut p = Self { b: input.as_bytes(), pos: 0, depth: 0 };
        let v = p.val()?;
        p.ws();
        if p.pos != p.b.len() {
            return Err("trailing json".to_string());
        }
        Ok(v)
    }

    fn ws(&mut self) {
        while self.pos < self.b.len() && matches!(self.b[self.pos], b' ' | b'\t' | b'\n' | b'\r') {
            self.pos += 1;
        }
    }

    fn val(&mut self) -> Result<MetaJson, String> {
        if self.depth > 64 {
            return Err("json depth".to_string());
        }
        self.ws();
        let ch = *self.b.get(self.pos).ok_or_else(|| "eof".to_string())?;
        match ch {
            b'{' => self.obj(),
            b'[' => self.arr(),
            b'"' => self.str().map(MetaJson::Str),
            b't' => self.lit(b"true").map(|()| MetaJson::Bool),
            b'f' => self.lit(b"false").map(|()| MetaJson::Bool),
            b'n' => self.lit(b"null").map(|()| MetaJson::Null),
            b'-' | b'0'..=b'9' => self.num(),
            _ => Err("unexpected token".to_string()),
        }
    }

    fn lit(&mut self, exp: &[u8]) -> Result<(), String> {
        if self.b.get(self.pos..self.pos + exp.len()) == Some(exp) {
            self.pos += exp.len();
            Ok(())
        } else {
            Err("bad literal".to_string())
        }
    }

    fn num(&mut self) -> Result<MetaJson, String> {
        if self.b.get(self.pos) == Some(&b'-') {
            self.pos += 1;
        }
        let start_d = self.pos;
        while let Some(&c) = self.b.get(self.pos) {
            if c.is_ascii_digit() { self.pos += 1; } else { break; }
        }
        if self.pos == start_d {
            return Err("bad number".to_string());
        }
        if self.b.get(self.pos) == Some(&b'.') {
            self.pos += 1;
            let fstart = self.pos;
            while let Some(&c) = self.b.get(self.pos) {
                if c.is_ascii_digit() { self.pos += 1; } else { break; }
            }
            if self.pos == fstart {
                return Err("bad fraction".to_string());
            }
        }
        if matches!(self.b.get(self.pos), Some(b'e' | b'E')) {
            self.pos += 1;
            if matches!(self.b.get(self.pos), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            let estart = self.pos;
            while let Some(&c) = self.b.get(self.pos) {
                if c.is_ascii_digit() { self.pos += 1; } else { break; }
            }
            if self.pos == estart {
                return Err("bad exponent".to_string());
            }
        }
        Ok(MetaJson::Num)
    }

    fn hex4(&mut self) -> Result<u32, String> {
        let s = self.b.get(self.pos..self.pos + 4).ok_or_else(|| "eof".to_string())?;
        let st = std::str::from_utf8(s).map_err(|_| "utf8".to_string())?;
        self.pos += 4;
        u32::from_str_radix(st, 16).map_err(|_| "hex4".to_string())
    }

    fn str(&mut self) -> Result<String, String> {
        self.pos += 1;
        let mut out = String::new();
        while self.pos < self.b.len() {
            let run_start = self.pos;
            while let Some(&c) = self.b.get(self.pos) {
                if c == b'"' || c == b'\\' || c >= 0x80 { break; }
                self.pos += 1;
            }
            if self.pos > run_start {
                out.push_str(std::str::from_utf8(&self.b[run_start..self.pos]).map_err(|_| "utf8")?);
            }
            let Some(&c) = self.b.get(self.pos) else { break };
            if c == b'"' {
                self.pos += 1;
                return Ok(out);
            }
            if c == b'\\' {
                self.pos += 1;
                let esc = *self.b.get(self.pos).ok_or_else(|| "eof".to_string())?;
                self.pos += 1;
                let ch = match esc {
                    b'"' => '"',
                    b'\\' => '\\',
                    b'/' => '/',
                    b'b' => '\x08',
                    b'f' => '\x0c',
                    b'n' => '\n',
                    b'r' => '\r',
                    b't' => '\t',
                    b'u' => {
                        let code = self.hex4()?;
                        if (0xD800..=0xDBFF).contains(&code) {
                            if self.b.get(self.pos..self.pos + 2) != Some(b"\\u") {
                                return Err("surrogate".to_string());
                            }
                            self.pos += 2;
                            let lo = self.hex4()?;
                            if !(0xDC00..=0xDFFF).contains(&lo) {
                                return Err("surrogate".to_string());
                            }
                            let full = 0x10000 + (((code - 0xD800) << 10) | (lo - 0xDC00));
                            char::from_u32(full).ok_or_else(|| "cp".to_string())?
                        } else {
                            char::from_u32(code).ok_or_else(|| "cp".to_string())?
                        }
                    }
                    _ => return Err("bad escape".to_string()),
                };
                out.push(ch);
            } else {
                let width = match c {
                    0xC0..=0xDF => 2,
                    0xE0..=0xEF => 3,
                    0xF0..=0xF7 => 4,
                    _ => return Err("utf8".to_string()),
                };
                let slice = self.b.get(self.pos..self.pos + width).ok_or_else(|| "utf8".to_string())?;
                let s = std::str::from_utf8(slice).map_err(|_| "utf8".to_string())?;
                out.push_str(s);
                self.pos += width;
            }
        }
        Err("unterminated string".to_string())
    }

    fn arr(&mut self) -> Result<MetaJson, String> {
        self.depth += 1;
        self.pos += 1;
        let mut items = Vec::new();
        self.ws();
        if self.b.get(self.pos) == Some(&b']') {
            self.pos += 1;
            self.depth -= 1;
            return Ok(MetaJson::Arr(items));
        }
        loop {
            items.push(self.val()?);
            self.ws();
            match self.b.get(self.pos) {
                Some(&b',') => self.pos += 1,
                Some(&b']') => {
                    self.pos += 1;
                    self.depth -= 1;
                    return Ok(MetaJson::Arr(items));
                }
                _ => return Err("expected , or ]".to_string()),
            }
        }
    }

    fn obj(&mut self) -> Result<MetaJson, String> {
        self.depth += 1;
        self.pos += 1;
        let mut map = BTreeMap::new();
        self.ws();
        if self.b.get(self.pos) == Some(&b'}') {
            self.pos += 1;
            self.depth -= 1;
            return Ok(MetaJson::Obj(map));
        }
        loop {
            self.ws();
            if self.b.get(self.pos) != Some(&b'"') {
                return Err("expected key".to_string());
            }
            let k = self.str()?;
            self.ws();
            if self.b.get(self.pos) != Some(&b':') {
                return Err("expected :".to_string());
            }
            self.pos += 1;
            let v = self.val()?;
            map.insert(k, v);
            self.ws();
            match self.b.get(self.pos) {
                Some(&b',') => self.pos += 1,
                Some(&b'}') => {
                    self.pos += 1;
                    self.depth -= 1;
                    return Ok(MetaJson::Obj(map));
                }
                _ => return Err("expected , or }".to_string()),
            }
        }
    }
}

fn meta_str<'a>(obj: &'a BTreeMap<String, MetaJson>, key: &str) -> &'a str {
    match obj.get(key) {
        Some(MetaJson::Str(s)) => s.as_str(),
        _ => "",
    }
}

// ---------------------------------------------------------------------------
// TAR Reader (ustar + PAX x/g + GNU L/K)
// ---------------------------------------------------------------------------

fn read_u16_le(b: &[u8], off: usize) -> Option<u16> {
    let s = b.get(off..off + 2)?;
    Some(u16::from_le_bytes([s[0], s[1]]))
}

fn read_u32_le(b: &[u8], off: usize) -> Option<u32> {
    let s = b.get(off..off + 4)?;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn read_u64_le(b: &[u8], off: usize) -> Option<u64> {
    let s = b.get(off..off + 8)?;
    Some(u64::from_le_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]]))
}

fn tar_cstr(field: &[u8]) -> String {
    let end = field.iter().position(|&b| b == 0).unwrap_or(field.len());
    String::from_utf8_lossy(&field[..end]).into_owned()
}

fn tar_parse_num(field: &[u8]) -> Result<i64, String> {
    if field.is_empty() {
        return Ok(0);
    }
    if (field[0] & 0x80) != 0 {
        // GNU base-256 signed/unsigned integer
        let neg = (field[0] & 0x40) != 0;
        let mut acc: i128 = if neg { -1 } else { 0 };
        acc = (acc << 7) | ((field[0] & 0x7F) as i128);
        for &b in &field[1..] {
            acc = (acc << 8) | (b as i128);
        }
        return i64::try_from(acc).map_err(|_| "tar base256 overflow".to_string());
    }
    let s = tar_cstr(field);
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return Ok(0);
    }
    i64::from_str_radix(trimmed, 8).map_err(|_| "invalid tar octal".to_string())
}

fn verify_tar_checksum(hdr: &[u8]) -> bool {
    let Ok(expected) = tar_parse_num(&hdr[148..156]) else {
        return false;
    };
    let mut unsigned_sum = 0i64;
    let mut signed_sum = 0i64;
    for (i, &b) in hdr.iter().enumerate() {
        let v = if (148..156).contains(&i) { b' ' } else { b };
        unsigned_sum += v as i64;
        signed_sum += (v as i8) as i64;
    }
    expected == unsigned_sum || expected == signed_sum
}

fn parse_pax_records(data: &[u8], out: &mut BTreeMap<String, String>) {
    let mut pos = 0usize;
    while pos < data.len() {
        let Some(sp_rel) = data[pos..].iter().position(|&b| b == b' ') else {
            break;
        };
        let Ok(len_str) = std::str::from_utf8(&data[pos..pos + sp_rel]) else {
            break;
        };
        let Ok(rec_len) = len_str.parse::<usize>() else {
            break;
        };
        if rec_len == 0 || pos + rec_len > data.len() || sp_rel + 1 >= rec_len {
            break;
        }
        let body = &data[pos + sp_rel + 1..pos + rec_len];
        let body = body.strip_suffix(b"\n").unwrap_or(body);
        if let Some(eq) = body.iter().position(|&b| b == b'=') {
            let key = String::from_utf8_lossy(&body[..eq]).into_owned();
            let val = String::from_utf8_lossy(&body[eq + 1..]).into_owned();
            out.insert(key, val);
        }
        pos += rec_len;
    }
}

fn load_tar_members_budgeted(
    raw: &[u8],
    comp_ref: usize,
    max_archive_bytes: usize,
    max_expansion_ratio: usize,
    art_sha: &str,
    cumulative_uncomp: &mut usize,
    cumulative_members: &mut usize,
) -> Result<Vec<ArchiveMember>, ArchiveLoadError> {
    let rem_bytes = max_archive_bytes.saturating_sub(*cumulative_uncomp);
    let decompressed_owned: Vec<u8>;
    let tar_bytes: &[u8] = if is_zstd_frame(raw) {
        decompressed_owned =
            decompress_zstd(raw, rem_bytes, max_expansion_ratio, Some(comp_ref)).map_err(
                |e| match e {
                    ZstdError::Bomb(d) => ArchiveLoadError::Bomb {
                        detail: d,
                        artifact_sha256: art_sha.to_string(),
                    },
                    ZstdError::Format(_) => ArchiveLoadError::Malformed {
                        detail: "malformed_archive".to_string(),
                        artifact_sha256: art_sha.to_string(),
                    },
                },
            )?;
        *cumulative_uncomp = cumulative_uncomp.saturating_add(decompressed_owned.len());
        if *cumulative_uncomp > max_archive_bytes {
            return Err(ArchiveLoadError::Bomb {
                detail: "archive_expansion_limit_exceeded".to_string(),
                artifact_sha256: art_sha.to_string(),
            });
        }
        &decompressed_owned
    } else if raw.len() >= 2 && raw[0] == 0x1F && raw[1] == 0x8B {
        decompressed_owned =
            inflate_gzip(raw, comp_ref, rem_bytes, max_expansion_ratio).map_err(|e| {
                match e {
                    InflateError::Bomb(d) => ArchiveLoadError::Bomb {
                        detail: d,
                        artifact_sha256: art_sha.to_string(),
                    },
                    InflateError::Format(_) => ArchiveLoadError::Malformed {
                        detail: "malformed_archive".to_string(),
                        artifact_sha256: art_sha.to_string(),
                    },
                }
            })?;
        *cumulative_uncomp = cumulative_uncomp.saturating_add(decompressed_owned.len());
        if *cumulative_uncomp > max_archive_bytes {
            return Err(ArchiveLoadError::Bomb {
                detail: "archive_expansion_limit_exceeded".to_string(),
                artifact_sha256: art_sha.to_string(),
            });
        }
        &decompressed_owned
    } else if raw.starts_with(b"BZh") || raw.starts_with(b"\xFD7zXZ\x00") {
        return Err(ArchiveLoadError::UnsupportedCompression);
    } else {
        *cumulative_uncomp = cumulative_uncomp.saturating_add(raw.len());
        if *cumulative_uncomp > max_archive_bytes {
            return Err(ArchiveLoadError::Bomb {
                detail: "archive_expansion_limit_exceeded".to_string(),
                artifact_sha256: art_sha.to_string(),
            });
        }
        raw
    };

    if tar_bytes.len() < 512 {
        return Err(ArchiveLoadError::Malformed {
            detail: "malformed_archive".to_string(),
            artifact_sha256: art_sha.to_string(),
        });
    }

    let comp_total = comp_ref.max(1);
    let mut pos = 0usize;
    let mut running_total = 0usize;
    let mut members = Vec::new();
    let mut global_pax: BTreeMap<String, String> = BTreeMap::new();
    let mut next_pax: BTreeMap<String, String> = BTreeMap::new();
    let mut gnu_longname: Option<String> = None;
    let mut gnu_longlink: Option<String> = None;

    while pos + 512 <= tar_bytes.len() {
        let hdr = &tar_bytes[pos..pos + 512];
        if hdr.iter().all(|&b| b == 0) {
            break;
        }
        if !verify_tar_checksum(hdr) {
            return Err(ArchiveLoadError::Malformed {
                detail: "malformed_archive".to_string(),
                artifact_sha256: art_sha.to_string(),
            });
        }
        pos += 512;

        let typeflag = hdr[156];
        let mut size_i = tar_parse_num(&hdr[124..136]).map_err(|_| ArchiveLoadError::Malformed {
            detail: "malformed_archive".to_string(),
            artifact_sha256: art_sha.to_string(),
        })?;
        let mode_i = tar_parse_num(&hdr[100..108]).unwrap_or(0o644);
        let mut uid_i = tar_parse_num(&hdr[108..116]).unwrap_or(0);
        let mut gid_i = tar_parse_num(&hdr[116..124]).unwrap_or(0);
        let mut mtime_i = tar_parse_num(&hdr[136..148]).unwrap_or(0);

        if typeflag != b'x' && typeflag != b'g' && typeflag != b'L' && typeflag != b'K' {
            if let Some(s) = next_pax.get("size").or_else(|| global_pax.get("size")) {
                if let Ok(v) = s.parse::<i64>() {
                    size_i = v;
                }
            }
        }
        if size_i < 0 {
            return Err(ArchiveLoadError::Malformed {
                detail: "malformed_archive".to_string(),
                artifact_sha256: art_sha.to_string(),
            });
        }
        let size = size_i as usize;
        check_expansion_bounds(size, comp_total, max_archive_bytes, max_expansion_ratio).map_err(
            |_| ArchiveLoadError::Bomb {
                detail: "archive_expansion_limit_exceeded".to_string(),
                artifact_sha256: art_sha.to_string(),
            },
        )?;

        let padded = (size + 511) & !511;
        if pos.saturating_add(size) > tar_bytes.len() {
            return Err(ArchiveLoadError::Malformed {
                detail: "malformed_archive".to_string(),
                artifact_sha256: art_sha.to_string(),
            });
        }
        let body = &tar_bytes[pos..pos + size];
        pos = pos.saturating_add(padded).min(tar_bytes.len());

        match typeflag {
            b'x' => {
                parse_pax_records(body, &mut next_pax);
                continue;
            }
            b'g' => {
                parse_pax_records(body, &mut global_pax);
                continue;
            }
            b'L' => {
                gnu_longname = Some(tar_cstr(body));
                continue;
            }
            b'K' => {
                gnu_longlink = Some(tar_cstr(body));
                continue;
            }
            _ => {}
        }

        let mut name = tar_cstr(&hdr[0..100]);
        if hdr[257..262] == *b"ustar" {
            let prefix = tar_cstr(&hdr[345..500]);
            if !prefix.is_empty() {
                name = format!("{prefix}/{name}");
            }
        }
        let mut linkname = tar_cstr(&hdr[157..257]);
        if let Some(ln) = gnu_longname.take() {
            name = ln;
        }
        if let Some(ll) = gnu_longlink.take() {
            linkname = ll;
        }
        if let Some(p) = next_pax.get("path").or_else(|| global_pax.get("path")) {
            name = p.clone();
        }
        if let Some(lp) = next_pax.get("linkpath").or_else(|| global_pax.get("linkpath")) {
            linkname = lp.clone();
        }
        if let Some(mt) = next_pax.get("mtime").or_else(|| global_pax.get("mtime")) {
            let int_part = mt.split('.').next().unwrap_or(mt);
            if let Ok(v) = int_part.parse::<i64>() {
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

        // Skip directory entries (matching Python tarfile.TarInfo.isdir())
        let is_dir = typeflag == b'5' || ((typeflag == b'0' || typeflag == 0) && name.ends_with('/'));
        if is_dir {
            continue;
        }
        *cumulative_members = cumulative_members.saturating_add(1);
        if *cumulative_members > MAX_ARCHIVE_MEMBERS {
            return Err(ArchiveLoadError::Bomb {
                detail: "archive_expansion_limit_exceeded".to_string(),
                artifact_sha256: art_sha.to_string(),
            });
        }

        let (kind, link_target, data) = match typeflag {
            b'2' => ("symlink".to_string(), linkname, Vec::new()),
            b'1' => ("hardlink".to_string(), linkname, Vec::new()),
            _ => {
                running_total = running_total.saturating_add(body.len());
                check_expansion_bounds(
                    running_total,
                    comp_total,
                    max_archive_bytes,
                    max_expansion_ratio,
                )
                .map_err(|_| ArchiveLoadError::Bomb {
                    detail: "archive_expansion_limit_exceeded".to_string(),
                    artifact_sha256: art_sha.to_string(),
                })?;
                ("file".to_string(), String::new(), body.to_vec())
            }
        };

        let extra_scan = extract_pyc_zlib_payloads(&name, &data);
        members.push(ArchiveMember {
            path: name,
            kind,
            link_target,
            mode: mode_i & 0o7777,
            uid: uid_i,
            gid: gid_i,
            mtime: mtime_i,
            data,
            extra_scan,
            declared_sha256: String::new(),
            precomputed_data_sha256: None,
            digest_only: false,
        });
    }

    Ok(members)
}

// ---------------------------------------------------------------------------
// ZIP Central Directory Reader (.whl/.zip & .conda v2)
// ---------------------------------------------------------------------------

struct ZipCdEntry {
    filename: String,
    comp_method: u16,
    crc32: u32,
    comp_size: usize,
    uncomp_size: usize,
    external_attr: u32,
    local_hdr_off: usize,
}

fn find_zip_cd(raw: &[u8]) -> Result<(usize, usize), String> {
    if raw.len() < 22 {
        return Err("zip too small".to_string());
    }
    let min_pos = raw.len().saturating_sub(65_557);
    let mut eocd_pos = None;
    let mut p = raw.len() - 22;
    loop {
        if read_u32_le(raw, p) == Some(0x0605_4B50) {
            let comment_len = read_u16_le(raw, p + 20).unwrap_or(0) as usize;
            if p + 22 + comment_len == raw.len() {
                eocd_pos = Some(p);
                break;
            }
        }
        if p == min_pos {
            break;
        }
        p -= 1;
    }
    let eocd = eocd_pos.ok_or_else(|| "missing zip EOCD".to_string())?;
    let entries16 = read_u16_le(raw, eocd + 10).ok_or_else(|| "eocd".to_string())? as usize;
    let cd_off32 = read_u32_le(raw, eocd + 16).ok_or_else(|| "eocd".to_string())? as usize;

    if (entries16 == 0xFFFF || cd_off32 == 0xFFFF_FFFF)
        && eocd >= 20
        && read_u32_le(raw, eocd - 20) == Some(0x0706_4B50)
    {
        let z64_off = read_u64_le(raw, eocd - 12).ok_or_else(|| "z64".to_string())? as usize;
        if read_u32_le(raw, z64_off) == Some(0x0606_4B50) {
            let entries64 = read_u64_le(raw, z64_off + 32).ok_or_else(|| "z64".to_string())?;
            let cd_off64 = read_u64_le(raw, z64_off + 48).ok_or_else(|| "z64".to_string())?;
            return Ok((entries64 as usize, cd_off64 as usize));
        }
    }
    Ok((entries16, cd_off32))
}

fn parse_zip_cd(raw: &[u8]) -> Result<Vec<ZipCdEntry>, String> {
    let (num_entries, mut pos) = find_zip_cd(raw)?;
    let mut out = Vec::with_capacity(num_entries.min(4096));
    for _ in 0..num_entries {
        if read_u32_le(raw, pos) != Some(0x0201_4B50) {
            return Err("invalid zip central dir signature".to_string());
        }
        let comp_method = read_u16_le(raw, pos + 10).ok_or_else(|| "cd".to_string())?;
        let crc = read_u32_le(raw, pos + 16).ok_or_else(|| "cd".to_string())?;
        let mut comp_sz = read_u32_le(raw, pos + 20).ok_or_else(|| "cd".to_string())? as u64;
        let mut uncomp_sz = read_u32_le(raw, pos + 24).ok_or_else(|| "cd".to_string())? as u64;
        let name_len = read_u16_le(raw, pos + 28).ok_or_else(|| "cd".to_string())? as usize;
        let extra_len = read_u16_le(raw, pos + 30).ok_or_else(|| "cd".to_string())? as usize;
        let comment_len = read_u16_le(raw, pos + 32).ok_or_else(|| "cd".to_string())? as usize;
        let external_attr = read_u32_le(raw, pos + 38).ok_or_else(|| "cd".to_string())?;
        let mut local_off = read_u32_le(raw, pos + 42).ok_or_else(|| "cd".to_string())? as u64;

        let name_start = pos + 46;
        let extra_start = name_start + name_len;
        let next_pos = extra_start + extra_len + comment_len;
        if next_pos > raw.len() {
            return Err("truncated zip central dir entry".to_string());
        }
        let filename = String::from_utf8_lossy(&raw[name_start..extra_start]).into_owned();
        if comp_sz == 0xFFFF_FFFF || uncomp_sz == 0xFFFF_FFFF || local_off == 0xFFFF_FFFF {
            let extra = &raw[extra_start..extra_start + extra_len];
            let mut ep = 0usize;
            while ep + 4 <= extra.len() {
                let hid = read_u16_le(extra, ep).unwrap_or(0);
                let hsz = read_u16_le(extra, ep + 2).unwrap_or(0) as usize;
                let body = extra.get(ep + 4..ep + 4 + hsz).unwrap_or(&[]);
                if hid == 0x0001 {
                    let mut bp = 0usize;
                    if uncomp_sz == 0xFFFF_FFFF && bp + 8 <= body.len() {
                        uncomp_sz = read_u64_le(body, bp).unwrap_or(uncomp_sz);
                        bp += 8;
                    }
                    if comp_sz == 0xFFFF_FFFF && bp + 8 <= body.len() {
                        comp_sz = read_u64_le(body, bp).unwrap_or(comp_sz);
                        bp += 8;
                    }
                    if local_off == 0xFFFF_FFFF && bp + 8 <= body.len() {
                        local_off = read_u64_le(body, bp).unwrap_or(local_off);
                    }
                    break;
                }
                ep = ep.saturating_add(4 + hsz);
            }
        }
        out.push(ZipCdEntry {
            filename,
            comp_method,
            crc32: crc,
            comp_size: usize::try_from(comp_sz).map_err(|_| "zip64 overflow".to_string())?,
            uncomp_size: usize::try_from(uncomp_sz).map_err(|_| "zip64 overflow".to_string())?,
            external_attr,
            local_hdr_off: usize::try_from(local_off).map_err(|_| "zip64 overflow".to_string())?,
        });
        pos = next_pos;
    }
    Ok(out)
}

fn read_zip_entry_bytes(
    raw: &[u8],
    entry: &ZipCdEntry,
    comp_total: usize,
    running_total: &mut usize,
    max_archive_bytes: usize,
    max_expansion_ratio: usize,
    art_sha: &str,
) -> Result<Vec<u8>, ArchiveLoadError> {
    check_expansion_bounds(
        entry.uncomp_size,
        entry.comp_size,
        max_archive_bytes,
        max_expansion_ratio,
    )
    .map_err(|_| ArchiveLoadError::Bomb {
        detail: "archive_expansion_limit_exceeded".to_string(),
        artifact_sha256: art_sha.to_string(),
    })?;

    let lho = entry.local_hdr_off;
    if read_u32_le(raw, lho) != Some(0x0403_4B50) {
        return Err(ArchiveLoadError::Malformed {
            detail: "malformed_archive".to_string(),
            artifact_sha256: art_sha.to_string(),
        });
    }
    let lfh_name_len = read_u16_le(raw, lho + 26).unwrap_or(0) as usize;
    let lfh_extra_len = read_u16_le(raw, lho + 28).unwrap_or(0) as usize;
    let data_start = lho.saturating_add(30).saturating_add(lfh_name_len).saturating_add(lfh_extra_len);
    let data_end = data_start.saturating_add(entry.comp_size);
    let Some(comp_slice) = raw.get(data_start..data_end) else {
        return Err(ArchiveLoadError::Malformed {
            detail: "malformed_archive".to_string(),
            artifact_sha256: art_sha.to_string(),
        });
    };

    let rem_budget = max_archive_bytes.saturating_sub(*running_total);
    let plain = match entry.comp_method {
        0 => {
            if comp_slice.len() > rem_budget {
                return Err(ArchiveLoadError::Bomb {
                    detail: "archive_expansion_limit_exceeded".to_string(),
                    artifact_sha256: art_sha.to_string(),
                });
            }
            comp_slice.to_vec()
        }
        8 => inflate_raw(comp_slice, comp_total, rem_budget, max_expansion_ratio).map_err(|e| {
            match e {
                InflateError::Bomb(d) => ArchiveLoadError::Bomb {
                    detail: d,
                    artifact_sha256: art_sha.to_string(),
                },
                InflateError::Format(_) => ArchiveLoadError::Malformed {
                    detail: "malformed_archive".to_string(),
                    artifact_sha256: art_sha.to_string(),
                },
            }
        })?,
        _ => return Err(ArchiveLoadError::UnsupportedCompression),
    };

    *running_total = running_total.saturating_add(plain.len());
    check_expansion_bounds(*running_total, comp_total, max_archive_bytes, max_expansion_ratio)
        .map_err(|_| ArchiveLoadError::Bomb {
            detail: "archive_expansion_limit_exceeded".to_string(),
            artifact_sha256: art_sha.to_string(),
        })?;

    if crc32(&plain) != entry.crc32 {
        return Err(ArchiveLoadError::Malformed {
            detail: "malformed_archive".to_string(),
            artifact_sha256: art_sha.to_string(),
        });
    }
    Ok(plain)
}

fn parse_wheel_record(text: &str, out: &mut BTreeMap<String, String>) {
    for line in text.lines() {
        let mut parts = line.split(',');
        if let (Some(path), Some(hash_col)) = (parts.next(), parts.next()) {
            if let Some(rest) = hash_col.strip_prefix("sha256=") {
                if rest.len() == 64 {
                    out.insert(path.to_string(), rest.to_string());
                }
            }
        }
    }
}

fn audit_info_escapes(info_members: &[ArchiveMember], art_sha: &str) -> Result<(), ArchiveLoadError> {
    for m in info_members {
        let is_link = m.kind == "symlink" || m.kind == "hardlink";
        if is_unsafe_member_path(&m.path) || (is_link && is_escaping_link(&m.path, &m.link_target)) {
            return Err(ArchiveLoadError::Escape {
                member: m.path.clone(),
                link_target: m.link_target.clone(),
                artifact_sha256: art_sha.to_string(),
            });
        }
    }
    Ok(())
}

fn extract_conda_meta(info_members: &[ArchiveMember], art_sha: &str) -> Result<CondaMeta, ArchiveLoadError> {
    let mut meta = CondaMeta::default();
    for m in info_members {
        if m.kind != "file" {
            continue;
        }
        let norm = strip_dot_slash(&m.path);
        match norm {
            "info/index.json" => {
                let txt = std::str::from_utf8(&m.data).map_err(|_| ArchiveLoadError::Malformed {
                    detail: "malformed_archive".to_string(),
                    artifact_sha256: art_sha.to_string(),
                })?;
                let parsed = MetaJsonParser::parse(txt).map_err(|_| ArchiveLoadError::Malformed {
                    detail: "malformed_archive".to_string(),
                    artifact_sha256: art_sha.to_string(),
                })?;
                if let MetaJson::Obj(obj) = parsed {
                    meta.subdir = meta_str(&obj, "subdir").to_string();
                    meta.build = meta_str(&obj, "build").to_string();
                    meta.noarch = meta_str(&obj, "noarch").to_string();
                    if let Some(MetaJson::Arr(deps)) = obj.get("depends") {
                        for d in deps {
                            if let MetaJson::Str(s) = d {
                                meta.depends.push(s.clone());
                            }
                        }
                    }
                }
            }
            "info/paths.json" => {
                let txt = std::str::from_utf8(&m.data).map_err(|_| ArchiveLoadError::Malformed {
                    detail: "malformed_archive".to_string(),
                    artifact_sha256: art_sha.to_string(),
                })?;
                let parsed = MetaJsonParser::parse(txt).map_err(|_| ArchiveLoadError::Malformed {
                    detail: "malformed_archive".to_string(),
                    artifact_sha256: art_sha.to_string(),
                })?;
                if let MetaJson::Obj(obj) = parsed {
                    if let Some(MetaJson::Arr(paths)) = obj.get("paths") {
                        for item in paths {
                            if let MetaJson::Obj(e) = item {
                                let rel = strip_dot_slash(meta_str(e, "_path")).to_string();
                                if rel.is_empty() {
                                    continue;
                                }
                                let ptype = meta_str(e, "path_type").to_ascii_lowercase();
                                let sha = meta_str(e, "sha256");
                                if !sha.is_empty() && ptype != "softlink" {
                                    meta.paths_sha.insert(rel.clone(), sha.to_ascii_lowercase());
                                }
                                let ph = meta_str(e, "prefix_placeholder");
                                if !ph.is_empty() {
                                    meta.paths_placeholders
                                        .entry(rel)
                                        .or_default()
                                        .push(ph.to_string());
                                }
                            }
                        }
                    }
                }
            }
            "info/run_exports.json" => {
                let txt = std::str::from_utf8(&m.data).map_err(|_| ArchiveLoadError::Malformed {
                    detail: "malformed_archive".to_string(),
                    artifact_sha256: art_sha.to_string(),
                })?;
                let _ = MetaJsonParser::parse(txt).map_err(|_| ArchiveLoadError::Malformed {
                    detail: "malformed_archive".to_string(),
                    artifact_sha256: art_sha.to_string(),
                })?;
            }
            "info/has_prefix" => {
                meta.has_prefix = String::from_utf8_lossy(&m.data).into_owned();
            }
            _ => {}
        }
    }
    Ok(meta)
}

fn load_zip_archive(
    raw: &[u8],
    art_sha: &str,
    max_archive_bytes: usize,
    max_expansion_ratio: usize,
) -> Result<LoadedArchive, ArchiveLoadError> {
    let entries = parse_zip_cd(raw).map_err(|_| ArchiveLoadError::Malformed {
        detail: "malformed_archive".to_string(),
        artifact_sha256: art_sha.to_string(),
    })?;
    let non_dir: Vec<&ZipCdEntry> = entries.iter().filter(|e| !e.filename.ends_with('/')).collect();
    if non_dir.len() > MAX_ARCHIVE_MEMBERS {
        return Err(ArchiveLoadError::Bomb {
            detail: "archive_expansion_limit_exceeded".to_string(),
            artifact_sha256: art_sha.to_string(),
        });
    }
    let has_meta = non_dir.iter().any(|e| e.filename == "metadata.json");
    let has_conda_inner = non_dir.iter().any(|e| {
        (e.filename.starts_with("pkg-") || e.filename.starts_with("info-"))
            && e.filename.contains(".tar")
    });

    let comp_total = raw.len().max(1);
    let mut running = 0usize;

    if has_meta && has_conda_inner {
        let mut meta_bytes: Option<Vec<u8>> = None;
        let mut info_blobs: Vec<Vec<u8>> = Vec::new();
        let mut pkg_blobs: Vec<Vec<u8>> = Vec::new();

        for e in non_dir {
            if is_unsafe_member_path(&e.filename) {
                return Err(ArchiveLoadError::Escape {
                    member: e.filename.clone(),
                    link_target: String::new(),
                    artifact_sha256: art_sha.to_string(),
                });
            }
            let blob = read_zip_entry_bytes(
                raw,
                e,
                comp_total,
                &mut running,
                max_archive_bytes,
                max_expansion_ratio,
                art_sha,
            )?;
            let attr_hi = e.external_attr >> 16;
            let is_symlink = (attr_hi & 0o170000) == 0o120000;
            if is_symlink {
                let ltarget = String::from_utf8_lossy(&blob).into_owned();
                if is_escaping_link(&e.filename, &ltarget) {
                    return Err(ArchiveLoadError::Escape {
                        member: e.filename.clone(),
                        link_target: ltarget,
                        artifact_sha256: art_sha.to_string(),
                    });
                }
                continue;
            }
            if e.filename == "metadata.json" {
                meta_bytes = Some(blob);
            } else if e.filename.starts_with("info-") && e.filename.contains(".tar") {
                info_blobs.push(blob);
            } else if e.filename.starts_with("pkg-") && e.filename.contains(".tar") {
                pkg_blobs.push(blob);
            }
        }

        let Some(mb) = meta_bytes else {
            return Err(ArchiveLoadError::Malformed {
                detail: "malformed_archive".to_string(),
                artifact_sha256: art_sha.to_string(),
            });
        };
        if pkg_blobs.is_empty() {
            return Err(ArchiveLoadError::Malformed {
                detail: "malformed_archive".to_string(),
                artifact_sha256: art_sha.to_string(),
            });
        }
        let mtxt = std::str::from_utf8(&mb).map_err(|_| ArchiveLoadError::Malformed {
            detail: "malformed_archive".to_string(),
            artifact_sha256: art_sha.to_string(),
        })?;
        if !mtxt.trim().is_empty() {
            match MetaJsonParser::parse(mtxt) {
                Ok(MetaJson::Obj(_)) => {}
                _ => {
                    return Err(ArchiveLoadError::Malformed {
                        detail: "malformed_archive".to_string(),
                        artifact_sha256: art_sha.to_string(),
                    })
                }
            }
        }

        let mut cumulative_uncomp = 0usize;
        let mut cumulative_members = 0usize;
        let mut info_members = Vec::new();
        for blob in &info_blobs {
            info_members.extend(load_tar_members_budgeted(
                blob,
                blob.len(),
                max_archive_bytes,
                max_expansion_ratio,
                art_sha,
                &mut cumulative_uncomp,
                &mut cumulative_members,
            )?);
        }
        audit_info_escapes(&info_members, art_sha)?;
        let conda_meta = extract_conda_meta(&info_members, art_sha)?;

        let mut pkg_members = Vec::new();
        for blob in &pkg_blobs {
            pkg_members.extend(load_tar_members_budgeted(
                blob,
                blob.len(),
                max_archive_bytes,
                max_expansion_ratio,
                art_sha,
                &mut cumulative_uncomp,
                &mut cumulative_members,
            )?);
        }
        return Ok(LoadedArchive {
            members: pkg_members,
            artifact_sha256: art_sha.to_string(),
            is_conda: true,
            conda_meta,
        });
    }

    // Plain ZIP / Wheel
    let mut members = Vec::with_capacity(non_dir.len());
    let mut record_digests: BTreeMap<String, String> = BTreeMap::new();
    for e in non_dir {
        let data = read_zip_entry_bytes(
            raw,
            e,
            comp_total,
            &mut running,
            max_archive_bytes,
            max_expansion_ratio,
            art_sha,
        )?;
        let attr_hi = (e.external_attr >> 16) as i64;
        let is_symlink = (attr_hi & 0o170000) == 0o120000;
        let mode = if attr_hi != 0 { attr_hi & 0o7777 } else { 0o644 };
        let link_target = if is_symlink {
            String::from_utf8_lossy(&data).into_owned()
        } else {
            String::new()
        };
        if e.filename.ends_with("/RECORD") || e.filename == "RECORD" {
            parse_wheel_record(&String::from_utf8_lossy(&data), &mut record_digests);
        }
        let payload_bytes = if is_symlink { Vec::new() } else { data };
        let extra_scan = extract_pyc_zlib_payloads(&e.filename, &payload_bytes);
        members.push(ArchiveMember {
            path: e.filename.clone(),
            kind: if is_symlink { "symlink" } else { "file" }.to_string(),
            link_target,
            mode,
            uid: 0,
            gid: 0,
            mtime: 0,
            data: payload_bytes,
            extra_scan,
            declared_sha256: String::new(),
            precomputed_data_sha256: None,
            digest_only: false,
        });
    }
    for m in &mut members {
        if let Some(d) = record_digests.get(&m.path) {
            m.declared_sha256 = d.clone();
        }
    }
    Ok(LoadedArchive {
        members,
        artifact_sha256: art_sha.to_string(),
        is_conda: false,
        conda_meta: CondaMeta::default(),
    })
}

fn load_deb_archive(
    raw: &[u8],
    art_sha: &str,
    max_archive_bytes: usize,
    max_expansion_ratio: usize,
) -> Result<LoadedArchive, ArchiveLoadError> {
    let mut pos = 8usize;
    while pos + 60 <= raw.len() {
        let hdr = &raw[pos..pos + 60];
        let name = String::from_utf8_lossy(&hdr[..16])
            .trim()
            .trim_end_matches('/')
            .to_string();
        let size_s = String::from_utf8_lossy(&hdr[48..58]).trim().to_string();
        let size = size_s.parse::<usize>().unwrap_or(0);
        let body_start = pos + 60;
        let body_end = body_start.saturating_add(size).min(raw.len());
        if name.starts_with("data.tar") {
            let slice = &raw[body_start..body_end];
            let mut cum_bytes = 0usize;
            let mut cum_members = 0usize;
            let members = load_tar_members_budgeted(
                slice,
                slice.len(),
                max_archive_bytes,
                max_expansion_ratio,
                art_sha,
                &mut cum_bytes,
                &mut cum_members,
            )?;
            return Ok(LoadedArchive {
                members,
                artifact_sha256: art_sha.to_string(),
                is_conda: false,
                conda_meta: CondaMeta::default(),
            });
        }
        pos = body_end + (body_end % 2);
    }
    Ok(LoadedArchive {
        members: Vec::new(),
        artifact_sha256: art_sha.to_string(),
        is_conda: false,
        conda_meta: CondaMeta::default(),
    })
}

pub fn load_archive_from_path(
    path: &str,
    max_archive_bytes: usize,
    max_expansion_ratio: usize,
) -> Result<LoadedArchive, ArchiveLoadError> {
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
        return load_deb_archive(&raw, &art_sha, max_archive_bytes, max_expansion_ratio);
    }
    if raw.starts_with(b"PK\x03\x04") || raw.starts_with(b"PK\x05\x06") {
        return load_zip_archive(&raw, &art_sha, max_archive_bytes, max_expansion_ratio);
    }

    let mut cum_bytes = 0usize;
    let mut cum_members = 0usize;
    let all_members = load_tar_members_budgeted(
        &raw,
        raw.len(),
        max_archive_bytes,
        max_expansion_ratio,
        &art_sha,
        &mut cum_bytes,
        &mut cum_members,
    )?;
    let has_conda_index = all_members
        .iter()
        .any(|m| strip_dot_slash(&m.path) == "info/index.json" && m.kind == "file");
    if has_conda_index {
        let mut info_members = Vec::new();
        let mut pkg_members = Vec::new();
        for m in all_members {
            if strip_dot_slash(&m.path).starts_with("info/") {
                info_members.push(m);
            } else {
                pkg_members.push(m);
            }
        }
        audit_info_escapes(&info_members, &art_sha)?;
        let conda_meta = extract_conda_meta(&info_members, &art_sha)?;
        return Ok(LoadedArchive {
            members: pkg_members,
            artifact_sha256: art_sha,
            is_conda: true,
            conda_meta,
        });
    }

    Ok(LoadedArchive {
        members: all_members,
        artifact_sha256: art_sha,
        is_conda: false,
        conda_meta: CondaMeta::default(),
    })
}

// ---------------------------------------------------------------------------
// Conda Metadata Auto-Derivation (1:1 Python Parity)
// ---------------------------------------------------------------------------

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

fn parse_has_prefix_lines(text: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        let parts = shlex_split_simple(line);
        if parts.len() >= 3 {
            out.push((strip_dot_slash(&parts[2]).to_string(), parts[0].clone()));
        } else if parts.len() == 1 {
            out.push((
                strip_dot_slash(&parts[0]).to_string(),
                "/opt/anaconda1anaconda2anaconda3".to_string(),
            ));
        }
    }
    out
}

fn encode_utf16le_local(s: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len() * 2);
    for unit in s.encode_utf16() {
        out.extend_from_slice(&unit.to_le_bytes());
    }
    out
}

fn find_placeholder_slots(member_path: &str, data: &[u8], placeholder: &str) -> Vec<RelocSlot> {
    if placeholder.is_empty() || data.is_empty() {
        return Vec::new();
    }
    let fwd = placeholder.replace('\\', "/");
    let bwd = placeholder.replace('/', "\\");
    let raw_pats = [
        fwd.as_bytes().to_vec(),
        bwd.as_bytes().to_vec(),
        encode_utf16le_local(&fwd),
        encode_utf16le_local(&bwd),
    ];
    let mut pats: Vec<Vec<u8>> = Vec::new();
    for p in raw_pats {
        if !p.is_empty() && !pats.contains(&p) {
            pats.push(p);
        }
    }

    let mut intervals: Vec<(usize, usize)> = Vec::new();
    for pat in &pats {
        let nlen = pat.len();
        if data.len() < nlen {
            continue;
        }
        let limit = data.len() - nlen;
        if nlen == 1 {
            let b0 = pat[0];
            for (pos, &b) in data.iter().enumerate() {
                if b == b0 {
                    intervals.push((pos, pos + 1));
                }
            }
            continue;
        }
        let mut shift = [nlen; 256];
        for (i, &b) in pat[..nlen - 1].iter().enumerate() {
            shift[b as usize] = nlen - 1 - i;
        }
        let last_idx = nlen - 1;
        let last_b = pat[last_idx];
        let mut pos = 0usize;
        while pos <= limit {
            let tail = data[pos + last_idx];
            if tail == last_b && &data[pos..pos + nlen] == pat.as_slice() {
                intervals.push((pos, pos + nlen));
                pos += 1;
            } else {
                pos += shift[tail as usize];
            }
        }
    }
    if intervals.is_empty() {
        return Vec::new();
    }
    intervals.sort();
    let mut merged: Vec<(usize, usize)> = vec![intervals[0]];
    for &(st, en) in &intervals[1..] {
        if let Some(last) = merged.last_mut() {
            if st <= last.1 {
                last.1 = last.1.max(en);
            } else {
                merged.push((st, en));
            }
        }
    }
    merged
        .into_iter()
        .map(|(st, en)| RelocSlot {
            member: member_path.to_string(),
            start: st,
            length: en - st,
        })
        .collect()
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

fn conda_sys_allowlist_for_subdir(subdir: &str) -> Vec<String> {
    let low = subdir.trim().to_ascii_lowercase();
    let list = if low.starts_with("linux-") {
        LINUX_SYS_ALLOWLIST
    } else if low.starts_with("osx-") {
        OSX_SYS_ALLOWLIST
    } else if low.starts_with("win-") {
        WIN_SYS_ALLOWLIST
    } else {
        DEFAULT_SYS_ALLOWLIST
    };
    list.iter().map(|s| (*s).to_string()).collect()
}

pub fn derive_conda_metadata(
    loaded: &mut LoadedArchive,
    existing_slots: &[RelocSlot],
    existing_exports: &[String],
    caller_sys_allowlist: Option<&[String]>,
) -> (Vec<RelocSlot>, Vec<String>, Vec<String>) {
    let mut placeholders_by_rel = loaded.conda_meta.paths_placeholders.clone();
    if !loaded.conda_meta.has_prefix.is_empty() {
        for (rel, ph) in parse_has_prefix_lines(&loaded.conda_meta.has_prefix) {
            placeholders_by_rel.entry(rel).or_default().push(ph);
        }
    }

    let mut derived_slots = existing_slots.to_vec();
    let mut seen_slots: BTreeSet<(String, usize, usize)> = derived_slots
        .iter()
        .map(|s| (s.member.clone(), s.start, s.length))
        .collect();

    for m in &mut loaded.members {
        let rel = strip_dot_slash(&m.path).to_string();
        if m.kind == "file" && m.declared_sha256.is_empty() {
            if let Some(sha) = loaded.conda_meta.paths_sha.get(&rel) {
                m.declared_sha256 = sha.clone();
            }
        }
        if m.kind == "file" {
            if let Some(ph_list) = placeholders_by_rel.get(&rel) {
                let mut seen_ph: BTreeSet<&str> = BTreeSet::new();
                for ph in ph_list {
                    if !seen_ph.insert(ph.as_str()) {
                        continue;
                    }
                    for sl in find_placeholder_slots(&m.path, &m.data, ph) {
                        let key = (sl.member.clone(), sl.start, sl.length);
                        if seen_slots.insert(key) {
                            derived_slots.push(sl);
                        }
                    }
                }
            }
        }
    }

    let mut derived_exports = existing_exports.to_vec();
    let mut seen_exports: BTreeSet<String> = derived_exports
        .iter()
        .map(|s| s.to_ascii_lowercase())
        .collect();
    for dep in &loaded.conda_meta.depends {
        let pkg = extract_dep_pkg_name(dep);
        for &lib in conda_dep_libs(&pkg) {
            if seen_exports.insert(lib.to_ascii_lowercase()) {
                derived_exports.push(lib.to_string());
            }
        }
    }

    let sys_allow = match caller_sys_allowlist {
        Some(list) => list.to_vec(),
        None => conda_sys_allowlist_for_subdir(&loaded.conda_meta.subdir),
    };
    (derived_slots, derived_exports, sys_allow)
}

// ---------------------------------------------------------------------------
// Conda Artifact Variant Verifier (Zero-Regex 1:1 Python Parity)
// ---------------------------------------------------------------------------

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
                    return Some((format!("3.{minor}"), has_t));
                }
            }
        }
        i += 1;
    }
    None
}

pub fn format_bomb_hint(max_archive_bytes: usize) -> String {
    const HARD_CAP: usize = 1_073_741_824;
    if max_archive_bytes < HARD_CAP {
        let suggested = max_archive_bytes.saturating_mul(2).clamp(1, HARD_CAP);
        format!("pass --max-archive-bytes >= {suggested} for this trusted artifact")
    } else {
        format!(
            "artifact exceeds hard cap ({HARD_CAP} bytes), member limit, or max_expansion_ratio"
        )
    }
}

fn detect_conda_python_variant(meta: &CondaMeta) -> (Option<String>, Option<bool>) {
    let build_tag = find_py_build_tag(&meta.build);
    let build_ver = build_tag.as_ref().map(|(v, _)| v.clone());
    let build_has_t = build_tag.as_ref().is_some_and(|(_, t)| *t);

    for dep in &meta.depends {
        let pkg_name = extract_dep_pkg_name(dep);
        let low = dep.to_ascii_lowercase();
        if low.contains("python-freethreading") || pkg_name.contains("freethreading") {
            let ver = low
                .find("3.")
                .and_then(|pos| {
                    let digits: String = low[pos + 2..]
                        .chars()
                        .take_while(|c| c.is_ascii_digit())
                        .collect();
                    if digits.is_empty() {
                        None
                    } else {
                        Some(format!("3.{digits}"))
                    }
                })
                .or_else(|| build_ver.clone());
            return (ver, Some(true));
        }
        if pkg_name == "python_abi" {
            if let Some((ver, has_t)) = find_py_build_tag(&low) {
                return (Some(ver), Some(has_t));
            }
        }
        if pkg_name == "python" {
            let parts: Vec<&str> = low.split_whitespace().collect();
            if parts.len() >= 3 {
                if let Some((ver, has_t)) = find_py_build_tag(parts[2]) {
                    return (Some(ver), Some(has_t));
                }
            }
        }
    }
    if build_tag.is_some() {
        return (build_ver, if build_has_t { Some(true) } else { None });
    }
    (None, None)
}

fn is_compiled_ext(path: &str) -> bool {
    let low = path.to_ascii_lowercase();
    low.ends_with(".so")
        || low.ends_with(".pyd")
        || low.ends_with(".dll")
        || low.ends_with(".dylib")
        || low.contains(".so.")
}

fn parse_site_pkg_dir(path: &str) -> Option<(String, bool)> {
    let low = path.to_ascii_lowercase();
    let rest = low.strip_prefix("lib/python3.")?;
    let d_end = rest.bytes().take_while(|b| b.is_ascii_digit()).count();
    if d_end == 0 {
        return None;
    }
    let minor = &rest[..d_end];
    let tail = &rest[d_end..];
    if let Some(after_t) = tail.strip_prefix('t') {
        if after_t.starts_with("/site-packages/") {
            return Some((format!("3.{minor}"), true));
        }
    } else if tail.starts_with("/site-packages/") {
        return Some((format!("3.{minor}"), false));
    }
    None
}

fn find_ext_tag(path: &str, prefix: &str) -> Option<(String, bool)> {
    let low = path.to_ascii_lowercase();
    let idx = low.find(prefix)?;
    let rest = &low[idx + prefix.len()..];
    let d_end = rest.bytes().take_while(|b| b.is_ascii_digit()).count();
    if d_end == 0 {
        return None;
    }
    let minor = &rest[..d_end];
    let tail = &rest[d_end..];
    if let Some(after_t) = tail.strip_prefix('t') {
        if after_t.starts_with('-') {
            return Some((format!("3.{minor}"), true));
        }
    } else if tail.starts_with('-') {
        return Some((format!("3.{minor}"), false));
    }
    None
}

pub fn verify_conda_variant_witness(
    meta: &CondaMeta,
    members: &[ArchiveMember],
) -> Option<BTreeMap<String, JsonVal>> {
    let paths: Vec<&str> = members.iter().map(|m| strip_dot_slash(&m.path)).collect();
    let noarch = meta.noarch.to_ascii_lowercase();
    let subdir = meta.subdir.to_ascii_lowercase();
    let (py_ver, is_ft) = detect_conda_python_variant(meta);
    let mut violations: Vec<JsonVal> = Vec::new();

    if paths.is_empty() {
        let mut v = BTreeMap::new();
        v.insert("check".to_string(), JsonVal::Str("non_empty_package".to_string()));
        v.insert(
            "detail".to_string(),
            JsonVal::Str("package contains zero payload members".to_string()),
        );
        violations.push(JsonVal::Obj(v));
    }

    if noarch == "python" {
        for &p in &paths {
            if is_compiled_ext(p) {
                let mut v = BTreeMap::new();
                v.insert(
                    "check".to_string(),
                    JsonVal::Str("noarch_compiled_extension".to_string()),
                );
                v.insert("member".to_string(), JsonVal::Str(p.to_string()));
                violations.push(JsonVal::Obj(v));
            }
        }
    }

    if let Some(ft) = is_ft {
        if noarch != "python" {
            let is_win = subdir.starts_with("win-");
            for &p in &paths {
                if !is_win {
                    if let Some((obs_ver, obs_t)) = parse_site_pkg_dir(p) {
                        if ft && !obs_t {
                            let exp_v = py_ver.as_deref().unwrap_or(&obs_ver);
                            let mut v = BTreeMap::new();
                            v.insert(
                                "check".to_string(),
                                JsonVal::Str("freethreaded_site_packages_mismatch".to_string()),
                            );
                            v.insert(
                                "expected_prefix".to_string(),
                                JsonVal::Str(format!("lib/python{exp_v}t/site-packages/")),
                            );
                            v.insert("member".to_string(), JsonVal::Str(p.to_string()));
                            violations.push(JsonVal::Obj(v));
                        } else if !ft && obs_t {
                            let exp_v = py_ver.as_deref().unwrap_or(&obs_ver);
                            let mut v = BTreeMap::new();
                            v.insert(
                                "check".to_string(),
                                JsonVal::Str("gil_site_packages_mismatch".to_string()),
                            );
                            v.insert(
                                "expected_prefix".to_string(),
                                JsonVal::Str(format!("lib/python{exp_v}/site-packages/")),
                            );
                            v.insert("member".to_string(), JsonVal::Str(p.to_string()));
                            violations.push(JsonVal::Obj(v));
                        } else if let Some(ref exp_v) = py_ver {
                            if &obs_ver != exp_v {
                                let suffix = if ft { "t" } else { "" };
                                let mut v = BTreeMap::new();
                                v.insert(
                                    "check".to_string(),
                                    JsonVal::Str("python_version_site_packages_mismatch".to_string()),
                                );
                                v.insert(
                                    "expected_prefix".to_string(),
                                    JsonVal::Str(format!("lib/python{exp_v}{suffix}/site-packages/")),
                                );
                                v.insert("member".to_string(), JsonVal::Str(p.to_string()));
                                violations.push(JsonVal::Obj(v));
                            }
                        }
                    }
                }
                if is_compiled_ext(p) {
                    if let Some((so_ver, so_t)) = find_ext_tag(p, ".cpython-3") {
                        if (ft != so_t) || py_ver.as_deref().is_some_and(|pv| pv != so_ver) {
                            let mut v = BTreeMap::new();
                            v.insert(
                                "check".to_string(),
                                JsonVal::Str(
                                    if ft {
                                        "freethreaded_abi_tag_mismatch"
                                    } else {
                                        "gil_abi_tag_mismatch"
                                    }
                                    .to_string(),
                                ),
                            );
                            v.insert("member".to_string(), JsonVal::Str(p.to_string()));
                            violations.push(JsonVal::Obj(v));
                        }
                    }
                }
                if p.to_ascii_lowercase().ends_with(".pyd") {
                    if let Some((pyd_ver, pyd_t)) = find_ext_tag(p, ".cp3") {
                        if (ft != pyd_t) || py_ver.as_deref().is_some_and(|pv| pv != pyd_ver) {
                            let mut v = BTreeMap::new();
                            v.insert(
                                "check".to_string(),
                                JsonVal::Str(
                                    if ft {
                                        "freethreaded_abi_tag_mismatch"
                                    } else {
                                        "gil_abi_tag_mismatch"
                                    }
                                    .to_string(),
                                ),
                            );
                            v.insert("member".to_string(), JsonVal::Str(p.to_string()));
                            violations.push(JsonVal::Obj(v));
                        }
                    }
                }
            }
        }
    } else if let Some(ref exp_v) = py_ver {
        if noarch != "python" {
            let is_win = subdir.starts_with("win-");
            for &p in &paths {
                if !is_win {
                    if let Some((obs_ver, obs_t)) = parse_site_pkg_dir(p) {
                        if &obs_ver != exp_v {
                            let suffix = if obs_t { "t" } else { "" };
                            let mut v = BTreeMap::new();
                            v.insert(
                                "check".to_string(),
                                JsonVal::Str("python_version_site_packages_mismatch".to_string()),
                            );
                            v.insert(
                                "expected_prefix".to_string(),
                                JsonVal::Str(format!("lib/python{exp_v}{suffix}/site-packages/")),
                            );
                            v.insert("member".to_string(), JsonVal::Str(p.to_string()));
                            violations.push(JsonVal::Obj(v));
                        }
                    }
                }
                if is_compiled_ext(p) {
                    if let Some((so_ver, so_t)) = find_ext_tag(p, ".cpython-3") {
                        if &so_ver != exp_v {
                            let mut v = BTreeMap::new();
                            v.insert(
                                "check".to_string(),
                                JsonVal::Str(
                                    if so_t {
                                        "freethreaded_abi_tag_mismatch"
                                    } else {
                                        "gil_abi_tag_mismatch"
                                    }
                                    .to_string(),
                                ),
                            );
                            v.insert("member".to_string(), JsonVal::Str(p.to_string()));
                            violations.push(JsonVal::Obj(v));
                        }
                    }
                }
                if p.to_ascii_lowercase().ends_with(".pyd") {
                    if let Some((pyd_ver, pyd_t)) = find_ext_tag(p, ".cp3") {
                        if &pyd_ver != exp_v {
                            let mut v = BTreeMap::new();
                            v.insert(
                                "check".to_string(),
                                JsonVal::Str(
                                    if pyd_t {
                                        "freethreaded_abi_tag_mismatch"
                                    } else {
                                        "gil_abi_tag_mismatch"
                                    }
                                    .to_string(),
                                ),
                            );
                            v.insert("member".to_string(), JsonVal::Str(p.to_string()));
                            violations.push(JsonVal::Obj(v));
                        }
                    }
                }
            }
        }
    }

    if violations.is_empty() {
        return None;
    }
    let mut w = BTreeMap::new();
    w.insert("violations".to_string(), JsonVal::Arr(violations));
    w.insert("member_count".to_string(), JsonVal::Int(members.len() as i64));
    w.insert("noarch".to_string(), JsonVal::Str(noarch));
    w.insert(
        "detected_python".to_string(),
        py_ver.map_or(JsonVal::Null, JsonVal::Str),
    );
    w.insert(
        "is_freethreaded".to_string(),
        is_ft.map_or(JsonVal::Null, JsonVal::Bool),
    );
    Some(w)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_detect_conda_python_variant_prefers_python_abi_over_build_hash() {
        let meta = CondaMeta {
            subdir: "linux-64".to_string(),
            build: "py314h5748e39_1".to_string(),
            noarch: String::new(),
            depends: vec![
                "python >=3.14,<3.15.0a0".to_string(),
                "python_abi 3.14.* *_cp314t".to_string(),
            ],
            ..CondaMeta::default()
        };
        let (ver, is_ft) = detect_conda_python_variant(&meta);
        assert_eq!(ver.as_deref(), Some("3.14"));
        assert_eq!(is_ft, Some(true));

        let mems = vec![ArchiveMember {
            path: "lib/python3.14t/site-packages/numcore/_kern.cpython-314t-x86_64-linux-gnu.so"
                .to_string(),
            kind: "file".to_string(),
            link_target: String::new(),
            mode: 0o755,
            uid: 0,
            gid: 0,
            mtime: 0,
            data: Vec::new(),
            extra_scan: Vec::new(),
            declared_sha256: String::new(),
            precomputed_data_sha256: None,
            digest_only: false,
        }];
        assert!(verify_conda_variant_witness(&meta, &mems).is_none());
    }
}
