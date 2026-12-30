//! Minimal zero-crate deterministic JSON parser, serializer, and BiDi/NUL guard.

use std::collections::BTreeMap;

#[derive(Clone, Debug, PartialEq)]
pub enum JsonVal {
    Null,
    Bool(bool),
    Int(i64),
    Str(String),
    Arr(Vec<JsonVal>),
    Obj(BTreeMap<String, JsonVal>),
}

pub fn is_bidi_char(c: char) -> bool {
    let code = c as u32;
    (0x202A..=0x202E).contains(&code) || (0x2066..=0x2069).contains(&code)
}

pub fn has_bidi_or_nul(text: &str) -> bool {
    text.chars().any(|c| c == '\0' || is_bidi_char(c))
}

pub fn val_has_bidi_or_nul(val: &JsonVal, skip_key: Option<&str>) -> bool {
    match val {
        JsonVal::Str(s) => has_bidi_or_nul(s),
        JsonVal::Arr(items) => items.iter().any(|v| val_has_bidi_or_nul(v, skip_key)),
        JsonVal::Obj(map) => map.iter().any(|(k, v)| {
            has_bidi_or_nul(k)
                || (skip_key != Some(k.as_str()) && val_has_bidi_or_nul(v, skip_key))
        }),
        _ => false,
    }
}

pub fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        escape_char(ch, &mut out);
    }
    out.push('"');
    out
}

fn escape_char(ch: char, out: &mut String) {
    let code = ch as u32;
    match ch {
        '"' => out.push_str("\\\""),
        '\\' => out.push_str("\\\\"),
        '\x08' => out.push_str("\\b"),
        '\x0c' => out.push_str("\\f"),
        '\n' => out.push_str("\\n"),
        '\r' => out.push_str("\\r"),
        '\t' => out.push_str("\\t"),
        _ if !(0x20..=0x7E).contains(&code) => {
            if code <= 0xFFFF {
                out.push_str(&format!("\\u{code:04x}"));
            } else {
                let adj = code - 0x10000;
                let hi = 0xD800 + ((adj >> 10) & 0x3FF);
                let lo = 0xDC00 + (adj & 0x3FF);
                out.push_str(&format!("\\u{hi:04x}\\u{lo:04x}"));
            }
        }
        _ => out.push(ch),
    }
}

pub fn to_canonical_json(val: &JsonVal) -> String {
    match val {
        JsonVal::Null => "null".to_string(),
        JsonVal::Bool(b) => if *b { "true" } else { "false" }.to_string(),
        JsonVal::Int(n) => n.to_string(),
        JsonVal::Str(s) => json_escape(s),
        JsonVal::Arr(items) => {
            let parts: Vec<String> = items.iter().map(to_canonical_json).collect();
            format!("[{}]", parts.join(","))
        }
        JsonVal::Obj(map) => {
            let parts: Vec<String> = map
                .iter()
                .map(|(k, v)| format!("{}:{}", json_escape(k), to_canonical_json(v)))
                .collect();
            format!("{{{}}}", parts.join(","))
        }
    }
}

pub fn as_str<'a>(obj: &'a BTreeMap<String, JsonVal>, key: &str) -> &'a str {
    match obj.get(key) {
        Some(JsonVal::Str(s)) => s.as_str(),
        _ => "",
    }
}

pub fn as_int(obj: &BTreeMap<String, JsonVal>, key: &str, default: i64) -> i64 {
    match obj.get(key) {
        Some(JsonVal::Int(n)) => *n,
        _ => default,
    }
}

pub fn as_bool(obj: &BTreeMap<String, JsonVal>, key: &str, default: bool) -> bool {
    match obj.get(key) {
        Some(JsonVal::Bool(b)) => *b,
        _ => default,
    }
}

pub fn as_arr<'a>(obj: &'a BTreeMap<String, JsonVal>, key: &str) -> &'a [JsonVal] {
    match obj.get(key) {
        Some(JsonVal::Arr(a)) => a.as_slice(),
        _ => &[],
    }
}

pub fn as_str_vec(obj: &BTreeMap<String, JsonVal>, key: &str) -> Vec<String> {
    as_arr(obj, key)
        .iter()
        .filter_map(|v| match v {
            JsonVal::Str(s) => Some(s.clone()),
            _ => None,
        })
        .collect()
}

pub struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
    depth: usize,
}

impl<'a> JsonParser<'a> {
    pub fn new(input: &'a str) -> Self {
        Self {
            bytes: input.as_bytes(),
            pos: 0,
            depth: 0,
        }
    }

    pub fn parse_root(&mut self) -> Result<JsonVal, String> {
        let v = self.parse_val()?;
        self.skip_ws();
        if self.pos != self.bytes.len() {
            return Err("trailing characters after JSON root".to_string());
        }
        Ok(v)
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len()
            && matches!(self.bytes[self.pos], b' ' | b'\t' | b'\n' | b'\r')
        {
            self.pos += 1;
        }
    }

    fn parse_val(&mut self) -> Result<JsonVal, String> {
        if self.depth > 64 {
            return Err("JSON nesting depth exceeded".to_string());
        }
        self.skip_ws();
        let b = *self.bytes.get(self.pos).ok_or_else(|| "unexpected EOF".to_string())?;
        if b == b'-' || b.is_ascii_digit() {
            return self.parse_int();
        }
        match b {
            0x7B => self.parse_obj(),
            b'[' => self.parse_arr(),
            b'"' => self.parse_str().map(JsonVal::Str),
            b't' | b'f' => self.parse_bool(),
            b'n' => self.parse_null(),
            _ => Err(format!("unexpected byte 0x{b:02x}")),
        }
    }

    fn parse_null(&mut self) -> Result<JsonVal, String> {
        if self.bytes.get(self.pos..self.pos + 4) == Some(b"null") {
            self.pos += 4;
            Ok(JsonVal::Null)
        } else {
            Err("invalid null literal".to_string())
        }
    }

    fn parse_bool(&mut self) -> Result<JsonVal, String> {
        if self.bytes.get(self.pos..self.pos + 4) == Some(b"true") {
            self.pos += 4;
            Ok(JsonVal::Bool(true))
        } else if self.bytes.get(self.pos..self.pos + 5) == Some(b"false") {
            self.pos += 5;
            Ok(JsonVal::Bool(false))
        } else {
            Err("invalid boolean literal".to_string())
        }
    }

    fn parse_int(&mut self) -> Result<JsonVal, String> {
        let start = self.pos;
        if self.bytes.get(self.pos) == Some(&b'-') {
            self.pos += 1;
        }
        while let Some(&b) = self.bytes.get(self.pos) {
            if b.is_ascii_digit() {
                self.pos += 1;
            } else {
                break;
            }
        }
        let s = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| "invalid utf-8 in integer".to_string())?;
        let val = s.parse::<i64>().map_err(|_| "invalid integer".to_string())?;
        Ok(JsonVal::Int(val))
    }

    fn scan_ascii_run(&mut self, out: &mut String) -> Result<(), String> {
        let run_start = self.pos;
        while let Some(&b) = self.bytes.get(self.pos) {
            if b == b'"' || b == b'\\' || b >= 0x80 {
                break;
            }
            self.pos += 1;
        }
        if self.pos > run_start {
            let ascii = std::str::from_utf8(&self.bytes[run_start..self.pos])
                .map_err(|_| "invalid ascii slice".to_string())?;
            out.push_str(ascii);
        }
        Ok(())
    }

    fn parse_str(&mut self) -> Result<String, String> {
        self.pos += 1;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            self.scan_ascii_run(&mut out)?;
            let Some(&b) = self.bytes.get(self.pos) else {
                break;
            };
            if b == b'"' {
                self.pos += 1;
                return Ok(out);
            }
            let ch = if b == b'\\' {
                self.pos += 1;
                self.parse_escape()?
            } else {
                self.next_utf8_char()?
            };
            out.push(ch);
        }
        Err("unterminated JSON string".to_string())
    }

    fn next_utf8_char(&mut self) -> Result<char, String> {
        let b = *self.bytes.get(self.pos).ok_or_else(|| "eof".to_string())?;
        let width = match b {
            0x00..=0x7F => 1,
            0xC0..=0xDF => 2,
            0xE0..=0xEF => 3,
            0xF0..=0xF7 => 4,
            _ => return Err("invalid utf-8 lead byte".to_string()),
        };
        let slice = self
            .bytes
            .get(self.pos..self.pos + width)
            .ok_or_else(|| "truncated utf-8 sequence".to_string())?;
        let s = std::str::from_utf8(slice).map_err(|_| "invalid utf-8".to_string())?;
        let ch = s.chars().next().ok_or_else(|| "eof".to_string())?;
        self.pos += width;
        Ok(ch)
    }

    fn parse_escape(&mut self) -> Result<char, String> {
        let esc = *self.bytes.get(self.pos).ok_or_else(|| "eof in escape".to_string())?;
        self.pos += 1;
        match esc {
            b'"' => Ok('"'),
            b'\\' => Ok('\\'),
            b'/' => Ok('/'),
            b'b' => Ok('\x08'),
            b'f' => Ok('\x0c'),
            b'n' => Ok('\n'),
            b'r' => Ok('\r'),
            b't' => Ok('\t'),
            b'u' => self.parse_unicode_escape(),
            _ => Err("invalid string escape".to_string()),
        }
    }

    fn parse_unicode_escape(&mut self) -> Result<char, String> {
        let code = self.read_hex4()?;
        if (0xD800..=0xDBFF).contains(&code) {
            if self.bytes.get(self.pos..self.pos + 2) != Some(b"\\u") {
                return Err("unpaired high surrogate".to_string());
            }
            self.pos += 2;
            let lo = self.read_hex4()?;
            if !(0xDC00..=0xDFFF).contains(&lo) {
                return Err("invalid low surrogate".to_string());
            }
            let full = 0x10000 + (((code - 0xD800) << 10) | (lo - 0xDC00));
            return char::from_u32(full).ok_or_else(|| "invalid codepoint".to_string());
        }
        char::from_u32(code).ok_or_else(|| "invalid unicode scalar".to_string())
    }

    fn read_hex4(&mut self) -> Result<u32, String> {
        let slice = self
            .bytes
            .get(self.pos..self.pos + 4)
            .ok_or_else(|| "truncated \\u escape".to_string())?;
        let s = std::str::from_utf8(slice).map_err(|_| "invalid hex".to_string())?;
        self.pos += 4;
        u32::from_str_radix(s, 16).map_err(|_| "invalid hex4".to_string())
    }

    fn parse_arr(&mut self) -> Result<JsonVal, String> {
        self.depth += 1;
        self.pos += 1;
        let mut items = Vec::new();
        self.skip_ws();
        if self.bytes.get(self.pos) == Some(&b']') {
            self.pos += 1;
            self.depth -= 1;
            return Ok(JsonVal::Arr(items));
        }
        loop {
            items.push(self.parse_val()?);
            self.skip_ws();
            match self.bytes.get(self.pos) {
                Some(&b',') => self.pos += 1,
                Some(&b']') => {
                    self.pos += 1;
                    self.depth -= 1;
                    return Ok(JsonVal::Arr(items));
                }
                _ => return Err("expected ',' or ']' in array".to_string()),
            }
        }
    }

    fn parse_obj(&mut self) -> Result<JsonVal, String> {
        self.depth += 1;
        self.pos += 1;
        let mut map = BTreeMap::new();
        self.skip_ws();
        if self.bytes.get(self.pos) == Some(&0x7D) {
            self.pos += 1;
            self.depth -= 1;
            return Ok(JsonVal::Obj(map));
        }
        loop {
            self.skip_ws();
            if self.bytes.get(self.pos) != Some(&b'"') {
                return Err("expected string key in object".to_string());
            }
            let key = self.parse_str()?;
            self.skip_ws();
            if self.bytes.get(self.pos) != Some(&b':') {
                return Err("expected ':' after key".to_string());
            }
            self.pos += 1;
            let val = self.parse_val()?;
            map.insert(key, val);
            self.skip_ws();
            match self.bytes.get(self.pos) {
                Some(&b',') => self.pos += 1,
                Some(&0x7D) => {
                    self.pos += 1;
                    self.depth -= 1;
                    return Ok(JsonVal::Obj(map));
                }
                _ => return Err("expected ',' or '}' in object".to_string()),
            }
        }
    }
}
