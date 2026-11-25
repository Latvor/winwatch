//! Pure-Rust process-start receiving check, GitHub event range selection, and background-start audit.
//!
//! Replaces `tools/process_start_check.py`, `tools/process_start_event.py`, and
//! `tools/audit_background_starts.py` with zero external crate dependencies.

use crate::source_lexer::{tokenize, Unit};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs;
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

#[cfg(windows)]
use std::os::windows::process::CommandExt;

pub const NO_WINDOW: u32 = 0x0800_0000;
pub const FORBIDDEN: u32 = 0x18; // DETACHED_PROCESS (8) | CREATE_NEW_CONSOLE (16)
pub const GIT_TIMEOUT: Duration = Duration::from_secs(60);

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Site {
    pub line: usize,
    pub kind: String,
    pub problem: Option<String>,
    pub interpreter: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EvidenceItem {
    pub path: String,
    pub sha256: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReviewRecord {
    pub path: String,
    pub line: usize,
    pub kind: String,
    pub sha256: String,
    pub reason: String,
    pub evidence: Vec<EvidenceItem>,
}

// ---------------- Minimal SHA-256 (FIPS 180-4) ----------------

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

pub fn sha256_hex(data: &[u8]) -> String {
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let bit_len = (data.len() as u64) * 8;
    let mut padded = data.to_vec();
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in padded.as_chunks::<64>().0 {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA256_K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        for (slot, delta) in h.iter_mut().zip([a, b, c, d, e, f, g, hh]) {
            *slot = slot.wrapping_add(delta);
        }
    }
    let mut out = String::with_capacity(64);
    for word in h {
        out.push_str(&format!("{word:08x}"));
    }
    out
}

pub fn digest(text: &str) -> String {
    let normalized = text.replace("\r\n", "\n");
    sha256_hex(normalized.as_bytes())
}

// ---------------- Minimal JSON parser ----------------

#[derive(Clone, Debug, PartialEq)]
pub enum Json {
    Null,
    Bool(bool),
    Number(f64, String),
    String(String),
    Array(Vec<Json>),
    Object(BTreeMap<String, Json>),
}

impl Json {
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(s) => Some(s),
            _ => None,
        }
    }
    pub fn as_u64(&self) -> Option<u64> {
        match self {
            Self::Number(_, raw) => raw.parse::<u64>().ok(),
            _ => None,
        }
    }
    pub fn as_array(&self) -> Option<&[Json]> {
        match self {
            Self::Array(a) => Some(a),
            _ => None,
        }
    }
    pub fn as_object(&self) -> Option<&BTreeMap<String, Json>> {
        match self {
            Self::Object(o) => Some(o),
            _ => None,
        }
    }
    pub fn get(&self, key: &str) -> Option<&Json> {
        self.as_object()?.get(key)
    }
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonParser<'a> {
    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len()
            && matches!(self.bytes[self.pos], b' ' | b'\t' | b'\r' | b'\n')
        {
            self.pos += 1;
        }
    }

    fn parse_value(&mut self) -> Result<Json, String> {
        self.skip_ws();
        let &b = self.bytes.get(self.pos).ok_or("unexpected end of JSON")?;
        match b {
            b'"' => self.parse_string().map(Json::String),
            b'[' => self.parse_array(),
            b'{' => self.parse_object(),
            b't' => self.expect(b"true").map(|_| Json::Bool(true)),
            b'f' => self.expect(b"false").map(|_| Json::Bool(false)),
            b'n' => self.expect(b"null").map(|_| Json::Null),
            b'-' | b'0'..=b'9' => self.parse_number(),
            _ => Err(format!("unexpected JSON byte at {}", self.pos)),
        }
    }

    fn expect(&mut self, lit: &[u8]) -> Result<(), String> {
        if self.bytes.get(self.pos..self.pos + lit.len()) == Some(lit) {
            self.pos += lit.len();
            Ok(())
        } else {
            Err("invalid JSON literal".into())
        }
    }

    fn parse_string(&mut self) -> Result<String, String> {
        self.pos += 1; // '"'
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b == b'"' {
                self.pos += 1;
                return Ok(out);
            }
            if b == b'\\' {
                self.pos += 1;
                let &esc = self.bytes.get(self.pos).ok_or("unterminated JSON escape")?;
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\u{0008}'),
                    b'f' => out.push('\u{000c}'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        let hex = std::str::from_utf8(
                            self.bytes
                                .get(self.pos..self.pos + 4)
                                .ok_or("short JSON unicode escape")?,
                        )
                        .map_err(|_| "invalid unicode escape")?;
                        self.pos += 4;
                        let code = u16::from_str_radix(hex, 16).map_err(|_| "bad hex")?;
                        let ch = if (0xd800..=0xdbff).contains(&code) {
                            if self.bytes.get(self.pos..self.pos + 2) != Some(b"\\u") {
                                return Err("unpaired high surrogate".into());
                            }
                            self.pos += 2;
                            let low_hex = std::str::from_utf8(
                                self.bytes
                                    .get(self.pos..self.pos + 4)
                                    .ok_or("short low surrogate")?,
                            )
                            .map_err(|_| "invalid low surrogate")?;
                            self.pos += 4;
                            let low = u16::from_str_radix(low_hex, 16).map_err(|_| "bad hex")?;
                            if !(0xdc00..=0xdfff).contains(&low) {
                                return Err("invalid low surrogate".into());
                            }
                            let cp = 0x10000
                                + (((u32::from(code) - 0xd800) << 10) | (u32::from(low) - 0xdc00));
                            char::from_u32(cp).ok_or("invalid surrogate scalar")?
                        } else {
                            char::from_u32(u32::from(code)).ok_or("invalid unicode scalar")?
                        };
                        out.push(ch);
                    }
                    _ => return Err("invalid JSON escape".into()),
                }
            } else if b < 0x20 {
                return Err("unescaped control character in JSON string".into());
            } else {
                let s = std::str::from_utf8(&self.bytes[self.pos..]).map_err(|_| "invalid UTF-8")?;
                let ch = s.chars().next().unwrap();
                out.push(ch);
                self.pos += ch.len_utf8();
            }
        }
        Err("unterminated JSON string".into())
    }

    fn parse_number(&mut self) -> Result<Json, String> {
        let start = self.pos;
        if self.bytes.get(self.pos) == Some(&b'-') {
            self.pos += 1;
        }
        while self.pos < self.bytes.len()
            && matches!(
                self.bytes[self.pos],
                b'0'..=b'9' | b'.' | b'e' | b'E' | b'+' | b'-'
            )
        {
            self.pos += 1;
        }
        let raw = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| "bad number")?
            .to_string();
        let val = raw.parse::<f64>().map_err(|_| "invalid JSON number")?;
        Ok(Json::Number(val, raw))
    }

    fn parse_array(&mut self) -> Result<Json, String> {
        self.pos += 1; // '['
        let mut items = Vec::new();
        self.skip_ws();
        if self.bytes.get(self.pos) == Some(&b']') {
            self.pos += 1;
            return Ok(Json::Array(items));
        }
        loop {
            items.push(self.parse_value()?);
            self.skip_ws();
            match self.bytes.get(self.pos) {
                Some(&b',') => self.pos += 1,
                Some(&b']') => {
                    self.pos += 1;
                    return Ok(Json::Array(items));
                }
                _ => return Err("expected ',' or ']' in JSON array".into()),
            }
        }
    }

    fn parse_object(&mut self) -> Result<Json, String> {
        self.pos += 1; // '{'
        let mut map = BTreeMap::new();
        self.skip_ws();
        if self.bytes.get(self.pos) == Some(&b'}') {
            self.pos += 1;
            return Ok(Json::Object(map));
        }
        loop {
            self.skip_ws();
            if self.bytes.get(self.pos) != Some(&b'"') {
                return Err("expected string key in JSON object".into());
            }
            let key = self.parse_string()?;
            self.skip_ws();
            if self.bytes.get(self.pos) != Some(&b':') {
                return Err("expected ':' in JSON object".into());
            }
            self.pos += 1;
            let val = self.parse_value()?;
            if map.contains_key(&key) {
                return Err(format!("duplicate JSON key: {key:?}"));
            }
            map.insert(key, val);
            self.skip_ws();
            match self.bytes.get(self.pos) {
                Some(&b',') => self.pos += 1,
                Some(&b'}') => {
                    self.pos += 1;
                    return Ok(Json::Object(map));
                }
                _ => return Err("expected ',' or '}' in JSON object".into()),
            }
        }
    }
}

pub fn parse_json(text: &str) -> Result<Json, String> {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut parser = JsonParser {
        bytes: text.as_bytes(),
        pos: 0,
    };
    let val = parser.parse_value()?;
    parser.skip_ws();
    if parser.pos != parser.bytes.len() {
        return Err("trailing characters in JSON".into());
    }
    Ok(val)
}

// ---------------- Interpreter & Win32 layout detection ----------------

pub fn native_layout(name: &str) -> Option<(usize, usize, usize)> {
    let base = name
        .strip_suffix('A')
        .or_else(|| name.strip_suffix('W'))
        .unwrap_or(name);
    match base {
        "CreateProcess" => Some((0, 1, 5)),
        "CreateProcessAsUser" => Some((1, 2, 6)),
        "CreateProcessWithLogon" => Some((4, 5, 6)),
        "CreateProcessWithToken" => Some((2, 3, 4)),
        _ => None,
    }
}

pub fn is_bare_interpreter_token(token: &str) -> bool {
    let lower = token.to_ascii_lowercase();
    let base = lower.strip_suffix(".exe").unwrap_or(&lower);
    if base == "py" || base == "pyw" || base == "python" || base == "pythonw" {
        return true;
    }
    let rest = base
        .strip_prefix("pythonw")
        .or_else(|| base.strip_prefix("python"));
    let Some(rest) = rest else {
        return false;
    };
    if rest.is_empty() {
        return false;
    }
    // digits with optional .digits segments
    rest.split('.')
        .all(|seg| !seg.is_empty() && seg.bytes().all(|b| b.is_ascii_digit()))
}

pub fn interpreter_matches_prefix(value: &str) -> bool {
    let first = value.split(|c: char| c.is_whitespace()).next().unwrap_or("");
    !first.is_empty() && is_bare_interpreter_token(first)
}

pub fn native_interpreter(value: &str) -> bool {
    let before_nul = value.split('\0').next().unwrap_or("");
    let trimmed = before_nul.trim_start();
    let token = if let Some(rest) = trimmed.strip_prefix('"') {
        match rest.find('"') {
            Some(end) => &rest[..end],
            None => trimmed,
        }
    } else {
        trimmed.split_whitespace().next().unwrap_or("")
    };
    is_bare_interpreter_token(token)
}

// ---------------- Rust site scanner (direct in-process source_lexer) ----------------

fn classify_rust_units(text: &str) -> (Vec<Unit>, Vec<usize>) {
    let mut units = Vec::with_capacity(text.len());
    let mut byte_offsets = Vec::with_capacity(text.len() + 1);
    for (byte_idx, ch) in text.char_indices() {
        let mut classes = 0u8;
        if ch.is_whitespace() {
            classes |= 1;
        }
        if ch.is_alphanumeric() || ch == '_' {
            classes |= 2;
        }
        if ch.is_ascii_digit() {
            classes |= 4;
        }
        units.push(Unit {
            code: ch as u32,
            classes,
        });
        byte_offsets.push(byte_idx);
    }
    byte_offsets.push(text.len());
    (units, byte_offsets)
}

fn decode_rust_string_literal(literal: &str) -> String {
    let norm = literal.replace("\r\n", "\n");
    if (norm.starts_with("r") || norm.starts_with("br") || norm.starts_with("cr"))
        && let Some(q) = norm.find('"')
    {
        let hashes = norm[..q].bytes().filter(|&b| b == b'#').count();
        if norm.len() > q + 1 + hashes {
            return norm[q + 1..norm.len() - 1 - hashes].to_string();
        }
    }
    let byte_lit = norm.starts_with("b\"");
    let body = if byte_lit && norm.len() >= 3 {
        &norm[2..norm.len() - 1]
    } else if norm.len() >= 2 && norm.starts_with('"') {
        &norm[1..norm.len() - 1]
    } else {
        return norm.trim_matches('"').to_string();
    };

    let mut out = String::new();
    let mut bytes_out: Vec<u8> = Vec::new();
    let chars: Vec<char> = body.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        if chars[i] == '\\' && i + 1 < chars.len() {
            i += 1;
            match chars[i] {
                'n' => {
                    if byte_lit { bytes_out.push(b'\n'); } else { out.push('\n'); }
                    i += 1;
                }
                'r' => {
                    if byte_lit { bytes_out.push(b'\r'); } else { out.push('\r'); }
                    i += 1;
                }
                't' => {
                    if byte_lit { bytes_out.push(b'\t'); } else { out.push('\t'); }
                    i += 1;
                }
                '0' => {
                    if byte_lit { bytes_out.push(0); } else { out.push('\0'); }
                    i += 1;
                }
                '\\' => {
                    if byte_lit { bytes_out.push(b'\\'); } else { out.push('\\'); }
                    i += 1;
                }
                '\'' => {
                    if byte_lit { bytes_out.push(b'\''); } else { out.push('\''); }
                    i += 1;
                }
                '"' => {
                    if byte_lit { bytes_out.push(b'"'); } else { out.push('"'); }
                    i += 1;
                }
                '\n' => {
                    i += 1;
                    while i < chars.len() && matches!(chars[i], ' ' | '\t' | '\r' | '\n') {
                        i += 1;
                    }
                }
                'x' if i + 2 < chars.len() => {
                    let hex: String = chars[i + 1..i + 3].iter().collect();
                    if let Ok(v) = u8::from_str_radix(&hex, 16) {
                        if byte_lit {
                            bytes_out.push(v);
                        } else {
                            out.push(v as char);
                        }
                        i += 3;
                    } else {
                        return norm.trim_matches('"').to_string();
                    }
                }
                'u' if i + 1 < chars.len() && chars[i + 1] == '{' => {
                    let start = i + 2;
                    let mut end = start;
                    while end < chars.len() && chars[end] != '}' {
                        end += 1;
                    }
                    if end >= chars.len() {
                        return norm.trim_matches('"').to_string();
                    }
                    let digits: String = chars[start..end].iter().filter(|&&c| c != '_').collect();
                    if digits.is_empty() || digits.len() > 6 {
                        return norm.trim_matches('"').to_string();
                    }
                    let Ok(scalar) = u32::from_str_radix(&digits, 16) else {
                        return norm.trim_matches('"').to_string();
                    };
                    let Some(ch) = char::from_u32(scalar) else {
                        return norm.trim_matches('"').to_string();
                    };
                    if byte_lit {
                        let mut buf = [0u8; 4];
                        bytes_out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
                    } else {
                        out.push(ch);
                    }
                    i = end + 1;
                }
                other => {
                    if byte_lit {
                        bytes_out.push(b'\\');
                        let mut buf = [0u8; 4];
                        bytes_out.extend_from_slice(other.encode_utf8(&mut buf).as_bytes());
                    } else {
                        out.push('\\');
                        out.push(other);
                    }
                    i += 1;
                }
            }
        } else {
            if byte_lit {
                let mut buf = [0u8; 4];
                bytes_out.extend_from_slice(chars[i].encode_utf8(&mut buf).as_bytes());
            } else {
                out.push(chars[i]);
            }
            i += 1;
        }
    }
    if byte_lit {
        String::from_utf8_lossy(&bytes_out).into_owned()
    } else {
        out
    }
}

fn is_ident(s: &str) -> bool {
    let mut cs = s.chars();
    match cs.next() {
        Some(c) if c.is_alphabetic() || c == '_' => cs.all(|c| c.is_alphanumeric() || c == '_'),
        _ => false,
    }
}

fn explicit_application(expr: &[(&str, usize, &str)]) -> bool {
    let words: Vec<&str> = expr.iter().map(|t| t.0).collect();
    if words == ["<string>"] {
        return true;
    }
    if words.len() >= 5
        && (words[words.len() - 5..] == ["w", "!", "(", "<string>", ")"]
            || words[words.len() - 5..] == ["s", "!", "(", "<string>", ")"])
    {
        let prefix = &words[..words.len() - 5];
        return prefix.len().is_multiple_of(2)
            && prefix.iter().enumerate().all(|(i, &tok)| {
                if i % 2 == 1 {
                    tok == "::"
                } else {
                    is_ident(tok)
                }
            });
    }
    false
}

pub fn rust_sites(text: &str) -> Result<Vec<Site>, String> {
    let (units, byte_offsets) = classify_rust_units(text);
    let raw_tokens = tokenize(&units).map_err(|e| e.to_string())?;
    let tokens: Vec<(&str, usize, &str)> = raw_tokens
        .iter()
        .map(|tok| {
            let b_start = byte_offsets[tok.start];
            let b_end = byte_offsets[tok.end];
            let lit = &text[b_start..b_end];
            let word = if tok.string { "<string>" } else { lit };
            (word, b_start, lit)
        })
        .collect();
    let words: Vec<&str> = tokens.iter().map(|t| t.0).collect();

    let mut aliases: HashSet<&str> = HashSet::from(["Command"]);
    let mut ffi_aliases: HashMap<&str, &str> = HashMap::new();
    for i in 0..words.len().saturating_sub(2) {
        if words[i] == "Command" && words[i + 1] == "as" {
            aliases.insert(words[i + 2]);
        }
        if (words[i].starts_with("CreateProcess")
            || words[i].starts_with("ShellExecute")
            || words[i].starts_with("WinExec")
            || words[i].starts_with("posix_spawn"))
            && words[i + 1] == "as"
        {
            ffi_aliases.insert(words[i + 2], words[i]);
        }
    }

    let arguments = |opening: usize| -> Vec<Vec<(&str, usize, &str)>> {
        if words.get(opening).copied() != Some("(") {
            return Vec::new();
        }
        let mut parts = Vec::new();
        let mut current = Vec::new();
        let mut depth = 0i32;
        for &tok in &tokens[opening + 1..] {
            let w = tok.0;
            if depth == 0 && (w == "," || w == ")") {
                parts.push(current);
                if w == ")" {
                    return parts;
                }
                current = Vec::new();
                continue;
            }
            if matches!(w, "(" | "[" | "{") {
                depth += 1;
            } else if matches!(w, ")" | "]" | "}") {
                depth -= 1;
            }
            current.push(tok);
        }
        Vec::new()
    };

    let skip_turbofish = |pos: usize| -> usize {
        if words.get(pos).copied() != Some("::") || words.get(pos + 1).copied() != Some("<") {
            return pos;
        }
        let mut depth = 0i32;
        let mut j = pos + 1;
        while j < words.len() {
            match words[j] {
                "<" => depth += 1,
                ">" => {
                    depth -= 1;
                    if depth == 0 {
                        return j + 1;
                    }
                }
                ">>" => {
                    depth -= 2;
                    if depth <= 0 {
                        return j + 1;
                    }
                }
                _ => {}
            }
            j += 1;
        }
        pos
    };

    let mut out = Vec::new();
    for (i, &(word, byte_off, _)) in tokens.iter().enumerate() {
        let constructor = aliases.contains(word)
            && words.get(i + 1).copied() == Some("::")
            && words.get(i + 2).copied() == Some("new");
        let after_single = skip_turbofish(i + 1);
        let launch = matches!(word, "spawn" | "spawn_with" | "status" | "output" | "exec")
            && i > 0
            && words[i - 1] == "."
            && words.get(after_single).copied() == Some("(");
        let ffi = (ffi_aliases.contains_key(word)
            || word.starts_with("CreateProcess")
            || word.starts_with("ShellExecute")
            || word.starts_with("WinExec")
            || word.starts_with("posix_spawn"))
            && words.get(after_single).copied() == Some("(");
        if !(constructor || launch || ffi) {
            continue;
        }
        let mut bare = false;
        let open_idx = if constructor {
            skip_turbofish(i + 3)
        } else {
            after_single
        };
        let args = arguments(open_idx);
        let mut selected: Vec<&[(&str, usize, &str)]> = Vec::new();
        if constructor
            && let Some(first) = args.first()
        {
            selected.push(first);
        }
        let layout = if ffi {
            native_layout(ffi_aliases.get(word).copied().unwrap_or(word))
        } else {
            None
        };
        if let Some((app_idx, cmd_idx, _)) = layout
            && args.len() > app_idx
        {
            selected.clear();
            selected.push(&args[app_idx]);
            if !explicit_application(&args[app_idx]) && args.len() > cmd_idx {
                selected.push(&args[cmd_idx]);
            }
        }
        for expr in selected {
            for &(tok, _, lit) in expr {
                if tok == "<string>" {
                    let val = decode_rust_string_literal(lit);
                    let is_interp = if layout.is_some() {
                        native_interpreter(&val)
                    } else {
                        interpreter_matches_prefix(&val)
                    };
                    if is_interp {
                        bare = true;
                    }
                }
            }
        }
        let line = text[..byte_off].bytes().filter(|&b| b == b'\n').count() + 1;
        let problem = if bare {
            "bare Python selector: use an explicitly configured interpreter path"
        } else {
            "Rust process candidate: review creation flags at the constructor and actual executor"
        };
        out.push(Site {
            line,
            kind: format!("Rust {}", if constructor { "Command::new" } else { word }),
            problem: Some(problem.into()),
            interpreter: bare,
        });
    }
    Ok(out)
}

// ---------------- Python site scanner (strict static analyzer) ----------------

#[derive(Clone, Debug)]
struct PyTok {
    kind: &'static str, // "id", "str", "num", "op", "nl"
    text: String,
    line: usize,
}

fn tokenize_python(text: &str) -> Result<Vec<PyTok>, String> {
    let chars: Vec<char> = text.chars().collect();
    let mut out = Vec::new();
    let mut i = 0;
    let mut line = 1usize;
    let mut paren_depth = 0i32;
    while i < chars.len() {
        let c = chars[i];
        if c == '\\' {
            if i + 1 < chars.len() && chars[i + 1] == '\n' {
                line += 1;
                i += 2;
                continue;
            }
            if i + 2 < chars.len() && chars[i + 1] == '\r' && chars[i + 2] == '\n' {
                line += 1;
                i += 3;
                continue;
            }
        }
        if c == '\n' {
            if paren_depth == 0 {
                out.push(PyTok {
                    kind: "nl",
                    text: "\n".into(),
                    line,
                });
            }
            line += 1;
            i += 1;
            continue;
        }
        if c.is_whitespace() {
            i += 1;
            continue;
        }
        if c == '#' {
            while i < chars.len() && chars[i] != '\n' {
                i += 1;
            }
            continue;
        }
        // String literal (possibly prefixed with r/b/f/u)
        let prefix_len = if matches!(c, 'r' | 'R' | 'b' | 'B' | 'f' | 'F' | 'u' | 'U') {
            if i + 1 < chars.len() && matches!(chars[i + 1], '"' | '\'') {
                1
            } else if i + 2 < chars.len()
                && matches!(chars[i + 1], 'r' | 'R' | 'b' | 'B' | 'f' | 'F')
                && matches!(chars[i + 2], '"' | '\'')
            {
                2
            } else {
                0
            }
        } else {
            0
        };
        if c == '"' || c == '\'' || prefix_len > 0 {
            let start_line = line;
            let raw_str = chars[i..i + prefix_len]
                .iter()
                .any(|ch| matches!(ch, 'r' | 'R'));
            let q_idx = i + prefix_len;
            let q = chars[q_idx];
            let triple = q_idx + 2 < chars.len() && chars[q_idx + 1] == q && chars[q_idx + 2] == q;
            let mut j = q_idx + if triple { 3 } else { 1 };
            let mut body = String::new();
            let mut closed = false;
            while j < chars.len() {
                if triple {
                    if j + 2 < chars.len() && chars[j] == q && chars[j + 1] == q && chars[j + 2] == q
                    {
                        j += 3;
                        closed = true;
                        break;
                    }
                    if chars[j] == '\n' {
                        line += 1;
                    }
                    if !raw_str && chars[j] == '\\' && j + 1 < chars.len() {
                        match chars[j + 1] {
                            'n' => body.push('\n'),
                            'r' => body.push('\r'),
                            't' => body.push('\t'),
                            '0' => body.push('\0'),
                            '\\' => body.push('\\'),
                            '"' => body.push('"'),
                            '\'' => body.push('\''),
                            '\n' => line += 1,
                            other => {
                                body.push('\\');
                                body.push(other);
                            }
                        }
                        j += 2;
                        continue;
                    }
                    body.push(chars[j]);
                    j += 1;
                } else {
                    if chars[j] == '\\' && j + 1 < chars.len() {
                        if raw_str {
                            body.push(chars[j]);
                            body.push(chars[j + 1]);
                            if chars[j + 1] == '\n' {
                                line += 1;
                            }
                        } else {
                            match chars[j + 1] {
                                'n' => body.push('\n'),
                                'r' => body.push('\r'),
                                't' => body.push('\t'),
                                '0' => body.push('\0'),
                                '\\' => body.push('\\'),
                                '"' => body.push('"'),
                                '\'' => body.push('\''),
                                '\n' => line += 1,
                                other => {
                                    body.push('\\');
                                    body.push(other);
                                }
                            }
                        }
                        j += 2;
                        continue;
                    }
                    if chars[j] == q {
                        j += 1;
                        closed = true;
                        break;
                    }
                    if chars[j] == '\n' {
                        return Err("unterminated Python string".into());
                    }
                    body.push(chars[j]);
                    j += 1;
                }
            }
            if !closed {
                return Err("unterminated Python string".into());
            }
            out.push(PyTok {
                kind: "str",
                text: body,
                line: start_line,
            });
            i = j;
            continue;
        }
        if c.is_alphabetic() || c == '_' {
            let start = i;
            i += 1;
            while i < chars.len() && (chars[i].is_alphanumeric() || chars[i] == '_') {
                i += 1;
            }
            out.push(PyTok {
                kind: "id",
                text: chars[start..i].iter().collect(),
                line,
            });
            continue;
        }
        if c.is_ascii_digit() {
            let start = i;
            i += 1;
            while i < chars.len() && (chars[i].is_ascii_alphanumeric() || chars[i] == '_') {
                i += 1;
            }
            out.push(PyTok {
                kind: "num",
                text: chars[start..i].iter().collect(),
                line,
            });
            continue;
        }
        if matches!(c, '(' | '[' | '{') {
            paren_depth += 1;
        } else if matches!(c, ')' | ']' | '}') && paren_depth > 0 {
            paren_depth -= 1;
        }
        out.push(PyTok {
            kind: "op",
            text: c.to_string(),
            line,
        });
        i += 1;
    }
    Ok(out)
}

fn parse_py_int(s: &str) -> Option<u32> {
    let clean = s.replace('_', "");
    if let Some(hex) = clean.strip_prefix("0x").or_else(|| clean.strip_prefix("0X")) {
        u32::from_str_radix(hex, 16).ok()
    } else if let Some(oct) = clean.strip_prefix("0o").or_else(|| clean.strip_prefix("0O")) {
        u32::from_str_radix(oct, 8).ok()
    } else if let Some(bin) = clean.strip_prefix("0b").or_else(|| clean.strip_prefix("0B")) {
        u32::from_str_radix(bin, 2).ok()
    } else {
        clean.parse::<u32>().ok()
    }
}

fn py_flag_val(name: &str) -> Option<u32> {
    match name {
        "CREATE_NO_WINDOW" => Some(NO_WINDOW),
        "DETACHED_PROCESS" => Some(8),
        "CREATE_NEW_CONSOLE" => Some(16),
        "CREATE_NEW_PROCESS_GROUP" => Some(0x200),
        "BELOW_NORMAL_PRIORITY_CLASS" => Some(0x4000),
        "CREATE_BREAKAWAY_FROM_JOB" => Some(0x0100_0000),
        _ => None,
    }
}

#[derive(Clone, Debug)]
struct PyCallArgs {
    pos: Vec<Vec<PyTok>>,
    kw: BTreeMap<String, Vec<PyTok>>,
    has_kwargs_unpack: bool,
}

#[derive(Clone, Debug)]
struct PartialBinding {
    target_mod: String,
    target_leaf: String,
    bound: PyCallArgs,
    line: usize,
    called: bool,
}

#[derive(Default)]
struct PyBindings {
    mod_aliases: HashMap<String, String>,
    sym_aliases: HashMap<String, Vec<(String, String)>>,
    flag_bindings: HashMap<String, Option<u32>>,
    partials: HashMap<String, Vec<PartialBinding>>,
    wildcard_import: bool,
}

fn unwrap_py_parens(mut expr: &[PyTok]) -> &[PyTok] {
    while expr.len() >= 2 && expr.first().map(|t| t.text.as_str()) == Some("(") && expr.last().map(|t| t.text.as_str()) == Some(")") {
        let mut depth = 0i32;
        let mut wraps_all = true;
        for (idx, tok) in expr.iter().enumerate() {
            match tok.text.as_str() {
                "(" | "[" | "{" => depth += 1,
                ")" | "]" | "}" => {
                    depth -= 1;
                    if depth == 0 && idx + 1 < expr.len() {
                        wraps_all = false;
                        break;
                    }
                }
                _ => {}
            }
        }
        if wraps_all {
            expr = &expr[1..expr.len() - 1];
        } else {
            break;
        }
    }
    expr
}

fn split_top_level<'a>(toks: &'a [PyTok], sep: &str) -> Vec<&'a [PyTok]> {
    let mut parts = Vec::new();
    let mut start = 0usize;
    let mut depth = 0i32;
    for (idx, tok) in toks.iter().enumerate() {
        match tok.text.as_str() {
            "(" | "[" | "{" => depth += 1,
            ")" | "]" | "}" => depth -= 1,
            s if depth == 0 && s == sep => {
                parts.push(&toks[start..idx]);
                start = idx + 1;
            }
            _ => {}
        }
    }
    if start < toks.len() || !parts.is_empty() {
        parts.push(&toks[start..]);
    }
    parts
}

fn parse_py_call_args(call_toks: &[PyTok]) -> PyCallArgs {
    let mut pos = Vec::new();
    let mut kw = BTreeMap::new();
    let mut has_kwargs_unpack = false;
    for part in split_top_level(call_toks, ",") {
        if part.is_empty() {
            continue;
        }
        if part.len() >= 2 && part[0].text == "*" && part[1].text == "*" {
            has_kwargs_unpack = true;
            continue;
        }
        if part.len() >= 3
            && part[0].kind == "id"
            && part[1].text == "="
            && part.get(2).map(|t| t.text.as_str()) != Some("=")
        {
            kw.insert(part[0].text.clone(), part[2..].to_vec());
        } else {
            pos.push(part.to_vec());
        }
    }
    PyCallArgs {
        pos,
        kw,
        has_kwargs_unpack,
    }
}

fn merge_py_call_args(bound: &PyCallArgs, call: &PyCallArgs) -> PyCallArgs {
    let mut pos = bound.pos.clone();
    pos.extend(call.pos.iter().cloned());
    let mut kw = bound.kw.clone();
    for (k, v) in &call.kw {
        kw.insert(k.clone(), v.clone());
    }
    PyCallArgs {
        pos,
        kw,
        has_kwargs_unpack: bound.has_kwargs_unpack || call.has_kwargs_unpack,
    }
}

fn split_py_ternary(expr: &[PyTok]) -> Option<(&[PyTok], &[PyTok], &[PyTok])> {
    let mut depth = 0i32;
    let mut if_pos = None;
    let mut else_pos = None;
    for (idx, tok) in expr.iter().enumerate() {
        match tok.text.as_str() {
            "(" | "[" | "{" => depth += 1,
            ")" | "]" | "}" => depth -= 1,
            "if" if depth == 0 && tok.kind == "id" && if_pos.is_none() => {
                if_pos = Some(idx);
            }
            "else" if depth == 0 && tok.kind == "id" && if_pos.is_some() => {
                else_pos = Some(idx);
                break;
            }
            _ => {}
        }
    }
    let (if_i, else_i) = (if_pos?, else_pos?);
    if if_i == 0 || else_i <= if_i + 1 || else_i + 1 >= expr.len() {
        return None;
    }
    Some((&expr[..if_i], &expr[if_i + 1..else_i], &expr[else_i + 1..]))
}

fn is_module_attr(toks: &[PyTok], target_mod: &str, attr: &str, bindings: &PyBindings) -> bool {
    let toks = unwrap_py_parens(toks);
    if toks.len() == 3 && toks[0].kind == "id" && toks[1].text == "." && toks[2].kind == "id" && toks[2].text == attr {
        let resolved = bindings
            .mod_aliases
            .get(&toks[0].text)
            .map(String::as_str)
            .unwrap_or(toks[0].text.as_str());
        return resolved == target_mod;
    }
    false
}

/// Evaluates an exact Windows platform predicate (`os.name == "nt"`, `sys.platform == "win32"`,
/// `sys.platform.startswith("win")`, and their negations) on Windows. Returns `None` for any
/// arbitrary condition.
fn eval_windows_predicate(cond: &[PyTok], bindings: &PyBindings) -> Option<bool> {
    let cond = unwrap_py_parens(cond);
    if cond.is_empty() {
        return None;
    }
    if cond[0].kind == "id" && cond[0].text == "not" {
        return eval_windows_predicate(&cond[1..], bindings).map(|b| !b);
    }
    // sys.platform.startswith("win")
    if cond.len() == 8
        && cond[0].kind == "id"
        && cond[1].text == "."
        && cond[2].text == "platform"
        && cond[3].text == "."
        && cond[4].text == "startswith"
        && cond[5].text == "("
        && cond[6].kind == "str"
        && cond[6].text == "win"
        && cond[7].text == ")"
    {
        let resolved = bindings
            .mod_aliases
            .get(&cond[0].text)
            .map(String::as_str)
            .unwrap_or(cond[0].text.as_str());
        if resolved == "sys" {
            return Some(true);
        }
    }
    // Find top-level == or !=
    let mut depth = 0i32;
    let mut op_idx = None;
    let mut is_eq = true;
    for i in 0..cond.len().saturating_sub(1) {
        match cond[i].text.as_str() {
            "(" | "[" | "{" => depth += 1,
            ")" | "]" | "}" => depth -= 1,
            "=" if depth == 0 && cond[i + 1].text == "=" => {
                op_idx = Some(i);
                is_eq = true;
                break;
            }
            "!" if depth == 0 && cond[i + 1].text == "=" => {
                op_idx = Some(i);
                is_eq = false;
                break;
            }
            _ => {}
        }
    }
    let idx = op_idx?;
    let lhs = unwrap_py_parens(&cond[..idx]);
    let rhs = unwrap_py_parens(&cond[idx + 2..]);
    let matches_pair = |a: &[PyTok], b: &[PyTok]| -> bool {
        (is_module_attr(a, "os", "name", bindings) && b.len() == 1 && b[0].kind == "str" && b[0].text == "nt")
            || (is_module_attr(a, "sys", "platform", bindings)
                && b.len() == 1
                && b[0].kind == "str"
                && b[0].text == "win32")
    };
    if matches_pair(lhs, rhs) || matches_pair(rhs, lhs) {
        return Some(is_eq);
    }
    None
}

fn eval_creationflags(expr: &[PyTok], bindings: &PyBindings) -> Option<u32> {
    let expr = unwrap_py_parens(expr);
    if expr.is_empty() {
        return None;
    }
    // Top-level conditional: `<then> if <cond> else <else>`
    if let Some((then_e, cond_e, else_e)) = split_py_ternary(expr) {
        if let Some(is_win) = eval_windows_predicate(cond_e, bindings) {
            return if is_win {
                eval_creationflags(then_e, bindings)
            } else {
                eval_creationflags(else_e, bindings)
            };
        }
        // Unknown condition: both branches must evaluate; propagate any forbidden flag,
        // otherwise require both branches to guarantee CREATE_NO_WINDOW via intersection.
        let t_val = eval_creationflags(then_e, bindings)?;
        let e_val = eval_creationflags(else_e, bindings)?;
        if (t_val & FORBIDDEN) != 0 {
            return Some(t_val);
        }
        if (e_val & FORBIDDEN) != 0 {
            return Some(e_val);
        }
        return Some(t_val & e_val);
    }
    // Top-level bitwise OR (`|`): every operand must evaluate cleanly.
    let or_parts = split_top_level(expr, "|");
    if or_parts.len() > 1 {
        let mut acc = 0u32;
        for part in or_parts {
            acc |= eval_creationflags(part, bindings)?;
        }
        return Some(acc);
    }
    // Single integer literal
    if expr.len() == 1 {
        if expr[0].kind == "num" {
            return parse_py_int(&expr[0].text);
        }
        // Reject string literals (`"CREATE_NO_WINDOW"`) and unknown identifiers.
        if expr[0].kind == "id" {
            if let Some(&bound) = bindings.flag_bindings.get(&expr[0].text) {
                return bound;
            }
            return None;
        }
        return None;
    }
    // `<subprocess_mod>.<FLAG>`
    if expr.len() == 3 && expr[0].kind == "id" && expr[1].text == "." && expr[2].kind == "id" {
        let resolved = bindings
            .mod_aliases
            .get(&expr[0].text)
            .map(String::as_str)
            .unwrap_or(expr[0].text.as_str());
        if resolved == "subprocess" {
            return py_flag_val(&expr[2].text);
        }
        return None;
    }
    // `getattr(<subprocess_mod>, "<FLAG>", <valid_int_default>)`
    if expr.len() >= 4
        && expr[0].kind == "id"
        && expr[0].text == "getattr"
        && expr[1].text == "("
        && expr.last().map(|t| t.text.as_str()) == Some(")")
    {
        let inner = &expr[2..expr.len() - 1];
        let args = split_top_level(inner, ",");
        if (args.len() == 2 || args.len() == 3)
            && args[0].len() == 1
            && args[0][0].kind == "id"
            && args[1].len() == 1
            && args[1][0].kind == "str"
        {
            let resolved = bindings
                .mod_aliases
                .get(&args[0][0].text)
                .map(String::as_str)
                .unwrap_or(args[0][0].text.as_str());
            if resolved == "subprocess" {
                if args.len() == 3 {
                    // Validate default expression too (e.g. `0`) so forbidden flags aren't smuggled.
                    let _ = eval_creationflags(args[2], bindings)?;
                }
                return py_flag_val(&args[1][0].text);
            }
        }
    }
    // Any other operator (&, ^, +, -, unknown calls, string literals, etc.) is rejected.
    None
}

fn concat_py_strings(expr: &[PyTok]) -> Option<String> {
    let expr = unwrap_py_parens(expr);
    if expr.is_empty() {
        return None;
    }
    // Adjacent string literals (`"py" "thon"`) or `+`-concatenated literals (`"py" + "thon"`).
    let mut out = String::new();
    let mut expect_str = true;
    for tok in expr {
        if tok.kind == "str" {
            out.push_str(&tok.text);
            expect_str = false;
        } else if !expect_str && tok.kind == "op" && tok.text == "+" {
            expect_str = true;
        } else {
            return None;
        }
    }
    if expect_str {
        None
    } else {
        Some(out)
    }
}

fn expr_has_bare_interpreter(expr: &[PyTok]) -> bool {
    let expr = unwrap_py_parens(expr);
    if expr.is_empty() {
        return false;
    }
    if let Some((then_e, _, else_e)) = split_py_ternary(expr) {
        return expr_has_bare_interpreter(then_e) || expr_has_bare_interpreter(else_e);
    }
    // List or tuple literal: inspect only the first element (argv[0]).
    if expr.len() >= 2
        && ((expr[0].text == "[" && expr.last().map(|t| t.text.as_str()) == Some("]"))
            || (expr[0].text == "(" && expr.last().map(|t| t.text.as_str()) == Some(")")))
    {
        let items = split_top_level(&expr[1..expr.len() - 1], ",");
        if let Some(first) = items.first() {
            return expr_has_bare_interpreter(first);
        }
        return false;
    }
    if let Some(s) = concat_py_strings(expr) {
        return native_interpreter(&s);
    }
    false
}

fn classify_process_api(module: &str, leaf: &str) -> bool {
    let is_subproc = module == "subprocess"
        && matches!(
            leaf,
            "run" | "Popen" | "call" | "check_call" | "check_output" | "getoutput" | "getstatusoutput"
        );
    let is_os = module == "os"
        && (matches!(
            leaf,
            "system" | "popen" | "startfile" | "posix_spawn" | "posix_spawnp"
        ) || leaf.starts_with("spawn")
            || leaf.starts_with("exec"));
    let is_asyncio = matches!(module, "asyncio" | "asyncio.subprocess" | "")
        && leaf.starts_with("create_subprocess_");
    let is_mp = (module == "multiprocessing" && matches!(leaf, "Process" | "Pool" | "get_context"))
        || (matches!(module, "concurrent.futures" | "") && leaf == "ProcessPoolExecutor");
    let is_native = leaf.starts_with("CreateProcess")
        || leaf.starts_with("ShellExecute")
        || leaf.starts_with("WinExec");
    is_subproc || is_os || is_asyncio || is_mp || is_native
}

fn is_partial_callee(callee: &[PyTok], bindings: &PyBindings) -> bool {
    if callee.len() == 1 && callee[0].kind == "id" {
        if let Some(entries) = bindings.sym_aliases.get(&callee[0].text) {
            return entries.iter().any(|(m, n)| m == "functools" && n == "partial");
        }
        return false;
    }
    if callee.len() == 3 && callee[0].kind == "id" && callee[1].text == "." && callee[2].text == "partial" {
        let resolved = bindings
            .mod_aliases
            .get(&callee[0].text)
            .map(String::as_str)
            .unwrap_or(callee[0].text.as_str());
        return resolved == "functools";
    }
    false
}

fn resolve_direct_callable(callee: &[PyTok], bindings: &PyBindings) -> Vec<(String, String)> {
    let callee = unwrap_py_parens(callee);
    if callee.is_empty() {
        return Vec::new();
    }
    // Single identifier: check imported symbols or standalone known names
    if callee.len() == 1 && callee[0].kind == "id" {
        let name = callee[0].text.as_str();
        let mut results = Vec::new();
        if let Some(entries) = bindings.sym_aliases.get(name) {
            for (m, leaf) in entries {
                if classify_process_api(m, leaf) {
                    results.push((m.clone(), leaf.clone()));
                }
            }
        }
        if results.is_empty() && classify_process_api("", name) {
            results.push((String::new(), name.to_string()));
        }
        return results;
    }
    // Dotted chain: `a.b` or `a.b.c`
    if callee.len() >= 3
        && callee.len() % 2 == 1
        && callee.iter().enumerate().all(|(idx, t)| {
            if idx % 2 == 0 {
                t.kind == "id"
            } else {
                t.text == "."
            }
        })
    {
        let leaf = callee.last().unwrap().text.as_str();
        let head = callee[0].text.as_str();
        let resolved_head = bindings
            .mod_aliases
            .get(head)
            .map(String::as_str)
            .unwrap_or(head);
        let mut module = resolved_head.to_string();
        for seg in callee[2..callee.len() - 1].iter().step_by(2) {
            module.push('.');
            module.push_str(&seg.text);
        }
        if classify_process_api(&module, leaf) {
            return vec![(module, leaf.to_string())];
        }
        if let Some(entries) = bindings.sym_aliases.get(head) {
            let mut results = Vec::new();
            for (m, sym) in entries {
                let full_mod = if callee.len() == 3 {
                    format!("{m}.{sym}")
                } else {
                    let mut s = format!("{m}.{sym}");
                    for seg in callee[2..callee.len() - 1].iter().step_by(2) {
                        s.push('.');
                        s.push_str(&seg.text);
                    }
                    s
                };
                if classify_process_api(&full_mod, leaf) {
                    results.push((full_mod, leaf.to_string()));
                }
            }
            return results;
        }
    }
    Vec::new()
}

fn evaluate_python_site(
    line: usize,
    module: &str,
    leaf: &str,
    args: &PyCallArgs,
    bindings: &PyBindings,
) -> Site {
    let target = if module.is_empty() {
        leaf.to_string()
    } else {
        format!("{module}.{leaf}")
    };
    let flag_val = if let Some(expr) = args.kw.get("creationflags") {
        eval_creationflags(expr, bindings)
    } else {
        None
    };
    let mut bare = false;
    if let Some(first) = args.pos.first()
        && expr_has_bare_interpreter(first)
    {
        bare = true;
    }
    if module == "os"
        && leaf.starts_with("spawn")
        && let Some(second) = args.pos.get(1)
        && expr_has_bare_interpreter(second)
    {
        bare = true;
    }
    for kw_name in ["args", "executable", "file", "path", "cmd", "program"] {
        if let Some(val) = args.kw.get(kw_name)
            && expr_has_bare_interpreter(val)
        {
            bare = true;
        }
    }
    let is_os = module == "os";
    let is_subproc = module == "subprocess";
    let mut why = match flag_val {
        Some(v) if (v & FORBIDDEN) != 0 => {
            Some("DETACHED_PROCESS/CREATE_NEW_CONSOLE defeats windowless launch".to_string())
        }
        Some(v) if (v & NO_WINDOW) != 0 => None,
        _ => Some(
            "CREATE_NO_WINDOW is missing or delegated; supply exact review evidence".to_string(),
        ),
    };
    if is_os || (is_subproc && matches!(leaf, "getoutput" | "getstatusoutput")) {
        why = Some(
            "process API has no creationflags parameter; use subprocess with explicit flags"
                .to_string(),
        );
    }
    if bindings.wildcard_import && why.is_none() {
        why = Some(
            "wildcard imports can replace process bindings; supply exact review evidence"
                .to_string(),
        );
    }
    if bare {
        why = Some(
            "bare Python selector: use sys.executable or an explicitly configured interpreter path"
                .to_string(),
        );
    }
    Site {
        line,
        kind: target,
        problem: why,
        interpreter: bare,
    }
}

fn find_matching_paren(toks: &[PyTok], open_idx: usize) -> Option<usize> {
    if toks.get(open_idx).map(|t| t.text.as_str()) != Some("(") {
        return None;
    }
    let mut depth = 0i32;
    for (idx, tok) in toks.iter().enumerate().skip(open_idx) {
        match tok.text.as_str() {
            "(" | "[" | "{" => depth += 1,
            ")" | "]" | "}" => {
                depth -= 1;
                if depth == 0 && tok.text == ")" {
                    return Some(idx);
                }
            }
            _ => {}
        }
    }
    None
}

fn process_py_statement(stmt: &[PyTok], bindings: &mut PyBindings, out: &mut BTreeSet<Site>) {
    if stmt.is_empty() {
        return;
    }
    // Strip single-line compound prefix like `if cond:` so `if cond: import subprocess as sp` is parsed.
    let mut depth = 0i32;
    for (idx, tok) in stmt.iter().enumerate() {
        match tok.text.as_str() {
            "(" | "[" | "{" => depth += 1,
            ")" | "]" | "}" => depth -= 1,
            ":" if depth == 0 && idx + 1 < stmt.len() => {
                if matches!(
                    stmt[0].text.as_str(),
                    "if" | "elif" | "else" | "try" | "except" | "finally" | "with" | "for" | "while" | "def" | "class"
                ) {
                    process_py_statement(&stmt[idx + 1..], bindings, out);
                    return;
                }
            }
            _ => {}
        }
    }
    // `import mod [as alias], ...`
    if stmt[0].kind == "id" && stmt[0].text == "import" {
        for part in split_top_level(&stmt[1..], ",") {
            if part.is_empty() {
                continue;
            }
            let as_pos = part.iter().position(|t| t.kind == "id" && t.text == "as");
            let mod_toks = match as_pos {
                Some(p) => &part[..p],
                None => part,
            };
            let mod_name: String = mod_toks.iter().map(|t| t.text.as_str()).collect();
            if mod_name.is_empty() {
                continue;
            }
            if let Some(p) = as_pos {
                if let Some(alias) = part.get(p + 1).filter(|t| t.kind == "id") {
                    bindings.mod_aliases.insert(alias.text.clone(), mod_name);
                }
            } else if let Some(first_seg) = mod_toks.first().filter(|t| t.kind == "id") {
                bindings
                    .mod_aliases
                    .insert(first_seg.text.clone(), first_seg.text.clone());
            }
        }
        return;
    }
    // `from <module> import ...`
    if stmt[0].kind == "id" && stmt[0].text == "from" {
        let Some(imp_pos) = stmt.iter().position(|t| t.kind == "id" && t.text == "import") else {
            return;
        };
        let module: String = stmt[1..imp_pos].iter().map(|t| t.text.as_str()).collect();
        let rest = unwrap_py_parens(&stmt[imp_pos + 1..]);
        if rest.first().map(|t| t.text.as_str()) == Some("*") {
            bindings.wildcard_import = true;
            if matches!(
                module.as_str(),
                "subprocess" | "os" | "asyncio" | "asyncio.subprocess"
            ) {
                out.insert(Site {
                    line: stmt[0].line,
                    kind: "wildcard process API".into(),
                    problem: Some("import the process API explicitly".into()),
                    interpreter: false,
                });
            }
            return;
        }
        for part in split_top_level(rest, ",") {
            if part.is_empty() {
                continue;
            }
            if part[0].kind != "id" {
                continue;
            }
            let name = part[0].text.clone();
            let alias = if part.len() >= 3 && part[1].kind == "id" && part[1].text == "as" && part[2].kind == "id" {
                part[2].text.clone()
            } else {
                name.clone()
            };
            bindings
                .sym_aliases
                .entry(alias.clone())
                .or_default()
                .push((module.clone(), name.clone()));
            if module == "subprocess"
                && let Some(v) = py_flag_val(&name)
            {
                bindings
                    .flag_bindings
                    .entry(alias)
                    .and_modify(|slot| {
                        if *slot != Some(v) {
                            *slot = None;
                        }
                    })
                    .or_insert(Some(v));
            }
        }
        return;
    }
    // Simple assignment `<lhs> = <rhs>`
    if stmt.len() >= 3
        && stmt[0].kind == "id"
        && stmt[1].text == "="
        && stmt[2].text != "="
    {
        let lhs = stmt[0].text.clone();
        let rhs = unwrap_py_parens(&stmt[2..]);
        // Check `lhs = partial(target, ...)`
        if let Some(open_rel) = rhs.iter().position(|t| t.text == "(")
            && find_matching_paren(rhs, open_rel) == Some(rhs.len() - 1)
        {
            let callee = &rhs[..open_rel];
            if is_partial_callee(callee, bindings) {
                let p_args = parse_py_call_args(&rhs[open_rel + 1..rhs.len() - 1]);
                if let Some(first_pos) = p_args.pos.first() {
                    let bound = PyCallArgs {
                        pos: p_args.pos[1..].to_vec(),
                        kw: p_args.kw.clone(),
                        has_kwargs_unpack: p_args.has_kwargs_unpack,
                    };
                    let mut targets: Vec<(String, String, PyCallArgs)> = Vec::new();
                    for (m, leaf) in resolve_direct_callable(first_pos, bindings) {
                        targets.push((m, leaf, bound.clone()));
                    }
                    if first_pos.len() == 1
                        && first_pos[0].kind == "id"
                        && let Some(existing) = bindings.partials.get(&first_pos[0].text)
                    {
                        for prev in existing {
                            targets.push((
                                prev.target_mod.clone(),
                                prev.target_leaf.clone(),
                                merge_py_call_args(&prev.bound, &bound),
                            ));
                        }
                    }
                    if !targets.is_empty() {
                        let entry = bindings.partials.entry(lhs.clone()).or_default();
                        for (m, leaf, merged_bound) in targets {
                            entry.push(PartialBinding {
                                target_mod: m,
                                target_leaf: leaf,
                                bound: merged_bound,
                                line: stmt[0].line,
                                called: false,
                            });
                        }
                        bindings.flag_bindings.insert(lhs, None);
                        return;
                    }
                }
            }
        }
        // Check direct callable alias: `lhs = subprocess.run` or `lhs = prev_partial`
        let direct = resolve_direct_callable(rhs, bindings);
        if !direct.is_empty() {
            let entry = bindings.partials.entry(lhs.clone()).or_default();
            for (m, leaf) in direct {
                entry.push(PartialBinding {
                    target_mod: m,
                    target_leaf: leaf,
                    bound: PyCallArgs {
                        pos: Vec::new(),
                        kw: BTreeMap::new(),
                        has_kwargs_unpack: false,
                    },
                    line: stmt[0].line,
                    called: false,
                });
            }
            bindings.flag_bindings.insert(lhs, None);
            return;
        }
        if rhs.len() == 1
            && rhs[0].kind == "id"
            && let Some(existing) = bindings.partials.get(&rhs[0].text).cloned()
        {
            let entry = bindings.partials.entry(lhs.clone()).or_default();
            for prev in existing {
                entry.push(PartialBinding {
                    line: stmt[0].line,
                    called: false,
                    ..prev
                });
            }
            bindings.flag_bindings.insert(lhs, None);
            return;
        }
        // Otherwise treat as constant binding or rebind invalidation.
        let val = eval_creationflags(rhs, bindings);
        bindings
            .flag_bindings
            .entry(lhs)
            .and_modify(|slot| {
                if *slot != val {
                    *slot = None;
                }
            })
            .or_insert(val);
    }
}

pub fn python_sites(text: &str) -> Result<Vec<Site>, String> {
    let toks = tokenize_python(text)?;
    let mut out = BTreeSet::new();
    let mut bindings = PyBindings::default();

    // Pass 1: collect imports, aliases, constant flag bindings, and functools.partial bindings.
    let mut stmt_start = 0usize;
    for idx in 0..toks.len() {
        if toks[idx].kind == "nl" || toks[idx].text == ";" {
            process_py_statement(&toks[stmt_start..idx], &mut bindings, &mut out);
            stmt_start = idx + 1;
        }
    }
    if stmt_start < toks.len() {
        process_py_statement(&toks[stmt_start..], &mut bindings, &mut out);
    }

    // Pass 2: scan all call sites.
    for i in 0..toks.len() {
        if toks[i].text != "(" || i == 0 {
            continue;
        }
        let Some(close_idx) = find_matching_paren(&toks, i) else {
            continue;
        };
        let call_args = parse_py_call_args(&toks[i + 1..close_idx]);

        // Case A: immediate invocation of partial: `partial(target, ...)(call_args...)`
        if toks[i - 1].text == ")" {
            // Walk back to matching '(' of the preceding call
            let mut depth = 0i32;
            let mut prev_open = None;
            for j in (0..i).rev() {
                match toks[j].text.as_str() {
                    ")" | "]" | "}" => depth += 1,
                    "(" | "[" | "{" => {
                        depth -= 1;
                        if depth == 0 && toks[j].text == "(" {
                            prev_open = Some(j);
                            break;
                        }
                    }
                    _ => {}
                }
            }
            if let Some(po) = prev_open {
                let mut callee_start = po;
                while callee_start > 0 {
                    let prev = &toks[callee_start - 1];
                    if prev.kind == "id" || prev.text == "." {
                        callee_start -= 1;
                    } else {
                        break;
                    }
                }
                if is_partial_callee(&toks[callee_start..po], &bindings) {
                    let p_args = parse_py_call_args(&toks[po + 1..i - 1]);
                    if let Some(first_pos) = p_args.pos.first() {
                        let bound = PyCallArgs {
                            pos: p_args.pos[1..].to_vec(),
                            kw: p_args.kw.clone(),
                            has_kwargs_unpack: p_args.has_kwargs_unpack,
                        };
                        let effective = merge_py_call_args(&bound, &call_args);
                        for (m, leaf) in resolve_direct_callable(first_pos, &bindings) {
                            out.insert(evaluate_python_site(
                                toks[i].line,
                                &m,
                                &leaf,
                                &effective,
                                &bindings,
                            ));
                        }
                    }
                }
            }
            continue;
        }

        if toks[i - 1].kind != "id" {
            continue;
        }
        // Collect dotted callee ending at `i - 1`
        let mut callee_start = i - 1;
        while callee_start >= 2
            && toks[callee_start - 1].text == "."
            && toks[callee_start - 2].kind == "id"
        {
            callee_start -= 2;
        }
        let callee = &toks[callee_start..i];

        // Case B: call through a local partial or callable alias
        if callee.len() == 1 && bindings.partials.contains_key(&callee[0].text) {
            let mut resolved_partials = Vec::new();
            if let Some(list) = bindings.partials.get_mut(&callee[0].text) {
                for binding in list.iter_mut() {
                    binding.called = true;
                    resolved_partials.push((
                        binding.target_mod.clone(),
                        binding.target_leaf.clone(),
                        merge_py_call_args(&binding.bound, &call_args),
                    ));
                }
            }
            for (m, leaf, effective) in resolved_partials {
                out.insert(evaluate_python_site(
                    toks[i - 1].line,
                    &m,
                    &leaf,
                    &effective,
                    &bindings,
                ));
            }
            continue;
        }

        // Case C: direct or aliased process API call
        let targets = resolve_direct_callable(callee, &bindings);
        for (m, leaf) in targets {
            out.insert(evaluate_python_site(
                toks[i - 1].line,
                &m,
                &leaf,
                &call_args,
                &bindings,
            ));
        }
    }

    // Pass 3: inspect any partial binding that was never called locally.
    for list in bindings.partials.values() {
        for binding in list {
            if !binding.called {
                out.insert(evaluate_python_site(
                    binding.line,
                    &binding.target_mod,
                    &binding.target_leaf,
                    &binding.bound,
                    &bindings,
                ));
            }
        }
    }

    Ok(out.into_iter().collect())
}

pub fn source_language(path: &str) -> Option<&'static str> {
    let lower = path.to_ascii_lowercase();
    if lower.ends_with(".py") || lower.ends_with(".pyw") {
        Some("python")
    } else if lower.ends_with(".rs") {
        Some("rust")
    } else {
        None
    }
}

pub fn inspect_source(path: &str, text: &str) -> Result<Vec<Site>, String> {
    match source_language(path) {
        Some("rust") => rust_sites(text),
        Some("python") => python_sites(text),
        _ => Err(format!("unsupported process-start source language: {path}")),
    }
}

// ---------------- Reviews & Git integration ----------------

fn is_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

pub fn parse_review_batch(text: &str, name: &str) -> Result<Vec<ReviewRecord>, String> {
    let parsed = parse_json(text).map_err(|e| format!("{name}: {e}"))?;
    let arr = parsed
        .as_array()
        .ok_or_else(|| format!("{name}: process-start reviews must be an array of objects"))?;
    let mut out = Vec::with_capacity(arr.len());
    for (idx, item) in arr.iter().enumerate() {
        let obj = item.as_object().ok_or_else(|| {
            format!("{name}: review[{idx}] must be an object")
        })?;
        let req_str = |field: &str| -> Result<String, String> {
            obj.get(field)
                .and_then(Json::as_str)
                .filter(|s| !s.trim().is_empty())
                .map(ToString::to_string)
                .ok_or_else(|| format!("{name}: review[{idx}].{field} must be a non-empty string"))
        };
        let path = req_str("path")?;
        let line_u64 = obj
            .get("line")
            .and_then(Json::as_u64)
            .filter(|&n| n >= 1)
            .ok_or_else(|| format!("{name}: review[{idx}].line must be a positive integer"))?;
        let line = usize::try_from(line_u64)
            .map_err(|_| format!("{name}: review[{idx}].line overflows usize"))?;
        let kind = req_str("kind")?;
        let sha256 = req_str("sha256")?;
        if !is_sha256_hex(&sha256) {
            return Err(format!(
                "{name}: review[{idx}].sha256 must be a 64-character lowercase hex digest"
            ));
        }
        let reason = req_str("reason")?;
        let ev_arr = obj
            .get("evidence")
            .and_then(Json::as_array)
            .filter(|a| !a.is_empty())
            .ok_or_else(|| {
                format!("{name}: review[{idx}].evidence must be a non-empty array of objects")
            })?;
        let mut evidence = Vec::with_capacity(ev_arr.len());
        for (ev_idx, ev) in ev_arr.iter().enumerate() {
            let ev_obj = ev.as_object().ok_or_else(|| {
                format!("{name}: review[{idx}].evidence[{ev_idx}] must be an object")
            })?;
            let ep = ev_obj
                .get("path")
                .and_then(Json::as_str)
                .filter(|s| !s.trim().is_empty())
                .ok_or_else(|| {
                    format!(
                        "{name}: review[{idx}].evidence[{ev_idx}].path must be a non-empty string"
                    )
                })?;
            let es = ev_obj
                .get("sha256")
                .and_then(Json::as_str)
                .filter(|s| is_sha256_hex(s))
                .ok_or_else(|| {
                    format!(
                        "{name}: review[{idx}].evidence[{ev_idx}].sha256 must be a 64-character lowercase hex digest"
                    )
                })?;
            evidence.push(EvidenceItem {
                path: ep.to_string(),
                sha256: es.to_string(),
            });
        }
        out.push(ReviewRecord {
            path,
            line,
            kind,
            sha256,
            reason,
            evidence,
        });
    }
    Ok(out)
}

pub fn load_reviews(root: &Path) -> Result<Vec<ReviewRecord>, String> {
    let canonical_root =
        fs::canonicalize(root).map_err(|e| format!("cannot canonicalize root: {e}"))?;
    let legacy = root.join("tools/process_start_reviews.json");
    let directory = root.join("tools/process_start_reviews");
    let mut paths = Vec::new();
    if legacy.exists() || legacy.symlink_metadata().is_ok() {
        paths.push(legacy);
    }
    if directory.exists() || directory.symlink_metadata().is_ok() {
        let canonical_dir = fs::canonicalize(&directory)
            .map_err(|e| format!("process_start_reviews: {e}"))?;
        if !canonical_dir.starts_with(&canonical_root) {
            return Err("process_start_reviews escapes repository root".into());
        }
        if !canonical_dir.is_dir() {
            return Err("process_start_reviews must be a directory".into());
        }
        let mut shards: Vec<PathBuf> = Vec::new();
        for entry in fs::read_dir(&directory).map_err(|e| e.to_string())? {
            let entry = entry.map_err(|e| format!("process_start_reviews: {e}"))?;
            let path = entry.path();
            let is_json = path
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|ext| ext.eq_ignore_ascii_case("json"));
            if !is_json || !path.is_file() {
                return Err(format!(
                    "unsupported entry in tools/process_start_reviews: {}",
                    entry.file_name().to_string_lossy()
                ));
            }
            shards.push(path);
        }
        shards.sort_by(|a, b| a.file_name().cmp(&b.file_name()));
        paths.extend(shards);
    }
    let mut reviews = Vec::new();
    for path in paths {
        let name = path
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_default();
        let canonical_path = fs::canonicalize(&path).map_err(|e| format!("{name}: {e}"))?;
        if !canonical_path.starts_with(&canonical_root) || !canonical_path.is_file() {
            return Err(format!("{name}: review file escapes repository root"));
        }
        let text = fs::read_to_string(&canonical_path).map_err(|e| format!("{name}: {e}"))?;
        reviews.extend(parse_review_batch(&text, &name)?);
    }
    Ok(reviews)
}

pub fn review_evidence_matches(root: &Path, review: &ReviewRecord) -> bool {
    if review.evidence.is_empty() {
        return false;
    }
    let Ok(canonical_root) = fs::canonicalize(root) else {
        return false;
    };
    for ev in &review.evidence {
        if ev.path.is_empty() {
            return false;
        }
        let rel = Path::new(&ev.path);
        if rel.is_absolute()
            || rel
                .components()
                .any(|c| matches!(c, Component::ParentDir | Component::RootDir | Component::Prefix(_)))
        {
            return false;
        }
        let source = root.join(rel);
        let Ok(canonical_source) = fs::canonicalize(&source) else {
            return false;
        };
        if !canonical_source.starts_with(&canonical_root) || !canonical_source.is_file() {
            return false;
        }
        let Ok(raw) = fs::read_to_string(&canonical_source) else {
            return false;
        };
        let text = raw.strip_prefix('\u{feff}').unwrap_or(&raw);
        if digest(text) != ev.sha256 {
            return false;
        }
    }
    true
}

pub fn review_covers(
    root: &Path,
    path: &str,
    text: &str,
    site: &Site,
    reviews: &[ReviewRecord],
) -> bool {
    if site.interpreter
        || site
            .problem
            .as_deref()
            .is_some_and(|p| p.contains("defeats windowless launch"))
    {
        return false;
    }
    let text_digest = digest(text);
    for review in reviews {
        if review.path != path
            || review.line != site.line
            || review.kind != site.kind
            || review.sha256 != text_digest
        {
            continue;
        }
        if review.reason.trim().is_empty() {
            continue;
        }
        if review_evidence_matches(root, review) {
            return true;
        }
    }
    false
}

pub fn git(root: &Path, args: &[&str]) -> Result<Vec<u8>, String> {
    git_with_timeout(root, args, GIT_TIMEOUT)
}

pub fn git_with_timeout(root: &Path, args: &[&str], timeout: Duration) -> Result<Vec<u8>, String> {
    let mut cmd = Command::new("git");
    cmd.arg("-C")
        .arg(root)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(windows)]
    cmd.creation_flags(NO_WINDOW);
    let mut child = cmd.spawn().map_err(|e| format!("git failed: {e}"))?;
    let mut stdout_pipe = child.stdout.take();
    let mut stderr_pipe = child.stderr.take();
    let out_handle = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(ref mut pipe) = stdout_pipe {
            let _ = pipe.read_to_end(&mut buf);
        }
        buf
    });
    let err_handle = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(ref mut pipe) = stderr_pipe {
            let _ = pipe.read_to_end(&mut buf);
        }
        buf
    });
    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait().map_err(|e| format!("git wait failed: {e}"))? {
            Some(status) => break status,
            None => {
                let now = Instant::now();
                if now >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = out_handle.join();
                    let _ = err_handle.join();
                    return Err(format!(
                        "git {:?} timed out after {}ms",
                        args,
                        timeout.as_millis()
                    ));
                }
                let remaining = deadline.saturating_duration_since(now);
                std::thread::sleep(remaining.min(Duration::from_millis(10)));
            }
        }
    };
    let stdout = out_handle.join().unwrap_or_default();
    let stderr = err_handle.join().unwrap_or_default();
    if !status.success() {
        let err = String::from_utf8_lossy(&stderr);
        return Err(format!("git {:?} exited {}: {}", args, status, err.trim()));
    }
    Ok(stdout)
}

fn split_nul(bytes: &[u8]) -> Vec<String> {
    bytes
        .split(|&b| b == 0)
        .filter(|s| !s.is_empty())
        .map(|s| String::from_utf8_lossy(s).into_owned())
        .collect()
}

pub fn event_selection(event_name: &str, payload: &Json, git_ref: &str) -> Result<Vec<String>, String> {
    let check_rev = |val: Option<&str>| -> Result<String, String> {
        let s = val.ok_or("event base must be a complete Git object ID")?;
        if (s.len() == 40 || s.len() == 64) && s.bytes().all(|b| b.is_ascii_hexdigit()) {
            Ok(s.to_string())
        } else {
            Err("event base must be a complete Git object ID".into())
        }
    };
    match event_name {
        "pull_request" => {
            let sha = payload
                .get("pull_request")
                .and_then(|p| p.get("base"))
                .and_then(|b| b.get("sha"))
                .and_then(Json::as_str);
            Ok(vec!["--base".into(), check_rev(sha)?])
        }
        "merge_group" => {
            let sha = payload
                .get("merge_group")
                .and_then(|m| m.get("base_sha"))
                .and_then(Json::as_str);
            Ok(vec!["--base".into(), check_rev(sha)?])
        }
        "push" => {
            let default = payload
                .get("repository")
                .and_then(|r| r.get("default_branch"))
                .and_then(Json::as_str)
                .filter(|s| !s.is_empty())
                .unwrap_or("main");
            if git_ref != format!("refs/heads/{default}") {
                return Ok(vec!["--base".into(), format!("origin/{default}")]);
            }
            let before = check_rev(payload.get("before").and_then(Json::as_str))?;
            if before.bytes().all(|b| b == b'0') {
                Ok(vec!["--all".into()])
            } else {
                Ok(vec!["--base".into(), format!("{before}^{{tree}}")])
            }
        }
        _ => Err("unsupported process-starts workflow event".into()),
    }
}

pub fn audit_background_starts(root: &Path) -> Result<(usize, Vec<String>), String> {
    let paths = split_nul(&git(root, &["ls-files", "-z", "--", "src", "examples"])?);
    let reviews = load_reviews(root)?;
    let mut bad = Vec::new();
    let mut count = 0usize;
    for path in paths {
        if source_language(&path) != Some("rust") {
            continue;
        }
        let raw = fs::read_to_string(root.join(&path)).map_err(|e| format!("{path}: {e}"))?;
        let text = raw.strip_prefix('\u{feff}').unwrap_or(&raw);
        for site in inspect_source(&path, text)? {
            count += 1;
            if let Some(ref problem) = site.problem
                && !review_covers(root, &path, text, &site, &reviews)
            {
                bad.push(format!("{path}:{} {}: {problem}", site.line, site.kind));
            }
        }
    }
    Ok((count, bad))
}

fn changed_review_sources(root: &Path, base: &str) -> Result<Vec<String>, String> {
    let changed: HashSet<String> =
        split_nul(&git(root, &["diff", "--name-only", "-z", "--no-renames", base, "--"])?)
            .into_iter()
            .collect();
    if changed.is_empty() {
        return Ok(Vec::new());
    }
    let mut sources = Vec::new();
    for entry in split_nul(&git(root, &["ls-tree", "-r", "-z", base, "--", "tools"])?) {
        let Some((meta, path)) = entry.split_once('\t') else {
            continue;
        };
        if !changed.contains(path) {
            continue;
        }
        let is_review = path == "tools/process_start_reviews.json"
            || (path.starts_with("tools/process_start_reviews/") && path.ends_with(".json"));
        if !is_review {
            continue;
        }
        let parts: Vec<&str> = meta.split_whitespace().collect();
        if parts.len() >= 3 && parts[1] == "blob" {
            let blob = git(root, &["cat-file", "blob", parts[2]])?;
            let text = String::from_utf8_lossy(&blob);
            for rev in parse_review_batch(&text, path)? {
                if !rev.path.is_empty() {
                    sources.push(rev.path);
                }
            }
        }
    }
    Ok(sources)
}

pub fn check_repo(root: &Path, base_arg: &str, all: bool) -> Result<(usize, Vec<String>), String> {
    let reviews = load_reviews(root)?;
    let tracked: Vec<String> = split_nul(&git(root, &["ls-files", "-z"])?);
    let tracked_set: HashSet<&str> = tracked.iter().map(String::as_str).collect();
    let mut paths: BTreeSet<String> = BTreeSet::new();
    if all {
        paths.extend(tracked.iter().cloned());
    } else {
        let mut base = base_arg.to_string();
        if let Ok(kind) = git(root, &["cat-file", "-t", &base])
            && String::from_utf8_lossy(&kind).trim() == "commit"
            && let Ok(mb) = git(root, &["merge-base", &base, "HEAD"])
        {
            base = String::from_utf8_lossy(&mb).trim().to_string();
        }
        paths.extend(split_nul(&git(
            root,
            &["diff", "--name-only", "-z", "--diff-filter=ACMRT", &base, "--"],
        )?));
        paths.extend(split_nul(&git(
            root,
            &["ls-files", "--others", "--exclude-standard", "-z"],
        )?));
        for rev in &reviews {
            if tracked_set.contains(rev.path.as_str())
                && root.join(&rev.path).exists()
                && !review_evidence_matches(root, rev)
            {
                paths.insert(rev.path.clone());
            }
        }
        for p in changed_review_sources(root, &base)? {
            if tracked_set.contains(p.as_str()) && root.join(&p).exists() {
                paths.insert(p);
            }
        }
    }
    let mut failures = Vec::new();
    let mut count = 0usize;
    for path in paths {
        if source_language(&path).is_none() {
            continue;
        }
        let source = root.join(&path);
        let raw = match fs::read_to_string(&source) {
            Ok(s) if source.is_file() => s,
            Ok(_) => {
                failures.push(format!(
                    "{path}: cannot inspect source: selected source is unavailable or not a regular file"
                ));
                continue;
            }
            Err(e) => {
                failures.push(format!("{path}: cannot inspect source: {e}"));
                continue;
            }
        };
        let text = raw.strip_prefix('\u{feff}').unwrap_or(&raw);
        let sites = match inspect_source(&path, text) {
            Ok(s) => s,
            Err(e) => {
                failures.push(format!("{path}: cannot inspect source: {e}"));
                continue;
            }
        };
        for site in sites {
            count += 1;
            if let Some(ref problem) = site.problem
                && !review_covers(root, &path, text, &site, &reviews)
            {
                failures.push(format!("{path}:{}: {}: {problem}", site.line, site.kind));
            }
        }
    }
    Ok((count, failures))
}
