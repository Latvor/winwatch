//! Rust process-start and Win32/interpreter static site scanner.

use super::Site;
use crate::source_lexer::{Unit, tokenize};
use std::collections::{HashMap, HashSet};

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

fn call_arguments<'a>(
    tokens: &[(&'a str, usize, &'a str)],
    opening: usize,
) -> Vec<Vec<(&'a str, usize, &'a str)>> {
    if tokens.get(opening).map(|tok| tok.0) != Some("(") {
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
}

fn skip_turbofish(words: &[&str], pos: usize) -> usize {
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
}

pub fn rust_sites(text: &str) -> Result<Vec<Site>, String> {
    scan_rust_sites(text, false)
}

pub(super) fn checked_rust_sites(text: &str) -> Result<Vec<Site>, String> {
    scan_rust_sites(text, true)
}

fn validate_rust_tokens(words: &[&str]) -> Result<(), String> {
    let mut closers = Vec::new();
    for &word in words {
        match word {
            // The compatibility lexer emits an unclosed opening quote as punctuation.
            r#"""# => return Err("unclosed Rust quoted string".into()),
            "(" => closers.push(")"),
            "[" => closers.push("]"),
            "{" => closers.push("}"),
            ")" | "]" | "}" => {
                if closers.pop() != Some(word) {
                    return Err(format!("unexpected Rust closing delimiter {word}"));
                }
            }
            _ => {}
        }
    }
    if let Some(closer) = closers.last() {
        return Err(format!("missing Rust closing delimiter {closer}"));
    }
    Ok(())
}

fn scan_rust_sites(text: &str, check_structure: bool) -> Result<Vec<Site>, String> {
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
    if check_structure {
        validate_rust_tokens(&words)?;
    }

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

    let mut out = Vec::new();
    for (i, &(word, byte_off, _)) in tokens.iter().enumerate() {
        let constructor = aliases.contains(word)
            && words.get(i + 1).copied() == Some("::")
            && words.get(i + 2).copied() == Some("new");
        let after_single = skip_turbofish(&words, i + 1);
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
            skip_turbofish(&words, i + 3)
        } else {
            after_single
        };
        let args = call_arguments(&tokens, open_idx);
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

