//! The process-start checker's Rust lexical producer.
//!
//! CPython supplies its Unicode space/word/decimal classifications per source
//! character. This keeps the receiving interpreter's regex semantics without a
//! second Unicode database or a Rust compiler/parser dependency. All offsets are
//! character indexes, including for non-ASCII and surrogate code points.

pub const REQUEST_MAGIC: &[u8; 8] = b"WSLXRQ1\n";
pub const RESPONSE_MAGIC: &[u8; 8] = b"WSLXRS1\n";
const SPACE: u8 = 1;
const WORD: u8 = 2;
const DIGIT: u8 = 4;

#[derive(Clone, Copy, Debug)]
pub struct Unit {
    pub code: u32,
    pub classes: u8,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Token {
    pub start: usize,
    pub end: usize,
    pub string: bool,
}

/// Decode one exact request. No filesystem, process or recorder input is read.
pub fn decode_request(bytes: &[u8]) -> Result<Vec<Unit>, &'static str> {
    if bytes.len() < 16 || &bytes[..8] != REQUEST_MAGIC {
        return Err("invalid Rust tokenizer request header");
    }
    let count = usize::try_from(u64::from_le_bytes(bytes[8..16].try_into().unwrap()))
        .map_err(|_| "Rust tokenizer request count is too large")?;
    if count.checked_mul(5) != Some(bytes.len() - 16) {
        return Err("invalid Rust tokenizer request length");
    }
    bytes[16..]
        .chunks_exact(5)
        .map(|part| {
            let code = u32::from_le_bytes(part[..4].try_into().unwrap());
            let classes = part[4];
            if code > 0x10ffff || classes & !(SPACE | WORD | DIGIT) != 0 {
                return Err("invalid Rust tokenizer character classification");
            }
            Ok(Unit { code, classes })
        })
        .collect()
}

fn code(input: &[Unit], index: usize) -> Option<u32> {
    input.get(index).map(|unit| unit.code)
}

fn at(input: &[Unit], index: usize, ascii: u8) -> bool {
    code(input, index) == Some(u32::from(ascii))
}

fn pair(input: &[Unit], index: usize, ascii: &[u8; 2]) -> bool {
    at(input, index, ascii[0]) && at(input, index + 1, ascii[1])
}

fn classified(input: &[Unit], index: usize, class: u8) -> bool {
    input
        .get(index)
        .is_some_and(|unit| unit.classes & class != 0)
}

fn ascii_word_start(value: u32) -> bool {
    matches!(value, 65..=90 | 97..=122 | 95)
}

fn hex_part(input: &[Unit], index: usize) -> bool {
    classified(input, index, DIGIT)
        || code(input, index).is_some_and(|value| matches!(value, 65..=70 | 97..=102 | 95))
}

fn block_end(input: &[Unit], mut index: usize) -> Result<usize, &'static str> {
    let mut depth = 1usize;
    while index < input.len() {
        if pair(input, index, b"/*") {
            depth += 1;
            index += 2;
        } else if pair(input, index, b"*/") {
            depth -= 1;
            index += 2;
            if depth == 0 {
                return Ok(index);
            }
        } else {
            index += 1;
        }
    }
    Err("unclosed Rust block comment")
}

/// Return the raw-string body start and number of hashes, if a header matches.
fn raw_header(input: &[Unit], start: usize) -> Option<(usize, usize)> {
    let mut index = if pair(input, start, b"br") || pair(input, start, b"cr") {
        start + 2
    } else if at(input, start, b'r') {
        start + 1
    } else {
        return None;
    };
    let hash_start = index;
    while at(input, index, b'#') {
        index += 1;
    }
    at(input, index, b'"').then_some((index + 1, index - hash_start))
}

fn raw_end(input: &[Unit], mut index: usize, hashes: usize) -> Result<usize, &'static str> {
    while index < input.len() {
        if at(input, index, b'"') && (0..hashes).all(|offset| at(input, index + 1 + offset, b'#')) {
            return Ok(index + 1 + hashes);
        }
        index += 1;
    }
    Err("unclosed Rust raw string")
}

/// The incumbent regex recognizes a quoted string only if its end exists.
/// Otherwise its opening quote remains punctuation; this lexer is no compiler.
fn quoted_end(input: &[Unit], mut index: usize) -> Option<usize> {
    while index < input.len() {
        if at(input, index, b'"') {
            return Some(index + 1);
        }
        index += if at(input, index, b'\\') { 2 } else { 1 };
    }
    None
}

fn char_end(input: &[Unit], start: usize) -> Option<usize> {
    if !at(input, start, b'\'') {
        return None;
    }
    let closing = if at(input, start + 1, b'\\') {
        start + 3
    } else if code(input, start + 1).is_some_and(|value| value != u32::from(b'\'')) {
        start + 2
    } else {
        return None;
    };
    at(input, closing, b'\'').then_some(closing + 1)
}

/// Preserve the exact matching precedence of the receiving checker's lexer.
pub fn tokenize(input: &[Unit]) -> Result<Vec<Token>, &'static str> {
    let mut tokens = Vec::new();
    let mut offset = 0;
    while offset < input.len() {
        let start = offset;
        if classified(input, offset, SPACE) {
            offset += 1;
            while classified(input, offset, SPACE) {
                offset += 1;
            }
            continue;
        }
        if pair(input, offset, b"//") {
            offset += 2;
            while offset < input.len() && !at(input, offset, b'\n') {
                offset += 1;
            }
            continue;
        }
        if pair(input, offset, b"/*") {
            offset = block_end(input, offset + 2)?;
            continue;
        }
        let mut string = false;
        if let Some((body, hashes)) = raw_header(input, offset) {
            offset = raw_end(input, body, hashes)?;
            string = true;
        } else {
            let quote = if at(input, offset, b'"') {
                Some(offset)
            } else if pair(input, offset, b"b\"") {
                Some(offset + 1)
            } else {
                None
            };
            let literal_end = quote
                .and_then(|index| quoted_end(input, index + 1))
                .or_else(|| char_end(input, offset));
            if let Some(end) = literal_end {
                offset = end;
                string = true;
            } else if ascii_word_start(input[offset].code) {
                offset += 1;
                while classified(input, offset, WORD) {
                    offset += 1;
                }
            } else if pair(input, offset, b"0x") && hex_part(input, offset + 2) {
                offset += 3;
                while hex_part(input, offset) {
                    offset += 1;
                }
            } else if classified(input, offset, DIGIT) {
                offset += 1;
                while classified(input, offset, DIGIT) || at(input, offset, b'_') {
                    offset += 1;
                }
            } else {
                offset += if pair(input, offset, b"::") || pair(input, offset, b"->") {
                    2
                } else {
                    1
                };
            }
        }
        tokens.push(Token {
            start,
            end: offset,
            string,
        });
    }
    Ok(tokens)
}

/// Encode only spans; the receiving Python slices the original source spelling.
pub fn encode_response(source_len: usize, tokens: &[Token]) -> Vec<u8> {
    let mut bytes = Vec::new();
    bytes.extend_from_slice(RESPONSE_MAGIC);
    bytes.extend_from_slice(&(source_len as u64).to_le_bytes());
    bytes.extend_from_slice(&(tokens.len() as u64).to_le_bytes());
    for token in tokens {
        bytes.extend_from_slice(&(token.start as u64).to_le_bytes());
        bytes.extend_from_slice(&(token.end as u64).to_le_bytes());
        bytes.push(u8::from(token.string));
    }
    bytes
}

#[cfg(test)]
mod tests {
    use super::*;

    fn units(text: &str) -> Vec<Unit> {
        text.chars()
            .map(|character| Unit {
                code: character as u32,
                classes: u8::from(character.is_ascii_whitespace())
                    | if character.is_ascii_alphanumeric() || character == '_' {
                        WORD
                    } else {
                        0
                    }
                    | if character.is_ascii_digit() { DIGIT } else { 0 },
            })
            .collect()
    }

    #[test]
    fn comments_raw_strings_and_character_offsets() {
        let text = "/* a /* b */ c */ r##\"a\"#b\"## Command::new(\"git\");";
        let tokens = tokenize(&units(text)).unwrap();
        let chars: Vec<_> = text.chars().collect();
        let values: Vec<String> = tokens
            .iter()
            .map(|token| chars[token.start..token.end].iter().collect())
            .collect();
        assert_eq!(
            values,
            [
                "r##\"a\"#b\"##",
                "Command",
                "::",
                "new",
                "(",
                "\"git\"",
                ")",
                ";"
            ]
        );
        assert!(tokens[0].string && tokens[5].string);
    }

    #[test]
    fn supplied_unicode_classes_preserve_codepoint_spans() {
        let input = vec![
            Unit {
                code: 97,
                classes: WORD,
            },
            Unit {
                code: 0x00e9,
                classes: WORD,
            },
            Unit {
                code: 0x0301,
                classes: 0,
            },
            Unit {
                code: 0x0661,
                classes: WORD | DIGIT,
            },
            Unit {
                code: 0xd800,
                classes: 0,
            },
        ];
        let tokens = tokenize(&input).unwrap();
        assert_eq!(
            tokens
                .iter()
                .map(|token| (token.start, token.end))
                .collect::<Vec<_>>(),
            [(0, 2), (2, 3), (3, 4), (4, 5)]
        );
    }

    #[test]
    fn unfinished_literals_retain_incumbent_refusals() {
        assert_eq!(tokenize(&units("/* a")), Err("unclosed Rust block comment"));
        assert_eq!(tokenize(&units("br##\"a")), Err("unclosed Rust raw string"));
        let tokens = tokenize(&units("\"unfinished")).unwrap();
        assert_eq!(
            tokens[0],
            Token {
                start: 0,
                end: 1,
                string: false
            }
        );
    }

    #[test]
    fn protocol_rejects_truncation_extra_data_and_invalid_classes() {
        let mut request = REQUEST_MAGIC.to_vec();
        request.extend_from_slice(&1u64.to_le_bytes());
        assert!(decode_request(&request).is_err());
        request.extend_from_slice(&65u32.to_le_bytes());
        request.push(WORD);
        assert_eq!(decode_request(&request).unwrap().len(), 1);
        request[20] = 128;
        assert!(decode_request(&request).is_err());
        request[20] = WORD;
        request.push(0);
        assert!(decode_request(&request).is_err());
    }
}
