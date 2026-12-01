//! Lexical scanning for the Python process-start parser.

#[derive(Clone, Debug)]
pub(super) struct PyTok {
    pub(super) kind: &'static str, // "id", "str", "num", "op", "nl"
    pub(super) text: String,
    pub(super) line: usize,
}

pub(super) fn tokenize_python(text: &str) -> Result<Vec<PyTok>, String> {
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
                    if j + 2 < chars.len()
                        && chars[j] == q
                        && chars[j + 1] == q
                        && chars[j + 2] == q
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
