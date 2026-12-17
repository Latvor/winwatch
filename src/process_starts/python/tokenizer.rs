//! Lexical scanning for the Python process-start parser.

#[derive(Clone, Debug)]
pub(super) struct PyTok {
    pub(super) kind: &'static str, // "id", "str", "formatted", "num", "op", "nl"
    pub(super) text: String,
    pub(super) line: usize,
}

impl PyTok {
    pub(super) fn operator(&self) -> Option<&str> {
        (self.kind == "op").then_some(&self.text)
    }

    pub(super) fn is_op(&self, text: &str) -> bool {
        self.operator() == Some(text)
    }
}

pub(super) struct PythonTokens {
    pub(super) statements: Vec<PyTok>,
    pub(super) fields: Vec<Vec<PyTok>>,
}

const MAX_FIELD_DEPTH: usize = 32;

pub(super) fn tokenize_python(text: &str) -> Result<PythonTokens, String> {
    let mut lexer = Lexer {
        chars: text
            .replace("\r\n", "\n")
            .replace('\r', "\n")
            .chars()
            .collect(),
        pos: 0,
        line: 1,
        fields: Vec::new(),
    };
    let statements = lexer.code(0)?;
    Ok(PythonTokens {
        statements,
        fields: lexer.fields,
    })
}

struct Lexer {
    chars: Vec<char>,
    pos: usize,
    line: usize,
    fields: Vec<Vec<PyTok>>,
}

impl Lexer {
    fn peek(&self, ahead: usize) -> Option<char> {
        self.chars.get(self.pos + ahead).copied()
    }

    fn take(&mut self) -> Option<char> {
        let c = self.peek(0)?;
        self.pos += 1;
        if c == '\n' {
            self.line += 1;
        }
        Some(c)
    }

    // A field ends at its top-level conversion, format specifier, or closing brace.
    // Delimiters in string tokens never enter this stack.
    fn code(&mut self, field_depth: usize) -> Result<Vec<PyTok>, String> {
        let mut tokens = Vec::new();
        let mut closing = Vec::new();
        while let Some(c) = self.peek(0) {
            let line = self.line;
            if field_depth != 0
                && closing.is_empty()
                && (matches!(c, '}' | ':') || (c == '!' && self.peek(1) != Some('=')))
            {
                return Ok(tokens);
            }
            let token = if c == '\\' && self.peek(1) == Some('\n') {
                self.take();
                self.take();
                continue;
            } else if c == '\n' && closing.is_empty() && field_depth == 0 {
                self.take();
                ("nl", "\n".into())
            } else if c.is_whitespace() {
                self.take();
                continue;
            } else if c == '#' {
                while self.peek(0).is_some_and(|next| next != '\n') {
                    self.take();
                }
                continue;
            } else if matches!(c, '\'' | '"') {
                self.string("", field_depth)?
            } else if c.is_alphabetic() || c == '_' {
                let word = self.word(|next| next.is_alphanumeric() || next == '_');
                let prefix = word.to_ascii_lowercase();
                if matches!(
                    prefix.as_str(),
                    "r" | "b" | "u" | "f" | "t" | "br" | "rb" | "fr" | "rf" | "tr" | "rt"
                ) && matches!(self.peek(0), Some('\'' | '"'))
                {
                    self.string(&prefix, field_depth)?
                } else {
                    ("id", word)
                }
            } else if c.is_ascii_digit() {
                (
                    "num",
                    self.word(|next| next.is_ascii_alphanumeric() || next == '_'),
                )
            } else {
                match c {
                    '(' => closing.push(')'),
                    '[' => closing.push(']'),
                    '{' => closing.push('}'),
                    ')' | ']' | '}' => {
                        if closing.pop() != Some(c) {
                            return Err(format!("unmatched Python delimiter {c} on line {line}"));
                        }
                    }
                    _ => {}
                }
                self.take();
                ("op", c.to_string())
            };
            tokens.push(PyTok {
                kind: token.0,
                text: token.1,
                line,
            });
        }
        if field_depth != 0 || !closing.is_empty() {
            return Err("unclosed Python delimiter".into());
        }
        Ok(tokens)
    }

    fn word(&mut self, matches: impl Fn(char) -> bool) -> String {
        let start = self.pos;
        while self.peek(0).is_some_and(&matches) {
            self.take();
        }
        self.chars[start..self.pos].iter().collect()
    }

    fn string(
        &mut self,
        prefix: &str,
        field_depth: usize,
    ) -> Result<(&'static str, String), String> {
        let quote = self.take().expect("opening Python quote");
        let triple = self.peek(0) == Some(quote) && self.peek(1) == Some(quote);
        if triple {
            self.pos += 2;
        }
        let raw = prefix.contains('r');
        let formatted = prefix.contains('f') || prefix.contains('t');
        let mut dynamic = prefix.contains('t');
        let mut body = String::new();
        while let Some(c) = self.take() {
            match c {
                c if c == quote
                    && (!triple || (self.peek(0) == Some(c) && self.peek(1) == Some(c))) =>
                {
                    self.pos += if triple { 2 } else { 0 };
                    return Ok(if dynamic {
                        ("formatted", String::new())
                    } else {
                        ("str", body)
                    });
                }
                '\n' if !triple => break,
                '{' | '}' if formatted && self.peek(0) == Some(c) => {
                    self.take();
                    body.push(c);
                }
                '{' if formatted => {
                    self.field(field_depth + 1)?;
                    dynamic = true;
                }
                '}' if formatted => return Err("unmatched Python format string brace".into()),
                '\\' => self.escape(&mut body, raw, formatted)?,
                _ => body.push(c),
            }
        }
        Err("unterminated Python string".into())
    }

    fn escape(&mut self, body: &mut String, raw: bool, formatted: bool) -> Result<(), String> {
        // A backslash does not escape a replacement-field brace.
        if formatted && matches!(self.peek(0), Some('{' | '}')) {
            return Ok(());
        }
        let next = self.take().ok_or("unterminated Python string")?;
        if raw {
            body.push('\\');
            body.push(next);
        } else {
            match next {
                'n' => body.push('\n'),
                'r' => body.push('\r'),
                't' => body.push('\t'),
                '0' => body.push('\0'),
                '\\' | '"' | '\'' => body.push(next),
                '\n' => {}
                'N' if formatted && self.peek(0) == Some('{') => {
                    self.take();
                    loop {
                        match self.take() {
                            Some('}') => break,
                            Some(c) if c.is_ascii_alphanumeric() || matches!(c, ' ' | '-') => {}
                            _ => return Err("invalid Python named Unicode escape".into()),
                        }
                    }
                }
                _ => {
                    body.push('\\');
                    body.push(next);
                }
            }
        }
        Ok(())
    }

    fn field(&mut self, depth: usize) -> Result<(), String> {
        if depth > MAX_FIELD_DEPTH {
            return Err("Python format fields exceed the nesting budget".into());
        }
        let tokens = self.code(depth)?;
        if tokens.is_empty() {
            return Err("empty Python replacement field".into());
        }
        self.fields.push(tokens);
        if self.peek(0) == Some('!') {
            self.take();
            if !matches!(self.take(), Some('s' | 'r' | 'a')) {
                return Err("invalid Python replacement field conversion".into());
            }
        }
        match self.take() {
            Some('}') => Ok(()),
            Some(':') => loop {
                match self.take() {
                    Some('}') => break Ok(()),
                    Some('{') => self.field(depth + 1)?,
                    Some(_) => {}
                    None => break Err("unclosed Python format specifier".into()),
                }
            },
            _ => Err("unclosed Python replacement field".into()),
        }
    }
}
