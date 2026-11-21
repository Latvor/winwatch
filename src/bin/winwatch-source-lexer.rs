//! Finite source-only lexer for the Python process-start checker; no OS probes.
use std::io::{self, Read, Write};
#[path = "../source_lexer.rs"]
mod source_lexer;

use source_lexer::{decode_request, encode_response, tokenize};

fn run() -> Result<(), (i32, String)> {
    if std::env::args_os().len() != 1 {
        return Err((
            2,
            "Rust tokenizer accepts source on stdin and no arguments".into(),
        ));
    }
    let mut request = Vec::new();
    io::stdin()
        .read_to_end(&mut request)
        .map_err(|error| (2, error.to_string()))?;
    let source = decode_request(&request).map_err(|error| (2, error.into()))?;
    let tokens = tokenize(&source).map_err(|error| (1, error.into()))?;
    io::stdout()
        .write_all(&encode_response(source.len(), &tokens))
        .map_err(|error| (2, error.to_string()))
}

fn main() {
    if let Err((code, error)) = run() {
        let _ = writeln!(io::stderr().lock(), "{error}");
        std::process::exit(code);
    }
}
