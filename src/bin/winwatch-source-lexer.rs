//! Finite source-only lexer for the Python process-start checker; no OS probes.
use std::io::{self, Read, Write};
use winwatch_source_lexer::{decode_request, encode_response, tokenize};

fn run() -> Result<(), (i32, String)> {
    if std::env::args_os().len() != 1 {
        return Err((
            2,
            "Rust tokenizer accepts source on stdin and no arguments".into(),
        ));
    }
    transcode(io::stdin().lock(), io::stdout().lock())
}

fn transcode(mut input: impl Read, mut output: impl Write) -> Result<(), (i32, String)> {
    let mut request = Vec::new();
    input
        .read_to_end(&mut request)
        .map_err(|error| (2, error.to_string()))?;
    let source = decode_request(&request).map_err(|error| (2, error.into()))?;
    let tokens = tokenize(&source).map_err(|error| (1, error.into()))?;
    output
        .write_all(&encode_response(source.len(), &tokens))
        .map_err(|error| (2, error.to_string()))
}

fn main() {
    if let Err((code, error)) = run() {
        let _ = writeln!(io::stderr().lock(), "{error}");
        std::process::exit(code);
    }
}

#[cfg(test)]
mod tests {
    use super::transcode;

    fn request(units: &[(u32, u8)]) -> Vec<u8> {
        let mut bytes = b"WSLXRQ1\n".to_vec();
        bytes.extend_from_slice(&(units.len() as u64).to_le_bytes());
        for &(code, classes) in units {
            bytes.extend_from_slice(&code.to_le_bytes());
            bytes.push(classes);
        }
        bytes
    }

    #[test]
    fn empty_input_returns_an_empty_versioned_response() {
        let mut response = Vec::new();
        transcode(&request(&[])[..], &mut response).unwrap();
        assert_eq!(response, [b"WSLXRS1\n".as_slice(), &[0; 16]].concat());
    }

    #[test]
    fn valid_request_returns_the_source_length_and_token_span() {
        let mut response = Vec::new();
        transcode(&request(&[(u32::from(b'x'), 2)])[..], &mut response).unwrap();
        let mut expected = b"WSLXRS1\n".to_vec();
        for value in [1u64, 1, 0, 1] {
            expected.extend_from_slice(&value.to_le_bytes());
        }
        expected.push(0);
        assert_eq!(response, expected);
    }

    #[test]
    fn malformed_request_refuses_without_output() {
        let mut input = request(&[(u32::from(b'x'), 2)]);
        input.pop();
        let mut response = Vec::new();
        assert_eq!(transcode(&input[..], &mut response).unwrap_err().0, 2);
        assert!(response.is_empty());
    }

    #[test]
    fn unfinished_token_refuses_without_output() {
        let input = request(&[(u32::from(b'/'), 0), (u32::from(b'*'), 0)]);
        let mut response = Vec::new();
        assert_eq!(transcode(&input[..], &mut response).unwrap_err().0, 1);
        assert!(response.is_empty());
    }
}
