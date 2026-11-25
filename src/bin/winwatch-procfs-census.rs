//! CLI entry point for finite, read-only Linux procfs process memory and descendant census.

use std::io::{self, Write};
use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (code, stdout, stderr) = winwatch::procfs_census::run_cli(args).unwrap();
    if !stdout.is_empty() {
        let _ = io::stdout().write_all(stdout.as_bytes());
    }
    if !stderr.is_empty() {
        let _ = io::stderr().write_all(stderr.as_bytes());
    }
    ExitCode::from(code as u8)
}
