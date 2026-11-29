//! Pure-Rust process-start receiving check, GitHub event range selection, and background-start audit.

mod json;
mod python;
mod reviews;
mod rust;
mod sha256;

use std::time::Duration;

pub const NO_WINDOW: u32 = 0x0800_0000;
pub const FORBIDDEN: u32 = 0x18; // DETACHED_PROCESS (8) | CREATE_NEW_CONSOLE (16)
/// Compatibility value for callers that explicitly select a Git execution limit.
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

pub use json::{Json, parse_json};
pub use python::python_sites;
pub use reviews::{
    audit_background_starts, check_repo, event_selection, git, git_with_timeout, load_reviews,
    parse_review_batch, review_covers, review_evidence_matches,
};
pub use rust::{
    interpreter_matches_prefix, is_bare_interpreter_token, native_interpreter, native_layout,
    rust_sites,
};
pub use sha256::{digest, sha256_hex};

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
