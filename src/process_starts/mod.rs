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
#[cfg(windows)]
pub(crate) use json::parse_json_with_max_depth;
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

/// Contract version for the portable launch-site extractor.
pub const LAUNCH_SITE_API_VERSION: u32 = 1;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LaunchSiteError {
    UnsupportedLanguage,
    InvalidSource(String),
}

impl std::fmt::Display for LaunchSiteError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnsupportedLanguage => f.write_str("unsupported process-start source language"),
            Self::InvalidSource(message) => f.write_str(message),
        }
    }
}

impl std::error::Error for LaunchSiteError {}

/// Extracts the scanner's launch sites from caller-supplied UTF-8 source.
/// The path selects the language. The extractor performs no I/O and applies no review policy.
pub fn inspect_launch_sites(path: &str, text: &str) -> Result<Vec<Site>, LaunchSiteError> {
    match source_language(path) {
        Some("rust") => rust_sites(text),
        Some("python") => python_sites(text),
        _ => return Err(LaunchSiteError::UnsupportedLanguage),
    }
    .map_err(LaunchSiteError::InvalidSource)
}

/// Contract version for the launch-site extractor with a typed malformed-Rust result.
pub const LAUNCH_SITE_API_VERSION_V2: u32 = 2;

#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LaunchSiteErrorV2 {
    UnsupportedLanguage,
    InvalidPython(String),
    MalformedRust(String),
}

impl std::fmt::Display for LaunchSiteErrorV2 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnsupportedLanguage => f.write_str("unsupported process-start source language"),
            Self::InvalidPython(message) | Self::MalformedRust(message) => f.write_str(message),
        }
    }
}

impl std::error::Error for LaunchSiteErrorV2 {}

/// Extracts the same launch-site fields as version 1 from complete source.
/// Rust lexical errors and unbalanced delimiters return `MalformedRust` without partial sites.
/// This check covers token structure. Rust grammar and semantics are outside its scope.
pub fn inspect_launch_sites_v2(path: &str, text: &str) -> Result<Vec<Site>, LaunchSiteErrorV2> {
    match source_language(path) {
        Some("rust") => rust::checked_rust_sites(text).map_err(LaunchSiteErrorV2::MalformedRust),
        Some("python") => python_sites(text).map_err(LaunchSiteErrorV2::InvalidPython),
        _ => Err(LaunchSiteErrorV2::UnsupportedLanguage),
    }
}

pub fn inspect_source(path: &str, text: &str) -> Result<Vec<Site>, String> {
    inspect_launch_sites(path, text).map_err(|error| match error {
        LaunchSiteError::UnsupportedLanguage => format!("{error}: {path}"),
        LaunchSiteError::InvalidSource(message) => message,
    })
}
