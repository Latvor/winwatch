//! Diagnostic window and console observations, process census collectors, and static process-start checking.
//!
//! Organized by domain:
//! - `platform`: Win32 FFI (`ffi`, Windows-only) and target-neutral process launch helpers (`process`).
//! - `watcher`: Windows desktop/console observation daemon, process table (`procs`), and rotating JSONL log (Windows-only).
//! - `census`: platform-separated process census readers (`procfs` for Linux `/proc`, `windows` for Win32).
//! - `process_starts`: static Rust/Python process-start scanner, review registry, and Git inventory checker.
//! - `lexer`: Rust source tokenizer (`source_lexer`) for process-start scanning.
//! - `record`: shared JSON escaping, FILETIME-to-ISO formatting, and command-line credential redaction.
//! - `zero_window`: deterministic `CREATE_NO_WINDOW` regression alerts for visible console windows with background
//!   ancestry, written to a local NDJSON log and optionally forwarded to a loopback Membus v2 namespace.
//! - `orphan_chain`: deterministic alerts for process chains that outlive their exited launcher, listing every
//!   member that holds a console window (a console created without `CREATE_NO_WINDOW`).
//! - `cli`: argument parsing and subcommand dispatch for the `winwatch` binary (Windows-only).

pub mod census;
#[cfg(windows)]
pub mod cli;
#[cfg(windows)]
mod diagnostics;
pub mod orphan_chain;
pub mod platform;
pub mod process_starts;
pub mod record;
#[cfg(windows)]
pub mod sweep;
#[cfg(windows)]
pub mod watcher;
pub mod zero_window;

pub use census::procfs as procfs_census;
pub use lexer as source_lexer;
pub use winwatch_source_lexer as lexer;
#[cfg(windows)]
pub use platform::ffi;
#[cfg(windows)]
pub use watcher::procs;
