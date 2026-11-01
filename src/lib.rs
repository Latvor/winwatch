//! Process acquisition and record representation shared by the recorder and its qualification example.
#[cfg(windows)]
pub mod ffi;
#[cfg(windows)]
pub mod procs;
pub mod record;
pub mod source_lexer;
