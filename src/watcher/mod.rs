//! Windows desktop window and console observation daemon, process table, and rotating JSONL log.

pub mod daemon;
pub(crate) mod health;
pub mod log;
pub mod procs;
pub mod state;
