//! Process census collectors separated by host OS (Linux `/proc` and Windows handles/snapshots).

pub mod procfs;
#[cfg(windows)]
pub mod windows;
