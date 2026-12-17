//! Process census collectors separated by host OS (Linux `/proc` and Windows handles/snapshots).

#[cfg(windows)]
pub mod passive;
pub mod procfs;
#[cfg(windows)]
pub mod windows;
