//! Target-specific platform boundaries (Win32 FFI and process launch primitives).

#[cfg(windows)]
pub mod ffi;
pub mod process;
