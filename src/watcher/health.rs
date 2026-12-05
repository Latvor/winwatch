//! Cross-session signal for collection errors whose count has not reached the heartbeat.

use crate::platform::ffi::{
    CreateEventW, GetLastError, OpenEventW, ResetEvent, SetEvent, WaitForSingleObject,
};
use std::io;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::ptr;

const ERROR_ALREADY_EXISTS: u32 = 183;
const SYNCHRONIZE: u32 = 0x0010_0000;
const WAIT_OBJECT_0: u32 = 0;
const WAIT_TIMEOUT: u32 = 258;

pub(crate) struct CollectionHealth(OwnedHandle);

impl CollectionHealth {
    pub(crate) fn create(pid: u32, start: u64) -> io::Result<Self> {
        let name = event_name(pid, start);
        // SAFETY: the name is NUL-terminated. A non-null result transfers ownership.
        let raw = unsafe { CreateEventW(ptr::null_mut(), 1, 0, name.as_ptr()) };
        if raw.is_null() {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: GetLastError is read immediately after the successful create.
        let existed = unsafe { GetLastError() } == ERROR_ALREADY_EXISTS;
        let event = Self(unsafe { OwnedHandle::from_raw_handle(raw) });
        if existed {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "recorder error signal already exists",
            ));
        }
        Ok(event)
    }

    pub(crate) fn check(pid: u32, start: u64) -> io::Result<()> {
        let name = event_name(pid, start);
        // SAFETY: the name is NUL-terminated. The reader needs only permission to wait.
        let raw = unsafe { OpenEventW(SYNCHRONIZE, 0, name.as_ptr()) };
        if raw.is_null() {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: the handle belongs to this call and zero timeout only samples its state.
        let event = unsafe { OwnedHandle::from_raw_handle(raw) };
        match unsafe { WaitForSingleObject(event.as_raw_handle(), 0) } {
            WAIT_TIMEOUT => Ok(()),
            WAIT_OBJECT_0 => Err(io::Error::other(
                "recorder has collection errors pending publication",
            )),
            _ => Err(io::Error::last_os_error()),
        }
    }

    pub(crate) fn mark_error(&self) {
        // SAFETY: the event handle stays open for the recorder's lifetime.
        if unsafe { SetEvent(self.0.as_raw_handle()) } == 0 {
            eprintln!(
                "winwatch: cannot publish collection error signal: {}",
                io::Error::last_os_error()
            );
            std::process::exit(1);
        }
    }

    pub(crate) fn mark_published(&self) -> io::Result<()> {
        // SAFETY: the event handle stays open for the recorder's lifetime.
        if unsafe { ResetEvent(self.0.as_raw_handle()) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}

fn event_name(pid: u32, start: u64) -> Vec<u16> {
    // The recorder and its diagnostic callers may run in different Windows sessions.
    format!("Global\\winwatch-collection-error-{pid}-{start}")
        .encode_utf16()
        .chain([0])
        .collect()
}
