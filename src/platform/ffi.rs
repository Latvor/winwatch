//! The Win32 calls winwatch makes. Declared here, so the package has no downloaded crates.

use core::ffi::c_void;

pub type Handle = *mut c_void;
pub type Hwnd = *mut c_void;
pub type EventProc = unsafe extern "system" fn(Handle, u32, Hwnd, i32, i32, u32, u32);
/// An `EnumWindows` callback: return nonzero to continue.
pub type WndEnumProc = unsafe extern "system" fn(Hwnd, isize) -> i32;

pub const INVALID_HANDLE_VALUE: Handle = -1isize as Handle;
pub const TH32CS_SNAPPROCESS: u32 = 0x2;
pub const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
pub const PROCESS_VM_READ: u32 = 0x10;
pub const ERROR_NO_MORE_FILES: u32 = 18;
pub const PROCESS_BASIC_INFORMATION: u32 = 0;
pub const PROCESS_COMMAND_LINE_INFORMATION: u32 = 60;
pub const STATUS_INFO_LENGTH_MISMATCH: i32 = 0xC000_0004_u32 as i32;
pub const EVENT_OBJECT_SHOW: u32 = 0x8002;
pub const WINEVENT_OUTOFCONTEXT: u32 = 0x0;
pub const WINEVENT_SKIPOWNPROCESS: u32 = 0x2;
pub const GA_ROOT: u32 = 2;
pub const GWL_STYLE: i32 = -16;
pub const GWL_EXSTYLE: i32 = -20;
pub const GENERIC_WRITE: u32 = 0x4000_0000;
pub const OPEN_ALWAYS: u32 = 4;
pub const FILE_ATTRIBUTE_NORMAL: u32 = 0x80;
pub const WM_QUIT: u32 = 0x0012;
pub const PM_NOREMOVE: u32 = 0x0000;

#[repr(C)]
pub struct ProcessEntry32W {
    pub dw_size: u32,
    pub cnt_usage: u32,
    pub th32_process_id: u32,
    pub th32_default_heap_id: usize,
    pub th32_module_id: u32,
    pub cnt_threads: u32,
    pub th32_parent_process_id: u32,
    pub pc_pri_class_base: i32,
    pub dw_flags: u32,
    pub sz_exe_file: [u16; 260],
}

#[repr(C)]
#[derive(Default, Clone, Copy)]
pub struct FileTime {
    pub low: u32,
    pub high: u32,
}

#[repr(C)]
pub struct ProcessMemoryCountersEx {
    pub cb: u32,
    pub page_fault_count: u32,
    pub peak_working_set_size: usize,
    pub working_set_size: usize,
    pub quota_peak_paged_pool_usage: usize,
    pub quota_paged_pool_usage: usize,
    pub quota_peak_non_paged_pool_usage: usize,
    pub quota_non_paged_pool_usage: usize,
    pub pagefile_usage: usize,
    pub peak_pagefile_usage: usize,
    pub private_usage: usize,
}

impl FileTime {
    pub fn ticks(self) -> u64 {
        (u64::from(self.high) << 32) | u64::from(self.low)
    }
}

#[repr(C)]
pub struct ProcessBasicInformation {
    pub exit_status: isize,
    pub peb_base_address: *mut c_void,
    pub affinity_mask: usize,
    pub base_priority: isize,
    pub unique_process_id: usize,
    pub inherited_from_unique_process_id: usize,
}

#[repr(C)]
pub struct UnicodeString {
    pub length: u16,
    pub maximum_length: u16,
    pub buffer: *mut u16,
}

#[repr(C)]
#[derive(Default)]
pub struct Rect {
    pub left: i32,
    pub top: i32,
    pub right: i32,
    pub bottom: i32,
}

#[repr(C)]
#[derive(Default)]
pub struct ByHandleFileInformation {
    pub dw_file_attributes: u32,
    pub ft_creation_time: FileTime,
    pub ft_last_access_time: FileTime,
    pub ft_last_write_time: FileTime,
    pub dw_volume_serial_number: u32,
    pub n_file_size_high: u32,
    pub n_file_size_low: u32,
    pub n_number_of_links: u32,
    pub n_file_index_high: u32,
    pub n_file_index_low: u32,
}

#[repr(C)]
pub struct Msg {
    pub hwnd: Hwnd,
    pub message: u32,
    pub wparam: usize,
    pub lparam: isize,
    pub time: u32,
    pub pt_x: i32,
    pub pt_y: i32,
}

#[link(name = "kernel32")]
unsafe extern "system" {
    pub fn CreateToolhelp32Snapshot(flags: u32, pid: u32) -> Handle;
    pub fn Process32FirstW(snapshot: Handle, entry: *mut ProcessEntry32W) -> i32;
    pub fn Process32NextW(snapshot: Handle, entry: *mut ProcessEntry32W) -> i32;
    pub fn CloseHandle(h: Handle) -> i32;
    pub fn GetLastError() -> u32;
    pub fn CreateEventW(
        security: *mut c_void,
        manual_reset: i32,
        initial_state: i32,
        name: *const u16,
    ) -> Handle;
    pub fn OpenEventW(access: u32, inherit: i32, name: *const u16) -> Handle;
    pub fn SetEvent(event: Handle) -> i32;
    pub fn ResetEvent(event: Handle) -> i32;
    pub fn WaitForSingleObject(handle: Handle, timeout_ms: u32) -> u32;
    pub fn K32EnumProcesses(pids: *mut u32, bytes: u32, needed: *mut u32) -> i32;
    pub fn OpenProcess(access: u32, inherit: i32, pid: u32) -> Handle;
    pub fn K32GetProcessMemoryInfo(
        h: Handle,
        counters: *mut ProcessMemoryCountersEx,
        size: u32,
    ) -> i32;
    pub fn GetProcessTimes(
        h: Handle,
        c: *mut FileTime,
        e: *mut FileTime,
        k: *mut FileTime,
        u: *mut FileTime,
    ) -> i32;
    pub fn QueryFullProcessImageNameW(h: Handle, flags: u32, buf: *mut u16, size: *mut u32) -> i32;
    pub fn GetSystemTimeAsFileTime(ft: *mut FileTime);
    pub fn GetCurrentProcess() -> Handle;
    pub fn GetCurrentProcessId() -> u32;
    pub fn GetCurrentThreadId() -> u32;
    pub fn CreateFileW(
        name: *const u16,
        access: u32,
        share: u32,
        security: *mut c_void,
        disposition: u32,
        flags: u32,
        template: Handle,
    ) -> Handle;
    pub fn GetFileInformationByHandle(file: Handle, info: *mut ByHandleFileInformation) -> i32;
}

/// Returns the current system time as Win32 FILETIME ticks (100 ns intervals since 1601).
pub fn now_ticks() -> u64 {
    let mut ft = FileTime::default();
    // SAFETY: writes one FILETIME.
    unsafe { GetSystemTimeAsFileTime(&mut ft) };
    ft.ticks()
}

/// Returns the `(volume_serial, file_index_high, file_index_low)` identity of an open file handle.
pub fn file_identity(file: &std::fs::File) -> std::io::Result<(u32, u32, u32)> {
    use std::os::windows::io::AsRawHandle;

    let mut info = ByHandleFileInformation::default();
    // SAFETY: `file` owns a live OS file handle and `info` is a valid writable output struct.
    if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) } == 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok((
        info.dw_volume_serial_number,
        info.n_file_index_high,
        info.n_file_index_low,
    ))
}

#[link(name = "ntdll")]
unsafe extern "system" {
    pub fn NtQueryInformationProcess(
        h: Handle,
        class: u32,
        buf: *mut c_void,
        len: u32,
        ret: *mut u32,
    ) -> i32;
}

#[link(name = "user32")]
unsafe extern "system" {
    pub fn SetWinEventHook(
        min: u32,
        max: u32,
        module: Handle,
        proc: EventProc,
        pid: u32,
        tid: u32,
        flags: u32,
    ) -> Handle;
    pub fn UnhookWinEvent(hook: Handle) -> i32;
    pub fn GetMessageW(msg: *mut Msg, hwnd: Hwnd, min: u32, max: u32) -> i32;
    pub fn PeekMessageW(msg: *mut Msg, hwnd: Hwnd, min: u32, max: u32, remove: u32) -> i32;
    pub fn PostThreadMessageW(tid: u32, msg: u32, wparam: usize, lparam: isize) -> i32;
    pub fn TranslateMessage(msg: *const Msg) -> i32;
    pub fn DispatchMessageW(msg: *const Msg) -> isize;
    pub fn GetWindowThreadProcessId(hwnd: Hwnd, pid: *mut u32) -> u32;
    pub fn GetClassNameW(hwnd: Hwnd, buf: *mut u16, len: i32) -> i32;
    pub fn GetWindowTextW(hwnd: Hwnd, buf: *mut u16, len: i32) -> i32;
    pub fn GetAncestor(hwnd: Hwnd, flags: u32) -> Hwnd;
    pub fn IsWindowVisible(hwnd: Hwnd) -> i32;
    pub fn GetWindowLongPtrW(hwnd: Hwnd, index: i32) -> isize;
    pub fn GetWindowRect(hwnd: Hwnd, rect: *mut Rect) -> i32;
    pub fn EnumWindows(proc: WndEnumProc, lparam: isize) -> i32;
}
