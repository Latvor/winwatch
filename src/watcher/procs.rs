//! The process table winwatch keeps: polling reads newly seen processes, and window-owner observations read fresh
//! metadata even for an already cached generation. Exited observations remain available for historical ancestry.
//!
//! Each poll lists process ids only (EnumProcesses, well under a millisecond) and reads just the new ones. A full
//! toolhelp snapshot (tens of milliseconds) is taken at start and every FILL_S after, for the parent and image of the
//! processes that could not be opened.

use std::collections::{HashMap, HashSet, VecDeque};
use std::ops::ControlFlow;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::time::{Duration, Instant};

use crate::ffi::*;
use crate::record::{js, js_opt, redact};

/// Exited processes are retained for this much elapsed time for parent chains.
const KEEP_DEAD: Duration = Duration::from_secs(15 * 60);
/// Hard upper bound on retained exited processes during high-churn workloads.
pub(crate) const MAX_DEAD_PROCS: usize = 8192;
/// Hard upper bound on rows collected from one Toolhelp process snapshot.
pub(crate) const SNAPSHOT_MAX: usize = 65_536;
/// A chain is read at most this deep.
pub const CHAIN_MAX: usize = 16;
/// The console hosts: a new one is started for a console program that gets a console of its own, as its child.
pub const CONSOLE_HOSTS: [&str; 2] = ["conhost.exe", "openconsole.exe"];
/// The image name of a process that could not be opened and no snapshot has named yet.
pub const UNKNOWN_IMAGE: &str = "?";

#[derive(Clone, Debug, PartialEq)]
pub struct Proc {
    pub pid: u32,
    /// 0 when unknown.
    pub ppid: u32,
    /// Creation FILETIME ticks; 0 when the process could not be opened.
    pub start: u64,
    /// The image file name, e.g. `tar.exe`, or UNKNOWN_IMAGE.
    pub image: String,
    pub path: Option<String>,
    pub cmdline: Option<String>,
    /// When winwatch first saw it.
    pub seen: u64,
    pub gone: Option<u64>,
}

impl Proc {
    pub fn json(&self) -> String {
        self.json_cut(None)
    }

    /// As json(), with the command line cut to `cut` characters when given.
    pub fn json_cut(&self, cut: Option<usize>) -> String {
        let cmdline = self.cmdline.as_deref().map(|c| match cut {
            Some(n) if c.chars().count() > n => {
                format!("{}...", c.chars().take(n).collect::<String>())
            }
            _ => c.to_string(),
        });
        format!(
            "{{\"pid\":{},\"ppid\":{},\"start\":\"{}\",\"image\":{},\"path\":{},\"cmdline\":{},\"alive\":{}}}",
            self.pid,
            self.ppid,
            self.start,
            js(&self.image),
            js_opt(self.path.as_deref()),
            js_opt(cmdline.as_deref()),
            self.gone.is_none()
        )
    }

    pub fn is_console_host(&self) -> bool {
        CONSOLE_HOSTS.contains(&self.image.to_ascii_lowercase().as_str())
    }
}

/// What reading a process gives.
#[derive(Default, Clone, Debug)]
pub struct Info {
    pub start: u64,
    /// Exit FILETIME from the same handle as `start`: Some(0) while not exited, None if the query failed.
    pub exit: Option<u64>,
    pub ppid: Option<u32>,
    pub path: Option<String>,
    pub cmdline: Option<String>,
    pub memory: Option<Memory>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Memory {
    pub working_set: u64,
    pub private: u64,
}

pub struct Retired {
    pub process: Proc,
    elapsed: Instant,
}

#[derive(Default)]
pub struct Table {
    /// Live rows' latest handle-supplied parents, including zero.
    known_parents: HashMap<u32, u32>,
    pub alive: HashMap<u32, Proc>,
    pub dead: VecDeque<Retired>,
}

fn file_name(path: &str) -> String {
    path.rsplit(['\\', '/']).next().unwrap_or(path).to_string()
}

impl Table {
    fn remember_parent_read(&mut self, pid: u32, parent: Option<u32>) {
        if let Some(parent) = parent {
            self.known_parents.insert(pid, parent);
        } else {
            self.known_parents.remove(&pid);
        }
    }

    /// Takes in the running pids. `read` reads a pid seen for the first time; `named` gives a snapshot's parent and
    /// image for it, when one was taken. `now` is recorded FILETIME, not elapsed retention age.
    /// Returns the processes new in this list, in its order.
    pub fn update(
        &mut self,
        pids: &[u32],
        named: &HashMap<u32, (u32, String)>,
        now: u64,
        read: &mut dyn FnMut(u32) -> Info,
    ) -> Vec<Proc> {
        self.update_at(pids, named, now, Instant::now(), read)
    }

    fn update_at(
        &mut self,
        pids: &[u32],
        named: &HashMap<u32, (u32, String)>,
        now: u64,
        elapsed: Instant,
        read: &mut dyn FnMut(u32) -> Info,
    ) -> Vec<Proc> {
        let mut present = HashSet::with_capacity(pids.len());
        let mut fresh = Vec::new();
        for &pid in pids {
            present.insert(pid);
            let info = if let Some(p) = self.alive.get(&pid) {
                // Check the candidate's creation time when snapshot labels change.
                match named.get(&pid) {
                    Some((ppid, image))
                        if p.image != UNKNOWN_IMAGE
                            && (p.ppid != *ppid || !p.image.eq_ignore_ascii_case(image)) => {}
                    _ => continue,
                }
                let info = read(pid);
                if info.start != 0 && info.start == p.start {
                    continue;
                }
                let mut old = self.alive.remove(&pid).expect("present");
                old.gone = Some(now);
                self.remember_dead(old, elapsed);
                info
            } else {
                read(pid)
            };
            // The snapshot can precede PID reuse. Keep the available metadata from this handle together.
            let fallback = named.get(&pid);
            let ppid = info.ppid.or_else(|| fallback.map(|row| row.0)).unwrap_or(0);
            let image = info
                .path
                .as_deref()
                .map(file_name)
                .or_else(|| fallback.map(|row| row.1.clone()))
                .unwrap_or_else(|| UNKNOWN_IMAGE.to_string());
            let p = Proc {
                pid,
                ppid,
                start: info.start,
                image,
                path: info.path,
                cmdline: info.cmdline,
                seen: now,
                gone: None,
            };
            self.remember_parent_read(pid, info.ppid);
            self.alive.insert(pid, p.clone());
            fresh.push(p);
        }
        let gone: Vec<u32> = self
            .alive
            .keys()
            .filter(|k| !present.contains(k))
            .copied()
            .collect();
        for pid in gone {
            let mut p = self.alive.remove(&pid).expect("listed");
            self.known_parents.remove(&pid);
            p.gone = Some(now);
            self.remember_dead(p, elapsed);
        }
        while self
            .dead
            .front()
            .is_some_and(|p| elapsed.saturating_duration_since(p.elapsed) > KEEP_DEAD)
        {
            self.dead.pop_front();
        }
        fresh
    }

    pub(crate) fn remember_dead(&mut self, process: Proc, elapsed: Instant) {
        self.dead.push_back(Retired { process, elapsed });
        while self.dead.len() > MAX_DEAD_PROCS
            || self
                .dead
                .front()
                .is_some_and(|p| elapsed.saturating_duration_since(p.elapsed) > KEEP_DEAD)
        {
            self.dead.pop_front();
        }
    }

    /// Names unknown live images from snapshot rows, filling parents only when the handle supplied none.
    pub fn fill(&mut self, named: &HashMap<u32, (u32, String)>) -> usize {
        let mut n = 0;
        for p in self.alive.values_mut() {
            if p.image == UNKNOWN_IMAGE
                && let Some((ppid, image)) = named.get(&p.pid)
            {
                p.image = image.clone();
                p.ppid = self.known_parents.get(&p.pid).copied().unwrap_or(*ppid);
                n += 1;
            }
        }
        n
    }

    /// A fresh window-owner observation. Never borrows identity or metadata from a cached generation.
    /// Failed/unknown times, an already exited process or birth after the window observation stay unknown.
    pub fn observe_current(&mut self, pid: u32, at: u64, info: Info) -> Option<Proc> {
        self.observe_current_at(pid, at, Instant::now(), info)
    }

    fn observe_current_at(
        &mut self,
        pid: u32,
        at: u64,
        elapsed: Instant,
        info: Info,
    ) -> Option<Proc> {
        if info.start == 0 || info.start > at || info.exit != Some(0) {
            return None;
        }
        let mut seen = at;
        if let Some(mut old) = self.alive.remove(&pid) {
            if old.start == info.start {
                seen = old.seen;
            } else {
                old.gone = Some(at);
                self.remember_dead(old, elapsed);
            }
        }
        let process = Proc {
            pid,
            ppid: info.ppid.unwrap_or(0),
            start: info.start,
            image: info
                .path
                .as_deref()
                .map_or_else(|| UNKNOWN_IMAGE.to_string(), file_name),
            path: info.path,
            cmdline: info.cmdline,
            seen,
            gone: None,
        };
        self.remember_parent_read(pid, info.ppid);
        self.alive.insert(pid, process.clone());
        Some(process)
    }

    /// The cached process `pid` that was running at `at` (creation ticks of its child). With 0, only a cached live
    /// entry is eligible; it is not a fresh generation check. Otherwise prefer the live one when it started no
    /// later, else the newest exited one that did and had not exited before.
    pub fn find(&self, pid: u32, at: u64) -> Option<&Proc> {
        let fits =
            |p: &Proc| at == 0 || p.start == 0 || (p.start <= at && p.gone.is_none_or(|g| g >= at));
        if let Some(p) = self.alive.get(&pid).filter(|p| fits(p)) {
            return Some(p);
        }
        if at == 0 {
            return None;
        }
        self.dead
            .iter()
            .rev()
            .map(|p| &p.process)
            .find(|p| p.pid == pid && fits(p))
    }

    /// The parents of `p`, nearest first, each one that was running when its child started. Stops at an unknown
    /// parent (it is named by pid only), pid 0, a repeat, or CHAIN_MAX.
    pub fn chain(&self, p: &Proc) -> Vec<String> {
        self.chain_cut(p, None)
    }

    /// As chain(), each command line cut to `cut` characters when given.
    pub fn chain_cut(&self, p: &Proc, cut: Option<usize>) -> Vec<String> {
        let mut out = Vec::new();
        let mut seen = HashSet::from([p.pid]);
        let (mut ppid, mut at) = (p.ppid, p.start);
        while ppid != 0 && out.len() < CHAIN_MAX && seen.insert(ppid) {
            match self.find(ppid, at) {
                Some(q) => {
                    out.push(q.json_cut(cut));
                    (ppid, at) = (q.ppid, q.start);
                }
                None => {
                    out.push(format!("{{\"pid\":{ppid},\"unknown\":true}}"));
                    break;
                }
            }
        }
        out
    }
}

/// The running process ids.
pub fn pids() -> std::io::Result<Vec<u32>> {
    enumerate_pids(&mut |buf, needed| {
        // SAFETY: the buffer's size in bytes is passed.
        if unsafe { K32EnumProcesses(buf.as_mut_ptr(), (buf.len() * 4) as u32, needed) } == 0 {
            Err(std::io::Error::last_os_error())
        } else {
            Ok(())
        }
    })
}

fn enumerate_pids(
    enumerate: &mut dyn FnMut(&mut [u32], &mut u32) -> std::io::Result<()>,
) -> std::io::Result<Vec<u32>> {
    let mut buf = vec![0u32; 4096];
    loop {
        let mut needed = 0u32;
        let bytes = (buf.len() * 4) as u32;
        enumerate(&mut buf, &mut needed)?;
        if needed < bytes {
            buf.truncate(needed as usize / 4);
            return Ok(buf);
        }
        if buf.len() >= 4 * 1024 * 1024 {
            return Err(std::io::Error::other(
                "process list exceeded its 16 MiB capacity",
            ));
        }
        buf = vec![0u32; buf.len() * 2];
    }
}

/// The processes now running by toolhelp: pid -> (parent pid, image name).
pub fn snapshot() -> HashMap<u32, (u32, String)> {
    snapshot_with_limit(Some(SNAPSHOT_MAX)).unwrap_or_default()
}

/// A finite census refuses failed or oversized enumerations rather than reporting a successful empty reading.
pub fn snapshot_checked() -> Result<HashMap<u32, (u32, String)>, String> {
    snapshot_with_limit(Some(SNAPSHOT_MAX))
}

fn snapshot_with_limit(limit: Option<usize>) -> Result<HashMap<u32, (u32, String)>, String> {
    let mut rows = HashMap::with_capacity(1024);
    let mut exceeded = false;
    let result = visit_snapshot(|pid, parent, image| {
        if limit.is_some_and(|limit| rows.len() >= limit) {
            exceeded = true;
            return ControlFlow::Break(());
        }
        rows.insert(pid, (parent, String::from_utf16_lossy(image)));
        ControlFlow::Continue(())
    });
    if exceeded {
        return Err("process snapshot exceeds the row limit".into());
    }
    if limit.is_some() {
        result?;
    }
    Ok(rows)
}

/// Walk one Toolhelp snapshot, stopping before the next OS query on visitor break.
pub(crate) fn visit_snapshot(
    mut visit: impl FnMut(u32, u32, &[u16]) -> ControlFlow<()>,
) -> Result<(), String> {
    // SAFETY: a successful snapshot handle is owned until this function returns.
    unsafe {
        let raw = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if raw == INVALID_HANDLE_VALUE || raw.is_null() {
            return Err(format!("process snapshot failed: {}", GetLastError()));
        }
        let snapshot = OwnedHandle::from_raw_handle(raw);
        let h = snapshot.as_raw_handle();
        let mut entry: ProcessEntry32W = std::mem::zeroed();
        entry.dw_size = std::mem::size_of::<ProcessEntry32W>() as u32;
        let mut ok = Process32FirstW(h, &mut entry);
        while ok != 0 {
            let n = entry
                .sz_exe_file
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(entry.sz_exe_file.len());
            if visit(
                entry.th32_process_id,
                entry.th32_parent_process_id,
                &entry.sz_exe_file[..n],
            )
            .is_break()
            {
                return Ok(());
            }
            ok = Process32NextW(h, &mut entry);
        }
        let error = GetLastError();
        if error == ERROR_NO_MORE_FILES {
            Ok(())
        } else {
            Err(format!("process enumeration failed: {error}"))
        }
    }
}

/// A running process's creation time, parent, image path and command line, as far as limited access allows.
pub fn read_process(pid: u32) -> Info {
    read_process_with(pid, false)
}

/// Identity and memory from one handle, without querying the command line or using the resident's cache.
pub fn read_census_process(pid: u32) -> Info {
    read_process_with(pid, true)
}

fn read_process_with(pid: u32, census: bool) -> Info {
    // SAFETY: the handle is checked and immediately owned via RAII OwnedHandle; buffers are sized as passed.
    unsafe {
        let mut raw = OpenProcess(
            PROCESS_QUERY_LIMITED_INFORMATION | if census { PROCESS_VM_READ } else { 0 },
            0,
            pid,
        );
        if raw.is_null() && census {
            raw = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        }
        if raw.is_null() {
            return Info::default();
        }
        let owned = OwnedHandle::from_raw_handle(raw);
        let h = owned.as_raw_handle();
        let (start, mut exit) = process_times(h).map_or((0, None), |(birth, end)| (birth, Some(end)));
        let ppid = process_parent(h);
        let path = image_path(&mut |buf| {
            let mut len = buf.len() as u32;
            if QueryFullProcessImageNameW(h, 0, buf.as_mut_ptr(), &mut len) != 0 {
                Ok(len as usize)
            } else {
                Err(GetLastError())
            }
        });
        let cmdline = if census {
            None
        } else {
            command_line(h).map(|s| redact(&s))
        };
        let memory = if census {
            let mut counters: ProcessMemoryCountersEx = std::mem::zeroed();
            counters.cb = std::mem::size_of::<ProcessMemoryCountersEx>() as u32;
            let sampled = K32GetProcessMemoryInfo(h, &mut counters, counters.cb) != 0;
            let rechecked = process_times(h);
            let stable = census_identity(start, exit, rechecked);
            exit = if stable {
                Some(0)
            } else {
                rechecked.map(|(_, end)| end).filter(|&end| end != 0)
            };
            (stable && sampled).then_some(Memory {
                working_set: counters.working_set_size as u64,
                private: counters.private_usage as u64,
            })
        } else {
            None
        };
        Info {
            start,
            exit,
            ppid,
            path,
            cmdline,
            memory,
        }
    }
}

/// Creation and exit FILETIMEs from the supplied live handle.
pub(crate) unsafe fn process_times(h: Handle) -> Option<(u64, u64)> {
    let (mut c, mut e, mut k, mut u) = Default::default();
    // SAFETY: the caller owns the handle and the four output buffers are writable.
    (unsafe { GetProcessTimes(h, &mut c, &mut e, &mut k, &mut u) } != 0)
        .then(|| (c.ticks(), e.ticks()))
}

/// Inherited parent PID from the supplied live handle.
pub(crate) unsafe fn process_parent(h: Handle) -> Option<u32> {
    // SAFETY: this is a plain output structure sized for the requested information class.
    let mut basic: ProcessBasicInformation = unsafe { std::mem::zeroed() };
    let status = unsafe {
        NtQueryInformationProcess(
            h,
            PROCESS_BASIC_INFORMATION,
            (&mut basic as *mut ProcessBasicInformation).cast(),
            std::mem::size_of::<ProcessBasicInformation>() as u32,
            std::ptr::null_mut(),
        )
    };
    (status >= 0).then_some(basic.inherited_from_unique_process_id as u32)
}

/// Reads an image name from the same process handle as the other metadata.
fn image_path(query: &mut dyn FnMut(&mut [u16]) -> Result<usize, u32>) -> Option<String> {
    let mut buf = vec![0u16; 1024];
    loop {
        match query(&mut buf) {
            Ok(len) if len <= buf.len() => return Some(String::from_utf16_lossy(&buf[..len])),
            Err(122) if buf.len() < 32_768 => buf.resize(buf.len() * 2, 0), // ERROR_INSUFFICIENT_BUFFER
            _ => return None,
        }
    }
}

fn census_identity(start: u64, exit: Option<u64>, after: Option<(u64, u64)>) -> bool {
    start != 0 && exit == Some(0) && after == Some((start, 0))
}

/// Validates a `ProcessCommandLineInformation` buffer returned by `NtQueryInformationProcess`
/// before reading UTF-16 code units from its `UNICODE_STRING` payload.
unsafe fn parse_unicode_string_buffer(buf: &[u64], returned_bytes: usize) -> Option<String> {
    let capacity_bytes = buf.len().checked_mul(std::mem::size_of::<u64>())?;
    let header_bytes = std::mem::size_of::<UnicodeString>();
    if returned_bytes < header_bytes || returned_bytes > capacity_bytes {
        return None;
    }
    // SAFETY: `buf` is 8-byte aligned (`u64`) and `returned_bytes >= size_of::<UnicodeString>()`.
    let us = unsafe { &*(buf.as_ptr() as *const UnicodeString) };
    if us.length == 0 {
        return Some(String::new());
    }
    if us.buffer.is_null() || us.length % 2 != 0 {
        return None;
    }
    let str_start = us.buffer as usize;
    if !str_start.is_multiple_of(std::mem::align_of::<u16>()) {
        return None;
    }
    let buf_start = buf.as_ptr() as usize;
    let buf_end = buf_start.checked_add(returned_bytes)?;
    let header_end = buf_start.checked_add(header_bytes)?;
    let str_bytes = usize::from(us.length);
    let str_end = str_start.checked_add(str_bytes)?;
    if str_start < header_end || str_end > buf_end {
        return None;
    }
    // SAFETY: `us.buffer` is non-null, 2-byte aligned, has even byte length, and lies strictly
    // inside `buf[..returned_bytes]`.
    let s = unsafe { std::slice::from_raw_parts(us.buffer, str_bytes / 2) };
    Some(String::from_utf16_lossy(s))
}

/// The command line of the process behind `h` (ProcessCommandLineInformation).
pub(crate) unsafe fn command_line(h: Handle) -> Option<String> {
    let mut need = 0u32;
    // SAFETY: a zero-length query only reports the size needed.
    let st = unsafe {
        NtQueryInformationProcess(
            h,
            PROCESS_COMMAND_LINE_INFORMATION,
            std::ptr::null_mut(),
            0,
            &mut need,
        )
    };
    if st != STATUS_INFO_LENGTH_MISMATCH || need == 0 || need > 1 << 20 {
        return None;
    }
    let alloc_bytes = need;
    let mut buf = vec![0u64; (alloc_bytes as usize).div_ceil(8)];
    let mut returned = 0u32;
    // SAFETY: the buffer holds `alloc_bytes` bytes, 8-aligned for the UNICODE_STRING at its start.
    unsafe {
        let st = NtQueryInformationProcess(
            h,
            PROCESS_COMMAND_LINE_INFORMATION,
            buf.as_mut_ptr().cast(),
            alloc_bytes,
            &mut returned,
        );
        if st < 0 || returned > alloc_bytes {
            return None;
        }
        parse_unicode_string_buffer(&buf, returned as usize)
    }
}

/// Read the owner on every event, even when the cache has this PID. Recheck the window after the process read;
/// neither a changed owner nor an unreadable generation may inherit a cached image or ancestry.
pub(crate) fn window_owner(
    table: &mut Table,
    pid: u32,
    at: u64,
    read: &mut dyn FnMut(u32) -> Info,
    owner_pid: &mut dyn FnMut() -> u32,
) -> Option<Proc> {
    let info = read(pid);
    if owner_pid() != pid {
        return None;
    }
    table.observe_current(pid, at, info)
}

#[cfg(test)]
mod tests {

    #[test]
    fn command_line_buffer_parser_validates_bounds_alignment_and_even_length() {
        let header_size = std::mem::size_of::<UnicodeString>();
        let payload: Vec<u16> = "winwatch --ok".encode_utf16().collect();
        let payload_bytes = payload.len() * 2;
        let total_bytes = header_size + payload_bytes;
        let mut buf = vec![0u64; total_bytes.div_ceil(8) + 2];

        let base = buf.as_mut_ptr() as *mut u8;
        let payload_ptr = unsafe { base.add(header_size) as *mut u16 };
        unsafe {
            std::ptr::copy_nonoverlapping(payload.as_ptr(), payload_ptr, payload.len());
            std::ptr::write(
                base as *mut UnicodeString,
                UnicodeString {
                    length: payload_bytes as u16,
                    maximum_length: payload_bytes as u16,
                    buffer: payload_ptr,
                },
            );
        }

        // Valid buffer
        assert_eq!(
            unsafe { parse_unicode_string_buffer(&buf, total_bytes) }.as_deref(),
            Some("winwatch --ok")
        );

        // Truncated returned_bytes smaller than header
        assert_eq!(
            unsafe { parse_unicode_string_buffer(&buf, header_size - 1) },
            None
        );

        // Truncated returned_bytes cutting off payload
        assert_eq!(
            unsafe { parse_unicode_string_buffer(&buf, total_bytes - 2) },
            None
        );

        // Oversized returned_bytes exceeding allocation
        assert_eq!(
            unsafe { parse_unicode_string_buffer(&buf, buf.len() * 8 + 8) },
            None
        );

        // Odd byte length
        unsafe {
            (*(base as *mut UnicodeString)).length = (payload_bytes - 1) as u16;
        }
        assert_eq!(
            unsafe { parse_unicode_string_buffer(&buf, total_bytes) },
            None
        );

        // Unaligned pointer (+1 byte)
        unsafe {
            let us = &mut *(base as *mut UnicodeString);
            us.length = 4;
            us.buffer = base.add(header_size + 1) as *mut u16;
        }
        assert_eq!(
            unsafe { parse_unicode_string_buffer(&buf, total_bytes) },
            None
        );

        // Out-of-buffer pointer (pointing before allocation / outside)
        let mut external = [0u16; 8];
        unsafe {
            let us = &mut *(base as *mut UnicodeString);
            us.length = 4;
            us.buffer = external.as_mut_ptr();
        }
        assert_eq!(
            unsafe { parse_unicode_string_buffer(&buf, total_bytes) },
            None
        );

        // Null pointer with non-zero length
        unsafe {
            let us = &mut *(base as *mut UnicodeString);
            us.length = 4;
            us.buffer = std::ptr::null_mut();
        }
        assert_eq!(
            unsafe { parse_unicode_string_buffer(&buf, total_bytes) },
            None
        );

        // Zero length returns empty string
        unsafe {
            let us = &mut *(base as *mut UnicodeString);
            us.length = 0;
            us.buffer = std::ptr::null_mut();
        }
        assert_eq!(
            unsafe { parse_unicode_string_buffer(&buf, total_bytes) }.as_deref(),
            Some("")
        );
    }

    #[test]
    fn image_path_reads_available_names_after_a_small_buffer() {
        let expected = "a".repeat(1536);
        let value: Vec<_> = expected.encode_utf16().collect();
        let path = image_path(&mut |buffer| {
            if buffer.len() <= value.len() {
                return Err(122); // ERROR_INSUFFICIENT_BUFFER
            }
            buffer[..value.len()].copy_from_slice(&value);
            Ok(value.len())
        });
        assert_eq!(path, Some(expected));
    }

    #[test]
    fn image_path_access_failures_do_not_retry() {
        let mut calls = 0;
        assert_eq!(
            image_path(&mut |_| {
                calls += 1;
                Err(5)
            }),
            None
        );
        assert_eq!(calls, 1);
    }

    #[test]
    fn image_path_capacity_and_retry_count_remain_bounded() {
        let mut capacities = Vec::new();
        assert_eq!(
            image_path(&mut |buffer| {
                capacities.push(buffer.len());
                Err(122)
            }),
            None
        );
        assert!(capacities.len() <= 6);
        assert!(capacities.iter().all(|&size| size <= 32_768));
    }
    use super::*;
    use crate::record::TICKS_PER_SEC;

    #[test]
    fn census_memory_requires_one_live_generation_before_and_after_the_read() {
        assert!(census_identity(10, Some(0), Some((10, 0))));
        for (start, exit, after) in [
            (0, Some(0), Some((0, 0))),
            (10, None, Some((10, 0))),
            (10, Some(15), Some((10, 15))),
            (10, Some(0), None),
            (10, Some(0), Some((10, 15))),
            (10, Some(0), Some((20, 0))),
        ] {
            assert!(!census_identity(start, exit, after));
        }
        assert_eq!(
            std::mem::size_of::<ProcessMemoryCountersEx>(),
            8 + 9 * std::mem::size_of::<usize>()
        );
    }

    #[test]
    fn a_repeatedly_full_pid_query_has_a_capacity_bound() {
        let mut attempts = 0;
        let result = enumerate_pids(&mut |buffer, needed| {
            attempts += 1;
            if attempts > 11 {
                // Stop the old implementation safely rather than letting the fixture exhaust memory.
                return Err(std::io::Error::other("fixture stopped an unbounded query"));
            }
            *needed = (buffer.len() * 4) as u32;
            Ok(())
        });
        assert!(result.is_err());
        assert!(
            attempts <= 11,
            "PID-list retries must stop before exceeding 16 MiB"
        );
    }

    #[test]
    fn a_failed_pid_query_is_not_a_valid_empty_snapshot() {
        let result =
            enumerate_pids(&mut |_, _| Err(std::io::Error::other("authored enumeration failure")));
        assert!(result.is_err());
    }

    fn named(r: &[(u32, u32, &str)]) -> HashMap<u32, (u32, String)> {
        r.iter().map(|&(a, b, c)| (a, (b, c.to_string()))).collect()
    }

    fn ids(r: &[(u32, u32, &str)]) -> Vec<u32> {
        r.iter().map(|x| x.0).collect()
    }

    #[test]
    fn chain_reads_through_exited_parents_and_refuses_reused_pids() {
        let mut t = Table::default();
        let mut starts = HashMap::from([(4, 10), (100, 20), (200, 30), (300, 40)]);
        let mut read = |pid: u32| Info {
            start: starts[&pid],
            cmdline: Some(format!("cmd {pid}")),
            ..Info::default()
        };
        let a = [
            (4, 0, "explorer.exe"),
            (100, 4, "pythonw.exe"),
            (200, 100, "powershell.exe"),
        ];
        t.update(&ids(&a), &named(&a), 100, &mut read);
        let b = [
            (4, 0, "explorer.exe"),
            (200, 100, "powershell.exe"),
            (300, 200, "tar.exe"),
        ];
        let fresh = t.update(&ids(&b), &named(&b), 200, &mut read);
        assert_eq!(fresh.len(), 1);
        let tar = t.alive[&300].clone();
        let c = t.chain(&tar);
        assert_eq!(c.len(), 3, "{c:?}");
        assert!(
            c[0].contains("powershell.exe")
                && c[1].contains("pythonw.exe")
                && c[1].contains("\"alive\":false")
        );
        assert!(c[2].contains("explorer.exe"));
        // pid 100 reused by a process started after tar: not tar's grandparent
        starts.insert(100, 50);
        let mut read = |pid: u32| Info {
            start: starts[&pid],
            ..Info::default()
        };
        let c3 = [
            (4, 0, "explorer.exe"),
            (100, 4, "notepad.exe"),
            (200, 100, "powershell.exe"),
            (300, 200, "tar.exe"),
        ];
        t.update(&ids(&c3), &named(&c3), 300, &mut read);
        let c = t.chain(&tar);
        assert!(c[1].contains("pythonw.exe"), "{c:?}");
    }

    #[test]
    fn current_handle_metadata_overrides_stale_snapshot() {
        for (path, snapshot_image, expected_image, console_host) in [
            ("owned/worker.exe", "conhost.exe", "worker.exe", false),
            (
                "owned/OpenConsole.exe",
                "worker.exe",
                "OpenConsole.exe",
                true,
            ),
        ] {
            let mut table = Table::default();
            let mut read = |_| Info {
                start: 20,
                exit: Some(0),
                ppid: Some(22),
                path: Some(path.into()),
                ..Info::default()
            };
            let fresh = table.update(&[9], &named(&[(9, 11, snapshot_image)]), 30, &mut read);
            let row = &fresh[0];
            assert_eq!(row.start, 20);
            assert_eq!((row.ppid, row.image.as_str()), (22, expected_image));
            assert_eq!(row.is_console_host(), console_host);
            assert_eq!(table.chain(row), ["{\"pid\":22,\"unknown\":true}"]);
            assert_eq!(table.alive[&9], *row);
        }
    }

    #[test]
    fn handle_fields_override_only_the_metadata_they_actually_supply() {
        for (parent, path, expected_parent, expected_image) in [
            (Some(0), None, 0, "snapshot.exe"),
            (None, Some("owned/current.exe"), 11, "current.exe"),
            (None, None, 11, "snapshot.exe"),
        ] {
            let mut table = Table::default();
            let mut read = |_| Info {
                ppid: parent,
                path: path.map(str::to_string),
                ..Info::default()
            };
            let fresh = table.update(&[9], &named(&[(9, 11, "snapshot.exe")]), 30, &mut read);
            assert_eq!(
                (fresh[0].ppid, fresh[0].image.as_str()),
                (expected_parent, expected_image)
            );
        }
    }

    #[test]
    fn a_pid_list_alone_reads_parent_and_image_from_the_process() {
        let mut t = Table::default();
        let mut read = |pid: u32| match pid {
            7 => Info {
                start: 5,
                exit: Some(0),
                ppid: Some(3),
                path: Some("C:\\Windows\\System32\\tar.exe".into()),
                cmdline: Some("tar -xf a".into()),
                ..Info::default()
            },
            _ => Info::default(),
        };
        let fresh = t.update(&[7, 8], &HashMap::new(), 10, &mut read);
        assert_eq!((fresh[0].ppid, fresh[0].image.as_str()), (3, "tar.exe"));
        assert_eq!(fresh[0].cmdline.as_deref(), Some("tar -xf a"));
        assert_eq!(t.alive[&7].cmdline.as_deref(), Some("tar -xf a"));
        assert_eq!(fresh[1].image, UNKNOWN_IMAGE);
        // listed again without a snapshot: the same process, not read again
        assert!(t.update(&[7, 8], &HashMap::new(), 11, &mut read).is_empty());
        // a snapshot names the unknown one
        assert_eq!(t.fill(&named(&[(8, 1, "svchost.exe")])), 1);
        assert_eq!(
            (t.alive[&8].ppid, t.alive[&8].image.as_str()),
            (1, "svchost.exe")
        );
    }

    #[test]
    fn an_unknown_parent_ends_the_chain_by_pid() {
        let mut t = Table::default();
        let mut read = |_| Info {
            start: 5,
            ..Info::default()
        };
        let a = [(9, 77, "conhost.exe")];
        t.update(&ids(&a), &named(&a), 1, &mut read);
        let p = t.alive[&9].clone();
        assert!(p.is_console_host());
        assert_eq!(
            t.chain(&p),
            vec!["{\"pid\":77,\"unknown\":true}".to_string()]
        );
    }

    #[test]
    fn a_current_lookup_does_not_reuse_an_exited_generation() {
        let mut table = Table::default();
        let created = 134_368_754_092_362_087;
        let mut read = |_| Info {
            start: created,
            ..Info::default()
        };
        table.update(
            &[70648],
            &named(&[(70648, 32720, "chrome.exe")]),
            created + 1,
            &mut read,
        );
        table.update(&[], &HashMap::new(), created + 10, &mut read);

        assert!(
            table.find(70648, 0).is_none(),
            "a retained dead generation is not a current owner"
        );
        assert_eq!(
            table.find(70648, created + 2).unwrap().image,
            "chrome.exe",
            "historical ancestry still has the retained generation"
        );
    }

    #[test]
    fn json_cut_shortens_only_the_command_line() {
        let p = Proc {
            pid: 1,
            ppid: 0,
            start: 2,
            image: "a.exe".into(),
            path: None,
            cmdline: Some("abcdef".into()),
            seen: 0,
            gone: None,
        };
        assert!(p.json_cut(Some(3)).contains("\"cmdline\":\"abc...\""));
        assert!(p.json_cut(Some(6)).contains("\"cmdline\":\"abcdef\""));
        assert_eq!(p.json(), p.json_cut(None));
    }

    #[test]
    fn wall_clock_jumps_do_not_change_history_retention() {
        let mut table = Table::default();
        let clock = Instant::now();
        let wall = 10_000 * TICKS_PER_SEC;
        let mut read = |_| Info {
            start: 10,
            ..Info::default()
        };
        table.update_at(&[9], &HashMap::new(), wall, clock, &mut read);
        table.update_at(
            &[],
            &HashMap::new(),
            wall + 1,
            clock + Duration::from_secs(1),
            &mut read,
        );
        table.update_at(
            &[],
            &HashMap::new(),
            wall + 3600 * TICKS_PER_SEC,
            clock + Duration::from_secs(2),
            &mut read,
        );
        assert_eq!(
            table.dead.len(),
            1,
            "a UTC adjustment is not elapsed cache age"
        );
        assert_eq!(
            table.find(9, 10).unwrap().start,
            10,
            "unexpired historical ancestry must remain available"
        );
        let boundary = clock + Duration::from_secs(901);
        table.update_at(
            &[],
            &HashMap::new(),
            wall - 3600 * TICKS_PER_SEC,
            boundary,
            &mut read,
        );
        assert_eq!(
            table.dead.len(),
            1,
            "the fifteen-minute boundary is inclusive"
        );
        table.update_at(
            &[],
            &HashMap::new(),
            wall - 3600 * TICKS_PER_SEC,
            boundary + Duration::from_nanos(1),
            &mut read,
        );
        assert!(
            table.dead.is_empty(),
            "a UTC rollback must not extend elapsed retention"
        );
    }

    #[test]
    fn window_owner_retirement_uses_the_same_elapsed_expiry() {
        let mut table = Table::default();
        let clock = Instant::now();
        let wall = 10_000 * TICKS_PER_SEC;
        let mut read = |_| Info {
            start: 10,
            ..Info::default()
        };
        table.update_at(&[9], &HashMap::new(), wall, clock, &mut read);
        let current = Info {
            start: 20,
            exit: Some(0),
            ..Info::default()
        };
        table
            .observe_current_at(9, wall + 1, clock + Duration::from_secs(1), current)
            .unwrap();
        assert_eq!(table.find(9, 10).unwrap().start, 10);
        assert_eq!(table.find(9, 0).unwrap().start, 20);
        table.update_at(
            &[9],
            &HashMap::new(),
            wall - 3600 * TICKS_PER_SEC,
            clock + Duration::from_secs(902),
            &mut read,
        );
        assert!(
            table.dead.is_empty(),
            "fresh-owner replacement must use elapsed retention too"
        );
        assert_eq!(table.find(9, 0).unwrap().start, 20);
    }

    #[test]
    fn later_naming_preserves_each_handle_parent_and_fills_only_missing_parents() {
        for observed in [false, true] {
            for (parent, expected) in [(Some(2), 2), (Some(0), 0), (None, 1)] {
                let mut table = Table::default();
                let info = Info {
                    start: 10,
                    exit: Some(0),
                    ppid: parent,
                    ..Info::default()
                };
                if observed {
                    table.observe_current(9, 100, info).unwrap();
                } else {
                    table.update(&[9], &HashMap::new(), 100, &mut |_| info.clone());
                }
                assert_eq!(table.alive[&9].image, UNKNOWN_IMAGE);
                assert_eq!(table.fill(&named(&[(9, 1, "worker.exe")])), 1);
                assert_eq!(table.alive[&9].image, "worker.exe");
                assert_eq!(table.alive[&9].ppid, expected);
            }
        }
    }
    #[test]
    fn later_naming_does_not_inherit_parent_availability_from_an_older_observation() {
        let mut table = Table::default();
        table.update(&[9], &HashMap::new(), 100, &mut |_| Info {
            start: 10,
            ppid: Some(2),
            ..Info::default()
        });
        table.update(&[], &HashMap::new(), 101, &mut |_| unreachable!());
        table.update(&[9], &HashMap::new(), 102, &mut |_| Info::default());
        table.fill(&named(&[(9, 3, "worker.exe")]));
        assert_eq!(
            table.alive[&9].ppid, 3,
            "a reused PID may need snapshot fallback"
        );
        table
            .observe_current(
                9,
                103,
                Info {
                    start: 20,
                    exit: Some(0),
                    ppid: Some(4),
                    ..Info::default()
                },
            )
            .unwrap();
        table
            .observe_current(
                9,
                104,
                Info {
                    start: 20,
                    exit: Some(0),
                    ..Info::default()
                },
            )
            .unwrap();
        table.fill(&named(&[(9, 5, "worker.exe")]));
        assert_eq!(
            table.alive[&9].ppid, 5,
            "a fresh unknown read cannot retain a prior availability flag"
        );
    }

    #[test]
    fn candidate_snapshot_cannot_report_an_unchanged_console_host_again() {
        let mut table = Table::default();
        let mut calls = 0;
        let mut read = |_| {
            calls += 1;
            Info {
                start: 10,
                exit: Some(0),
                ppid: Some(1),
                path: Some("bin/conhost.exe".into()),
                ..Info::default()
            }
        };
        let first = table.update(&[9], &named(&[(9, 1, "conhost.exe")]), 100, &mut read);
        assert_eq!(first.len(), 1);
        assert!(first[0].is_console_host());
        let second = table.update(&[9], &named(&[(9, 2, "conhost.exe")]), 200, &mut read);
        assert!(
            second.is_empty(),
            "a stale snapshot cannot create another observation of the same known generation"
        );
        assert_eq!(
            calls, 2,
            "one read per mismatch, without an extra generation query"
        );
        assert!(table.dead.is_empty());
        assert_eq!(
            table.alive[&9], first[0],
            "keep the original ancestry and seen time"
        );
    }

    #[test]
    fn candidate_snapshot_still_reports_and_retires_a_changed_generation() {
        let mut table = Table::default();
        table.update(&[9], &named(&[(9, 1, "worker.exe")]), 100, &mut |_| Info {
            start: 10,
            exit: Some(0),
            ppid: Some(1),
            path: Some("bin/worker.exe".into()),
            ..Info::default()
        });
        let mut calls = 0;
        let fresh = table.update(&[9], &named(&[(9, 2, "conhost.exe")]), 200, &mut |_| {
            calls += 1;
            Info {
                start: 20,
                exit: Some(0),
                ppid: Some(2),
                path: Some("bin/conhost.exe".into()),
                ..Info::default()
            }
        });
        assert_eq!(calls, 1);
        assert_eq!(fresh.len(), 1);
        assert_eq!(fresh[0].start, 20);
        assert!(fresh[0].is_console_host());
        assert_eq!(table.dead.len(), 1);
        assert_eq!(table.find(9, 10).unwrap().start, 10);
    }

    #[test]
    fn candidate_snapshot_cannot_confirm_an_unknown_birth_by_matching_zero() {
        let mut table = Table::default();
        table.update(&[9], &named(&[(9, 1, "worker.exe")]), 100, &mut |_| {
            Info::default()
        });
        let fresh = table.update(&[9], &named(&[(9, 2, "conhost.exe")]), 200, &mut |_| {
            Info::default()
        });
        assert_eq!(
            fresh.len(),
            1,
            "unknown times cannot confirm an existing generation"
        );
        assert_eq!(fresh[0].start, 0);
        assert!(fresh[0].is_console_host());
        assert_eq!(table.dead.len(), 1);
    }

    #[test]
    fn reads_this_process() {
        let me = unsafe { GetCurrentProcessId() };
        let info = read_process(me);
        assert!(info.start > 0);
        assert!(info.path.unwrap().to_ascii_lowercase().ends_with(".exe"));
        assert!(info.cmdline.is_some_and(|c| !c.is_empty()));
        let snap = snapshot();
        assert_eq!(info.ppid, snap.get(&me).map(|r| r.0));
        assert!(pids().unwrap().contains(&me));
    }

    #[test]
    #[ignore]
    fn poll_cost() {
        let n = 50;
        let t = std::time::Instant::now();
        let mut count = 0;
        for _ in 0..n {
            count = pids().unwrap().len();
        }
        let list = t.elapsed().as_micros() / n;
        let t = std::time::Instant::now();
        for _ in 0..5 {
            snapshot();
        }
        let snap = t.elapsed().as_micros() / 5;
        let all = pids().unwrap();
        let t = std::time::Instant::now();
        for &p in &all {
            let _ = read_process(p);
        }
        let read = t.elapsed().as_micros() / all.len().max(1) as u128;
        println!("{count} pids: list {list} us; snapshot {snap} us; read {read} us each");
    }

    fn cached_owner(gone: Option<u64>) -> Table {
        let old = Proc {
            pid: 70648,
            ppid: 32720,
            start: 134_368_754_092_362_087,
            image: "chrome.exe".into(),
            path: Some("old/chrome.exe".into()),
            cmdline: Some("old chrome arguments".into()),
            seen: 134_368_754_092_362_088,
            gone: None,
        };
        let mut table = Table::default();
        table.alive.insert(old.pid, old);
        if let Some(at) = gone {
            table.update(&[], &HashMap::new(), at, &mut |_| {
                panic!("an empty process snapshot must not read a process")
            });
        }
        table
    }

    fn native_owner() -> Info {
        Info {
            start: 134_368_756_073_753_820,
            exit: Some(0),
            ppid: Some(128596),
            path: Some("owned/native_test.exe".into()),
            cmdline: Some("native_test safe_control".into()),
            ..Info::default()
        }
    }

    #[test]
    fn window_owner_reads_past_both_dead_and_live_cached_generations() {
        let at = 134_368_756_074_520_000;
        for gone in [None, Some(134_368_755_000_000_000)] {
            let mut table = cached_owner(gone);
            let mut reads = 0;
            let mut owner_queries = 0;
            let owner = window_owner(
                &mut table,
                70648,
                at,
                &mut |pid| {
                    assert_eq!(pid, 70648);
                    reads += 1;
                    native_owner()
                },
                &mut || {
                    owner_queries += 1;
                    70648
                },
            )
            .unwrap();
            assert_eq!((reads, owner_queries), (1, 1));
            assert_eq!(
                (owner.start, owner.ppid, owner.image.as_str()),
                (134_368_756_073_753_820, 128596, "native_test.exe")
            );
            assert_eq!(owner.cmdline.as_deref(), Some("native_test safe_control"));
            assert_eq!(table.alive[&70648], owner);
            assert!(table.dead.iter().any(|p| p.process.image == "chrome.exe"));
            assert_eq!(
                table.chain(&owner),
                vec!["{\"pid\":128596,\"unknown\":true}"]
            );
        }
    }

    #[test]
    fn a_generation_change_is_seen_even_with_the_same_parent_and_image() {
        let mut table = cached_owner(None);
        let mut info = native_owner();
        info.ppid = Some(32720);
        info.path = Some("old/chrome.exe".into());
        let owner = window_owner(
            &mut table,
            70648,
            134_368_756_074_520_000,
            &mut |_| info.clone(),
            &mut || 70648,
        )
        .unwrap();
        assert_eq!(owner.start, info.start);
        assert_ne!(owner.start, table.dead[0].process.start);
    }

    #[test]
    fn unbound_window_owners_do_not_fall_back_to_cached_metadata() {
        let at = 134_368_756_074_520_000;
        for (info, current_pid) in [
            (Info::default(), 70648),
            (
                Info {
                    start: 0,
                    ..native_owner()
                },
                70648,
            ),
            (
                Info {
                    exit: None,
                    ..native_owner()
                },
                70648,
            ),
            (
                Info {
                    exit: Some(at - 1),
                    ..native_owner()
                },
                70648,
            ),
            (
                Info {
                    start: at + 1,
                    ..native_owner()
                },
                70648,
            ),
            (native_owner(), 0),
            (native_owner(), 99999),
        ] {
            let mut table = cached_owner(None);
            let owner = window_owner(&mut table, 70648, at, &mut |_| info.clone(), &mut || {
                current_pid
            });
            assert!(
                owner.is_none(),
                "unbound owner: {info:?}, PID {current_pid}"
            );
            assert_eq!(
                table.alive[&70648].image, "chrome.exe",
                "uncertainty did not rewrite cached history"
            );
        }
    }

    #[test]
    fn current_owner_uses_one_real_process_read_without_a_window_or_child() {
        let pid = std::process::id();
        let mut table = cached_owner(None);
        let mut stale = table.alive.remove(&70648).unwrap();
        stale.pid = pid;
        table.alive.insert(pid, stale);
        let owner = window_owner(
            &mut table,
            pid,
            now_ticks(),
            &mut read_process,
            &mut || pid,
        )
        .unwrap();
        let actual = read_process(pid);
        assert_eq!(owner.start, actual.start);
        assert_eq!(owner.path, actual.path);
        assert_eq!(owner.ppid, actual.ppid.unwrap());
        assert_ne!(owner.image, "chrome.exe");
        assert_eq!(actual.exit, Some(0));
    }

    #[test]
    fn dead_process_cache_caps_burst_at_max_dead_procs() {
        let mut table = Table::default();
        let elapsed = Instant::now();
        let total = MAX_DEAD_PROCS + 50;
        for i in 1..=total {
            table.remember_dead(
                Proc {
                    pid: i as u32,
                    ppid: 1,
                    start: i as u64,
                    image: "short.exe".into(),
                    path: None,
                    cmdline: None,
                    seen: i as u64,
                    gone: Some(i as u64 + 1),
                },
                elapsed,
            );
        }
        assert_eq!(table.dead.len(), MAX_DEAD_PROCS);
        assert_eq!(table.dead.front().unwrap().process.pid, 51);
        assert_eq!(table.dead.back().unwrap().process.pid, total as u32);
    }
}
