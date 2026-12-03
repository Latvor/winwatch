//! Live Windows process snapshots and console windows for orphan-chain detection.
//!
//! Reads only: a Toolhelp process snapshot, one limited-query handle per process, and the top-level
//! window list. No process is started, so no child console can be created here.

use super::{ConsoleWindow, Process, Snapshot};
use crate::ffi::{
    EnumWindows, GetClassNameW, GetWindowThreadProcessId, Hwnd, IsWindowVisible, OpenProcess,
    PROCESS_QUERY_LIMITED_INFORMATION, now_ticks,
};
use crate::procs::{SNAPSHOT_MAX, process_times, read_process, visit_snapshot};
use std::ops::ControlFlow;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};

/// Hard upper bound on top-level window handles collected in one `EnumWindows` pass.
const MAX_ENUM_WINDOWS: usize = 65_536;

/// A census of every running process with its creation time, then the console windows.
///
/// A row whose generation cannot be confirmed as running and born before the census began keeps a
/// zero `start`, so detection counts it as unverified rather than guessing. `complete` is false when
/// the Toolhelp enumeration failed or exceeded `SNAPSHOT_MAX`.
pub fn collect() -> Snapshot {
    let at = now_ticks();
    let mut listed = Vec::with_capacity(2048);
    let mut truncated = false;
    let visit_ok = visit_snapshot(|pid, ppid, image| {
        if listed.len() >= SNAPSHOT_MAX {
            truncated = true;
            return ControlFlow::Break(());
        }
        listed.push((pid, ppid, String::from_utf16_lossy(image)));
        ControlFlow::Continue(())
    })
    .is_ok();
    let complete = visit_ok && !truncated;
    let processes = listed
        .into_iter()
        .map(|(pid, ppid, image)| {
            let info = if pid == 0 {
                Default::default()
            } else {
                read_process(pid)
            };
            let running = info.exit == Some(0) && info.start != 0 && info.start < at;
            Process {
                pid,
                // The handle's parent belongs to the generation whose start was read with it.
                ppid: if running {
                    info.ppid.unwrap_or(ppid)
                } else {
                    ppid
                },
                start: if running { info.start } else { 0 },
                image: (!image.is_empty()).then_some(image),
                cmdline: if running { info.cmdline } else { None },
            }
        })
        .collect();
    Snapshot {
        at,
        complete,
        processes,
        windows: console_windows(),
    }
}

/// Top-level classic console windows (visible or hidden) and the generation that owns each.
pub fn console_windows() -> Vec<ConsoleWindow> {
    unsafe extern "system" fn each(hwnd: Hwnd, list: isize) -> i32 {
        // SAFETY: `list` is the vector passed below, alive and exclusively borrowed for the call.
        let list = unsafe { &mut *(list as *mut Vec<usize>) };
        if list.len() >= MAX_ENUM_WINDOWS {
            return 0;
        }
        list.push(hwnd as usize);
        1
    }
    let mut handles: Vec<usize> = Vec::new();
    // SAFETY: the callback only appends to the vector, which outlives the synchronous enumeration.
    unsafe { EnumWindows(each, &mut handles as *mut Vec<usize> as isize) };
    let mut out = Vec::new();
    for handle in handles {
        let hwnd = handle as Hwnd;
        if class_name(hwnd) != super::VISIBLE_CONSOLE_CLASS {
            continue;
        }
        let owner_pid = owner(hwnd);
        if owner_pid == 0 {
            continue;
        }
        let owner_start = birth(owner_pid).unwrap_or(0);
        // A changed owner after the birth read would pair the window with the wrong generation.
        if owner(hwnd) != owner_pid {
            continue;
        }
        out.push(ConsoleWindow {
            hwnd: handle as u64,
            class: super::VISIBLE_CONSOLE_CLASS.to_owned(),
            // SAFETY: a plain query on a window handle; a destroyed window reads as not visible.
            visible: unsafe { IsWindowVisible(hwnd) } != 0,
            owner_pid,
            owner_start,
        });
    }
    out
}

fn class_name(hwnd: Hwnd) -> String {
    let mut buf = [0u16; 256];
    // SAFETY: the buffer length is passed.
    let n = unsafe { GetClassNameW(hwnd, buf.as_mut_ptr(), buf.len() as i32) };
    String::from_utf16_lossy(&buf[..n.max(0) as usize])
}

fn owner(hwnd: Hwnd) -> u32 {
    let mut pid = 0;
    // SAFETY: a read-only window query; a destroyed window leaves zero.
    unsafe { GetWindowThreadProcessId(hwnd, &mut pid) };
    pid
}

/// The creation FILETIME of the running generation at `pid`.
fn birth(pid: u32) -> Option<u64> {
    // SAFETY: a successful handle is owned and closed on return.
    unsafe {
        let raw = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if raw.is_null() {
            return None;
        }
        let handle = OwnedHandle::from_raw_handle(raw);
        process_times(handle.as_raw_handle())
            .filter(|(start, exit)| *exit == 0 && *start != 0)
            .map(|(start, _)| start)
    }
}
