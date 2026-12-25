//! Resident Windows WinEvent daemon, polling coordinator, and `recent`/`status` subcommand handlers.

use crate::platform::ffi::{self, *};
use crate::record::{iso, js, js_opt};
use crate::sweep::handoff::{self, Mode};
use crate::watcher::health::CollectionHealth;
use crate::watcher::log::{CONSOLE_ROLL_BYTES, Log, recent_from, write_state_atomic};
use crate::watcher::procs::{Proc, Table, pids, read_process, snapshot_checked, window_owner};
use crate::watcher::state::{
    CONSOLE_CLASSES, CONSOLE_CMDLINE, Costs, FILL_S, LastShow, NOISE, Polling, ShowTime,
    TERMINAL_IMAGES, WINDOW_CONSOLES, in_console_lookback, nearest, record_show, remember_console,
};
use crate::zero_window::{
    ALERT_GENERATIONS, ALERT_LOG, ALERT_ROLL_BYTES, AlertOptions, Detector, MembusSink,
    alerts_for_line,
};
use std::collections::{HashMap, VecDeque};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

struct Shared {
    table: Mutex<Table>,
    /// (observation clocks, host, client); elapsed age bounds retention, recorded time bounds window selection.
    consoles: Mutex<VecDeque<(ShowTime, Proc, Option<Proc>)>>,
    shown: Mutex<HashMap<usize, LastShow>>,
    log: Mutex<Log>,
    log_consoles: bool,
    alerting: Option<Alerting>,
    me: u32,
    me_start: u64,
    can_seal: bool,
    predecessor: Option<String>,
}

/// `CREATE_NO_WINDOW` regression alerting for recorded console windows.
struct Alerting {
    detector: Detector,
    membus: Option<MembusSink>,
}

impl Alerting {
    fn start(options: AlertOptions) -> Self {
        Self {
            detector: options.detector,
            membus: options.membus.map(MembusSink::start),
        }
    }

    /// Appends one alert line per match to the local alert log, then offers each to Membus without waiting.
    fn observe(&self, window_line: &str, log: &mut Log) {
        for alert in alerts_for_line(&self.detector, window_line) {
            log.write(
                ALERT_LOG,
                ALERT_ROLL_BYTES,
                ALERT_GENERATIONS,
                &alert.ndjson(),
            );
            if let Some(membus) = &self.membus {
                membus.offer(&alert);
            }
        }
    }
}

static SHARED: OnceLock<Shared> = OnceLock::new();

pub(crate) fn home() -> PathBuf {
    if let Some(h) = std::env::var_os("WINWATCH_HOME") {
        return PathBuf::from(h);
    }
    let user = std::env::var_os("USERPROFILE").map_or_else(|| PathBuf::from("."), PathBuf::from);
    user.join(".pillars").join("winwatch")
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Holds `dir/winwatch.lock` open with no sharing for the life of the process; None when another winwatch holds it.
fn single_instance(dir: &Path) -> std::io::Result<Option<std::os::windows::io::OwnedHandle>> {
    use std::os::windows::io::{FromRawHandle, OwnedHandle};
    let p = wide(&dir.join("winwatch.lock").to_string_lossy());
    // SAFETY: a null-terminated path; the handle is kept open on purpose until exit.
    let h = unsafe {
        CreateFileW(
            p.as_ptr(),
            GENERIC_WRITE,
            0,
            std::ptr::null_mut(),
            OPEN_ALWAYS,
            FILE_ATTRIBUTE_NORMAL,
            std::ptr::null_mut(),
        )
    };
    if h == INVALID_HANDLE_VALUE || h.is_null() {
        let error = std::io::Error::last_os_error();
        if error.raw_os_error() == Some(32) {
            Ok(None) // ERROR_SHARING_VIOLATION: a resident already owns the lock.
        } else {
            Err(error)
        }
    } else {
        // SAFETY: ownership of the successfully created handle transfers once.
        Ok(Some(unsafe { OwnedHandle::from_raw_handle(h) }))
    }
}

pub(crate) fn own_start_time() -> u64 {
    let (mut c, mut e, mut k, mut u) = Default::default();
    // SAFETY: GetCurrentProcess returns the current process pseudo-handle; GetProcessTimes writes four FILETIMEs.
    if unsafe { GetProcessTimes(GetCurrentProcess(), &mut c, &mut e, &mut k, &mut u) } != 0 {
        c.ticks()
    } else {
        0
    }
}

/// One poll: new processes go into the table, and each new console host is kept with its client (and written,
/// with `--consoles`). With `named` (a toolhelp snapshot), processes not yet named are named from it.
fn poll(s: &Shared, named: Option<&HashMap<u32, (u32, String)>>, baseline: bool) {
    let list = match pids() {
        Ok(list) => list,
        Err(error) => {
            let mut log = s.log.lock().unwrap_or_else(|e| e.into_inner());
            log.record_error(format!("process enumeration: {error}"));
            return; // An unavailable observation supplies no evidence of process exits.
        }
    };
    let t = ShowTime {
        wall: ffi::now_ticks(),
        elapsed: Instant::now(),
    };
    let empty = HashMap::new();
    let mut table = s.table.lock().unwrap_or_else(|e| e.into_inner());
    let fresh = table.update(&list, named.unwrap_or(&empty), t.wall, &mut read_process);
    if let Some(named) = named {
        table.fill(named);
    }
    if baseline {
        return;
    }
    for host in fresh.iter().filter(|p| p.is_console_host()) {
        let client = table.find(host.ppid, host.start).cloned();
        let line = s.log_consoles.then(|| {
            let cut = Some(CONSOLE_CMDLINE);
            let chain = client
                .as_ref()
                .map(|c| table.chain_cut(c, cut))
                .unwrap_or_default();
            format!(
                "{{\"kind\":\"console-host\",\"at\":{},\"host\":{},\"client\":{},\"chain\":[{}]}}",
                js(&iso(t.wall)),
                host.json(),
                client.as_ref().map_or_else(
                    || format!("{{\"pid\":{},\"unknown\":true}}", host.ppid),
                    |c| c.json_cut(cut)
                ),
                chain.join(",")
            )
        });
        let mut consoles = s.consoles.lock().unwrap_or_else(|e| e.into_inner());
        remember_console(&mut consoles, (t, host.clone(), client));
        drop(consoles);
        let mut log = s.log.lock().unwrap_or_else(|e| e.into_inner());
        log.consoles += 1;
        if let Some(line) = line {
            log.write("consoles.jsonl", CONSOLE_ROLL_BYTES, 1, &line);
        }
    }
}

fn checked_names(
    log: &Mutex<Log>,
    snapshot: impl FnOnce() -> Result<HashMap<u32, (u32, String)>, String>,
) -> Option<HashMap<u32, (u32, String)>> {
    match snapshot() {
        Ok(names) => Some(names),
        Err(error) => {
            log.lock()
                .unwrap_or_else(|e| e.into_inner())
                .record_error(format!("process snapshot: {error}"));
            None
        }
    }
}

fn text(hwnd: Hwnd, class: bool) -> String {
    let mut buf = [0u16; 512];
    // SAFETY: the buffer length is passed.
    let n = unsafe {
        if class {
            GetClassNameW(hwnd, buf.as_mut_ptr(), buf.len() as i32)
        } else {
            GetWindowTextW(hwnd, buf.as_mut_ptr(), buf.len() as i32)
        }
    };
    String::from_utf16_lossy(&buf[..n.max(0) as usize])
}

unsafe extern "system" fn on_show(
    _hook: Handle,
    _event: u32,
    hwnd: Hwnd,
    object: i32,
    child: i32,
    _thread: u32,
    _ms: u32,
) {
    if hwnd.is_null() || object != 0 || child != 0 {
        return;
    }
    let Some(s) = SHARED.get() else { return };
    // SAFETY: plain queries on a window handle the system gave; a stale one makes them fail, not fault.
    let (root, visible, pid) = unsafe {
        let mut pid = 0u32;
        GetWindowThreadProcessId(hwnd, &mut pid);
        (
            GetAncestor(hwnd, GA_ROOT) == hwnd,
            IsWindowVisible(hwnd) != 0,
            pid,
        )
    };
    if !root || !visible || pid == 0 || pid == s.me {
        return;
    }
    let class = text(hwnd, true);
    if NOISE.contains(&class.as_str()) {
        return;
    }
    let t = ShowTime {
        wall: ffi::now_ticks(),
        elapsed: Instant::now(),
    };
    let mut shown = s.shown.lock().unwrap_or_else(|e| e.into_inner());
    record_show(&mut shown, hwnd as usize, pid, class, t, |class| {
        record_window(s, hwnd, pid, class, t.wall)
    });
}

fn record_window(s: &Shared, hwnd: Hwnd, pid: u32, class: &str, t: u64) -> bool {
    let mut rect = Rect::default();
    // SAFETY: plain queries on the window handle.
    let (style, exstyle) = unsafe {
        GetWindowRect(hwnd, &mut rect);
        (
            GetWindowLongPtrW(hwnd, GWL_STYLE),
            GetWindowLongPtrW(hwnd, GWL_EXSTYLE),
        )
    };
    let mut table = s.table.lock().unwrap_or_else(|e| e.into_inner());
    let owner = window_owner(&mut table, pid, t, &mut read_process, &mut || {
        let mut current_pid = 0;
        // SAFETY: a read-only window query; a destroyed window leaves no matching owner.
        unsafe { GetWindowThreadProcessId(hwnd, &mut current_pid) };
        current_pid
    });
    let chain = owner.as_ref().map(|o| table.chain(o)).unwrap_or_default();
    let image = owner
        .as_ref()
        .map(|o| o.image.to_ascii_lowercase())
        .unwrap_or_default();
    let consoleish = CONSOLE_CLASSES.contains(&class) || TERMINAL_IMAGES.contains(&image.as_str());
    let title = consoleish.then(|| text(hwnd, false));
    let (consoles, omitted) = if consoleish {
        let list = s.consoles.lock().unwrap_or_else(|e| e.into_inner());
        let mut candidates: Vec<_> = list
            .iter()
            .filter(|c| in_console_lookback(c.0.wall, c.1.start, t))
            .collect();
        candidates.sort_by_key(|c| c.0.wall);
        let (kept, omitted) = nearest(candidates, WINDOW_CONSOLES);
        let kept = kept
            .into_iter()
            .map(|(at, host, client)| {
                format!(
                    "{{\"at\":{},\"host\":{},\"client\":{},\"chain\":[{}]}}",
                    js(&iso(at.wall)),
                    host.json(),
                    client
                        .as_ref()
                        .map_or_else(|| "null".to_string(), Proc::json),
                    client
                        .as_ref()
                        .map(|c| table.chain(c))
                        .unwrap_or_default()
                        .join(",")
                )
            })
            .collect::<Vec<_>>();
        (kept, omitted)
    } else {
        (Vec::new(), 0)
    };
    drop(table);
    let line = format!(
        "{{\"kind\":\"window\",\"at\":{},\"hwnd\":\"{:#x}\",\"class\":{},\"title\":{},\"rect\":[{},{},{},{}],\"style\":\"{:#x}\",\"exstyle\":\"{:#x}\",\"owner\":{},\"chain\":[{}],\"consoles\":[{}],\"consoles_omitted\":{}}}",
        js(&iso(t)),
        hwnd as usize,
        js(class),
        js_opt(title.as_deref()),
        rect.left,
        rect.top,
        rect.right,
        rect.bottom,
        style as usize as u32,
        exstyle as usize as u32,
        owner
            .as_ref()
            .map_or_else(|| format!("{{\"pid\":{pid},\"unknown\":true}}"), Proc::json),
        chain.join(","),
        consoles.join(","),
        omitted
    );
    let mut log = s.log.lock().unwrap_or_else(|e| e.into_inner());
    let written = log.write_window(&line);
    if written && let Some(alerting) = s.alerting.as_ref().filter(|_| consoleish) {
        alerting.observe(&line, &mut log);
    }
    written
}

pub fn run(poll_ms: u64, log_consoles: bool, alerts: Option<AlertOptions>) -> i32 {
    run_recorder(poll_ms, log_consoles, alerts, Mode::Publish)
}

pub(crate) fn run_with_mode(poll_ms: u64, log_consoles: bool, mode: Mode) -> i32 {
    run_recorder(poll_ms, log_consoles, None, mode)
}

fn run_recorder(poll_ms: u64, log_consoles: bool, alerts: Option<AlertOptions>, mode: Mode) -> i32 {
    let root = home();
    let dir = match &mode {
        Mode::Shadow(slot) => match handoff::shadow_dir(&root, slot) {
            Ok(dir) => dir,
            Err(e) => {
                eprintln!("winwatch: cannot create private shadow: {e}");
                return 1;
            }
        },
        _ => root,
    };
    if let Err(e) = fs::create_dir_all(&dir) {
        eprintln!("winwatch: cannot make {}: {e}", dir.display());
        return 1;
    }
    let _lock = match single_instance(&dir) {
        Ok(Some(lock)) => lock,
        Ok(None) => {
            println!(
                "{} another winwatch holds the lock; exiting",
                iso(ffi::now_ticks())
            );
            return i32::from(mode != Mode::Publish);
        }
        Err(error) => {
            eprintln!("winwatch: {}: {error}", dir.join("winwatch.lock").display());
            return 1;
        }
    };
    let predecessor = match handoff::prepare(&dir, &mode, log_consoles) {
        Ok(predecessor) => predecessor,
        Err(error) => {
            eprintln!("winwatch: cannot begin recording: {error}");
            return 1;
        }
    };
    let can_seal = !matches!(mode, Mode::Shadow(_)) && alerts.is_none();
    let alerting = alerts.map(Alerting::start);
    // SAFETY: no arguments.
    let me = unsafe { GetCurrentProcessId() };
    let me_start = own_start_time();
    let health = match CollectionHealth::create(me, me_start) {
        Ok(health) => health,
        Err(error) => {
            eprintln!("winwatch: cannot create collection error signal: {error}");
            return 1;
        }
    };
    let mut log = Log {
        dir: dir.clone(),
        windows: 0,
        consoles: 0,
        errors: 0,
        last_error: None,
        health: Some(health),
    };
    log.repair_streams();
    let shared = Shared {
        table: Mutex::new(Table::default()),
        consoles: Mutex::new(VecDeque::new()),
        shown: Mutex::new(HashMap::new()),
        log: Mutex::new(log),
        log_consoles,
        alerting,
        me,
        me_start,
        can_seal,
        predecessor,
    };
    if SHARED.set(shared).is_err() {
        return 1;
    }
    let s = SHARED.get().expect("set");
    let started = ffi::now_ticks();
    poll(s, checked_names(&s.log, snapshot_checked).as_ref(), true);
    watch_events(s, dir, started, poll_ms)
}

fn watch_events(s: &'static Shared, dir: PathBuf, started: u64, poll_ms: u64) -> i32 {
    // Ensure this thread owns a Win32 message queue before spawning the polling thread so
    // an unexpected polling exit can wake the message loop via PostThreadMessageW.
    let main_tid = unsafe { GetCurrentThreadId() };
    let mut msg: Msg = unsafe { std::mem::zeroed() };
    unsafe {
        PeekMessageW(&mut msg, std::ptr::null_mut(), 0, 0, PM_NOREMOVE);
    }
    // SAFETY: the hook procedure lives for the process; this thread pumps its messages until the process ends.
    let hook = unsafe {
        SetWinEventHook(
            EVENT_OBJECT_SHOW,
            EVENT_OBJECT_SHOW,
            std::ptr::null_mut(),
            on_show,
            0,
            0,
            WINEVENT_OUTOFCONTEXT | WINEVENT_SKIPOWNPROCESS,
        )
    };
    if hook.is_null() {
        eprintln!("winwatch: SetWinEventHook failed (is this an interactive desktop?)");
        return 1;
    }
    if s.predecessor.is_some()
        && let Err(error) = handoff::consume(&dir)
    {
        // SAFETY: this thread owns the installed hook.
        unsafe { UnhookWinEvent(hook) };
        eprintln!("winwatch: cannot claim handoff: {error}");
        return 1;
    }
    let stop = Arc::new(AtomicBool::new(false));
    let stop_bg = Arc::clone(&stop);
    let polling_dir = dir.clone();
    let poller = std::thread::spawn(move || {
        struct ExitSignal {
            main_tid: u32,
        }
        impl Drop for ExitSignal {
            fn drop(&mut self) {
                // SAFETY: posts WM_QUIT to wake the main thread's message loop if polling exits or panics.
                unsafe {
                    PostThreadMessageW(self.main_tid, WM_QUIT, 0, 0);
                }
            }
        }
        let _signal = ExitSignal { main_tid };
        run_polling(Polling::new(poll_ms), s, &polling_dir, started, &stop_bg)
    });
    println!(
        "{} winwatch {} recording to {}",
        iso(ffi::now_ticks()),
        s.me,
        dir.display()
    );
    // SAFETY: the hook and message queue belong to this thread. After unhooking,
    // no more callbacks can append while the final checkpoint is being sealed.
    let sealed_exit = unsafe {
        let status = loop {
            let status = GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0);
            if status <= 0 {
                break status;
            }
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        };
        UnhookWinEvent(hook) != 0 && status == 0
    };
    stop.store(true, Ordering::Release);
    match poller.join() {
        Ok(Ok(Some(costs))) if sealed_exit && heartbeat(s, &dir, started, &costs) => {
            match handoff::seal(&dir, s.me, s.me_start, s.log_consoles) {
                Ok(()) => 0,
                Err(error) => {
                    eprintln!("winwatch: cannot seal handoff: {error}");
                    1
                }
            }
        }
        Ok(Err(error)) => {
            eprintln!("winwatch: polling failed: {error}");
            1
        }
        _ => {
            eprintln!("winwatch: recorder stopped without a sealed handoff");
            1
        }
    }
}

pub fn recent(minutes: u64, consoles: bool) -> i32 {
    let (n, since) = match recent_from(&home(), ffi::now_ticks(), minutes, consoles, |line| {
        println!("{line}")
    }) {
        Ok(result) => result,
        Err(error) => {
            eprintln!("winwatch: {error}");
            return 1;
        }
    };
    eprintln!("winwatch: {n} record(s) since {since}");
    0
}

const STATE_MAX_BYTES: u64 = 1 << 20;

fn read_state_bounded(path: &Path, limit: u64) -> io::Result<String> {
    use std::io::Read;
    let file = fs::File::open(path)?;
    let mut bytes = Vec::new();
    file.take(limit.saturating_add(1)).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > limit {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "state file exceeds its byte budget",
        ));
    }
    String::from_utf8(bytes).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

pub fn status() -> i32 {
    match read_state_bounded(&home().join("state.json"), STATE_MAX_BYTES) {
        Ok(s) => {
            print!("{s}");
            0
        }
        Err(e) => {
            eprintln!("winwatch: no state ({e})");
            1
        }
    }
}

fn heartbeat(s: &Shared, dir: &Path, started: u64, c: &Costs) -> bool {
    let tracked = s
        .table
        .lock()
        .map(|t| t.alive.len() + t.dead.len())
        .unwrap_or(0);
    let mut log = s.log.lock().unwrap_or_else(|e| e.into_inner());
    let body = format!(
        "{{\"pid\":{},\"start\":\"{}\",\"started\":{},\"at\":{},\"polls\":{},\"poll_us_avg\":{},\"fills\":{},\"fill_us_avg\":{},\"tracked\":{},\"windows\":{},\"consoles\":{},\"consoles_written\":{},\"write_errors\":{},\"live_error_signal\":{},\"last_error\":{},\"handoff_enabled\":{},\"handoff_from\":{}}}\n",
        s.me,
        s.me_start,
        js(&iso(started)),
        js(&iso(ffi::now_ticks())),
        c.polls,
        c.poll_us / u128::from(c.polls.max(1)),
        c.fills,
        c.fill_us / u128::from(c.fills.max(1)),
        tracked,
        log.windows,
        log.consoles,
        s.log_consoles,
        log.errors,
        log.health.is_some(),
        js_opt(log.last_error.as_deref()),
        s.can_seal,
        js_opt(s.predecessor.as_deref()),
    );
    // Keep the log locked until the matching error count is visible to readers.
    write_state_atomic(dir, &body, &mut log)
}

fn run_polling(
    mut polling: Polling,
    shared: &Shared,
    dir: &Path,
    started: u64,
    stop: &AtomicBool,
) -> io::Result<Option<Costs>> {
    let request = handoff::request_path(dir, shared.me, shared.me_start);
    let mut published_errors = 0;
    while !stop.load(Ordering::Acquire) {
        if shared.can_seal && request.try_exists()? {
            return Ok(Some(polling.costs));
        }
        let t0 = Instant::now();
        if polling.fill.elapsed() >= Duration::from_secs(FILL_S) {
            poll(
                shared,
                checked_names(&shared.log, snapshot_checked).as_ref(),
                false,
            );
            polling.costs.fills += 1;
            polling.costs.fill_us += t0.elapsed().as_micros();
            polling.fill = Instant::now();
        } else {
            poll(shared, None, false);
            polling.costs.polls += 1;
            polling.costs.poll_us += t0.elapsed().as_micros();
        }
        let beat_now = Instant::now();
        let errors = shared.log.lock().unwrap_or_else(|e| e.into_inner()).errors;
        if (errors != published_errors || polling.heartbeat_due(beat_now))
            && heartbeat(shared, dir, started, &polling.costs)
        {
            published_errors = errors;
            polling.mark_heartbeat(beat_now);
        }
        std::thread::sleep(Duration::from_millis(polling.poll_ms).saturating_sub(t0.elapsed()));
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Fixture(PathBuf);

    impl Fixture {
        fn new(name: &str) -> Self {
            let path = std::env::var_os("WINWATCH_TEST_ROOT")
                .map_or_else(std::env::temp_dir, PathBuf::from)
                .join(format!("daemon-{name}-{}", std::process::id()));
            fs::create_dir_all(&path).unwrap();
            Self(path)
        }

        fn log(&self) -> Log {
            Log {
                dir: self.0.clone(),
                windows: 0,
                consoles: 0,
                errors: 0,
                last_error: None,
                health: None,
            }
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.0).unwrap();
        }
    }

    #[test]
    fn recording_reports_heartbeat_failure_and_cleans_its_temporary_file() {
        let fixture = Fixture::new("heartbeat-error");
        fs::create_dir(fixture.0.join("state.json")).unwrap();
        let shared = Shared {
            table: Mutex::new(Table::default()),
            consoles: Mutex::new(VecDeque::new()),
            shown: Mutex::new(HashMap::new()),
            log: Mutex::new(fixture.log()),
            log_consoles: false,
            alerting: None,
            me: std::process::id(),
            me_start: own_start_time(),
            can_seal: true,
            predecessor: None,
        };
        heartbeat(
            &shared,
            &fixture.0,
            ffi::now_ticks(),
            &Costs {
                polls: 0,
                poll_us: 0,
                fills: 0,
                fill_us: 0,
            },
        );
        let log = shared.log.lock().unwrap();
        assert_eq!(log.errors, 1, "failed heartbeat rename must be reported");
        assert!(log.last_error.as_deref().unwrap().contains("state.json"));
        let leftover_tmp: Vec<_> = fs::read_dir(&fixture.0)
            .unwrap()
            .filter_map(|entry| entry.ok())
            .filter(|entry| {
                entry
                    .file_name()
                    .to_string_lossy()
                    .ends_with(".tmp")
            })
            .collect();
        assert!(
            leftover_tmp.is_empty(),
            "failed heartbeat rename left temporary files: {leftover_tmp:?}"
        );
    }

    #[test]
    fn cached_own_start_time_is_nonzero_and_reused_by_heartbeat() {
        let start = own_start_time();
        assert_ne!(start, 0);
        let fixture = Fixture::new("heartbeat-cached-start");
        let shared = Shared {
            table: Mutex::new(Table::default()),
            consoles: Mutex::new(VecDeque::new()),
            shown: Mutex::new(HashMap::new()),
            log: Mutex::new(fixture.log()),
            log_consoles: false,
            alerting: None,
            me: std::process::id(),
            me_start: start,
            can_seal: true,
            predecessor: None,
        };
        heartbeat(
            &shared,
            &fixture.0,
            ffi::now_ticks(),
            &Costs {
                polls: 1,
                poll_us: 10,
                fills: 0,
                fill_us: 0,
            },
        );
        let body = fs::read_to_string(fixture.0.join("state.json")).unwrap();
        assert!(body.contains(&format!("\"start\":\"{start}\"")), "{body}");
    }

    #[test]
    fn snapshot_failure_is_distinct_from_a_successful_empty_snapshot() {
        let fixture = Fixture::new("snapshot-failure");
        let log = Mutex::new(fixture.log());
        assert!(
            checked_names(&log, || Ok(HashMap::new()))
                .unwrap()
                .is_empty()
        );
        assert_eq!(log.lock().unwrap().errors, 0);
        assert!(checked_names(&log, || Err("enumeration failed".into())).is_none());
        let log = log.lock().unwrap();
        assert_eq!(log.errors, 1);
        assert_eq!(
            log.last_error.as_deref(),
            Some("process snapshot: enumeration failed")
        );
    }

    #[test]
    fn read_state_bounded_rejects_oversized_state_file() {
        let fixture = Fixture::new("state-budget-limit");
        let path = fixture.0.join("state.json");
        fs::write(&path, "{\"ok\":true}\n").unwrap();
        assert_eq!(read_state_bounded(&path, 64).unwrap(), "{\"ok\":true}\n");
        let err = read_state_bounded(&path, 4).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert!(err.to_string().contains("byte budget"), "{err}");
    }
}
