//! winwatch: diagnostic observations of windows shown on this desktop and console hosts discovered by polling,
//! with process and ancestry context that can help trace background work. Access, timing, collection handoffs and
//! persistence can omit evidence; the records are not proof of which work requested a window.
//!
//! `winwatch run` stays resident, started hidden by the machine's service manager. It does two things:
//! - every POLL_MS it lists the running process ids and reads each new process once: parent, creation time, image
//!   path and command line (arguments that look like credentials masked). Polling recognizes console hosts as
//!   conhost.exe or OpenConsole.exe. Their clients and ancestry are diagnostic context; recognized hosts are kept
//!   for CONSOLE_LOOKBACK, and `--consoles` attempts separate console-host records.
//! - an out-of-context WinEvent hook receives window-show events (EVENT_OBJECT_SHOW). An eligible visible top-level
//!   event attempts a `window` record: class, position, style, owner process and ancestry, and for a console or
//!   terminal window the console hosts observed in the CONSOLE_LOOKBACK ending at its observation, each with its
//!   client's chain. Captions
//!   are kept for console and terminal windows only; other windows' titles stay out of the record.
//!
//! Records go to the record folder (WINWATCH_HOME, by default `.pillars/winwatch` in the user's profile): windows to
//! `windows.jsonl`, rolled at ROLL_BYTES through WINDOW_GENERATIONS older files (`windows.jsonl.1` the newest), and
//! console hosts to `consoles.jsonl`, rolled at CONSOLE_ROLL_BYTES to one older file, with their chains' command lines
//! cut to CONSOLE_CMDLINE characters, since consoles start far more often than windows appear. A window record lists
//! at most WINDOW_CONSOLES of its candidate console hosts, the ones observed nearest to it, and counts the rest in
//! `consoles_omitted`: on a busy machine the lookback holds hundreds, and listing them all kept the window history to
//! hours. `state.json` there is the heartbeat. `winwatch recent
//! [--minutes N] [--consoles]` prints recent records and `winwatch status` the heartbeat.
//!
//! Limits. A process that starts and exits between two polls is not read: a chain through it ends there, by pid. A
//! chain is what winwatch saw. Known creation times help match parents, but PID reuse between polls can be missed.
//! Each window owner is freshly read and its PID rechecked; failed identity reads remain unknown. The window and
//! process queries are separate samples, not an atomic ownership proof. The system supplies each window's owner.
//! An ancestry chain is a record, not proof of which process asked for the window. Processes it cannot open are named
//! by a toolhelp snapshot every FILL_S, without a command line. Window events cover the resident's interactive desktop;
//! accessible process enumeration can extend beyond it.

mod census;
use winwatch::{ffi, procs, record};

use std::collections::{HashMap, VecDeque};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use ffi::*;
use procs::{Info, Proc, Table, pids, read_process, snapshot};
use record::{TICKS_PER_SEC, iso, js, js_opt};

const POLL_MS: u64 = 100;
const FILL_S: u64 = 5;
const HEARTBEAT_S: u64 = 30;
const ROLL_BYTES: u64 = 8 << 20;
/// Older window files kept: `windows.jsonl.1` (newest) to `windows.jsonl.<WINDOW_GENERATIONS>`.
const WINDOW_GENERATIONS: u32 = 4;
const CONSOLE_ROLL_BYTES: u64 = 16 << 20;
/// Candidate console hosts a window record lists, nearest to the window first kept; the rest are counted.
const WINDOW_CONSOLES: usize = 16;
const CONSOLE_CMDLINE: usize = 300;
/// Console observations in this interval ending at a console or terminal window observation are candidates.
const CONSOLE_LOOKBACK: u64 = 10 * TICKS_PER_SEC;
/// The same window shown again within this is not recorded again.
const REPEAT: Duration = Duration::from_secs(2);
/// Window classes that are menus, tooltips, shadows and input helpers: shown constantly, never a program's window.
const NOISE: [&str; 9] = [
    "tooltips_class32",
    "SysShadow",
    "#32768",
    "IME",
    "MSCTFIME UI",
    "ForegroundStaging",
    "Xaml_WindowedPopupClass",
    "Windows.UI.Input.InputSite.WindowClass",
    "DummyDWMListenerWindow",
];
/// Console and terminal window classes: their captions are kept, and recent consoles are listed with them.
const CONSOLE_CLASSES: [&str; 3] = [
    "ConsoleWindowClass",
    "CASCADIA_HOSTING_WINDOW_CLASS",
    "PseudoConsoleWindow",
];
const TERMINAL_IMAGES: [&str; 3] = ["windowsterminal.exe", "openconsole.exe", "conhost.exe"];

struct Shared {
    table: Mutex<Table>,
    /// (observation clocks, host, client); elapsed age bounds retention, recorded time bounds window selection.
    consoles: Mutex<VecDeque<(ShowTime, Proc, Option<Proc>)>>,
    shown: Mutex<HashMap<usize, ShowTime>>,
    log: Mutex<Log>,
    log_consoles: bool,
    me: u32,
    me_start: u64,
}

static SHARED: OnceLock<Shared> = OnceLock::new();

struct Log {
    dir: PathBuf,
    windows: u64,
    consoles: u64,
    errors: u64,
    last_error: Option<String>,
}

impl Log {
    fn error(&mut self, path: &Path, error: &std::io::Error) {
        self.errors += 1;
        self.last_error = Some(format!("{}: {error}", path.display()));
    }

    /// Appends a line to `name` (.jsonl), first rolling it when it is over `roll` bytes: `name.<keep-1>` moves to
    /// `name.<keep>` (replacing it), and so on down, then `name` to `name.1`.
    fn write(&mut self, name: &str, roll: u64, keep: u32, line: &str) {
        let path = self.dir.join(name);
        let res = (|| {
            let open = || {
                OpenOptions::new()
                    .create(true)
                    .read(true)
                    .append(true)
                    .open(&path)
            };
            let mut file = open()?;
            let length = file.metadata()?.len();
            if length != 0 {
                file.seek(SeekFrom::End(-1))?;
                let mut tail = [0];
                file.read_exact(&mut tail)?;
                if tail[0] != b'\n' {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "existing log has an incomplete record append",
                    ));
                }
            }
            if length > roll {
                drop(file);
                roll_files(&self.dir, name, keep)?;
                file = open()?;
            }
            file.write_all(format!("{line}\n").as_bytes())
        })();
        if let Err(e) = res {
            self.error(&path, &e);
        }
    }
}

/// Shifts `name.1`..`name.<keep-1>` up by one (the oldest replaced) and moves `name` to `name.1`.
fn roll_files(dir: &Path, name: &str, keep: u32) -> std::io::Result<()> {
    for k in (1..keep.max(1)).rev() {
        let from = dir.join(format!("{name}.{k}"));
        if from.try_exists()? {
            let to = dir.join(format!("{name}.{}", k + 1));
            fs::rename(&from, &to)?;
        }
    }
    let first = dir.join(format!("{name}.1"));
    fs::rename(dir.join(name), &first)
}

/// The window record's console list: the `limit` candidates observed nearest to the window, oldest first, and how
/// many candidates were left out.
fn nearest<T>(candidates: Vec<T>, limit: usize) -> (Vec<T>, usize) {
    let omitted = candidates.len().saturating_sub(limit);
    (candidates.into_iter().skip(omitted).collect(), omitted)
}

fn now() -> u64 {
    let mut ft = FileTime::default();
    // SAFETY: writes one FILETIME.
    unsafe { GetSystemTimeAsFileTime(&mut ft) };
    ft.ticks()
}

fn home() -> PathBuf {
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

/// One poll: new processes go into the table, and each new console host is kept with its client (and written,
/// with `--consoles`). With `named` (a toolhelp snapshot), processes not yet named are named from it.
fn poll(s: &Shared, named: Option<&HashMap<u32, (u32, String)>>, baseline: bool) {
    let list = match pids() {
        Ok(list) => list,
        Err(error) => {
            let mut log = s.log.lock().unwrap_or_else(|e| e.into_inner());
            log.errors += 1;
            log.last_error = Some(format!("process enumeration: {error}"));
            return; // An unavailable observation supplies no evidence of process exits.
        }
    };
    let t = ShowTime {
        wall: now(),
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

#[derive(Clone, Copy)]
struct ShowTime {
    wall: u64,
    elapsed: Instant,
}

/// Retains console samples; output selection separately checks recorded observation and birth times.
fn remember_console(
    consoles: &mut VecDeque<(ShowTime, Proc, Option<Proc>)>,
    observation: (ShowTime, Proc, Option<Proc>),
) {
    let time = observation.0;
    consoles.push_back(observation);
    while consoles.front().is_some_and(|c| {
        time.elapsed.saturating_duration_since(c.0.elapsed)
            > Duration::from_secs(CONSOLE_LOOKBACK / TICKS_PER_SEC)
    }) {
        consoles.pop_front();
    }
}

fn record_show(shown: &mut HashMap<usize, ShowTime>, window: usize, time: ShowTime) -> bool {
    if shown
        .get(&window)
        .is_some_and(|w| time.elapsed.saturating_duration_since(w.elapsed) < REPEAT)
    {
        return false;
    }
    shown.insert(window, time);
    if shown.len() > 4096 {
        shown.retain(|_, w| time.elapsed.saturating_duration_since(w.elapsed) < REPEAT);
    }
    true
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
        wall: now(),
        elapsed: Instant::now(),
    };
    {
        let mut shown = s.shown.lock().unwrap_or_else(|e| e.into_inner());
        if !record_show(&mut shown, hwnd as usize, t) {
            return;
        }
    }
    record_window(s, hwnd, pid, class, t.wall);
}

/// Read the owner on every event, even when the cache has this PID. Recheck the window after the process read;
/// neither a changed owner nor an unreadable generation may inherit a cached image or ancestry.
fn window_owner(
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

/// Bound the discovery sample on both sides. Unknown host birth remains unknown; a known future birth cannot
/// describe prior context even if the earlier PID-list sample made discovery appear earlier.
fn in_console_lookback(observed_at: u64, host_started: u64, window_at: u64) -> bool {
    observed_at <= window_at
        && window_at - observed_at <= CONSOLE_LOOKBACK
        && (host_started == 0 || host_started <= window_at)
}

fn record_window(s: &Shared, hwnd: Hwnd, pid: u32, class: String, t: u64) {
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
    let consoleish =
        CONSOLE_CLASSES.contains(&class.as_str()) || TERMINAL_IMAGES.contains(&image.as_str());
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
        js(&class),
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
    log.windows += 1;
    log.write("windows.jsonl", ROLL_BYTES, WINDOW_GENERATIONS, &line);
}

struct Costs {
    polls: u64,
    poll_us: u128,
    fills: u64,
    fill_us: u128,
}

fn own_start_time() -> u64 {
    let (mut c, mut e, mut k, mut u) = Default::default();
    // SAFETY: GetCurrentProcess returns the current process pseudo-handle; GetProcessTimes writes four FILETIMEs.
    if unsafe { GetProcessTimes(GetCurrentProcess(), &mut c, &mut e, &mut k, &mut u) } != 0 {
        c.ticks()
    } else {
        0
    }
}

fn heartbeat(s: &Shared, dir: &Path, started: u64, c: &Costs) {
    let tracked = s
        .table
        .lock()
        .map(|t| t.alive.len() + t.dead.len())
        .unwrap_or(0);
    let log = s.log.lock().unwrap_or_else(|e| e.into_inner());
    let body = format!(
        "{{\"pid\":{},\"start\":\"{}\",\"started\":{},\"at\":{},\"polls\":{},\"poll_us_avg\":{},\"fills\":{},\"fill_us_avg\":{},\"tracked\":{},\"windows\":{},\"consoles\":{},\"consoles_written\":{},\"write_errors\":{},\"last_error\":{}}}\n",
        s.me,
        s.me_start,
        js(&iso(started)),
        js(&iso(now())),
        c.polls,
        c.poll_us / u128::from(c.polls.max(1)),
        c.fills,
        c.fill_us / u128::from(c.fills.max(1)),
        tracked,
        log.windows,
        log.consoles,
        s.log_consoles,
        log.errors,
        js_opt(log.last_error.as_deref())
    );
    drop(log);
    let tmp = dir.join("state.json.tmp");
    let path = dir.join("state.json");
    let result = fs::write(&tmp, body).and_then(|()| fs::rename(&tmp, &path));
    if let Err(error) = result {
        let mut log = s.log.lock().unwrap_or_else(|e| e.into_inner());
        log.error(&path, &error);
        if let Err(cleanup) = fs::remove_file(&tmp)
            && cleanup.kind() != std::io::ErrorKind::NotFound
        {
            log.error(&tmp, &cleanup);
        }
    }
}

/// The resident polling participant's cadence, cost and publication progress.
struct Polling {
    poll_ms: u64,
    costs: Costs,
    fill: Instant,
    beat: Option<Instant>,
}

impl Polling {
    fn new(poll_ms: u64) -> Self {
        Self {
            poll_ms,
            costs: Costs {
                polls: 0,
                poll_us: 0,
                fills: 0,
                fill_us: 0,
            },
            fill: Instant::now(),
            beat: None,
        }
    }

    fn heartbeat_due(&self, now: Instant) -> bool {
        match self.beat {
            None => true,
            Some(last) => now.saturating_duration_since(last) >= Duration::from_secs(HEARTBEAT_S),
        }
    }

    fn mark_heartbeat(&mut self, now: Instant) {
        self.beat = Some(now);
    }

    fn run(mut self, shared: &Shared, dir: &Path, started: u64) {
        loop {
            let t0 = Instant::now();
            if self.fill.elapsed() >= Duration::from_secs(FILL_S) {
                poll(shared, Some(&snapshot()), false);
                self.costs.fills += 1;
                self.costs.fill_us += t0.elapsed().as_micros();
                self.fill = Instant::now();
            } else {
                poll(shared, None, false);
                self.costs.polls += 1;
                self.costs.poll_us += t0.elapsed().as_micros();
            }
            let beat_now = Instant::now();
            if self.heartbeat_due(beat_now) {
                heartbeat(shared, dir, started, &self.costs);
                self.mark_heartbeat(beat_now);
            }
            std::thread::sleep(Duration::from_millis(self.poll_ms).saturating_sub(t0.elapsed()));
        }
    }
}

fn run(poll_ms: u64, log_consoles: bool) -> i32 {
    let dir = home();
    if let Err(e) = fs::create_dir_all(&dir) {
        eprintln!("winwatch: cannot make {}: {e}", dir.display());
        return 1;
    }
    let _lock = match single_instance(&dir) {
        Ok(Some(lock)) => lock,
        Ok(None) => {
            println!("{} another winwatch holds the lock; exiting", iso(now()));
            return 0;
        }
        Err(error) => {
            eprintln!("winwatch: {}: {error}", dir.join("winwatch.lock").display());
            return 1;
        }
    };
    let shared = Shared {
        table: Mutex::new(Table::default()),
        consoles: Mutex::new(VecDeque::new()),
        shown: Mutex::new(HashMap::new()),
        log: Mutex::new(Log {
            dir: dir.clone(),
            windows: 0,
            consoles: 0,
            errors: 0,
            last_error: None,
        }),
        log_consoles,
        // SAFETY: no arguments.
        me: unsafe { GetCurrentProcessId() },
        me_start: own_start_time(),
    };
    if SHARED.set(shared).is_err() {
        return 1;
    }
    let s = SHARED.get().expect("set");
    let started = now();
    poll(s, Some(&snapshot()), true);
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
    let polling_exited = Arc::new(AtomicBool::new(false));
    let polling_exited_bg = Arc::clone(&polling_exited);
    let poller = std::thread::spawn(move || {
        struct ExitSignal {
            main_tid: u32,
            exited: Arc<AtomicBool>,
        }
        impl Drop for ExitSignal {
            fn drop(&mut self) {
                self.exited.store(true, Ordering::SeqCst);
                // SAFETY: posts WM_QUIT to wake the main thread's message loop if polling exits or panics.
                unsafe {
                    PostThreadMessageW(self.main_tid, WM_QUIT, 0, 0);
                }
            }
        }
        let _signal = ExitSignal {
            main_tid,
            exited: polling_exited_bg,
        };
        Polling::new(poll_ms).run(s, &dir, started);
    });
    println!(
        "{} winwatch {} recording to {}",
        iso(now()),
        s.me,
        home().display()
    );
    if polling_exited.load(Ordering::SeqCst) {
        let _ = poller.join();
        eprintln!("winwatch: polling thread exited unexpectedly");
        return 1;
    }
    unsafe {
        while GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0) > 0 {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
            if polling_exited.load(Ordering::SeqCst) {
                break;
            }
        }
    }
    if polling_exited.load(Ordering::SeqCst) || poller.is_finished() {
        let _ = poller.join();
        eprintln!("winwatch: polling thread exited unexpectedly");
        return 1;
    }
    0
}

/// The top-level `"at"` timestamp string of a JSON record line.
fn line_at(line: &str) -> Option<String> {
    let value = winwatch::process_starts::parse_json(line).ok()?;
    value.get("at")?.as_str().map(str::to_owned)
}

fn record_file_identity(file: &File) -> std::io::Result<(u32, u32, u32)> {
    ffi::file_identity(file)
}

fn record_read_error(path: &Path, error: std::io::Error) -> std::io::Error {
    std::io::Error::new(error.kind(), format!("{}: {error}", path.display()))
}


fn recent_from(
    dir: &Path,
    at: u64,
    minutes: u64,
    consoles: bool,
    mut emit: impl FnMut(&str),
) -> std::io::Result<(usize, String)> {
    let span = minutes.saturating_mul(60).saturating_mul(TICKS_PER_SEC);
    let since = iso(at.saturating_sub(span));
    let until = iso(at);
    let mut n = 0;
    let mut files: Vec<String> = (1..=WINDOW_GENERATIONS)
        .rev()
        .map(|k| format!("windows.jsonl.{k}"))
        .collect();
    files.push("windows.jsonl".into());
    if consoles {
        files.extend(["consoles.jsonl.1".into(), "consoles.jsonl".into()]);
    }
    // Keep every opened generation alive while collecting and reading the set.
    // Normal File opens still allow the recorder's rename/delete operations.
    let mut retained = Vec::new();
    for name in files {
        let path = dir.join(name);
        let entry = match File::open(&path) {
            Ok(file) => {
                let identity = record_file_identity(&file)
                    .map_err(|error| record_read_error(&path, error))?;
                Some((file, identity))
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
            Err(error) => return Err(record_read_error(&path, error)),
        };
        retained.push((path, entry));
    }
    for (path, entry) in &mut retained {
        let Some((file, _)) = entry else { continue };
        let mut body = String::new();
        file.read_to_string(&mut body)
            .map_err(|error| record_read_error(path, error))?;
        // The append writer terminates each record with a newline. A reader can catch an unfinished write.
        if !body.is_empty() && !body.ends_with('\n') {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                format!(
                    "{}: incomplete record append; retry after the writer finishes",
                    path.display()
                ),
            ));
        }
        for line in body.lines() {
            if line_at(line)
                .as_deref()
                .is_some_and(|a| a >= since.as_str() && a <= until.as_str())
            {
                emit(line);
                n += 1;
            }
        }
    }
    for (path, entry) in &retained {
        let current = match File::open(path) {
            Ok(file) => Some(record_file_identity(&file).map_err(|e| record_read_error(path, e))?),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
            Err(error) => return Err(record_read_error(path, error)),
        };
        if current != entry.as_ref().map(|(_, identity)| *identity) {
            return Err(std::io::Error::other(
                "retained record files changed during read; retry after rotation",
            ));
        }
    }
    Ok((n, since))
}

fn recent(minutes: u64, consoles: bool) -> i32 {
    let (n, since) = match recent_from(&home(), now(), minutes, consoles, |line| println!("{line}"))
    {
        Ok(result) => result,
        Err(error) => {
            eprintln!("winwatch: {error}");
            return 1;
        }
    };
    eprintln!("winwatch: {n} record(s) since {since}");
    0
}

fn status() -> i32 {
    match fs::read_to_string(home().join("state.json")) {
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

const USAGE: &str = "usage: winwatch run [--poll-ms N] [--consoles] | recent [--minutes N] [--consoles] | status | processes --image NAME [--json]";

#[derive(Debug, PartialEq)]
enum Action {
    Run { poll_ms: u64, consoles: bool },
    Recent { minutes: u64, consoles: bool },
    Status,
    Processes,
}

fn parse_options(args: &[String]) -> Result<Action, String> {
    let (verb, tail) = args.split_first().ok_or(USAGE)?;
    if verb == "processes" {
        // This command's parser checks its own selector/options before collecting anything.
        return Ok(Action::Processes);
    }
    if verb == "status" && tail.is_empty() {
        return Ok(Action::Status);
    }
    let numeric_flag = match verb.as_str() {
        "run" => "--poll-ms",
        "recent" => "--minutes",
        _ => return Err(USAGE.into()),
    };
    let mut number = None;
    let mut consoles = false;
    let mut tail = tail.iter();
    while let Some(arg) = tail.next() {
        if arg == "--consoles" && !consoles {
            consoles = true;
        } else if arg == numeric_flag && number.is_none() {
            let value = tail
                .next()
                .ok_or_else(|| format!("{numeric_flag} requires an unsigned integer"))?;
            number = Some(
                value
                    .parse::<u64>()
                    .map_err(|_| format!("{numeric_flag} requires an unsigned integer"))?,
            );
        } else {
            return Err(format!("unexpected or repeated option: {arg}"));
        }
    }
    Ok(if verb == "run" {
        Action::Run {
            poll_ms: number.unwrap_or(POLL_MS).clamp(20, 5000),
            consoles,
        }
    } else {
        Action::Recent {
            minutes: number.unwrap_or(60),
            consoles,
        }
    })
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let action = match parse_options(&args) {
        Ok(action) => action,
        Err(error) => {
            eprintln!("winwatch: {error}");
            std::process::exit(2);
        }
    };
    let code = match action {
        Action::Run { poll_ms, consoles } => run(poll_ms, consoles),
        Action::Recent { minutes, consoles } => recent(minutes, consoles),
        Action::Status => status(),
        Action::Processes => census::run(&args[1..]),
    };
    std::process::exit(code);
}

#[cfg(test)]
mod tests {

    #[test]
    fn recorder_append_refuses_to_join_an_unfinished_tail() {
        for (name, other) in [
            ("windows.jsonl", "consoles.jsonl"),
            ("consoles.jsonl", "windows.jsonl"),
        ] {
            let fixture = Fixture::new(&format!("unfinished-append-{name}"));
            let path = fixture.0.join(name);
            let partial =
                "{\"at\":\"1970-01-01T00:30:00.000Z\",\"owner\":{\"cmdline\":\"authored-marker";
            fs::write(&path, partial).unwrap();
            let mut log = fixture.log();
            log.write(name, u64::MAX, 4, "{\"id\":\"next\"}");
            assert_eq!(log.errors, 1, "an unfinished append must be reported");
            assert!(
                log.last_error
                    .as_deref()
                    .unwrap()
                    .contains("incomplete record append")
            );
            assert_eq!(
                fs::read_to_string(&path).unwrap(),
                partial,
                "do not join a new record onto the unfinished tail"
            );
            log.write(other, u64::MAX, 1, "{\"id\":\"other-stream\"}");
            assert_eq!(
                log.errors, 1,
                "an independent healthy stream must keep working"
            );
            assert_eq!(
                fs::read_to_string(fixture.0.join(other)).unwrap(),
                "{\"id\":\"other-stream\"}\n"
            );
        }
    }

    #[test]
    fn recorder_append_checks_completion_before_rotation() {
        let fixture = Fixture::new("unfinished-before-roll");
        let name = "windows.jsonl";
        let partial = "{\"at\":\"1970-01-01T00:30:00.000Z\",\"unfinished\":";
        fs::write(fixture.0.join(name), partial).unwrap();
        fs::write(fixture.0.join("windows.jsonl.1"), "retained-one\n").unwrap();
        fs::write(fixture.0.join("windows.jsonl.2"), "retained-two\n").unwrap();
        let mut log = fixture.log();
        log.write(name, 1, 2, "{\"id\":\"next\"}");
        assert_eq!(
            log.errors, 1,
            "rotation must not conceal an unfinished append"
        );
        assert_eq!(fs::read_to_string(fixture.0.join(name)).unwrap(), partial);
        assert_eq!(
            fs::read_to_string(fixture.0.join("windows.jsonl.1")).unwrap(),
            "retained-one\n"
        );
        assert_eq!(
            fs::read_to_string(fixture.0.join("windows.jsonl.2")).unwrap(),
            "retained-two\n"
        );
    }

    #[test]
    fn recorder_append_keeps_completed_empty_lf_crlf_and_rotation_behavior() {
        for initial in ["", "first\n", "first\r\n"] {
            let fixture = Fixture::new("completed-append");
            let path = fixture.0.join("windows.jsonl");
            fs::write(&path, initial).unwrap();
            let mut log = fixture.log();
            log.write("windows.jsonl", u64::MAX, 4, "next");
            assert_eq!(log.errors, 0);
            assert_eq!(
                fs::read_to_string(&path).unwrap(),
                format!("{initial}next\n")
            );
            log.write("windows.jsonl", 1, 4, "after-roll");
            assert_eq!(log.errors, 0);
            assert_eq!(fs::read_to_string(&path).unwrap(), "after-roll\n");
            assert_eq!(
                fs::read_to_string(fixture.0.join("windows.jsonl.1")).unwrap(),
                format!("{initial}next\n")
            );
        }
    }

    fn completion_read(dir: &Path, emit: impl FnMut(&str)) -> std::io::Result<(usize, String)> {
        recent_from(
            dir,
            record::UNIX_EPOCH_TICKS + 3_600 * TICKS_PER_SEC,
            60,
            true,
            emit,
        )
    }

    #[test]
    fn recent_refuses_rotation_during_a_retained_history_read() {
        for (name, keep) in [("windows.jsonl", WINDOW_GENERATIONS), ("consoles.jsonl", 1)] {
            let fixture = Fixture::new(&format!("recent-rotation-{name}"));
            let row = |id: u32| format!("{{\"at\":\"1970-01-01T00:30:00.000Z\",\"id\":{id}}}\n");
            for k in 1..=keep {
                fs::write(fixture.0.join(format!("{name}.{k}")), row(k)).unwrap();
            }
            fs::write(fixture.0.join(name), row(0)).unwrap();
            let mut rotated = false;
            let result = completion_read(&fixture.0, |_| {
                if !rotated {
                    roll_files(&fixture.0, name, keep).unwrap();
                    fs::write(
                        fixture.0.join(name),
                        "{\"at\":\"1970-01-02T00:00:00.000Z\"}\n",
                    )
                    .unwrap();
                    rotated = true;
                }
            });
            assert!(rotated);
            assert!(
                result.is_err(),
                "{name}: rotation cannot be a successful history read"
            );
        }
    }

    #[test]
    fn recent_completion_rejects_truncated_records() {
        let fixture = Fixture::new("recent-partial-record");
        for name in [
            "windows.jsonl",
            "windows.jsonl.1",
            "consoles.jsonl",
            "consoles.jsonl.1",
        ] {
            let path = fixture.0.join(name);
            let partial = "{\"kind\":\"window\",\"at\":\"1970-01-01T00:30:00.000Z\",\"owner\":{\"cmdline\":\"authored-marker";
            fs::write(&path, partial).unwrap();
            let mut emitted = Vec::new();
            let result = completion_read(&fixture.0, |line| emitted.push(line.to_string()));
            assert!(
                result.is_err(),
                "{name}: a partial append must not be a successful read"
            );
            assert!(
                emitted.is_empty(),
                "the incomplete record must not reach consumers"
            );
            assert_eq!(
                fs::read_to_string(&path).unwrap(),
                partial,
                "reading must not repair the writer's file"
            );
            fs::remove_file(path).unwrap();
        }
    }

    #[test]
    fn recent_completion_waits_for_the_append_newline() {
        let fixture = Fixture::new("recent-no-newline");
        let path = fixture.0.join("windows.jsonl");
        let complete_json = "{\"at\":\"1970-01-01T00:30:00.000Z\",\"id\":\"authored\"}";
        fs::write(&path, complete_json).unwrap();
        let result = completion_read(&fixture.0, |_| panic!("an unfinished append was emitted"));
        assert!(
            result.is_err(),
            "a JSON object alone is not an append completion boundary"
        );
        OpenOptions::new()
            .append(true)
            .open(&path)
            .unwrap()
            .write_all(b"\n")
            .unwrap();
        let mut emitted = Vec::new();
        let (count, _) =
            completion_read(&fixture.0, |line| emitted.push(line.to_string())).unwrap();
        assert_eq!(count, 1);
        assert_eq!(emitted, [complete_json]);
    }

    #[test]
    fn recent_completion_accepts_empty_files_and_completed_lf_or_crlf_records() {
        let fixture = Fixture::new("recent-complete-records");
        for name in ["windows.jsonl.1", "consoles.jsonl.1"] {
            fs::write(fixture.0.join(name), "").unwrap();
        }
        let first = "{\"at\":\"1970-01-01T00:20:00.000Z\",\"id\":\"first\"}";
        let second = "{\"at\":\"1970-01-01T00:30:00.000Z\",\"id\":\"second\"}";
        fs::write(
            fixture.0.join("windows.jsonl"),
            format!("{first}\n{second}\r\n"),
        )
        .unwrap();
        let mut emitted = Vec::new();
        let (count, _) =
            completion_read(&fixture.0, |line| emitted.push(line.to_string())).unwrap();
        assert_eq!(count, 2);
        assert_eq!(emitted, [first, second]);
    }

    fn interval_record(at: u64, marker: &str) -> String {
        format!("{{\"at\":{},\"id\":{}}}", js(&iso(at)), js(marker))
    }

    #[test]
    fn recent_interval_zero_and_oversized_requests_exclude_future_records() {
        let fixture = Fixture::new("recent-future-bounds");
        let at = record::UNIX_EPOCH_TICKS + 3_600 * TICKS_PER_SEC;
        let current = interval_record(at, "current");
        let future = interval_record(at + TICKS_PER_SEC, "future");
        for name in [
            "windows.jsonl.1",
            "windows.jsonl",
            "consoles.jsonl.1",
            "consoles.jsonl",
        ] {
            fs::write(fixture.0.join(name), format!("{current}\n{future}\n")).unwrap();
        }
        for minutes in [0, 60, u64::MAX] {
            let mut emitted = Vec::new();
            let (count, _) = recent_from(&fixture.0, at, minutes, true, |line| {
                emitted.push(line.to_string())
            })
            .unwrap();
            assert_eq!(
                emitted,
                vec![current.clone(); 4],
                "the upper bound also applies with minutes={minutes}"
            );
            assert_eq!(count, 4);
        }
    }

    #[test]
    fn recent_interval_keeps_both_utc_endpoints() {
        let fixture = Fixture::new("recent-inclusive-bounds");
        let at = record::UNIX_EPOCH_TICKS + 3_600 * TICKS_PER_SEC;
        let since = at - 60 * TICKS_PER_SEC;
        let expired = interval_record(since - TICKS_PER_SEC / 1_000, "expired");
        let lower = interval_record(since, "lower");
        let upper = interval_record(at, "upper");
        fs::write(
            fixture.0.join("windows.jsonl"),
            format!("{expired}\n{lower}\n{upper}\n"),
        )
        .unwrap();
        let mut emitted = Vec::new();
        let (count, _) = recent_from(&fixture.0, at, 1, false, |line| {
            emitted.push(line.to_string())
        })
        .unwrap();
        assert_eq!(emitted, [lower, upper]);
        assert_eq!(count, 2);
    }

    fn cache_sample(pid: u32, wall: u64, elapsed: Instant) -> (ShowTime, Proc, Option<Proc>) {
        (
            ShowTime { wall, elapsed },
            Proc {
                pid,
                ppid: 0,
                start: 0,
                image: "conhost.exe".into(),
                path: None,
                cmdline: None,
                seen: wall,
                gone: None,
            },
            None,
        )
    }

    #[test]
    fn console_cache_expires_elapsed_samples_after_a_backward_utc_jump() {
        use super::*;
        let elapsed = Instant::now();
        let mut queue = VecDeque::new();
        remember_console(&mut queue, cache_sample(1, 100 * TICKS_PER_SEC, elapsed));
        for second in 1..=30 {
            remember_console(
                &mut queue,
                cache_sample(
                    second + 1,
                    u64::from(second) * TICKS_PER_SEC,
                    elapsed + Duration::from_secs(second.into()),
                ),
            );
        }
        assert_eq!(
            queue.len(),
            11,
            "future UTC at the front must not pin expired samples"
        );
        assert_eq!(queue.front().unwrap().1.pid, 21);
    }

    #[test]
    fn console_cache_preserves_recent_context_across_a_forward_jump_and_correction() {
        use super::*;
        let elapsed = Instant::now();
        let mut queue = VecDeque::new();
        remember_console(&mut queue, cache_sample(1, 100 * TICKS_PER_SEC, elapsed));
        remember_console(
            &mut queue,
            cache_sample(2, 10_000 * TICKS_PER_SEC, elapsed + Duration::from_secs(1)),
        );
        // The clock is corrected before this window. Its recorded interval still selects only sample 1.
        let selected: Vec<_> = queue
            .iter()
            .filter(|c| in_console_lookback(c.0.wall, c.1.start, 102 * TICKS_PER_SEC))
            .map(|c| c.1.pid)
            .collect();
        assert_eq!(
            selected,
            [1],
            "elapsed-live context must survive the temporary forward jump"
        );
    }

    #[test]
    fn console_cache_keeps_the_inclusive_elapsed_boundary_and_metadata() {
        use super::*;
        let elapsed = Instant::now();
        let mut queue = VecDeque::new();
        let original = cache_sample(1, 100 * TICKS_PER_SEC, elapsed);
        let host = original.1.clone();
        remember_console(&mut queue, original);
        remember_console(
            &mut queue,
            cache_sample(2, 110 * TICKS_PER_SEC, elapsed + Duration::from_secs(10)),
        );
        assert_eq!(queue.len(), 2);
        assert_eq!(queue.front().unwrap().1, host);
        remember_console(
            &mut queue,
            cache_sample(
                3,
                110 * TICKS_PER_SEC + 1,
                elapsed + Duration::from_secs(10) + Duration::from_nanos(100),
            ),
        );
        assert_eq!(queue.iter().map(|c| c.1.pid).collect::<Vec<_>>(), [2, 3]);
    }
    #[test]
    fn repeated_windows_ignore_forward_and_backward_wall_clock_jumps() {
        use super::*;
        let start = Instant::now();
        let initial = ShowTime {
            wall: 100 * TICKS_PER_SEC,
            elapsed: start,
        };
        let mut forward = HashMap::new();
        assert!(record_show(&mut forward, 1, initial));
        assert!(
            !record_show(
                &mut forward,
                1,
                ShowTime {
                    wall: 1000 * TICKS_PER_SEC,
                    elapsed: start + Duration::from_secs(1),
                }
            ),
            "a wall-clock jump must not shorten the repeat interval"
        );
        let mut backward = HashMap::new();
        assert!(record_show(&mut backward, 2, initial));
        assert!(
            record_show(
                &mut backward,
                2,
                ShowTime {
                    wall: 90 * TICKS_PER_SEC,
                    elapsed: start + Duration::from_secs(3),
                }
            ),
            "a wall-clock rollback must not suppress a later event"
        );
    }
    use super::*;

    struct Fixture(PathBuf);

    impl Fixture {
        fn new(name: &str) -> Self {
            let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("target")
                .join(format!("recording-{name}-{}", std::process::id()));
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
            }
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.0).unwrap();
        }
    }

    #[test]
    fn recording_reports_rotation_failure_and_preserves_the_previous_archive() {
        use std::os::windows::fs::OpenOptionsExt;
        let fixture = Fixture::new("rotation-error");
        let source = fixture.0.join("windows.jsonl");
        let archive = fixture.0.join("windows.jsonl.1");
        fs::write(&source, "current record\n").unwrap();
        fs::write(&archive, "retained archive\n").unwrap();
        let held = OpenOptions::new()
            .read(true)
            .share_mode(1)
            .open(&source)
            .unwrap();
        let mut log = fixture.log();
        log.write("windows.jsonl", 1, 1, "new record");
        assert!(
            log.errors > 0,
            "failed rotation must reach the heartbeat error state"
        );
        assert_eq!(fs::read_to_string(&archive).unwrap(), "retained archive\n");
        assert_eq!(fs::read_to_string(&source).unwrap(), "current record\n");
        drop(held);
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
            me: std::process::id(),
            me_start: own_start_time(),
        };
        heartbeat(
            &shared,
            &fixture.0,
            now(),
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
        assert!(!fixture.0.join("state.json.tmp").exists());
    }

    #[test]
    fn polling_new_schedules_immediate_heartbeat_without_instant_underflow() {
        let mut polling = Polling::new(100);
        assert!(polling.beat.is_none());
        let t0 = Instant::now();
        assert!(polling.heartbeat_due(t0));
        polling.mark_heartbeat(t0);
        assert!(!polling.heartbeat_due(t0));
        assert!(!polling.heartbeat_due(t0 + Duration::from_secs(HEARTBEAT_S - 1)));
        assert!(polling.heartbeat_due(t0 + Duration::from_secs(HEARTBEAT_S)));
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
            me: std::process::id(),
            me_start: start,
        };
        heartbeat(
            &shared,
            &fixture.0,
            now(),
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
    fn a_window_record_keeps_the_nearest_consoles_and_counts_the_rest() {
        assert_eq!(nearest((1..=20).collect(), 16), ((5..=20).collect(), 4));
        assert_eq!(nearest(vec![1, 2], 16), (vec![1, 2], 0));
        assert_eq!(nearest(Vec::<u8>::new(), 16), (vec![], 0));
    }

    #[test]
    fn rolling_keeps_the_newest_generations_and_drops_the_oldest() {
        let dir = std::env::temp_dir().join(format!("winwatch-roll-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let read = |n: &str| fs::read_to_string(dir.join(n)).ok();
        for round in 1..=6 {
            fs::write(dir.join("w.jsonl"), format!("{round}")).unwrap();
            roll_files(&dir, "w.jsonl", 4).unwrap();
        }
        assert_eq!(read("w.jsonl"), None);
        assert_eq!(read("w.jsonl.1").as_deref(), Some("6"));
        assert_eq!(read("w.jsonl.4").as_deref(), Some("3"));
        assert_eq!(read("w.jsonl.5"), None);
        fs::write(dir.join("c.jsonl"), "a").unwrap();
        roll_files(&dir, "c.jsonl", 1).unwrap();
        fs::write(dir.join("c.jsonl"), "b").unwrap();
        roll_files(&dir, "c.jsonl", 1).unwrap();
        assert_eq!(read("c.jsonl.1").as_deref(), Some("b"));
        assert_eq!(read("c.jsonl.2"), None);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn recent_reads_owned_records_for_ordinary_boundary_and_oversized_requests() {
        let root = std::env::current_exe()
            .unwrap()
            .parent()
            .unwrap()
            .join("winwatch-reader-fixtures")
            .join(format!(
                "{}-{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
        fs::create_dir_all(&root).unwrap();
        let expired = r#"{"at":"1970-01-01T01:59:59.999Z","id":"expired-window"}"#;
        let boundary = r#"{"at":"1970-01-01T02:00:00.000Z","id":"boundary-window"}"#;
        let recent = r#"{"at":"1970-01-01T02:59:59.999Z","id":"recent-window"}"#;
        let old_console = r#"{"at":"1970-01-01T01:00:00.000Z","id":"old-console"}"#;
        let recent_console = r#"{"at":"1970-01-01T02:30:00.000Z","id":"recent-console"}"#;
        fs::write(
            root.join("windows.jsonl.1"),
            format!("{expired}\n{boundary}\n"),
        )
        .unwrap();
        fs::write(root.join("windows.jsonl"), format!("{recent}\n")).unwrap();
        fs::write(root.join("consoles.jsonl.1"), format!("{old_console}\n")).unwrap();
        fs::write(root.join("consoles.jsonl"), format!("{recent_console}\n")).unwrap();
        println!("retained synthetic reader fixture: {}", root.display());
        let at = record::UNIX_EPOCH_TICKS + 180 * 60 * TICKS_PER_SEC;
        for (label, minutes, consoles, expected) in [
            ("ordinary60", 60, false, vec![boundary, recent]),
            ("zero", 0, false, vec![]),
            (
                "last_safe_product",
                30_744_573_456,
                false,
                vec![expired, boundary, recent],
            ),
            (
                "first_overflow_product",
                30_744_573_457,
                false,
                vec![expired, boundary, recent],
            ),
            (
                "observed_witness",
                1_u64 << 55,
                false,
                vec![expired, boundary, recent],
            ),
            ("maximum", u64::MAX, false, vec![expired, boundary, recent]),
            (
                "ordinary_consoles",
                60,
                true,
                vec![boundary, recent, recent_console],
            ),
            (
                "oversized_consoles",
                u64::MAX,
                true,
                vec![expired, boundary, recent, old_console, recent_console],
            ),
        ] {
            let mut lines = Vec::new();
            let (count, since) = recent_from(&root, at, minutes, consoles, |line| {
                lines.push(line.to_owned())
            })
            .unwrap();
            fs::write(root.join(format!("{label}-output.txt")), lines.join("\n")).unwrap();
            fs::write(root.join(format!("{label}-query.txt")), format!("at={at}\nminutes={minutes}\nconsoles={consoles}\nsince={since}\ncount={count}\n")).unwrap();
            assert_eq!(lines, expected, "{label}");
            assert_eq!(count, expected.len(), "{label}");
        }
    }

    #[test]
    fn a_future_console_observation_is_not_prior_window_context() {
        let window_at = record::UNIX_EPOCH_TICKS + 30 * TICKS_PER_SEC;
        assert!(!in_console_lookback(window_at + 1, 0, window_at));
    }

    #[test]
    fn console_context_respects_interval_boundaries_and_known_birth() {
        let window = record::UNIX_EPOCH_TICKS + 30 * TICKS_PER_SEC;
        for (label, observed, started, window, expected) in [
            ("preceding", window - 1, window - 2, window, true),
            (
                "old birth with recent observation",
                window - 1,
                record::UNIX_EPOCH_TICKS,
                window,
                true,
            ),
            (
                "lower boundary",
                window - CONSOLE_LOOKBACK,
                window - CONSOLE_LOOKBACK,
                window,
                true,
            ),
            ("window boundary", window, window, window, true),
            ("expired", window - CONSOLE_LOOKBACK - 1, 0, window, false),
            ("future observation", window + 1, window - 2, window, false),
            ("future birth", window - 1, window + 1, window, false),
            ("unknown birth", window - 1, 0, window, true),
            ("zero boundary", 0, 0, 0, true),
            ("maximum boundary", u64::MAX, 0, u64::MAX, true),
            (
                "maximum lower boundary",
                u64::MAX - CONSOLE_LOOKBACK,
                0,
                u64::MAX,
                true,
            ),
            (
                "maximum future observation",
                u64::MAX,
                0,
                u64::MAX - 1,
                false,
            ),
        ] {
            assert_eq!(
                in_console_lookback(observed, started, window),
                expected,
                "{label}"
            );
        }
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
        let owner = window_owner(&mut table, pid, now(), &mut read_process, &mut || pid).unwrap();
        let actual = read_process(pid);
        assert_eq!(owner.start, actual.start);
        assert_eq!(owner.path, actual.path);
        assert_eq!(owner.ppid, actual.ppid.unwrap());
        assert_ne!(owner.image, "chrome.exe");
        assert_eq!(actual.exit, Some(0));
    }

    #[test]
    fn line_at_reads_the_record_time() {
        let l = format!(
            "{{\"kind\":\"window\",\"at\":{},\"x\":1}}",
            js(&iso(record::UNIX_EPOCH_TICKS))
        );
        assert_eq!(line_at(&l).as_deref(), Some("1970-01-01T00:00:00.000Z"));
    }

    #[test]
    fn line_at_parses_reordered_keys_and_escaped_strings() {
        let reordered_with_nested = r#"{"consoles":[{"at":"1999-01-01T00:00:00.000Z"}],"owner":{"at":"1998-01-01T00:00:00.000Z"},"title":"quoted \"at\":\"1997-01-01T00:00:00.000Z\" \\ tail","at" : "2026-10-17T08:30:00.123Z","kind":"window"}"#;
        assert_eq!(
            line_at(reordered_with_nested).as_deref(),
            Some("2026-10-17T08:30:00.123Z")
        );

        let unicode_escaped = r#"{"x":"a\nb","\u0061t":"2026-10-17T08:30:00.123\u005a"}"#;
        assert_eq!(
            line_at(unicode_escaped).as_deref(),
            Some("2026-10-17T08:30:00.123Z")
        );

        // Nested-only, non-string, duplicate-key, and malformed JSON lines return None.
        assert_eq!(
            line_at(r#"{"owner":{"at":"2026-10-17T08:30:00.123Z"}}"#),
            None
        );
        assert_eq!(line_at(r#"{"at":12345}"#), None);
        assert_eq!(
            line_at(r#"{"at":"2026-10-17T08:30:00.123Z","at":"2026-10-17T08:31:00.000Z"}"#),
            None
        );
        assert_eq!(
            line_at("not valid json \"at\":\"2026-10-17T08:30:00.123Z\""),
            None
        );
    }
}
