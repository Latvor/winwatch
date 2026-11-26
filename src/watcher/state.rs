//! Shared daemon state, console lookback cache, debounce window, polling cadence, and owner verification.

use crate::record::TICKS_PER_SEC;
use crate::watcher::daemon::poll;
use crate::watcher::log::{Log, heartbeat};
use crate::watcher::procs::{Info, Proc, Table, snapshot};
use std::collections::{HashMap, VecDeque};
use std::path::Path;
use std::sync::Mutex;
use std::time::{Duration, Instant};

pub(crate) const POLL_MS: u64 = 100;
pub(crate) const FILL_S: u64 = 5;
pub(crate) const HEARTBEAT_S: u64 = 30;
/// Candidate console hosts a window record lists, nearest to the window first kept; the rest are counted.
pub(crate) const WINDOW_CONSOLES: usize = 16;
pub(crate) const CONSOLE_CMDLINE: usize = 300;
/// Console observations in this interval ending at a console or terminal window observation are candidates.
pub(crate) const CONSOLE_LOOKBACK: u64 = 10 * TICKS_PER_SEC;
/// The same window shown again within this is not recorded again.
pub(crate) const REPEAT: Duration = Duration::from_secs(2);
/// Window classes that are menus, tooltips, shadows and input helpers: shown constantly, never a program's window.
pub(crate) const NOISE: [&str; 9] = [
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
pub(crate) const CONSOLE_CLASSES: [&str; 3] = [
    "ConsoleWindowClass",
    "CASCADIA_HOSTING_WINDOW_CLASS",
    "PseudoConsoleWindow",
];
pub(crate) const TERMINAL_IMAGES: [&str; 3] =
    ["windowsterminal.exe", "openconsole.exe", "conhost.exe"];

pub(crate) struct Shared {
    pub(crate) table: Mutex<Table>,
    /// (observation clocks, host, client); elapsed age bounds retention, recorded time bounds window selection.
    pub(crate) consoles: Mutex<VecDeque<(ShowTime, Proc, Option<Proc>)>>,
    pub(crate) shown: Mutex<HashMap<usize, ShowTime>>,
    pub(crate) log: Mutex<Log>,
    pub(crate) log_consoles: bool,
    pub(crate) me: u32,
    pub(crate) me_start: u64,
}

#[derive(Clone, Copy)]
pub(crate) struct ShowTime {
    pub(crate) wall: u64,
    pub(crate) elapsed: Instant,
}

pub(crate) struct Costs {
    pub(crate) polls: u64,
    pub(crate) poll_us: u128,
    pub(crate) fills: u64,
    pub(crate) fill_us: u128,
}

/// The window record's console list: the `limit` candidates observed nearest to the window, oldest first, and how
/// many candidates were left out.
pub(crate) fn nearest<T>(candidates: Vec<T>, limit: usize) -> (Vec<T>, usize) {
    let omitted = candidates.len().saturating_sub(limit);
    (candidates.into_iter().skip(omitted).collect(), omitted)
}

/// Retains console samples; output selection separately checks recorded observation and birth times.
pub(crate) fn remember_console(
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

pub(crate) fn record_show(
    shown: &mut HashMap<usize, ShowTime>,
    window: usize,
    time: ShowTime,
) -> bool {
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

/// Bound the discovery sample on both sides. Unknown host birth remains unknown; a known future birth cannot
/// describe prior context even if the earlier PID-list sample made discovery appear earlier.
pub(crate) fn in_console_lookback(observed_at: u64, host_started: u64, window_at: u64) -> bool {
    observed_at <= window_at
        && window_at - observed_at <= CONSOLE_LOOKBACK
        && (host_started == 0 || host_started <= window_at)
}

/// The resident polling participant's cadence, cost and publication progress.
pub(crate) struct Polling {
    poll_ms: u64,
    costs: Costs,
    fill: Instant,
    beat: Option<Instant>,
}

impl Polling {
    pub(crate) fn new(poll_ms: u64) -> Self {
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

    pub(crate) fn heartbeat_due(&self, now: Instant) -> bool {
        match self.beat {
            None => true,
            Some(last) => now.saturating_duration_since(last) >= Duration::from_secs(HEARTBEAT_S),
        }
    }

    pub(crate) fn mark_heartbeat(&mut self, now: Instant) {
        self.beat = Some(now);
    }

    pub(crate) fn run(mut self, shared: &Shared, dir: &Path, started: u64) {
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::platform::ffi;
    use crate::record;
    use crate::watcher::procs::read_process;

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
    fn a_window_record_keeps_the_nearest_consoles_and_counts_the_rest() {
        assert_eq!(nearest((1..=20).collect(), 16), ((5..=20).collect(), 4));
        assert_eq!(nearest(vec![1, 2], 16), (vec![1, 2], 0));
        assert_eq!(nearest(Vec::<u8>::new(), 16), (vec![], 0));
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
        let owner = window_owner(
            &mut table,
            pid,
            ffi::now_ticks(),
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
}
