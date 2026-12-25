//! Shared daemon state, console lookback cache, debounce window, polling cadence, and owner verification.

use crate::record::TICKS_PER_SEC;
use std::collections::{HashMap, VecDeque};
use std::time::{Duration, Instant};

pub(crate) const POLL_MS: u64 = 100;
pub(crate) const FILL_S: u64 = 5;
pub(crate) const HEARTBEAT_S: u64 = 30;
/// Candidate console hosts a window record lists, nearest to the window first kept; the rest are counted.
pub(crate) const WINDOW_CONSOLES: usize = 16;
/// Hard upper bound on buffered console-host observations during spawn bursts.
pub(crate) const MAX_CONSOLE_CACHE: usize = 1024;
/// Hard upper bound on per-window debounce entries retained in memory.
pub(crate) const MAX_SHOWN_CACHE: usize = 4096;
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
pub(crate) fn remember_console<T>(
    consoles: &mut VecDeque<(ShowTime, T, Option<T>)>,
    observation: (ShowTime, T, Option<T>),
) {
    let time = observation.0;
    consoles.push_back(observation);
    while consoles.len() > MAX_CONSOLE_CACHE
        || consoles.front().is_some_and(|c| {
            time.elapsed.saturating_duration_since(c.0.elapsed)
                > Duration::from_secs(CONSOLE_LOOKBACK / TICKS_PER_SEC)
        })
    {
        consoles.pop_front();
    }
}

/// An HWND can be reused within the repeat interval, even by the same process.
pub(crate) struct LastShow {
    pid: u32,
    class: String,
    elapsed: Instant,
}

pub(crate) fn record_show(
    shown: &mut HashMap<usize, LastShow>,
    window: usize,
    pid: u32,
    class: String,
    time: ShowTime,
    append: impl FnOnce(&str) -> bool,
) -> bool {
    if shown.get(&window).is_some_and(|last| {
        last.pid == pid
            && last.class == class
            && time.elapsed.saturating_duration_since(last.elapsed) < REPEAT
    }) {
        return false;
    }
    if !append(&class) {
        return false;
    }
    shown.insert(
        window,
        LastShow {
            pid,
            class,
            elapsed: time.elapsed,
        },
    );
    if shown.len() > MAX_SHOWN_CACHE {
        shown.retain(|_, w| time.elapsed.saturating_duration_since(w.elapsed) < REPEAT);
        if shown.len() > MAX_SHOWN_CACHE {
            let mut entries: Vec<(usize, Instant)> = shown
                .iter()
                .filter_map(|(&id, t)| (id != window).then_some((id, t.elapsed)))
                .collect();
            entries.sort_unstable_by_key(|&(_, elapsed)| elapsed);
            let excess = shown.len() - MAX_SHOWN_CACHE;
            for (id, _) in entries.into_iter().take(excess) {
                shown.remove(&id);
            }
        }
    }
    true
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
    pub(crate) poll_ms: u64,
    pub(crate) costs: Costs,
    pub(crate) fill: Instant,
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
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::record;
    use crate::watcher::procs::Proc;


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
    fn reused_handle_allows_a_classic_console_alert_after_a_pseudo_console() {
        use crate::zero_window::{Detector, alerts_for_line};

        let start = Instant::now();
        let detector = Detector::default();
        let mut shown = HashMap::new();
        let mut alerts = Vec::new();
        let mut recorded = Vec::new();
        for (ms, class) in [
            (0, "PseudoConsoleWindow"),
            (500, "ConsoleWindowClass"),
            (600, "ConsoleWindowClass"),
        ] {
            let time = ShowTime {
                wall: ms * TICKS_PER_SEC / 1000,
                elapsed: start + Duration::from_millis(ms),
            };
            record_show(&mut shown, 17, 42, class.into(), time, |class| {
                let line = format!(
                    r#"{{"kind":"window","hwnd":"0x11","class":"{class}","owner":{{"pid":42,"image":"pythonw.exe"}}}}"#
                );
                recorded.push(class.to_owned());
                alerts.extend(alerts_for_line(&detector, &line));
                true
            });
        }
        assert_eq!(alerts.len(), 1);
        assert_eq!(recorded, ["PseudoConsoleWindow", "ConsoleWindowClass"]);
        assert_eq!(alerts[0].process.pid, 42);
    }

    #[test]
    fn reused_handle_tracks_only_the_last_successfully_recorded_owner() {
        let start = Instant::now();
        let mut shown = HashMap::new();
        let mut show = |pid, ms, written| {
            let time = ShowTime {
                wall: ms * TICKS_PER_SEC / 1000,
                elapsed: start + Duration::from_millis(ms),
            };
            record_show(
                &mut shown,
                17,
                pid,
                "ConsoleWindowClass".into(),
                time,
                |_| written,
            )
        };

        assert!(show(42, 0, true));
        assert!(!show(43, 100, false));
        assert!(
            !show(42, 200, true),
            "failed write displaced the prior owner"
        );
        assert!(show(43, 300, true), "new owner must be retryable");
        assert!(show(42, 400, true), "earlier owner reused the handle again");
        assert!(!show(42, 2399, true));
        assert!(
            show(42, 2400, true),
            "repeat expires at exactly two seconds"
        );
    }

    #[test]
    fn repeated_windows_ignore_forward_and_backward_wall_clock_jumps() {
        let start = Instant::now();
        let initial = ShowTime {
            wall: 100 * TICKS_PER_SEC,
            elapsed: start,
        };
        let mut forward = HashMap::new();
        assert!(record_show(
            &mut forward,
            1,
            42,
            "App".into(),
            initial,
            |_| true
        ));
        assert!(
            !record_show(
                &mut forward,
                1,
                42,
                "App".into(),
                ShowTime {
                    wall: 1000 * TICKS_PER_SEC,
                    elapsed: start + Duration::from_secs(1),
                },
                |_| panic!("suppressed event reached the append")
            ),
            "a wall-clock jump must not shorten the repeat interval"
        );
        let mut backward = HashMap::new();
        assert!(record_show(
            &mut backward,
            2,
            42,
            "App".into(),
            initial,
            |_| true
        ));
        assert!(
            record_show(
                &mut backward,
                2,
                42,
                "App".into(),
                ShowTime {
                    wall: 90 * TICKS_PER_SEC,
                    elapsed: start + Duration::from_secs(3),
                },
                |_| true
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

    #[test]
    fn console_cache_caps_burst_at_max_console_cache() {
        let elapsed = Instant::now();
        let mut queue = VecDeque::new();
        let total = MAX_CONSOLE_CACHE + 50;
        for i in 1..=total {
            remember_console(
                &mut queue,
                cache_sample(i as u32, 100 * TICKS_PER_SEC, elapsed),
            );
        }
        assert_eq!(queue.len(), MAX_CONSOLE_CACHE);
        assert_eq!(queue.front().unwrap().1.pid, 51);
        assert_eq!(queue.back().unwrap().1.pid, total as u32);
    }

    #[test]
    fn shown_cache_caps_burst_at_max_shown_cache_and_retains_newest() {
        let base = Instant::now();
        let mut shown = HashMap::new();
        let total = MAX_SHOWN_CACHE + 64;
        for i in 1..=total {
            let t = ShowTime {
                wall: 100 * TICKS_PER_SEC + i as u64,
                elapsed: base + Duration::from_micros(i as u64),
            };
            assert!(record_show(&mut shown, i, 42, "App".into(), t, |_| true));
        }
        assert_eq!(shown.len(), MAX_SHOWN_CACHE);
        assert!(
            shown.contains_key(&total),
            "newest window must be retained in the debounce cache"
        );
        assert!(
            !shown.contains_key(&1),
            "oldest window must be evicted once cache exceeds MAX_SHOWN_CACHE"
        );
    }
}
