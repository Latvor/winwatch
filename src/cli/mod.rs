//! CLI argument parsing and subcommand dispatch for the `winwatch` binary.

use crate::census::windows as census;
use crate::orphan_chain::{self, History, Rules};
use crate::sweep;
use crate::sweep::handoff::Mode as RecorderMode;
use crate::watcher::daemon;
use crate::watcher::state::POLL_MS;
use crate::zero_window::{AlertOptions, Detector, MembusSink, MembusTarget};
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

pub const USAGE: &str = "usage: winwatch run [--poll-ms N] [--consoles] [--alerts [--alert-background NAME ...] [--alert-background-file FILE] [--alert-terminal-candidates] [--membus http://127.0.0.1:PORT --membus-namespace NS]] | alert-scan --input FILE [--alert-background NAME ...] [--alert-background-file FILE] [--alert-terminal-candidates] | orphan-scan [--input FILE | --settle-ms N [--record FILE]] [--launcher NAME ...] [--history FILE ...] [--membus http://127.0.0.1:PORT --membus-namespace NS] | recent [--minutes N] [--consoles] [--project] | status | processes --image NAME [--json | --project]\n       winwatch sweep-start | assert-zero --since CHECKPOINT | console-attribution --since CHECKPOINT --agent ID=PID:FILETIME [--agent ...] | window-attribution --since CHECKPOINT --agent ID=PID:FILETIME [--agent ...]\n       winwatch run --shadow SLOT | handoff-stop --since CHECKPOINT | run --resume-handoff SEALED_CHECKPOINT";

#[derive(Debug, PartialEq)]
pub enum Action {
    Run {
        poll_ms: u64,
        consoles: bool,
        alerts: Option<AlertOptions>,
    },
    HandoffRun {
        poll_ms: u64,
        consoles: bool,
        mode: RecorderMode,
    },
    AlertScan {
        input: PathBuf,
        detector: Detector,
    },
    OrphanScan(OrphanScan),
    Recent {
        minutes: u64,
        consoles: bool,
    },
    ProjectRecent {
        minutes: u64,
        consoles: bool,
    },
    Status,
    Processes,
    Sweep(sweep::Action),
}

pub fn parse_options(args: &[String]) -> Result<Action, String> {
    let (verb, tail) = args.split_first().ok_or(USAGE)?;
    if let Some(action) = sweep::Action::parse(verb, tail) {
        return action.map(Action::Sweep);
    }
    if verb == "processes" {
        // This command's parser checks its own selector/options before collecting anything.
        return Ok(Action::Processes);
    }
    if verb == "alert-scan" {
        return parse_alert_scan(tail);
    }
    if verb == "orphan-scan" {
        return parse_orphan_scan(tail);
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
    let mut project = false;
    let mut alerts = AlertFlags::default();
    let mut mode = RecorderMode::Publish;
    let mut tail = tail.iter();
    while let Some(arg) = tail.next() {
        if verb == "run" && alerts.accept(arg, &mut tail)? {
            continue;
        }
        if arg == "--consoles" && !consoles {
            consoles = true;
        } else if verb == "run"
            && mode == RecorderMode::Publish
            && matches!(arg.as_str(), "--shadow" | "--resume-handoff")
        {
            let value = tail
                .next()
                .ok_or_else(|| format!("{arg} requires a value"))?;
            mode = if arg == "--shadow" {
                RecorderMode::Shadow(value.clone())
            } else {
                RecorderMode::Resume(value.clone())
            };
        } else if arg == "--project" && verb == "recent" && !project {
            project = true;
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
        let poll_ms = number.unwrap_or(POLL_MS).clamp(20, 5000);
        let alerts = alerts.finish()?;
        if mode == RecorderMode::Publish {
            Action::Run {
                poll_ms,
                consoles,
                alerts,
            }
        } else {
            if alerts.is_some() {
                return Err("handoff and shadow collection require alerts to be disabled".into());
            }
            Action::HandoffRun {
                poll_ms,
                consoles,
                mode,
            }
        }
    } else if project {
        let minutes = number.unwrap_or(60);
        if minutes > crate::diagnostics::MAX_MINUTES {
            return Err("projected recent interval exceeds 1440 minutes".into());
        }
        Action::ProjectRecent { minutes, consoles }
    } else {
        Action::Recent {
            minutes: number.unwrap_or(60),
            consoles,
        }
    })
}

/// `run` alerting options: `--alerts` enables them; the others refine them and require it.
#[derive(Default)]
struct AlertFlags {
    enabled: bool,
    detector: Detector,
    membus: Option<String>,
    namespace: Option<String>,
    terminal: bool,
    refinements: usize,
}

impl AlertFlags {
    /// Consumes one alerting option (and its value); false when `arg` is not an alerting option.
    fn accept<'a>(
        &mut self,
        arg: &str,
        tail: &mut impl Iterator<Item = &'a String>,
    ) -> Result<bool, String> {
        let mut value = |flag: &str| {
            tail.next()
                .cloned()
                .ok_or_else(|| format!("{flag} requires a value"))
        };
        match arg {
            "--alerts" if !self.enabled => self.enabled = true,
            "--alert-terminal-candidates" if !self.terminal => {
                self.detector.set_terminal_candidates(true);
                self.terminal = true;
                self.refinements += 1;
            }
            "--alert-background" => {
                self.detector.add(&value(arg)?)?;
                self.refinements += 1;
            }
            "--alert-background-file" => {
                add_background_file(&mut self.detector, &value(arg)?)?;
                self.refinements += 1;
            }
            "--membus" if self.membus.is_none() => {
                self.membus = Some(value(arg)?);
                self.refinements += 1;
            }
            "--membus-namespace" if self.namespace.is_none() => {
                self.namespace = Some(value(arg)?);
                self.refinements += 1;
            }
            _ => return Ok(false),
        }
        Ok(true)
    }

    fn finish(self) -> Result<Option<AlertOptions>, String> {
        if !self.enabled {
            return match self.refinements {
                0 => Ok(None),
                _ => Err("alert options require --alerts".into()),
            };
        }
        let membus = match (self.membus, self.namespace) {
            (None, None) => None,
            (Some(url), Some(namespace)) => Some(MembusTarget::parse(&url, &namespace)?),
            _ => return Err("--membus and --membus-namespace are given together".into()),
        };
        Ok(Some(AlertOptions {
            detector: self.detector,
            membus,
        }))
    }
}

/// Reads background marker names from an operator file (one per line, `#` comments).
fn add_background_file(detector: &mut Detector, path: &str) -> Result<(), String> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| format!("cannot read background marker file {path}: {e}"))?;
    detector
        .add_names(&text)
        .map_err(|e| format!("{e} (in {path})"))
}

fn parse_alert_scan(args: &[String]) -> Result<Action, String> {
    let mut input = None;
    let mut detector = Detector::default();
    let mut terminal = false;
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        if arg == "--alert-terminal-candidates" && !terminal {
            detector.set_terminal_candidates(true);
            terminal = true;
            continue;
        }
        let value = args
            .next()
            .ok_or_else(|| format!("{arg} requires a value"))?;
        match arg.as_str() {
            "--input" if input.is_none() => input = Some(PathBuf::from(value)),
            "--alert-background" => detector.add(value)?,
            "--alert-background-file" => add_background_file(&mut detector, value)?,
            _ => return Err(format!("unexpected or repeated option: {arg}")),
        }
    }
    let input = input.ok_or("alert-scan requires --input FILE")?;
    Ok(Action::AlertScan { input, detector })
}

/// The default interval between the two live censuses of `orphan-scan`.
pub const ORPHAN_SETTLE_MS: u64 = 2000;
/// History files are read from at most this many bytes before their end.
pub const HISTORY_TAIL_BYTES: u64 = 16 << 20;
/// How long `orphan-scan` waits for forwarded alerts to drain before exiting.
const MEMBUS_DRAIN: Duration = Duration::from_secs(5);

/// `orphan-scan` options: a live scan takes two censuses `settle_ms` apart; `input` replays recorded ones.
#[derive(Debug, PartialEq)]
pub struct OrphanScan {
    pub input: Option<PathBuf>,
    pub history: Vec<PathBuf>,
    pub rules: Rules,
    pub settle_ms: u64,
    pub record: Option<PathBuf>,
    pub membus: Option<MembusTarget>,
}

fn parse_orphan_scan(args: &[String]) -> Result<Action, String> {
    let mut scan = OrphanScan {
        input: None,
        history: Vec::new(),
        rules: Rules::default(),
        settle_ms: ORPHAN_SETTLE_MS,
        record: None,
        membus: None,
    };
    let (mut settle, mut membus, mut namespace) = (None, None, None);
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        let value = args
            .next()
            .ok_or_else(|| format!("{arg} requires a value"))?;
        match arg.as_str() {
            "--input" if scan.input.is_none() => scan.input = Some(PathBuf::from(value)),
            "--record" if scan.record.is_none() => scan.record = Some(PathBuf::from(value)),
            "--history" => scan.history.push(PathBuf::from(value)),
            "--launcher" => scan.rules.add_launcher(value)?,
            "--settle-ms" if settle.is_none() => {
                settle = Some(
                    value
                        .parse::<u64>()
                        .map_err(|_| "--settle-ms requires an unsigned integer")?,
                );
            }
            "--membus" if membus.is_none() => membus = Some(value.clone()),
            "--membus-namespace" if namespace.is_none() => namespace = Some(value.clone()),
            _ => return Err(format!("unexpected or repeated option: {arg}")),
        }
    }
    if scan.input.is_some() && (settle.is_some() || scan.record.is_some()) {
        return Err("--settle-ms and --record apply to a live scan, not to --input".into());
    }
    scan.settle_ms = settle.unwrap_or(ORPHAN_SETTLE_MS).clamp(100, 60_000);
    scan.membus = match (membus, namespace) {
        (None, None) => None,
        (Some(url), Some(namespace)) => Some(MembusTarget::parse(&url, &namespace)?),
        _ => return Err("--membus and --membus-namespace are given together".into()),
    };
    Ok(Action::OrphanScan(scan))
}

/// Adds the recorded processes in the last [`HISTORY_TAIL_BYTES`] of `path`.
fn read_history(history: &mut History, path: &Path) -> std::io::Result<()> {
    let file = std::fs::File::open(path)?;
    let len = file.metadata()?.len();
    let mut reader = BufReader::new(file);
    if len > HISTORY_TAIL_BYTES {
        reader.seek(SeekFrom::Start(len - HISTORY_TAIL_BYTES))?;
        // The first line read from the middle of the file is partial.
        reader.read_until(b'\n', &mut Vec::new())?;
    }
    history.read(reader.take(HISTORY_TAIL_BYTES))?;
    Ok(())
}

fn write_snapshots(path: &Path, snapshots: &[orphan_chain::Snapshot]) -> std::io::Result<()> {
    let mut out = std::io::BufWriter::new(std::fs::File::create(path)?);
    for snapshot in snapshots {
        writeln!(out, "{}", snapshot.ndjson())?;
    }
    out.flush()
}

/// Scans for orphaned launcher chains; exit 0 without alerts, 3 with alerts, 1 when a census or an
/// input cannot be read or decided.
fn orphan_scan(scan: &OrphanScan) -> i32 {
    let snapshots = match &scan.input {
        Some(input) => {
            let read = std::fs::File::open(input)
                .map_err(|e| e.to_string())
                .and_then(|file| orphan_chain::read_snapshots(BufReader::new(file)));
            match read {
                Ok(snapshots) => snapshots,
                Err(error) => {
                    eprintln!("winwatch: {}: {error}", input.display());
                    return 1;
                }
            }
        }
        None => {
            let first = orphan_chain::collect();
            std::thread::sleep(Duration::from_millis(scan.settle_ms));
            vec![first, orphan_chain::collect()]
        }
    };
    finish_orphan_scan(scan, &snapshots)
}

fn finish_orphan_scan(scan: &OrphanScan, snapshots: &[orphan_chain::Snapshot]) -> i32 {
    let mut history = History::default();
    for path in &scan.history {
        if let Err(error) = read_history(&mut history, path) {
            eprintln!("winwatch: {}: {error}", path.display());
            return 1;
        }
    }
    let report = match orphan_chain::detect(&scan.rules, snapshots, &history) {
        Ok(report) => report,
        Err(error) => {
            eprintln!("winwatch: {error}");
            return 1;
        }
    };
    // Opening the recording truncates it, so wait until both censuses are usable.
    if let Some(record) = &scan.record
        && let Err(error) = write_snapshots(record, snapshots)
    {
        eprintln!("winwatch: {}: {error}", record.display());
        return 1;
    }
    let sink = scan.membus.clone().map(MembusSink::start);
    for alert in &report.alerts {
        let line = alert.ndjson();
        println!("{line}");
        if let Some(sink) = &sink {
            sink.send_record_versioned(alert.key(), line);
        }
    }
    if let Some(sink) = sink {
        let (drained, counts) = sink.finish(MEMBUS_DRAIN);
        let read = |c: &AtomicU64| c.load(Ordering::Relaxed);
        eprintln!(
            "winwatch: membus delivered {}, failed {}, dropped {}{}",
            read(&counts.delivered),
            read(&counts.failed),
            read(&counts.dropped),
            if drained { "" } else { ", undelivered at exit" }
        );
    }
    eprintln!(
        "winwatch: {} orphan chain alert(s) from {} orphan root(s) confirmed across {} snapshot(s); {} unverified row(s)",
        report.alerts.len(),
        report.orphans,
        snapshots.len(),
        report.unverified
    );
    if report.alerts.is_empty() { 0 } else { 3 }
}

/// Replays retained window records; exit 0 without alerts, 3 with alerts, 1 when the input cannot be read.
fn alert_scan(input: &std::path::Path, detector: &Detector) -> i32 {
    let file = match std::fs::File::open(input) {
        Ok(file) => file,
        Err(error) => {
            eprintln!("winwatch: {}: {error}", input.display());
            return 1;
        }
    };
    let reader = std::io::BufReader::new(file);
    match crate::zero_window::scan(detector, reader, |alert| println!("{}", alert.ndjson())) {
        Ok(counts) => {
            eprintln!(
                "winwatch: {} alert(s) from {} record(s), {} malformed",
                counts.alerts, counts.lines, counts.malformed
            );
            if counts.alerts == 0 { 0 } else { 3 }
        }
        Err(error) => {
            eprintln!("winwatch: {}: {error}", input.display());
            1
        }
    }
}

pub fn run_main() -> i32 {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let action = match parse_options(&args) {
        Ok(action) => action,
        Err(error) => {
            eprintln!("winwatch: {error}");
            return 2;
        }
    };
    match action {
        Action::Run {
            poll_ms,
            consoles,
            alerts,
        } => daemon::run(poll_ms, consoles, alerts),
        Action::HandoffRun {
            poll_ms,
            consoles,
            mode,
        } => daemon::run_with_mode(poll_ms, consoles, mode),
        Action::AlertScan { input, detector } => alert_scan(&input, &detector),
        Action::OrphanScan(scan) => orphan_scan(&scan),
        Action::Recent { minutes, consoles } => daemon::recent(minutes, consoles),
        Action::ProjectRecent { minutes, consoles } => {
            crate::diagnostics::recent(&daemon::home(), minutes, consoles)
        }
        Action::Status => daemon::status(),
        Action::Processes => census::run(&args[1..]),
        Action::Sweep(action) => action.run(&daemon::home()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(args: &[&str]) -> Result<Action, String> {
        parse_options(&args.iter().map(|a| (*a).to_owned()).collect::<Vec<_>>())
    }

    #[test]
    fn run_keeps_alerting_off_unless_requested() {
        assert_eq!(
            parse(&["run", "--consoles"]),
            Ok(Action::Run {
                poll_ms: POLL_MS,
                consoles: true,
                alerts: None
            })
        );
    }

    #[test]
    fn background_marker_files_extend_the_detector_and_bad_files_are_refused() {
        let dir = std::env::temp_dir().join(format!("winwatch-markers-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let good = dir.join("markers.txt");
        std::fs::write(
            &good,
            "# operator markers
worker-a

  nightly.ps1
batch-*
",
        )
        .unwrap();
        let bad = dir.join("bad.txt");
        std::fs::write(
            &bad,
            "ok-name
a*b
",
        )
        .unwrap();
        let good = good.to_str().unwrap();
        let bad = bad.to_str().unwrap();
        let mut expected = Detector::default();
        for name in ["worker-a", "nightly.ps1", "batch-*"] {
            expected.add(name).unwrap();
        }
        let Ok(Action::Run {
            alerts: Some(options),
            ..
        }) = parse(&["run", "--alerts", "--alert-background-file", good])
        else {
            panic!("a marker file must parse");
        };
        assert_eq!(options.detector, expected);
        let Ok(Action::AlertScan { detector, .. }) = parse(&[
            "alert-scan",
            "--input",
            "w.jsonl",
            "--alert-background-file",
            good,
        ]) else {
            panic!("alert-scan must accept a marker file");
        };
        assert_eq!(detector, expected);
        assert!(parse(&["run", "--alerts", "--alert-background-file", bad]).is_err());
        let missing = dir.join("missing.txt");
        assert!(
            parse(&[
                "run",
                "--alerts",
                "--alert-background-file",
                missing.to_str().unwrap()
            ])
            .is_err()
        );
        assert!(parse(&["run", "--alert-background-file", good]).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn run_accepts_alert_markers_and_a_paired_membus_target() {
        let Ok(Action::Run {
            alerts: Some(options),
            ..
        }) = parse(&[
            "run",
            "--alerts",
            "--alert-background",
            "nightly.ps1",
            "--alert-terminal-candidates",
            "--membus",
            "http://127.0.0.1:18421",
            "--membus-namespace",
            "alerts-ns",
        ])
        else {
            panic!("alerting options must parse");
        };
        let mut detector = Detector::default();
        detector.add("nightly.ps1").unwrap();
        detector.set_terminal_candidates(true);
        assert_eq!(options.detector, detector);
        assert_eq!(
            options.membus,
            Some(MembusTarget::parse("http://127.0.0.1:18421", "alerts-ns").unwrap())
        );
    }

    #[test]
    fn orphan_recording_requires_a_successful_scan() {
        let dir = std::env::temp_dir().join(format!("winwatch-orphans-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("snapshots.jsonl");
        let Ok(Action::OrphanScan(mut scan)) = parse(&["orphan-scan"]) else {
            panic!("orphan-scan options must parse");
        };
        scan.record = Some(path.clone());
        let snapshot = |at, complete| orphan_chain::Snapshot {
            at,
            complete,
            ..Default::default()
        };
        let valid = [snapshot(1, true), snapshot(2, true)];
        assert_eq!(finish_orphan_scan(&scan, &valid), 0);
        let saved = std::fs::read_to_string(&path).unwrap();
        let replay = orphan_chain::read_snapshots(saved.as_bytes()).unwrap();
        assert_eq!(replay, valid);

        for rejected in [
            [snapshot(1, false), snapshot(2, true)],
            [snapshot(1, true), snapshot(2, false)],
            [snapshot(2, true), snapshot(1, true)],
        ] {
            assert_eq!(finish_orphan_scan(&scan, &rejected), 1);
            assert_eq!(std::fs::read_to_string(&path).unwrap(), saved);
        }

        std::fs::remove_file(&path).unwrap();
        let partial = [snapshot(1, true), snapshot(2, false)];
        assert_eq!(finish_orphan_scan(&scan, &partial), 1);
        assert!(!path.exists());
        scan.history.push(dir.join("missing.jsonl"));
        assert_eq!(finish_orphan_scan(&scan, &valid), 1);
        assert!(!path.exists());

        scan.history.clear();
        scan.record = Some(dir.clone());
        assert_eq!(finish_orphan_scan(&scan, &valid), 1);
        std::fs::remove_dir(dir).unwrap();
    }

    #[test]
    fn orphan_scan_parses_live_and_replay_options() {
        let Ok(Action::OrphanScan(scan)) = parse(&[
            "orphan-scan",
            "--launcher",
            "job-runner*",
            "--history",
            "windows.jsonl",
            "--history",
            "consoles.jsonl",
            "--settle-ms",
            "5",
            "--record",
            "snapshots.jsonl",
            "--membus",
            "http://127.0.0.1:18421",
            "--membus-namespace",
            "alerts-ns",
        ]) else {
            panic!("orphan-scan options must parse");
        };
        let mut rules = Rules::default();
        rules.add_launcher("job-runner*").unwrap();
        assert_eq!(
            scan,
            OrphanScan {
                input: None,
                history: vec!["windows.jsonl".into(), "consoles.jsonl".into()],
                rules,
                settle_ms: 100,
                record: Some("snapshots.jsonl".into()),
                membus: Some(MembusTarget::parse("http://127.0.0.1:18421", "alerts-ns").unwrap()),
            }
        );
        assert_eq!(
            parse(&["orphan-scan", "--input", "s.jsonl"]),
            Ok(Action::OrphanScan(OrphanScan {
                input: Some("s.jsonl".into()),
                history: Vec::new(),
                rules: Rules::default(),
                settle_ms: ORPHAN_SETTLE_MS,
                record: None,
                membus: None,
            }))
        );
        for args in [
            &["orphan-scan", "--input", "a", "--settle-ms", "5"][..],
            &["orphan-scan", "--input", "a", "--record", "b"],
            &["orphan-scan", "--input", "a", "--input", "b"],
            &["orphan-scan", "--settle-ms", "x"],
            &["orphan-scan", "--launcher", "a*b"],
            &["orphan-scan", "--launcher"],
            &["orphan-scan", "--membus", "http://127.0.0.1:1"],
            &[
                "orphan-scan",
                "--membus",
                "http://192.0.2.1:1",
                "--membus-namespace",
                "n",
            ],
            &["orphan-scan", "--consoles", "x"],
        ] {
            assert!(parse(args).is_err(), "{args:?}");
        }
    }

    #[test]
    fn alert_options_are_refused_when_incomplete_or_misplaced() {
        for args in [
            &[
                "run",
                "--membus",
                "http://127.0.0.1:1",
                "--membus-namespace",
                "n",
            ][..],
            &["run", "--alerts", "--membus", "http://127.0.0.1:1"],
            &["run", "--alerts", "--membus-namespace", "n"],
            &[
                "run",
                "--alerts",
                "--membus",
                "http://192.0.2.1:1",
                "--membus-namespace",
                "n",
            ],
            &["run", "--alerts", "--alerts"],
            &["run", "--alerts", "--alert-background"],
            &["run", "--alerts", "--alert-background", "a*b"],
            &["run", "--alert-terminal-candidates"],
            &[
                "run",
                "--alerts",
                "--alert-terminal-candidates",
                "--alert-terminal-candidates",
            ],
            &["recent", "--alerts"],
            &["alert-scan"],
            &["alert-scan", "--input"],
            &["alert-scan", "--input", "a", "--input", "b"],
        ] {
            assert!(parse(args).is_err(), "{args:?}");
        }
        assert_eq!(
            parse(&["alert-scan", "--input", "w.jsonl"]),
            Ok(Action::AlertScan {
                input: PathBuf::from("w.jsonl"),
                detector: Detector::default()
            })
        );
    }
}
