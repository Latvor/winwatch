//! CLI argument parsing and subcommand dispatch for the `winwatch` binary.

use crate::census::windows as census;
use crate::sweep;
use crate::watcher::daemon;
use crate::watcher::state::POLL_MS;
use crate::zero_window::{AlertOptions, Detector, MembusTarget};
use std::path::PathBuf;

pub const USAGE: &str = "usage: winwatch run [--poll-ms N] [--consoles] [--alerts [--alert-background NAME ...] [--alert-terminal-candidates] [--membus http://127.0.0.1:PORT --membus-namespace NS]] | alert-scan --input FILE [--alert-background NAME ...] [--alert-terminal-candidates] | recent [--minutes N] [--consoles] [--project] | status | processes --image NAME [--json | --project]\n       winwatch sweep-start | assert-zero --since CHECKPOINT | console-attribution --since CHECKPOINT --agent ID=PID:FILETIME [--agent ...] | window-attribution --since CHECKPOINT --agent ID=PID:FILETIME [--agent ...]";

#[derive(Debug, PartialEq)]
pub enum Action {
    Run {
        poll_ms: u64,
        consoles: bool,
        alerts: Option<AlertOptions>,
    },
    AlertScan {
        input: PathBuf,
        detector: Detector,
    },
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
    let mut tail = tail.iter();
    while let Some(arg) = tail.next() {
        if verb == "run" && alerts.accept(arg, &mut tail)? {
            continue;
        }
        if arg == "--consoles" && !consoles {
            consoles = true;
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
        Action::Run {
            poll_ms: number.unwrap_or(POLL_MS).clamp(20, 5000),
            consoles,
            alerts: alerts.finish()?,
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
            _ => return Err(format!("unexpected or repeated option: {arg}")),
        }
    }
    let input = input.ok_or("alert-scan requires --input FILE")?;
    Ok(Action::AlertScan { input, detector })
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
        Action::AlertScan { input, detector } => alert_scan(&input, &detector),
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
