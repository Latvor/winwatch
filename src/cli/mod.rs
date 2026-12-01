//! CLI argument parsing and subcommand dispatch for the `winwatch` binary.

use crate::census::windows as census;
use crate::sweep;
use crate::watcher::daemon;
use crate::watcher::state::POLL_MS;

pub const USAGE: &str = "usage: winwatch run [--poll-ms N] [--consoles] | recent [--minutes N] [--consoles] [--project] | status | processes --image NAME [--json | --project]\n       winwatch sweep-start | assert-zero --since CHECKPOINT | console-attribution --since CHECKPOINT --agent ID=PID:FILETIME [--agent ...] | window-attribution --since CHECKPOINT --agent ID=PID:FILETIME [--agent ...]";

#[derive(Debug, PartialEq)]
pub enum Action {
    Run { poll_ms: u64, consoles: bool },
    Recent { minutes: u64, consoles: bool },
    ProjectRecent { minutes: u64, consoles: bool },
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
    let mut tail = tail.iter();
    while let Some(arg) = tail.next() {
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
        Action::Run { poll_ms, consoles } => daemon::run(poll_ms, consoles),
        Action::Recent { minutes, consoles } => daemon::recent(minutes, consoles),
        Action::ProjectRecent { minutes, consoles } => {
            crate::diagnostics::recent(&daemon::home(), minutes, consoles)
        }
        Action::Status => daemon::status(),
        Action::Processes => census::run(&args[1..]),
        Action::Sweep(action) => action.run(&daemon::home()),
    }
}
