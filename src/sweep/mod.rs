//! Checkpoint-based Windows sweep diagnostics over the existing resident's records.

mod attribution;
pub(crate) mod handoff;
mod retained;

use crate::platform::ffi::{self, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION};
use crate::process_starts::{Json, parse_json_with_max_depth};
use crate::record::{TICKS_PER_SEC, iso, js};
use crate::watcher::{health::CollectionHealth, log, procs};
use attribution::{Agents, ConsoleCounts, Process, WindowCounts};
use retained::{FileId, Mark, Stream, event_at, invalid, timestamp};
use std::fs::File;
use std::io::{self, Read};
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::Path;

const WINDOWS: &str = "windows.jsonl";
const CONSOLES: &str = "consoles.jsonl";
const HEARTBEAT_MAX_AGE: u64 = 75 * TICKS_PER_SEC;
const HEARTBEAT_MAX_BYTES: u64 = 16 * 1024;

#[derive(Debug, PartialEq, Eq)]
pub struct Action(Mode);

#[derive(Debug, PartialEq, Eq)]
enum Mode {
    Start,
    Stop(String),
    AssertZero(Checkpoint),
    ConsoleAttribute(Checkpoint, Agents),
    WindowAttribute(Checkpoint, Agents),
}

impl Action {
    pub(crate) fn parse(verb: &str, args: &[String]) -> Option<Result<Self, String>> {
        match verb {
            "sweep-start" if args.is_empty() => Some(Ok(Self(Mode::Start))),
            "sweep-start" => Some(Err("sweep-start takes no options".into())),
            "handoff-stop" => Some(match args {
                [flag, token] if flag == "--since" && Checkpoint::parse(token).is_some() => {
                    Ok(Self(Mode::Stop(token.clone())))
                }
                _ => Err("handoff-stop requires --since CHECKPOINT".into()),
            }),
            "assert-zero" => Some(parse_query(args, Query::AssertZero).map(Self)),
            "console-attribution" => Some(parse_query(args, Query::Console).map(Self)),
            "window-attribution" => Some(parse_query(args, Query::Window).map(Self)),
            _ => None,
        }
    }

    pub(crate) fn run(self, dir: &Path) -> i32 {
        match self.0 {
            Mode::Start => print_result(start(dir).map(|token| (token, 0))),
            Mode::Stop(token) => print_result(handoff::stop(dir, &token).map(|cut| (cut, 0))),
            Mode::AssertZero(checkpoint) => print_result(assert_zero(dir, checkpoint)),
            Mode::ConsoleAttribute(checkpoint, agents) => {
                print_result(attribute(dir, checkpoint, &agents).map(|result| (result, 0)))
            }
            Mode::WindowAttribute(checkpoint, agents) => {
                print_result(attribute_windows(dir, checkpoint, &agents).map(|result| (result, 0)))
            }
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Query {
    AssertZero,
    Console,
    Window,
}

fn parse_query(args: &[String], query: Query) -> Result<Mode, String> {
    let attribution = query != Query::AssertZero;
    let mut checkpoint = None;
    let mut agents = Agents::default();
    let mut args = args.iter();
    while let Some(flag) = args.next() {
        match flag.as_str() {
            "--since" if checkpoint.is_none() => {
                checkpoint = Some(
                    args.next()
                        .and_then(|value| Checkpoint::parse(value))
                        .ok_or("--since requires a checkpoint from sweep-start")?,
                );
            }
            "--agent" if attribution => {
                let (name, generation) = args
                    .next()
                    .and_then(|value| value.split_once('='))
                    .ok_or("--agent requires ID=PID:FILETIME")?;
                let (pid, birth) = generation
                    .split_once(':')
                    .ok_or("--agent requires ID=PID:FILETIME")?;
                let process =
                    Process::parse(pid, birth).ok_or("invalid agent process generation")?;
                if name.is_empty()
                    || name.len() > 128
                    || !name
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"-._:/@".contains(&b))
                {
                    return Err("invalid agent ID".into());
                }
                if !agents.insert(process, name.into()) {
                    return Err("repeated agent process generation".into());
                }
            }
            _ => return Err(format!("unexpected or repeated option: {flag}")),
        }
    }
    let checkpoint = checkpoint.ok_or("--since is required")?;
    if !attribution {
        return Ok(Mode::AssertZero(checkpoint));
    }
    if agents.is_empty() {
        return Err("at least one --agent is required".into());
    }
    Ok(match query {
        Query::Console => Mode::ConsoleAttribute(checkpoint, agents),
        Query::Window => Mode::WindowAttribute(checkpoint, agents),
        Query::AssertZero => unreachable!("handled above"),
    })
}

fn print_result(result: io::Result<(String, i32)>) -> i32 {
    match result {
        Ok((body, status)) => {
            println!("{body}");
            status
        }
        Err(error) => {
            eprintln!("winwatch: sweep unavailable: {error}");
            1
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Checkpoint {
    directory: FileId,
    recorder: RecorderState,
    windows: Mark,
    consoles: Option<Mark>,
}

impl Checkpoint {
    fn parse(token: &str) -> Option<Self> {
        let mut fields = token.split('/');
        if fields.next()? != "ww1" {
            return None;
        }
        let directory = FileId::parse(fields.next()?)?;
        let process = Process::parse(fields.next()?, fields.next()?)?;
        let errors = fields.next()?.parse().ok()?;
        let windows = Mark::parse(fields.next()?)?;
        let consoles = match fields.next()? {
            "-" => None,
            value => Some(Mark::parse(value)?),
        };
        fields.next().is_none().then_some(Self {
            directory,
            recorder: RecorderState {
                process,
                errors,
                consoles: consoles.is_some(),
            },
            windows,
            consoles,
        })
    }

    fn token(self) -> String {
        let consoles = self
            .consoles
            .map_or_else(|| "-".to_owned(), |mark| mark.to_string());
        format!(
            "ww1/{}/{}/{}/{}/{}/{consoles}",
            self.directory,
            self.recorder.process.pid,
            self.recorder.process.start,
            self.recorder.errors,
            self.windows,
        )
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct RecorderState {
    process: Process,
    errors: u64,
    consoles: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Heartbeat {
    state: RecorderState,
    can_seal: bool,
    live_error_signal: bool,
    predecessor: Option<Checkpoint>,
}

impl Heartbeat {
    fn read(dir: &Path, require_fresh: bool) -> io::Result<Self> {
        let mut body = String::new();
        File::open(dir.join("state.json"))?
            .take(HEARTBEAT_MAX_BYTES + 1)
            .read_to_string(&mut body)?;
        if body.len() as u64 > HEARTBEAT_MAX_BYTES {
            return Err(invalid("recorder heartbeat exceeds the read budget"));
        }
        let bad = || invalid("invalid recorder heartbeat");
        let row = parse_json_with_max_depth(&body, 16).map_err(|_| bad())?;
        let process = Process::from_row(&row).ok_or_else(bad)?;
        let errors = row
            .get("write_errors")
            .and_then(Json::as_u64)
            .ok_or_else(bad)?;
        let Some(Json::Bool(consoles)) = row.get("consoles_written") else {
            return Err(bad());
        };
        let at = timestamp(&row).ok_or_else(bad)?;
        let latest = ffi::now_ticks();
        if (require_fresh && at < iso(latest.saturating_sub(HEARTBEAT_MAX_AGE)).as_str())
            || at > iso(latest).as_str()
            || at < iso(process.start).as_str()
        {
            return Err(invalid("stale or out-of-range recorder heartbeat"));
        }
        let state = RecorderState {
            process,
            errors,
            consoles: *consoles,
        };
        let predecessor = match row.get("handoff_from") {
            None | Some(Json::Null) => None,
            Some(Json::String(token)) => Some(Checkpoint::parse(token).ok_or_else(bad)?),
            _ => return Err(bad()),
        };
        let live_error_signal = match row.get("live_error_signal") {
            None => false,
            Some(Json::Bool(enabled)) => *enabled,
            _ => return Err(bad()),
        };
        Ok(Self {
            state,
            live_error_signal,
            can_seal: matches!(row.get("handoff_enabled"), Some(Json::Bool(true))),
            predecessor,
        })
    }

    fn read_live(dir: &Path) -> io::Result<Self> {
        let heartbeat = Self::read(dir, true)?;
        if heartbeat.live_error_signal {
            let process = heartbeat.state.process;
            CollectionHealth::check(process.pid, process.start)?;
            // An error might have been published and its signal reset after the first read.
            if Self::read(dir, true)? != heartbeat {
                return Err(invalid(
                    "recorder or collection errors changed during the heartbeat read",
                ));
            }
        }
        Ok(heartbeat)
    }
}

struct Recorder {
    heartbeat: Heartbeat,
    handle: OwnedHandle,
}

impl Recorder {
    fn open(dir: &Path) -> io::Result<Self> {
        let heartbeat = Heartbeat::read_live(dir)?;
        // SAFETY: a successful handle belongs to this caller and is transferred once.
        let raw = unsafe {
            OpenProcess(
                PROCESS_QUERY_LIMITED_INFORMATION,
                0,
                heartbeat.state.process.pid,
            )
        };
        if raw.is_null() {
            return Err(invalid("recorder process is unavailable"));
        }
        let recorder = Self {
            heartbeat,
            handle: unsafe { OwnedHandle::from_raw_handle(raw) },
        };
        recorder.verify_process()?;
        Ok(recorder)
    }

    fn verify_process(&self) -> io::Result<()> {
        // SAFETY: the handle is owned by self for the duration of the query.
        let times = unsafe { procs::process_times(self.handle.as_raw_handle()) };
        if times != Some((self.heartbeat.state.process.start, 0)) {
            return Err(invalid("recorder process generation is unavailable"));
        }
        Ok(())
    }

    fn verify(&self, dir: &Path, directory: FileId) -> io::Result<()> {
        if Heartbeat::read_live(dir)? != self.heartbeat || FileId::directory(dir)? != directory {
            return Err(invalid(
                "recorder or collection errors changed during the sweep read",
            ));
        }
        self.verify_process()
    }
}

fn start(dir: &Path) -> io::Result<String> {
    let directory = FileId::directory(dir)?;
    let recorder = Recorder::open(dir)?;
    let mut windows = Stream::open(dir, WINDOWS)?;
    let window_mark = windows.checkpoint()?;
    let consoles = if recorder.heartbeat.state.consoles {
        let mut stream = Stream::open(dir, CONSOLES)?;
        let mark = stream.checkpoint()?;
        stream.verify()?;
        Some(mark)
    } else {
        None
    };
    windows.verify()?;
    recorder.verify(dir, directory)?;
    Ok(Checkpoint {
        directory,
        recorder: recorder.heartbeat.state,
        windows: window_mark,
        consoles,
    }
    .token())
}

fn read(
    dir: &Path,
    checkpoint: Checkpoint,
    name: &str,
    mark: Mark,
    limit: u64,
    row: impl FnMut(&Json) -> io::Result<()>,
) -> io::Result<(u64, bool)> {
    let recorder = Recorder::open(dir)?;
    if FileId::directory(dir)? != checkpoint.directory {
        return Err(invalid("log directory changed since the checkpoint"));
    }
    let mut stream = Stream::open(dir, name)?;
    let crossed = handoff::bridge(checkpoint, &recorder, &mut stream, name, mark)?;
    let bytes = stream.read_since(mark, limit, row)?;
    stream.verify()?;
    recorder.verify(dir, checkpoint.directory)?;
    Ok((bytes, crossed))
}

fn assert_zero(dir: &Path, checkpoint: Checkpoint) -> io::Result<(String, i32)> {
    let mut count = 0;
    let mut first = None;
    let (bytes, crossed) = read(
        dir,
        checkpoint,
        WINDOWS,
        checkpoint.windows,
        log::ROLL_BYTES,
        |row| {
            let at = event_at(row, "window")?;
            let pid = row
                .get("owner")
                .and_then(|owner| owner.get("pid"))
                .and_then(Json::as_u64)
                .and_then(|pid| u32::try_from(pid).ok())
                .filter(|pid| *pid > 0)
                .ok_or_else(|| invalid("missing window owner PID"))?;
            count += 1;
            if first.is_none() {
                first = Some(format!(r#"{{"at":{},"pid":{pid}}}"#, js(at)));
            }
            Ok(())
        },
    )?;
    if crossed && count == 0 {
        return Err(invalid(
            "a recorder handoff can conceal window observations",
        ));
    }
    let (result, code) = if count == 0 { ("pass", 0) } else { ("fail", 3) };
    let first = first.as_deref().unwrap_or("null");
    Ok((
        format!(
            r#"{{"schema":"winwatch.assert-zero/1","result":"{result}","coverage":"unknown","visible_windows":{count},"bytes_read":{bytes},"first_window":{first}}}"#
        ),
        code,
    ))
}

fn attribute(dir: &Path, checkpoint: Checkpoint, agents: &Agents) -> io::Result<String> {
    let mark = checkpoint
        .consoles
        .ok_or_else(|| invalid("the recorder needs --consoles before sweep-start"))?;
    let mut counts = ConsoleCounts::new(agents);
    let (bytes, crossed) = read(
        dir,
        checkpoint,
        CONSOLES,
        mark,
        log::CONSOLE_ROLL_BYTES,
        |row| counts.add(row),
    )?;
    counts.json(bytes, crossed)
}

fn attribute_windows(dir: &Path, checkpoint: Checkpoint, agents: &Agents) -> io::Result<String> {
    let mut counts = WindowCounts::new(agents);
    let (bytes, crossed) = read(
        dir,
        checkpoint,
        WINDOWS,
        checkpoint.windows,
        log::ROLL_BYTES,
        |row| counts.add(row),
    )?;
    Ok(counts.json(bytes, crossed))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::watcher::daemon::own_start_time;
    use std::fs;
    use std::os::windows::fs::OpenOptionsExt;

    #[test]
    fn sweep_refuses_an_append_failure_before_and_after_heartbeat_publication() {
        struct Fixture(std::path::PathBuf);
        impl Drop for Fixture {
            fn drop(&mut self) {
                fs::remove_dir_all(&self.0).unwrap();
            }
        }

        let pid = std::process::id();
        let birth = own_start_time();
        let dir = Fixture(
            std::env::temp_dir().join(format!("winwatch-sweep-collection-error-{pid}-{birth}")),
        );
        fs::create_dir(&dir.0).unwrap();
        let mut log = log::Log {
            dir: dir.0.clone(),
            windows: 0,
            consoles: 0,
            errors: 0,
            last_error: None,
            health: Some(CollectionHealth::create(pid, birth).unwrap()),
        };
        let heartbeat = |errors| {
            format!(
                r#"{{"pid":{pid},"start":"{birth}","at":"{}","write_errors":{errors},"consoles_written":false,"live_error_signal":true}}"#,
                iso(ffi::now_ticks()),
            )
        };
        let archive = dir.0.join("windows.jsonl.1");
        fs::write(&archive, b"{}\n").unwrap();
        assert!(log.write_window("{}"));
        assert!(log::write_state_atomic(&dir.0, &heartbeat(0), &mut log));
        let anchor = Checkpoint::parse(&start(&dir.0).unwrap()).unwrap();
        assert_eq!(assert_zero(&dir.0, anchor).unwrap().1, 0);

        let gate = std::fs::OpenOptions::new()
            .read(true)
            .share_mode(1)
            .open(&archive)
            .unwrap();
        // Force the next append to roll an archive whose handle forbids renaming.
        assert!(!log.write(WINDOWS, 0, log::WINDOW_GENERATIONS, "{}"));
        assert_eq!(log.errors, 1);
        assert_eq!(Heartbeat::read(&dir.0, true).unwrap().state.errors, 0);
        let err = assert_zero(&dir.0, anchor).unwrap_err();
        assert!(err.to_string().contains("pending publication"), "{err}");
        assert!(start(&dir.0).is_err());

        let state_gate = std::fs::OpenOptions::new()
            .read(true)
            .share_mode(1)
            .open(dir.0.join("state.json"))
            .unwrap();
        let errors = log.errors;
        assert!(!log::write_state_atomic(
            &dir.0,
            &heartbeat(errors),
            &mut log
        ));
        let err = assert_zero(&dir.0, anchor).unwrap_err();
        assert!(err.to_string().contains("pending publication"), "{err}");
        drop(state_gate);
        drop(gate);

        let errors = log.errors;
        assert!(log::write_state_atomic(
            &dir.0,
            &heartbeat(errors),
            &mut log
        ));
        assert!(assert_zero(&dir.0, anchor).is_err());
        let fresh = Checkpoint::parse(&start(&dir.0).unwrap()).unwrap();
        assert_eq!(assert_zero(&dir.0, fresh).unwrap().1, 0);
    }
}
