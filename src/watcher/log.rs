//! Rotating JSONL record storage, atomic heartbeat publishing, and bounded recent-record reads.

use crate::platform::ffi;
use crate::record::{TICKS_PER_SEC, iso, js, js_opt};
use crate::watcher::state::{Costs, Shared};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

pub(crate) const ROLL_BYTES: u64 = 8 << 20;
/// Older window files kept: `windows.jsonl.1` (newest) to `windows.jsonl.<WINDOW_GENERATIONS>`.
pub(crate) const WINDOW_GENERATIONS: u32 = 4;
pub(crate) const CONSOLE_ROLL_BYTES: u64 = 16 << 20;

pub(crate) struct Log {
    pub(crate) dir: PathBuf,
    pub(crate) windows: u64,
    pub(crate) consoles: u64,
    pub(crate) errors: u64,
    pub(crate) last_error: Option<String>,
}

impl Log {
    pub(crate) fn error(&mut self, path: &Path, error: &std::io::Error) {
        self.errors += 1;
        self.last_error = Some(format!("{}: {error}", path.display()));
    }

    /// Appends a line to `name` (.jsonl), first rolling it when it is over `roll` bytes: `name.<keep-1>` moves to
    /// `name.<keep>` (replacing it), and so on down, then `name` to `name.1`.
    pub(crate) fn write(&mut self, name: &str, roll: u64, keep: u32, line: &str) {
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
pub(crate) fn roll_files(dir: &Path, name: &str, keep: u32) -> std::io::Result<()> {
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

pub(crate) fn heartbeat(s: &Shared, dir: &Path, started: u64, c: &Costs) {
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

/// The top-level `"at"` timestamp string of a JSON record line.
pub(crate) fn line_at(line: &str) -> Option<String> {
    let value = crate::process_starts::parse_json(line).ok()?;
    value.get("at")?.as_str().map(str::to_owned)
}

fn record_file_identity(file: &File) -> std::io::Result<(u32, u32, u32)> {
    ffi::file_identity(file)
}

fn record_read_error(path: &Path, error: std::io::Error) -> std::io::Error {
    std::io::Error::new(error.kind(), format!("{}: {error}", path.display()))
}

pub(crate) fn recent_from(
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::record;
    use crate::watcher::daemon::own_start_time;
    use crate::watcher::procs::Table;
    use std::collections::{HashMap, VecDeque};
    use std::sync::Mutex;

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
        assert!(!fixture.0.join("state.json.tmp").exists());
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
            fs::write(
                root.join(format!("{label}-query.txt")),
                format!("at={at}\nminutes={minutes}\nconsoles={consoles}\nsince={since}\ncount={count}\n"),
            )
            .unwrap();
            assert_eq!(lines, expected, "{label}");
            assert_eq!(count, expected.len(), "{label}");
        }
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
