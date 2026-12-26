//! Rotating JSONL record storage, atomic heartbeat publishing, and bounded recent-record reads.

use super::health::CollectionHealth;
use crate::platform::ffi;
use crate::record::{TICKS_PER_SEC, iso};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT_STATE_TMP: AtomicU64 = AtomicU64::new(0);
static NEXT_REPAIR_TMP: AtomicU64 = AtomicU64::new(0);

fn create_state_temp(dir: &Path) -> std::io::Result<(PathBuf, File)> {
    let pid = std::process::id();
    loop {
        let seq = NEXT_STATE_TMP.fetch_add(1, Ordering::Relaxed);
        let tmp = dir.join(format!("state.json.{pid}.{seq}.tmp"));
        match OpenOptions::new().write(true).create_new(true).open(&tmp) {
            Ok(file) => return Ok((tmp, file)),
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(err),
        }
    }
}

fn create_repair_temp(path: &Path) -> std::io::Result<(PathBuf, File)> {
    let dir = path.parent().unwrap_or_else(|| Path::new("."));
    let stem = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("log");
    let pid = std::process::id();
    loop {
        let seq = NEXT_REPAIR_TMP.fetch_add(1, Ordering::Relaxed);
        let tmp = dir.join(format!("{stem}.{pid}.{seq}.repair.tmp"));
        match OpenOptions::new().write(true).create_new(true).open(&tmp) {
            Ok(file) => return Ok((tmp, file)),
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(err),
        }
    }
}

pub(crate) const ROLL_BYTES: u64 = 8 << 20;
/// Older window files kept: `windows.jsonl.1` (newest) to `windows.jsonl.<WINDOW_GENERATIONS>`.
pub(crate) const WINDOW_GENERATIONS: u32 = 4;
pub(crate) const CONSOLE_ROLL_BYTES: u64 = 16 << 20;
/// Fail-closed read budget for `recent` across all rolled window and console log generations.
pub(crate) const RECENT_MAX_BYTES: u64 = 128 << 20;

pub(crate) struct Log {
    pub(crate) dir: PathBuf,
    pub(crate) windows: u64,
    pub(crate) consoles: u64,
    pub(crate) errors: u64,
    pub(crate) last_error: Option<String>,
    pub(crate) health: Option<CollectionHealth>,
}

impl Log {
    pub(crate) fn error(&mut self, path: &Path, error: &std::io::Error) {
        self.record_error(format!("{}: {error}", path.display()));
    }

    pub(crate) fn record_error(&mut self, message: String) {
        if let Some(health) = &self.health {
            health.mark_error();
        }
        self.errors += 1;
        self.last_error = Some(message);
    }

    /// Repair streams left by a previous generation, even if the new recorder will not write them.
    pub(crate) fn repair_streams(&mut self) {
        for name in [
            "windows.jsonl",
            "consoles.jsonl",
            crate::zero_window::ALERT_LOG,
        ] {
            let path = self.dir.join(name);
            let result = match OpenOptions::new().read(true).write(true).open(&path) {
                Ok(file) => self.repair_tail(&path, file).map(|_| ()),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
                Err(error) => Err(error),
            };
            if let Err(error) = result {
                self.error(&path, &error);
            }
        }
    }

    /// Ensures `path` ends on a newline-terminated record boundary.
    /// When a torn trailing append must be discarded, writes only the completed prefix into a fresh
    /// temporary file and atomically replaces `path` so the replacement receives a distinct file
    /// identity. Unlocked readers holding the previous handle continue reading the unmutated old
    /// file and fail closed instead of splicing torn bytes with subsequent appends.
    fn repair_tail(&mut self, path: &Path, mut file: File) -> std::io::Result<(Option<File>, u64)> {
        let length = file.metadata()?.len();
        if length == 0 {
            return Ok((Some(file), 0));
        }
        file.seek(SeekFrom::End(-1))?;
        let mut tail = [0];
        file.read_exact(&mut tail)?;
        if tail[0] == b'\n' {
            return Ok((Some(file), length));
        }
        let complete = completed_prefix(&mut file, length)?;
        let (tmp, mut replacement) = create_repair_temp(path)?;
        let staged = (|| -> std::io::Result<()> {
            if complete > 0 {
                file.seek(SeekFrom::Start(0))?;
                let copied = std::io::copy(&mut (&mut file).take(complete), &mut replacement)?;
                if copied != complete {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::UnexpectedEof,
                        format!(
                            "short copy while repairing incomplete record append ({copied}/{complete} bytes)"
                        ),
                    ));
                }
            }
            replacement.sync_all()
        })();
        drop(replacement);
        drop(file);
        let replaced = staged.and_then(|()| fs::rename(&tmp, path));
        if let Err(error) = replaced {
            if let Err(cleanup) = fs::remove_file(&tmp)
                && cleanup.kind() != std::io::ErrorKind::NotFound
            {
                self.error(&tmp, &cleanup);
            }
            return Err(error);
        }
        self.error(
            path,
            &std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!(
                    "recovered incomplete record append by discarding {} bytes",
                    length - complete
                ),
            ),
        );
        Ok((None, complete))
    }

    /// Appends a line to `name` (.jsonl), first rolling it when it is over `roll` bytes: `name.<keep-1>` moves to
    /// `name.<keep>` (replacing it), and so on down, then `name` to `name.1`.
    /// The recorder lock and log mutex serialize tail inspection, repair, and append.
    pub(crate) fn write(&mut self, name: &str, roll: u64, keep: u32, line: &str) -> bool {
        let path = self.dir.join(name);
        let res = (|| {
            let open = || {
                OpenOptions::new()
                    .create(true)
                    .truncate(false)
                    .read(true)
                    .write(true)
                    .open(&path)
            };
            let file = open()?;
            let (file, length) = self.repair_tail(&path, file)?;
            let mut file = if length > roll {
                drop(file);
                roll_files(&self.dir, name, keep)?;
                open()?
            } else if let Some(file) = file {
                file
            } else {
                let mut reopened = open()?;
                reopened.seek(SeekFrom::End(0))?;
                reopened
            };
            file.write_all(format!("{line}\n").as_bytes())
        })();
        if let Err(e) = res {
            self.error(&path, &e);
            return false;
        }
        true
    }

    pub(crate) fn write_window(&mut self, line: &str) -> bool {
        if !self.write("windows.jsonl", ROLL_BYTES, WINDOW_GENERATIONS, line) {
            return false;
        }
        self.windows += 1;
        true
    }
}

/// Finds the end of the last newline-terminated record without decoding or buffering the tail.
fn completed_prefix(file: &mut File, mut end: u64) -> std::io::Result<u64> {
    let mut chunk = [0; 8192];
    while end != 0 {
        let start = end.saturating_sub(chunk.len() as u64);
        let bytes = &mut chunk[..(end - start) as usize];
        file.seek(SeekFrom::Start(start))?;
        file.read_exact(bytes)?;
        if let Some(newline) = bytes.iter().rposition(|&byte| byte == b'\n') {
            return Ok(start + newline as u64 + 1);
        }
        end = start;
    }
    Ok(0)
}

/// Shifts `name.1`..`name.<slot-1>` up by one into the lowest missing slot in `1..=keep` (or
/// replaces `name.<keep>` when all slots exist), then moves `name` to `name.1`. Limiting the shift
/// to slots below the first gap ensures a retry after a mid-rotation failure completes without
/// shifting and dropping an already-retained older generation.
pub(crate) fn roll_files(dir: &Path, name: &str, keep: u32) -> std::io::Result<()> {
    let keep = keep.max(1);
    let mut target_slot = keep;
    for slot in 1..=keep {
        if !dir.join(format!("{name}.{slot}")).try_exists()? {
            target_slot = slot;
            break;
        }
    }
    for k in (1..target_slot).rev() {
        let from = dir.join(format!("{name}.{k}"));
        if from.try_exists()? {
            let to = dir.join(format!("{name}.{}", k + 1));
            fs::rename(&from, &to)?;
        }
    }
    let first = dir.join(format!("{name}.1"));
    fs::rename(dir.join(name), &first)
}

pub(crate) fn write_state_atomic(dir: &Path, body: &str, log: &mut Log) -> bool {
    let path = dir.join("state.json");
    let (tmp, mut file) = match create_state_temp(dir) {
        Ok(created) => created,
        Err(error) => {
            log.error(&path, &error);
            return false;
        }
    };
    let written = file
        .write_all(body.as_bytes())
        .and_then(|()| file.sync_all());
    drop(file);
    let result = written.and_then(|()| fs::rename(&tmp, &path));
    if let Err(error) = result {
        log.error(&path, &error);
        if let Err(cleanup) = fs::remove_file(&tmp)
            && cleanup.kind() != std::io::ErrorKind::NotFound
        {
            log.error(&tmp, &cleanup);
        }
        return false;
    }
    if let Some(health) = &log.health
        && let Err(error) = health.mark_published()
    {
        log.record_error(format!("cannot clear collection error signal: {error}"));
        return false;
    }
    true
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
    emit: impl FnMut(&str),
) -> std::io::Result<(usize, String)> {
    recent_with(dir, at, minutes, consoles, || {}, emit)
}

fn recent_with(
    dir: &Path,
    at: u64,
    minutes: u64,
    consoles: bool,
    row_staged: impl FnMut(),
    emit: impl FnMut(&str),
) -> std::io::Result<(usize, String)> {
    recent_with_budget(
        dir,
        at,
        minutes,
        consoles,
        RECENT_MAX_BYTES,
        row_staged,
        emit,
    )
}

fn recent_with_budget(
    dir: &Path,
    at: u64,
    minutes: u64,
    consoles: bool,
    byte_budget: u64,
    mut row_staged: impl FnMut(),
    mut emit: impl FnMut(&str),
) -> std::io::Result<(usize, String)> {
    let mut rows = String::new();
    let since = collect_recent(dir, at, minutes, consoles, Some(byte_budget), |line| {
        rows.push_str(line);
        rows.push('\n');
        row_staged();
    })?;
    let mut n = 0;
    for row in rows.lines() {
        emit(row);
        n += 1;
    }
    Ok((n, since))
}

struct ReadHook<'a, F> {
    file: &'a mut File,
    path: &'a Path,
    bytes_read: u64,
    on_read: &'a mut F,
}

impl<F: FnMut(&Path, u64)> Read for ReadHook<'_, F> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.file.read(buf)?;
        if n > 0 {
            self.bytes_read += n as u64;
            (self.on_read)(self.path, self.bytes_read);
        }
        Ok(n)
    }
}

pub(crate) fn collect_recent(
    dir: &Path,
    at: u64,
    minutes: u64,
    consoles: bool,
    byte_budget: Option<u64>,
    stage: impl FnMut(&str),
) -> std::io::Result<String> {
    collect_recent_with(dir, at, minutes, consoles, byte_budget, |_, _| {}, stage)
}

fn collect_recent_with(
    dir: &Path,
    at: u64,
    minutes: u64,
    consoles: bool,
    mut byte_budget: Option<u64>,
    mut on_read: impl FnMut(&Path, u64),
    mut stage: impl FnMut(&str),
) -> std::io::Result<String> {
    let span = minutes.saturating_mul(60).saturating_mul(TICKS_PER_SEC);
    let since = iso(at.saturating_sub(span));
    let until = iso(at);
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
                let identity =
                    record_file_identity(&file).map_err(|error| record_read_error(&path, error))?;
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
        let mut reader = ReadHook {
            file,
            path,
            bytes_read: 0,
            on_read: &mut on_read,
        };
        if let Some(remaining) = &mut byte_budget {
            reader
                .take(remaining.saturating_add(1))
                .read_to_string(&mut body)
                .map_err(|error| record_read_error(path, error))?;
            *remaining = remaining
                .checked_sub(body.len() as u64)
                .ok_or_else(|| std::io::Error::other("retained read exceeds its byte budget"))?;
        } else {
            reader
                .read_to_string(&mut body)
                .map_err(|error| record_read_error(path, error))?;
        }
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
                stage(line);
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
    Ok(since)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::record::{self, js};

    struct Fixture(PathBuf);

    impl Fixture {
        fn new(name: &str) -> Self {
            let path = std::env::var_os("WINWATCH_TEST_ROOT")
                .map_or_else(std::env::temp_dir, PathBuf::from)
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
    fn recorder_recovers_partial_window_and_console_appends() {
        for (name, kind) in [
            ("windows.jsonl", "window"),
            ("consoles.jsonl", "console-host"),
        ] {
            let fixture = Fixture::new(&format!("recover-append-{name}"));
            let path = fixture.0.join(name);
            let previous =
                format!("{{\"kind\":\"{kind}\",\"id\":1}}\r\n{{\"kind\":\"{kind}\",\"id\":2}}\n");
            let mut contents = previous.as_bytes().to_vec();
            contents.extend_from_slice(b"{\"title\":\"unfinished ");
            contents.resize(contents.len() + 16_384, b'x');
            contents.extend_from_slice(b"\xf0\x9f");
            let discarded = contents.len() - previous.len();
            fs::write(&path, contents).unwrap();

            let mut log = fixture.log();
            let mut expected = previous;
            for id in [3, 4] {
                let row = format!("{{\"kind\":\"{kind}\",\"id\":{id}}}");
                let written = if kind == "window" {
                    log.write_window(&row)
                } else {
                    log.write(name, CONSOLE_ROLL_BYTES, 1, &row)
                };
                assert!(
                    written,
                    "{name} must accept record {id} after a torn append"
                );
                expected.push_str(&row);
                expected.push('\n');
            }
            assert_eq!(log.errors, 1, "report one recovery for {name}");
            assert!(log.last_error.as_deref().unwrap().ends_with(&format!(
                "{name}: recovered incomplete record append by discarding {discarded} bytes"
            )));
            let actual = fs::read_to_string(&path).unwrap();
            assert_eq!(actual, expected);
            for row in actual.lines() {
                assert!(crate::process_starts::parse_json(row).is_ok(), "{row}");
            }
            assert_eq!(log.windows, if kind == "window" { 2 } else { 0 });
        }
    }

    #[test]
    fn startup_repairs_inactive_streams_before_any_append() {
        let fixture = Fixture::new("startup-recovery");
        let at = ffi::now_ticks();
        let console = format!("{{\"kind\":\"console-host\",\"at\":\"{}\"}}", iso(at));
        let path = fixture.0.join("consoles.jsonl");
        fs::write(&path, format!("{console}\n{{\"torn\":")).unwrap();
        let alerts = fixture.0.join(crate::zero_window::ALERT_LOG);
        fs::write(&alerts, b"\xff").unwrap();
        let archived = fixture.0.join("consoles.jsonl.1");
        fs::write(&archived, b"{}\n").unwrap();
        let mut log = fixture.log();

        log.repair_streams();
        let mut report = Vec::new();
        let (count, _) =
            recent_from(&fixture.0, at, 1, true, |row| report.push(row.to_owned())).unwrap();
        assert_eq!(count, 1);
        assert_eq!(report, [console]);
        assert_eq!(fs::read(&alerts).unwrap(), b"");
        assert_eq!(fs::read(&archived).unwrap(), b"{}\n");
        assert!(!fixture.0.join("windows.jsonl").exists());
        assert_eq!(log.errors, 2);
        log.repair_streams();
        assert_eq!(log.errors, 2, "startup recovery is idempotent");
    }

    #[test]
    fn recorder_recovers_log_with_no_terminated_record() {
        let fixture = Fixture::new("recover-no-newline");
        let name = "consoles.jsonl";
        let path = fixture.0.join(name);
        fs::write(&path, r#"{"id":"missing-newline"}"#).unwrap();
        let mut log = fixture.log();
        assert!(log.write(name, 1, 1, r#"{"id":"next"}"#));
        assert_eq!(fs::read_to_string(&path).unwrap(), "{\"id\":\"next\"}\n");
        assert!(!fixture.0.join("consoles.jsonl.1").exists());
        assert_eq!(log.errors, 1);
    }

    #[test]
    fn recorder_repairs_incomplete_tail_before_rotation() {
        let fixture = Fixture::new("unfinished-before-roll");
        let name = "windows.jsonl";
        let committed = "{\"id\":\"current\"}\n";
        let archived = "{\"id\":\"retained\"}\n";
        fs::write(fixture.0.join(name), format!("{committed}{{\"partial\":")).unwrap();
        fs::write(fixture.0.join("windows.jsonl.1"), archived).unwrap();
        let mut log = fixture.log();
        assert!(log.write(name, 1, 2, r#"{"id":"next"}"#));
        assert_eq!(log.errors, 1);
        assert_eq!(
            fs::read_to_string(fixture.0.join(name)).unwrap(),
            "{\"id\":\"next\"}\n"
        );
        assert_eq!(
            fs::read_to_string(fixture.0.join("windows.jsonl.1")).unwrap(),
            committed
        );
        assert_eq!(
            fs::read_to_string(fixture.0.join("windows.jsonl.2")).unwrap(),
            archived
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

    #[test]
    fn failed_window_append_leaves_repeat_eligible_until_retained() {
        use crate::watcher::state::{ShowTime, record_show};
        use std::collections::HashMap;
        use std::time::{Duration, Instant};

        let fixture = Fixture::new("repeat-after-append-error");
        let path = fixture.0.join("windows.jsonl");
        fs::create_dir(&path).unwrap();
        let mut log = fixture.log();
        let mut shown = HashMap::new();
        let first = ShowTime {
            wall: 0,
            elapsed: Instant::now(),
        };
        assert!(!record_show(
            &mut shown,
            17,
            42,
            "App".into(),
            first,
            |_| log.write_window("first")
        ));
        assert_eq!((log.windows, log.errors), (0, 1));
        assert!(shown.is_empty());
        fs::remove_dir(&path).unwrap();
        let repeat = ShowTime {
            elapsed: first.elapsed + Duration::from_millis(1),
            ..first
        };
        assert!(record_show(
            &mut shown,
            17,
            42,
            "App".into(),
            repeat,
            |_| log.write_window("repeat")
        ));
        assert!(!record_show(
            &mut shown,
            17,
            42,
            "App".into(),
            repeat,
            |_| panic!("duplicate append")
        ));
        assert_eq!((log.windows, log.errors), (1, 1));
        assert_eq!(fs::read_to_string(path).unwrap(), "repeat\n");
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
            let mut stdout_only = Vec::new();
            let result = recent_with(
                &fixture.0,
                record::UNIX_EPOCH_TICKS + 3_600 * TICKS_PER_SEC,
                60,
                true,
                || {
                    if !rotated {
                        roll_files(&fixture.0, name, keep).unwrap();
                        fs::write(
                            fixture.0.join(name),
                            "{\"at\":\"1970-01-02T00:00:00.000Z\"}\n",
                        )
                        .unwrap();
                        rotated = true;
                    }
                },
                |line| stdout_only.push(line.to_owned()),
            );
            assert!(rotated);
            assert!(
                result.is_err(),
                "{name}: rotation cannot be a successful history read"
            );
            assert!(
                stdout_only.is_empty(),
                "{name}: stdout exposed an unverified prefix"
            );
            let (count, _) =
                completion_read(&fixture.0, |line| stdout_only.push(line.to_owned())).unwrap();
            assert_eq!(count, keep as usize);
            assert_eq!(stdout_only.len(), count);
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

        // Retry after mid-rotation failure (.1->.2 failed leaving a hole at .2) must not drop .4 (g2)
        let retry_dir = dir.join("retry");
        fs::create_dir_all(&retry_dir).unwrap();
        fs::write(retry_dir.join("w.jsonl"), "g5").unwrap();
        fs::write(retry_dir.join("w.jsonl.1"), "g4").unwrap();
        // .2 is missing (simulating a failed .1 -> .2 rename after .3->.4 and .2->.3 succeeded)
        fs::write(retry_dir.join("w.jsonl.3"), "g3").unwrap();
        fs::write(retry_dir.join("w.jsonl.4"), "g2").unwrap();
        roll_files(&retry_dir, "w.jsonl", 4).unwrap();
        assert_eq!(fs::read_to_string(retry_dir.join("w.jsonl.1")).unwrap(), "g5");
        assert_eq!(fs::read_to_string(retry_dir.join("w.jsonl.2")).unwrap(), "g4");
        assert_eq!(fs::read_to_string(retry_dir.join("w.jsonl.3")).unwrap(), "g3");
        assert_eq!(fs::read_to_string(retry_dir.join("w.jsonl.4")).unwrap(), "g2");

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

    #[test]
    fn recent_with_budget_fails_closed_when_log_exceeds_byte_budget() {
        let fixture = Fixture::new("recent-budget-limit");
        let at = record::UNIX_EPOCH_TICKS + 120 * TICKS_PER_SEC;
        let row = format!(
            "{{\"kind\":\"window\",\"at\":{},\"pad\":\"{}\"}}\n",
            js(&iso(at)),
            "x".repeat(64)
        );
        fs::write(fixture.0.join("windows.jsonl"), &row).unwrap();
        let mut emitted = Vec::new();
        let err = recent_with_budget(
            &fixture.0,
            at,
            5,
            false,
            16,
            || {},
            |line| emitted.push(line.to_string()),
        )
        .unwrap_err();
        assert!(err.to_string().contains("byte budget"), "{err}");
        assert!(
            emitted.is_empty(),
            "oversized log must not emit partial rows"
        );

        let (count, _) = recent_with_budget(
            &fixture.0,
            at,
            5,
            false,
            row.len() as u64,
            || {},
            |line| emitted.push(line.to_string()),
        )
        .unwrap();
        assert_eq!(count, 1);
        assert_eq!(emitted.len(), 1);
    }

    #[test]
    fn write_state_atomic_uses_unique_temp_without_clobbering_fixed_tmp() {
        let fixture = Fixture::new("state-unique-tmp");
        let sentinel = fixture.0.join("state.json.tmp");
        fs::write(&sentinel, "unrelated").unwrap();
        let mut log = Log {
            dir: fixture.0.clone(),
            windows: 0,
            consoles: 0,
            errors: 0,
            last_error: None,
            health: None,
        };
        let payload = "{\"pid\":1,\"write_errors\":0}\n";
        assert!(write_state_atomic(&fixture.0, payload, &mut log));
        assert_eq!(fs::read_to_string(fixture.0.join("state.json")).unwrap(), payload);
        assert_eq!(fs::read_to_string(&sentinel).unwrap(), "unrelated");
        let staged_leftovers: Vec<_> = fs::read_dir(&fixture.0)
            .unwrap()
            .filter_map(|entry| entry.ok())
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .filter(|name| name.starts_with("state.json.") && name != "state.json.tmp")
            .collect();
        assert!(staged_leftovers.is_empty(), "{staged_leftovers:?}");
    }

    #[test]
    fn repair_tail_replaces_file_identity_so_mid_read_collect_recent_never_splices_or_drops_record() {
        let at = record::UNIX_EPOCH_TICKS + 3_600 * TICKS_PER_SEC;
        for (name, kind, roll, keep) in [
            ("windows.jsonl", "window", ROLL_BYTES, WINDOW_GENERATIONS),
            ("consoles.jsonl", "console-host", CONSOLE_ROLL_BYTES, 1),
        ] {
            let fixture = Fixture::new(&format!("mid-read-tail-repair-{name}"));
            let path = fixture.0.join(name);
            let first = format!(
                "{{\"kind\":\"{kind}\",\"at\":\"1970-01-01T00:30:00.000Z\",\"id\":1}}"
            );
            let committed_prefix = format!("{first}\n");
            let complete = committed_prefix.len() as u64;
            let torn = format!(
                "{{\"kind\":\"{kind}\",\"at\":\"1970-01-01T00:30:01.000Z\",\"title\":\"{}",
                "x".repeat(32_768)
            );
            let initial = format!("{committed_prefix}{torn}");
            let initial_len = initial.len() as u64;
            fs::write(&path, &initial).unwrap();
            let before_id = record_file_identity(&File::open(&path).unwrap()).unwrap();

            // Longer than the torn prefix already read so an in-place set_len + append would
            // extend past the reader's file offset and terminate with '\n'.
            let fresh = format!(
                "{{\"kind\":\"{kind}\",\"at\":\"1970-01-01T00:30:02.000Z\",\"id\":3,\"pad\":\"{}\"}}",
                "y".repeat(40_000)
            );
            let mut log = fixture.log();
            let mut repaired = false;
            let mut staged = Vec::new();
            let result = collect_recent_with(
                &fixture.0,
                at,
                60,
                true,
                Some(RECENT_MAX_BYTES),
                |read_path, bytes_read| {
                    if !repaired && read_path == path && bytes_read > complete {
                        assert!(
                            bytes_read < initial_len,
                            "{name}: expected mid-tail chunk read (bytes_read={bytes_read}, initial_len={initial_len})"
                        );
                        assert!(
                            complete + fresh.len() as u64 + 1 > bytes_read,
                            "{name}: fresh record must extend past reader offset"
                        );
                        assert!(log.write(name, roll, keep, &fresh));
                        repaired = true;
                    }
                },
                |line| staged.push(line.to_owned()),
            );

            assert!(repaired, "{name}: mid-read repair hook must trigger");
            assert!(
                result.is_err(),
                "{name}: concurrent tail repair during collect_recent must fail closed instead of splicing"
            );
            assert!(
                staged.is_empty(),
                "{name}: failed read must not stage spliced rows"
            );
            let after_id = record_file_identity(&File::open(&path).unwrap()).unwrap();
            assert_ne!(
                after_id, before_id,
                "{name}: tail repair must replace the file with a distinct file identity"
            );
            let leftovers: Vec<_> = fs::read_dir(&fixture.0)
                .unwrap()
                .filter_map(|entry| entry.ok())
                .map(|entry| entry.file_name().to_string_lossy().into_owned())
                .filter(|fname| fname.ends_with(".tmp"))
                .collect();
            assert!(leftovers.is_empty(), "{name}: leftover temps {leftovers:?}");

            let mut after = Vec::new();
            let (count, _) =
                recent_from(&fixture.0, at, 60, true, |line| after.push(line.to_owned())).unwrap();
            assert_eq!(count, 2, "{name}: follow-up read must see both committed records");
            assert_eq!(after, vec![first, fresh]);
        }
    }

    #[test]
    fn repair_streams_during_collect_recent_replaces_file_identity_and_fails_closed() {
        let fixture = Fixture::new("mid-read-repair-streams");
        let at = record::UNIX_EPOCH_TICKS + 3_600 * TICKS_PER_SEC;
        let path = fixture.0.join("windows.jsonl");
        let first = "{\"kind\":\"window\",\"at\":\"1970-01-01T00:30:00.000Z\",\"id\":1}";
        let committed_prefix = format!("{first}\n");
        let complete = committed_prefix.len() as u64;
        fs::write(
            &path,
            format!("{committed_prefix}{{\"torn\":\"{}", "x".repeat(16_384)),
        )
        .unwrap();
        let before_id = record_file_identity(&File::open(&path).unwrap()).unwrap();

        let mut log = fixture.log();
        let mut repaired = false;
        let mut staged = Vec::new();
        let result = collect_recent_with(
            &fixture.0,
            at,
            60,
            false,
            Some(RECENT_MAX_BYTES),
            |read_path, bytes_read| {
                if !repaired && read_path == path && bytes_read > complete {
                    log.repair_streams();
                    repaired = true;
                }
            },
            |line| staged.push(line.to_owned()),
        );
        assert!(repaired);
        assert!(result.is_err());
        assert!(staged.is_empty());
        assert_eq!(log.errors, 1);
        let after_id = record_file_identity(&File::open(&path).unwrap()).unwrap();
        assert_ne!(after_id, before_id);

        let mut after = Vec::new();
        let (count, _) =
            recent_from(&fixture.0, at, 60, false, |line| after.push(line.to_owned())).unwrap();
        assert_eq!(count, 1);
        assert_eq!(after, vec![first]);
    }

    #[test]
    fn repair_tail_failure_preserves_original_file_and_cleans_temp_file() {
        use std::os::windows::fs::OpenOptionsExt;

        let fixture = Fixture::new("repair-tail-rename-error");
        let path = fixture.0.join("windows.jsonl");
        let original = "{\"kind\":\"window\",\"id\":1}\n{\"partial\":";
        fs::write(&path, original).unwrap();
        let held = OpenOptions::new()
            .read(true)
            .share_mode(1)
            .open(&path)
            .unwrap();
        let mut log = fixture.log();
        assert!(!log.write("windows.jsonl", ROLL_BYTES, WINDOW_GENERATIONS, "{\"id\":2}"));
        assert!(log.errors > 0, "failed repair replacement must record an error");
        drop(held);
        assert_eq!(fs::read_to_string(&path).unwrap(), original);
        let leftovers: Vec<_> = fs::read_dir(&fixture.0)
            .unwrap()
            .filter_map(|entry| entry.ok())
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .filter(|fname| fname.ends_with(".tmp"))
            .collect();
        assert!(leftovers.is_empty(), "leftover repair temps: {leftovers:?}");
    }

    #[test]
    fn concurrent_tail_repair_and_collect_recent_never_drops_committed_record() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};

        let fixture = Fixture::new("concurrent-repair-and-recent");
        let at = record::UNIX_EPOCH_TICKS + 3_600 * TICKS_PER_SEC;
        let path = fixture.0.join("windows.jsonl");
        let torn_tail = format!("{{\"torn\":\"{}", "x".repeat(24_576));

        for round in 0..20u32 {
            let first = format!(
                "{{\"kind\":\"window\",\"at\":\"1970-01-01T00:30:00.000Z\",\"round\":{round},\"id\":1}}"
            );
            let fresh = format!(
                "{{\"kind\":\"window\",\"at\":\"1970-01-01T00:30:02.000Z\",\"round\":{round},\"id\":2,\"pad\":\"{}\"}}",
                "y".repeat(32_768)
            );
            fs::write(&path, format!("{first}\n{torn_tail}")).unwrap();

            let dir = fixture.0.clone();
            let done = Arc::new(AtomicBool::new(false));
            let done_reader = Arc::clone(&done);
            let expected_first = first.clone();
            let expected_fresh = fresh.clone();

            let reader = std::thread::spawn(move || {
                loop {
                    let was_done = done_reader.load(Ordering::Acquire);
                    let mut rows = Vec::new();
                    if let Ok((count, _)) =
                        recent_from(&dir, at, 60, false, |line| rows.push(line.to_owned()))
                    {
                        assert_eq!(count, rows.len());
                        let valid_snapshot = rows == vec![expected_first.clone()]
                            || rows == vec![expected_first.clone(), expected_fresh.clone()];
                        assert!(
                            valid_snapshot,
                            "round {round}: observed spliced or partial snapshot: len={} first_matches={}",
                            rows.len(),
                            rows.first() == Some(&expected_first)
                        );
                        if was_done {
                            assert_eq!(
                                rows,
                                vec![expected_first.clone(), expected_fresh.clone()],
                                "round {round}: committed record missing after writer finished"
                            );
                            break;
                        }
                    } else if was_done {
                        // Retry once more after the writer finished to observe the settled state.
                        std::thread::yield_now();
                    }
                }
            });

            let mut log = fixture.log();
            assert!(log.write_window(&fresh));
            done.store(true, Ordering::Release);
            reader.join().unwrap();
        }
    }
}
