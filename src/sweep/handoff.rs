//! A planned transfer seals the public stream under the recorder's exclusive directory lock.
//! The successor claims that seal before publishing and advertises it in its own heartbeat.

use super::{Checkpoint, FileId, Heartbeat, Recorder, Stream, invalid, start};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

const PENDING: &str = "handoff.pending";
const MAX_TOKEN_BYTES: u64 = 512;
const STOP_TIMEOUT: Duration = Duration::from_secs(15);
static NEXT_STAGE: AtomicU64 = AtomicU64::new(0);

fn create_stage_file(dir: &Path) -> io::Result<(PathBuf, File)> {
    let pid = std::process::id();
    loop {
        let seq = NEXT_STAGE.fetch_add(1, Ordering::Relaxed);
        let tmp = dir.join(format!("handoff.pending.{pid}.{seq}.tmp"));
        match OpenOptions::new().write(true).create_new(true).open(&tmp) {
            Ok(file) => return Ok((tmp, file)),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Mode {
    Publish,
    Shadow(String),
    Resume(String),
}

pub(crate) fn shadow_dir(root: &Path, slot: &str) -> io::Result<PathBuf> {
    if slot.is_empty()
        || slot.len() > 32
        || !slot.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    {
        return Err(invalid("invalid shadow slot name"));
    }
    fs::create_dir_all(root)?;
    let dir = root.join(format!("shadow-{slot}"));
    // Refuse existing paths, including junctions and already used trial outputs.
    fs::create_dir(&dir)?;
    Ok(dir)
}

pub(crate) fn request_path(dir: &Path, pid: u32, start: u64) -> PathBuf {
    dir.join(format!("handoff-{pid}-{start}.request"))
}

fn pending(dir: &Path) -> io::Result<Option<Checkpoint>> {
    let file = match File::open(dir.join(PENDING)) {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    let mut text = String::new();
    file.take(MAX_TOKEN_BYTES + 1).read_to_string(&mut text)?;
    Checkpoint::parse(&text)
        .filter(|cut| text.len() as u64 <= MAX_TOKEN_BYTES && cut.token() == text)
        .map(Some)
        .ok_or_else(|| invalid("invalid pending handoff seal"))
}

fn verify_cut(dir: &Path, cut: Checkpoint) -> io::Result<()> {
    if FileId::directory(dir)? != cut.directory
        || Stream::open(dir, super::WINDOWS)?.checkpoint()? != cut.windows
    {
        return Err(invalid("public streams changed at the handoff cut"));
    }
    if let Some(mark) = cut.consoles
        && Stream::open(dir, super::CONSOLES)?.checkpoint()? != mark
    {
        return Err(invalid("console stream changed at the handoff cut"));
    }
    Ok(())
}

/// Called before the successor has started either collector, under the public writer lock.
pub(crate) fn prepare(dir: &Path, mode: &Mode, consoles: bool) -> io::Result<Option<String>> {
    if matches!(mode, Mode::Shadow(_)) {
        return Ok(None);
    }
    match (mode, pending(dir)?) {
        (Mode::Publish, None) => Ok(None),
        (Mode::Publish, Some(_)) => Err(invalid("a pending seal requires --resume-handoff")),
        (Mode::Resume(token), Some(cut))
            if cut.token() == *token && cut.recorder.consoles == consoles =>
        {
            let source = Heartbeat::read(dir, false)?;
            if source.state != cut.recorder || !source.can_seal {
                return Err(invalid("public heartbeat changed after the handoff cut"));
            }
            verify_cut(dir, cut)?;
            Ok(Some(cut.token()))
        }
        _ => Err(invalid(
            "handoff seal or console configuration does not match",
        )),
    }
}

pub(crate) fn consume(dir: &Path) -> io::Result<()> {
    // The one-shot claim becomes visible before any successor output.
    fs::rename(dir.join(PENDING), dir.join("handoff.claimed"))
}

/// Called after the old poller and window hook stop, while the writer lock remains held.
pub(crate) fn seal(dir: &Path, pid: u32, birth: u64, consoles: bool) -> io::Result<()> {
    let request = request_path(dir, pid, birth);
    // Remove the completed request before publishing the seal. A loss in between has no seal.
    fs::remove_file(request)?;
    if dir.join(PENDING).try_exists()? {
        return Err(invalid("a handoff seal is already pending"));
    }
    for name in [Some(super::WINDOWS), consoles.then_some(super::CONSOLES)]
        .into_iter()
        .flatten()
    {
        match OpenOptions::new().write(true).open(dir.join(name)) {
            Ok(file) => file.sync_all()?,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
    }
    let token = start(dir)?;
    let (tmp, mut file) = create_stage_file(dir)?;
    let written = file
        .write_all(token.as_bytes())
        .and_then(|()| file.sync_all());
    drop(file);
    if let Err(err) = written {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    if let Err(err) = fs::rename(&tmp, dir.join(PENDING)) {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    Ok(())
}

pub(crate) fn stop(dir: &Path, token: &str) -> io::Result<String> {
    let anchor = Checkpoint::parse(token).ok_or_else(|| invalid("invalid sweep checkpoint"))?;
    if FileId::directory(dir)? != anchor.directory {
        return Err(invalid(
            "the checkpoint belongs to another recorder directory",
        ));
    }
    let source = anchor.recorder.process;
    // On a lost reply the sealed cut is still retrievable until a successor claims it.
    if let Some(cut) = pending(dir)? {
        return acknowledgement(anchor, cut);
    }
    let recorder = Recorder::open(dir)?;
    if recorder.heartbeat.state.process != source || !recorder.heartbeat.can_seal {
        return Err(invalid(
            "expected recorder generation cannot seal a handoff",
        ));
    }
    let path = request_path(dir, source.pid, source.start);
    OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .open(path)?;
    let deadline = Instant::now() + STOP_TIMEOUT;
    while recorder.verify_process().is_ok() {
        if Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "recorder has not finished sealing",
            ));
        }
        thread::sleep(Duration::from_millis(25));
    }
    let cut =
        pending(dir)?.ok_or_else(|| invalid("recorder exited without sealing its streams"))?;
    acknowledgement(anchor, cut)
}

fn acknowledgement(anchor: Checkpoint, cut: Checkpoint) -> io::Result<String> {
    if anchor.directory != cut.directory || anchor.recorder.process != cut.recorder.process {
        return Err(invalid(
            "handoff seal belongs to another recorder generation",
        ));
    }
    Ok(cut.token())
}

/// The seam may preserve positive observations. A restart, collection error, or unrelated
/// predecessor cannot satisfy the old checkpoint.
pub(super) fn bridge(
    anchor: Checkpoint,
    recorder: &Recorder,
    stream: &mut Stream,
    name: &str,
    start: super::Mark,
) -> io::Result<bool> {
    let live = recorder.heartbeat.state;
    if live == anchor.recorder {
        return Ok(false);
    }
    let cut = recorder
        .heartbeat
        .predecessor
        .filter(|cut| {
            cut.directory == anchor.directory
                && cut.recorder == anchor.recorder
                && cut.recorder.process != live.process
                && live.consoles == cut.recorder.consoles
                && live.errors == 0
        })
        .ok_or_else(|| invalid("recorder generation changed without a valid handoff cut"))?;
    let mark = match name {
        super::WINDOWS => cut.windows,
        super::CONSOLES => cut
            .consoles
            .ok_or_else(|| invalid("handoff has no console cut"))?,
        _ => return Err(invalid("unsupported stream at the handoff cut")),
    };
    stream.verify_cut(start, mark)?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::platform::ffi;
    use crate::record::iso;
    use crate::watcher::daemon::own_start_time;
    use crate::watcher::log::{Log, write_state_atomic};
    use std::sync::atomic::AtomicU64;

    struct Dir(PathBuf);

    impl Dir {
        fn new(label: &str) -> Self {
            static NEXT: AtomicU64 = AtomicU64::new(0);
            let n = NEXT.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "winwatch-handoff-{label}-{}-{n}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&path);
            fs::create_dir_all(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn seal_uses_unique_temp_without_clobbering_fixed_tmp() {
        let dir = Dir::new("unique-stage");
        let pid = std::process::id();
        let birth = own_start_time();
        let mut log = Log {
            dir: dir.0.clone(),
            windows: 0,
            consoles: 0,
            errors: 0,
            last_error: None,
            health: None,
        };
        let heartbeat = format!(
            r#"{{"pid":{pid},"start":"{birth}","at":"{}","write_errors":0,"consoles_written":false,"can_seal":true}}"#,
            iso(ffi::now_ticks()),
        );
        assert!(log.write_window("{}"));
        assert!(write_state_atomic(&dir.0, &heartbeat, &mut log));
        fs::write(request_path(&dir.0, pid, birth), b"").unwrap();
        let sentinel = dir.0.join("handoff.pending.tmp");
        fs::write(&sentinel, "unrelated").unwrap();

        seal(&dir.0, pid, birth, false).unwrap();

        let sealed = pending(&dir.0).unwrap().expect("seal must be published");
        assert_eq!(sealed.recorder.process.pid, pid);
        assert_eq!(fs::read_to_string(&sentinel).unwrap(), "unrelated");
        let leftovers: Vec<_> = fs::read_dir(&dir.0)
            .unwrap()
            .filter_map(|entry| entry.ok())
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .filter(|name| name.starts_with("handoff.pending.") && name != "handoff.pending.tmp")
            .collect();
        assert!(leftovers.is_empty(), "{leftovers:?}");
    }
}
