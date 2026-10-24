//! Read-only failures and duplicate admission are tested without installing a window hook.
use std::fs::{self, OpenOptions};
use std::os::windows::{fs::OpenOptionsExt, process::CommandExt};
use std::path::PathBuf;
use std::process::{Command, Output};
use std::sync::atomic::{AtomicUsize, Ordering};

static NEXT: AtomicUsize = AtomicUsize::new(0);
struct Fixture(PathBuf);
impl Fixture {
    fn new() -> Self {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("target")
            .join(format!(
                "cli-errors-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
        fs::create_dir(&root).unwrap();
        Self(root)
    }
    fn run(&self, command: &str) -> Output {
        Command::new(env!("CARGO_BIN_EXE_winwatch"))
            .arg(command)
            .env("WINWATCH_HOME", &self.0)
            .creation_flags(0x08000000)
            .output()
            .unwrap()
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

#[test]
fn admission_failure_is_not_a_successful_duplicate() {
    let fixture = Fixture::new();
    fs::create_dir(fixture.0.join("winwatch.lock")).unwrap();
    let output = fixture.run("run");
    assert!(
        !output.status.success(),
        "a failed lock open must be reported"
    );
    assert!(String::from_utf8_lossy(&output.stderr).contains("lock"));
}

#[test]
fn an_existing_exclusive_lock_is_a_successful_duplicate() {
    let fixture = Fixture::new();
    let _lock = OpenOptions::new()
        .write(true)
        .create_new(true)
        .share_mode(0)
        .open(fixture.0.join("winwatch.lock"))
        .unwrap();
    assert!(fixture.run("run").status.success());
    drop(_lock);
}

#[test]
fn an_unreadable_history_is_reported() {
    let fixture = Fixture::new();
    fs::write(fixture.0.join("windows.jsonl"), [0xff]).unwrap();
    let output = fixture.run("recent");
    assert!(
        !output.status.success(),
        "unreadable history is not empty history"
    );
    assert!(String::from_utf8_lossy(&output.stderr).contains("windows.jsonl"));
}

#[test]
fn a_missing_history_is_empty() {
    let fixture = Fixture::new();
    assert!(fixture.run("recent").status.success());
}
