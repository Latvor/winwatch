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
        let root = std::env::var_os("WINWATCH_TEST_ROOT")
            .map_or_else(std::env::temp_dir, PathBuf::from)
            .join(format!(
                "cli-errors-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
        fs::create_dir(&root).unwrap();
        Self(root)
    }
    fn run(&self, command: &str) -> Output {
        self.invoke(&[command])
    }
    fn invoke(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_winwatch"))
            .args(args)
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
fn a_late_history_failure_keeps_stdout_empty() {
    let fixture = Fixture::new();
    let row = "{\"at\":\"2000-01-01T00:00:00.000Z\",\"id\":\"archived\"}\n";
    fs::write(fixture.0.join("windows.jsonl.1"), row).unwrap();
    fs::write(fixture.0.join("windows.jsonl"), "{").unwrap();
    let args = ["recent", "--minutes", "18446744073709551615"];
    let failed = fixture.invoke(&args);
    assert_eq!(failed.status.code(), Some(1));
    assert!(failed.stdout.is_empty());
    assert!(String::from_utf8_lossy(&failed.stderr).contains("incomplete record append"));
    fs::remove_file(fixture.0.join("windows.jsonl")).unwrap();
    let complete = fixture.invoke(&args);
    assert_eq!(complete.status.code(), Some(0));
    assert_eq!(String::from_utf8(complete.stdout).unwrap().trim_end(), row.trim_end());
}

#[test]
fn a_history_open_failure_names_the_stream() {
    let fixture = Fixture::new();
    fs::create_dir(fixture.0.join("windows.jsonl")).unwrap();
    let output = fixture.run("recent");
    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&output.stderr).contains("windows.jsonl"));
}


#[test]
fn a_missing_history_is_empty() {
    let fixture = Fixture::new();
    assert!(fixture.run("recent").status.success());
}

#[test]
fn malformed_controls_precede_history_and_admission_failures() {
    let fixture = Fixture::new();
    fs::write(fixture.0.join("state.json"), "{\"authored\":true}\n").unwrap();
    fs::write(fixture.0.join("windows.jsonl"), [0xff]).unwrap();
    // Block admission even if malformed run controls reach the runtime.
    fs::create_dir(fixture.0.join("winwatch.lock")).unwrap();
    for args in [
        vec!["recent", "--minutes", "invalid"],
        vec!["recent", "--minute", "2"],
        vec!["recent", "--minutes"],
        vec!["recent", "--consoles", "--consoles"],
        vec!["recent", "--minutes", "1", "--minutes", "2"],
        vec!["run", "--poll-ms", "invalid", "--consoles"],
        vec!["status", "unexpected"],
    ] {
        let output = fixture.invoke(&args);
        assert_eq!(output.status.code(), Some(2), "{args:?}");
        assert!(output.stdout.is_empty());
        let error = String::from_utf8_lossy(&output.stderr);
        assert!(!error.is_empty());
        assert!(!error.contains("windows.jsonl") && !error.contains("winwatch.lock"));
        assert_eq!(
            fs::read_to_string(fixture.0.join("state.json")).unwrap(),
            "{\"authored\":true}\n"
        );
    }
    let status = fixture.run("status");
    assert_eq!(status.status.code(), Some(0));
    assert_eq!(status.stdout, b"{\"authored\":true}\n");
}
