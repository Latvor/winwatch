//! `orphan-scan` end to end: recorded replay, and a live chain left behind by an exited shell.
use std::fs;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};

const NO_WINDOW: u32 = 0x0800_0000;
/// 2026-12-01T18:30:00.000Z as FILETIME ticks.
const T0: u64 = 116_444_736_000_000_000 + 1_796_149_800_000 * 10_000;
const SEC: u64 = 10_000_000;

static NEXT: AtomicUsize = AtomicUsize::new(0);
struct Fixture(PathBuf);
impl Fixture {
    fn new() -> Self {
        let root = std::env::var_os("WINWATCH_TEST_ROOT")
            .map_or_else(std::env::temp_dir, PathBuf::from)
            .join(format!(
                "orphan-scan-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
        fs::create_dir(&root).unwrap();
        Self(root)
    }
    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
    fn invoke(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_winwatch"))
            .args(args)
            .env("WINWATCH_HOME", &self.0)
            .creation_flags(NO_WINDOW)
            .output()
            .unwrap()
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

fn row(pid: u32, ppid: u32, start: u64, image: &str) -> String {
    format!(r#"{{"pid":{pid},"ppid":{ppid},"start":"{start}","image":"{image}","cmdline":null}}"#)
}

/// An exited `sh` (PID 1000) left `timeout -> bash`, and bash holds a visible console window.
fn snapshot(at: u64) -> String {
    let rows = [
        row(4, 0, T0 - 900 * SEC, "System"),
        row(1100, 1000, T0 + SEC, "timeout.exe"),
        row(1200, 1100, T0 + 2 * SEC, "bash.exe"),
    ];
    format!(
        r#"{{"schema":"winwatch.process-snapshot/1","at":"{at}","complete":true,"processes":[{}],"windows":[{{"hwnd":"0x1b","class":"ConsoleWindowClass","visible":true,"owner":{{"pid":1200,"start":"{}"}}}}]}}"#,
        rows.join(","),
        T0 + 2 * SEC
    )
}

fn write(path: &Path, lines: &[String]) {
    fs::write(path, lines.join("\n") + "\n").unwrap();
}

#[test]
fn replay_reports_the_chain_and_its_console_leak_identically_each_time() {
    let fixture = Fixture::new();
    let input = fixture.path("snapshots.jsonl");
    write(&input, &[snapshot(T0 + 10 * SEC), snapshot(T0 + 12 * SEC)]);
    let input = input.to_str().unwrap();
    let first = fixture.invoke(&["orphan-scan", "--input", input]);
    assert_eq!(first.status.code(), Some(3), "{first:?}");
    let stdout = String::from_utf8(first.stdout.clone()).unwrap();
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(lines.len(), 1, "{stdout}");
    for part in [
        r#""schema":"winwatch.orphan-chain-alert/1""#,
        r#""confirmations":2"#,
        r#""rule":"root-launcher:timeout""#,
        r#""console_leak":true"#,
        r#""hwnd":"0x1b","class":"ConsoleWindowClass","visible":true,"create_no_window":"absent""#,
    ] {
        assert!(lines[0].contains(part), "{part} in {}", lines[0]);
    }
    let second = fixture.invoke(&["orphan-scan", "--input", input]);
    assert_eq!(second.stdout, first.stdout);
    assert!(String::from_utf8_lossy(&first.stderr).contains("1 orphan chain alert(s)"));
}

#[test]
fn unreadable_malformed_or_misused_input_is_refused() {
    let fixture = Fixture::new();
    let missing = fixture.path("missing.jsonl");
    let out = fixture.invoke(&["orphan-scan", "--input", missing.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(1));

    let malformed = fixture.path("malformed.jsonl");
    write(&malformed, &[snapshot(T0), "{\"schema\":\"other\"}".into()]);
    let out = fixture.invoke(&["orphan-scan", "--input", malformed.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stderr).contains("line 2:"));

    let incomplete = fixture.path("incomplete.jsonl");
    write(
        &incomplete,
        &[snapshot(T0).replace(r#""complete":true"#, r#""complete":false"#)],
    );
    let out = fixture.invoke(&["orphan-scan", "--input", incomplete.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());

    let out = fixture.invoke(&["orphan-scan", "--input", "x", "--settle-ms", "5"]);
    assert_eq!(out.status.code(), Some(2));
}

#[test]
fn a_live_scan_finds_a_command_left_running_by_an_exited_shell() {
    let fixture = Fixture::new();
    // The shell starts a long-running child without waiting and exits; both start windowless.
    let mut shell = Command::new("cmd.exe")
        .raw_arg("/d /c start \"\" /b ping -n 30 127.0.0.1")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(NO_WINDOW)
        .spawn()
        .unwrap();
    let shell_pid = shell.id();
    assert!(shell.wait().unwrap().success());

    let record = fixture.path("live.jsonl");
    let out = fixture.invoke(&[
        "orphan-scan",
        "--settle-ms",
        "200",
        "--launcher",
        "ping",
        "--record",
        record.to_str().unwrap(),
    ]);
    let stdout = String::from_utf8(out.stdout.clone()).unwrap();
    let ours = stdout.lines().find(|line| {
        line.contains(&format!(r#""parent":{{"pid":{shell_pid},"state":"exited""#))
            && line
                .to_ascii_lowercase()
                .contains(r#""rule":"root-launcher:ping""#)
    });
    // Stop the orphan whether or not the scan found it.
    for line in stdout
        .lines()
        .filter(|l| l.contains(&format!(r#""ppid":{shell_pid},"#)))
    {
        if let Some(pid) = line
            .split(r#""root":{"pid":"#)
            .nth(1)
            .and_then(|rest| rest.split(',').next())
        {
            let _ = Command::new("taskkill.exe")
                .args(["/PID", pid, "/F"])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .creation_flags(NO_WINDOW)
                .status();
        }
    }
    assert_eq!(out.status.code(), Some(3), "{out:?}");
    let ours = ours.unwrap_or_else(|| panic!("no alert for the orphaned child in {stdout}"));
    assert!(ours.contains(r#""confirmations":2"#));
    // The child shares the shell's windowless console: no console window, no leak.
    assert!(ours.contains(r#""console_leak":false"#), "{ours}");
    let recorded = fs::read_to_string(&record).unwrap();
    assert_eq!(recorded.lines().count(), 2);
    assert!(
        recorded
            .lines()
            .all(|l| l.starts_with(r#"{"schema":"winwatch.process-snapshot/1""#))
    );
}
