#![cfg(windows)]

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::windows::process::CommandExt;
use std::path::PathBuf;
use std::process::{Command, Output};
use std::sync::atomic::{AtomicUsize, Ordering};
use winwatch::ffi::{GetCurrentProcess, GetProcessTimes, now_ticks};
use winwatch::process_starts::{Json, NO_WINDOW, parse_json};
use winwatch::record::{TICKS_PER_SEC, UNIX_EPOCH_TICKS, iso, js};

const ROOT: u64 = UNIX_EPOCH_TICKS + TICKS_PER_SEC;
const CLIENT: u64 = ROOT + TICKS_PER_SEC;
const HOST: u64 = CLIENT + 2 * TICKS_PER_SEC;
const OBSERVED: u64 = HOST + TICKS_PER_SEC;
static NEXT: AtomicUsize = AtomicUsize::new(0);

struct Fixture(PathBuf);

impl Fixture {
    fn new(consoles: bool) -> Self {
        let path = std::env::temp_dir().join(format!(
            "winwatch-sweep-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        let fixture = Self(path);
        fixture.heartbeat(consoles, 0, now_ticks(), test_process_start());
        fixture
    }

    fn heartbeat(&self, consoles: bool, errors: u64, at: u64, start: u64) {
        let pid = std::process::id();
        fs::write(
            self.0.join("state.json"),
            format!(
                r#"{{"pid":{pid},"start":"{start}","at":{},"write_errors":{errors},"consoles_written":{consoles}}}"#,
                js(&iso(at))
            ),
        )
        .unwrap();
    }

    fn append(&self, name: &str, body: &str) {
        OpenOptions::new()
            .create(true)
            .append(true)
            .open(self.0.join(name))
            .unwrap()
            .write_all(body.as_bytes())
            .unwrap();
    }

    fn run(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_winwatch"))
            .creation_flags(NO_WINDOW)
            .env("WINWATCH_HOME", &self.0)
            .args(args)
            .output()
            .unwrap()
    }

    fn start(&self) -> String {
        let output = self.run(&["sweep-start"]);
        assert_code(&output, 0);
        String::from_utf8(output.stdout).unwrap().trim().to_owned()
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

fn test_process_start() -> u64 {
    let (mut start, mut exit, mut kernel, mut user) = Default::default();
    // SAFETY: queries the current process pseudo-handle with four valid FILETIME outputs.
    assert_ne!(
        unsafe {
            GetProcessTimes(
                GetCurrentProcess(),
                &mut start,
                &mut exit,
                &mut kernel,
                &mut user,
            )
        },
        0
    );
    start.ticks()
}

fn assert_code(output: &Output, code: i32) {
    assert_eq!(output.status.code(), Some(code), "{:?}", output);
}

fn document(output: Output, code: i32) -> Json {
    assert_code(&output, code);
    let json = String::from_utf8(output.stdout).unwrap();
    assert!(!json.contains("private test payload"));
    parse_json(&json).unwrap()
}

fn number(record: &Json, key: &str) -> u64 {
    record.get(key).unwrap().as_u64().unwrap()
}

fn label(record: &Json, key: &str) -> String {
    record.get(key).unwrap().as_str().unwrap().into()
}

fn window() -> String {
    format!(
        "{{\"kind\":\"window\",\"at\":{},\"owner\":{{\"pid\":299,\"unknown\":true}},\"title\":\"private test payload\"}}\n",
        js(&iso(OBSERVED))
    )
}

fn process(pid: u32, ppid: u32, start: u64) -> String {
    format!(r#"{{"pid":{pid},"ppid":{ppid},"start":"{start}","cmdline":"private test payload"}}"#)
}

fn spawn(host: &str, client: &str, ancestry: &str) -> String {
    format!(
        "{{\"kind\":\"console-host\",\"at\":{},\"host\":{host},\"client\":{client},\"chain\":[{ancestry}]}}\n",
        js(&iso(OBSERVED))
    )
}

#[test]
fn assertion_reads_only_appends_and_reports_a_window_with_unknown_generation() {
    let fixture = Fixture::new(true);
    // Prior history can be large; only its length and final byte are needed.
    fixture.append("windows.jsonl", &" ".repeat(2 << 20));
    fixture.append("windows.jsonl", "\n");
    let token = fixture.start();
    let pass = document(fixture.run(&["assert-zero", "--since", &token]), 0);
    assert_eq!(label(&pass, "result"), "pass");
    assert_eq!(label(&pass, "coverage"), "unknown");
    assert_eq!(number(&pass, "bytes_read"), 0);
    fixture.append("consoles.jsonl", "incomplete console row");
    let row = window().replace('\n', "\r\n");
    fixture.append("windows.jsonl", &row);
    let fail = document(fixture.run(&["assert-zero", "--since", &token]), 3);
    assert_eq!(label(&fail, "result"), "fail");
    assert_eq!(number(&fail, "visible_windows"), 1);
    assert_eq!(number(&fail, "bytes_read"), row.len() as u64);
    assert_eq!(number(fail.get("first_window").unwrap(), "pid"), 299);
}

#[test]
fn fifty_agents_are_attributed_in_one_pass_with_generation_and_nearest_root_checks() {
    let fixture = Fixture::new(true);
    let token = fixture.start();
    let mut controls = vec!["console-attribution".into(), "--since".into(), token];
    let mut rows = String::new();
    for i in (0..50).rev() {
        let root_pid = 1000 + i;
        let client_pid = 2000 + i;
        controls.extend([
            "--agent".to_owned(),
            format!("agent-{i:02}={root_pid}:{ROOT}"),
        ]);
        if i == 49 {
            continue; // Agent without a recorded host remains in the result.
        }
        let root = process(root_pid, 0, ROOT);
        let client = process(client_pid, root_pid, CLIENT);
        let host = process(3000 + i, client_pid, HOST);
        let row = spawn(&host, &client, &root);
        rows.push_str(&row);
        if i == 0 {
            rows.push_str(&row); // A host generation is counted once.
            rows.push_str(&spawn(
                &process(4000, client_pid, HOST),
                &process(client_pid, root_pid, CLIENT + 1),
                &root,
            ));
            rows.push_str(&spawn(
                &process(4001, client_pid, HOST),
                &client,
                &process(root_pid, 0, ROOT + 1), // Reused root PID.
            ));
        }
    }
    controls.extend([
        "--agent".to_owned(),
        format!("agent-48=2048:{CLIENT}"), // A second root for the same label.
    ]);
    rows.push_str(&spawn(
        &process(4002, 5555, HOST),
        &process(5555, 1001, CLIENT),
        &process(1002, 1001, ROOT), // Recorded chain disagrees with the parent PID.
    ));
    rows.push_str(&spawn(
        &process(4003, 5555, 0),
        &process(5555, 1001, CLIENT),
        "",
    ));
    fixture.append("consoles.jsonl", &rows);
    let args: Vec<_> = controls.iter().map(String::as_str).collect();
    let result = document(fixture.run(&args), 0);
    let groups = result.get("agents").unwrap().as_array().unwrap();
    assert_eq!(groups.len(), 50);
    assert_eq!(number(&result, "bytes_read"), rows.len() as u64);
    assert_eq!(number(&result, "known_console_hosts"), 52);
    assert_eq!(number(&result, "unattributed_console_hosts"), 2);
    assert_eq!(number(&result, "unknown_host_rows"), 1);
    for (i, row) in groups.iter().enumerate() {
        assert_eq!(label(row, "agent"), format!("agent-{i:02}"));
        let processes = row.get("processes").unwrap().as_array().unwrap();
        if i == 49 {
            assert_eq!(number(row, "console_hosts"), 0);
            assert!(processes.is_empty());
        } else {
            assert_eq!(number(row, "console_hosts"), if i == 0 { 2 } else { 1 });
            assert_eq!(number(&processes[0], "pid"), 2000 + i as u64);
            assert_eq!(label(&processes[0], "start"), CLIENT.to_string());
            if i == 0 {
                assert_eq!(label(&processes[1], "start"), (CLIENT + 1).to_string());
            }
        }
    }
}

#[test]
fn nearest_matching_root_owns_the_host_only_once() {
    let fixture = Fixture::new(true);
    let token = fixture.start();
    fixture.append(
        "consoles.jsonl",
        &spawn(
            &process(30, 20, HOST),
            &process(20, 10, CLIENT),
            &process(10, 0, ROOT),
        ),
    );
    let report = document(
        fixture.run(&[
            "console-attribution",
            "--since",
            &token,
            "--agent",
            &format!("inner=20:{CLIENT}"),
            "--agent",
            &format!("outer=10:{ROOT}"),
        ]),
        0,
    );
    let groups = report.get("agents").unwrap().as_array().unwrap();
    assert_eq!(number(&groups[0], "console_hosts"), 1);
    assert_eq!(number(&groups[1], "console_hosts"), 0);
}

#[test]
fn partial_malformed_oversized_or_rotated_streams_cannot_pass() {
    for bad in [
        "{".to_owned(),
        "{broken}\n".to_owned(),
        format!("{}0{}\n", "[".repeat(33), "]".repeat(33)),
        format!("{}\n", " ".repeat(1 << 20)),
    ] {
        let fixture = Fixture::new(false);
        let token = fixture.start();
        fixture.append("windows.jsonl", &bad);
        let output = fixture.run(&["assert-zero", "--since", &token]);
        assert_code(&output, 1);
        assert!(output.stdout.is_empty());
    }
    let fixture = Fixture::new(false);
    fixture.append("windows.jsonl", &window());
    let token = fixture.start();
    fs::rename(
        fixture.0.join("windows.jsonl"),
        fixture.0.join("windows.jsonl.1"),
    )
    .unwrap();
    fixture.append("windows.jsonl", &window());
    let output = fixture.run(&["assert-zero", "--since", &token]);
    assert_code(&output, 1);
    assert!(output.stdout.is_empty());
}

#[test]
fn partial_append_after_a_visible_record_cannot_emit_a_successful_reading() {
    let fixture = Fixture::new(false);
    let token = fixture.start();
    fixture.append("windows.jsonl", &window());
    fixture.append("windows.jsonl", "{");
    let output = fixture.run(&["assert-zero", "--since", &token]);
    assert_code(&output, 1);
    assert!(output.stdout.is_empty());
    assert_code(&fixture.run(&["sweep-start"]), 1);
}

#[test]
fn truncation_and_replacement_at_the_same_path_are_refused() {
    let fixture = Fixture::new(false);
    let name = "windows.jsonl";
    let row = window();
    fixture.append(name, &row);
    let token = fixture.start();
    let path = fixture.0.join(name);
    fs::write(&path, []).unwrap();
    assert_code(&fixture.run(&["assert-zero", "--since", &token]), 1);
    fs::rename(&path, fixture.0.join("moved.jsonl")).unwrap();
    fixture.append(name, &row);
    assert_code(&fixture.run(&["assert-zero", "--since", &token]), 1);
}

#[test]
fn conflicting_host_generations_are_refused_without_partial_output() {
    let fixture = Fixture::new(true);
    let token = fixture.start();
    for client_start in [CLIENT, CLIENT + 1] {
        fixture.append(
            "consoles.jsonl",
            &spawn(
                &process(30, 20, HOST),
                &process(20, 10, client_start),
                &process(10, 0, ROOT),
            ),
        );
    }
    let output = fixture.run(&[
        "console-attribution",
        "--since",
        &token,
        "--agent",
        &format!("one=10:{ROOT}"),
    ]);
    assert_code(&output, 1);
    assert!(output.stdout.is_empty());
}

#[test]
fn a_checkpoint_is_bound_to_directory_recorder_generation_and_error_counter() {
    let fixture = Fixture::new(false);
    let token = fixture.start();
    let other = Fixture::new(false).run(&["assert-zero", "--since", &token]);
    assert_code(&other, 1);
    for (errors, age, start) in [
        (1, 0, test_process_start()),
        (0, 80 * TICKS_PER_SEC, test_process_start()),
        (0, 0, test_process_start() - 1),
    ] {
        fixture.heartbeat(false, errors, now_ticks() - age, start);
        let failure = fixture.run(&["assert-zero", "--since", &token]);
        assert_code(&failure, 1);
        assert!(failure.stdout.is_empty());
    }
    fs::remove_file(fixture.0.join("state.json")).unwrap();
    assert_code(&fixture.run(&["sweep-start"]), 1);
}

#[test]
fn bad_controls_and_uncollected_consoles_are_reported() {
    let fixture = Fixture::new(false);
    let token = fixture.start();
    let agent = format!("one=10:{ROOT}");
    for args in [
        vec!["sweep-start", "--extra"],
        vec!["assert-zero", "--since", "bad"],
        vec!["assert-zero", "--since", &token, "--since", &token],
        vec!["console-attribution", "--since", &token],
        vec![
            "console-attribution",
            "--since",
            &token,
            "--agent",
            "one=10:0",
        ],
        vec![
            "console-attribution",
            "--since",
            &token,
            "--agent",
            &agent,
            "--agent",
            &agent,
        ],
    ] {
        assert_code(&fixture.run(&args), 2);
    }
    let uncollected = fixture.run(&["console-attribution", "--since", &token, "--agent", &agent]);
    assert_code(&uncollected, 1);
    assert!(uncollected.stdout.is_empty());
}

fn named_process(pid: u32, ppid: u32, start: u64, image: &str) -> String {
    format!(
        r#"{{"pid":{pid},"ppid":{ppid},"start":"{start}","image":{},"path":"private test payload","cmdline":"private test payload"}}"#,
        js(image)
    )
}

fn owner_window(owner: &str, chain: &str) -> String {
    format!(
        "{{\"kind\":\"window\",\"at\":{},\"owner\":{owner},\"chain\":[{chain}],\"title\":\"private test payload\"}}\n",
        js(&iso(OBSERVED))
    )
}

#[test]
fn fifty_wrapper_trees_share_generation_checked_console_and_window_metrics() {
    let fixture = Fixture::new(true);
    let token = fixture.start();
    let images = [
        "eval-launcher.exe",
        "python.exe",
        "uv.exe",
        "node.exe",
        "codex.exe",
    ];
    let mut controls = vec!["--since".into(), token];
    let mut consoles = String::new();
    let mut windows = String::new();
    for i in 0..50 {
        let first = 1000 + 10 * i;
        controls.extend(["--agent".into(), format!("agent-{i:02}={first}:{ROOT}")]);
        if i == 49 {
            continue;
        }
        let mut steps = Vec::new();
        for (j, image) in images.iter().enumerate() {
            let pid = first + j as u32;
            steps.push(named_process(
                pid,
                if j == 0 { 0 } else { pid - 1 },
                ROOT + j as u64,
                image,
            ));
        }
        let leaf = &steps[4];
        let chain = steps[..4]
            .iter()
            .rev()
            .cloned()
            .collect::<Vec<_>>()
            .join(",");
        let host = named_process(first + 5, first + 4, HOST, "conhost.exe");
        let console_row = spawn(&host, leaf, &chain);
        consoles.push_str(&console_row);
        windows.push_str(&owner_window(leaf, &chain));
        if i == 0 {
            consoles.push_str(&console_row); // Same host generation, only one count.
            windows.push_str(&owner_window(leaf, &chain)); // Repeated observation, counted again.
        }
    }
    // A recycled parent generation cannot manufacture a shorter or longer path.
    let leaf = named_process(7001, 1000, CLIENT, "python.exe");
    let reused = named_process(1000, 0, ROOT + 1, "eval-launcher.exe");
    consoles.push_str(&spawn(&process(7002, 7001, HOST), &leaf, &reused));
    windows.push_str(&owner_window(&leaf, &reused));
    windows.push_str(&window()); // Unknown owner identity.
    fixture.append("consoles.jsonl", &consoles);
    fixture.append("windows.jsonl", &windows);

    for (verb, key) in [
        ("console-attribution", "console_hosts"),
        ("window-attribution", "visible_windows"),
    ] {
        let mut args = vec![verb];
        args.extend(controls.iter().map(String::as_str));
        let report = document(fixture.run(&args), 0);
        assert_eq!(label(&report, "coverage"), "unknown");
        let agents = report.get("agents").unwrap().as_array().unwrap();
        assert_eq!(agents.len(), 50);
        for (i, agent) in agents.iter().enumerate() {
            assert_eq!(label(agent, "agent"), format!("agent-{i:02}"));
            let processes = agent.get("processes").unwrap().as_array().unwrap();
            if i == 49 {
                assert_eq!(number(agent, key), 0);
                assert_eq!(agent.get("max_wrapper_depth"), Some(&Json::Null));
                assert!(processes.is_empty());
                continue;
            }
            assert_eq!(
                number(agent, key),
                if i == 0 && verb == "window-attribution" {
                    2
                } else {
                    1
                }
            );
            assert_eq!(number(agent, "max_wrapper_depth"), 4);
            assert_eq!(processes.len(), 1);
            let process = &processes[0];
            assert_eq!(number(process, "wrapper_depth"), 4);
            let chain = process.get("wrapper_chain").unwrap().as_array().unwrap();
            assert_eq!(chain.len(), 5);
            for (j, step) in chain.iter().enumerate() {
                assert_eq!(label(step, "image"), images[j]);
                assert_eq!(number(step, "pid"), (1000 + 10 * i + j) as u64);
                assert_eq!(label(step, "start"), (ROOT + j as u64).to_string());
            }
            if verb == "console-attribution" {
                assert_eq!(label(process, "creation_flags"), "unknown");
                assert_eq!(
                    process.get("possible_missing_create_no_window"),
                    Some(&Json::Bool(true))
                );
                assert_eq!(
                    process.get("launch_site_review_required"),
                    Some(&Json::Bool(true))
                );
            } else {
                assert!(process.get("possible_missing_create_no_window").is_none());
            }
        }
        if verb == "console-attribution" {
            assert_eq!(number(&report, "known_console_hosts"), 50);
            assert_eq!(number(&report, "unattributed_console_hosts"), 1);
        } else {
            assert_eq!(number(&report, "visible_windows"), 52);
            assert_eq!(number(&report, "unattributed_windows"), 1);
            assert_eq!(number(&report, "unknown_owner_rows"), 1);
        }
    }
}

#[test]
fn window_attribution_uses_the_nearest_root_without_reading_console_records() {
    let fixture = Fixture::new(false);
    let token = fixture.start();
    let root = named_process(10, 0, ROOT, "eval-launcher.exe");
    let owner = named_process(20, 10, CLIENT, "python.exe");
    fixture.append("windows.jsonl", &owner_window(&owner, &root));
    fixture.append("consoles.jsonl", "unrelated malformed record");
    let report = document(
        fixture.run(&[
            "window-attribution",
            "--since",
            &token,
            "--agent",
            &format!("inner=20:{CLIENT}"),
            "--agent",
            &format!("outer=10:{ROOT}"),
        ]),
        0,
    );
    let groups = report.get("agents").unwrap().as_array().unwrap();
    assert_eq!(number(&groups[0], "visible_windows"), 1);
    assert_eq!(number(&groups[0], "max_wrapper_depth"), 0);
    assert_eq!(number(&groups[1], "visible_windows"), 0);
}

#[test]
fn inconsistent_parent_links_and_repeated_pids_are_not_attributed() {
    let fixture = Fixture::new(true);
    let token = fixture.start();
    let root = named_process(10, 0, ROOT, "eval-launcher.exe");
    let leaf = named_process(20, 30, CLIENT, "codex.exe");
    let middle = named_process(30, 20, ROOT, "node.exe");
    let repeated = named_process(20, 10, ROOT, "uv.exe");
    let chain = format!("{middle},{repeated},{root}");
    fixture.append(
        "consoles.jsonl",
        &spawn(&process(40, 20, HOST), &leaf, &chain),
    );
    fixture.append("windows.jsonl", &owner_window(&leaf, &chain));
    let registration = format!("root=10:{ROOT}");
    for (verb, count) in [
        ("console-attribution", "unattributed_console_hosts"),
        ("window-attribution", "unattributed_windows"),
    ] {
        let report = document(
            fixture.run(&[verb, "--since", &token, "--agent", &registration]),
            0,
        );
        assert_eq!(number(&report, count), 1);
        let groups = report.get("agents").unwrap().as_array().unwrap();
        assert!(
            groups[0]
                .get("processes")
                .unwrap()
                .as_array()
                .unwrap()
                .is_empty()
        );
    }
}
