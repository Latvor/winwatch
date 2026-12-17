//! Synthetic console-spawn fixtures: recorded window rows built in the resident's exact shape.

use super::*;
use crate::process_starts::parse_json;
use crate::record::{TICKS_PER_SEC, UNIX_EPOCH_TICKS, js, js_opt};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

const AT: &str = "2026-12-01T18:30:00.123Z";
/// `AT` as FILETIME ticks.
const AT_TICKS: u64 = UNIX_EPOCH_TICKS + 1_796_149_800_123 * 10_000;

/// A process entry as `Proc::json` writes it, including a full image path the alert must not carry.
fn proc_row(pid: u32, ppid: u32, image: &str, cmdline: Option<&str>) -> String {
    born(
        pid,
        ppid,
        image,
        cmdline,
        134_000_000_000_000_000 + u64::from(pid),
    )
}

fn born(pid: u32, ppid: u32, image: &str, cmdline: Option<&str>, start: u64) -> String {
    format!(
        r#"{{"pid":{pid},"ppid":{ppid},"start":"{}","image":{},"path":{},"cmdline":{},"alive":true}}"#,
        start,
        js(image),
        js(&format!("fixture-root\\bin\\{image}")),
        js_opt(cmdline)
    )
}

fn unknown(pid: u32) -> String {
    format!(r#"{{"pid":{pid},"unknown":true}}"#)
}

/// A `window` record as the resident writes it.
fn window_row(class: &str, owner: &str, chain: &[String], consoles: &[String]) -> String {
    format!(
        r#"{{"kind":"window","at":"{AT}","hwnd":"0x1a2b","class":{},"title":"secret-title --token t0p","rect":[0,0,800,600],"style":"0x14cf0000","exstyle":"0x100","owner":{owner},"chain":[{}],"consoles":[{}],"consoles_omitted":0}}"#,
        js(class),
        chain.join(","),
        consoles.join(",")
    )
}

fn console_candidate(host: &str, client: &str, chain: &[String]) -> String {
    format!(
        r#"{{"at":"{AT}","host":{host},"client":{client},"chain":[{}]}}"#,
        chain.join(",")
    )
}

fn explorer(pid: u32) -> String {
    proc_row(pid, 4000, "explorer.exe", Some("explorer.exe"))
}

/// The detector an operator configures: the built-in markers plus these neutral names.
fn operator_detector() -> Detector {
    let mut detector = Detector::default();
    detector
        .add_names(
            "build-runner
# comment
  job-queue 
batch-worker
service-host
",
        )
        .unwrap();
    detector
}

fn alerts(line: &str) -> Vec<Alert> {
    alerts_for_line(&operator_detector(), line)
}

fn markers(alert: &Alert) -> Vec<(usize, Marker)> {
    alert.matches.clone()
}

#[test]
fn console_window_under_a_background_parent_alerts_at_its_depth() {
    let line = window_row(
        VISIBLE_CONSOLE_CLASS,
        &proc_row(300, 200, "cmd.exe", Some("cmd.exe /c build.cmd")),
        &[
            proc_row(
                200,
                100,
                "batch-worker.exe",
                Some("batch-worker run --uses cpu=8 -- build"),
            ),
            explorer(100),
        ],
        &[],
    );
    let found = alerts(&line);
    assert_eq!(found.len(), 1);
    let alert = &found[0];
    assert_eq!(alert.evidence, Evidence::ConsoleWindow);
    assert_eq!(alert.process.pid, 300);
    assert_eq!(
        alert.parent_chain.iter().map(|p| p.pid).collect::<Vec<_>>(),
        [200, 100]
    );
    assert_eq!(markers(alert), [(1, Marker::Image("batch-worker".into()))]);
    assert_eq!(alert.at(), AT);
}

#[test]
fn every_configured_marker_is_found_through_the_ancestor_chain() {
    let cases: [(&str, Option<&str>, Marker); 7] = [
        (
            "build-runner.exe",
            None,
            Marker::Image("build-runner".into()),
        ),
        ("JOB-QUEUE.EXE", None, Marker::Image("job-queue".into())),
        (
            "batch-worker.exe",
            None,
            Marker::Image("batch-worker".into()),
        ),
        (
            "service-host.exe",
            Some("service-host serve"),
            Marker::Image("service-host".into()),
        ),
        (
            "pythonw.exe",
            Some("pythonw.exe -I app.pyw"),
            Marker::Image("pythonw".into()),
        ),
        (
            "python.exe",
            Some("\"py\\python.exe\" -I \"jobs\\quota.py\" --refresh"),
            Marker::Script("quota.py".into()),
        ),
        (
            "pwsh.exe",
            Some("pwsh.exe -NoProfile -NonInteractive -File job.ps1"),
            Marker::HeadlessShell,
        ),
    ];
    for (image, cmdline, marker) in cases {
        // The background process sits three links up: child console -> wrapper -> wrapper -> marker.
        let line = window_row(
            VISIBLE_CONSOLE_CLASS,
            &proc_row(40, 30, "conhost-client.exe", None),
            &[
                proc_row(30, 20, "cmd.exe", Some("cmd /c run")),
                proc_row(20, 10, "node.exe", Some("node wrapper.js")),
                proc_row(10, 5, image, cmdline),
                explorer(5),
            ],
            &[],
        );
        let found = alerts(&line);
        assert_eq!(found.len(), 1, "{image}");
        assert_eq!(markers(&found[0]), [(3, marker)], "{image}");
    }
}

#[test]
fn all_markers_are_reported_nearest_first() {
    let line = window_row(
        VISIBLE_CONSOLE_CLASS,
        &proc_row(9, 8, "python.exe", Some("python.exe -c pass")),
        &[
            proc_row(8, 7, "python.exe", Some("python.exe quota.py")),
            proc_row(7, 6, "pythonw.exe", Some("pythonw.exe scheduler.pyw")),
            proc_row(
                6,
                2,
                "svchost.exe",
                Some("svchost.exe -k netsvcs -p -s Schedule"),
            ),
            unknown(2),
        ],
        &[],
    );
    let found = alerts(&line);
    assert_eq!(
        markers(&found[0]),
        [
            (1, Marker::Script("quota.py".into())),
            (2, Marker::Image("pythonw".into())),
            (3, Marker::ScheduledTask),
        ]
    );
    let out = found[0].ndjson();
    assert!(out.contains(r#"{"pid":2,"unknown":true}"#), "{out}");
}

#[test]
fn a_headless_shell_owning_its_own_console_alerts_at_depth_zero() {
    for cmdline in [
        "pwsh.exe -NoProfile -NonInteractive -Command Get-Date",
        "pwsh -noni -c 1",
        "powershell.exe -WindowStyle Hidden -File x.ps1",
        "powershell.exe -w hidden -File x.ps1",
        "\"tools\\PowerShell 7\\pwsh.exe\" /NonInteractive",
    ] {
        let image = if cmdline.contains("powershell") {
            "powershell.exe"
        } else {
            "pwsh.exe"
        };
        let line = window_row(
            VISIBLE_CONSOLE_CLASS,
            &proc_row(50, 40, image, Some(cmdline)),
            &[explorer(40)],
            &[],
        );
        let found = alerts(&line);
        assert_eq!(found.len(), 1, "{cmdline}");
        assert_eq!(
            markers(&found[0]),
            [(0, Marker::HeadlessShell)],
            "{cmdline}"
        );
    }
}

#[test]
fn interactive_and_unrelated_windows_do_not_alert() {
    let interactive = [
        proc_row(50, 40, "pwsh.exe", Some("pwsh.exe -NoProfile")),
        proc_row(
            50,
            40,
            "pwsh.exe",
            Some("pwsh.exe -NoLogo -WindowStyle Normal"),
        ),
        proc_row(50, 40, "cmd.exe", Some("cmd.exe")),
        // Substrings, paths and arguments that merely mention a marker are not that marker.
        proc_row(50, 40, "job-queuewood.exe", Some("job-queuewood.exe")),
        proc_row(
            50,
            40,
            "batch-worker-viewer.exe",
            Some("batch-worker-viewer.exe"),
        ),
        proc_row(50, 40, "python.exe", Some("python.exe quota.py.bak")),
        proc_row(
            50,
            40,
            "notepad.exe",
            Some("notepad.exe notes\\batch-worker\\service-host.txt"),
        ),
        proc_row(
            50,
            40,
            "svchost.exe",
            Some("svchost.exe -k netsvcs -p -s Themes"),
        ),
    ];
    for owner in &interactive {
        let line = window_row(VISIBLE_CONSOLE_CLASS, owner, &[explorer(40)], &[]);
        assert!(alerts(&line).is_empty(), "{owner}");
    }
    let background_chain = [proc_row(40, 30, "batch-worker.exe", None), explorer(30)];
    for class in ["Chrome_WidgetWin_1", "PseudoConsoleWindow", "#32770"] {
        let line = window_row(
            class,
            &proc_row(50, 40, "cmd.exe", None),
            &background_chain,
            &[],
        );
        assert!(alerts(&line).is_empty(), "{class}");
    }
    let host_row = format!(
        r#"{{"kind":"console-host","at":"{AT}","host":{},"client":{},"chain":[{}]}}"#,
        proc_row(60, 50, "conhost.exe", None),
        proc_row(50, 40, "cmd.exe", None),
        background_chain.join(",")
    );
    assert!(
        alerts(&host_row).is_empty(),
        "console hosts alone are not visible windows"
    );
    assert!(alerts("not json").is_empty());
}

#[test]
fn an_unknown_owner_has_no_ancestry_to_blame() {
    let line = window_row(VISIBLE_CONSOLE_CLASS, &unknown(77), &[], &[]);
    assert!(alerts(&line).is_empty());
}

#[test]
fn terminal_handoff_candidates_are_opt_in_bounded_and_counted() {
    let terminal = proc_row(70, 60, "WindowsTerminal.exe", None);
    let host = |pid: u32, ms_before: u64| {
        born(
            pid,
            pid - 1,
            "OpenConsole.exe",
            None,
            AT_TICKS - ms_before * 10_000,
        )
    };
    let line = window_row(
        TERMINAL_CLASS,
        &terminal,
        &[explorer(60)],
        &[
            // Born 5 s before the window: outside the handoff interval even under a background root.
            console_candidate(
                &host(66, 5_000),
                &proc_row(65, 64, "cmd.exe", None),
                &[proc_row(64, 60, "job-queue.exe", None)],
            ),
            console_candidate(
                &host(81, 120),
                &proc_row(80, 79, "cmd.exe", Some("cmd /c step")),
                &[
                    proc_row(79, 60, "build-runner.exe", Some("build-runner --suite a")),
                    explorer(60),
                ],
            ),
            console_candidate(
                &host(91, 40),
                &proc_row(90, 60, "pwsh.exe", Some("pwsh.exe")),
                &[explorer(60)],
            ),
            // Unknown host birth cannot be placed in the interval.
            console_candidate(
                &unknown(101),
                &proc_row(100, 99, "cmd.exe", None),
                &[proc_row(99, 60, "batch-worker.exe", None)],
            ),
        ],
    );
    assert!(
        alerts(&line).is_empty(),
        "terminal candidates are off by default"
    );
    let mut detector = operator_detector();
    detector.set_terminal_candidates(true);
    let found = alerts_for_line(&detector, &line);
    assert_eq!(found.len(), 1);
    let alert = &found[0];
    assert_eq!(alert.evidence, Evidence::TerminalCandidate(2));
    assert_eq!(alert.process.pid, 80);
    assert_eq!(alert.host.as_ref().map(|h| h.pid), Some(81));
    assert_eq!(markers(alert), [(1, Marker::Image("build-runner".into()))]);
    let out = alert.ndjson();
    assert!(
        out.contains(r#""evidence":"terminal-handoff-candidate""#),
        "{out}"
    );
    assert!(out.contains(r#""handoff_candidates":2"#), "{out}");
    // A host born after the window, or exactly at the interval edge.
    let late = line.replace(
        &format!("\"start\":\"{}\"", AT_TICKS - 120 * 10_000),
        &format!("\"start\":\"{}\"", AT_TICKS + TICKS_PER_SEC),
    );
    assert!(alerts_for_line(&detector, &late).is_empty());
    // Candidates of a classic console window are ignored: its owner is the direct evidence.
    let classic = line.replace(TERMINAL_CLASS, VISIBLE_CONSOLE_CLASS);
    assert!(alerts_for_line(&detector, &classic).is_empty());
}

#[test]
fn alert_records_scrub_secrets_and_omit_paths_and_titles() {
    let line = window_row(
        VISIBLE_CONSOLE_CLASS,
        &proc_row(
            300,
            200,
            "git.exe",
            Some("git.exe clone https://bot:hunter2@example.invalid/r.git --token tok123"),
        ),
        &[
            proc_row(
                200,
                100,
                "job-queue.exe",
                Some(
                    "job-queue.exe -H \"Authorization: Bearer abc.def\" --api-key=k-999 sk-abcdefghijklmnopqrstuvwx",
                ),
            ),
            proc_row(
                100,
                90,
                "pwsh.exe",
                Some("pwsh.exe -NonInteractive -EncodedCommand SQBFAFgA"),
            ),
        ],
        &[],
    );
    let found = alerts(&line);
    assert_eq!(found.len(), 1);
    let out = found[0].ndjson();
    for secret in [
        "hunter2",
        "tok123",
        "abc.def",
        "k-999",
        "sk-abcdefghijklmnopqrstuvwx",
        "SQBFAFgA",
        "fixture-root",
        "secret-title",
        "t0p",
    ] {
        assert!(!out.contains(secret), "{secret} leaked: {out}");
    }
    assert!(
        out.contains("https://[redacted]@example.invalid/r.git --token [redacted]"),
        "{out}"
    );
    assert!(
        out.contains(r#"Bearer [redacted]\" --api-key=[redacted] [redacted]"#),
        "{out}"
    );
    assert!(out.contains("-EncodedCommand [redacted]"), "{out}");
    assert_eq!(
        markers(&found[0]),
        [
            (1, Marker::Image("job-queue".into())),
            (2, Marker::HeadlessShell)
        ]
    );
}

#[test]
fn alert_line_is_exact_and_deterministic() {
    let line = window_row(
        VISIBLE_CONSOLE_CLASS,
        &proc_row(300, 200, "cmd.exe", Some("cmd.exe /c x --password p")),
        &[
            proc_row(200, 100, "service-host.exe", Some("service-host serve")),
            unknown(100),
        ],
        &[],
    );
    let first = alerts(&line);
    let second = alerts(&line);
    assert_eq!(first, second);
    let expected = concat!(
        r#"{"schema":"winwatch.zero-window-alert/1","kind":"create-no-window-regression","#,
        r#""at":"2026-12-01T18:30:00.123Z","evidence":"console-window","#,
        r#""window":{"hwnd":"0x1a2b","class":"ConsoleWindowClass"},"process_name":"cmd.exe","#,
        r#""process":{"pid":300,"start":"134000000000000300","image":"cmd.exe","cmdline":"cmd.exe /c x --password [redacted]"},"#,
        r#""console_host":null,"handoff_candidates":null,"#,
        r#""parent_chain":[{"pid":200,"start":"134000000000000200","image":"service-host.exe","cmdline":"service-host serve"},{"pid":100,"unknown":true}],"#,
        r#""matches":[{"depth":1,"pid":200,"image":"service-host.exe","marker":"image:service-host"}],"#,
        r#""creation_flags":"unknown","launch_site_review_required":true}"#
    );
    assert_eq!(first[0].ndjson(), expected);
    assert!(parse_json(expected).is_ok(), "alert lines are strict JSON");
    assert_eq!(
        first[0].key(),
        "winwatch-zero-window-20261201T183000123Z-0x1a2b-300"
    );
}

#[test]
fn configured_markers_extend_the_defaults() {
    let mut detector = Detector::default();
    detector.add("job-queue-*").unwrap();
    detector.add("Nightly.PS1").unwrap();
    detector.add("worker.exe").unwrap();
    for bad in ["", "*", "a*b", "../x", "a\\x", "a:x", &"x".repeat(65)] {
        assert!(detector.add(bad).is_err(), "{bad:?}");
    }
    let lineage = |image: &str, cmdline: &str| Lineage {
        pid: 1,
        start: Some("1".into()),
        image: Some(image.into()),
        cmdline: Some(cmdline.into()),
    };
    assert_eq!(
        detector.classify(&lineage("job-queue-manager.exe", "")),
        Some(Marker::Image("job-queue-*".into()))
    );
    assert_eq!(
        detector.classify(&lineage("pwsh.exe", "pwsh -File t\\nightly.ps1")),
        Some(Marker::Script("nightly.ps1".into()))
    );
    assert_eq!(
        detector.classify(&lineage("Worker.EXE", "")),
        Some(Marker::Image("worker".into()))
    );
    assert_eq!(
        Detector::default().classify(&lineage("job-queue-manager.exe", "")),
        None
    );
}

#[test]
fn replay_counts_lines_malformed_records_and_alerts_in_order() {
    let hit = |pid: u32| {
        window_row(
            VISIBLE_CONSOLE_CLASS,
            &proc_row(pid, 10, "cmd.exe", None),
            &[proc_row(10, 1, "batch-worker.exe", None)],
            &[],
        )
    };
    let quiet = window_row(
        VISIBLE_CONSOLE_CLASS,
        &proc_row(5, 1, "cmd.exe", None),
        &[explorer(1)],
        &[],
    );
    let input = format!("{}\n\n{quiet}\n{{broken\n{}\r\n", hit(11), hit(12));
    let mut seen = Vec::new();
    let counts = scan(&operator_detector(), input.as_bytes(), |a| {
        seen.push(a.process.pid)
    })
    .unwrap();
    assert_eq!(
        counts,
        ScanCounts {
            lines: 4,
            malformed: 1,
            alerts: 2
        }
    );
    assert_eq!(seen, [11, 12]);
}

#[test]
fn membus_targets_are_loopback_only() {
    for url in [
        "http://127.0.0.1:18421",
        "http://localhost:18421/",
        "http://[::1]:18421",
    ] {
        assert!(MembusTarget::parse(url, "alerts-ns").is_ok(), "{url}");
    }
    for url in [
        "https://127.0.0.1:18421",
        "http://10.0.0.5:18421",
        "http://example.invalid:18421",
        "http://u:p@127.0.0.1:18421",
        "http://127.0.0.1:18421/v2",
        "http://127.0.0.1:0",
        "http://127.0.0.1",
    ] {
        assert!(MembusTarget::parse(url, "alerts-ns").is_err(), "{url}");
    }
    for namespace in ["", "a/b", "a b", "ns%2F"] {
        assert!(
            MembusTarget::parse("http://127.0.0.1:1", namespace).is_err(),
            "{namespace:?}"
        );
    }
}

#[test]
fn membus_request_is_a_guarded_kv_put() {
    let target = MembusTarget::parse("http://127.0.0.1:18421", "alerts-ns").unwrap();
    let request = target.request("k-1", "{\"a\":\"b\"}").unwrap();
    let body = r#"{"ack":"Fast","expected":"Any","value_utf8":"{\"a\":\"b\"}"}"#;
    assert_eq!(
        request,
        format!(
            "PUT /v2/kv/alerts-ns/k-1 HTTP/1.1\r\nHost: 127.0.0.1:18421\r\nContent-Type: application/json\r\nX-Membus-Idempotency-Key: k-1\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
    );
    assert!(target.request("a/b", "x").is_none());
    assert!(target.request("", "x").is_none());
}

fn wait_for(mut done: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while !done() {
        assert!(Instant::now() < deadline, "timed out");
        std::thread::sleep(Duration::from_millis(5));
    }
}

fn sample_alert() -> Alert {
    let line = window_row(
        VISIBLE_CONSOLE_CLASS,
        &proc_row(300, 200, "cmd.exe", Some("cmd --token zzz")),
        &[proc_row(200, 100, "batch-worker.exe", None)],
        &[],
    );
    alerts(&line).remove(0)
}

#[test]
fn membus_sink_delivers_alerts_to_a_loopback_listener() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = std::thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        let mut reader = BufReader::new(stream);
        let mut head = String::new();
        let mut length = 0;
        loop {
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            if let Some(v) = line.strip_prefix("Content-Length: ") {
                length = v.trim().parse().unwrap();
            }
            if line == "\r\n" {
                break;
            }
            head.push_str(&line);
        }
        let mut body = vec![0; length];
        reader.read_exact(&mut body).unwrap();
        reader
            .get_mut()
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}")
            .unwrap();
        (head, String::from_utf8(body).unwrap())
    });
    let target = MembusTarget::parse(&format!("http://127.0.0.1:{port}"), "alerts-ns").unwrap();
    let sink = MembusSink::start(target);
    let alert = sample_alert();
    assert!(sink.offer(&alert));
    let (head, body) = server.join().unwrap();
    assert!(
        head.starts_with(&format!(
            "PUT /v2/kv/alerts-ns/{} HTTP/1.1\r\n",
            alert.key()
        )),
        "{head}"
    );
    let value = parse_json(&body).unwrap();
    let stored = value.get("value_utf8").and_then(|v| v.as_str()).unwrap();
    assert_eq!(stored, alert.ndjson());
    assert!(!stored.contains("zzz"));
    wait_for(|| sink.counts().delivered.load(Ordering::Relaxed) == 1);
    assert_eq!(sink.counts().failed.load(Ordering::Relaxed), 0);
}

#[test]
fn an_unavailable_membus_never_blocks_the_caller() {
    let port = {
        let probe = TcpListener::bind("127.0.0.1:0").unwrap();
        probe.local_addr().unwrap().port()
    };
    let target = MembusTarget::parse(&format!("http://127.0.0.1:{port}"), "alerts-ns").unwrap();
    let sink = MembusSink::start(target);
    let alert = sample_alert();
    let started = Instant::now();
    let mut accepted = 0u64;
    for _ in 0..500 {
        accepted += u64::from(sink.offer(&alert));
    }
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "offer must not wait on the network"
    );
    let dropped = sink.counts().dropped.load(Ordering::Relaxed);
    assert_eq!(accepted + dropped, 500);
    assert!(dropped > 0, "a bounded queue drops the overflow");
    // Each refused connection is bounded by the connect timeout; the first failure is enough here.
    wait_for(|| sink.counts().failed.load(Ordering::Relaxed) >= 1);
    assert_eq!(sink.counts().delivered.load(Ordering::Relaxed), 0);
}
