//! Synthetic process trees: launcher exits, reused PIDs, console windows and replay determinism.

use super::*;
use crate::record::UNIX_EPOCH_TICKS;

/// 2026-12-01T18:30:00.000Z as FILETIME ticks.
const T0: u64 = UNIX_EPOCH_TICKS + 1_796_149_800_000 * 10_000;
const SEC: u64 = 10_000_000;

fn p(pid: u32, ppid: u32, start: u64, image: &str, cmdline: &str) -> Process {
    Process {
        pid,
        ppid,
        start,
        image: Some(image.to_owned()),
        cmdline: (!cmdline.is_empty()).then(|| cmdline.to_owned()),
    }
}

fn window(hwnd: u64, owner: &Process, visible: bool) -> ConsoleWindow {
    ConsoleWindow {
        hwnd,
        class: VISIBLE_CONSOLE_CLASS.to_owned(),
        visible,
        owner_pid: owner.pid,
        owner_start: owner.start,
    }
}

fn snap(at: u64, processes: &[Process], windows: &[ConsoleWindow]) -> Snapshot {
    Snapshot {
        at,
        complete: true,
        processes: processes.to_vec(),
        windows: windows.to_vec(),
    }
}

/// A desktop shell that stays up, and the system root above it.
fn base() -> Vec<Process> {
    vec![
        p(4, 0, T0 - 900 * SEC, "System", ""),
        p(700, 4, T0 - 800 * SEC, "services.exe", ""),
        p(900, 640, T0 - 700 * SEC, "explorer.exe", "explorer.exe"),
    ]
}

/// `sh -> timeout -> bash job.sh -> python worker.py` after `sh` (pid 1000) has exited.
fn launcher_tree() -> Vec<Process> {
    let mut rows = base();
    rows.extend([
        p(
            1100,
            1000,
            T0 + SEC,
            "timeout.exe",
            "timeout 600 bash job.sh",
        ),
        p(1200, 1100, T0 + 2 * SEC, "bash.exe", "bash job.sh"),
        p(
            1300,
            1200,
            T0 + 3 * SEC,
            "python.exe",
            "python worker.py --token hunter2",
        ),
    ]);
    rows
}

fn two(processes: &[Process], windows: &[ConsoleWindow]) -> Vec<Snapshot> {
    vec![
        snap(T0 + 10 * SEC, processes, windows),
        snap(T0 + 12 * SEC, processes, windows),
    ]
}

fn run(snapshots: &[Snapshot]) -> Report {
    detect(&Rules::default(), snapshots, &History::default()).unwrap()
}

#[test]
fn a_surviving_wrapper_under_an_exited_shell_is_reported_with_its_descendants() {
    let report = run(&two(&launcher_tree(), &[]));
    // explorer.exe (parent 640 absent) is an orphan too, but not a launcher chain.
    assert_eq!(report.orphans, 2);
    assert_eq!(report.alerts.len(), 1);
    let alert = &report.alerts[0];
    assert_eq!(alert.root.pid, 1100);
    assert_eq!(alert.parent, ParentState::Exited);
    assert_eq!(
        alert.matches,
        vec![(0, Rule::RootLauncher("timeout".into()))]
    );
    let members: Vec<(usize, u32)> = alert
        .members
        .iter()
        .map(|m| (m.depth, m.process.pid))
        .collect();
    assert_eq!(members, vec![(0, 1100), (1, 1200), (2, 1300)]);
    assert!(alert.leaks.is_empty());
    assert_eq!(alert.confirmations, 2);
}

#[test]
fn the_alert_line_is_exact_scrubbed_and_path_free() {
    let mut rows = launcher_tree();
    rows[3].image = Some("fixture-root\\bin\\timeout.exe".into());
    let report = run(&two(&rows, &[]));
    let line = report.alerts[0].ndjson();
    let r = T0 + SEC;
    let b = T0 + 2 * SEC;
    let w = T0 + 3 * SEC;
    assert_eq!(
        line,
        format!(
            r#"{{"schema":"winwatch.orphan-chain-alert/1","kind":"orphan-chain","at":"2026-12-01T18:30:12.000Z","first_observed":"2026-12-01T18:30:10.000Z","confirmations":2,"root":{{"pid":1100,"ppid":1000,"start":"{r}","image":"timeout.exe","cmdline":"timeout 600 bash job.sh"}},"parent":{{"pid":1000,"state":"exited","current":null}},"recorded_ancestors":[],"matches":[{{"depth":0,"pid":1100,"image":"timeout.exe","rule":"root-launcher:timeout"}}],"members":[{{"depth":0,"console_host":false,"process":{{"pid":1100,"ppid":1000,"start":"{r}","image":"timeout.exe","cmdline":"timeout 600 bash job.sh"}}}},{{"depth":1,"console_host":false,"process":{{"pid":1200,"ppid":1100,"start":"{b}","image":"bash.exe","cmdline":"bash job.sh"}}}},{{"depth":2,"console_host":false,"process":{{"pid":1300,"ppid":1200,"start":"{w}","image":"python.exe","cmdline":"python worker.py --token [redacted]"}}}}],"members_total":3,"members_omitted":0,"console_hosts":0,"console_leak":false,"console_leaks":[],"creation_flags":"unknown","launch_site_review_required":true}}"#
        )
    );
    assert!(!line.contains("hunter2") && !line.contains("fixture-root"));
    assert_eq!(
        report.alerts[0].key(),
        format!("winwatch-orphan-chain-1100-{r}")
    );
    parse_json(&line).expect("alert lines are JSON");
}

#[test]
fn a_running_parent_keeps_the_chain_quiet() {
    let mut rows = launcher_tree();
    rows.push(p(1000, 900, T0, "sh.exe", "sh -c run"));
    let report = run(&two(&rows, &[]));
    assert!(report.alerts.is_empty());
    assert_eq!(report.orphans, 1, "only explorer.exe");
}

#[test]
fn an_orphan_seen_in_only_the_last_snapshot_is_not_confirmed() {
    let mut first = launcher_tree();
    first.push(p(1000, 900, T0, "sh.exe", "sh -c run"));
    let snapshots = vec![
        snap(T0 + 10 * SEC, &first, &[]),
        snap(T0 + 12 * SEC, &launcher_tree(), &[]),
    ];
    assert!(run(&snapshots).alerts.is_empty());
    // A single snapshot is accepted but confirms only itself.
    let single = run(&snapshots[1..]);
    assert_eq!(single.alerts.len(), 1);
    assert_eq!(single.alerts[0].confirmations, 1);
}

#[test]
fn a_reused_parent_pid_does_not_adopt_the_chain() {
    let mut rows = launcher_tree();
    // PID 1000 now names a process born after the wrapper it supposedly started.
    rows.push(p(1000, 900, T0 + 5 * SEC, "notepad.exe", "notepad.exe"));
    let report = run(&two(&rows, &[]));
    assert_eq!(report.alerts.len(), 1);
    let alert = &report.alerts[0];
    assert!(matches!(&alert.parent, ParentState::Reused(now) if now.pid == 1000));
    assert!(
        alert
            .ndjson()
            .contains(r#""state":"reused","current":{"pid":1000"#)
    );
    // The later-born process is not a descendant of anything in the chain either.
    assert_eq!(alert.members.len(), 3);
}

#[test]
fn a_recorded_exited_shell_is_named_and_matched() {
    let mut history = History::default();
    // A window record from the resident, whose chain recorded the shell while it ran.
    history.add_line(&format!(
        r#"{{"kind":"window","at":"2026-12-01T18:30:05.000Z","owner":{{"pid":1300,"ppid":1200,"start":"{}","image":"python.exe","path":"fixture-root\\python.exe","cmdline":null,"alive":true}},"chain":[{{"pid":1000,"ppid":950,"start":"{}","image":"sh.exe","path":null,"cmdline":"sh -c 'timeout 600 bash job.sh'","alive":true}},{{"pid":950,"ppid":900,"start":"{}","image":"node.exe","path":null,"cmdline":"node agent.js","alive":true}}]}}"#,
        T0 + 3 * SEC,
        T0,
        T0 - SEC
    ));
    let rules = Rules::default();
    let report = detect(&rules, &two(&launcher_tree(), &[]), &history).unwrap();
    let alert = &report.alerts[0];
    let recorded: Vec<u32> = alert.recorded.iter().map(|p| p.pid).collect();
    assert_eq!(recorded, vec![1000, 950]);
    assert_eq!(
        alert.matches,
        vec![
            (0, Rule::RootLauncher("timeout".into())),
            (1, Rule::ExitedLauncher("sh".into())),
        ]
    );
    let line = alert.ndjson();
    assert!(
        line.contains(r#"{"depth":1,"pid":1000,"image":"sh.exe","rule":"exited-launcher:sh"}"#)
    );
    assert!(!line.contains("fixture-root"));
}

#[test]
fn a_non_launcher_root_needs_a_recorded_launcher_parent() {
    // `timeout` and `sh` both exited; only `bash` survives, under an absent parent.
    let mut rows = base();
    rows.push(p(
        1300,
        1100,
        T0 + 3 * SEC,
        "python.exe",
        "python worker.py",
    ));
    assert!(run(&two(&rows, &[])).alerts.is_empty());

    let mut history = History::default();
    history.add_observed(
        p(
            1100,
            1000,
            T0 + SEC,
            "timeout.exe",
            "timeout 600 python worker.py",
        ),
        T0 + 3 * SEC,
    );
    // An older generation of PID 1100 born after the child cannot be its parent.
    history.add_observed(p(1100, 1, T0 + 4 * SEC, "sh.exe", ""), T0 + 5 * SEC);
    let report = detect(&Rules::default(), &two(&rows, &[]), &history).unwrap();
    assert_eq!(report.alerts.len(), 1);
    assert_eq!(
        report.alerts[0].matches,
        vec![(1, Rule::ExitedLauncher("timeout".into()))]
    );

    // An earlier generation last observed BEFORE the child's birth lacks liveness proof
    // across PID reuse and must not be attributed as an exited launcher.
    let mut stale_history = History::default();
    stale_history.add_observed(
        p(1100, 1000, T0 - 20 * SEC, "sh.exe", "sh earlier.sh"),
        T0 - 10 * SEC,
    );
    assert!(
        detect(&Rules::default(), &two(&rows, &[]), &stale_history)
            .unwrap()
            .alerts
            .is_empty()
    );

    let mut rules = Rules::default();
    rules.add_launcher("Python.EXE").unwrap();
    let report = detect(&rules, &two(&rows, &[]), &History::default()).unwrap();
    assert_eq!(
        report.alerts[0].matches,
        vec![(0, Rule::RootLauncher("python".into()))]
    );
}

#[test]
fn console_windows_held_by_chain_members_are_leaks() {
    let rows = launcher_tree();
    let worker = rows[5].clone();
    let host = p(
        1310,
        1300,
        T0 + 3 * SEC,
        "conhost.exe",
        "conhost.exe 0xffffffff",
    );
    let mut rows = rows;
    rows.push(host);
    let windows = [
        window(0x2c, &worker, false),
        window(0x1b, &worker, true),
        // A pseudo console's helper window is not a console created with a window.
        ConsoleWindow {
            class: "PseudoConsoleWindow".into(),
            ..window(0x3d, &worker, false)
        },
        // Same PID, different generation: not this member's window.
        ConsoleWindow {
            owner_start: worker.start + 1,
            ..window(0x4e, &worker, true)
        },
    ];
    let report = run(&two(&rows, &windows));
    let alert = &report.alerts[0];
    let leaks: Vec<(u32, u64, bool)> = alert
        .leaks
        .iter()
        .map(|l| (l.member.pid, l.window.hwnd, l.window.visible))
        .collect();
    assert_eq!(leaks, vec![(1300, 0x1b, true), (1300, 0x2c, false)]);
    assert_eq!(alert.console_hosts, 1);
    let line = alert.ndjson();
    assert!(line.contains(r#""console_leak":true"#));
    assert!(line.contains(r#"{"pid":1300,"start":""#));
    assert!(line.contains(
        r#""hwnd":"0x1b","class":"ConsoleWindowClass","visible":true,"create_no_window":"absent"}"#
    ));
    assert!(line.contains(r#"{"depth":3,"console_host":true,"process":{"pid":1310"#));
}

#[test]
fn an_orphan_root_holding_a_console_window_is_reported_without_a_launcher() {
    let mut rows = base();
    let tool = p(1500, 1400, T0 + SEC, "tool.exe", "tool.exe --serve");
    rows.push(tool.clone());
    let report = run(&two(&rows, &[window(0x77, &tool, true)]));
    assert_eq!(report.alerts.len(), 1);
    assert_eq!(report.alerts[0].matches, vec![(0, Rule::RootConsole)]);
    assert_eq!(report.alerts[0].leaks.len(), 1);
}

#[test]
fn a_desktop_shell_orphan_with_console_children_stays_quiet() {
    // explorer.exe outlives its starter by design; a console a user opened from it is not a leak alert.
    let mut rows = base();
    let terminal = p(2000, 900, T0 + SEC, "cmd.exe", "cmd.exe");
    rows.push(terminal.clone());
    let report = run(&two(&rows, &[window(0x99, &terminal, true)]));
    assert!(report.alerts.is_empty());
    assert_eq!(report.orphans, 1);
}

#[test]
fn unreadable_generations_are_counted_not_guessed() {
    let mut rows = launcher_tree();
    rows[3].start = 0;
    let report = run(&two(&rows, &[]));
    assert!(report.alerts.is_empty());
    assert_eq!(
        report.unverified, 2,
        "the wrapper and its child, whose parent is unreadable"
    );
    // A present parent whose birth is unreadable cannot be judged reused.
    let mut rows = launcher_tree();
    rows.push(p(1000, 900, 0, "sh.exe", ""));
    let report = run(&two(&rows, &[]));
    assert!(report.alerts.is_empty());
    assert_eq!(report.unverified, 2, "the parent row and the wrapper");
}

#[test]
fn self_parented_and_cyclic_rows_terminate() {
    let mut rows = base();
    rows.push(p(3000, 3000, T0, "sh.exe", ""));
    rows.push(p(3100, 3200, T0 + SEC, "sh.exe", ""));
    rows.push(p(3200, 3100, T0 + SEC, "bash.exe", ""));
    let report = run(&two(&rows, &[]));
    // 3100 and 3200 are each other's birth-compatible parents: neither is an orphan.
    assert!(report.alerts.is_empty());
}

#[test]
fn members_beyond_the_limit_are_counted() {
    let mut rows = launcher_tree();
    for i in 0..10 {
        rows.push(p(5000 + i, 1300, T0 + 4 * SEC, "cmd.exe", ""));
    }
    let mut rules = Rules::default();
    rules.set_max_members(4);
    let report = detect(&rules, &two(&rows, &[]), &History::default()).unwrap();
    let alert = &report.alerts[0];
    assert_eq!(alert.members.len(), 4);
    assert_eq!(alert.members_total, 13);
    assert!(
        alert
            .ndjson()
            .contains(r#""members_total":13,"members_omitted":9"#)
    );
    // Siblings born together are ordered by PID.
    assert_eq!(alert.members[3].process.pid, 5000);
}

#[test]
fn snapshots_round_trip_and_replay_identically() {
    let rows = launcher_tree();
    let windows = [window(0x1b, &rows[5], true)];
    let snapshots = two(&rows, &windows);
    let text: String = snapshots.iter().map(|s| s.ndjson() + "\n").collect();
    let replayed = read_snapshots(text.as_bytes()).unwrap();
    assert_eq!(replayed, snapshots);
    let a: Vec<String> = run(&snapshots)
        .alerts
        .iter()
        .map(OrphanAlert::ndjson)
        .collect();
    let b: Vec<String> = run(&replayed)
        .alerts
        .iter()
        .map(OrphanAlert::ndjson)
        .collect();
    assert_eq!(a, b);
    // Snapshot order within a census does not change the output.
    let mut shuffled = snapshots.clone();
    for s in &mut shuffled {
        s.processes.reverse();
        s.windows.reverse();
    }
    let c: Vec<String> = run(&shuffled)
        .alerts
        .iter()
        .map(OrphanAlert::ndjson)
        .collect();
    assert_eq!(a, c);
}

#[test]
fn alerts_are_ordered_by_root_birth() {
    let mut rows = launcher_tree();
    rows.push(p(800, 799, T0 - SEC, "cmd.exe", "cmd /c later"));
    let report = run(&two(&rows, &[]));
    let roots: Vec<u32> = report.alerts.iter().map(|a| a.root.pid).collect();
    assert_eq!(roots, vec![800, 1100]);
}

#[test]
fn incomplete_unordered_or_missing_snapshots_are_refused() {
    let rules = Rules::default();
    let history = History::default();
    assert!(detect(&rules, &[], &history).is_err());
    let mut snapshots = two(&launcher_tree(), &[]);
    snapshots[0].complete = false;
    assert!(detect(&rules, &snapshots, &history).is_err());
    let mut snapshots = two(&launcher_tree(), &[]);
    snapshots.reverse();
    assert!(detect(&rules, &snapshots, &history).is_err());
}

#[test]
fn malformed_snapshot_lines_are_errors_with_line_numbers() {
    let good = snap(T0, &launcher_tree(), &[]).ndjson();
    let error =
        read_snapshots(format!("{good}\n\n{{\"schema\":\"other\"}}\n").as_bytes()).unwrap_err();
    assert!(error.starts_with("line 3:"), "{error}");
    let missing = good.replace(r#""complete":true"#, r#""complete":"yes""#);
    assert!(Snapshot::parse(&missing).is_err());
    let bad_row = good.replace(r#""ppid":4,"#, r#""ppid":-4,"#);
    assert!(Snapshot::parse(&bad_row).is_err());
}

#[test]
fn launcher_names_are_validated() {
    let mut rules = Rules::default();
    for bad in [
        "",
        "*",
        "a*b",
        "../x",
        "with space",
        "x".repeat(65).as_str(),
    ] {
        assert!(rules.add_launcher(bad).is_err(), "{bad:?}");
    }
    rules.add_launcher("job-runner*").unwrap();
    rules.add_launcher("job-runner*").unwrap();
    assert_eq!(
        rules.launcher(&p(1, 2, 3, "Job-Runner-2.exe", "")),
        Some("job-runner*")
    );
    assert_eq!(
        rules
            .launchers
            .iter()
            .filter(|l| *l == "job-runner*")
            .count(),
        1
    );
}

#[test]
fn recorded_snapshot_history_proves_launcher_liveness_through_the_census() {
    let launcher = p(800, 4, T0, "sh.exe", "");
    let worker = p(900, 800, T0 + SEC, "worker.exe", "");
    let at = T0 + 2 * SEC;
    let line = snap(at, &[launcher.clone(), worker.clone()], &[]).ndjson();
    let mut history = History::default();
    history.add_line(&line);
    let report = detect(&Rules::default(), &two(&[worker], &[]), &history).unwrap();
    assert_eq!(report.alerts.len(), 1);
    assert_eq!(
        report.alerts[0].matches,
        vec![(1, Rule::ExitedLauncher("sh".into()))]
    );
    assert_eq!(history.parent_of(800, at), Some(&launcher));
    assert!(history.parent_of(800, at + 1).is_none());
}

#[test]
fn snapshot_ticks_only_supply_missing_process_observation_times() {
    let mut history = History::default();
    history.add_line(&format!(
        r#"{{"schema":"{SNAPSHOT_SCHEMA}","at":30,"complete":true,"processes":[
            {{"pid":1,"ppid":4,"start":10}},
            {{"pid":2,"ppid":4,"start":10,"at_ticks":19}},
            {{"pid":3,"ppid":4,"start":10,"alive":false}}
        ],"windows":[{{"owner":{{"pid":5,"ppid":4,"start":10}}}}]}}"#
    ));
    history.add_line(r#"{"at":"30","processes":[{"pid":6,"ppid":4,"start":10}]}"#);
    assert!(history.parent_of(1, 20).is_some());
    for pid in [2, 3, 5, 6] {
        assert!(history.parent_of(pid, 20).is_none(), "pid {pid}");
    }
}

#[test]
fn history_ignores_non_json_and_keeps_the_first_reading() {
    let mut history = History::default();
    history.add_line("not json");
    history.add(p(10, 1, T0, "sh.exe", ""));
    history.add(Process {
        image: None,
        cmdline: Some("sh -c x".into()),
        ..p(10, 1, T0, "ignored.exe", "")
    });
    let known = history.parent_of(10, T0).unwrap();
    assert_eq!(known.image.as_deref(), Some("sh.exe"));
    assert_eq!(known.cmdline.as_deref(), Some("sh -c x"));
    assert!(history.parent_of(10, T0 - 1).is_none());
    let read = History::default()
        .read(&b"{\"pid\":1,\"ppid\":0,\"start\":\"5\"}\n\xff\xfe\n"[..])
        .unwrap();
    assert_eq!(read, 2);
}
