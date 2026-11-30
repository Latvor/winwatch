//! Authored procfs fixtures, oversized-counter checks, and smaps_rollup detail tests.
//! Ported from tests/test_procfs_{census,numbers,resident_detail}.py.

use std::collections::{BTreeMap, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use winwatch::procfs_census::{
    collect, collect_with, image_name, parent_links, parse_rollup, parse_stat, parse_status,
    read_process, read_process_with, read_text, run_cli, select, stable, ProcReader, ProcessRow,
    ReadError, MAX_ROWS, MAX_SELECTED,
};

const HEADER: &str = "1000-9000 ---p 00000000 00:00 0 [rollup]\n";
const ROLLUP: &str = "1000-9000 ---p 00000000 00:00 0 [rollup]\nRss: 24 kB\nPss: 16 kB\nPrivate_Clean: 4 kB\nPrivate_Dirty: 8 kB\nPrivate_Hugetlb: 0 kB\nSwap: 2 kB\nSwapPss: 1 kB\n";

fn stat_line(pid: u32, parent: u32, start: u64, name: &str, state: char) -> String {
    let zeros = vec!["0"; 17].join(" ");
    format!("{pid} ({name}) {state} {parent} {zeros} {start} 4096 1\n")
}

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "winwatch-procfs-test-{}-{tag}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let boot = dir.join("sys/kernel/random/boot_id");
        fs::create_dir_all(boot.parent().unwrap()).unwrap();
        fs::write(boot, "00000000-0000-4000-8000-000000000001\n").unwrap();
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }

    fn process(&self, pid: u32, parent: u32, start: u64, name: &str, rss: &str, state: char) -> PathBuf {
        let p = self.0.join(pid.to_string());
        fs::create_dir_all(&p).unwrap();
        fs::write(p.join("stat"), stat_line(pid, parent, start, name, state)).unwrap();
        fs::write(p.join("status"), format!("Pid:\t{pid}\nVmRSS:\t{rss}\nVmSize:\t24 kB\n")).unwrap();
        p
    }

    fn process_with_rollup(&self, pid: u32, parent: u32, start: u64, name: &str, rollup: Option<&str>) -> PathBuf {
        let p = self.0.join(pid.to_string());
        fs::create_dir_all(&p).unwrap();
        fs::write(p.join("stat"), stat_line(pid, parent, start, name, 'S')).unwrap();
        fs::write(p.join("status"), format!("Pid: {pid}\nVmRSS: 32 kB\nVmSize: 64 kB\n")).unwrap();
        if let Some(r) = rollup {
            fs::write(p.join("smaps_rollup"), r).unwrap();
        }
        p
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn mock_row(pid: u32, parent: u32, start: u64, state: &str, image: &str) -> ProcessRow {
    ProcessRow {
        pid,
        parent_pid: Some(parent),
        start_ticks: Some(start.to_string()),
        state: state.into(),
        sampled_at: String::new(),
        image: Some(image.into()),
        image_source: "comm".into(),
        private_committed_bytes: None,
        rss_bytes: None,
        virtual_bytes: None,
        rss_anon_bytes: None,
        rss_file_bytes: None,
        rss_shmem_bytes: None,
        resident_detail: None,
    }
}

struct MockReader {
    reads: VecDeque<Result<String, ReadError>>,
    execs: VecDeque<Option<String>>,
}

impl ProcReader for MockReader {
    fn read_text(&mut self, _path: &Path, _limit: usize) -> Result<String, ReadError> {
        self.reads
            .pop_front()
            .unwrap_or_else(|| Err(ReadError::Io("no more mock reads".into())))
    }

    fn executable(&mut self, _proc_dir: &Path) -> Option<String> {
        if self.execs.len() == 1 {
            self.execs.front().cloned().flatten()
        } else {
            self.execs.pop_front().flatten()
        }
    }
}

#[test]
fn current_descendants_and_memory_units() {
    let dir = TempDir::new("desc");
    dir.process(10, 1, 100, "codex", "12 kB", 'S');
    dir.process(20, 10, 200, "worker (authored)", "12 kB", 'S');
    dir.process(30, 20, 300, "codex", "12 kB", 'S');
    dir.process(40, 10, 50, "reused-parent", "12 kB", 'S');
    let report = collect(dir.path(), "codex", "configured-root", false).unwrap();
    assert_eq!(report.schema, "winwatch.procfs-census/v1");
    assert_eq!(report.source, "configured-root");
    assert_eq!(report.selected_roots, 2);
    let pids: Vec<u32> = report.processes.iter().map(|p| p.row.pid).collect();
    assert_eq!(pids, vec![10, 20, 30]);
    let row = &report.processes[1];
    assert_eq!(row.parent_link, "birth-compatible");
    assert_eq!(row.row.rss_bytes, Some(12288));
    assert_eq!(row.row.virtual_bytes, Some(24576));
    assert_eq!(row.row.private_committed_bytes, None);
    let json = report.to_json();
    assert!(!json.contains("\"cmdline\""));
}

#[test]
fn null_memory_is_distinct_from_a_successful_zero() {
    let dir = TempDir::new("null_zero");
    dir.process(10, 1, 100, "codex", "not a reading", 'S');
    dir.process(20, 1, 200, "codex", "0 kB", 'S');
    let report = collect(dir.path(), "codex", "configured-root", false).unwrap();
    assert_eq!(report.processes[0].row.rss_bytes, None);
    assert_eq!(report.processes[1].row.rss_bytes, Some(0));
}

#[test]
fn empty_is_dated_and_failed_enumeration_is_not_empty() {
    let dir = TempDir::new("empty");
    let (code, stdout, _stderr) = run_cli([
        "--proc-root",
        dir.path().to_str().unwrap(),
        "--image",
        "codex",
        "--json",
    ]);
    assert_eq!(code, 0);
    assert!(stdout.contains("\"processes\":[]"));
    fs::remove_file(dir.path().join("sys/kernel/random/boot_id")).unwrap();
    let (code, stdout, stderr) = run_cli([
        "--proc-root",
        dir.path().to_str().unwrap(),
        "--image",
        "codex",
        "--json",
    ]);
    assert_eq!(code, 1);
    assert_eq!(stdout, "");
    assert!(stderr.contains("procfs census unavailable"));
}

#[test]
fn pid_reuse_unknown_parent_self_and_cycle_are_not_ancestry() {
    let mut rows = BTreeMap::new();
    rows.insert(1, mock_row(1, 0, 10, "observed", "codex"));
    rows.insert(2, mock_row(2, 1, 5, "observed", "worker"));
    rows.insert(3, mock_row(3, 1, 30, "unavailable", "worker"));
    rows.insert(4, mock_row(4, 99, 40, "observed", "worker"));
    rows.insert(5, mock_row(5, 5, 50, "observed", "worker"));
    let links = parent_links(&rows);
    assert_eq!(links[&1], "no-parent");
    assert_eq!(links[&2], "newer-parent");
    assert_eq!(links[&3], "unknown");
    assert_eq!(links[&4], "missing-parent");
    assert_eq!(links[&5], "self");

    let mut cyc = BTreeMap::new();
    cyc.insert(1, mock_row(1, 2, 10, "observed", "codex"));
    cyc.insert(2, mock_row(2, 1, 10, "observed", "worker"));
    cyc.insert(3, mock_row(3, 2, 20, "observed", "worker"));
    let (selected, _) = select(&cyc, "codex", MAX_SELECTED).unwrap();
    assert_eq!(selected.len(), 1);
    assert_eq!(selected[0].row.pid, 1);
    assert_eq!(selected[0].parent_link, "cycle");
}

#[test]
fn generation_parent_exec_and_exit_rechecks() {
    let before = parse_stat(&stat_line(10, 1, 100, "name ) has ( spaces", 'S'), 10).unwrap();
    assert_eq!(before.start, 100);
    assert_eq!(parse_stat(&stat_line(1, 0, 0, "codex", 'S'), 1).unwrap().start, 0);
    assert!(stable(&before, &before, Some("old"), Some("old")));
    let mut c1 = before.clone();
    c1.start = 200;
    let mut c2 = before.clone();
    c2.parent = 2;
    let mut c3 = before.clone();
    c3.comm = "other".into();
    let mut c4 = before.clone();
    c4.state = 'Z';
    let mut c5 = before.clone();
    c5.state = 'X';
    for after in [c1, c2, c3, c4, c5] {
        assert!(!stable(&before, &after, Some("old"), Some("old")));
    }
    assert!(!stable(&before, &before, Some("old"), Some("new")));
    assert!(parse_stat(&stat_line(11, 1, 100, "codex", 'S'), 10).is_err());
    assert!(parse_stat("10 (a) S 1", 10).is_err());
}

#[test]
fn missing_duplicate_bad_units_and_overflow_are_unknown() {
    let parsed = parse_status(
        "Pid: 10\nVmRSS: 12 kB\nVmRSS: 12 kB\nVmSize: 4 MB\nRssAnon: 0 kB\nRssFile: 18446744073709551615 kB\n",
        10,
    )
    .unwrap();
    assert_eq!(parsed.rss_bytes, None);
    assert_eq!(parsed.virtual_bytes, None);
    assert_eq!(parsed.rss_file_bytes, None);
    assert_eq!(parsed.rss_shmem_bytes, None);
    assert_eq!(parsed.rss_anon_bytes, Some(0));
    for status in [
        "VmRSS: 1 kB\n",
        "Pid: 11\nVmRSS: 1 kB\n",
        "Pid: 10\nPid: 10\nVmRSS: 1 kB\n",
    ] {
        assert!(parse_status(status, 10).is_err());
    }
}

#[test]
fn selection_and_enumeration_are_bounded() {
    let mut rows = BTreeMap::new();
    rows.insert(1, mock_row(1, 0, 10, "observed", "codex"));
    rows.insert(2, mock_row(2, 1, 20, "observed", "worker"));
    assert!(select(&rows, "codex", 1).is_err());
    assert_eq!(select(&rows, "CODEX", MAX_SELECTED).unwrap(), (vec![], 0));

    let dir = TempDir::new("bounds");
    fs::create_dir(dir.path().join("1")).unwrap();
    let err = collect_with(
        &mut winwatch::procfs_census::FsProcReader,
        dir.path(),
        "codex",
        "configured-root",
        false,
        0,
        Some(Duration::from_secs(10)),
    )
    .unwrap_err();
    assert!(err.contains("enumerated"));

    let err = collect_with(
        &mut winwatch::procfs_census::FsProcReader,
        dir.path(),
        "codex",
        "configured-root",
        false,
        MAX_ROWS,
        None,
    )
    .unwrap_err();
    assert!(err.contains("budget"));
}

#[test]
fn unreadable_or_changed_metadata_keeps_no_memory() {
    let identity = parse_stat(&stat_line(10, 1, 100, "codex", 'S'), 10).unwrap();
    let mut mock = MockReader {
        reads: VecDeque::from([
            Ok(stat_line(10, 1, 100, "codex", 'S')),
            Ok("Pid: 10\nVmRSS: 12 kB\n".into()),
            Ok(stat_line(10, 1, 200, "codex", 'S')),
        ]),
        execs: VecDeque::from([Some("/authored/codex".into())]),
    };
    let row = read_process_with(&mut mock, Path::new("unused"), 10, false);
    assert_eq!(row.state, "changed");
    assert_eq!(row.rss_bytes, None);

    let mut mock_err = MockReader {
        reads: VecDeque::from([Err(ReadError::Io("permission denied".into()))]),
        execs: VecDeque::from([Some("/authored/codex".into())]),
    };
    let row = read_process_with(&mut mock_err, Path::new("unused"), 10, false);
    assert_eq!(row.state, "unavailable");
    assert_eq!(row.image.as_deref(), Some("codex"));
    assert_eq!(row.start_ticks, None);
    assert_eq!(
        image_name(Some("/authored/codex (deleted)"), Some(&identity)),
        (Some("codex".into()), "exe-link-deleted")
    );
}

#[test]
fn bad_selectors_refuse_before_a_reading() {
    for args in [
        vec![],
        vec!["--image", ""],
        vec!["--image", "../codex"],
        vec!["--image", "co*"],
        vec!["--image", "codex", "--image", "other"],
        vec!["--image", "codex", "--js"],
    ] {
        let (code, stdout, _) = run_cli(args);
        assert_eq!(code, 2);
        assert_eq!(stdout, "");
    }
}

#[test]
fn oversized_counters_and_boundaries_preserve_other_metrics() {
    let huge = "9".repeat(5000);
    let status = parse_status(
        &format!("Pid: 10\nVmRSS: {huge} kB\nVmSize: 24 kB\nRssAnon: 0 kB\n"),
        10,
    )
    .unwrap();
    assert_eq!(status.rss_bytes, None);
    assert_eq!(status.virtual_bytes, Some(24 * 1024));
    assert_eq!(status.rss_anon_bytes, Some(0));

    let rollup = parse_rollup(&format!(
        "{HEADER}Pss: {huge} kB\nRss: 24 kB\nPrivate_Clean: 4 kB\nPrivate_Dirty: 8 kB\nSwap: 0 kB\n"
    ))
    .unwrap();
    assert_eq!(rollup.pss_bytes, None);
    assert_eq!(rollup.rss_bytes, Some(24 * 1024));
    assert_eq!(rollup.private_resident_bytes, Some(12 * 1024));
    assert_eq!(rollup.swap_bytes, Some(0));

    let max_kb = u64::MAX / 1024;
    for (digits, expected) in [
        (max_kb.to_string(), Some(max_kb * 1024)),
        ((max_kb + 1).to_string(), None),
        ("0".repeat(5000), Some(0)),
        (format!("{}1", "0".repeat(5000)), Some(1024)),
    ] {
        let s = parse_status(&format!("Pid: 10\nVmRSS: {digits} kB\n"), 10).unwrap();
        let r = parse_rollup(&format!("{HEADER}Pss: {digits} kB\n")).unwrap();
        assert_eq!(s.rss_bytes, expected);
        assert_eq!(r.pss_bytes, expected);
    }
}

#[test]
fn smaps_rollup_detail_and_selection_only_and_invalid_handling() {
    let dir = TempDir::new("rollup");
    dir.process_with_rollup(10, 1, 100, "codex", Some(ROLLUP));
    dir.process_with_rollup(20, 10, 200, "worker", Some(ROLLUP));
    dir.process_with_rollup(99, 1, 900, "unrelated", Some(ROLLUP));

    struct TrackingReader {
        rollup_pids: Vec<String>,
    }
    impl ProcReader for TrackingReader {
        fn read_text(&mut self, path: &Path, limit: usize) -> Result<String, ReadError> {
            if path.file_name().and_then(|s| s.to_str()) == Some("smaps_rollup") {
                let pid = path.parent().unwrap().file_name().unwrap().to_string_lossy().into_owned();
                assert_ne!(pid, "99");
                self.rollup_pids.push(pid);
            }
            read_text(path, limit)
        }
        fn executable(&mut self, proc_dir: &Path) -> Option<String> {
            winwatch::procfs_census::executable(proc_dir)
        }
    }

    let mut tracker = TrackingReader { rollup_pids: Vec::new() };
    let plain = collect_with(
        &mut tracker,
        dir.path(),
        "codex",
        "configured-root",
        false,
        MAX_ROWS,
        Some(Duration::from_secs(10)),
    )
    .unwrap();
    assert!(tracker.rollup_pids.is_empty());
    assert!(plain.processes[0].row.resident_detail.is_none());

    let report = collect_with(
        &mut tracker,
        dir.path(),
        "codex",
        "configured-root",
        true,
        MAX_ROWS,
        Some(Duration::from_secs(10)),
    )
    .unwrap();
    assert_eq!(tracker.rollup_pids, vec!["10", "20"]);
    assert_eq!(report.resident_detail_source, Some("smaps_rollup"));
    for item in &report.processes {
        let d = item.row.resident_detail.as_ref().unwrap();
        assert_eq!(d.state, "observed");
        assert_eq!(d.rss_bytes, Some(24 * 1024));
        assert_eq!(d.pss_bytes, Some(16 * 1024));
        assert_eq!(d.private_resident_bytes, Some(12 * 1024));
        assert_eq!(d.private_hugetlb_bytes, Some(0));
        assert_eq!(d.swap_bytes, Some(2 * 1024));
        assert_eq!(d.swap_pss_bytes, Some(1024));
        assert_eq!(item.row.private_committed_bytes, None);
        assert_eq!(item.row.rss_bytes, Some(32 * 1024));
    }
    let table = report.to_table(true);
    assert!(table.contains("PSS BYTES"));
    assert!(table.contains("PRIVATE RESIDENT BYTES"));

    // Invalid, oversized, and partial rollup keep status memory intact
    let p = dir.process_with_rollup(30, 1, 300, "codex", Some("not an aggregate\n"));
    let row = read_process(dir.path(), 30, true);
    assert_eq!(row.resident_detail.as_ref().unwrap().state, "invalid");
    assert_eq!(row.rss_bytes, Some(32 * 1024));

    fs::write(p.join("smaps_rollup"), format!("{HEADER}{}", "x".repeat(65_536))).unwrap();
    let row = read_process(dir.path(), 30, true);
    assert_eq!(row.resident_detail.as_ref().unwrap().state, "invalid");
    assert_eq!(row.resident_detail.as_ref().unwrap().pss_bytes, None);

    fs::write(p.join("smaps_rollup"), format!("{HEADER}Pss: 0 kB\n")).unwrap();
    let row = read_process(dir.path(), 30, true);
    let d = row.resident_detail.as_ref().unwrap();
    assert_eq!(d.state, "partial");
    assert_eq!(d.pss_bytes, Some(0));
    assert_eq!(d.private_resident_bytes, None);

    // Duplicate --smaps-rollup flag refuses with exit 2
    let (code, stdout, _) = run_cli([
        "--proc-root",
        dir.path().to_str().unwrap(),
        "--image",
        "codex",
        "--smaps-rollup",
        "--smaps-rollup",
        "--json",
    ]);
    assert_eq!(code, 2);
    assert_eq!(stdout, "");
}

#[test]
fn resident_detail_recheck_preserves_the_initial_process_tree() {
    let dir = TempDir::new("detail-generation");
    for pid in [30, 20, 10] {
        fs::create_dir(dir.path().join(pid.to_string())).unwrap();
    }
    let root = stat_line(10, 1, 100, "codex", 'S');
    let worker = stat_line(20, 10, 200, "worker", 'S');
    let reused = stat_line(10, 1, 900, "codex", 'S');
    let mut reader = MockReader {
        reads: VecDeque::from([
            Ok("00000000-0000-4000-8000-000000000001".into()),
            Ok(root.clone()),
            Ok("Pid: 10\nVmRSS: 12 kB\n".into()),
            Ok(root),
            Ok(worker.clone()),
            Ok("Pid: 20\nVmRSS: 0 kB\n".into()),
            Ok(worker.clone()),
            Err(ReadError::Io("permission denied".into())),
            Ok(reused.clone()),
            Ok("Pid: 10\nVmRSS: 99 kB\n".into()),
            Ok(ROLLUP.into()),
            Ok(reused),
            Ok(worker),
            Ok("Pid: 20\nVmRSS: 99 kB\n".into()),
            Ok(ROLLUP.into()),
            Ok(stat_line(20, 10, 200, "worker", 'Z')),
        ]),
        execs: VecDeque::from([
            None,
            None,
            None,
            None,
            Some("/authored/codex (deleted)".into()),
            None,
            None,
            None,
            None,
        ]),
    };
    let report = collect_with(
        &mut reader,
        dir.path(),
        "codex",
        "configured-root",
        true,
        MAX_ROWS,
        Some(Duration::from_secs(10)),
    )
    .unwrap();

    assert_eq!(report.enumerated, 3);
    assert_eq!(report.selected_roots, 2);
    assert_eq!(report.identity_unavailable, 1);
    assert_eq!(report.rss_unavailable, 1);
    let [root, worker, inaccessible] = report.processes.as_slice() else {
        panic!("expected the two image matches and their eligible descendant");
    };
    for (item, pid, start, rss, detail_state) in [
        (root, 10, Some("100"), Some(12 * 1024), "changed"),
        (worker, 20, Some("200"), Some(0), "exited"),
        (inaccessible, 30, None, None, "unavailable"),
    ] {
        assert_eq!(item.row.pid, pid);
        assert_eq!(item.row.start_ticks.as_deref(), start);
        assert_eq!(item.row.rss_bytes, rss);
        let detail = item.row.resident_detail.as_ref().unwrap();
        assert_eq!(detail.state, detail_state);
        assert_eq!(detail.pss_bytes, None);
    }
    assert_eq!(worker.row.parent_pid, Some(10));
    assert_eq!(worker.parent_link, "birth-compatible");
    assert_eq!(inaccessible.parent_link, "unknown");
    assert_eq!(inaccessible.row.image_source, "exe-link-deleted");
    assert!(reader.reads.is_empty());
}

#[test]
fn rollup_bad_units_duplicates_overflow_and_changed_generation() {
    let bad = ROLLUP
        .replace("Pss: 16 kB", "Pss: 16 MB")
        .replace("Private_Clean: 4 kB", "Private_Clean: 4 kB\nPrivate_Clean: 4 kB");
    let parsed = parse_rollup(&bad).unwrap();
    assert_eq!(parsed.pss_bytes, None);
    assert_eq!(parsed.private_resident_bytes, None);
    assert_eq!(parse_rollup(HEADER).unwrap().pss_bytes, None);
    let large = ROLLUP
        .replace("4 kB", "18014398509481983 kB")
        .replace("8 kB", "18014398509481983 kB");
    assert_eq!(parse_rollup(&large).unwrap().private_resident_bytes, None);
    assert!(parse_rollup("1000-9000 /authored/mapping\nPss: 1 kB\n").is_err());

    let id = stat_line(10, 1, 100, "codex", 'S');
    let mut mock = MockReader {
        reads: VecDeque::from([
            Ok(id.clone()),
            Ok("Pid: 10\nVmRSS: 32 kB\n".into()),
            Ok(ROLLUP.into()),
            Ok(stat_line(10, 1, 200, "codex", 'S')),
        ]),
        execs: VecDeque::from([Some("/authored/codex".into())]),
    };
    let row = read_process_with(&mut mock, Path::new("unused"), 10, true);
    assert_eq!(row.state, "changed");
    assert_eq!(row.resident_detail.as_ref().unwrap().state, "changed");
    assert_eq!(row.resident_detail.as_ref().unwrap().pss_bytes, None);
    assert_eq!(row.rss_bytes, None);

    let mut mock_exec = MockReader {
        reads: VecDeque::from([
            Ok(id.clone()),
            Ok("Pid: 10\n".into()),
            Ok(ROLLUP.into()),
            Ok(id),
        ]),
        execs: VecDeque::from([
            Some("/authored/codex".into()),
            Some("/changed/codex".into()),
        ]),
    };
    let row = read_process_with(&mut mock_exec, Path::new("unused"), 10, true);
    assert_eq!(row.resident_detail.as_ref().unwrap().state, "changed");
    assert_eq!(row.resident_detail.as_ref().unwrap().pss_bytes, None);
}
