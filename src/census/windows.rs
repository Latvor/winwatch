//! A fresh Windows process census, independent of the resident recorder and its files.

use std::collections::{HashMap, HashSet, VecDeque};
use std::time::{Duration, Instant};

use crate::procs::{Info, read_census_process, snapshot_checked};
use crate::record::{iso, js, js_opt};

const SELECTED_MAX: usize = 4096;

struct Options {
    image: String,
    json: bool,
    project: bool,
}

impl Options {
    fn parse(args: &[String]) -> Result<Self, String> {
        let mut image = None;
        let mut json = false;
        let mut project = false;
        let mut args = args.iter();
        while let Some(arg) = args.next() {
            match arg.as_str() {
                "--image" if image.is_none() => image = args.next().cloned(),
                "--json" if !json && !project => json = true,
                "--project" if !json && !project => project = true,
                _ => return Err("expected --image NAME [--json | --project]".into()),
            }
        }
        let image = image
            .filter(|s| {
                !s.is_empty()
                    && s.encode_utf16().count() <= 260
                    && !s.starts_with('-')
                    && !s.contains(['/', '\\', '*', '?', ':'])
                    && !s.chars().any(char::is_control)
                    && s != "."
                    && s != ".."
            })
            .ok_or("--image requires one exact image basename")?;
        Ok(Self { image, json, project })
    }
}

struct Row {
    pid: u32,
    parent_pid: u32,
    parent_from_handle: bool,
    image: String,
    image_source: &'static str,
    info: Info,
    sampled_at: u64,
}

impl Row {
    fn observed(&self) -> bool {
        self.info.start != 0 && self.info.exit == Some(0)
    }

    fn json(&self, root: bool, link: &str) -> String {
        let memory = self.info.memory.as_ref();
        let state = if self.observed() {
            "observed"
        } else if self.info.exit.is_some_and(|e| e != 0) {
            "exited"
        } else {
            "unavailable"
        };
        format!(
            "{{\"pid\":{},\"start\":{},\"parent_pid\":{},\"parent_source\":{},\"parent_link\":{},\"image\":{},\"image_source\":{},\"path\":{},\"state\":{},\"selected_root\":{},\"sampled_at\":{},\"working_set_bytes\":{},\"private_bytes\":{}}}",
            self.pid,
            if self.info.start == 0 {
                "null".into()
            } else {
                js(&self.info.start.to_string())
            },
            self.parent_pid,
            js(if self.parent_from_handle {
                "handle"
            } else {
                "snapshot"
            }),
            js(link),
            js(&self.image),
            js(self.image_source),
            js_opt(self.info.path.as_deref()),
            js(state),
            root,
            js(&iso(self.sampled_at)),
            number(memory.map(|m| m.working_set)),
            number(memory.map(|m| m.private)),
        )
    }
}

fn number(value: Option<u64>) -> String {
    value.map_or_else(|| "null".into(), |v| v.to_string())
}

/// Only birth-compatible edges between observed generations may expand the selection.
fn parent_links(rows: &HashMap<u32, Row>) -> HashMap<u32, &'static str> {
    let mut links: HashMap<_, _> = rows
        .iter()
        .map(|(&pid, row)| {
            let link = if row.parent_pid == 0 {
                "no-parent"
            } else if row.parent_pid == pid {
                "self"
            } else if !row.observed() || !row.parent_from_handle {
                "unknown"
            } else {
                match rows.get(&row.parent_pid) {
                    None => "missing-parent",
                    Some(parent) if !parent.observed() => "unknown",
                    Some(parent) if parent.info.start > row.info.start => "newer-parent",
                    Some(_) => "birth-compatible",
                }
            };
            (pid, link)
        })
        .collect();
    // Each edge is visited once. Equal birth times must not allow a synthetic cycle to become ancestry.
    let mut done = HashSet::new();
    for &pid in rows.keys() {
        let mut path = Vec::new();
        let mut positions = HashMap::new();
        let mut cursor = pid;
        while !done.contains(&cursor) && links.get(&cursor) == Some(&"birth-compatible") {
            if let Some(&position) = positions.get(&cursor) {
                for member in &path[position..] {
                    links.insert(*member, "cycle");
                }
                break;
            }
            positions.insert(cursor, path.len());
            path.push(cursor);
            cursor = rows[&cursor].parent_pid;
        }
        done.extend(path);
    }
    links
}

struct Selection {
    ids: Vec<u32>,
    roots: HashSet<u32>,
    links: HashMap<u32, &'static str>,
}

fn select(rows: &HashMap<u32, Row>, image: &str, limit: usize) -> Result<Selection, String> {
    let links = parent_links(rows);
    let roots: HashSet<_> = rows
        .values()
        .filter(|row| row.image.eq_ignore_ascii_case(image))
        .map(|row| row.pid)
        .collect();
    let mut children: HashMap<u32, Vec<u32>> = HashMap::new();
    for row in rows
        .values()
        .filter(|row| links[&row.pid] == "birth-compatible")
    {
        children.entry(row.parent_pid).or_default().push(row.pid);
    }
    let mut seen = HashSet::new();
    let mut pending: VecDeque<_> = roots.iter().copied().collect();
    while let Some(pid) = pending.pop_front() {
        if !seen.insert(pid) {
            continue;
        }
        if seen.len() > limit {
            return Err("selected process rows exceed the limit".into());
        }
        if let Some(children) = children.get(&pid) {
            pending.extend(children);
        }
    }
    let mut ids: Vec<_> = seen.into_iter().collect();
    ids.sort_unstable();
    Ok(Selection { ids, roots, links })
}

struct Reading {
    rows: HashMap<u32, Row>,
    selection: Selection,
    started_at: u64,
    finished_at: u64,
}

impl Reading {
    fn project(&self) -> String {
        use crate::diagnostics::{Projection, Sample};
        let mut projection = Projection::new();
        for pid in &self.selection.ids {
            let row = &self.rows[pid];
            let birth = row.observed().then_some(row.info.start);
            projection.add(Sample::new("process", iso(row.sampled_at), *pid, birth));
        }
        let coverage = if self.rows.values().all(Row::observed) {
            "sampled"
        } else {
            "unknown"
        };
        projection.render("census", &iso(self.started_at), &iso(self.finished_at), coverage)
    }

    fn collect(image: &str) -> Result<Self, String> {
        let clock = Instant::now();
        Self::collect_with(image, snapshot_checked, read_census_process, || {
            clock.elapsed()
        })
    }

    fn collect_with(
        image: &str,
        snapshot: impl FnOnce() -> Result<HashMap<u32, (u32, String)>, String>,
        mut read: impl FnMut(u32) -> Info,
        elapsed: impl Fn() -> Duration,
    ) -> Result<Self, String> {
        let started_at = crate::platform::ffi::now_ticks();
        let named = snapshot()?;
        let mut rows = HashMap::with_capacity(named.len());
        for (pid, (parent_pid, snapshot_image)) in named {
            // Cooperative budget: checked between Win32 queries, not a promise to cancel a blocked OS call.
            if elapsed() >= Duration::from_secs(10) {
                return Err("process census exceeded its query budget".into());
            }
            let info = read(pid);
            let (image, image_source) = match info.path.as_deref() {
                Some(path) => (
                    path.rsplit(['\\', '/']).next().unwrap_or(path).to_string(),
                    "handle",
                ),
                None => (snapshot_image, "snapshot"),
            };
            rows.insert(
                pid,
                Row {
                    pid,
                    parent_pid: info.ppid.unwrap_or(parent_pid),
                    parent_from_handle: info.ppid.is_some(),
                    image,
                    image_source,
                    info,
                    sampled_at: crate::platform::ffi::now_ticks(),
                },
            );
        }
        let selection = select(&rows, image, SELECTED_MAX)?;
        // The snapshot may be empty, and the last OS read or selection may use up the remaining budget.
        if elapsed() >= Duration::from_secs(10) {
            return Err("process census exceeded its query budget".into());
        }
        Ok(Self {
            rows,
            selection,
            started_at,
            finished_at: crate::platform::ffi::now_ticks(),
        })
    }

    fn json(&self, image: &str) -> String {
        let processes = if self.selection.ids.is_empty() {
            "[]".into()
        } else {
            format!(
                "[\n{}\n]",
                self.selection
                    .ids
                    .iter()
                    .map(|pid| self.rows[pid].json(
                        self.selection.roots.contains(pid),
                        self.selection.links[pid]
                    ))
                    .collect::<Vec<_>>()
                    .join(",\n")
            )
        };
        format!(
            "{{\"schema\":\"winwatch.process-census/v1\",\"platform\":\"windows\",\"wsl\":\"not-read\",\"started_at\":{},\"finished_at\":{},\"collector_pid\":{},\"image_filter\":{},\"enumerated\":{},\"identity_unavailable\":{},\"memory_unavailable\":{},\"selected_roots\":{},\"processes\":{}}}",
            js(&iso(self.started_at)),
            js(&iso(self.finished_at)),
            std::process::id(),
            js(image),
            self.rows.len(),
            self.rows.values().filter(|r| !r.observed()).count(),
            self.rows
                .values()
                .filter(|r| r.info.memory.is_none())
                .count(),
            self.selection.roots.len(),
            processes,
        )
    }

    fn text(&self, image: &str) -> String {
        let mut text = format!(
            "Windows census {} .. {}; image {image}; {} enumerated, {} selected; WSL not read\nPID\tPARENT\tSTART FILETIME\tWORKING SET BYTES\tPRIVATE BYTES\tPARENT LINK\tIMAGE\n",
            iso(self.started_at),
            iso(self.finished_at),
            self.rows.len(),
            self.selection.ids.len()
        );
        for pid in &self.selection.ids {
            let r = &self.rows[pid];
            text.push_str(&format!(
                "{pid}\t{}\t{}\t{}\t{}\t{}\t{}\n",
                r.parent_pid,
                if r.info.start == 0 {
                    "unknown".into()
                } else {
                    r.info.start.to_string()
                },
                number(r.info.memory.as_ref().map(|m| m.working_set)),
                number(r.info.memory.as_ref().map(|m| m.private)),
                self.selection.links[pid],
                r.image
            ));
        }
        text
    }
}

pub fn run(args: &[String]) -> i32 {
    let options = match Options::parse(args) {
        Ok(options) => options,
        Err(error) => {
            eprintln!("winwatch processes: {error}");
            return 2;
        }
    };
    match Reading::collect(&options.image) {
        Ok(reading) => {
            println!(
                "{}",
                if options.project {
                    reading.project()
                } else if options.json {
                    reading.json(&options.image)
                } else {
                    reading.text(&options.image)
                }
            );
            0
        }
        Err(error) => {
            eprintln!("winwatch processes: {error}");
            1
        }
    }
}

#[cfg(test)]
mod tests {

    #[test]
    fn census_unicode_selectors_use_windows_code_units() {
        for image in [
            format!("{}.exe", "界".repeat(90)),
            format!("{}.exe", "😀".repeat(128)),
        ] {
            assert!(image.len() > 260 && image.encode_utf16().count() <= 260);
            let options = Options::parse(&["--image".into(), image.clone(), "--json".into()]);
            assert!(
                options.is_ok(),
                "a valid UTF-16 basename must not be capped by UTF-8 bytes"
            );
            let options = options.unwrap();
            assert_eq!(options.image, image);
            assert!(options.json);
        }
    }

    #[test]
    fn census_unicode_selectors_keep_the_260_unit_bound() {
        for image in [
            format!("{}.exe", "a".repeat(257)),
            format!("{}.exe", "😀".repeat(129)),
        ] {
            assert!(image.encode_utf16().count() > 260);
            assert!(Options::parse(&["--image".into(), image]).is_err());
        }
        assert!(Options::parse(&["--image".into(), format!("{}.exe", "a".repeat(256))]).is_ok());
    }
    use super::*;
    use crate::procs::Memory;

    #[test]
    fn census_budget_covers_an_empty_snapshot() {
        let elapsed = std::cell::Cell::new(Duration::ZERO);
        let reading = Reading::collect_with(
            "codex.exe",
            || {
                elapsed.set(Duration::from_secs(10));
                Ok(HashMap::new())
            },
            |_| panic!("empty snapshot must not query a process"),
            || elapsed.get(),
        );
        assert!(
            matches!(reading, Err(error) if error.contains("query budget")),
            "an empty snapshot that exhausts the budget cannot be a successful reading"
        );
    }

    #[test]
    fn census_budget_covers_the_final_process_read() {
        let elapsed = std::cell::Cell::new(Duration::ZERO);
        let reading = Reading::collect_with(
            "codex.exe",
            || Ok(HashMap::from([(7, (0, "codex.exe".into()))])),
            |_| {
                elapsed.set(Duration::from_secs(11));
                Info::default()
            },
            || elapsed.get(),
        );
        assert!(
            matches!(reading, Err(error) if error.contains("query budget")),
            "the final process read must not publish a result after the budget"
        );
    }

    #[test]
    fn census_budget_keeps_in_budget_empty_and_populated_readings() {
        for named in [
            HashMap::new(),
            HashMap::from([(7, (0, "codex.exe".into()))]),
        ] {
            let reading = Reading::collect_with(
                "codex.exe",
                || Ok(named.clone()),
                |_| Info::default(),
                || Duration::from_millis(9_999),
            )
            .unwrap();
            assert_eq!(reading.rows.len(), named.len());
            assert_eq!(reading.selection.ids.len(), named.len());
        }
    }

    fn row(pid: u32, parent: u32, start: u64, image: &str) -> Row {
        Row {
            pid,
            parent_pid: parent,
            parent_from_handle: true,
            image: image.into(),
            image_source: "handle",
            sampled_at: 0,
            info: Info {
                start,
                exit: Some(0),
                memory: Some(Memory {
                    working_set: 0,
                    private: 0,
                }),
                ..Info::default()
            },
        }
    }

    #[test]
    fn descendants_are_unique_even_when_roots_are_nested() {
        let rows = HashMap::from([
            (1, row(1, 0, 10, "codex.exe")),
            (2, row(2, 1, 20, "CODEX.EXE")),
            (3, row(3, 2, 30, "worker.exe")),
        ]);
        let selected = select(&rows, "codex.exe", 3).unwrap();
        assert_eq!(selected.ids, [1, 2, 3]);
        assert_eq!(selected.roots.len(), 2);
        assert!(select(&rows, "codex.exe", 2).is_err());
        assert!(select(&rows, "none.exe", 0).unwrap().ids.is_empty());
    }

    #[test]
    fn unknown_dead_recycled_and_snapshot_only_parents_do_not_expand() {
        let mut rows = HashMap::from([
            (1, row(1, 0, 10, "codex.exe")),
            (2, row(2, 1, 5, "old.exe")),
            (3, row(3, 1, 30, "unknown.exe")),
            (4, row(4, 1, 40, "dead.exe")),
            (5, row(5, 1, 50, "snapshot.exe")),
            (6, row(6, 99, 60, "orphan.exe")),
            (7, row(7, 7, 70, "self.exe")),
        ]);
        rows.get_mut(&3).unwrap().info.start = 0;
        rows.get_mut(&4).unwrap().info.exit = Some(45);
        rows.get_mut(&5).unwrap().parent_from_handle = false;
        let selected = select(&rows, "codex.exe", 10).unwrap();
        assert_eq!(selected.ids, [1]);
        assert_eq!(selected.links[&2], "newer-parent");
        for pid in [3, 4, 5] {
            assert_eq!(selected.links[&pid], "unknown");
        }
        assert_eq!(selected.links[&6], "missing-parent");
        assert_eq!(selected.links[&7], "self");
        rows.get_mut(&1).unwrap().info.exit = None;
        assert_eq!(parent_links(&rows)[&2], "unknown");
    }

    #[test]
    fn cycle_edges_are_removed_before_descendant_selection() {
        let rows = HashMap::from([
            (1, row(1, 2, 10, "codex.exe")),
            (2, row(2, 1, 10, "worker.exe")),
            (3, row(3, 2, 20, "leaf.exe")),
        ]);
        let selected = select(&rows, "codex.exe", 10).unwrap();
        assert_eq!(selected.ids, [1]);
        assert_eq!(selected.links[&1], "cycle");
        assert_eq!(selected.links[&2], "cycle");
    }

    #[test]
    fn unavailable_memory_remains_null_and_zero_is_a_measurement() {
        let mut r = row(1, 0, 10, "quoted\"image.exe");
        let zero = r.json(true, "no-parent");
        assert!(zero.contains("\"working_set_bytes\":0,\"private_bytes\":0"));
        assert!(zero.contains("quoted\\\"image.exe"));
        r.info.memory = None;
        r.info.start = 0;
        r.info.exit = None;
        let unknown = r.json(true, "unknown");
        assert!(unknown.contains("\"working_set_bytes\":null,\"private_bytes\":null"));
        assert!(unknown.contains("\"start\":null"));
        assert!(unknown.contains("\"state\":\"unavailable\""));
    }

    #[test]
    fn selectors_are_exact_basenames_with_no_unconsumed_flags() {
        for args in [
            vec!["--image", "."],
            vec!["--image", ".."],
            vec!["--image", "a:b"],
            vec!["--image", "a\nb"],
            vec!["--image", "*.exe"],
            vec!["--image", "a.exe", "--json", "--json"],
        ] {
            assert!(
                Options::parse(&args.into_iter().map(String::from).collect::<Vec<_>>()).is_err()
            );
        }
        assert!(
            Options::parse(&["--json".into(), "--image".into(), "codex.exe".into()])
                .unwrap()
                .json
        );
    }
}
