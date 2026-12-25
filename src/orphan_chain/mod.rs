//! Orphaned process-chain detection: descendant chains that outlive the launcher that started them.
//!
//! A process is an orphan root when its inherited parent PID names no running process, or names a
//! process born after it (a reused PID). The root and its birth-compatible descendants form the chain.
//! A chain is reported when the root is itself a launcher (`sh -> timeout -> child` after `sh` exits
//! leaves `timeout` as the root), when a recorded exited ancestor was a launcher, or when the root holds
//! a console window. Every chain member that holds a classic console window is listed as a console leak:
//! a console created with `CREATE_NO_WINDOW` has no window, so such a window shows the console was created
//! without that flag (or allocated by the process itself).
//!
//! Decisions read only the supplied snapshots and recorded history. No clock, model or network lookup
//! enters them, and alerts are ordered by root birth, so the same input always yields the same lines.
//! An orphan must hold in every snapshot given, which keeps a parent's ordinary teardown out of the alerts.
//! An alert is evidence for launch-site review, not proof of which creation flags were passed.

#[cfg(windows)]
mod collect;
#[cfg(test)]
mod tests;

#[cfg(windows)]
pub use collect::{collect, console_windows};

use crate::process_starts::{Json, parse_json};
use crate::record::{iso, js, js_opt};
use crate::zero_window::{VISIBLE_CONSOLE_CLASS, scrub};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::{self, BufRead};

/// Schema of one orphan-chain alert line.
pub const ORPHAN_SCHEMA: &str = "winwatch.orphan-chain-alert/1";
/// Schema of one recorded process snapshot line.
pub const SNAPSHOT_SCHEMA: &str = "winwatch.process-snapshot/1";
/// Shells and wrappers that start other programs, by basename without `.exe`, matched case-insensitively.
pub const DEFAULT_LAUNCHERS: [&str; 12] = [
    "bash",
    "busybox",
    "cmd",
    "dash",
    "env",
    "nohup",
    "powershell",
    "pwsh",
    "py",
    "sh",
    "timeout",
    "zsh",
];
/// Console hosts, by basename without `.exe`. A new console's host is started as its first client's child.
pub const CONSOLE_HOSTS: [&str; 2] = ["conhost", "openconsole"];
/// Chain members listed per alert; the rest are counted in `members_omitted`.
pub const MAX_MEMBERS: usize = 64;
/// Recorded exited ancestors listed per alert, nearest first.
pub const MAX_RECORDED: usize = 8;
const MAX_LAUNCHER: usize = 64;
const MAX_HISTORY_DEPTH: usize = 16;

/// One process generation as sampled: inherited parent PID, creation FILETIME (0 when unreadable),
/// image basename and command line when available.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Process {
    pub pid: u32,
    pub ppid: u32,
    pub start: u64,
    pub image: Option<String>,
    pub cmdline: Option<String>,
}

impl Process {
    fn generation(&self) -> (u32, u64) {
        (self.pid, self.start)
    }

    /// The lowercase image basename without `.exe`.
    fn stem(&self) -> Option<String> {
        let image = self.image.as_deref()?.to_ascii_lowercase();
        let base = image.rsplit(['/', '\\']).next().unwrap_or(&image);
        Some(base.strip_suffix(".exe").unwrap_or(base).to_owned())
    }

    fn is_console_host(&self) -> bool {
        self.stem()
            .is_some_and(|s| CONSOLE_HOSTS.contains(&s.as_str()))
    }

    /// The snapshot form: the recorder's process shape without a full image path.
    fn snapshot_json(&self) -> String {
        format!(
            r#"{{"pid":{},"ppid":{},"start":"{}","image":{},"cmdline":{}}}"#,
            self.pid,
            self.ppid,
            self.start,
            js_opt(self.image.as_deref()),
            js_opt(self.cmdline.as_deref())
        )
    }

    /// The alert form: image basename and scrubbed command line.
    fn alert_json(&self) -> String {
        format!(
            r#"{{"pid":{},"ppid":{},"start":"{}","image":{},"cmdline":{}}}"#,
            self.pid,
            self.ppid,
            self.start,
            js_opt(basename(self.image.as_deref()).as_deref()),
            js_opt(self.cmdline.as_deref().map(scrub).as_deref())
        )
    }

    /// Reads `{pid, ppid, start, image, cmdline}`; `start` may be a decimal string or number.
    fn from_json(row: &Json) -> Option<Self> {
        let pid = u32::try_from(row.get("pid")?.as_u64()?).ok()?;
        let ppid = u32::try_from(row.get("ppid")?.as_u64()?).ok()?;
        let start = row.get("start").and_then(ticks)?;
        let text = |key| {
            row.get(key)
                .and_then(Json::as_str)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
        };
        Some(Self {
            pid,
            ppid,
            start,
            image: basename(text("image").as_deref()),
            cmdline: text("cmdline"),
        })
    }
}

fn basename(image: Option<&str>) -> Option<String> {
    image
        .and_then(|i| i.rsplit(['/', '\\']).next())
        .filter(|b| !b.is_empty() && *b != "?")
        .map(str::to_owned)
}

fn ticks(value: &Json) -> Option<u64> {
    value
        .as_u64()
        .or_else(|| value.as_str().and_then(|s| s.parse().ok()))
}

/// A top-level console window and the generation that owns it (the console's first client).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ConsoleWindow {
    pub hwnd: u64,
    pub class: String,
    pub visible: bool,
    pub owner_pid: u32,
    /// The owner's creation FILETIME; 0 when unreadable, which never matches a member.
    pub owner_start: u64,
}

impl ConsoleWindow {
    fn json(&self) -> String {
        format!(
            r#"{{"hwnd":"{:#x}","class":{},"visible":{},"owner":{{"pid":{},"start":"{}"}}}}"#,
            self.hwnd,
            js(&self.class),
            self.visible,
            self.owner_pid,
            self.owner_start
        )
    }

    fn from_json(row: &Json) -> Option<Self> {
        let hwnd = row.get("hwnd")?.as_str()?;
        let hwnd = u64::from_str_radix(hwnd.strip_prefix("0x")?, 16).ok()?;
        let owner = row.get("owner")?;
        Some(Self {
            hwnd,
            class: row.get("class")?.as_str()?.to_owned(),
            visible: match row.get("visible")? {
                Json::Bool(b) => *b,
                _ => return None,
            },
            owner_pid: u32::try_from(owner.get("pid")?.as_u64()?).ok()?,
            owner_start: owner.get("start").and_then(ticks)?,
        })
    }
}

/// One process census with the console windows read after it.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Snapshot {
    /// FILETIME ticks when the census began.
    pub at: u64,
    /// False when the enumeration stopped early: an absent parent could then be one not read.
    pub complete: bool,
    pub processes: Vec<Process>,
    pub windows: Vec<ConsoleWindow>,
}

impl Snapshot {
    /// One `winwatch.process-snapshot/1` line.
    pub fn ndjson(&self) -> String {
        let processes: Vec<String> = self.processes.iter().map(Process::snapshot_json).collect();
        let windows: Vec<String> = self.windows.iter().map(ConsoleWindow::json).collect();
        format!(
            r#"{{"schema":"{SNAPSHOT_SCHEMA}","at":"{}","complete":{},"processes":[{}],"windows":[{}]}}"#,
            self.at,
            self.complete,
            processes.join(","),
            windows.join(",")
        )
    }

    /// Parses one snapshot line. Every process and window row must be well formed.
    pub fn parse(line: &str) -> Result<Self, String> {
        let row = parse_json(line.trim_end_matches(['\r', '\n']))?;
        if row.get("schema").and_then(Json::as_str) != Some(SNAPSHOT_SCHEMA) {
            return Err(format!("not a {SNAPSHOT_SCHEMA} line"));
        }
        let at = row
            .get("at")
            .and_then(ticks)
            .ok_or("snapshot without a FILETIME `at`")?;
        let complete = match row.get("complete") {
            Some(Json::Bool(b)) => *b,
            _ => return Err("snapshot without a boolean `complete`".into()),
        };
        let rows = |key: &str| {
            row.get(key)
                .and_then(Json::as_array)
                .ok_or_else(|| format!("snapshot without a `{key}` array"))
        };
        let processes = rows("processes")?
            .iter()
            .map(|p| Process::from_json(p).ok_or("malformed snapshot process row"))
            .collect::<Result<Vec<_>, _>>()?;
        let windows = rows("windows")?
            .iter()
            .map(|w| ConsoleWindow::from_json(w).ok_or("malformed snapshot window row"))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Self {
            at,
            complete,
            processes,
            windows,
        })
    }
}

/// Parses `YYYY-MM-DDTHH:MM:SS[.fff]Z` into Windows FILETIME ticks (100 ns since 1601-01-01).
fn parse_iso_ticks(s: &str) -> Option<u64> {
    let b = s.as_bytes();
    if b.len() < 20 || b[4] != b'-' || b[7] != b'-' || b[10] != b'T' || b[13] != b':' || b[16] != b':' {
        return None;
    }
    let y: i64 = s.get(0..4)?.parse().ok()?;
    let m: u32 = s.get(5..7)?.parse().ok()?;
    let d: u32 = s.get(8..10)?.parse().ok()?;
    let hh: u64 = s.get(11..13)?.parse().ok()?;
    let mm: u64 = s.get(14..16)?.parse().ok()?;
    let ss: u64 = s.get(17..19)?.parse().ok()?;
    if !(1..=12).contains(&m) || !(1..=31).contains(&d) || hh > 23 || mm > 59 || ss > 59 {
        return None;
    }
    let rest = s.get(19..)?;
    let ms: u64 = if let Some(frac) = rest.strip_prefix('.') {
        let digits = frac.strip_suffix('Z')?;
        if digits.is_empty() || !digits.bytes().all(|c| c.is_ascii_digit()) {
            return None;
        }
        let mut padded = [b'0'; 3];
        for (i, byte) in digits.bytes().take(3).enumerate() {
            padded[i] = byte;
        }
        std::str::from_utf8(&padded).ok()?.parse().ok()?
    } else if rest == "Z" {
        0
    } else {
        return None;
    };
    let y_adj = y - i64::from(m <= 2);
    let era = y_adj.div_euclid(400);
    let yoe = y_adj.rem_euclid(400) as u64;
    let mp = if m > 2 { m - 3 } else { m + 9 } as u64;
    let doy = (153 * mp + 2) / 5 + u64::from(d) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days_since_epoch = era * 146_097 + doe as i64 - 719_468;
    if days_since_epoch < 0 {
        return None;
    }
    let unix_secs = (days_since_epoch as u64)
        .checked_mul(86_400)?
        .checked_add(hh * 3600 + mm * 60 + ss)?;
    let unix_ms = unix_secs.checked_mul(1000)?.checked_add(ms)?;
    crate::record::UNIX_EPOCH_TICKS.checked_add(unix_ms.checked_mul(10_000)?)
}

#[derive(Clone, Debug)]
struct HistoryEntry {
    process: Process,
    last_seen: u64,
}

/// Process generations recorded earlier, used to name exited ancestors.
#[derive(Clone, Debug, Default)]
pub struct History {
    by_pid: HashMap<u32, Vec<HistoryEntry>>,
}

impl History {
    pub fn add(&mut self, process: Process) {
        self.add_with_seen(process, None);
    }

    /// Records a process observed alive at FILETIME `seen_at`, providing liveness proof for
    /// `start <= child.start <= last_seen`.
    pub fn add_observed(&mut self, process: Process, seen_at: u64) {
        self.add_with_seen(process, Some(seen_at));
    }

    fn add_with_seen(&mut self, process: Process, seen_at: Option<u64>) {
        if process.start == 0 {
            return;
        }
        let seen_at = seen_at.map_or(process.start, |t| t.max(process.start));
        let rows = self.by_pid.entry(process.pid).or_default();
        match rows.iter_mut().find(|e| e.process.start == process.start) {
            Some(known) => {
                // Keep the first complete reading; fill only fields it lacks.
                known.process.image = known.process.image.take().or(process.image);
                known.process.cmdline = known.process.cmdline.take().or(process.cmdline);
                known.last_seen = known.last_seen.max(seen_at);
            }
            None => rows.push(HistoryEntry {
                process,
                last_seen: seen_at,
            }),
        }
    }

    /// Adds every process object in one recorded line: a snapshot's rows, or the owner, chain and
    /// console entries of a window or console-host record. Lines that are not JSON add nothing.
    pub fn add_line(&mut self, line: &str) {
        let Ok(row) = parse_json(line.trim_end_matches(['\r', '\n'])) else {
            return;
        };
        self.collect(&row, 0, None);
    }

    fn collect(&mut self, value: &Json, depth: usize, seen_at: Option<u64>) {
        if depth > MAX_HISTORY_DEPTH {
            return;
        }
        match value {
            Json::Object(fields) => {
                let local_seen = value
                    .get("at_ticks")
                    .and_then(ticks)
                    .or_else(|| value.get("at").and_then(Json::as_str).and_then(parse_iso_ticks))
                    .or(seen_at);
                if let Some(process) = Process::from_json(value) {
                    let alive = value
                        .get("alive")
                        .and_then(|v| match v {
                            Json::Bool(b) => Some(*b),
                            _ => None,
                        })
                        .unwrap_or(true);
                    self.add_with_seen(process, alive.then_some(local_seen).flatten());
                }
                for (key, field) in fields {
                    // A snapshot's decimal FILETIME dates the process census, not its windows.
                    let seen = if depth == 0
                        && key == "processes"
                        && matches!(field, Json::Array(_))
                        && value.get("schema").and_then(Json::as_str) == Some(SNAPSHOT_SCHEMA)
                    {
                        local_seen.or_else(|| value.get("at").and_then(ticks))
                    } else {
                        local_seen
                    };
                    self.collect(field, depth + 1, seen);
                }
            }
            Json::Array(items) => {
                for item in items {
                    self.collect(item, depth + 1, seen_at);
                }
            }
            _ => {}
        }
    }

    /// Reads recorded lines; returns how many were read. Invalid UTF-8 is replaced, not fatal.
    pub fn read(&mut self, records: impl BufRead) -> io::Result<u64> {
        let mut lines = 0;
        for line in records.split(b'\n') {
            self.add_line(&String::from_utf8_lossy(&line?));
            lines += 1;
        }
        Ok(lines)
    }

    /// The generation at `pid` proved alive across `born` (`start <= born <= last_seen`).
    /// Generations without liveness proof extending to `born` are rejected to avoid false
    /// attribution across PID reuse when history is sparse.
    fn parent_of(&self, pid: u32, born: u64) -> Option<&Process> {
        self.by_pid
            .get(&pid)?
            .iter()
            .filter(|e| e.process.start <= born && born <= e.last_seen)
            .max_by_key(|e| e.process.start)
            .map(|e| &e.process)
    }
}

/// The launcher rules. Names are configuration; nothing here names a tenant, product or host path.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Rules {
    /// Lowercase basenames without `.exe`; a trailing `*` matches a prefix.
    launchers: Vec<String>,
    max_members: usize,
}

impl Default for Rules {
    fn default() -> Self {
        Self {
            launchers: DEFAULT_LAUNCHERS.map(str::to_owned).to_vec(),
            max_members: MAX_MEMBERS,
        }
    }
}

impl Rules {
    /// Adds a launcher executable basename (`.exe` optional), optionally ending with `*` for a prefix.
    pub fn add_launcher(&mut self, name: &str) -> Result<(), String> {
        let lower = name.to_ascii_lowercase();
        let lower = lower.strip_suffix(".exe").unwrap_or(&lower).to_owned();
        let valid = !lower.is_empty()
            && lower.len() <= MAX_LAUNCHER
            && lower != "*"
            && lower
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-*".contains(&b))
            && lower.find('*').is_none_or(|at| at == lower.len() - 1);
        if !valid {
            return Err(format!("invalid launcher name: {name}"));
        }
        if !self.launchers.contains(&lower) {
            self.launchers.push(lower);
        }
        Ok(())
    }

    /// Lists at most `max` members per alert (at least one: the root).
    pub fn set_max_members(&mut self, max: usize) {
        self.max_members = max.max(1);
    }

    fn launcher(&self, process: &Process) -> Option<&str> {
        let stem = process.stem()?;
        self.launchers
            .iter()
            .find(|pattern| match pattern.strip_suffix('*') {
                Some(prefix) => stem.starts_with(prefix),
                None => stem == pattern.as_str(),
            })
            .map(String::as_str)
    }
}

/// How the root lost its parent.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ParentState {
    /// No running process has the inherited PID.
    Exited,
    /// The inherited PID now names this later-born process.
    Reused(Process),
}

/// Why a chain is reported. Depth 0 is the root; depth 1 its exited parent, and so on upward.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Rule {
    RootLauncher(String),
    ExitedLauncher(String),
    RootConsole,
}

impl Rule {
    fn label(&self) -> String {
        match self {
            Self::RootLauncher(name) => format!("root-launcher:{name}"),
            Self::ExitedLauncher(name) => format!("exited-launcher:{name}"),
            Self::RootConsole => "root-console".into(),
        }
    }
}

/// A chain member and its depth below the root.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Member {
    pub depth: usize,
    pub process: Process,
}

/// A console window held by a chain member.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Leak {
    pub member: Process,
    pub window: ConsoleWindow,
}

/// One orphaned chain.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OrphanAlert {
    pub first_at: u64,
    pub at: u64,
    pub confirmations: usize,
    pub root: Process,
    pub parent: ParentState,
    /// Recorded ancestors above the root that are no longer running, nearest first.
    pub recorded: Vec<Process>,
    /// (depth, rule), nearest first.
    pub matches: Vec<(usize, Rule)>,
    /// Breadth-first from the root, children by birth.
    pub members: Vec<Member>,
    pub members_total: usize,
    pub console_hosts: usize,
    pub leaks: Vec<Leak>,
}

impl OrphanAlert {
    /// One NDJSON line. Deterministic for given snapshots and history: no emission clock, no full
    /// image paths, and every command line scrubbed.
    pub fn ndjson(&self) -> String {
        let parent = match &self.parent {
            ParentState::Exited => format!(
                r#"{{"pid":{},"state":"exited","current":null}}"#,
                self.root.ppid
            ),
            ParentState::Reused(current) => format!(
                r#"{{"pid":{},"state":"reused","current":{}}}"#,
                self.root.ppid,
                current.alert_json()
            ),
        };
        let recorded: Vec<String> = self.recorded.iter().map(Process::alert_json).collect();
        let lineage: Vec<&Process> = std::iter::once(&self.root).chain(&self.recorded).collect();
        let matches: Vec<String> = self
            .matches
            .iter()
            .map(|(depth, rule)| {
                let at = lineage[*depth];
                format!(
                    r#"{{"depth":{depth},"pid":{},"image":{},"rule":{}}}"#,
                    at.pid,
                    js_opt(basename(at.image.as_deref()).as_deref()),
                    js(&rule.label())
                )
            })
            .collect();
        let members: Vec<String> = self
            .members
            .iter()
            .map(|m| {
                format!(
                    r#"{{"depth":{},"console_host":{},"process":{}}}"#,
                    m.depth,
                    m.process.is_console_host(),
                    m.process.alert_json()
                )
            })
            .collect();
        let leaks: Vec<String> = self
            .leaks
            .iter()
            .map(|l| {
                format!(
                    r#"{{"pid":{},"start":"{}","image":{},"hwnd":"{:#x}","class":{},"visible":{},"create_no_window":"absent"}}"#,
                    l.member.pid,
                    l.member.start,
                    js_opt(basename(l.member.image.as_deref()).as_deref()),
                    l.window.hwnd,
                    js(&l.window.class),
                    l.window.visible
                )
            })
            .collect();
        format!(
            r#"{{"schema":"{ORPHAN_SCHEMA}","kind":"orphan-chain","at":{},"first_observed":{},"confirmations":{},"root":{},"parent":{parent},"recorded_ancestors":[{}],"matches":[{}],"members":[{}],"members_total":{},"members_omitted":{},"console_hosts":{},"console_leak":{},"console_leaks":[{}],"creation_flags":"unknown","launch_site_review_required":true}}"#,
            js(&iso(self.at)),
            js(&iso(self.first_at)),
            self.confirmations,
            self.root.alert_json(),
            recorded.join(","),
            matches.join(","),
            members.join(","),
            self.members_total,
            self.members_total - self.members.len(),
            self.console_hosts,
            !self.leaks.is_empty(),
            leaks.join(","),
        )
    }

    /// A stable record key per orphaned root generation.
    pub fn key(&self) -> String {
        format!(
            "winwatch-orphan-chain-{}-{}",
            self.root.pid, self.root.start
        )
    }
}

/// The outcome of one detection pass.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Report {
    pub alerts: Vec<OrphanAlert>,
    /// Orphan roots confirmed in every snapshot, reported or not.
    pub orphans: usize,
    /// Rows in the last snapshot whose own or parent's creation time was unreadable.
    pub unverified: usize,
}

/// Orphan roots in one snapshot: generation -> parent state. Rows whose birth, or whose present
/// parent's birth, is unreadable are counted as unverified instead.
fn orphans(snapshot: &Snapshot) -> (BTreeMap<(u32, u64), ParentState>, usize) {
    let by_pid: HashMap<u32, &Process> = snapshot.processes.iter().map(|p| (p.pid, p)).collect();
    let mut found = BTreeMap::new();
    let mut unverified = 0;
    for p in &snapshot.processes {
        if p.pid == 0 || p.ppid == 0 || p.ppid == p.pid {
            continue;
        }
        if p.start == 0 {
            unverified += 1;
            continue;
        }
        match by_pid.get(&p.ppid) {
            None => {
                found.insert(p.generation(), ParentState::Exited);
            }
            Some(parent) if parent.start == 0 => unverified += 1,
            Some(parent) if parent.start > p.start => {
                found.insert(p.generation(), ParentState::Reused((*parent).clone()));
            }
            Some(_) => {}
        }
    }
    (found, unverified)
}

/// Detects orphaned chains. Each root must be an orphan, with the same generation, in every snapshot;
/// chains, console windows and the parent state are read from the last one. Snapshots must be complete
/// and in time order.
pub fn detect(rules: &Rules, snapshots: &[Snapshot], history: &History) -> Result<Report, String> {
    let (first, last) = match (snapshots.first(), snapshots.last()) {
        (Some(first), Some(last)) => (first, last),
        _ => return Err("orphan detection needs at least one snapshot".into()),
    };
    if snapshots.iter().any(|s| !s.complete) {
        return Err("a process snapshot is incomplete; absent parents cannot be decided".into());
    }
    if snapshots.windows(2).any(|w| w[0].at > w[1].at) {
        return Err("process snapshots are out of time order".into());
    }
    let (mut confirmed, unverified) = orphans(last);
    for earlier in &snapshots[..snapshots.len() - 1] {
        let (seen, _) = orphans(earlier);
        confirmed.retain(|generation, _| seen.contains_key(generation));
    }

    // Earlier snapshots are history too: they can name a parent that has since exited.
    let mut history = history.clone();
    for snapshot in snapshots {
        for p in &snapshot.processes {
            history.add(p.clone());
        }
    }
    let live: HashSet<(u32, u64)> = last.processes.iter().map(Process::generation).collect();
    let mut children: HashMap<u32, Vec<&Process>> = HashMap::new();
    for p in &last.processes {
        children.entry(p.ppid).or_default().push(p);
    }
    for list in children.values_mut() {
        list.sort_by_key(|p| (p.start, p.pid));
    }
    let mut windows: HashMap<(u32, u64), Vec<&ConsoleWindow>> = HashMap::new();
    for w in &last.windows {
        if w.class == VISIBLE_CONSOLE_CLASS && w.owner_start != 0 {
            windows
                .entry((w.owner_pid, w.owner_start))
                .or_default()
                .push(w);
        }
    }
    for list in windows.values_mut() {
        list.sort_by_key(|w| w.hwnd);
    }
    let by_generation: HashMap<(u32, u64), &Process> =
        last.processes.iter().map(|p| (p.generation(), p)).collect();

    let mut report = Report {
        orphans: confirmed.len(),
        unverified,
        ..Report::default()
    };
    for (generation, parent) in confirmed {
        let root = by_generation[&generation];
        let recorded = recorded_ancestors(root, &history, &live);
        let members = chain(root, &children);
        let mut matches = Vec::new();
        if let Some(name) = rules.launcher(root) {
            matches.push((0, Rule::RootLauncher(name.to_owned())));
        }
        for (i, ancestor) in recorded.iter().enumerate() {
            if let Some(name) = rules.launcher(ancestor) {
                matches.push((i + 1, Rule::ExitedLauncher(name.to_owned())));
            }
        }
        if windows.contains_key(&root.generation()) {
            matches.push((0, Rule::RootConsole));
        }
        matches.sort_by_key(|(depth, _)| *depth);
        if matches.is_empty() {
            continue;
        }
        let leaks: Vec<Leak> = members
            .iter()
            .flat_map(|m| {
                windows
                    .get(&m.process.generation())
                    .into_iter()
                    .flatten()
                    .map(|w| Leak {
                        member: m.process.clone(),
                        window: (*w).clone(),
                    })
            })
            .collect();
        let console_hosts = members
            .iter()
            .filter(|m| m.process.is_console_host())
            .count();
        let members_total = members.len();
        let members = members.into_iter().take(rules.max_members).collect();
        report.alerts.push(OrphanAlert {
            first_at: first.at,
            at: last.at,
            confirmations: snapshots.len(),
            root: root.clone(),
            parent,
            recorded,
            matches,
            members,
            members_total,
            console_hosts,
            leaks,
        });
    }
    report.alerts.sort_by_key(|a| (a.root.start, a.root.pid));
    Ok(report)
}

/// Recorded ancestors above `root` that are not running, each born no later than its child.
fn recorded_ancestors(
    root: &Process,
    history: &History,
    live: &HashSet<(u32, u64)>,
) -> Vec<Process> {
    let mut out = Vec::new();
    let mut seen = HashSet::from([root.generation()]);
    let (mut ppid, mut born) = (root.ppid, root.start);
    while ppid != 0 && out.len() < MAX_RECORDED {
        let Some(parent) = history.parent_of(ppid, born) else {
            break;
        };
        if live.contains(&parent.generation()) || !seen.insert(parent.generation()) {
            break;
        }
        out.push(parent.clone());
        (ppid, born) = (parent.ppid, parent.start);
    }
    out
}

/// The root and its birth-compatible descendants, breadth-first, children by birth.
fn chain(root: &Process, children: &HashMap<u32, Vec<&Process>>) -> Vec<Member> {
    let mut out = vec![Member {
        depth: 0,
        process: root.clone(),
    }];
    let mut seen = HashSet::from([root.generation()]);
    let mut next = 0;
    while next < out.len() {
        let (parent, depth) = (out[next].process.clone(), out[next].depth);
        next += 1;
        for child in children.get(&parent.pid).into_iter().flatten() {
            let compatible = child.start != 0 && parent.start <= child.start;
            if compatible && child.pid != parent.pid && seen.insert(child.generation()) {
                out.push(Member {
                    depth: depth + 1,
                    process: (*child).clone(),
                });
            }
        }
    }
    out
}

/// Reads snapshot lines; blank lines are skipped and any other malformed line is an error.
pub fn read_snapshots(records: impl BufRead) -> Result<Vec<Snapshot>, String> {
    let mut out = Vec::new();
    for (index, line) in records.lines().enumerate() {
        let line = line.map_err(|e| e.to_string())?;
        if line.trim().is_empty() {
            continue;
        }
        out.push(Snapshot::parse(&line).map_err(|e| format!("line {}: {e}", index + 1))?);
    }
    Ok(out)
}
