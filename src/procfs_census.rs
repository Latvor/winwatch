//! Finite, read-only Linux procfs process memory and current descendant observations.
//!
//! No subprocesses, command lines, environments, account homes or resident records are read.

use crate::record::{js, js_opt};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub const MAX_ROWS: usize = 65_536;
pub const MAX_SELECTED: usize = 4096;
pub const QUERY_SECONDS: u64 = 10;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StatIdentity {
    pub pid: u32,
    pub parent: u32,
    pub start: u64,
    pub comm: String,
    pub state: char,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StatusMemory {
    pub rss_bytes: Option<u64>,
    pub virtual_bytes: Option<u64>,
    pub rss_anon_bytes: Option<u64>,
    pub rss_file_bytes: Option<u64>,
    pub rss_shmem_bytes: Option<u64>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RollupDetail {
    pub state: String,
    pub sampled_at: String,
    pub rss_bytes: Option<u64>,
    pub pss_bytes: Option<u64>,
    pub private_resident_bytes: Option<u64>,
    pub private_hugetlb_bytes: Option<u64>,
    pub swap_bytes: Option<u64>,
    pub swap_pss_bytes: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProcessRow {
    pub pid: u32,
    pub parent_pid: Option<u32>,
    pub start_ticks: Option<String>,
    pub state: String,
    pub sampled_at: String,
    pub image: Option<String>,
    pub image_source: String,
    pub private_committed_bytes: Option<u64>,
    pub rss_bytes: Option<u64>,
    pub virtual_bytes: Option<u64>,
    pub rss_anon_bytes: Option<u64>,
    pub rss_file_bytes: Option<u64>,
    pub rss_shmem_bytes: Option<u64>,
    pub resident_detail: Option<RollupDetail>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SelectedRow {
    pub row: ProcessRow,
    pub selected_root: bool,
    pub parent_link: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CensusReport {
    pub schema: &'static str,
    pub platform: &'static str,
    pub source: String,
    pub resident_detail_source: Option<&'static str>,
    pub started_at: String,
    pub finished_at: String,
    pub boot_id: String,
    pub pid_namespace: Option<String>,
    pub collector_pid: u32,
    pub image_filter: String,
    pub enumerated: usize,
    pub identity_unavailable: usize,
    pub rss_unavailable: usize,
    pub selected_roots: usize,
    pub processes: Vec<SelectedRow>,
}

pub trait ProcReader {
    fn read_text(&mut self, path: &Path, limit: usize) -> Result<String, ReadError>;
    fn executable(&mut self, proc_dir: &Path) -> Option<String>;
}

#[derive(Clone, Debug)]
pub enum ReadError {
    Io(String),
    Invalid(String),
}

impl std::fmt::Display for ReadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(msg) | Self::Invalid(msg) => f.write_str(msg),
        }
    }
}

pub struct FsProcReader;

impl ProcReader for FsProcReader {
    fn read_text(&mut self, path: &Path, limit: usize) -> Result<String, ReadError> {
        read_text(path, limit)
    }

    fn executable(&mut self, proc_dir: &Path) -> Option<String> {
        executable(proc_dir)
    }
}

pub fn stamp() -> String {
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let secs = dur.as_secs();
    let micros = dur.subsec_micros();
    let (y, m, d) = civil(secs / 86_400);
    let rem = secs % 86_400;
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}.{micros:06}+00:00",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    )
}

fn civil(days: u64) -> (i64, u32, u32) {
    let z = days as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let y = yoe + era * 400 + i64::from(m <= 2);
    (y, m, d)
}

pub fn read_text(path: &Path, limit: usize) -> Result<String, ReadError> {
    let meta = fs::symlink_metadata(path).map_err(|e| ReadError::Io(e.to_string()))?;
    if meta.file_type().is_symlink() {
        return Err(ReadError::Invalid("metadata link refused".into()));
    }
    let mut file = fs::File::open(path).map_err(|e| ReadError::Io(e.to_string()))?;
    let mut data = Vec::new();
    file.by_ref()
        .take((limit + 1) as u64)
        .read_to_end(&mut data)
        .map_err(|e| ReadError::Io(e.to_string()))?;
    if data.len() > limit {
        return Err(ReadError::Invalid("metadata exceeds its byte limit".into()));
    }
    String::from_utf8(data).map_err(|e| ReadError::Invalid(e.to_string()))
}

pub fn parse_stat(text: &str, pid: u32) -> Result<StatIdentity, String> {
    let left = text.find(" (").ok_or("malformed process identity")?;
    let right = text.rfind(") ").ok_or("malformed process identity")?;
    if left < 1 || right <= left || text[..left] != pid.to_string() {
        return Err("malformed process identity".into());
    }
    let fields: Vec<&str> = text[right + 2..].split_whitespace().collect();
    if fields.len() < 22 {
        return Err("malformed process stat".into());
    }
    let mut state_chars = fields[0].chars();
    let state = match (state_chars.next(), state_chars.next()) {
        (Some(c), None) if "RSDZTWtXxKPI".contains(c) => c,
        _ => return Err("malformed process stat".into()),
    };
    let parent_str = fields[1];
    let start_str = fields[19];
    if parent_str.is_empty()
        || !parent_str.bytes().all(|b| b.is_ascii_digit())
        || start_str.is_empty()
        || !start_str.bytes().all(|b| b.is_ascii_digit())
    {
        return Err("malformed generation".into());
    }
    let parent = parent_str
        .parse::<u32>()
        .map_err(|_| "generation out of range".to_string())?;
    let start = start_str
        .parse::<u64>()
        .map_err(|_| "generation out of range".to_string())?;
    Ok(StatIdentity {
        pid,
        parent,
        start,
        comm: text[left + 2..right].to_string(),
        state,
    })
}

pub fn kilobytes_to_bytes(value: &str) -> Option<u64> {
    let trimmed = value.strip_suffix("kB")?;
    if trimmed.is_empty() {
        return None;
    }
    let digits = trimmed.trim_end_matches(|c: char| c.is_ascii_whitespace());
    if digits.len() == trimmed.len() || digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let stripped = digits.trim_start_matches('0');
    let stripped = if stripped.is_empty() { "0" } else { stripped };
    let size = stripped.parse::<u64>().ok()?;
    size.checked_mul(1024)
}

pub fn parse_status(text: &str, pid: u32) -> Result<StatusMemory, String> {
    let mut values: HashMap<&str, Vec<&str>> = HashMap::new();
    for line in text.lines() {
        if let Some((name, value)) = line.split_once(':') {
            if matches!(
                name,
                "Pid" | "VmRSS" | "VmSize" | "RssAnon" | "RssFile" | "RssShmem"
            ) {
                values.entry(name).or_default().push(value.trim());
            }
        }
    }
    let pid_text = pid.to_string();
    match values.get("Pid").map(Vec::as_slice) {
        Some([only]) if *only == pid_text => {}
        _ => return Err("status PID is missing, duplicated or changed".into()),
    }
    let take = |key: &str| -> Option<u64> {
        let found = values.get(key)?;
        if found.len() == 1 {
            kilobytes_to_bytes(found[0])
        } else {
            None
        }
    };
    Ok(StatusMemory {
        rss_bytes: take("VmRSS"),
        virtual_bytes: take("VmSize"),
        rss_anon_bytes: take("RssAnon"),
        rss_file_bytes: take("RssFile"),
        rss_shmem_bytes: take("RssShmem"),
    })
}

fn is_rollup_header(line: &str) -> bool {
    let parts: Vec<&str> = line.split_whitespace().collect();
    if parts.len() != 6 || parts[5] != "[rollup]" {
        return false;
    }
    let Some((a, b)) = parts[0].split_once('-') else {
        return false;
    };
    let is_hex = |s: &str| !s.is_empty() && s.bytes().all(|c| c.is_ascii_hexdigit());
    let is_perms = |s: &str| !s.is_empty() && s.bytes().all(|c| b"-rwxps".contains(&c));
    let Some((d1, d2)) = parts[3].split_once(':') else {
        return false;
    };
    let is_dec = |s: &str| !s.is_empty() && s.bytes().all(|c| c.is_ascii_digit());
    is_hex(a) && is_hex(b) && is_perms(parts[1]) && is_hex(parts[2]) && is_hex(d1) && is_hex(d2) && is_dec(parts[4])
}

pub fn parse_rollup(text: &str) -> Result<RollupDetail, String> {
    let mut lines = text.lines();
    let first = lines.next().ok_or("not a smaps aggregate")?;
    if !is_rollup_header(first.trim()) {
        return Err("not a smaps aggregate".into());
    }
    let mut values: HashMap<&str, Vec<&str>> = HashMap::new();
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            if matches!(
                name,
                "Rss"
                    | "Pss"
                    | "Private_Clean"
                    | "Private_Dirty"
                    | "Private_Hugetlb"
                    | "Swap"
                    | "SwapPss"
            ) {
                values.entry(name).or_default().push(value.trim());
            }
        }
    }
    let take = |key: &str| -> Option<u64> {
        let found = values.get(key)?;
        if found.len() == 1 {
            kilobytes_to_bytes(found[0])
        } else {
            None
        }
    };
    let clean = take("Private_Clean");
    let dirty = take("Private_Dirty");
    let private_resident_bytes = match (clean, dirty) {
        (Some(a), Some(b)) => a.checked_add(b),
        _ => None,
    };
    let mut detail = RollupDetail {
        state: String::new(),
        sampled_at: stamp(),
        rss_bytes: take("Rss"),
        pss_bytes: take("Pss"),
        private_resident_bytes,
        private_hugetlb_bytes: take("Private_Hugetlb"),
        swap_bytes: take("Swap"),
        swap_pss_bytes: take("SwapPss"),
    };
    let all_present = detail.rss_bytes.is_some()
        && detail.pss_bytes.is_some()
        && detail.private_resident_bytes.is_some()
        && detail.private_hugetlb_bytes.is_some()
        && detail.swap_bytes.is_some()
        && detail.swap_pss_bytes.is_some();
    detail.state = if all_present { "observed" } else { "partial" }.into();
    Ok(detail)
}

pub fn empty_detail(state: &str) -> RollupDetail {
    RollupDetail {
        state: state.into(),
        sampled_at: stamp(),
        ..RollupDetail::default()
    }
}

pub fn executable(proc_dir: &Path) -> Option<String> {
    fs::read_link(proc_dir.join("exe"))
        .ok()
        .map(|p| p.to_string_lossy().into_owned())
}

pub fn image_name(link: Option<&str>, identity: Option<&StatIdentity>) -> (Option<String>, &'static str) {
    if let Some(link) = link.filter(|s| !s.is_empty()) {
        let image = link.rsplit('/').next().unwrap_or(link);
        if let Some(stripped) = image.strip_suffix(" (deleted)") {
            return (Some(stripped.to_string()), "exe-link-deleted");
        }
        return (Some(image.to_string()), "exe-link");
    }
    match identity {
        Some(id) => (Some(id.comm.clone()), "comm"),
        None => (None, "unavailable"),
    }
}

pub fn stable(
    before: &StatIdentity,
    after: &StatIdentity,
    old_link: Option<&str>,
    new_link: Option<&str>,
) -> bool {
    before.pid == after.pid
        && before.parent == after.parent
        && before.start == after.start
        && before.comm == after.comm
        && !"ZXx".contains(before.state)
        && !"ZXx".contains(after.state)
        && old_link == new_link
}

pub fn read_process(root: &Path, pid: u32, smaps_rollup: bool) -> ProcessRow {
    read_process_with(&mut FsProcReader, root, pid, smaps_rollup)
}

pub fn read_process_with(
    reader: &mut dyn ProcReader,
    root: &Path,
    pid: u32,
    smaps_rollup: bool,
) -> ProcessRow {
    let mut row = ProcessRow {
        pid,
        parent_pid: None,
        start_ticks: None,
        state: "unavailable".into(),
        sampled_at: String::new(),
        image: None,
        image_source: "unavailable".into(),
        private_committed_bytes: None,
        rss_bytes: None,
        virtual_bytes: None,
        rss_anon_bytes: None,
        rss_file_bytes: None,
        rss_shmem_bytes: None,
        resident_detail: smaps_rollup.then(|| empty_detail("unavailable")),
    };
    let path = root.join(pid.to_string());
    let before = reader
        .read_text(&path.join("stat"), 16_384)
        .ok()
        .and_then(|t| parse_stat(&t, pid).ok());
    if let Some(ref b) = before {
        row.parent_pid = Some(b.parent);
        row.start_ticks = Some(b.start.to_string());
    }
    let link = reader.executable(&path);
    let (img, img_src) = image_name(link.as_deref(), before.as_ref());
    row.image = img;
    row.image_source = img_src.into();

    if let Some(ref before) = before {
        let memory = reader
            .read_text(&path.join("status"), 65_536)
            .ok()
            .and_then(|t| parse_status(&t, pid).ok())
            .unwrap_or_default();
        let detail = if smaps_rollup {
            let mut d = empty_detail("unavailable");
            match reader.read_text(&path.join("smaps_rollup"), 65_536) {
                Ok(text) => match parse_rollup(&text) {
                    Ok(parsed) => d = parsed,
                    Err(_) => d.state = "invalid".into(),
                },
                Err(ReadError::Io(_)) => {}
                Err(ReadError::Invalid(_)) => d.state = "invalid".into(),
            }
            Some(d)
        } else {
            None
        };
        if let Ok(after_text) = reader.read_text(&path.join("stat"), 16_384) {
            if let Ok(after) = parse_stat(&after_text, pid) {
                let new_link = reader.executable(&path);
                if stable(before, &after, link.as_deref(), new_link.as_deref()) {
                    row.state = "observed".into();
                    row.rss_bytes = memory.rss_bytes;
                    row.virtual_bytes = memory.virtual_bytes;
                    row.rss_anon_bytes = memory.rss_anon_bytes;
                    row.rss_file_bytes = memory.rss_file_bytes;
                    row.rss_shmem_bytes = memory.rss_shmem_bytes;
                    if smaps_rollup {
                        row.resident_detail = detail;
                    }
                } else if "ZXx".contains(after.state) {
                    row.state = "exited".into();
                } else {
                    row.state = "changed".into();
                }
            }
        }
    }
    row.sampled_at = stamp();
    if smaps_rollup {
        if row.state != "observed" {
            row.resident_detail = Some(empty_detail(&row.state));
        }
        if let Some(ref mut d) = row.resident_detail {
            d.sampled_at = row.sampled_at.clone();
        }
    }
    row
}

pub fn parent_links(rows: &BTreeMap<u32, ProcessRow>) -> BTreeMap<u32, String> {
    let mut links: BTreeMap<u32, String> = BTreeMap::new();
    for (&pid, row) in rows {
        let parent_pid = row.parent_pid;
        let parent = parent_pid.and_then(|pp| rows.get(&pp));
        let link = if parent_pid == Some(0) {
            "no-parent"
        } else if parent_pid == Some(pid) {
            "self"
        } else if row.state != "observed" {
            "unknown"
        } else {
            match parent {
                None => "missing-parent",
                Some(p) if p.state != "observed" => "unknown",
                Some(p) => {
                    let p_start = p.start_ticks.as_deref().and_then(|s| s.parse::<u64>().ok());
                    let r_start = row.start_ticks.as_deref().and_then(|s| s.parse::<u64>().ok());
                    match (p_start, r_start) {
                        (Some(ps), Some(rs)) if ps > rs => "newer-parent",
                        (Some(_), Some(_)) => "birth-compatible",
                        _ => "unknown",
                    }
                }
            }
        };
        links.insert(pid, link.into());
    }
    let mut done: BTreeSet<u32> = BTreeSet::new();
    for &pid in rows.keys() {
        let mut path: Vec<u32> = Vec::new();
        let mut positions: HashMap<u32, usize> = HashMap::new();
        let mut cursor = pid;
        while !done.contains(&cursor) && links.get(&cursor).map(String::as_str) == Some("birth-compatible") {
            if let Some(&pos) = positions.get(&cursor) {
                for &member in &path[pos..] {
                    links.insert(member, "cycle".into());
                }
                break;
            }
            positions.insert(cursor, path.len());
            path.push(cursor);
            match rows.get(&cursor).and_then(|r| r.parent_pid) {
                Some(next) => cursor = next,
                None => break,
            }
        }
        done.extend(path);
    }
    links
}

pub fn select(
    rows: &BTreeMap<u32, ProcessRow>,
    image: &str,
    limit: usize,
) -> Result<(Vec<SelectedRow>, usize), String> {
    let links = parent_links(rows);
    let roots: BTreeSet<u32> = rows
        .iter()
        .filter(|(_, r)| r.image.as_deref() == Some(image))
        .map(|(&pid, _)| pid)
        .collect();
    let mut children: HashMap<u32, Vec<u32>> = HashMap::new();
    for (&pid, row) in rows {
        if links.get(&pid).map(String::as_str) == Some("birth-compatible") {
            if let Some(ppid) = row.parent_pid {
                children.entry(ppid).or_default().push(pid);
            }
        }
    }
    let mut pending: Vec<u32> = roots.iter().copied().collect();
    let mut seen: BTreeSet<u32> = BTreeSet::new();
    while let Some(pid) = pending.pop() {
        if !seen.insert(pid) {
            continue;
        }
        if seen.len() > limit {
            return Err("selected rows exceed the limit".into());
        }
        if let Some(kids) = children.get(&pid) {
            pending.extend(kids.iter().copied());
        }
    }
    let selected = seen
        .into_iter()
        .map(|pid| SelectedRow {
            row: rows[&pid].clone(),
            selected_root: roots.contains(&pid),
            parent_link: links[&pid].clone(),
        })
        .collect();
    Ok((selected, roots.len()))
}

fn parse_uuid(text: &str) -> Result<String, String> {
    let s = text.trim();
    let bytes = s.as_bytes();
    if bytes.len() != 36 {
        return Err("invalid boot_id UUID".into());
    }
    for (i, &b) in bytes.iter().enumerate() {
        if matches!(i, 8 | 13 | 18 | 23) {
            if b != b'-' {
                return Err("invalid boot_id UUID".into());
            }
        } else if !b.is_ascii_hexdigit() {
            return Err("invalid boot_id UUID".into());
        }
    }
    Ok(s.to_ascii_lowercase())
}

pub fn collect(
    root: &Path,
    image: &str,
    source: &str,
    smaps_rollup: bool,
) -> Result<CensusReport, String> {
    collect_with(
        &mut FsProcReader,
        root,
        image,
        source,
        smaps_rollup,
        MAX_ROWS,
        Some(Duration::from_secs(QUERY_SECONDS)),
    )
}

pub fn collect_with(
    reader: &mut dyn ProcReader,
    root: &Path,
    image: &str,
    source: &str,
    smaps_rollup: bool,
    max_rows: usize,
    budget: Option<Duration>,
) -> Result<CensusReport, String> {
    let started_at = stamp();
    let start_instant = Instant::now();
    let expired = |budget: Option<Duration>| -> bool {
        match budget {
            None => true,
            Some(b) => start_instant.elapsed() > b,
        }
    };

    let boot_text = reader
        .read_text(&root.join("sys/kernel/random/boot_id"), 128)
        .map_err(|e| e.to_string())?;
    let boot_id = parse_uuid(&boot_text)?;
    let pid_namespace = fs::read_link(root.join("self/ns/pid"))
        .ok()
        .map(|p| p.to_string_lossy().into_owned());

    let mut pids: Vec<u32> = Vec::new();
    let entries = fs::read_dir(root).map_err(|e| e.to_string())?;
    for entry in entries {
        if expired(budget) {
            return Err("enumeration exceeded its query budget".into());
        }
        let entry = entry.map_err(|e| e.to_string())?;
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if !name_str.is_empty() && name_str.bytes().all(|b| b.is_ascii_digit()) {
            let Ok(num) = name_str.parse::<u64>() else {
                continue;
            };
            if num.to_string() != name_str {
                continue;
            }
            let ft = entry.file_type().map_err(|e| e.to_string())?;
            if ft.is_dir() {
                if num == 0 || num > u64::from(u32::MAX) {
                    return Err("process ID out of range".into());
                }
                pids.push(num as u32);
                if pids.len() > max_rows {
                    return Err("enumerated rows exceed the limit".into());
                }
            }
        }
    }
    pids.sort_unstable();
    let mut rows: BTreeMap<u32, ProcessRow> = BTreeMap::new();
    for pid in pids {
        if expired(budget) {
            return Err("process reads exceeded their query budget".into());
        }
        rows.insert(pid, read_process_with(reader, root, pid, false));
    }
    let (mut processes, selected_roots) = select(&rows, image, MAX_SELECTED)?;
    if smaps_rollup {
        for item in &mut processes {
            if expired(budget) {
                return Err("resident detail exceeded its query budget".into());
            }
            item.row.resident_detail = Some(empty_detail("unavailable"));
            if item.row.state != "observed" {
                continue;
            }
            let current = read_process_with(reader, root, item.row.pid, true);
            if current.state == "observed"
                && current.pid == item.row.pid
                && current.parent_pid == item.row.parent_pid
                && current.start_ticks == item.row.start_ticks
                && current.image == item.row.image
                && current.image_source == item.row.image_source
            {
                item.row = current;
            } else {
                let st = if current.state != "observed" {
                    current.state.as_str()
                } else {
                    "changed"
                };
                item.row.resident_detail = Some(empty_detail(st));
            }
        }
    }
    if expired(budget) {
        return Err("process census exceeded its query budget".into());
    }
    let identity_unavailable = rows.values().filter(|r| r.state != "observed").count();
    let rss_unavailable = rows.values().filter(|r| r.rss_bytes.is_none()).count();
    Ok(CensusReport {
        schema: "winwatch.procfs-census/v1",
        platform: "linux-procfs",
        source: source.into(),
        resident_detail_source: smaps_rollup.then_some("smaps_rollup"),
        started_at,
        finished_at: stamp(),
        boot_id,
        pid_namespace,
        collector_pid: std::process::id(),
        image_filter: image.into(),
        enumerated: rows.len(),
        identity_unavailable,
        rss_unavailable,
        selected_roots,
        processes,
    })
}

fn opt_u64_json(v: Option<u64>) -> String {
    v.map_or_else(|| "null".into(), |n| n.to_string())
}

fn opt_u32_json(v: Option<u32>) -> String {
    v.map_or_else(|| "null".into(), |n| n.to_string())
}

fn opt_u64_col(v: Option<u64>) -> String {
    v.map_or_else(|| "None".into(), |n| n.to_string())
}

fn opt_u32_col(v: Option<u32>) -> String {
    v.map_or_else(|| "None".into(), |n| n.to_string())
}

impl RollupDetail {
    pub fn to_json(&self) -> String {
        format!(
            concat!(
                "{{\"state\":{},\"sampled_at\":{},\"rss_bytes\":{},\"pss_bytes\":{},",
                "\"private_resident_bytes\":{},\"private_hugetlb_bytes\":{},",
                "\"swap_bytes\":{},\"swap_pss_bytes\":{}}}"
            ),
            js(&self.state),
            js(&self.sampled_at),
            opt_u64_json(self.rss_bytes),
            opt_u64_json(self.pss_bytes),
            opt_u64_json(self.private_resident_bytes),
            opt_u64_json(self.private_hugetlb_bytes),
            opt_u64_json(self.swap_bytes),
            opt_u64_json(self.swap_pss_bytes),
        )
    }
}

impl SelectedRow {
    pub fn to_json(&self) -> String {
        let r = &self.row;
        let detail = match &r.resident_detail {
            Some(d) => format!(",\"resident_detail\":{}", d.to_json()),
            None => String::new(),
        };
        format!(
            concat!(
                "{{\"pid\":{},\"parent_pid\":{},\"start_ticks\":{},\"state\":{},",
                "\"sampled_at\":{},\"image\":{},\"image_source\":{},",
                "\"private_committed_bytes\":{},\"rss_bytes\":{},\"virtual_bytes\":{},",
                "\"rss_anon_bytes\":{},\"rss_file_bytes\":{},\"rss_shmem_bytes\":{}{},",
                "\"selected_root\":{},\"parent_link\":{}}}"
            ),
            r.pid,
            opt_u32_json(r.parent_pid),
            js_opt(r.start_ticks.as_deref()),
            js(&r.state),
            js(&r.sampled_at),
            js_opt(r.image.as_deref()),
            js(&r.image_source),
            opt_u64_json(r.private_committed_bytes),
            opt_u64_json(r.rss_bytes),
            opt_u64_json(r.virtual_bytes),
            opt_u64_json(r.rss_anon_bytes),
            opt_u64_json(r.rss_file_bytes),
            opt_u64_json(r.rss_shmem_bytes),
            detail,
            self.selected_root,
            js(&self.parent_link),
        )
    }
}

impl CensusReport {
    pub fn to_json(&self) -> String {
        let detail_source = match self.resident_detail_source {
            Some(s) => format!(",\"resident_detail_source\":{}", js(s)),
            None => String::new(),
        };
        let procs: Vec<String> = self.processes.iter().map(SelectedRow::to_json).collect();
        format!(
            concat!(
                "{{\"schema\":{},\"platform\":{},\"source\":{}{},",
                "\"started_at\":{},\"finished_at\":{},\"boot_id\":{},\"pid_namespace\":{},",
                "\"collector_pid\":{},\"image_filter\":{},\"enumerated\":{},",
                "\"identity_unavailable\":{},\"rss_unavailable\":{},\"selected_roots\":{},",
                "\"processes\":[{}]}}"
            ),
            js(self.schema),
            js(self.platform),
            js(&self.source),
            detail_source,
            js(&self.started_at),
            js(&self.finished_at),
            js(&self.boot_id),
            js_opt(self.pid_namespace.as_deref()),
            self.collector_pid,
            js(&self.image_filter),
            self.enumerated,
            self.identity_unavailable,
            self.rss_unavailable,
            self.selected_roots,
            procs.join(","),
        )
    }

    pub fn to_table(&self, smaps_rollup: bool) -> String {
        let mut out = String::new();
        out.push_str(&format!(
            "Procfs {} .. {}; {} image matches, {} selected rows\n",
            self.started_at,
            self.finished_at,
            self.selected_roots,
            self.processes.len()
        ));
        out.push_str("PID\tPARENT\tSTART TICKS\tRSS BYTES\tVIRTUAL BYTES\tPARENT LINK\tIMAGE");
        if smaps_rollup {
            out.push_str("\tDETAIL STATE\tPSS BYTES\tPRIVATE RESIDENT BYTES");
        }
        out.push('\n');
        for item in &self.processes {
            let r = &item.row;
            let mut cols = vec![
                r.pid.to_string(),
                opt_u32_col(r.parent_pid),
                r.start_ticks.clone().unwrap_or_else(|| "None".into()),
                opt_u64_col(r.rss_bytes),
                opt_u64_col(r.virtual_bytes),
                item.parent_link.clone(),
                js_opt(r.image.as_deref()),
            ];
            if smaps_rollup {
                if let Some(ref d) = r.resident_detail {
                    cols.push(d.state.clone());
                    cols.push(opt_u64_col(d.pss_bytes));
                    cols.push(opt_u64_col(d.private_resident_bytes));
                }
            }
            out.push_str(&cols.join("\t"));
            out.push('\n');
        }
        out
    }
}

pub fn validate_image(image: &str) -> Result<(), String> {
    if image.is_empty()
        || image.len() > 260
        || image == "."
        || image == ".."
        || image.chars().any(|c| matches!(c, '/' | '\\' | '*' | '?' | ':') || (c as u32) < 32)
    {
        return Err("--image requires an exact image basename".into());
    }
    Ok(())
}

pub fn run_cli<I, S>(args: I) -> Result<(i32, String, String), ()>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let argv: Vec<String> = args.into_iter().map(|s| s.as_ref().to_string()).collect();
    for flag in ["--image", "--proc-root", "--json", "--smaps-rollup"] {
        let count = argv
            .iter()
            .filter(|a| a.as_str() == flag || a.starts_with(&format!("{flag}=")))
            .count();
        if count > 1 {
            return Ok((2, String::new(), format!("error: duplicate {flag}\n")));
        }
    }
    let mut image: Option<String> = None;
    let mut proc_root: Option<PathBuf> = None;
    let mut json_out = false;
    let mut smaps_rollup = false;
    let mut i = 0;
    while i < argv.len() {
        let arg = &argv[i];
        if arg == "--json" {
            json_out = true;
        } else if arg == "--smaps-rollup" {
            smaps_rollup = true;
        } else if arg == "--image" {
            i += 1;
            let Some(v) = argv.get(i) else {
                return Ok((2, String::new(), "error: --image requires a value\n".into()));
            };
            image = Some(v.clone());
        } else if let Some(v) = arg.strip_prefix("--image=") {
            image = Some(v.to_string());
        } else if arg == "--proc-root" {
            i += 1;
            let Some(v) = argv.get(i) else {
                return Ok((2, String::new(), "error: --proc-root requires a value\n".into()));
            };
            proc_root = Some(PathBuf::from(v));
        } else if let Some(v) = arg.strip_prefix("--proc-root=") {
            proc_root = Some(PathBuf::from(v));
        } else {
            return Ok((2, String::new(), format!("error: unrecognized argument: {arg}\n")));
        }
        i += 1;
    }
    let Some(image) = image else {
        return Ok((2, String::new(), "error: --image is required\n".into()));
    };
    if let Err(err) = validate_image(&image) {
        return Ok((2, String::new(), format!("error: {err}\n")));
    }
    if proc_root.is_none() && !cfg!(target_os = "linux") {
        return Ok((
            2,
            String::new(),
            "error: live collection requires Linux; an explicit --proc-root labels a fixture/root reading\n".into(),
        ));
    }
    let (root, source) = match proc_root {
        Some(p) => (p, "configured-root"),
        None => (PathBuf::from("/proc"), "live-procfs"),
    };
    let report = match collect(&root, &image, source, smaps_rollup) {
        Ok(r) => r,
        Err(err) => {
            return Ok((1, String::new(), format!("procfs census unavailable: {err}\n")));
        }
    };
    let stdout = if json_out {
        format!("{}\n", report.to_json())
    } else {
        report.to_table(smaps_rollup)
    };
    Ok((0, stdout, String::new()))
}
