//! Initial acquisition and optional resident-detail rechecks for procfs census reports.

use super::{
    CensusReport, FsProcReader, MAX_ROWS, MAX_SELECTED, ProcReader, ProcessRow, QUERY_SECONDS,
    SelectedRow, empty_detail, read_process_with, select, stamp,
};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::time::{Duration, Instant};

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
    let expired = || match budget {
        None => true,
        Some(b) => start_instant.elapsed() > b,
    };

    let boot_text = reader
        .read_text(&root.join("sys/kernel/random/boot_id"), 128)
        .map_err(|e| e.to_string())?;
    let boot_id = parse_uuid(&boot_text)?;
    let pid_namespace = fs::read_link(root.join("self/ns/pid"))
        .ok()
        .map(|p| p.to_string_lossy().into_owned());

    let pids = enumerate_pids(root, max_rows, &expired)?;
    let rows = read_initial_rows(reader, root, pids, &expired)?;
    let (mut processes, selected_roots) = select(&rows, image, MAX_SELECTED)?;
    if smaps_rollup {
        enrich_resident_detail(reader, root, &mut processes, &expired)?;
    }
    if expired() {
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

fn enumerate_pids(
    root: &Path,
    max_rows: usize,
    expired: &impl Fn() -> bool,
) -> Result<Vec<u32>, String> {
    let mut pids: Vec<u32> = Vec::new();
    let entries = fs::read_dir(root).map_err(|e| e.to_string())?;
    for entry in entries {
        if expired() {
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
    Ok(pids)
}

fn read_initial_rows(
    reader: &mut dyn ProcReader,
    root: &Path,
    pids: Vec<u32>,
    expired: &impl Fn() -> bool,
) -> Result<BTreeMap<u32, ProcessRow>, String> {
    let mut rows: BTreeMap<u32, ProcessRow> = BTreeMap::new();
    for pid in pids {
        if expired() {
            return Err("process reads exceeded their query budget".into());
        }
        rows.insert(pid, read_process_with(reader, root, pid, false));
    }
    Ok(rows)
}

fn enrich_resident_detail(
    reader: &mut dyn ProcReader,
    root: &Path,
    processes: &mut [SelectedRow],
    expired: &impl Fn() -> bool,
) -> Result<(), String> {
    for item in processes {
        if expired() {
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
    Ok(())
}
