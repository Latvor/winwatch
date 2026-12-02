//! Deterministic `CREATE_NO_WINDOW` regression detection over recorded window observations.
//!
//! A visible console window whose process or recorded ancestry carries a background marker (a
//! configured tool executable, a configured script, a headless PowerShell or the Task Scheduler)
//! raises an alert. Alerts go to a local NDJSON log and, when configured, to a loopback Membus v2
//! namespace without blocking the recorder. The rules read only recorded fields: no model, network
//! lookup or clock enters a decision, so the same record always yields the same alert line.
//!
//! An alert is evidence for launch-site review, not proof of the creation flags that were used.

mod detect;
mod membus;
mod scrub;

pub use detect::{
    ALERT_SCHEMA, Alert, DEFAULT_BACKGROUND_IMAGES, DEFAULT_BACKGROUND_SCRIPTS, Detector, Evidence,
    Lineage, Marker, TERMINAL_CLASS, VISIBLE_CONSOLE_CLASS,
};
pub use membus::{MembusCounts, MembusSink, MembusTarget};
pub use scrub::{ALERT_CMDLINE_MAX, scrub};

use crate::process_starts::parse_json;
use std::io::{self, BufRead};

/// The local alert log in the record folder.
pub const ALERT_LOG: &str = "alerts.jsonl";
/// The alert log rolls at this size, keeping this many older files.
pub const ALERT_ROLL_BYTES: u64 = 4 << 20;
pub const ALERT_GENERATIONS: u32 = 2;

/// Alerts for one recorded window line. Lines that are not JSON window records yield none.
pub fn alerts_for_line(detector: &Detector, line: &str) -> Vec<Alert> {
    parse_json(line.trim_end_matches(['\r', '\n']))
        .map(|row| detector.evaluate(&row))
        .unwrap_or_default()
}

/// Counts from replaying retained records.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ScanCounts {
    pub lines: u64,
    pub malformed: u64,
    pub alerts: u64,
}

/// Replays NDJSON records (for example a retained `windows.jsonl`), passing each alert to `emit`
/// in record order. Malformed lines are counted and skipped.
pub fn scan(
    detector: &Detector,
    records: impl BufRead,
    mut emit: impl FnMut(&Alert),
) -> io::Result<ScanCounts> {
    let mut counts = ScanCounts::default();
    for line in records.lines() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        counts.lines += 1;
        let Ok(row) = parse_json(&line) else {
            counts.malformed += 1;
            continue;
        };
        for alert in detector.evaluate(&row) {
            counts.alerts += 1;
            emit(&alert);
        }
    }
    Ok(counts)
}

/// Alerting settings for the resident recorder.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct AlertOptions {
    pub detector: Detector,
    pub membus: Option<MembusTarget>,
}

#[cfg(test)]
mod tests;
