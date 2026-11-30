//! Selective, read-only diagnostics over the existing observation owners.

use crate::process_starts::parse_json;
use crate::record::{iso, js};
use crate::watcher::log;
use std::path::Path;

pub(crate) const MAX_MINUTES: u64 = 1440;
const MAX_READ_BYTES: u64 = 96 * 1024 * 1024;
const MAX_ROWS: usize = 512;

pub(crate) struct Sample {
    kind: &'static str,
    at: String,
    pid: u32,
    birth: Option<u64>,
}

impl Sample {
    pub(crate) fn new(kind: &'static str, at: String, pid: u32, birth: Option<u64>) -> Self {
        Self {
            kind,
            at,
            pid,
            birth: birth.filter(|value| *value != 0),
        }
    }

    fn retained(line: &str) -> Option<Self> {
        let row = parse_json(line).ok()?;
        let (kind, owner) = match row.get("kind")?.as_str()? {
            "window" => ("window", row.get("owner")?),
            "console-host" => ("console-host", row.get("host")?),
            _ => return None,
        };
        let pid = u32::try_from(owner.get("pid")?.as_u64()?).ok()?;
        let at = row.get("at")?.as_str()?;
        if !timestamp_shape(at) {
            return None;
        }
        let birth = owner
            .get("start")
            .and_then(|value| value.as_str()?.parse::<u64>().ok())
            .filter(|value| {
                *value >= crate::record::UNIX_EPOCH_TICKS && iso(*value).as_str() <= at
            });
        Some(Self::new(kind, at.into(), pid, birth))
    }

    fn json(&self) -> String {
        let birth = self
            .birth
            .map_or_else(|| "null".into(), |value| js(&value.to_string()));
        format!(
            "{{\"kind\":{},\"at\":{},\"pid\":{},\"birth\":{birth}}}",
            js(self.kind),
            js(&self.at),
            self.pid
        )
    }
}

fn timestamp_shape(value: &str) -> bool {
    value.len() == 24
        && value.bytes().enumerate().all(|(index, byte)| match index {
            4 | 7 => byte == b'-',
            10 => byte == b'T',
            13 | 16 => byte == b':',
            19 => byte == b'.',
            23 => byte == b'Z',
            _ => byte.is_ascii_digit(),
        })
}

pub(crate) struct Projection {
    rows: Vec<Sample>,
    unknown_identities: usize,
    omitted_rows: usize,
}

impl Projection {
    pub(crate) fn new() -> Self {
        Self {
            rows: Vec::new(),
            unknown_identities: 0,
            omitted_rows: 0,
        }
    }

    pub(crate) fn add(&mut self, sample: Sample) {
        if sample.birth.is_none() {
            self.unknown_identities += 1;
        }
        if self.rows.len() < MAX_ROWS {
            self.rows.push(sample);
        } else {
            self.omitted_rows += 1;
        }
    }

    pub(crate) fn render(self, source: &str, from: &str, through: &str, coverage: &str) -> String {
        let rows = self
            .rows
            .iter()
            .map(Sample::json)
            .collect::<Vec<_>>()
            .join(",");
        format!(
            "{{\"schema\":\"winwatch.diagnostics/1\",\"source\":{},\"from\":{},\"through\":{},\"coverage\":{},\"unknown_identities\":{},\"omitted_rows\":{},\"rows\":[{rows}]}}",
            js(source),
            js(from),
            js(through),
            js(coverage),
            self.unknown_identities,
            self.omitted_rows
        )
    }
}

fn project_recent(
    dir: &Path,
    through: u64,
    minutes: u64,
    consoles: bool,
) -> std::io::Result<String> {
    let mut projection = Projection::new();
    let from = log::collect_recent(
        dir,
        through,
        minutes,
        consoles,
        Some(MAX_READ_BYTES),
        |line| {
            if let Some(sample) = Sample::retained(line) {
                projection.add(sample);
            } else {
                projection.omitted_rows += 1;
            }
        },
    )?;
    // Records witness individual observations. A quiet log cannot attest coverage of the interval.
    Ok(projection.render("recent", &from, &iso(through), "unknown"))
}

pub(crate) fn recent(dir: &Path, minutes: u64, consoles: bool) -> i32 {
    match project_recent(
        dir,
        crate::platform::ffi::now_ticks(),
        minutes,
        consoles,
    ) {
        Ok(body) => {
            println!("{body}");
            0
        }
        Err(_) => {
            eprintln!(
                "winwatch: retained diagnostics unavailable; retry after the record set stabilizes"
            );
            1
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::record::{TICKS_PER_SEC, UNIX_EPOCH_TICKS};
    use std::fs;

    #[test]
    fn diagnostic_projection_preserves_birth_and_drops_payloads() {
        let root = std::env::var_os("WINWATCH_TEST_ROOT")
            .map_or_else(std::env::temp_dir, Into::into)
            .join(format!("diagnostics-{}", std::process::id()));
        fs::create_dir_all(&root).unwrap();
        let through = UNIX_EPOCH_TICKS + 150 * TICKS_PER_SEC;
        let births = [
            UNIX_EPOCH_TICKS + 20 * TICKS_PER_SEC,
            UNIX_EPOCH_TICKS + 80 * TICKS_PER_SEC,
        ];
        let records = format!(
            "{{\"kind\":\"window\",\"at\":{},\"title\":\"forbidden title\",\"owner\":{{\"pid\":7,\"start\":\"{}\"}}}}\n\
             {{\"kind\":\"window\",\"at\":{},\"title\":\"forbidden title\",\"owner\":{{\"pid\":8,\"start\":\"{}\"}}}}\n\
             {{\"kind\":\"window\",\"at\":{},\"owner\":{{\"pid\":8,\"start\":\"{}\",\"cmdline\":\"forbidden command\"}}}}\n\
             {{\"kind\":\"window\",\"at\":{},\"owner\":{{\"pid\":3,\"unknown\":true}}}}\n",
            js(&iso(through - 61 * TICKS_PER_SEC)),
            births[0],
            js(&iso(through - 60 * TICKS_PER_SEC)),
            births[0],
            js(&iso(through - TICKS_PER_SEC)),
            births[1],
            js(&iso(through))
        );
        fs::write(root.join("windows.jsonl"), records).unwrap();
        let output = project_recent(&root, through, 1, true).unwrap();
        fs::remove_file(root.join("windows.jsonl")).unwrap();
        fs::remove_dir(root).unwrap();

        assert!(!output.contains("forbidden"));
        let projected = parse_json(&output).unwrap();
        assert_eq!(projected.get("coverage").unwrap().as_str(), Some("unknown"));
        assert_eq!(
            projected.get("unknown_identities").unwrap().as_u64(),
            Some(1)
        );
        let rows = projected.get("rows").unwrap().as_array().unwrap();
        assert_eq!(rows.len(), 3);
        for (row, birth) in rows.iter().zip(births) {
            assert_eq!(row.get("pid").unwrap().as_u64(), Some(8));
            assert_eq!(
                row.get("birth").unwrap().as_str(),
                Some(birth.to_string().as_str())
            );
        }
        assert_eq!(
            rows[2].get("birth"),
            Some(&crate::process_starts::Json::Null)
        );
    }

    #[test]
    fn diagnostic_projection_bounds_results() {
        let mut projection = Projection::new();
        for _ in 0..MAX_ROWS + 3 {
            projection.add(Sample::new("process", iso(UNIX_EPOCH_TICKS), 7, None));
        }
        let projected = parse_json(&projection.render("census", "", "", "unknown")).unwrap();
        assert_eq!(projected.get("omitted_rows").unwrap().as_u64(), Some(3));
        assert_eq!(
            projected.get("rows").unwrap().as_array().unwrap().len(),
            MAX_ROWS
        );
    }
}
