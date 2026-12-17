//! Matching of visible console windows against background ancestry markers.

use super::scrub::scrub;
use crate::process_starts::Json;
use crate::record::{TICKS_PER_SEC, UNIX_EPOCH_TICKS, iso, js, js_opt};

/// Window classes that show a console to the resident. A pseudo console's hidden helper window is excluded.
pub const VISIBLE_CONSOLE_CLASS: &str = "ConsoleWindowClass";
pub const TERMINAL_CLASS: &str = "CASCADIA_HOSTING_WINDOW_CLASS";

/// Built-in background executables, by basename without `.exe`, matched case-insensitively.
/// Operators add their own through `--alert-background` or `--alert-background-file`.
pub const DEFAULT_BACKGROUND_IMAGES: [&str; 1] = ["pythonw"];
/// Background scripts, matched against the basename of any command-line argument.
pub const DEFAULT_BACKGROUND_SCRIPTS: [&str; 1] = ["quota.py"];
const SCRIPT_SUFFIXES: [&str; 7] = [".py", ".pyw", ".ps1", ".cmd", ".bat", ".js", ".mjs"];
const SHELL_IMAGES: [&str; 2] = ["pwsh", "powershell"];
const MAX_MARKER: usize = 64;
/// A terminal handoff candidate's console host must be born within this interval ending at the window.
pub const TERMINAL_HANDOFF_TICKS: u64 = 2 * TICKS_PER_SEC;

/// One process in a recorded lineage: `{pid, ppid, start, image, path, cmdline, alive}` or `{pid, unknown: true}`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Lineage {
    pub pid: u32,
    pub start: Option<String>,
    pub image: Option<String>,
    pub cmdline: Option<String>,
}

impl Lineage {
    fn from_row(row: &Json) -> Option<Self> {
        let pid = u32::try_from(row.get("pid")?.as_u64()?).ok()?;
        let text = |key| row.get(key).and_then(Json::as_str).map(str::to_owned);
        Some(Self {
            pid,
            start: text("start"),
            image: text("image").filter(|i| !i.is_empty()),
            cmdline: text("cmdline"),
        })
    }

    /// The JSON an alert carries: image basename and scrubbed command line, never a full image path.
    fn json(&self) -> String {
        if self.start.is_none() && self.image.is_none() && self.cmdline.is_none() {
            return format!(r#"{{"pid":{},"unknown":true}}"#, self.pid);
        }
        format!(
            r#"{{"pid":{},"start":{},"image":{},"cmdline":{}}}"#,
            self.pid,
            js_opt(self.start.as_deref()),
            js_opt(self.image.as_deref()),
            js_opt(self.cmdline.as_deref().map(scrub).as_deref()),
        )
    }

    fn stem(&self) -> Option<String> {
        let image = self.image.as_deref()?.to_ascii_lowercase();
        let base = image
            .rsplit(['/', '\\'])
            .next()
            .unwrap_or(&image)
            .to_owned();
        Some(
            base.strip_suffix(".exe")
                .map_or(base.clone(), str::to_owned),
        )
    }

    fn args(&self) -> Vec<String> {
        self.cmdline
            .as_deref()
            .unwrap_or_default()
            .split_whitespace()
            .map(|a| {
                a.trim_matches(|c| c == '"' || c == '\'')
                    .to_ascii_lowercase()
            })
            .filter(|a| !a.is_empty())
            .collect()
    }
}

/// Why a lineage entry counts as background work.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Marker {
    Image(String),
    Script(String),
    HeadlessShell,
    ScheduledTask,
}

impl Marker {
    fn label(&self) -> String {
        match self {
            Self::Image(name) => format!("image:{name}"),
            Self::Script(name) => format!("script:{name}"),
            Self::HeadlessShell => "headless-shell".into(),
            Self::ScheduledTask => "scheduled-task".into(),
        }
    }
}

/// The background ancestry rules. Names are configuration; nothing here names a tenant or host path.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Detector {
    /// Lowercase basenames without `.exe`; a trailing `*` matches a prefix.
    images: Vec<String>,
    /// Lowercase script basenames.
    scripts: Vec<String>,
    /// Whether terminal windows raise per-candidate alerts (off by default: see [`Evidence::TerminalCandidate`]).
    terminal_candidates: bool,
}

impl Default for Detector {
    fn default() -> Self {
        Self {
            images: DEFAULT_BACKGROUND_IMAGES.map(str::to_owned).to_vec(),
            scripts: DEFAULT_BACKGROUND_SCRIPTS.map(str::to_owned).to_vec(),
            terminal_candidates: false,
        }
    }
}

impl Detector {
    /// Enables per-candidate alerts for terminal windows (Windows Terminal as the default terminal).
    pub fn set_terminal_candidates(&mut self, enabled: bool) {
        self.terminal_candidates = enabled;
    }

    /// Adds every marker named in `text`: one per line, blank lines and `#` comments ignored.
    pub fn add_names(&mut self, text: &str) -> Result<(), String> {
        for line in text.lines() {
            let name = line.trim();
            if !name.is_empty() && !name.starts_with('#') {
                self.add(name)?;
            }
        }
        Ok(())
    }

    /// Adds a background marker: a script basename (`.py`, `.ps1`, ...) or an executable basename,
    /// optionally ending with `*` for a prefix match.
    pub fn add(&mut self, name: &str) -> Result<(), String> {
        let lower = name.to_ascii_lowercase();
        let valid = !lower.is_empty()
            && lower.len() <= MAX_MARKER
            && lower != "*"
            && lower
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b) || b == b'*')
            && lower.find('*').is_none_or(|at| at == lower.len() - 1);
        if !valid {
            return Err(format!("invalid background marker: {name}"));
        }
        if SCRIPT_SUFFIXES.iter().any(|s| lower.ends_with(s)) && !lower.contains('*') {
            if !self.scripts.contains(&lower) {
                self.scripts.push(lower);
            }
        } else {
            let image = lower
                .strip_suffix(".exe")
                .map_or(lower.clone(), str::to_owned);
            if !self.images.contains(&image) {
                self.images.push(image);
            }
        }
        Ok(())
    }

    /// The background marker for one lineage entry, if any.
    pub fn classify(&self, entry: &Lineage) -> Option<Marker> {
        let stem = entry.stem();
        if let Some(stem) = stem.as_deref() {
            let hit = self
                .images
                .iter()
                .find(|pattern| match pattern.strip_suffix('*') {
                    Some(prefix) => stem.starts_with(prefix),
                    None => stem == pattern.as_str(),
                });
            if let Some(pattern) = hit {
                return Some(Marker::Image(pattern.clone()));
            }
        }
        let args = entry.args();
        let script = args.iter().find_map(|arg| {
            let base = arg.rsplit(['/', '\\']).next().unwrap_or(arg);
            self.scripts.iter().find(|s| s.as_str() == base)
        });
        if let Some(script) = script {
            return Some(Marker::Script(script.clone()));
        }
        match stem.as_deref() {
            Some(shell) if SHELL_IMAGES.contains(&shell) && headless(&args) => {
                Some(Marker::HeadlessShell)
            }
            Some("taskeng") => Some(Marker::ScheduledTask),
            Some("svchost") if schedule_service(&args) => Some(Marker::ScheduledTask),
            _ => None,
        }
    }

    /// Every background marker in a lineage, nearest first; depth 0 is the window's own process.
    pub fn matches(&self, lineage: &[Lineage]) -> Vec<(usize, Marker)> {
        lineage
            .iter()
            .enumerate()
            .filter_map(|(depth, entry)| self.classify(entry).map(|m| (depth, m)))
            .collect()
    }

    /// Alerts for one recorded `window` row. A classic console window is checked through its owner
    /// and chain. With terminal candidates enabled, a terminal window also checks the client chain of
    /// each console host born within [`TERMINAL_HANDOFF_TICKS`] before it. Those alerts are marked as
    /// handoff candidates and carry the number of hosts in that interval, because timing alone does
    /// not tie any one of them to the window.
    pub fn evaluate(&self, row: &Json) -> Vec<Alert> {
        if row.get("kind").and_then(Json::as_str) != Some("window") {
            return Vec::new();
        }
        let Some(class) = row.get("class").and_then(Json::as_str) else {
            return Vec::new();
        };
        if class != VISIBLE_CONSOLE_CLASS && class != TERMINAL_CLASS {
            return Vec::new();
        }
        let at = row.get("at").and_then(Json::as_str).unwrap_or_default();
        let hwnd = row.get("hwnd").and_then(Json::as_str).unwrap_or_default();
        let window = Window {
            at: at.to_owned(),
            hwnd: hwnd.to_owned(),
            class: class.to_owned(),
        };
        let mut alerts = Vec::new();
        if let Some(alert) = row
            .get("owner")
            .and_then(|owner| self.alert(&window, Evidence::ConsoleWindow, None, owner, row))
        {
            alerts.push(alert);
        }
        if class == TERMINAL_CLASS && self.terminal_candidates {
            let candidates: Vec<&Json> = row
                .get("consoles")
                .and_then(Json::as_array)
                .unwrap_or_default()
                .iter()
                .filter(|c| born_for_handoff(c, at))
                .collect();
            for candidate in &candidates {
                let host = candidate.get("host").and_then(Lineage::from_row);
                let evidence = Evidence::TerminalCandidate(candidates.len());
                if let Some(alert) = candidate
                    .get("client")
                    .and_then(|client| self.alert(&window, evidence, host, client, candidate))
                {
                    alerts.push(alert);
                }
            }
        }
        alerts
    }

    fn alert(
        &self,
        window: &Window,
        evidence: Evidence,
        host: Option<Lineage>,
        process: &Json,
        holder: &Json,
    ) -> Option<Alert> {
        let process = Lineage::from_row(process)?;
        let chain: Vec<Lineage> = holder
            .get("chain")
            .and_then(Json::as_array)
            .unwrap_or_default()
            .iter()
            .filter_map(Lineage::from_row)
            .collect();
        let lineage: Vec<Lineage> = std::iter::once(process).chain(chain).collect();
        let matches = self.matches(&lineage);
        if matches.is_empty() {
            return None;
        }
        let mut lineage = lineage.into_iter();
        Some(Alert {
            window: window.clone(),
            evidence,
            host,
            process: lineage.next().expect("process first"),
            parent_chain: lineage.collect(),
            matches,
        })
    }
}

/// `-NonInteractive` (any unambiguous prefix from `-non`) or `-WindowStyle Hidden` (`-w`, `-wi...`).
fn headless(args: &[String]) -> bool {
    args.iter().enumerate().any(|(i, arg)| {
        let Some(name) = arg.strip_prefix('-').or_else(|| arg.strip_prefix('/')) else {
            return false;
        };
        let name = name.trim_start_matches('-');
        if name.len() >= 3 && "noninteractive".starts_with(name) {
            return true;
        }
        let window_style =
            name == "w" || (name.starts_with("wi") && "windowstyle".starts_with(name));
        window_style && args.get(i + 1).is_some_and(|v| v == "hidden")
    })
}

/// A console candidate whose host birth is known and within the handoff interval ending at `at`.
fn born_for_handoff(candidate: &Json, at: &str) -> bool {
    let start = candidate
        .get("host")
        .and_then(|h| h.get("start"))
        .and_then(Json::as_str)
        .and_then(|s| s.parse::<u64>().ok())
        .filter(|s| *s >= UNIX_EPOCH_TICKS);
    // Recorded times share one fixed-width ISO format, so they compare as strings.
    start.is_some_and(|s| iso(s).as_str() <= at && iso(s + TERMINAL_HANDOFF_TICKS).as_str() >= at)
}

/// The Task Scheduler service host: `svchost.exe -k netsvcs -p -s Schedule`.
fn schedule_service(args: &[String]) -> bool {
    args.windows(2).any(|w| w[0] == "-s" && w[1] == "schedule")
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct Window {
    at: String,
    hwnd: String,
    class: String,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Evidence {
    /// A classic console window owned by the process.
    ConsoleWindow,
    /// A console client born just before a terminal window; a candidate, not proof of the handoff.
    /// Carries how many console hosts were born in that interval. Off by default: a client started
    /// correctly with `CREATE_NO_WINDOW` still gets a console host, so candidates can be innocent.
    TerminalCandidate(usize),
}

impl Evidence {
    fn label(self) -> &'static str {
        match self {
            Self::ConsoleWindow => "console-window",
            Self::TerminalCandidate(_) => "terminal-handoff-candidate",
        }
    }
}

/// One `CREATE_NO_WINDOW` regression alert.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Alert {
    window: Window,
    pub evidence: Evidence,
    pub host: Option<Lineage>,
    pub process: Lineage,
    /// Nearest parent first.
    pub parent_chain: Vec<Lineage>,
    /// (depth, marker), nearest first; depth 0 is `process`, depth 1 its parent.
    pub matches: Vec<(usize, Marker)>,
}

pub const ALERT_SCHEMA: &str = "winwatch.zero-window-alert/1";

impl Alert {
    /// The window observation time the alert reports.
    pub fn at(&self) -> &str {
        &self.window.at
    }

    /// One NDJSON line. Deterministic for a given record: no emission clock, no full image paths,
    /// no window titles, and every command line scrubbed.
    pub fn ndjson(&self) -> String {
        let lineage: Vec<&Lineage> = std::iter::once(&self.process)
            .chain(&self.parent_chain)
            .collect();
        let matches = self
            .matches
            .iter()
            .map(|(depth, marker)| {
                format!(
                    r#"{{"depth":{depth},"pid":{},"image":{},"marker":{}}}"#,
                    lineage[*depth].pid,
                    js_opt(lineage[*depth].image.as_deref()),
                    js(&marker.label())
                )
            })
            .collect::<Vec<_>>()
            .join(",");
        let chain = self
            .parent_chain
            .iter()
            .map(Lineage::json)
            .collect::<Vec<_>>()
            .join(",");
        format!(
            r#"{{"schema":"{ALERT_SCHEMA}","kind":"create-no-window-regression","at":{},"evidence":{},"window":{{"hwnd":{},"class":{}}},"process_name":{},"process":{},"console_host":{},"handoff_candidates":{},"parent_chain":[{chain}],"matches":[{matches}],"creation_flags":"unknown","launch_site_review_required":true}}"#,
            js(&self.window.at),
            js(self.evidence.label()),
            js(&self.window.hwnd),
            js(&self.window.class),
            js_opt(self.process.image.as_deref()),
            self.process.json(),
            self.host
                .as_ref()
                .map_or_else(|| "null".into(), Lineage::json),
            match self.evidence {
                Evidence::TerminalCandidate(n) => n.to_string(),
                Evidence::ConsoleWindow => "null".into(),
            },
        )
    }

    /// A stable record key: observation time digits, window handle and process id.
    pub fn key(&self) -> String {
        let at: String = self
            .window
            .at
            .chars()
            .filter(char::is_ascii_alphanumeric)
            .collect();
        let hwnd: String = self
            .window
            .hwnd
            .chars()
            .filter(char::is_ascii_alphanumeric)
            .collect();
        format!("winwatch-zero-window-{at}-{hwnd}-{}", self.process.pid)
    }
}
