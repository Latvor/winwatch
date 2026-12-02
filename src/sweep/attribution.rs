//! Generation-checked attribution of retained console hosts and visible window observations.

use super::retained::{event_at, invalid};
use crate::process_starts::Json;
use crate::record::{UNIX_EPOCH_TICKS, iso, js, js_opt};
use std::collections::{BTreeMap, HashMap};
use std::io;

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub(super) struct Process {
    pub(super) pid: u32,
    pub(super) start: u64,
}

impl Process {
    pub(super) fn parse(pid: &str, start: &str) -> Option<Self> {
        Self::new(pid.parse().ok()?, start.parse().ok()?)
    }

    pub(super) fn from_row(row: &Json) -> Option<Self> {
        Self::new(
            u32::try_from(row.get("pid")?.as_u64()?).ok()?,
            row.get("start")?.as_str()?.parse().ok()?,
        )
    }

    fn new(pid: u32, start: u64) -> Option<Self> {
        (pid != 0 && start >= UNIX_EPOCH_TICKS).then_some(Self { pid, start })
    }

    fn by(self, at: &str) -> Option<Self> {
        (iso(self.start).as_str() <= at).then_some(self)
    }
}

const ROOTS_PER_PAGE: usize = 256;

#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct Agents {
    pages: Vec<HashMap<Process, String>>,
}

impl Agents {
    pub(super) fn insert(&mut self, process: Process, name: String) -> bool {
        if self.get(&process).is_some() {
            return false;
        }
        if self
            .pages
            .last()
            .is_none_or(|page| page.len() == ROOTS_PER_PAGE)
        {
            self.pages.push(HashMap::new());
        }
        self.pages
            .last_mut()
            .expect("root page allocated")
            .insert(process, name);
        true
    }

    pub(super) fn is_empty(&self) -> bool {
        self.pages.is_empty()
    }

    fn get(&self, process: &Process) -> Option<&str> {
        self.pages
            .iter()
            .find_map(|page| page.get(process).map(String::as_str))
    }

    fn labels(&self) -> impl Iterator<Item = &str> {
        self.pages
            .iter()
            .flat_map(|page| page.values().map(String::as_str))
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct Step {
    process: Process,
    image: Option<String>,
}

impl Step {
    fn new(process: Process, row: &Json) -> Self {
        // Only a bounded executable basename, never a path, command line or window title.
        let image = row.get("image").and_then(Json::as_str).filter(|image| {
            !image.is_empty()
                && image.len() <= 128
                && image
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b" ._-".contains(&b))
        });
        Self {
            process,
            image: image.map(str::to_owned),
        }
    }

    fn json(&self) -> String {
        format!(
            r#"{{"pid":{},"start":"{}","image":{}}}"#,
            self.process.pid,
            self.process.start,
            js_opt(self.image.as_deref())
        )
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct Assignment<'a> {
    agent: &'a str,
    // Root first, observed client or owner last. Only validated links enter the chain.
    chain: Vec<Step>,
}

impl Assignment<'_> {
    fn leaf(&self) -> Process {
        self.chain.last().expect("nonempty ancestry").process
    }

    fn depth(&self) -> usize {
        self.chain.len() - 1
    }
}

struct ProcessCount<'a> {
    assignment: Assignment<'a>,
    count: usize,
}

struct Groups<'a> {
    agents: BTreeMap<&'a str, BTreeMap<Process, ProcessCount<'a>>>,
    unassigned: usize,
}

impl<'a> Groups<'a> {
    fn new(agents: &'a Agents) -> Self {
        Self {
            agents: agents
                .labels()
                .map(|agent| (agent, BTreeMap::new()))
                .collect(),
            unassigned: 0,
        }
    }

    fn add(&mut self, assignment: Option<Assignment<'a>>) -> io::Result<()> {
        let Some(assignment) = assignment else {
            self.unassigned += 1;
            return Ok(());
        };
        let counts = self
            .agents
            .get_mut(assignment.agent)
            .expect("registered agent");
        let count = counts
            .entry(assignment.leaf())
            .or_insert_with(|| ProcessCount {
                assignment: assignment.clone(),
                count: 0,
            });
        if count.assignment != assignment {
            return Err(invalid(
                "conflicting ancestry for an attributed process generation",
            ));
        }
        count.count += 1;
        Ok(())
    }

    fn json(&self, kind: &str, consoles: bool) -> String {
        self.agents.iter().map(|(agent, processes)| {
            let total: usize = processes.values().map(|p| p.count).sum();
            let max_depth = processes.values().map(|p| p.assignment.depth()).max()
                .map_or_else(|| "null".to_owned(), |depth| depth.to_string());
            let entries: Vec<_> = processes.iter().map(|(p, record)| {
                let chain = record.assignment.chain.iter().map(Step::json).collect::<Vec<_>>().join(",");
                // A console host observation is evidence of a console allocation, not of the flags
                // supplied to CreateProcess. The caller must inspect the actual launcher for proof.
                let review = if consoles {
                    r#", "creation_flags":"unknown","possible_missing_create_no_window":true,"launch_site_review_required":true"#
                } else { "" };
                format!(
                    r#"{{"pid":{},"start":"{}","{kind}":{},"wrapper_depth":{},"wrapper_chain":[{chain}]{review}}}"#,
                    p.pid, p.start, record.count, record.assignment.depth()
                )
            }).collect();
            format!(
                r#"{{"agent":{},"{kind}":{total},"max_wrapper_depth":{max_depth},"processes":[{}]}}"#,
                js(agent), entries.join(",")
            )
        }).collect::<Vec<_>>().join(",")
    }
}

pub(super) struct ConsoleCounts<'a> {
    agents: &'a Agents,
    hosts: HashMap<Process, Option<Assignment<'a>>>,
    unresolved_identity: usize,
}

impl<'a> ConsoleCounts<'a> {
    pub(super) fn new(agents: &'a Agents) -> Self {
        Self {
            agents,
            hosts: HashMap::new(),
            unresolved_identity: 0,
        }
    }

    pub(super) fn add(&mut self, row: &Json) -> io::Result<()> {
        let at = event_at(row, "console-host")?;
        let host_row = row
            .get("host")
            .ok_or_else(|| invalid("missing console host"))?;
        let client_row = row
            .get("client")
            .ok_or_else(|| invalid("missing console client"))?;
        let chain = ancestry(row)?;
        let Some(host) = Process::from_row(host_row).and_then(|p| p.by(at)) else {
            self.unresolved_identity += 1;
            return Ok(());
        };
        let assignment = parent_of(host, host_row, client_row)
            .and_then(|client| resolve(self.agents, client, client_row, chain, Some(host.pid)));
        if let Some(previous) = self.hosts.get(&host) {
            if *previous != assignment {
                return Err(invalid(
                    "conflicting observations for a console host generation",
                ));
            }
        } else {
            self.hosts.insert(host, assignment);
        }
        Ok(())
    }

    pub(super) fn json(self, bytes: u64, crossed: bool) -> io::Result<String> {
        let mut groups = Groups::new(self.agents);
        let known = self.hosts.len();
        for assignment in self.hosts.into_values() {
            groups.add(assignment)?;
        }
        Ok(format!(
            r#"{{"schema":"winwatch.console-attribution/1","coverage":"unknown","recorder_handoff":{crossed},"bytes_read":{bytes},"known_console_hosts":{known},"unattributed_console_hosts":{},"unknown_host_rows":{},"agents":[{}]}}"#,
            groups.unassigned,
            self.unresolved_identity,
            groups.json("console_hosts", true)
        ))
    }
}

pub(super) struct WindowCounts<'a> {
    agents: &'a Agents,
    groups: Groups<'a>,
    known: usize,
    unknown: usize,
}

impl<'a> WindowCounts<'a> {
    pub(super) fn new(agents: &'a Agents) -> Self {
        Self {
            agents,
            groups: Groups::new(agents),
            known: 0,
            unknown: 0,
        }
    }

    pub(super) fn add(&mut self, row: &Json) -> io::Result<()> {
        let at = event_at(row, "window")?;
        let owner = row
            .get("owner")
            .ok_or_else(|| invalid("missing window owner"))?;
        owner
            .get("pid")
            .and_then(Json::as_u64)
            .and_then(|pid| u32::try_from(pid).ok())
            .filter(|pid| *pid > 0)
            .ok_or_else(|| invalid("missing window owner PID"))?;
        let Some(process) = Process::from_row(owner).and_then(|p| p.by(at)) else {
            self.unknown += 1;
            return Ok(());
        };
        self.known += 1;
        let chain = ancestry(row)?;
        self.groups
            .add(resolve(self.agents, process, owner, chain, None))
    }

    pub(super) fn json(self, bytes: u64, crossed: bool) -> String {
        format!(
            r#"{{"schema":"winwatch.window-attribution/1","coverage":"unknown","recorder_handoff":{crossed},"bytes_read":{bytes},"visible_windows":{},"known_owner_rows":{},"unattributed_windows":{},"unknown_owner_rows":{},"agents":[{}]}}"#,
            self.known + self.unknown,
            self.known,
            self.groups.unassigned,
            self.unknown,
            self.groups.json("visible_windows", false)
        )
    }
}

fn ancestry(row: &Json) -> io::Result<&[Json]> {
    row.get("chain")
        .and_then(Json::as_array)
        .ok_or_else(|| invalid("missing recorded ancestry"))
}

fn parent_of(child: Process, child_row: &Json, parent_row: &Json) -> Option<Process> {
    let ppid = child_row.get("ppid")?.as_u64()?;
    let parent = Process::from_row(parent_row)?;
    (u64::from(parent.pid) == ppid && parent.start <= child.start).then_some(parent)
}

fn resolve<'a>(
    agents: &'a Agents,
    leaf: Process,
    leaf_row: &Json,
    chain: &[Json],
    excluded_pid: Option<u32>,
) -> Option<Assignment<'a>> {
    if excluded_pid == Some(leaf.pid) {
        return None;
    }
    let mut path = vec![Step::new(leaf, leaf_row)];
    let (mut child, mut child_row) = (leaf, leaf_row);
    // Visit ancestors in distance order and consider every root page at each step.
    for row in chain.iter().take(crate::watcher::procs::CHAIN_MAX) {
        if agents.get(&child).is_some() {
            break;
        }
        let parent = parent_of(child, child_row, row)?;
        if excluded_pid == Some(parent.pid)
            || path.iter().any(|step| step.process.pid == parent.pid)
        {
            return None;
        }
        path.push(Step::new(parent, row));
        (child, child_row) = (parent, row);
    }
    let agent = agents.get(&child)?;
    path.reverse();
    Some(Assignment { agent, chain: path })
}
