//! Console host generations grouped by the nearest registered agent ancestor and client generation.

use super::retained::{event_at, invalid};
use crate::process_starts::Json;
use crate::record::{UNIX_EPOCH_TICKS, iso, js};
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

pub(super) type Agents = HashMap<Process, String>;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Assignment<'a> {
    agent: &'a str,
    client: Process,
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
        let chain = row
            .get("chain")
            .and_then(Json::as_array)
            .ok_or_else(|| invalid("missing console ancestry"))?;
        let Some(host) = Process::from_row(host_row).and_then(|p| p.by(at)) else {
            self.unresolved_identity += 1;
            return Ok(());
        };
        let assignment = resolve(self.agents, host, host_row, client_row, chain);
        if let Some(previous) = self.hosts.insert(host, assignment)
            && previous != assignment
        {
            return Err(invalid(
                "conflicting observations for a console host generation",
            ));
        }
        Ok(())
    }

    pub(super) fn json(self, bytes: u64) -> String {
        let mut counts: BTreeMap<&str, BTreeMap<Process, usize>> = self
            .agents
            .values()
            .map(|agent| (agent.as_str(), BTreeMap::new()))
            .collect();
        let mut unassigned = 0;
        for assignment in self.hosts.values() {
            let Some(Assignment { agent, client }) = assignment else {
                unassigned += 1;
                continue;
            };
            *counts
                .get_mut(agent)
                .expect("registered agent")
                .entry(*client)
                .or_default() += 1;
        }
        let groups = counts
            .into_iter()
            .map(|(agent, processes)| {
                let total: usize = processes.values().sum();
                let entries: Vec<_> = processes
                    .into_iter()
                    .map(|(p, count)| {
                        format!(
                            r#"{{"pid":{},"start":"{}","console_hosts":{count}}}"#,
                            p.pid, p.start
                        )
                    })
                    .collect();
                format!(
                    r#"{{"agent":{},"console_hosts":{total},"processes":[{}]}}"#,
                    js(agent),
                    entries.join(",")
                )
            })
            .collect::<Vec<_>>();
        format!(
            r#"{{"schema":"winwatch.console-attribution/1","coverage":"unknown","bytes_read":{bytes},"known_console_hosts":{},"unattributed_console_hosts":{unassigned},"unknown_host_rows":{},"agents":[{}]}}"#,
            self.hosts.len(),
            self.unresolved_identity,
            groups.join(",")
        )
    }
}

fn parent_of(child: Process, child_row: &Json, parent_row: &Json) -> Option<Process> {
    let ppid = child_row.get("ppid")?.as_u64()?;
    let parent = Process::from_row(parent_row)?;
    (u64::from(parent.pid) == ppid && parent.start <= child.start).then_some(parent)
}

fn resolve<'a>(
    agents: &'a Agents,
    host: Process,
    host_row: &Json,
    client_row: &Json,
    chain: &[Json],
) -> Option<Assignment<'a>> {
    let client = parent_of(host, host_row, client_row)?;
    let mut seen = [0; crate::watcher::procs::CHAIN_MAX + 2];
    seen[0] = host.pid;
    let (mut child, mut child_row) = (host, host_row);
    for (index, row) in std::iter::once(client_row)
        .chain(chain.iter().take(crate::watcher::procs::CHAIN_MAX))
        .enumerate()
    {
        let parent = parent_of(child, child_row, row)?;
        if seen[..=index].contains(&parent.pid) {
            break;
        }
        if let Some(agent) = agents.get(&parent) {
            return Some(Assignment { agent, client });
        }
        seen[index + 1] = parent.pid;
        (child, child_row) = (parent, row);
    }
    None
}
