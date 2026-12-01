//! Bounded, passive Windows process facts for in-process callers.

use std::ops::ControlFlow;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::time::{Duration, Instant};

use crate::ffi::{GetLastError, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, now_ticks};
use crate::procs::{command_line, process_parent, process_times, visit_snapshot};

/// Contract version for the passive census.
pub const API_VERSION: u32 = 1;
pub const MAX_ROWS: usize = 4096;
pub const MAX_DURATION: Duration = Duration::from_secs(60);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Query {
    deadline: Instant,
    max_rows: usize,
}

impl Query {
    /// Accepts a monotonic deadline and a row budget in 1..=MAX_ROWS.
    /// Collection also stops after MAX_DURATION, whichever is earlier.
    pub fn new(deadline: Instant, max_rows: usize) -> Option<Self> {
        (1..=MAX_ROWS)
            .contains(&max_rows)
            .then_some(Self { deadline, max_rows })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Generation {
    pub pid: u32,
    /// Windows creation FILETIME. Compare generations only on the sampled host.
    pub created_at: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParentPid {
    /// The process handle reported this inherited PID. Zero means no parent.
    Handle(u32),
    /// The enumeration reported this PID without a matching handle-supplied parent.
    Snapshot(u32),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Identity {
    Observed(Generation),
    AccessDenied,
    Exited,
    /// A handle reported a creation time at or after the snapshot start.
    UnverifiedGeneration,
    Unavailable,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommandAvailability {
    NotRequested,
    Unavailable,
    Available,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProcessFact {
    pub pid: u32,
    pub identity: Identity,
    /// An inherited PID is a hint. It does not identify the parent's generation.
    pub parent: ParentPid,
    pub command: CommandAvailability,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnumerationEnd {
    /// The snapshot iterator reached its end. Individual rows can still be unavailable.
    Complete,
    Deadline,
    RowLimit,
    SnapshotUnavailable,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Census {
    /// Snapshot order. Rows acquired before a limit or failure are retained.
    pub rows: Vec<ProcessFact>,
    pub enumeration: EnumerationEnd,
}

/// Samples PID, generation and parent facts without requesting command data.
pub fn observe(query: Query) -> Census {
    collect(query, |_| false, |_, _| {})
}

/// Samples facts and lends command text, when available, to a trusted in-process caller.
/// The selector chooses which candidate PIDs to query for command text. The callback
/// runs for each acquired row. Winwatch does not retain, log or serialize the borrowed text.
/// The caller controls classification, downstream custody and any text normalization.
pub fn observe_with_commands(
    query: Query,
    request_command: impl FnMut(u32) -> bool,
    visit: impl FnMut(&ProcessFact, Option<&str>),
) -> Census {
    collect(query, request_command, visit)
}

fn collect(
    query: Query,
    request_command: impl FnMut(u32) -> bool,
    visit: impl FnMut(&ProcessFact, Option<&str>),
) -> Census {
    let deadline = query.deadline.min(Instant::now() + MAX_DURATION);
    let expired = || Instant::now() >= deadline;
    let snapshot_start = now_ticks();
    collect_with(
        query.max_rows,
        request_command,
        &expired,
        |each| visit_snapshot(|pid, parent, _| each(pid, parent)),
        |pid, requested| read_process(pid, snapshot_start, requested, &expired),
        visit,
    )
}

type SnapshotVisitor<'a> = dyn FnMut(u32, u32) -> ControlFlow<()> + 'a;

fn collect_with(
    max_rows: usize,
    mut request_command: impl FnMut(u32) -> bool,
    expired: &dyn Fn() -> bool,
    snapshot: impl FnOnce(&mut SnapshotVisitor<'_>) -> Result<(), String>,
    mut read: impl FnMut(u32, bool) -> Detail,
    mut visit: impl FnMut(&ProcessFact, Option<&str>),
) -> Census {
    let mut rows = Vec::new();
    if expired() {
        return Census {
            rows,
            enumeration: EnumerationEnd::Deadline,
        };
    }
    let mut enumeration = EnumerationEnd::Complete;
    // Win32 queries and the callback are cooperative boundaries. The deadline
    // cannot interrupt an in-flight call, and a late row delivers no command.
    let result = snapshot(&mut |pid, parent| {
        if expired() {
            enumeration = EnumerationEnd::Deadline;
            return ControlFlow::Break(());
        }
        if rows.len() == max_rows {
            enumeration = EnumerationEnd::RowLimit;
            return ControlFlow::Break(());
        }
        let requested = request_command(pid);
        if expired() {
            enumeration = EnumerationEnd::Deadline;
            return ControlFlow::Break(());
        }
        let detail = read(pid, requested);
        if expired() {
            enumeration = EnumerationEnd::Deadline;
            return ControlFlow::Break(());
        }
        let command = match (&detail.command, requested) {
            (Some(_), true) => CommandAvailability::Available,
            (None, true) => CommandAvailability::Unavailable,
            (_, false) => CommandAvailability::NotRequested,
        };
        let row = ProcessFact {
            pid,
            identity: detail.identity,
            parent: detail
                .parent
                .map_or(ParentPid::Snapshot(parent), ParentPid::Handle),
            command,
        };
        visit(&row, detail.command.as_deref().filter(|_| requested));
        rows.push(row);
        if expired() {
            enumeration = EnumerationEnd::Deadline;
            ControlFlow::Break(())
        } else {
            ControlFlow::Continue(())
        }
    });
    if expired() {
        enumeration = EnumerationEnd::Deadline;
    } else if result.is_err() {
        enumeration = EnumerationEnd::SnapshotUnavailable;
    }
    Census { rows, enumeration }
}

struct Detail {
    identity: Identity,
    parent: Option<u32>,
    command: Option<String>,
}

impl Detail {
    fn unavailable(identity: Identity) -> Self {
        Self {
            identity,
            parent: None,
            command: None,
        }
    }
}

fn read_process(
    pid: u32,
    snapshot_start: u64,
    commands: bool,
    expired: &dyn Fn() -> bool,
) -> Detail {
    const ERROR_ACCESS_DENIED: u32 = 5;
    const ERROR_INVALID_PARAMETER: u32 = 87;
    // SAFETY: OpenProcess returns either null or a handle owned by this call.
    let raw = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if raw.is_null() {
        // SAFETY: this is the failure code of the immediately preceding call.
        return Detail::unavailable(match unsafe { GetLastError() } {
            ERROR_ACCESS_DENIED => Identity::AccessDenied,
            ERROR_INVALID_PARAMETER if pid != 0 => Identity::Exited,
            _ => Identity::Unavailable,
        });
    }
    // SAFETY: raw is a newly owned process handle and lives across all queries below.
    let process = unsafe { OwnedHandle::from_raw_handle(raw) };
    let h = process.as_raw_handle();
    // SAFETY: all queries use the live owned handle.
    unsafe {
        let initial = process_times(h);
        let identity = identity_at(pid, snapshot_start, initial, initial);
        if !matches!(identity, Identity::Observed(_)) || expired() {
            return Detail::unavailable(identity);
        }
        let parent = process_parent(h);
        let command = if commands && !expired() {
            command_line(h)
        } else {
            None
        };
        let identity = identity_at(pid, snapshot_start, initial, process_times(h));
        if matches!(identity, Identity::Observed(_)) {
            Detail {
                identity,
                parent,
                command,
            }
        } else {
            Detail::unavailable(identity)
        }
    }
}

fn identity_at(
    pid: u32,
    snapshot_start: u64,
    before: Option<(u64, u64)>,
    after: Option<(u64, u64)>,
) -> Identity {
    match (before, after) {
        (Some((birth, 0)), Some((same, 0))) if birth != 0 && birth == same => {
            if birth < snapshot_start {
                Identity::Observed(Generation {
                    pid,
                    created_at: birth,
                })
            } else {
                Identity::UnverifiedGeneration
            }
        }
        (Some((_, end)), _) | (_, Some((_, end))) if end != 0 => Identity::Exited,
        _ => Identity::Unavailable,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    fn sample(visit: &mut SnapshotVisitor<'_>) -> Result<(), String> {
        for pid in [10, 20, 30] {
            if visit(pid, 1).is_break() {
                break;
            }
        }
        Ok(())
    }

    #[test]
    fn unavailable_details_and_partial_enumeration_remain_distinct() {
        let mut seen = Vec::new();
        let census = collect_with(
            2,
            |_| true,
            &|| false,
            sample,
            |pid, _| {
                if pid == 10 {
                    Detail::unavailable(Identity::AccessDenied)
                } else {
                    Detail {
                        identity: Identity::Observed(Generation {
                            pid,
                            created_at: 100,
                        }),
                        parent: Some(9),
                        command: Some("fixture private argument".into()),
                    }
                }
            },
            |row, command| seen.push((row.pid, command == Some("fixture private argument"))),
        );
        assert_eq!(census.enumeration, EnumerationEnd::RowLimit);
        assert_eq!(census.rows[0].identity, Identity::AccessDenied);
        assert_eq!(census.rows[0].parent, ParentPid::Snapshot(1));
        assert_eq!(census.rows[0].command, CommandAvailability::Unavailable);
        assert_eq!(census.rows[1].parent, ParentPid::Handle(9));
        assert_eq!(census.rows[1].command, CommandAvailability::Available);
        assert_eq!(seen, [(10, false), (20, true)]);
        assert!(!format!("{census:?}").contains("fixture private argument"));
    }

    #[test]
    fn deadline_before_and_during_collection_delivers_only_timely_facts() {
        let expired = Cell::new(true);
        let already = collect_with(
            1,
            |_| true,
            &|| expired.get(),
            |_| panic!(),
            |_, _| panic!(),
            |_, _| panic!(),
        );
        assert!(already.rows.is_empty());
        assert_eq!(already.enumeration, EnumerationEnd::Deadline);

        expired.set(false);
        let census = collect_with(
            3,
            |_| true,
            &|| expired.get(),
            sample,
            |pid, _| {
                if pid == 20 {
                    expired.set(true);
                }
                Detail::unavailable(Identity::AccessDenied)
            },
            |row, _| assert_eq!(row.pid, 10),
        );
        assert_eq!(census.enumeration, EnumerationEnd::Deadline);
        assert_eq!(census.rows.len(), 1);
    }

    #[test]
    fn generation_requires_matching_live_times_and_predates_the_snapshot() {
        assert_eq!(
            identity_at(5, 50, Some((51, 0)), Some((51, 0))),
            Identity::UnverifiedGeneration
        );
        assert_eq!(
            identity_at(5, 50, Some((42, 0)), Some((49, 0))),
            Identity::Unavailable
        );
        assert_eq!(
            identity_at(5, 50, Some((42, 0)), Some((42, 80))),
            Identity::Exited
        );
        assert_eq!(
            identity_at(5, 50, Some((42, 0)), Some((42, 0))),
            Identity::Observed(Generation {
                pid: 5,
                created_at: 42
            })
        );
    }

    #[test]
    fn native_observation_can_sample_the_test_process() {
        let pid = std::process::id();
        let query = Query::new(Instant::now() + Duration::from_secs(10), MAX_ROWS).unwrap();
        let mut received = false;
        let census = observe_with_commands(
            query,
            |candidate| candidate == pid,
            |row, command| {
                if row.pid == pid {
                    assert!(
                        matches!(row.identity, Identity::Observed(Generation { pid: own, .. }) if own == pid)
                    );
                    assert!(matches!(row.parent, ParentPid::Handle(parent) if parent != 0));
                    assert!(command.is_some_and(|text| !text.is_empty()));
                    received = true;
                }
            },
        );
        assert_eq!(census.enumeration, EnumerationEnd::Complete);
        assert!(received, "the collector's process is observable");
        let public = observe(query);
        assert!(public.rows.iter().any(|row| row.pid == pid));
        assert!(
            public
                .rows
                .iter()
                .all(|row| row.command == CommandAvailability::NotRequested)
        );
    }
}
