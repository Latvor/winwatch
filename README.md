# winwatch

Diagnostic observations of windows shown on the resident's desktop and console hosts discovered by polling, with process and ancestry context that can help trace background work. Access, timing, collection handoffs and persistence can omit evidence; the records are not proof of which work requested a window.

## Commands

- `winwatch run [--poll-ms N] [--consoles]` stays resident. The machine's service manager starts it hidden.
  - Every N ms (default 100) it lists the running process ids and reads each new process once: its parent, creation time, image path and command line. Arguments that look like credentials (values after `--token`, `--password` and similar flags, `key=value` pairs whose key names a secret, and tokens in common credential formats) are written as `[redacted]`.
  - It installs an out-of-context WinEvent hook for windows being shown. Each recorded window's owner is read afresh through a process handle, then the window's owner PID is checked again; it injects nothing into other processes.
  - With `--consoles`, the polling path also attempts separate console-host records.
- `winwatch recent [--minutes N] [--consoles]` prints retained records from the last N minutes (default 60): windows, plus console hosts with `--consoles`. Durations too large for the tick count saturate instead of wrapping into a shorter interval. The interval includes both UTC endpoints and excludes records dated after the query time, including retained future timestamps after a clock adjustment. File availability and retention still limit the result. A nonempty record file without its final newline is an incomplete append: the read reports an error and exits 1, so consumers cannot mistake a truncated record for a successful clean reading. Retry after the writer finishes. Empty files and completed LF or CRLF records remain accepted; reading never modifies the files.
- `winwatch status` prints the heartbeat.
- `winwatch processes --image NAME [--json]` makes one fresh, read-only Windows process census for an exact image
  basename (ASCII case insensitive) and its observed current descendants. It does not start the resident or read or
  write its record folder. For example, `winwatch processes --image codex.exe --json` reports individual process
  generations and memory measurements without querying command lines.
- `winwatch orphan-scan` reports process chains that outlive the shell or wrapper that started them, and the
  members holding a console window; see [Finding chains left behind by an exited launcher](#finding-chains-left-behind-by-an-exited-launcher).

Recorder and read commands reject unknown, repeated, missing-value and malformed numeric options with exit 2
before opening records or attempting resident admission. Only an absent option receives its default. Valid polling
intervals retain the 20–5000 ms clamp; `recent --minutes 0` and large unsigned intervals remain accepted.

`recent` retains at most seven read handles and checks their file identities against the named streams before
printing records. Rotation, replacement, or a stream appearing or disappearing during the read causes exit 1
with empty stdout and a retry message. The identity check covers the retained file set. Concurrent appends can
still affect which complete rows the read observes.

Add `--project` to `recent` or `processes` for a `winwatch.diagnostics/1`
JSON result. It returns UTC bounds, coverage, omission counts, and up to 512
rows containing only a fixed event kind, sample time, PID and creation FILETIME.
Use the PID and birth together as the process identity. An unreadable birth is
null. Retained logs report unknown interval coverage, including when zero rows
are retained. Census coverage describes the sampled snapshot and becomes
unknown when a process identity could not be observed. The recent projection
accepts at most 1440 minutes and reads at most 96 MiB of retained files.

### Checking a concurrency sweep

Use `winwatch sweep-start` before dispatch to capture a checkpoint from a running Winwatch resident. Keep the token
for the sweep and use the same `WINWATCH_HOME` for every command. Launch Winwatch commands from an existing console
or with `CREATE_NO_WINDOW` from a detached Windows caller.

- `winwatch assert-zero --since CHECKPOINT` checks for eligible visible windows appended after the checkpoint.
  It exits 0 for zero retained observations and 3 when it finds any. The JSON result includes the count, bytes read,
  and the first observation's time and PID. The check covers the recorder's desktop, including unrelated windows.
- `winwatch console-attribution --since CHECKPOINT --agent ID=PID:FILETIME [--agent ...]` requires a resident
  started with `--consoles`. Supply each root's creation FILETIME with its PID, for example from a launcher that
  holds the process handle. A single call handles up to 256 roots. Repeat an ID for multiple root generations.
  Each known console host generation counts once toward its nearest registered client or ancestor. The result
  groups hosts by agent and immediate client generation, including agents with zero matches, and reports
  unattributed hosts and rows with unknown host identity. Each matched process includes `wrapper_chain` (root-to-client
  generations with bounded image basenames), `wrapper_depth` (number of parent links), and an agent-level
  `max_wrapper_depth` (null when there are no matches). An observed host under a background root raises
  `possible_missing_create_no_window` and `launch_site_review_required`; the actual creation flags remain `unknown`.
  Console allocations alone cannot establish that the creation flag was missing. Confirm it against the launch site.
- `winwatch window-attribution --since CHECKPOINT --agent ID=PID:FILETIME [--agent ...]` uses the same chain and depth
  fields for visible window owners, with `visible_windows` counting observations rather than unique owners. It does not
  require console collection; unknown-generation owners and known but unattributed observations are counted separately.
  Neither attribution command returns command lines, full image paths, or window titles.

Run the checks after the workload and after allowing the recorder to drain callbacks and poll. Each check reads
only its own stream from the checkpoint through the sampled end of the file. An unavailable or stale recorder,
changed recorder generation or error count, stream rotation, malformed records, or a read beyond the byte budget
returns exit 1. A bad invocation returns exit 2. The byte budgets are 8 MiB for windows and 16 MiB for console
hosts, with up to 1 MiB per appended record. Start a fresh sweep after an unavailable reading if the original
window of observation cannot be recovered.

These bounds apply to retained observations. Coverage is unknown because the resident can miss callbacks and
short-lived processes. Attribution uses birth-compatible recorded ancestry. When process snapshot
enumeration fails, the recorder reports a collection error and continues with process handle data.
New recorders also signal collection errors while the updated count is pending, so a sweep refuses
that interval even when the heartbeat is still fresh. Older recorder generations expose errors through
their heartbeat alone.

### Alerting on `CREATE_NO_WINDOW` regressions

`winwatch run --alerts` checks each recorded console window against background ancestry and appends one
`winwatch.zero-window-alert/1` line per match to `alerts.jsonl` in the record folder (rolled at 4 MiB, two
older files kept). The rules are deterministic and read only the recorded window row, so a row always yields
the same alert line. They use no model, clock or network lookup.

- A process matches when its image basename (without `.exe`, case-insensitive) is `eval-launcher`, `fleet`,
  `lineup`, `membus` or `pythonw`; when any argument's basename is `quota.py`; when it is `pwsh`/`powershell`
  with `-NonInteractive` (or a prefix from `-non`) or `-WindowStyle Hidden` (`-w`); or when it is the Task
  Scheduler host (`taskeng`, or `svchost` with `-s Schedule`). `--alert-background NAME` (repeatable) adds an
  executable basename, a `NAME*` prefix, or a script basename ending in `.py`, `.pyw`, `.ps1`, `.cmd`, `.bat`,
  `.js` or `.mjs`.
- A classic console window (`ConsoleWindowClass`) is checked through its owner (depth 0) and the owner's
  recorded chain (depth 1 = parent). Every match is listed nearest first.
- `--alert-terminal-candidates` also checks Windows Terminal windows. Each console client whose host was born
  within 2 s before the window is a `terminal-handoff-candidate`, and `handoff_candidates` gives how many hosts
  were born in that interval. Clients started correctly with `CREATE_NO_WINDOW` still get a console host, so
  this evidence is ambiguous on busy machines and is off by default.
- Each alert carries the observation time, window handle and class, `process_name`, the process and its
  `parent_chain` (PID, creation FILETIME, image basename and command line), the console host for terminal
  candidates, and the matches. Command lines are scrubbed: the recorder's credential rules apply, and
  URL credentials, credential query parameters, `Bearer`/`Basic` values, PowerShell `-EncodedCommand` payloads
  and further credential-named arguments become `[redacted]`. Each is cut to 1,024 characters. Full image
  paths and window titles are omitted.
- `--membus http://127.0.0.1:PORT --membus-namespace NS` also writes each alert to a loopback Membus v2
  namespace (`PUT /v2/kv/NS/KEY`, with the key also sent as the idempotency key). A bounded queue and one
  worker thread with short timeouts keep the recorder from waiting on the network. When the queue is full
  or Membus is unavailable, the forwarded copy is dropped and the local alert log still has the alert. Remote, TLS and
  credentialed URLs are refused because the sink sends no authorization.

`winwatch alert-scan --input FILE [--alert-background NAME ...] [--alert-terminal-candidates]` replays
retained window records, such as `windows.jsonl`. It prints alert lines to stdout and exits 0 when there are
none, 3 when there are alerts, 1 when the file cannot be read and 2 for bad options. Malformed lines are
counted and skipped.

An alert is evidence for launch-site review (`creation_flags: "unknown"`); it does not prove which flags
were passed.

### Finding chains left behind by an exited launcher

`winwatch orphan-scan` takes two process censuses `--settle-ms` apart (default 2000, 100–60000) and reports
process chains that outlive the shell or wrapper that started them. It prints one
`winwatch.orphan-chain-alert/1` line per chain and exits 0 when there are none, 3 when there are alerts, 1 when
a census or input cannot be read or decided, and 2 for bad options. It starts no process and changes none.

- A process is an orphan root when its inherited parent PID names no running process (`"state":"exited"`) or
  names one born after it (`"state":"reused"`, with that process as `current`). It must be an orphan, with the
  same PID and creation time, in every census; a parent's ordinary teardown between censuses is not reported.
  Rows whose own or present parent's creation time cannot be read are counted as unverified, not judged.
- The chain is the root and its birth-compatible descendants, breadth-first with children by birth. Up to 64
  members are listed; `members_total` and `members_omitted` give the rest.
- A chain is reported when the root is a launcher (`root-launcher:NAME`: after `sh -> timeout -> child` loses
  `sh`, `timeout` is the root), when a recorded exited ancestor was one (`exited-launcher:NAME`, at depth 1 for
  the parent), or when the root holds a console window (`root-console`). The launchers are `bash`, `busybox`,
  `cmd`, `dash`, `env`, `nohup`, `powershell`, `pwsh`, `py`, `sh`, `timeout` and `zsh`; `--launcher NAME`
  (repeatable, `.exe` optional, `NAME*` for a prefix) adds more. An orphan root that is none of these, such as
  a desktop shell whose starter exited by design, is counted but not reported.
- `--history FILE` (repeatable) names exited ancestors from recorded process rows: the owner, chain and console
  entries of `windows.jsonl` and `consoles.jsonl`, or earlier snapshot files. Up to 16 MiB from the end of each
  file is read. An ancestor is the generation at the parent PID that most recently started no later than its
  child; `recorded_ancestors` lists those that are no longer running, nearest first.
- Every chain member that owns a classic console window (`ConsoleWindowClass`, visible or hidden, matched by
  PID and creation time) is listed in `console_leaks` with `"create_no_window":"absent"`, and `console_leak`
  is true. A console created with `CREATE_NO_WINDOW` has no window, so such a window shows the console was
  created without that flag, or allocated by the process itself. Pseudo console helper windows are not counted.
  `console_hosts` counts the chain's console host processes; a host alone is not a leak, because a windowless
  console still has one.
- Alerts are ordered by root birth and carry the census times, the root, parent state, matches, members and
  leaks. They carry no emission clock, no full image paths and no window titles, and command lines are
  scrubbed as for zero-window alerts. The same censuses and history always give the same lines.
- `--record FILE` writes the two censuses as `winwatch.process-snapshot/1` lines (process rows with the
  recorder's redacted command lines, and console windows). `--input FILE` replays such a file instead of
  taking censuses; it cannot be combined with `--settle-ms` or `--record`.
- `--membus http://127.0.0.1:PORT --membus-namespace NS` also writes each alert to a loopback Membus v2
  namespace under the key `winwatch-orphan-chain-PID-START`, through the same bounded sink as zero-window
  alerts. The scan waits up to 5 s for delivery before exiting and reports delivered, failed and dropped counts.

Like the zero-window alerts, an orphan-chain alert is evidence for launch-site and lifetime review
(`creation_flags: "unknown"`); it does not prove how the chain was started or that it should be stopped.

### Reading a process census

The Windows `--image` limit is 260 UTF-16 code units, rather than UTF-8 bytes. Non-ASCII basenames within that limit are accepted; ASCII case-insensitive exact matching and the existing character/path restrictions still apply.

The JSON schema is `winwatch.process-census/v1`. `started_at`, `finished_at` and each row's `sampled_at` are UTC;
`collector_pid` identifies the observer. `enumerated`, `identity_unavailable` and `memory_unavailable` count the entire
Windows snapshot, before selection. `selected_roots` counts exact image matches; `processes` is the unique union of
those roots and their eligible descendants, ordered by PID. Nested matching roots do not duplicate a row.

Each row has a PID and creation FILETIME string (`start`, null when unreadable), parent PID and source, image and
source, image path when available, state, root-selection flag, sample time, `working_set_bytes` and `private_bytes`.
Working set includes shared resident pages; private bytes are private committed memory, which need not be resident.
Do not add working sets and interpret the sum as distinct physical RAM. Memory and identity come from the same
process handle, with a live-generation check before and after the memory query. Failed or exited samples have null
memory, rather than zero. A successful zero remains zero. `observed` describes those checks at collection time,
not a guarantee that the process is still running when the output is read.

`image_source: handle` identifies the image read through that handle. A process whose image cannot be queried may
match by its snapshot name (`image_source: snapshot`); that name is not verified against a process generation.
`parent_source: snapshot` is also a fallback and cannot expand the descendant selection. Only handle-read parent
PIDs with observed creation times on both ends and parent birth no later than child birth get a `birth-compatible`
link. Missing metadata, newer parents, self-links and cycles terminate that chain. Equal birth times alone cannot
establish causation; even compatible ancestry does not identify the account, quota pool or work that requested it.

Collection is not atomic. Short-lived processes and children born after enumeration can be absent; exited parents
are not reconstructed from the resident's history. This measures current observed descendants, not every process a
root has ever launched. `wsl: not-read` makes the Windows boundary explicit. No WSL command, restart or account probe
is performed. A successful empty selection is a dated empty reading, not evidence that enumeration failed.

The command refuses malformed selectors (exit 2), failed/incomplete enumeration, more than 65,536 enumerated rows,
more than 4,096 selected rows, or a 10-second query budget exhausted between OS calls or before returning the
reading (exit 1), including an empty snapshot or a final process read that finishes late. The cooperative budget
does not cancel an OS call already in progress. Successful readings exit 0, including empty ones. Snapshot-level
failure produces no successful JSON document; per-process access failures remain visible in row state and counts.
The command creates no children, changes no target process, and requires no resident installation.

## Records

For a Linux or already-running WSL environment, the finite zero-dependency Rust
`winwatch-procfs-census` companion (documented natively in Membus `repo-winwatch`,
where historical `docs/PROCFS.md` was retired) reports Linux memory semantics
separately and does not select or start WSL.

The record folder is `WINWATCH_HOME`, by default `.pillars/winwatch` in the user's profile. All records are JSON lines.

- `windows.jsonl` (rolled at 8 MiB to `windows.jsonl.1`). Attempts a `window` record for eligible visible top-level window events received by the hook. Menus, tooltips, shadows and input helpers are left out, and so is the same window shown again within 2 s. Each record carries:
  - `at`, `hwnd`, `class`, `rect`, `style` and `exstyle`;
  - `title`, kept only for console and terminal windows. Other windows' captions stay out of the record.
  - `owner`: the process the system reports for the window;
  - `chain`: the owner's parents, nearest first;
  - `consoles`: for a console or terminal window, hosts first observed in the inclusive 10 s interval ending at the window observation, each with its host, client and the client's chain. A known host birth after the window is excluded; unknown birth remains recorded as unknown. This is an observation-time interval, not proof that every host was born within it.
- `consoles.jsonl` (with `--consoles`, rolled at 16 MiB). Attempts a `console-host` record for each host first recognized by polling; callback-first discovery or later naming can omit a host. Each carries the host, its client (the console program it was started for, which is its parent) and the client's chain, with command lines cut to 300 characters.
- `state.json`, the heartbeat, rewritten every 30 s and on the next polling pass after a collection error.
  It holds counts, the average poll cost and the last collection or write error.

The recorder checks each existing active JSONL stream for an unfinished final record at startup, even
when the corresponding console or alert collection is disabled. It also checks the stream before each
append. If the last record lacks a newline, it truncates the unfinished bytes, preserves the completed
records and archives, and records the recovery as a collection error. This requires read and write
access to the existing logs. Readers retry or fail if they encounter an unfinished record before repair.
The resident lock and the recorder's log mutex coordinate writers that use those locks.

A process entry is `{pid, ppid, start, image, path, cmdline, alive}`, where `start` is the creation FILETIME as a decimal string. A parent the record never saw is `{pid, unknown: true}`.

## Reading a window

- **A classic console window** (`ConsoleWindowClass`): the owner is the console's client program.
- **A Windows Terminal window** (`CASCADIA_HOSTING_WINDOW_CLASS`, owner `WindowsTerminal.exe`): when it is the default terminal, it opens one for a console handed to it. The listed recent console observations are candidates; their timing does not identify which one caused the terminal handoff.
- **Any other window:** the owner and its chain.

## Limits

- **Short-lived processes.** A process that starts and exits between two polls is not read; a chain through it ends there, by pid.
- **Process identity.** A window-owner record requires a fresh known creation time, no observed process exit, creation no later than the window observation, and the same window-owner PID after the process read. Failed reads or changed owners produce an unknown owner without cached ancestry. Cached dead generations remain available for historical parent matching, never as current owners. The window and process queries are separate samples, so this is not an atomic ownership proof. Parent matching still uses cached observations: PID reuse between polls with the same parent and image, unknown times and approximate exit observations can leave ancestry ambiguous. Attribution remains provisional.
- **A record, not proof.** A chain is what winwatch saw, not proof of which process asked for a window.
- **Snapshot fallback.** New cached process rows prefer the parent and image available from their process handle. The earlier snapshot fills each missing field independently; it does not overwrite known handle metadata after PID reuse.
- **Snapshot generation checks.** A changed snapshot parent/image triggers the existing process read. Matching known creation times preserve the cached observation and avoid reporting the same console host again. Unknown creation times remain provisional.
- **Later snapshot naming.** An unnamed cached row may receive its image and an unreadable parent from a later snapshot. A parent already supplied by its latest handle read, including zero, stays intact. Parent availability resets with each new valid observation or reused PID.
- **Long image paths.** A handle image query that needs more space grows its UTF-16 buffer from 1,024 to at most 32,768 code units, with at most six attempts. Other query errors remain unknown. Ordinary paths still use one query; retries keep the same process handle and identity context.
- **Processes it cannot open.** They are named by a toolhelp snapshot every 5 s, without a command line.
- **Coverage.** Window events cover the resident's interactive desktop. Process enumeration can include processes outside that desktop where access permits.
- **Console cache retention.** When a new console host is queued, observations older than ten seconds of monotonic elapsed time are removed. UTC adjustments cannot pin old samples or prematurely discard recent context. Window selection still applies the recorded UTC observation interval and birth-time guard; those timestamps and output fields are unchanged. With no new hosts, the last cached batch remains.
- **Historical process retention.** Exited process observations expire after fifteen minutes of monotonic elapsed time. UTC adjustments do not shorten or extend that cache lifetime; birth and observed-exit FILETIME values remain unchanged for historical parent matching and output.
- **Single instance.** One instance runs at a time; it holds `winwatch.lock` in the record folder.

## Build and check

The recorder has no external Rust dependencies. The qualification example uses the
published `lineup-contract` JSON and SHA-256 APIs as a pinned development dependency;
it does not copy them or add them to the installed recorder.

```
cargo build --offline --release
cargo fmt --check
cargo clippy --offline --all-targets -- -D warnings
cargo test --offline --release
cargo test --offline --release -- --ignored --nocapture poll_cost
```

The last command prints component timings for PID enumeration, snapshots and individual process reads. It does not measure complete production polling, locking, serialization or persistence.

## Owned capture qualification

`cargo build --locked --release --example capture_witness` builds a separate
qualification example. It does not install or start a recorder. The example and
recorder reuse this package's process and record modules through its library.
Run the example's tests with `WINWATCH_TEST_ROOT` set to a fresh owned artifact
directory:

```text
cargo test --locked --release --example capture_witness
capture_witness FRESH_OUTPUT STORE RECORDER_PID RECORDER_START RECORDER_IMAGE RECORDER_SHA256
```

Use the existing process owner to admit and directly wait for the example under
an owned Job, without a console window. The operating recorder's owner supplies
the exact current process generation, image identity, public heartbeat and approved
bounded window-record input. The example does not grant access to a capture store.
It opens only the designated recorder for limited metadata queries, never its
command line, and retains that handle and a read-only executable handle across
the encounter. Image hashing is bounded. It requires matching fresh heartbeat
identity and observed progress. It does not stop or modify that process or task.

The example creates three owned, blank-caption root windows with distinct native
random classes: a nonactivating visible window, a never-shown window and a 10 ms
show. It retains their HWNDs until readback and then destroys only those windows.
The subject process is already running before its shows; this does not test an
already-visible window at recorder startup or a short-lived subject process.

It reads only the appended portion of the designated window stream, with limits
of 16 MiB, 4,096 lines, 256 KiB per line and a 40-second heartbeat wait. A changed
file identity, truncation, partial line or exhausted allowance is incomplete
coverage; it does not chase rotations. Shared JSON parsing rejects malformed or
duplicate-key records. Exact top-level kind, owned PID, creation string, random
class, retained HWND and bounded observation time select a fresh output projection.
Raw rows, titles, ancestry, command lines and console candidates are never output.

The result distinguishes each window's observed outcome. Hidden absence is bounded
negative evidence and a short-show miss is only that encounter. No console capture
rate, startup coverage, PID-reuse repair or initial replacement-within-minute claim
follows. Records carry no recorder-generation provenance: before/after process,
image and heartbeat checks do not authenticate which producer wrote an individual
row. Existing callback, enumeration, identity and append-loss limits remain.

## Source and installed callers

This repository owns the winwatch recorder, its retained tests, build and package launchers. Fleet-manager owns the
managed window-watch task, resident supervision and service-health configuration. Moving source does not reconfigure
that task or replace a running resident.

Build from the repository root with the commands above. A release package contains the release-built `winwatch.exe`
and the `winwatch` and `winwatch.cmd` launchers from this repository in one directory. Both launchers invoke that
package executable directly, forward arguments and preserve its exit status. They do not build source or choose a
machine-tools fallback. Install the package or point the existing command entrypoints and managed task at its
immutable release location through their owning operator. The existing commands and `WINWATCH_HOME` record format
remain unchanged. Preserve the previous release and running resident until the operator performs its qualified swap.

For an isolated read-interface check, set `WINWATCH_HOME` to an owned fixture directory containing synthetic records
before invoking `recent` or `status`. A separate record directory does not isolate the resident's process enumeration;
do not use `run` as a privacy-isolated fixture merely by changing that variable.

Command-line filtering is heuristic rather than a confidentiality guarantee. Unrecognized values, parts of quoted
arguments containing spaces, image paths and terminal captions can remain. Heartbeat presence and recording counters
also do not prove fresh process liveness, successful persistence or complete window-hook coverage.

## Process-start checks

The receiving workflow runs the zero-dependency Rust `winwatch-process-starts` binary
to check Python and Rust process starts for windowless creation and explicit interpreter
selection, using the shared in-process `winwatch::source_lexer` module (also built as
the standalone portable `winwatch-source-lexer` binary).
See the source-check guide
for local commands, evidence records and the limits of source inspection.

The portable library entry point is `winwatch::process_starts::inspect_launch_sites`
(`LAUNCH_SITE_API_VERSION = 1`). Pass a path for language selection and UTF-8
Python or Rust source. It returns launch-site rows with line, kind, diagnostic and
interpreter flag. Unsupported language and scanner errors have distinct variants.
The caller selects source and reviews and owns CI event ranges and exit policy.

Use `winwatch::process_starts::inspect_launch_sites_v2`
(`LAUNCH_SITE_API_VERSION_V2 = 2`) when a caller needs to distinguish incomplete
Rust input from a successful scan. Match `LaunchSiteErrorV2::MalformedRust(_)` and
treat the source as unscanned. An `Ok` with no rows means the scanner found no
launch sites. Version 2 checks token structure, including unterminated strings
and comments and unbalanced delimiters. It does not validate Rust grammar or
semantics. Version 2 also reports `InvalidPython` and `UnsupportedLanguage`
through distinct variants. Error message text is diagnostic.

Existing version 1 callers can continue using their current entry point. An
in-place change to version 1 would alter its results for some malformed input.
The opt-in version 2 entry point keeps existing clients compatible and lets
callers migrate their error handling when they adopt the new contract. The
adoption comparison used the same four row fields across all five projects.

| Receiver fixtures | Version 2 adoption guidance |
| --- | --- |
| Cognition Workflows | Map `MalformedRust` into the workflow's existing source-unavailable handling. |
| Lineup | Map `MalformedRust` into the CI scanner's existing source-unavailable handling. |
| Metrics | Preserve the caller's diagnostic policy when swapping scanners. The prior comparison found diagnostic wording differences on the Metrics Python fixture. |
| Pushscreen | Map `MalformedRust` into the existing scanner failure path before applying review policy. |
| Winwatch | Call version 2 where incomplete input must be distinguishable from an empty scan. The existing CI and compatibility entry points use version 1. |

Run `semantic-profiler check . --window 90 --require-profile --base semantic-baseline.json`
from the repository root. The hotspot ceiling of 400 allows some history-driven variation
after the Python tokenizer extraction while catching a return to the original 471.30 score.
The 200-line function ceiling gives the 192-line tokenizer eight lines of headroom.
The co-change ceiling of 28 allows four additional history-only pairs above the initial 24.
Cycles, bypasses, shared write targets and blanket suppressions each have a zero ceiling.

## Passive process facts

On Windows, `winwatch::census::passive` exposes a version 1 library contract.
Create a `Query` with a monotonic deadline and a row budget of 1–4096.
`observe` returns PID, identity and the inherited parent PID with its source.
`Identity::Observed` identifies a generation by PID and creation FILETIME.
Compare generation values only within the same host. A parent PID is a hint
whose matching generation the caller must establish.

The census keeps rows acquired before a deadline, row limit or enumeration
failure and reports the stop reason. A completed enumeration can contain
denied, exited or unavailable rows. The 60-second ceiling and caller deadline
are checked between rows and at acquisition and callback boundaries. An in-flight call can overrun.

`observe_with_commands` lets trusted in-process callers select PIDs for
command acquisition. It lends each available command only to that row's
callback. The returned census carries availability and Winwatch does not
retain or serialize command text. The caller owns classification and the
custody of any derived result. Both functions sample passively from Win32
and require no resident watcher.

## Source lineage

The crate was extracted with Git subtree history from the private `nestharus/machine-tools` repository, where its
introduction is `9901743e6f9e858bf26e7b6902d7cd095233c945` and the unchanged source was retained at
`e679c869649c5f9447b57bad5d171893cb4d3ff1`. The derived subtree commit is
`e1287387e54990791f823cf936a89fa8e2adbcc5`; subtree extraction changes commit identities while retaining the selected
source tree, authorship and commit message. Original repository history remains intact.

The command launchers originated in machine-tools revisions `39d2be179b041513bef442d2883f9d65a2473488` and
`41eef9fe068db605ed71e73d3f692247ee56a9e6`. Their package location is adapted here; the recorder's Rust implementation,
manifests and original embedded test fixtures are reused without a behavior rewrite. The retained process-table test additionally checks that supplied command-line data reaches both discovered and stored records.

Architecture, contracts, and module relationships for this repository are maintained natively in Membus (`repo-winwatch`).
