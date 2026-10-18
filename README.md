# winwatch

A record of the windows that appear on this desktop and of the consoles started for console programs, each with the process behind it, that process's parent chain and its command line. When background work opens a window, the record says which work it was, so nobody has to ask whoever saw it.

## Commands

- `winwatch run [--poll-ms N] [--consoles]` stays resident. The machine's service manager starts it hidden.
  - Every N ms (default 100) it lists the running process ids and reads each new process once: its parent, creation time, image path and command line. Arguments that look like credentials (values after `--token`, `--password` and similar flags, `key=value` pairs whose key names a secret, and tokens in common credential formats) are written as `[redacted]`.
  - It installs an out-of-context WinEvent hook for windows being shown. It reads only the window and its owner; it injects nothing into other processes.
  - With `--consoles`, each new console host is also written to its own file.
- `winwatch recent [--minutes N] [--consoles]` prints the records from the last N minutes (default 60): windows, plus console hosts with `--consoles`.
- `winwatch status` prints the heartbeat.

## Records

The record folder is `WINWATCH_HOME`, by default `.pillars/winwatch` in the user's profile. All records are JSON lines.

- `windows.jsonl` (rolled at 8 MiB to `windows.jsonl.1`). One `window` record for each visible top-level window shown. Menus, tooltips, shadows and input helpers are left out, and so is the same window shown again within 2 s. Each record carries:
  - `at`, `hwnd`, `class`, `rect`, `style` and `exstyle`;
  - `title`, kept only for console and terminal windows. Other windows' captions stay out of the record.
  - `owner`: the process the system reports for the window;
  - `chain`: the owner's parents, nearest first;
  - `consoles`: for a console or terminal window, the consoles started in the 10 s before it, each with its host, client and the client's chain.
- `consoles.jsonl` (with `--consoles`, rolled at 16 MiB). One `console-host` record for each new `conhost.exe` or `OpenConsole.exe`. Each carries the host, its client (the console program it was started for, which is its parent) and the client's chain, with command lines cut to 300 characters.
- `state.json`, the heartbeat, rewritten every 30 s. It holds counts, the average poll cost and any write error.

A process entry is `{pid, ppid, start, image, path, cmdline, alive}`, where `start` is the creation FILETIME as a decimal string. A parent the record never saw is `{pid, unknown: true}`.

## Reading a window

- **A classic console window** (`ConsoleWindowClass`): the owner is the console's client program.
- **A Windows Terminal window** (`CASCADIA_HOSTING_WINDOW_CLASS`, owner `WindowsTerminal.exe`): when it is the default terminal, it opens one for a console handed to it. The consoles listed with the window are the candidates. The client that got a new console just before the window is the usual one.
- **Any other window:** the owner and its chain.

## Limits

- **Short-lived processes.** A process that starts and exits between two polls is not read; a chain through it ends there, by pid.
- **Reused pids.** A pid reused after its process exited is refused by creation time.
- **A record, not proof.** A chain is what winwatch saw, not proof of which process asked for a window.
- **Processes it cannot open.** They are named by a toolhelp snapshot every 5 s, without a command line.
- **Coverage.** Window events cover the resident's interactive desktop. Process enumeration can include processes outside that desktop where access permits.
- **Single instance.** One instance runs at a time; it holds `winwatch.lock` in the record folder.

## Build and check

The package has no downloaded crates.

```
cargo build --offline --release
cargo fmt --check
cargo clippy --offline --all-targets -- -D warnings
cargo test --offline --release
cargo test --offline --release -- --ignored --nocapture poll_cost
```

The last command prints what a poll costs on this machine.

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

## Source lineage

The crate was extracted with Git subtree history from the private `nestharus/machine-tools` repository, where its
introduction is `9901743e6f9e858bf26e7b6902d7cd095233c945` and the unchanged source was retained at
`e679c869649c5f9447b57bad5d171893cb4d3ff1`. The derived subtree commit is
`e1287387e54990791f823cf936a89fa8e2adbcc5`; subtree extraction changes commit identities while retaining the selected
source tree, authorship and commit message. Original repository history remains intact.

The command launchers originated in machine-tools revisions `39d2be179b041513bef442d2883f9d65a2473488` and
`41eef9fe068db605ed71e73d3f692247ee56a9e6`. Their package location is adapted here; the recorder's Rust implementation,
manifests and original embedded test fixtures are reused without a behavior rewrite.
