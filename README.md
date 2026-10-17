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
- **Coverage.** Other sessions and desktops are not seen.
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
