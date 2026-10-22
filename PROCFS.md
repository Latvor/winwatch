# Procfs process census

`procfs_census.py` is a finite, read-only companion to winwatch's Windows process census. It runs with Python 3.10+
and the standard library in the Linux environment to measure. It starts no subprocess and reads no command line,
environment, account configuration or resident record. It enumerates process directories and reads only their
`stat`, `status` and executable link, plus the kernel boot ID and the collector's PID namespace link.

```
python3 -B procfs_census.py --image codex --json
```

This command does not select or start a WSL distribution. For WSL, the caller must first establish that its chosen
distribution is already running, then execute the command there. It performs no restart. A reading covers that
mounted procfs and PID namespace, not every distribution, container, account or historical launch on the machine.
Carry the distribution and invocation time alongside the result when comparing readings.

`--image` is an exact, case-sensitive executable basename. If the executable link cannot be read, `image_source:
comm` labels the kernel process name fallback, which may be truncated or changed by the process. The kernel's
deleted-executable suffix is removed for matching and labelled `exe-link-deleted`. A process that is unreadable or
changes during its read can still appear as an image candidate with unknown memory. Image selection is not proof
of account, session, funding or independently placed work.

The JSON schema is `winwatch.procfs-census/v1`. UTC `started_at`, `finished_at` and row `sampled_at` date the sample.
`boot_id`, `pid_namespace`, PID and `start_ticks` identify its generation domain; ticks are strings to preserve
integer precision and are not UTC or seconds. A zero start tick is valid. Missing namespace information stays null.
`collector_pid` identifies observer overhead. `enumerated`, `identity_unavailable` and `rss_unavailable` describe
all enumerated processes before selection. The process list is a unique union of image matches and eligible
current descendants, sorted by PID. Nested matching roots do not duplicate rows.

Memory fields are bytes converted from the kernel status fields' binary kB units: `rss_bytes`, `virtual_bytes`,
`rss_anon_bytes`, `rss_file_bytes` and `rss_shmem_bytes`. Status RSS is an approximate resident-memory reading;
shared pages can repeat across processes. Virtual size is address space, not committed or resident physical RAM.
Anonymous RSS is not a private committed-memory measurement. `private_committed_bytes` is always null: these Linux
fields do not establish Windows private committed bytes. Missing, duplicated, malformed, overflowing or unreadable
memory stays null; a measured zero remains zero. The kernel documents these fields and their accounting limits in
`Documentation/filesystems/proc.rst`.

Process identity, parent and name are read again after the memory read. A changed generation, parent or executable
link, failed recheck or observed exit discards the memory reading. Parent links may expand selection only if both
processes were observed and parent birth is no later than child birth. Missing parents, unknown metadata, newer
parents, self-links and cycles terminate that path. `birth-compatible` is a candidate relationship, not causal proof.
Queries are not atomic; processes can exit or reparent between samples, and short-lived or newly born processes may
be missed. This does not reconstruct historical children or guarantee continued liveness.

`--proc-root DIRECTORY` reads an explicit procfs or authored fixture root and labels it `configured-root`; it does
not assert that the supplied files are live. It requires a valid boot ID and a successful enumeration. An invalid
root or failed enumeration cannot produce successful empty JSON. Each metadata read has a byte limit; enumeration
is limited to 65,536 processes, selection to 4,096 rows and the cooperative query budget to ten seconds. The budget
is checked between reads and cannot cancel a blocked OS read. Successful readings, including dated empty selections,
exit 0; acquisition failure exits 1 without a success document; invalid options exit 2.

## Check

Set `PROCFS_TEST_ROOT` to an owned fixture directory and run:

```
python3 -B -m unittest discover -s tests -p test_procfs_census.py -v
```

Authored fixtures run on Windows and Linux. Linux additionally checks a real owned parent and child, waits for that
child to finish and verifies its current generation, memory and parent link. No test launches or restarts WSL.
The Windows recorder and its existing Rust tests retain their own commands and implementation.
