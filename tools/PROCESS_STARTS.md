# Process-start receiving checks

The `process-starts` workflow inspects changed Python and Rust files on pull
requests, merge groups and branch pushes. It reads source without importing or
executing it. A separate audit covers all tracked Rust files under `src` and
`examples`, so new native modules join that audit automatically.

Run the readers locally with:

```sh
python -B tools/process_start_check.py --base origin/main
python -B tools/audit_background_starts.py
```

`--all` selects every tracked Python and Rust source. Changed-file inspection
includes untracked, staged and unstaged sources, case-variant extensions and
`.pyw` files. Branch comparisons use the merge base; default-branch pushes use
the event's exact previous tree, including rewinds and divergent updates.
The first default-branch push inspects every tracked source.

Python process starts must prove `CREATE_NO_WINDOW` without `DETACHED_PROCESS`
or `CREATE_NEW_CONSOLE`. Alias, partial, reflected, conditional and expanded
arguments participate in discovery. Rebound or wildcard-imported bindings
cannot establish automatic flag proof. Rust constructors, executors and native
process APIs require exact evidence for their creation flags and actual executor.

Bare `python`, `pythonw`, `py`, `pyw` and versioned Python selectors are refused:
PATH can select an installer or install manager. Use `sys.executable` in Python
or an explicitly configured interpreter path. Literal selector checks include
native application/command-line precedence and Rust string escapes. Opaque
selection needs evidence; arbitrary caller-supplied argv remains the caller's
interpreter-selection responsibility.

## Evidence for delegated launches

Keep review records in the legacy `tools/process_start_reviews.json` array or
independent, immediate `.json` batches under `tools/process_start_reviews/`.
Each record names `path`, `line`, `kind`, the normalized source `sha256`, a
nonempty `reason`, and an `evidence` array of file `path` and `sha256` pairs.
Hashes use UTF-8 text with CRLF normalized to LF. Source or evidence changes
invalidate coverage. Evidence cannot exempt a bare interpreter or forbidden flags.

Changed evidence and removed or changed review records revisit surviving tracked
launch sources, even when those sources are unchanged. Previous records come
from Git objects. Relative review-file and directory links retain their target
dependencies; resolution is limited to 40 hops. Escaping or absolute links,
missing tracked targets, ambiguous native spellings, malformed batches and
unsupported entries refuse inspection. Alternative valid records can still cover
the same launch.

Source type changes are inspected. Tracked source links are revisited when their
resolved targets overlap changed paths, including target deletions and directory
retargeting. A selected source that disappears or cannot be read fails inspection;
normal source deletions remain excluded. Git subprocesses have a 60-second timeout
and use windowless creation on Windows. Callers retain checkout custody because
the reader does not freeze concurrent filesystem edits.

These are source checks, not physical window observations. They do not run the
recorder, change its registration or read live observation files.
