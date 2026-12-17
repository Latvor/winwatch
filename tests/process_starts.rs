//! Pure-Rust tests for process-start site scanning, review evidence, GitHub event selection,
//! and Git range inspection.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use winwatch::process_starts::{
    check_repo, digest, event_selection, git, inspect_source, load_reviews, native_interpreter,
    parse_json, python_sites, review_covers, rust_sites, source_language,
};

struct TempRepo(PathBuf);

impl TempRepo {
    fn new(tag: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "winwatch-ps-test-{}-{tag}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        git(&dir, &["init", "--quiet"]).unwrap();
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempRepo {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn rust_sites_detect_command_aliases_ffi_and_bare_python() {
    let src = r#"
use std::process::Command as ProcCmd;
fn launch() {
    let _ = ProcCmd::new("python3.13").spawn();
    let _ = CreateProcessW(std::ptr::null(), "\"pythonw.exe\" -V", 0, 0, 0, 0x08000000);
    let _ = CreateProcessW("/usr/bin/env", "python -V", 0, 0, 0, 0x08000000);
    let _ = ProcCmd::new("git").output();
}
"#;
    let sites = rust_sites(src).unwrap();
    assert_eq!(sites.len(), 6);
    assert!(sites[0].interpreter);
    assert_eq!(sites[0].kind, "Rust Command::new");
    assert_eq!(sites[1].kind, "Rust spawn");
    assert!(sites[2].interpreter);
    assert_eq!(sites[2].kind, "Rust CreateProcessW");
    // Explicit literal application name overrides fallback command-line interpreter check
    assert!(!sites[3].interpreter);
    assert!(!sites[4].interpreter);
    assert_eq!(sites[5].kind, "Rust output");
}

#[test]
fn rust_string_escapes_and_raw_strings_decode_bare_interpreters() {
    let src = r##"
fn f() {
    let _ = Command::new("py\x74hon3");
    let _ = Command::new("py\u{74}hon");
    let _ = Command::new(r#"pythonw.exe"#);
}
"##;
    let sites = rust_sites(src).unwrap();
    assert_eq!(sites.len(), 3);
    assert!(sites.iter().all(|s| s.interpreter));
}

#[test]
fn python_sites_check_flags_forbidden_bare_python_and_wildcards() {
    let ok = "import subprocess\nsubprocess.run(['git'], creationflags=0x08000000)\n";
    let sites = python_sites(ok).unwrap();
    assert_eq!(sites.len(), 1);
    assert_eq!(sites[0].problem, None);

    let forbidden = "import subprocess\nsubprocess.run(['git'], creationflags=0x08000000 | 8)\n";
    let sites = python_sites(forbidden).unwrap();
    assert!(sites[0]
        .problem
        .as_deref()
        .unwrap()
        .contains("defeats windowless launch"));

    let bare = "import subprocess\nsubprocess.run(['python3.13', '-V'], creationflags=0x08000000)\n";
    let sites = python_sites(bare).unwrap();
    assert!(sites[0].interpreter);
    assert!(sites[0]
        .problem
        .as_deref()
        .unwrap()
        .contains("bare Python selector"));

    let wild = "from subprocess import *\n";
    let sites = python_sites(wild).unwrap();
    assert_eq!(sites[0].kind, "wildcard process API");
}

#[test]
fn python_sites_preserve_physical_lines_and_report_unterminated_strings() {
    let continued = "import subprocess as sp\nsp.\\\nrun(\n    ['git'],\n    creationflags=sp.CREATE_NO_WINDOW,\n)\n";
    for source in [continued.to_owned(), continued.replace('\n', "\r\n")] {
        let sites = python_sites(&source).unwrap();
        assert_eq!(sites.len(), 1);
        assert_eq!(sites[0].kind, "subprocess.run");
        assert_eq!(sites[0].line, 3);
        assert_eq!(sites[0].problem, None);
    }

    let malformed = "import subprocess\nsubprocess.run(['unterminated\n";
    assert_eq!(
        python_sites(malformed).unwrap_err(),
        "unterminated Python string"
    );
}

#[test]
fn native_interpreter_and_language_classification() {
    assert!(native_interpreter("python -V"));
    assert!(native_interpreter("\"pythonw.exe\" -V"));
    assert!(native_interpreter("py\0extra"));
    assert!(native_interpreter("python3\0extra"));
    assert!(!native_interpreter("/opt/python/bin/python -V"));
    assert_eq!(source_language("a.RS"), Some("rust"));
    assert_eq!(source_language("a.pyw"), Some("python"));
    assert_eq!(source_language("a.md"), None);
}

#[test]
fn github_event_selection_covers_pr_merge_group_and_push_ranges() {
    let sha = "a".repeat(40);
    let zero = "0".repeat(40);

    let pr = parse_json(&format!(r#"{{"pull_request":{{"base":{{"sha":"{sha}"}}}}}}"#)).unwrap();
    assert_eq!(
        event_selection("pull_request", &pr, "refs/pull/1/merge").unwrap(),
        vec!["--base", &sha]
    );

    let mg = parse_json(&format!(r#"{{"merge_group":{{"base_sha":"{sha}"}}}}"#)).unwrap();
    assert_eq!(
        event_selection("merge_group", &mg, "refs/heads/gh-readonly-queue/main").unwrap(),
        vec!["--base", &sha]
    );

    let push_main = parse_json(&format!(
        r#"{{"before":"{sha}","repository":{{"default_branch":"main"}}}}"#
    ))
    .unwrap();
    assert_eq!(
        event_selection("push", &push_main, "refs/heads/main").unwrap(),
        vec!["--base", &format!("{sha}^{{tree}}")]
    );

    let push_first = parse_json(&format!(
        r#"{{"before":"{zero}","repository":{{"default_branch":"main"}}}}"#
    ))
    .unwrap();
    assert_eq!(
        event_selection("push", &push_first, "refs/heads/main").unwrap(),
        vec!["--all"]
    );

    let push_branch = parse_json(&format!(
        r#"{{"before":"{sha}","repository":{{"default_branch":"main"}}}}"#
    ))
    .unwrap();
    assert_eq!(
        event_selection("push", &push_branch, "refs/heads/feature").unwrap(),
        vec!["--base", "origin/main"]
    );

    assert!(event_selection("schedule", &push_main, "refs/heads/main").is_err());
}

#[test]
fn git_inventory_and_shard_reviews_accept_valid_and_reject_stale() {
    let repo = TempRepo::new("inv");
    let empty_tree = String::from_utf8(
        git(repo.path(), &["hash-object", "-w", "-t", "tree", "--stdin"]).unwrap(),
    )
    .unwrap()
    .trim()
    .to_string();

    let rust = "fn run() { Command::new(\"git\").creation_flags(0x08000000).spawn(); }\n";
    fs::write(repo.path().join("launch.rs"), rust).unwrap();
    let (_, failures) = check_repo(repo.path(), &empty_tree, false).unwrap();
    assert!(!failures.is_empty());

    // Add shard review covering both Command::new and spawn
    let sites = inspect_source("launch.rs", rust).unwrap();
    let d = digest(rust);
    let entries: Vec<String> = sites
        .iter()
        .map(|s| {
            format!(
                r#"{{"path":"launch.rs","line":{},"kind":"{}","sha256":"{d}","reason":"sets CREATE_NO_WINDOW","evidence":[{{"path":"launch.rs","sha256":"{d}"}}]}}"#,
                s.line, s.kind
            )
        })
        .collect();
    let shards = repo.path().join("tools/process_start_reviews");
    fs::create_dir_all(&shards).unwrap();
    fs::write(
        shards.join("launch.json"),
        format!("[{}]", entries.join(",")),
    )
    .unwrap();

    let reviews = load_reviews(repo.path()).unwrap();
    assert!(sites
        .iter()
        .all(|s| review_covers(repo.path(), "launch.rs", rust, s, &reviews)));
    let (count, failures) = check_repo(repo.path(), &empty_tree, false).unwrap();
    assert_eq!(count, 2);
    assert!(failures.is_empty());

    // Mutating the source invalidates the review digest
    fs::write(repo.path().join("launch.rs"), rust.replace("0x08000000", "0")).unwrap();
    let (_, failures) = check_repo(repo.path(), &empty_tree, false).unwrap();
    assert_eq!(failures.len(), 2);
}

#[test]
fn python_creationflags_rejects_string_literals_bad_operators_and_unknown_conditionals() {
    for src in [
        "import subprocess\nsubprocess.run(['git'], creationflags='CREATE_NO_WINDOW')\n",
        "import subprocess\nsubprocess.run(['git'], creationflags=0 if cond else subprocess.CREATE_NO_WINDOW)\n",
        "import subprocess\nsubprocess.run(['git'], creationflags=subprocess.CREATE_NO_WINDOW & 0)\n",
        "import subprocess\nsubprocess.run(['git'], creationflags=unknown_var | subprocess.CREATE_NO_WINDOW)\n",
        "import os, subprocess\nsubprocess.run(['git'], creationflags=0 if os.name == 'nt' else subprocess.CREATE_NO_WINDOW)\n",
        "import subprocess\nCREATE_NO_WINDOW = 0\nsubprocess.run(['git'], creationflags=CREATE_NO_WINDOW)\n",
    ] {
        let sites = python_sites(src).unwrap();
        assert_eq!(sites.len(), 1, "{src}");
        assert!(sites[0].problem.is_some(), "must reject bypass: {src}");
    }

    // Valid Windows platform conditionals and verified imports pass.
    for ok in [
        "import os, subprocess\nsubprocess.run(['git'], creationflags=subprocess.CREATE_NO_WINDOW if os.name == 'nt' else 0)\n",
        "import sys, subprocess\nsubprocess.run(['git'], creationflags=0 if sys.platform != 'win32' else subprocess.CREATE_NO_WINDOW)\n",
        "import subprocess\nsubprocess.run(['git'], creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))\n",
        "from subprocess import CREATE_NO_WINDOW, run\nrun(['git'], creationflags=CREATE_NO_WINDOW)\n",
    ] {
        let sites = python_sites(ok).unwrap();
        assert_eq!(sites.len(), 1, "{ok}");
        assert_eq!(sites[0].problem, None, "must accept valid form: {ok}");
    }
}

#[test]
fn python_detects_import_aliases_partials_and_keyword_bare_python() {
    // import subprocess as sp
    let aliased = "import subprocess as sp\nsp.run(['git'])\n";
    let sites = python_sites(aliased).unwrap();
    assert_eq!(sites.len(), 1);
    assert!(sites[0].problem.is_some());

    let aliased_ok = "import subprocess as sp\nsp.run(['git'], creationflags=sp.CREATE_NO_WINDOW)\n";
    let sites = python_sites(aliased_ok).unwrap();
    assert_eq!(sites.len(), 1);
    assert_eq!(sites[0].problem, None);

    // from subprocess import Popen
    let from_imp = "from subprocess import Popen\nPopen(['git'])\n";
    let sites = python_sites(from_imp).unwrap();
    assert_eq!(sites.len(), 1);
    assert!(sites[0].problem.is_some());

    // functools.partial
    let partial_bad = "from functools import partial\nimport subprocess\nrun_cmd = partial(subprocess.run)\nrun_cmd(['git'])\n";
    let sites = python_sites(partial_bad).unwrap();
    assert_eq!(sites.len(), 1);
    assert!(sites[0].problem.is_some());

    let partial_ok = "from functools import partial\nimport subprocess\nrun_cmd = partial(subprocess.run, creationflags=subprocess.CREATE_NO_WINDOW)\nrun_cmd(['git'])\n";
    let sites = python_sites(partial_ok).unwrap();
    assert_eq!(sites.len(), 1);
    assert_eq!(sites[0].problem, None);

    let partial_bare = "from functools import partial\nimport subprocess\nrun_cmd = partial(subprocess.run, creationflags=subprocess.CREATE_NO_WINDOW)\nrun_cmd(['python'])\n";
    let sites = python_sites(partial_bare).unwrap();
    assert_eq!(sites.len(), 1);
    assert!(sites[0].interpreter);

    // Keyword args= and executable= bare Python detection
    let kw_args = "import subprocess\nsubprocess.run(cwd='.', args=['python', '-V'], creationflags=0x08000000)\n";
    let sites = python_sites(kw_args).unwrap();
    assert_eq!(sites.len(), 1);
    assert!(sites[0].interpreter);
    assert!(sites[0].problem.as_deref().unwrap().contains("bare Python"));

    let kw_exec = "import subprocess\nsubprocess.run(['git'], executable='pythonw.exe', creationflags=0x08000000)\n";
    let sites = python_sites(kw_exec).unwrap();
    assert_eq!(sites.len(), 1);
    assert!(sites[0].interpreter);

    // Non-executable second argv element is not a bare interpreter
    let safe_arg = "import subprocess\nsubprocess.run(['echo', 'python'], creationflags=0x08000000)\n";
    let sites = python_sites(safe_arg).unwrap();
    assert_eq!(sites.len(), 1);
    assert!(!sites[0].interpreter);
    assert_eq!(sites[0].problem, None);
}

const PARTIAL_HDR: &str = "import functools, subprocess\nopts = {}\n";
const DELEGATED: &str = "CREATE_NO_WINDOW is missing or delegated; supply exact review evidence";

/// The problem of the last process site, which is the call the case is about.
fn last_process_problem(body: &str) -> Option<String> {
    let src = format!("{PARTIAL_HDR}{body}");
    let sites = python_sites(&src).unwrap();
    sites
        .iter()
        .filter(|s| s.kind.starts_with("subprocess"))
        .last()
        .unwrap_or_else(|| panic!("no process site in {src}"))
        .problem
        .clone()
}

#[test]
fn python_partial_bound_flag_replaceable_by_a_later_kwargs_unpack_is_reported() {
    // CPython lets keywords from a later layer replace a partial's bound keywords,
    // so a later `**` mapping can remove CREATE_NO_WINDOW.
    for body in [
        // The invoking call unpacks a mapping.
        "run = functools.partial(subprocess.Popen, creationflags=subprocess.CREATE_NO_WINDOW)\nrun(['x'], **opts)\n",
        // A later partial layer unpacks a mapping.
        "base = functools.partial(subprocess.Popen, creationflags=subprocess.CREATE_NO_WINDOW)\nrun = functools.partial(base, **opts)\nrun(['x'])\n",
        // An immediate partial(...)(...) call unpacks a mapping.
        "functools.partial(subprocess.Popen, creationflags=subprocess.CREATE_NO_WINDOW)(['x'], **opts)\n",
        // An immediate partial over a local partial unpacks a mapping.
        "base = functools.partial(subprocess.Popen, creationflags=subprocess.CREATE_NO_WINDOW)\nfunctools.partial(base, **opts)(['x'])\n",
        // A later alias of the re-wrapped partial carries the unpack forward.
        "base = functools.partial(subprocess.run, creationflags=subprocess.CREATE_NO_WINDOW)\nmid = functools.partial(base, **opts)\nrun = mid\nrun(['x'])\n",
        // Several layers after the flag, one of them unpacking.
        "a = functools.partial(subprocess.run, creationflags=subprocess.CREATE_NO_WINDOW)\nb = functools.partial(a, cwd='.')\nc = functools.partial(b, **opts)\nc(['x'])\n",
    ] {
        assert_eq!(
            last_process_problem(body).as_deref(),
            Some(DELEGATED),
            "{body}"
        );
    }

    // A partial that is never called locally is reported by its binding line.
    let uncalled = format!(
        "{PARTIAL_HDR}base = functools.partial(subprocess.Popen, creationflags=subprocess.CREATE_NO_WINDOW)\nrun = functools.partial(base, **opts)\n"
    );
    let sites = python_sites(&uncalled).unwrap();
    assert_eq!(sites.len(), 2, "{sites:?}");
    assert_eq!(sites[0].line, 3);
    assert_eq!(sites[0].problem, None, "the flag-only layer stays clean");
    assert_eq!(sites[1].line, 4);
    assert_eq!(sites[1].problem.as_deref(), Some(DELEGATED));
    assert!(!sites[1].interpreter);

    // The diagnostic is reviewable: it is not the forbidden-flag text.
    assert!(!DELEGATED.contains("defeats windowless launch"));
}

#[test]
fn python_partial_kwargs_unpack_keeps_other_verdicts() {
    // Clean: the flag is supplied at or after the last layer that unpacks a mapping.
    for body in [
        // Same-layer explicit flag and `**`: CPython raises TypeError on a duplicate.
        "subprocess.Popen(['x'], creationflags=subprocess.CREATE_NO_WINDOW, **opts)\n",
        "run = functools.partial(subprocess.Popen, creationflags=subprocess.CREATE_NO_WINDOW, **opts)\nrun(['x'])\n",
        "functools.partial(subprocess.Popen, creationflags=subprocess.CREATE_NO_WINDOW, **opts)(['x'])\n",
        // The mapping comes first and a later layer supplies the flag, which wins.
        "run = functools.partial(subprocess.Popen, **opts)\nrun(['x'], creationflags=subprocess.CREATE_NO_WINDOW)\n",
        "base = functools.partial(subprocess.Popen, **opts)\nrun = functools.partial(base, creationflags=subprocess.CREATE_NO_WINDOW)\nrun(['x'])\n",
        // The invoking call re-supplies the flag beside its own `**`.
        "run = functools.partial(subprocess.Popen, creationflags=subprocess.CREATE_NO_WINDOW)\nrun(['x'], creationflags=subprocess.CREATE_NO_WINDOW, **opts)\n",
        // A later layer re-supplies the flag beside the `**`.
        "base = functools.partial(subprocess.Popen, creationflags=subprocess.CREATE_NO_WINDOW)\nrun = functools.partial(base, creationflags=subprocess.CREATE_NO_WINDOW, **opts)\nrun(['x'])\n",
        // No `**` anywhere.
        "base = functools.partial(subprocess.Popen, creationflags=subprocess.CREATE_NO_WINDOW)\nrun = functools.partial(base, cwd='.')\nrun(['x'])\n",
        // getattr with a forbidden default stays accepted.
        "subprocess.Popen(['x'], creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', subprocess.CREATE_NEW_CONSOLE))\n",
    ] {
        assert_eq!(last_process_problem(body), None, "{body}");
    }

    // Delegated without a flag stays delegated.
    for body in [
        "subprocess.Popen(['x'], **opts)\n",
        "run = functools.partial(subprocess.Popen, **opts)\nrun(['x'])\n",
        "subprocess.Popen(['x'], creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', foo()))\n",
    ] {
        assert_eq!(
            last_process_problem(body).as_deref(),
            Some(DELEGATED),
            "{body}"
        );
    }

    // A forbidden flag keeps its forbidden verdict, with or without a later `**`.
    for body in [
        "run = functools.partial(subprocess.Popen, creationflags=subprocess.CREATE_NEW_CONSOLE)\nrun(['x'])\n",
        "run = functools.partial(subprocess.Popen, creationflags=subprocess.CREATE_NEW_CONSOLE)\nrun(['x'], **opts)\n",
        "subprocess.Popen(['x'], creationflags=subprocess.DETACHED_PROCESS, **opts)\n",
    ] {
        let problem = last_process_problem(body);
        assert!(
            problem
                .as_deref()
                .is_some_and(|p| p.contains("defeats windowless launch")),
            "{body}: {problem:?}"
        );
    }

    // A bare interpreter keeps the interpreter verdict when a later `**` also applies.
    let bare = format!(
        "{PARTIAL_HDR}run = functools.partial(subprocess.run, creationflags=subprocess.CREATE_NO_WINDOW)\nrun(['python'], **opts)\n"
    );
    let sites = python_sites(&bare).unwrap();
    assert_eq!(sites.len(), 1);
    assert!(sites[0].interpreter);
    assert!(sites[0].problem.as_deref().unwrap().contains("bare Python"));

    // A wildcard import keeps the wildcard verdict.
    let wild = "from shutil import *\nimport functools, subprocess\nopts = {}\nrun = functools.partial(subprocess.run, creationflags=subprocess.CREATE_NO_WINDOW)\nrun(['x'], **opts)\n";
    let sites = python_sites(wild).unwrap();
    assert_eq!(sites.len(), 1);
    assert!(
        sites[0]
            .problem
            .as_deref()
            .unwrap()
            .contains("wildcard imports")
    );

    // An immediate partial over a local partial adds no row unless a later `**` replaces the flag.
    let no_unpack = format!(
        "{PARTIAL_HDR}base = functools.partial(subprocess.Popen, creationflags=subprocess.CREATE_NO_WINDOW)\nfunctools.partial(base, cwd='.')(['x'])\n"
    );
    let sites = python_sites(&no_unpack).unwrap();
    assert_eq!(sites.len(), 1, "{sites:?}");
    assert_eq!((sites[0].line, sites[0].problem.clone()), (3, None));
}

#[test]
fn rust_turbofish_command_new_still_detects_bare_python() {
    let src = r#"
fn launch() {
    let _ = Command::new::<&str>("python").spawn();
    let _ = Command::new::<Vec<&str>>("python3.14").output();
}
"#;
    let sites = rust_sites(src).unwrap();
    let ctors: Vec<_> = sites.iter().filter(|s| s.kind == "Rust Command::new").collect();
    assert_eq!(ctors.len(), 2);
    assert!(ctors.iter().all(|s| s.interpreter));
}

#[test]
fn reviews_reject_duplicate_keys_missing_fields_non_json_and_escaping_paths() {
    use winwatch::process_starts::{
        parse_review_batch, review_evidence_matches, EvidenceItem, ReviewRecord,
    };

    // Duplicate JSON keys rejected
    assert!(parse_json(r#"{"a": 1, "a": 2}"#).is_err());

    // Missing or wrong-typed review fields rejected
    let valid_sha = "a".repeat(64);
    for bad in [
        format!(r#"[{{"line":1,"kind":"Rust spawn","sha256":"{valid_sha}","reason":"ok","evidence":[{{"path":"a.rs","sha256":"{valid_sha}"}}]}}]"#),
        format!(r#"[{{"path":"a.rs","line":0,"kind":"Rust spawn","sha256":"{valid_sha}","reason":"ok","evidence":[{{"path":"a.rs","sha256":"{valid_sha}"}}]}}]"#),
        format!(r#"[{{"path":"a.rs","line":"1","kind":"Rust spawn","sha256":"{valid_sha}","reason":"ok","evidence":[{{"path":"a.rs","sha256":"{valid_sha}"}}]}}]"#),
        format!(r#"[{{"path":"a.rs","line":1,"kind":"Rust spawn","sha256":"short","reason":"ok","evidence":[{{"path":"a.rs","sha256":"{valid_sha}"}}]}}]"#),
        format!(r#"[{{"path":"a.rs","line":1,"kind":"Rust spawn","sha256":"{valid_sha}","reason":"ok","evidence":[]}}]"#),
    ] {
        assert!(parse_review_batch(&bad, "bad.json").is_err(), "{bad}");
    }

    // Non-.json entry in tools/process_start_reviews is rejected
    let repo = TempRepo::new("non-json");
    let shards = repo.path().join("tools/process_start_reviews");
    fs::create_dir_all(&shards).unwrap();
    fs::write(shards.join("notes.txt"), "unexpected").unwrap();
    assert!(load_reviews(repo.path()).is_err());

    // Windows Prefix/RootDir and parent-escape evidence paths are rejected
    let outside = std::env::temp_dir().join(format!(
        "winwatch-outside-ev-{}.txt",
        std::process::id()
    ));
    fs::write(&outside, "secret").unwrap();
    let out_sha = digest("secret");
    for bad_path in [
        "../outside.txt",
        "/etc/passwd",
        r"\Windows\System32\drivers\etc\hosts",
        r"C:relative.txt",
    ] {
        let rec = ReviewRecord {
            path: "a.rs".into(),
            line: 1,
            kind: "Rust spawn".into(),
            sha256: valid_sha.clone(),
            reason: "ok".into(),
            evidence: vec![EvidenceItem {
                path: bad_path.into(),
                sha256: out_sha.clone(),
            }],
        };
        assert!(!review_evidence_matches(repo.path(), &rec), "{bad_path}");
    }
    let _ = fs::remove_file(&outside);
}

#[test]
fn launch_site_adapter_preserves_fields_and_distinguishes_input_states() {
    use winwatch::process_starts::{
        LAUNCH_SITE_API_VERSION, LaunchSiteError, inspect_launch_sites, inspect_source,
    };

    assert_eq!(LAUNCH_SITE_API_VERSION, 1);
    for (path, source) in [
        ("controller.PYW", "import subprocess\nsubprocess.run(['python', '-V'])\n"),
        ("worker.rs", "fn go() { std::process::Command::new(\"cmd\").spawn(); }"),
    ] {
        let rows = inspect_launch_sites(path, source).unwrap();
        assert!(!rows.is_empty());
        assert_eq!(rows, inspect_source(path, source).unwrap());
    }
    assert!(inspect_launch_sites("empty.py", "").unwrap().is_empty());
    assert_eq!(
        inspect_launch_sites("worker.ps1", ""),
        Err(LaunchSiteError::UnsupportedLanguage)
    );
    assert_eq!(
        inspect_source("worker.ps1", ""),
        Err("unsupported process-start source language: worker.ps1".into())
    );
    let invalid = "import subprocess\nsubprocess.run(['unterminated\n";
    assert!(matches!(
        inspect_launch_sites("worker.py", invalid),
        Err(LaunchSiteError::InvalidSource(_))
    ));
}

#[test]
fn checked_launch_site_adapter_rejects_incomplete_rust_without_partial_sites() {
    use winwatch::process_starts::{
        LAUNCH_SITE_API_VERSION_V2, LaunchSiteErrorV2, inspect_launch_sites, inspect_launch_sites_v2,
    };

    assert_eq!(LAUNCH_SITE_API_VERSION_V2, 2);
    let pinned = r#"fn go() { std::process::Command::new("unterminated); }"#;
    assert_eq!(inspect_launch_sites("worker.rs", pinned).unwrap().len(), 1);
    for source in [
        pinned,
        r#"fn go() { std::process::Command::new("cmd").spawn(); let unfinished = ""#,
        "fn go() {",
        "fn go() { ([)] }",
        r##"fn go() { let _ = r#"open;"##,
        "fn go() { /* open",
    ] {
        assert!(matches!(
            inspect_launch_sites_v2("worker.rs", source),
            Err(LaunchSiteErrorV2::MalformedRust(_))
        ));
    }
}

#[test]
fn checked_launch_site_adapter_preserves_complete_source_rows() {
    use winwatch::process_starts::{LaunchSiteErrorV2, inspect_launch_sites, inspect_launch_sites_v2};

    let rust = r##"fn go() {
        /* [ /* ( */ ] */
        let _ = ('}', r#"]"#, "(");
        std::process::Command::new("python").spawn();
    }"##;
    let python = "import subprocess\nsubprocess.run(['python', '-V'])\n";
    for (path, source) in [("worker.rs", rust), ("worker.py", python)] {
        assert_eq!(
            inspect_launch_sites_v2(path, source).unwrap(),
            inspect_launch_sites(path, source).unwrap()
        );
    }
    assert_eq!(inspect_launch_sites_v2("worker.rs", "fn go() {}"), Ok(vec![]));
    assert_eq!(
        inspect_launch_sites_v2("worker.ps1", ""),
        Err(LaunchSiteErrorV2::UnsupportedLanguage)
    );
    assert!(matches!(
        inspect_launch_sites_v2("worker.py", "x = 'unterminated"),
        Err(LaunchSiteErrorV2::InvalidPython(_))
    ));
}

#[test]
fn python_string_tokens_do_not_close_calls_or_split_arguments() {
    let source = r#"
import subprocess as sp
sp.run(['git', ')', '(', ']', '[', '}', '{', ',', ';', ':', '='],
       cwd=';', creationflags=sp.CREATE_NO_WINDOW)
sp.run('git', ',' + ')' + '(', creationflags=sp.CREATE_NEW_CONSOLE)
"#;
    let sites = python_sites(source).unwrap();
    assert_eq!(sites.len(), 2, "{sites:?}");
    assert_eq!(sites[0].problem, None);
    assert!(
        sites[1]
            .problem
            .as_deref()
            .unwrap()
            .contains("defeats windowless launch")
    );
}

#[test]
fn python_mismatched_or_unclosed_code_delimiters_fail_closed() {
    for source in [
        "subprocess.run(['git']",
        "subprocess.run(['git')]",
        "(1",
        "]",
    ] {
        let error = python_sites(source).unwrap_err();
        assert!(error.contains("delimiter"), "{source}: {error}");
    }
}

#[test]
fn raw_triple_strings_preserve_escaped_quotes_without_swallowing_the_next_call() {
    let source = r#"
import subprocess as sp
text = r'''\''''
sp.run(['git'], creationflags=sp.CREATE_NEW_CONSOLE)
# '''
"#;
    let sites = python_sites(source).unwrap();
    assert_eq!(sites.len(), 1, "{sites:?}");
    assert_eq!(sites[0].line, 4);
    assert!(
        sites[0]
            .problem
            .as_deref()
            .unwrap()
            .contains("defeats windowless launch")
    );
}

#[test]
fn python_lf_and_crlf_continuations_match_inside_single_quoted_strings() {
    for prefix in ["", "r"] {
        let lf = format!(
            "import subprocess as sp\nvalue = {prefix}'a\\\nb'\nsp.run(['git'], creationflags=sp.CREATE_NO_WINDOW)\n"
        );
        let expected = python_sites(&lf).unwrap();
        assert_eq!(expected.len(), 1);
        assert_eq!(expected[0].line, 4);
        assert_eq!(python_sites(&lf.replace('\n', "\r\n")).unwrap(), expected);
    }
}

#[test]
fn python_format_fields_scan_calls_but_ignore_literal_braces_and_text() {
    let source = r#"
import subprocess as sp
run = sp.run
safe = f"{run(['git'], creationflags=sp.CREATE_NO_WINDOW)!r}"
ignored = f"{{sp.run(['git'])}}"
nested = f"{0:{sp.run(['git'], creationflags=sp.CREATE_NEW_CONSOLE)}}"
same_quote = f"{sp.run(["git"], creationflags=sp.CREATE_NO_WINDOW)}"
debug = f"{sp.run(['git'], creationflags=sp.CREATE_NO_WINDOW)=}"
multiline = f"""{
    sp.run(['git'], creationflags=sp.CREATE_NO_WINDOW)  # } is a comment
}"""
template = t"{sp.run(['git'], creationflags=sp.CREATE_NO_WINDOW)}"
"#;
    let sites = python_sites(source).unwrap();
    assert_eq!(
        sites.iter().map(|site| site.line).collect::<Vec<_>>(),
        [4, 6, 7, 8, 10, 12]
    );
    assert!(
        sites[1]
            .problem
            .as_deref()
            .unwrap()
            .contains("defeats windowless launch")
    );
    assert!(
        sites
            .iter()
            .enumerate()
            .all(|(i, site)| i == 1 || site.problem.is_none())
    );
}

#[test]
fn malformed_or_deep_python_format_fields_fail_closed() {
    for source in [
        r#"f"{}""#,
        r#"f"{call(]}""#,
        r#"f"{value!x}""#,
        r#"f"{value:{arg}""#,
    ] {
        assert!(python_sites(source).is_err(), "{source}");
    }
    let nested = format!("{}x{}", "f'{".repeat(40), "}'".repeat(40));
    assert!(
        python_sites(&nested)
            .unwrap_err()
            .contains("nesting budget")
    );
}

#[test]
fn json_parser_bounds_arrays_and_objects_for_public_readers() {
    let limit = 128;
    for (start, end) in [("[", "]"), ("{\"k\":", "}")] {
        let value = |depth| format!("{}0{}", start.repeat(depth), end.repeat(depth));
        assert!(parse_json(&value(limit)).is_ok());
        assert!(
            parse_json(&value(limit + 1))
                .unwrap_err()
                .contains("nesting budget")
        );
    }
    assert!(
        parse_json(&"[".repeat(100_000))
            .unwrap_err()
            .contains("nesting budget")
    );
}
