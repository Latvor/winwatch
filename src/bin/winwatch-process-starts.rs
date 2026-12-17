//! CLI for the Rust process-start checker, GitHub event range selector, and background-start audit.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use winwatch::process_starts::{audit_background_starts, check_repo, event_selection, parse_json};

struct Options {
    root: Option<PathBuf>,
    base: String,
    all: bool,
    audit_background: bool,
    event: bool,
}

fn parse_options(args: &[String]) -> Result<Options, String> {
    let mut options = Options {
        root: None,
        base: "origin/main".into(),
        all: false,
        audit_background: false,
        event: false,
    };
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--root" => {
                options.root = Some(PathBuf::from(args.next().ok_or("--root requires a path")?));
            }
            "--base" => {
                options.base = args.next().ok_or("--base requires a revision")?.clone();
            }
            "--all" => options.all = true,
            "--audit-background" => options.audit_background = true,
            "--event" => options.event = true,
            other => return Err(format!("unknown argument: {other}")),
        }
    }
    Ok(options)
}

fn select_event_range() -> Result<Vec<String>, String> {
    let event_name = std::env::var("GITHUB_EVENT_NAME").map_err(|_| "missing GITHUB_EVENT_NAME")?;
    let event_path = std::env::var("GITHUB_EVENT_PATH").map_err(|_| "missing GITHUB_EVENT_PATH")?;
    let git_ref = std::env::var("GITHUB_REF").map_err(|_| "missing GITHUB_REF")?;
    let raw = fs::read_to_string(&event_path).map_err(|e| e.to_string())?;
    event_selection(&event_name, &parse_json(&raw)?, &git_ref)
}

fn report_audit(root: &Path) -> ExitCode {
    match audit_background_starts(root) {
        Ok((count, failures)) => {
            for failure in &failures {
                println!("{failure}");
            }
            println!(
                "background starts: {count} inspected; {} unresolved",
                failures.len()
            );
            ExitCode::from(u8::from(!failures.is_empty()))
        }
        Err(err) => {
            eprintln!("background starts: {err}");
            ExitCode::from(2)
        }
    }
}

fn report_check(root: &Path, base: &str, all: bool) -> ExitCode {
    match check_repo(root, base, all) {
        Ok((count, failures)) => {
            for failure in &failures {
                println!("{failure}");
            }
            println!(
                "process-starts: {count} candidates inspected; {} unreviewed",
                failures.len()
            );
            ExitCode::from(u8::from(!failures.is_empty()))
        }
        Err(err) => {
            println!("process-starts: {err}");
            ExitCode::from(1)
        }
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut options = match parse_options(&args) {
        Ok(options) => options,
        Err(err) => {
            eprintln!("process-starts: {err}");
            return ExitCode::from(2);
        }
    };
    let root = options
        .root
        .unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));

    if options.audit_background {
        return report_audit(&root);
    }

    if options.event {
        let selected = match select_event_range() {
            Ok(selected) => selected,
            Err(err) => {
                println!("process-starts: cannot select receiving range: {err}");
                return ExitCode::from(2);
            }
        };
        match selected.as_slice() {
            [flag, ..] if flag == "--all" => options.all = true,
            [flag, base] if flag == "--base" => options.base.clone_from(base),
            _ => {}
        }
    }

    report_check(&root, &options.base, options.all)
}
