//! CLI for the Rust process-start checker, GitHub event range selector, and background-start audit.

use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;
use winwatch::process_starts::{audit_background_starts, check_repo, event_selection, parse_json};

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut root: Option<PathBuf> = None;
    let mut base = "origin/main".to_string();
    let mut all = false;
    let mut audit_bg = false;
    let mut event_mode = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--root" => {
                i += 1;
                let Some(v) = args.get(i) else {
                    eprintln!("process-starts: --root requires a path");
                    return ExitCode::from(2);
                };
                root = Some(PathBuf::from(v));
            }
            "--base" => {
                i += 1;
                let Some(v) = args.get(i) else {
                    eprintln!("process-starts: --base requires a revision");
                    return ExitCode::from(2);
                };
                base = v.clone();
            }
            "--all" => all = true,
            "--audit-background" => audit_bg = true,
            "--event" => event_mode = true,
            other => {
                eprintln!("process-starts: unknown argument: {other}");
                return ExitCode::from(2);
            }
        }
        i += 1;
    }

    let root = root.unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));

    if audit_bg {
        return match audit_background_starts(&root) {
            Ok((count, bad)) => {
                for failure in &bad {
                    println!("{failure}");
                }
                println!("background starts: {count} inspected; {} unresolved", bad.len());
                ExitCode::from(u8::from(!bad.is_empty()))
            }
            Err(err) => {
                eprintln!("background starts: {err}");
                ExitCode::from(2)
            }
        };
    }

    if event_mode {
        let res = (|| -> Result<Vec<String>, String> {
            let event_name =
                std::env::var("GITHUB_EVENT_NAME").map_err(|_| "missing GITHUB_EVENT_NAME")?;
            let event_path =
                std::env::var("GITHUB_EVENT_PATH").map_err(|_| "missing GITHUB_EVENT_PATH")?;
            let git_ref = std::env::var("GITHUB_REF").map_err(|_| "missing GITHUB_REF")?;
            let raw = fs::read_to_string(&event_path).map_err(|e| e.to_string())?;
            let payload = parse_json(&raw)?;
            event_selection(&event_name, &payload, &git_ref)
        })();
        match res {
            Ok(selected) => {
                if selected.first().map(String::as_str) == Some("--all") {
                    all = true;
                } else if selected.len() == 2 && selected[0] == "--base" {
                    base = selected[1].clone();
                }
            }
            Err(err) => {
                println!("process-starts: cannot select receiving range: {err}");
                return ExitCode::from(2);
            }
        }
    }

    match check_repo(&root, &base, all) {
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
