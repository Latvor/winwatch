//! Review registry loading, evidence verification, Git inventory queries, and repository checks.

use super::json::{Json, parse_json};
use super::sha256::digest;
use super::{EvidenceItem, ReviewRecord, Site, inspect_source, source_language};
use std::collections::{BTreeSet, HashSet};
use std::fs;
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

// ---------------- Reviews & Git integration ----------------

fn is_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

pub fn parse_review_batch(text: &str, name: &str) -> Result<Vec<ReviewRecord>, String> {
    let parsed = parse_json(text).map_err(|e| format!("{name}: {e}"))?;
    let arr = parsed
        .as_array()
        .ok_or_else(|| format!("{name}: process-start reviews must be an array of objects"))?;
    let mut out = Vec::with_capacity(arr.len());
    for (idx, item) in arr.iter().enumerate() {
        let obj = item.as_object().ok_or_else(|| {
            format!("{name}: review[{idx}] must be an object")
        })?;
        let req_str = |field: &str| -> Result<String, String> {
            obj.get(field)
                .and_then(Json::as_str)
                .filter(|s| !s.trim().is_empty())
                .map(ToString::to_string)
                .ok_or_else(|| format!("{name}: review[{idx}].{field} must be a non-empty string"))
        };
        let path = req_str("path")?;
        let line_u64 = obj
            .get("line")
            .and_then(Json::as_u64)
            .filter(|&n| n >= 1)
            .ok_or_else(|| format!("{name}: review[{idx}].line must be a positive integer"))?;
        let line = usize::try_from(line_u64)
            .map_err(|_| format!("{name}: review[{idx}].line overflows usize"))?;
        let kind = req_str("kind")?;
        let sha256 = req_str("sha256")?;
        if !is_sha256_hex(&sha256) {
            return Err(format!(
                "{name}: review[{idx}].sha256 must be a 64-character lowercase hex digest"
            ));
        }
        let reason = req_str("reason")?;
        let ev_arr = obj
            .get("evidence")
            .and_then(Json::as_array)
            .filter(|a| !a.is_empty())
            .ok_or_else(|| {
                format!("{name}: review[{idx}].evidence must be a non-empty array of objects")
            })?;
        let mut evidence = Vec::with_capacity(ev_arr.len());
        for (ev_idx, ev) in ev_arr.iter().enumerate() {
            let ev_obj = ev.as_object().ok_or_else(|| {
                format!("{name}: review[{idx}].evidence[{ev_idx}] must be an object")
            })?;
            let ep = ev_obj
                .get("path")
                .and_then(Json::as_str)
                .filter(|s| !s.trim().is_empty())
                .ok_or_else(|| {
                    format!(
                        "{name}: review[{idx}].evidence[{ev_idx}].path must be a non-empty string"
                    )
                })?;
            let es = ev_obj
                .get("sha256")
                .and_then(Json::as_str)
                .filter(|s| is_sha256_hex(s))
                .ok_or_else(|| {
                    format!(
                        "{name}: review[{idx}].evidence[{ev_idx}].sha256 must be a 64-character lowercase hex digest"
                    )
                })?;
            evidence.push(EvidenceItem {
                path: ep.to_string(),
                sha256: es.to_string(),
            });
        }
        out.push(ReviewRecord {
            path,
            line,
            kind,
            sha256,
            reason,
            evidence,
        });
    }
    Ok(out)
}

pub fn load_reviews(root: &Path) -> Result<Vec<ReviewRecord>, String> {
    let canonical_root =
        fs::canonicalize(root).map_err(|e| format!("cannot canonicalize root: {e}"))?;
    let legacy = root.join("tools/process_start_reviews.json");
    let directory = root.join("tools/process_start_reviews");
    let mut paths = Vec::new();
    if legacy.exists() || legacy.symlink_metadata().is_ok() {
        paths.push(legacy);
    }
    if directory.exists() || directory.symlink_metadata().is_ok() {
        let canonical_dir = fs::canonicalize(&directory)
            .map_err(|e| format!("process_start_reviews: {e}"))?;
        if !canonical_dir.starts_with(&canonical_root) {
            return Err("process_start_reviews escapes repository root".into());
        }
        if !canonical_dir.is_dir() {
            return Err("process_start_reviews must be a directory".into());
        }
        let mut shards: Vec<PathBuf> = Vec::new();
        for entry in fs::read_dir(&directory).map_err(|e| e.to_string())? {
            let entry = entry.map_err(|e| format!("process_start_reviews: {e}"))?;
            let path = entry.path();
            let is_json = path
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|ext| ext.eq_ignore_ascii_case("json"));
            if !is_json || !path.is_file() {
                return Err(format!(
                    "unsupported entry in tools/process_start_reviews: {}",
                    entry.file_name().to_string_lossy()
                ));
            }
            shards.push(path);
        }
        shards.sort_by(|a, b| a.file_name().cmp(&b.file_name()));
        paths.extend(shards);
    }
    let mut reviews = Vec::new();
    for path in paths {
        let name = path
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_default();
        let canonical_path = fs::canonicalize(&path).map_err(|e| format!("{name}: {e}"))?;
        if !canonical_path.starts_with(&canonical_root) || !canonical_path.is_file() {
            return Err(format!("{name}: review file escapes repository root"));
        }
        let text = fs::read_to_string(&canonical_path).map_err(|e| format!("{name}: {e}"))?;
        reviews.extend(parse_review_batch(&text, &name)?);
    }
    Ok(reviews)
}

pub fn review_evidence_matches(root: &Path, review: &ReviewRecord) -> bool {
    if review.evidence.is_empty() {
        return false;
    }
    let Ok(canonical_root) = fs::canonicalize(root) else {
        return false;
    };
    for ev in &review.evidence {
        if ev.path.is_empty() {
            return false;
        }
        let rel = Path::new(&ev.path);
        if rel.is_absolute()
            || rel
                .components()
                .any(|c| matches!(c, Component::ParentDir | Component::RootDir | Component::Prefix(_)))
        {
            return false;
        }
        let source = root.join(rel);
        let Ok(canonical_source) = fs::canonicalize(&source) else {
            return false;
        };
        if !canonical_source.starts_with(&canonical_root) || !canonical_source.is_file() {
            return false;
        }
        let Ok(raw) = fs::read_to_string(&canonical_source) else {
            return false;
        };
        let text = raw.strip_prefix('\u{feff}').unwrap_or(&raw);
        if digest(text) != ev.sha256 {
            return false;
        }
    }
    true
}

pub fn review_covers(
    root: &Path,
    path: &str,
    text: &str,
    site: &Site,
    reviews: &[ReviewRecord],
) -> bool {
    if site.interpreter
        || site
            .problem
            .as_deref()
            .is_some_and(|p| p.contains("defeats windowless launch"))
    {
        return false;
    }
    let text_digest = digest(text);
    for review in reviews {
        if review.path != path
            || review.line != site.line
            || review.kind != site.kind
            || review.sha256 != text_digest
        {
            continue;
        }
        if review.reason.trim().is_empty() {
            continue;
        }
        if review_evidence_matches(root, review) {
            return true;
        }
    }
    false
}

pub fn git(root: &Path, args: &[&str]) -> Result<Vec<u8>, String> {
    git_with_limit(root, args, None)
}

pub fn git_with_timeout(root: &Path, args: &[&str], timeout: Duration) -> Result<Vec<u8>, String> {
    git_with_limit(root, args, Some(timeout))
}

fn git_with_limit(root: &Path, args: &[&str], timeout: Option<Duration>) -> Result<Vec<u8>, String> {
    let mut cmd = Command::new("git");
    cmd.arg("-C")
        .arg(root)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    crate::platform::process::apply_windowless(&mut cmd);
    let mut child = cmd.spawn().map_err(|e| format!("git failed: {e}"))?;
    let mut stdout_pipe = child.stdout.take();
    let mut stderr_pipe = child.stderr.take();
    let out_handle = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(ref mut pipe) = stdout_pipe {
            let _ = pipe.read_to_end(&mut buf);
        }
        buf
    });
    let err_handle = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(ref mut pipe) = stderr_pipe {
            let _ = pipe.read_to_end(&mut buf);
        }
        buf
    });
    let status = if let Some(timeout) = timeout {
        let start = Instant::now();
        loop {
            if let Some(status) = child.try_wait().map_err(|e| format!("git wait failed: {e}"))? {
                break status;
            }
            let elapsed = start.elapsed();
            if elapsed >= timeout {
                let _ = child.kill();
                let _ = child.wait();
                let _ = out_handle.join();
                let _ = err_handle.join();
                return Err(format!("git {:?} timed out after {}ms", args, timeout.as_millis()));
            }
            std::thread::sleep((timeout - elapsed).min(Duration::from_millis(10)));
        }
    } else {
        child.wait().map_err(|e| format!("git wait failed: {e}"))?
    };
    let stdout = out_handle.join().unwrap_or_default();
    let stderr = err_handle.join().unwrap_or_default();
    if !status.success() {
        let err = String::from_utf8_lossy(&stderr);
        return Err(format!("git {:?} exited {}: {}", args, status, err.trim()));
    }
    Ok(stdout)
}

fn split_nul(bytes: &[u8]) -> Vec<String> {
    bytes
        .split(|&b| b == 0)
        .filter(|s| !s.is_empty())
        .map(|s| String::from_utf8_lossy(s).into_owned())
        .collect()
}

pub fn event_selection(event_name: &str, payload: &Json, git_ref: &str) -> Result<Vec<String>, String> {
    let check_rev = |val: Option<&str>| -> Result<String, String> {
        let s = val.ok_or("event base must be a complete Git object ID")?;
        if (s.len() == 40 || s.len() == 64) && s.bytes().all(|b| b.is_ascii_hexdigit()) {
            Ok(s.to_string())
        } else {
            Err("event base must be a complete Git object ID".into())
        }
    };
    match event_name {
        "pull_request" => {
            let sha = payload
                .get("pull_request")
                .and_then(|p| p.get("base"))
                .and_then(|b| b.get("sha"))
                .and_then(Json::as_str);
            Ok(vec!["--base".into(), check_rev(sha)?])
        }
        "merge_group" => {
            let sha = payload
                .get("merge_group")
                .and_then(|m| m.get("base_sha"))
                .and_then(Json::as_str);
            Ok(vec!["--base".into(), check_rev(sha)?])
        }
        "push" => {
            let default = payload
                .get("repository")
                .and_then(|r| r.get("default_branch"))
                .and_then(Json::as_str)
                .filter(|s| !s.is_empty())
                .unwrap_or("main");
            if git_ref != format!("refs/heads/{default}") {
                return Ok(vec!["--base".into(), format!("origin/{default}")]);
            }
            let before = check_rev(payload.get("before").and_then(Json::as_str))?;
            if before.bytes().all(|b| b == b'0') {
                Ok(vec!["--all".into()])
            } else {
                Ok(vec!["--base".into(), format!("{before}^{{tree}}")])
            }
        }
        _ => Err("unsupported process-starts workflow event".into()),
    }
}

pub fn audit_background_starts(root: &Path) -> Result<(usize, Vec<String>), String> {
    let paths = split_nul(&git(root, &["ls-files", "-z", "--", "src", "examples"])?);
    let reviews = load_reviews(root)?;
    let mut bad = Vec::new();
    let mut count = 0usize;
    for path in paths {
        if source_language(&path) != Some("rust") {
            continue;
        }
        let raw = fs::read_to_string(root.join(&path)).map_err(|e| format!("{path}: {e}"))?;
        let text = raw.strip_prefix('\u{feff}').unwrap_or(&raw);
        for site in inspect_source(&path, text)? {
            count += 1;
            if let Some(ref problem) = site.problem
                && !review_covers(root, &path, text, &site, &reviews)
            {
                bad.push(format!("{path}:{} {}: {problem}", site.line, site.kind));
            }
        }
    }
    Ok((count, bad))
}

fn changed_review_sources(root: &Path, base: &str) -> Result<Vec<String>, String> {
    let changed: HashSet<String> =
        split_nul(&git(root, &["diff", "--name-only", "-z", "--no-renames", base, "--"])?)
            .into_iter()
            .collect();
    if changed.is_empty() {
        return Ok(Vec::new());
    }
    let mut sources = Vec::new();
    for entry in split_nul(&git(root, &["ls-tree", "-r", "-z", base, "--", "tools"])?) {
        let Some((meta, path)) = entry.split_once('\t') else {
            continue;
        };
        if !changed.contains(path) {
            continue;
        }
        let is_review = path == "tools/process_start_reviews.json"
            || (path.starts_with("tools/process_start_reviews/") && path.ends_with(".json"));
        if !is_review {
            continue;
        }
        let parts: Vec<&str> = meta.split_whitespace().collect();
        if parts.len() >= 3 && parts[1] == "blob" {
            let blob = git(root, &["cat-file", "blob", parts[2]])?;
            let text = String::from_utf8_lossy(&blob);
            for rev in parse_review_batch(&text, path)? {
                if !rev.path.is_empty() {
                    sources.push(rev.path);
                }
            }
        }
    }
    Ok(sources)
}

pub fn check_repo(root: &Path, base_arg: &str, all: bool) -> Result<(usize, Vec<String>), String> {
    let reviews = load_reviews(root)?;
    let tracked: Vec<String> = split_nul(&git(root, &["ls-files", "-z"])?);
    let tracked_set: HashSet<&str> = tracked.iter().map(String::as_str).collect();
    let mut paths: BTreeSet<String> = BTreeSet::new();
    if all {
        paths.extend(tracked.iter().cloned());
    } else {
        let mut base = base_arg.to_string();
        if let Ok(kind) = git(root, &["cat-file", "-t", &base])
            && String::from_utf8_lossy(&kind).trim() == "commit"
            && let Ok(mb) = git(root, &["merge-base", &base, "HEAD"])
        {
            base = String::from_utf8_lossy(&mb).trim().to_string();
        }
        paths.extend(split_nul(&git(
            root,
            &["diff", "--name-only", "-z", "--diff-filter=ACMRT", &base, "--"],
        )?));
        paths.extend(split_nul(&git(
            root,
            &["ls-files", "--others", "--exclude-standard", "-z"],
        )?));
        for rev in &reviews {
            if tracked_set.contains(rev.path.as_str())
                && root.join(&rev.path).exists()
                && !review_evidence_matches(root, rev)
            {
                paths.insert(rev.path.clone());
            }
        }
        for p in changed_review_sources(root, &base)? {
            if tracked_set.contains(p.as_str()) && root.join(&p).exists() {
                paths.insert(p);
            }
        }
    }
    let mut failures = Vec::new();
    let mut count = 0usize;
    for path in paths {
        if source_language(&path).is_none() {
            continue;
        }
        let source = root.join(&path);
        let raw = match fs::read_to_string(&source) {
            Ok(s) if source.is_file() => s,
            Ok(_) => {
                failures.push(format!(
                    "{path}: cannot inspect source: selected source is unavailable or not a regular file"
                ));
                continue;
            }
            Err(e) => {
                failures.push(format!("{path}: cannot inspect source: {e}"));
                continue;
            }
        };
        let text = raw.strip_prefix('\u{feff}').unwrap_or(&raw);
        let sites = match inspect_source(&path, text) {
            Ok(s) => s,
            Err(e) => {
                failures.push(format!("{path}: cannot inspect source: {e}"));
                continue;
            }
        };
        for site in sites {
            count += 1;
            if let Some(ref problem) = site.problem
                && !review_covers(root, &path, text, &site, &reviews)
            {
                failures.push(format!("{path}:{}: {}: {problem}", site.line, site.kind));
            }
        }
    }
    Ok((count, failures))
}
