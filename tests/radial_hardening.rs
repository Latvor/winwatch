use std::fs;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use winwatch::procfs_census::{collect, run_cli};
use winwatch::record::redact;
use winwatch::zero_window::{MembusSink, MembusTarget, scrub};

static SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDir(PathBuf);
impl TempDir {
    fn new(name: &str) -> Self {
        let base = std::env::var_os("WINWATCH_TEST_ROOT")
            .map(PathBuf::from)
            .unwrap_or_else(std::env::temp_dir);
        let dir = base.join(format!(
            "winwatch-radial-{}-{}-{}",
            name,
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn scrub_and_redact_close_encoded_command_nested_kv_multi_url_fragment_and_presigned_gaps() {
    // PowerShell -EncodedCommand short prefixes (-e, -en, -enco)
    assert_eq!(
        scrub("powershell -e ZQBjAGgAbwA="),
        "powershell -e [redacted]"
    );
    assert_eq!(
        scrub("pwsh.exe -NoProfile -en ZQBjAGgAbwA="),
        "pwsh.exe -NoProfile -en [redacted]"
    );
    assert_eq!(
        scrub("powershell -enco:ZQBjAGgAbwA="),
        "powershell -enco:[redacted]"
    );
    // Ordinary non-PowerShell -e stays intact
    assert_eq!(scrub("sed -e s/foo/bar/"), "sed -e s/foo/bar/");

    // Nested key=value secrets in both redact() and scrub()
    assert_eq!(
        redact("msbuild -p:SigningPassword=hunter2 /p:NuGetApiKey=xyz123 --env=GITHUB_TOKEN=tok99"),
        "msbuild -p:SigningPassword=[redacted] /p:NuGetApiKey=[redacted] --env=GITHUB_TOKEN=[redacted]"
    );
    assert_eq!(
        scrub("msbuild -p:SigningPassword=hunter2 /p:NuGetApiKey=xyz123 --env=GITHUB_TOKEN=tok99"),
        "msbuild -p:SigningPassword=[redacted] /p:NuGetApiKey=[redacted] --env=GITHUB_TOKEN=[redacted]"
    );

    // Multi-URL, fragment token, and presigned AWS/GCP query keys
    let multi = scrub(
        "fetch --urls=https://a:pw1@h1.invalid/p?X-Amz-Signature=sig1&X-Amz-Security-Token=tok1#access_token=frag1,https://b:pw2@h2.invalid/q?X-Goog-Signature=sig2",
    );
    for leaked in ["pw1", "sig1", "tok1", "frag1", "pw2", "sig2"] {
        assert!(!multi.contains(leaked), "leaked {leaked} in {multi}");
    }
    assert_eq!(scrub(&multi), multi, "scrubbing must remain idempotent");
}

#[test]
fn membus_versioned_send_avoids_idempotency_conflict_and_delivers_over_64_records() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let total_records = 70usize;
    let server = std::thread::spawn(move || {
        let mut idem_keys = Vec::new();
        for _ in 0..total_records {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buf = [0u8; 4096];
            let n = stream.read(&mut buf).unwrap();
            let req = String::from_utf8_lossy(&buf[..n]);
            let key = req
                .lines()
                .find_map(|l| l.strip_prefix("X-Membus-Idempotency-Key: "))
                .unwrap_or("")
                .trim()
                .to_string();
            idem_keys.push(key);
            let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}");
        }
        idem_keys
    });

    let target = MembusTarget::parse(&format!("http://{addr}"), "test-ns").unwrap();
    let sink = MembusSink::start(target);
    for i in 0..total_records {
        assert!(sink.send_record_versioned(
            "winwatch-orphan-chain-1100-999".into(),
            format!(r#"{{"scan":{i}}}"#),
        ));
    }
    let (drained, counts) = sink.finish(Duration::from_secs(10));
    assert!(drained);
    assert_eq!(counts.delivered.load(Ordering::Relaxed), total_records as u64);
    assert_eq!(counts.dropped.load(Ordering::Relaxed), 0);
    assert_eq!(counts.failed.load(Ordering::Relaxed), 0);

    let keys = server.join().unwrap();
    assert_eq!(keys.len(), total_records);
    assert_ne!(
        keys[0], keys[1],
        "changing payload under same KV key must produce distinct X-Membus-Idempotency-Key"
    );
}

#[test]
fn procfs_cli_refuses_space_separated_flag_values_and_preserves_non_utf8_comm_subtrees() {
    let (code, stdout, _) = run_cli(["--image", "--json", "--proc-root", "/tmp"]);
    assert_eq!(code, 2);
    assert!(stdout.is_empty());

    let (code, stdout, _) = run_cli(["--image", "app", "--proc-root", "--json"]);
    assert_eq!(code, 2);
    assert!(stdout.is_empty());

    // Fixture with a parent (100) matching image "rootapp", a middle child (200) whose /proc/200/stat
    // comm contains truncated invalid UTF-8 bytes, and an ASCII grandchild (300).
    let dir = TempDir::new("procfs-non-utf8-comm");
    fs::create_dir_all(dir.0.join("sys/kernel/random")).unwrap();
    fs::write(
        dir.0.join("sys/kernel/random/boot_id"),
        "11111111-2222-3333-4444-555555555555\n",
    )
    .unwrap();

    for (pid, ppid, start, comm_bytes, rss_kb) in [
        (100u32, 1u32, 1000u64, b"rootapp".as_slice(), 100u64),
        (200u32, 100u32, 1010u64, b"mid\xff\xfeapp".as_slice(), 200u64),
        (300u32, 200u32, 1020u64, b"leafapp".as_slice(), 300u64),
    ] {
        let pdir = dir.0.join(pid.to_string());
        fs::create_dir_all(&pdir).unwrap();
        let mut stat = format!("{pid} (").into_bytes();
        stat.extend_from_slice(comm_bytes);
        stat.extend_from_slice(
            format!(
                ") S {ppid} 1 1 0 -1 4194304 0 0 0 0 0 0 0 0 20 0 1 0 {start} 102400 25 18446744073709551615 0 0 0 0 0 0 0 0 0 0 0 0 17 0 0 0 0 0 0\n"
            )
            .as_bytes(),
        );
        fs::write(pdir.join("stat"), stat).unwrap();
        fs::write(
            pdir.join("status"),
            format!("Name:\tx\nPid:\t{pid}\nVmSize:\t1024 kB\nVmRSS:\t{rss_kb} kB\n"),
        )
        .unwrap();
    }

    let report = collect(&dir.0, "rootapp", "configured-root", false).unwrap();
    let pids: Vec<u32> = report.processes.iter().map(|p| p.row.pid).collect();
    assert!(pids.contains(&100), "missing root 100: {pids:?}");
    assert!(pids.contains(&200), "non-UTF-8 comm dropped pid 200: {pids:?}");
    assert!(pids.contains(&300), "non-UTF-8 comm dropped descendant pid 300: {pids:?}");
}
