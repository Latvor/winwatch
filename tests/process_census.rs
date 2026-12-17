//! Finite process census encounters with an owned windowless child.
use std::io::Read;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

struct Owned(Child);
impl Drop for Owned {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn query(args: &[&str]) -> std::process::Output {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let home = std::env::temp_dir().join(format!(
        "census-no-records-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    assert!(!home.exists());
    let output = Command::new(env!("CARGO_BIN_EXE_winwatch"))
        .args(args)
        .env("WINWATCH_HOME", &home)
        .creation_flags(0x0800_0000)
        .output()
        .unwrap();
    assert!(!home.exists(), "finite census created resident files");
    output
}

#[test]
fn owned_process_generations_have_memory_and_current_descendants() {
    let exe = std::env::current_exe().unwrap();
    let root = std::env::temp_dir().join(format!("census-owned-{}", std::process::id()));
    std::fs::create_dir_all(&root).unwrap();
    let ready = root.join("ready");
    let child_exe = root.join("authored-census-child.exe");
    std::fs::copy(&exe, &child_exe).unwrap();
    let mut child = Owned(
        Command::new(&child_exe)
            .args(["--ignored", "--exact", "child_fixture"])
            .env("CENSUS_FIXTURE_READY", &ready)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .creation_flags(0x0800_0200)
            .spawn()
            .unwrap(),
    );
    let deadline = Instant::now() + Duration::from_secs(10);
    while !ready.exists() {
        assert!(
            Instant::now() < deadline,
            "owned child did not become ready"
        );
        assert!(
            child.0.try_wait().unwrap().is_none(),
            "owned child exited early"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    let output = query(&[
        "processes",
        "--image",
        exe.file_name().unwrap().to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(
        output.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(
        text.contains("\"schema\":\"winwatch.process-census/v1\""),
        "{text}"
    );
    let row = |pid| {
        text.lines()
            .find(|line| line.trim_start().starts_with(&format!("{{\"pid\":{pid},")))
            .unwrap()
    };
    for pid in [std::process::id(), child.0.id()] {
        let observed = row(pid);
        assert!(!observed.contains("\"start\":null"), "{observed}");
        assert!(observed.contains("\"state\":\"observed\""), "{observed}");
        assert!(
            !observed.contains("\"working_set_bytes\":null"),
            "{observed}"
        );
        assert!(!observed.contains("\"private_bytes\":null"), "{observed}");
        assert!(!observed.contains("\"cmdline\""), "{observed}");
    }
    assert!(row(child.0.id()).contains(&format!("\"parent_pid\":{}", std::process::id())));
    assert!(row(child.0.id()).contains("\"parent_link\":\"birth-compatible\""));
    assert!(row(child.0.id()).contains("\"image\":\"authored-census-child.exe\""));
    assert!(row(child.0.id()).contains("\"selected_root\":false"));
    child.0.stdin.take();
    assert!(child.0.wait().unwrap().success());
    std::fs::remove_dir_all(&root).unwrap();
}

#[test]
fn empty_selection_is_a_dated_empty_reading_without_resident_files() {
    let output = query(&[
        "processes",
        "--image",
        "authored-absent-census-image.exe",
        "--json",
    ]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(text.contains("\"processes\":[]"), "{text}");
    assert!(text.contains("\"wsl\":\"not-read\""), "{text}");
    assert!(text.contains("\"started_at\":"), "{text}");
    assert!(text.contains("\"finished_at\":"), "{text}");
}

#[test]
fn malformed_selectors_refuse_before_a_successful_reading() {
    for args in [
        vec!["processes"],
        vec!["processes", "--json"],
        vec!["processes", "--image"],
        vec!["processes", "--image", ""],
        vec!["processes", "--image", "../a.exe"],
        vec!["processes", "--image", "a.exe", "--image", "b.exe"],
        vec!["processes", "--image", "a.exe", "--other"],
    ] {
        let output = query(&args);
        assert_eq!(output.status.code(), Some(2), "{args:?}");
        assert!(!String::from_utf8_lossy(&output.stdout).contains("process-census/v1"));
    }
}

#[test]
#[ignore = "owned helper, explicitly started and waited by its parent"]
fn child_fixture() {
    let path = std::env::var_os("CENSUS_FIXTURE_READY").expect("owned fixture selector");
    assert!(Path::new(&path).is_absolute());
    std::fs::write(path, b"ready").unwrap();
    let mut input = Vec::new();
    std::io::stdin().read_to_end(&mut input).unwrap();
}

struct ImageFixture {
    root: std::path::PathBuf,
    child: Option<Owned>,
}

impl Drop for ImageFixture {
    fn drop(&mut self) {
        // Close the owned process before removing its image, on assertion failures too.
        drop(self.child.take());
        std::fs::remove_dir_all(&self.root).unwrap();
    }
}

fn check_owned_image(label: &str, image: &str, segments: usize) {
    use std::os::windows::ffi::OsStrExt;
    let root = std::env::var_os("WINWATCH_TEST_ROOT")
        .map_or_else(std::env::temp_dir, PathBuf::from)
        .join(format!("{label}-census-{}", std::process::id()));
    std::fs::create_dir(&root).unwrap();
    let mut fixture = ImageFixture { root, child: None };
    let mut directory = fixture.root.clone();
    for index in 0..segments {
        directory.push(format!("segment-{index}-{}", "a".repeat(150)));
    }
    std::fs::create_dir_all(&directory).unwrap();
    let child_exe = directory.join(image);
    if segments != 0 {
        assert!(child_exe.as_os_str().encode_wide().count() > 1024);
    }
    let ready = fixture.root.join("ready");
    std::fs::copy(std::env::current_exe().unwrap(), &child_exe).unwrap();
    // Canonical Windows paths carry the extended-length prefix for the native launch.
    fixture.child = Some(Owned(
        Command::new(std::fs::canonicalize(&child_exe).unwrap())
            .args(["--ignored", "--exact", "child_fixture"])
            .env("CENSUS_FIXTURE_READY", &ready)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .creation_flags(0x0800_0200)
            .spawn()
            .unwrap(),
    ));
    let child = fixture.child.as_mut().unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    while !ready.exists() {
        assert!(
            Instant::now() < deadline,
            "owned image child did not become ready"
        );
        assert!(
            child.0.try_wait().unwrap().is_none(),
            "owned image child exited early"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    let output = query(&["processes", "--image", image, "--json"]);
    assert_eq!(
        output.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let text = String::from_utf8(output.stdout).unwrap();
    let row = text
        .lines()
        .find(|line| {
            line.trim_start()
                .starts_with(&format!("{{\"pid\":{},", child.0.id()))
        })
        .expect("owned image missing");
    assert!(row.contains(&format!("\"image\":\"{image}\"")), "{row}");
    assert!(row.contains("\"image_source\":\"handle\""), "{row}");
    assert!(row.contains("\"selected_root\":true"), "{row}");
    assert!(row.contains("\"state\":\"observed\""), "{row}");
    assert!(
        !row.contains("\"start\":null") && !row.contains("\"path\":null"),
        "{row}"
    );
    child.0.stdin.take();
    assert!(child.0.wait().unwrap().success());
}

#[test]
fn census_unicode_owned_image_is_selected() {
    let image = format!("{}.exe", "界".repeat(90));
    assert!(image.len() > 260 && image.encode_utf16().count() < 255);
    check_owned_image("unicode", &image, 0);
}

#[test]
fn image_path_of_an_owned_long_path_process_is_available() {
    check_owned_image("long-path", "authored-path-census-child.exe", 7);
}

#[test]
fn table_update_treats_image_case_changes_as_same_process() {
    use std::collections::HashMap;
    use winwatch::procs::{Info, Table};

    let mut table = Table::default();
    let first = HashMap::from([(4242u32, (100u32, "ConHost.exe".to_string()))]);
    let mut read_fail = |_pid: u32| Info::default();
    let fresh1 = table.update(&[4242], &first, 1_000, &mut read_fail);
    assert_eq!(fresh1.len(), 1);
    assert_eq!(fresh1[0].image, "ConHost.exe");
    assert!(table.dead.is_empty());

    let second = HashMap::from([(4242u32, (100u32, "conhost.exe".to_string()))]);
    let fresh2 = table.update(&[4242], &second, 2_000, &mut read_fail);
    assert!(
        fresh2.is_empty(),
        "case-only image change must not emit a duplicate fresh console-host event"
    );
    assert!(
        table.dead.is_empty(),
        "case-only image change must not retire the live process"
    );
    assert_eq!(table.alive.len(), 1);
}
