//! A bounded, owned window encounter. It does not start or modify a recorder.
mod evidence_hash;
mod json;
use evidence_hash::Sha256;
use json::J;
use std::{
    ffi::c_void,
    fs::{self, File, OpenOptions},
    io::{BufRead, BufReader, Read, Seek, SeekFrom, Write},
    os::windows::fs::OpenOptionsExt,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};
use winwatch::{
    ffi::*,
    procs::read_process,
    record::{TICKS_PER_SEC, iso},
};

pub(crate) type R<T> = Result<T, String>;
const MAX_BYTES: u64 = 16 * 1024 * 1024;
const MAX_LINE: u64 = 256 * 1024;
const MAX_LINES: usize = 4096;

fn clock() -> u64 {
    let mut t = FileTime::default();
    unsafe { GetSystemTimeAsFileTime(&mut t) };
    t.ticks()
}
fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}
fn err<T>(_: T) -> String {
    "native or filesystem operation unavailable".into()
}
fn decimal(s: &str) -> R<u64> {
    let n = s.parse::<u64>().map_err(err)?;
    if n == 0 || n.to_string() != s {
        return Err("noncanonical or unknown generation".into());
    }
    Ok(n)
}
fn timestamp(s: &str) -> R<&str> {
    let b = s.as_bytes();
    if b.len() != 24
        || !b.iter().enumerate().all(|(i, c)| match i {
            4 | 7 => *c == b'-',
            10 => *c == b'T',
            13 | 16 => *c == b':',
            19 => *c == b'.',
            23 => *c == b'Z',
            _ => c.is_ascii_digit(),
        })
    {
        return Err("unsupported timestamp".into());
    }
    Ok(s)
}
fn bounded_json(path: &Path, max: u64) -> R<J> {
    let mut bytes = Vec::new();
    File::open(path)
        .map_err(err)?
        .take(max + 1)
        .read_to_end(&mut bytes)
        .map_err(err)?;
    if bytes.len() as u64 > max {
        return Err("input allowance exhausted".into());
    }
    json::parse(std::str::from_utf8(&bytes).map_err(err)?)
}

#[repr(C)]
struct WindowClass {
    style: u32,
    procedure: unsafe extern "system" fn(Hwnd, u32, usize, isize) -> isize,
    class_extra: i32,
    window_extra: i32,
    instance: Handle,
    icon: Handle,
    cursor: Handle,
    background: Handle,
    menu: *const u16,
    name: *const u16,
}
#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetModuleHandleW(name: *const u16) -> Handle;
    fn WaitForSingleObject(handle: Handle, milliseconds: u32) -> u32;
}
#[link(name = "user32")]
unsafe extern "system" {
    fn RegisterClassW(class: *const WindowClass) -> u16;
    fn UnregisterClassW(name: *const u16, instance: Handle) -> i32;
    fn CreateWindowExW(
        ex: u32,
        class: *const u16,
        title: *const u16,
        style: u32,
        x: i32,
        y: i32,
        w: i32,
        h: i32,
        parent: Hwnd,
        menu: Handle,
        instance: Handle,
        param: *mut c_void,
    ) -> Hwnd;
    fn DefWindowProcW(hwnd: Hwnd, message: u32, wparam: usize, lparam: isize) -> isize;
    fn DestroyWindow(hwnd: Hwnd) -> i32;
    fn ShowWindow(hwnd: Hwnd, show: i32) -> i32;
    fn PeekMessageW(msg: *mut Msg, hwnd: Hwnd, min: u32, max: u32, remove: u32) -> i32;
}
#[link(name = "bcrypt")]
unsafe extern "system" {
    fn BCryptGenRandom(algorithm: Handle, buffer: *mut u8, size: u32, flags: u32) -> i32;
}
unsafe extern "system" fn window_proc(h: Hwnd, m: u32, w: usize, l: isize) -> isize {
    unsafe { DefWindowProcW(h, m, w, l) }
}
fn nonce() -> R<String> {
    let mut bytes = [0u8; 16];
    if unsafe { BCryptGenRandom(std::ptr::null_mut(), bytes.as_mut_ptr(), 16, 2) } < 0 {
        return Err("native randomness unavailable".into());
    }
    Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
}

struct Window {
    hwnd: Hwnd,
    class: Vec<u16>,
    instance: Handle,
    key: Key,
}
impl Window {
    fn new(pid: u32, start: &str, label: &str) -> R<Self> {
        let class_name = format!("WinwatchWitness_{}_{}", label, nonce()?);
        let class = wide(&class_name);
        let instance = unsafe { GetModuleHandleW(std::ptr::null()) };
        let wc = WindowClass {
            style: 0,
            procedure: window_proc,
            class_extra: 0,
            window_extra: 0,
            instance,
            icon: std::ptr::null_mut(),
            cursor: std::ptr::null_mut(),
            background: std::ptr::null_mut(),
            menu: std::ptr::null(),
            name: class.as_ptr(),
        };
        if unsafe { RegisterClassW(&wc) } == 0 {
            return Err("own class registration failed".into());
        }
        let hwnd = unsafe {
            CreateWindowExW(
                0x0800_0080,
                class.as_ptr(),
                wide("").as_ptr(),
                0x80C0_0000,
                16,
                16,
                96,
                48,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                instance,
                std::ptr::null_mut(),
            )
        };
        if hwnd.is_null() {
            unsafe {
                UnregisterClassW(class.as_ptr(), instance);
            }
            return Err("own window creation failed".into());
        }
        let result = Self {
            hwnd,
            class,
            instance,
            key: Key {
                pid,
                start: start.into(),
                hwnd: format!("{:#x}", hwnd as usize),
                class: class_name,
            },
        };
        let mut owner = 0;
        unsafe {
            GetWindowThreadProcessId(hwnd, &mut owner);
        }
        if owner != pid {
            return Err("own window owner mismatch".into());
        }
        Ok(result)
    }
    fn show(&self) {
        unsafe {
            ShowWindow(self.hwnd, 4);
        }
    }
    fn hide(&self) {
        unsafe {
            ShowWindow(self.hwnd, 0);
        }
    }
}
impl Drop for Window {
    fn drop(&mut self) {
        unsafe {
            DestroyWindow(self.hwnd);
            UnregisterClassW(self.class.as_ptr(), self.instance);
        }
    }
}
fn pump(duration: Duration) {
    let begin = Instant::now();
    while begin.elapsed() < duration {
        unsafe {
            let mut msg: Msg = std::mem::zeroed();
            while PeekMessageW(&mut msg, std::ptr::null_mut(), 0, 0, 1) != 0 {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
        }
        std::thread::sleep(Duration::from_millis(1));
    }
}

struct QueryHandle(Handle);
impl Drop for QueryHandle {
    fn drop(&mut self) {
        unsafe {
            CloseHandle(self.0);
        }
    }
}
struct Recorder {
    process: QueryHandle,
    image: File,
    pid: u32,
    start: String,
    expected_hash: String,
}
impl Recorder {
    fn open(pid: u32, start: String, path: &Path, hash: String) -> R<Self> {
        decimal(&start)?;
        if pid == 0 || hash.len() != 64 || !hash.bytes().all(|c| c.is_ascii_hexdigit()) {
            return Err("invalid explicit recorder identity".into());
        }
        let h = unsafe { OpenProcess(0x0010_1000, 0, pid) };
        if h.is_null() {
            return Err("recorder query handle unavailable".into());
        }
        let process = QueryHandle(h);
        let mut buf = vec![0u16; 32768];
        let mut len = buf.len() as u32;
        if unsafe { QueryFullProcessImageNameW(h, 0, buf.as_mut_ptr(), &mut len) } == 0 {
            return Err("recorder image query unavailable".into());
        }
        let actual =
            fs::canonicalize(String::from_utf16_lossy(&buf[..len as usize])).map_err(err)?;
        let expected = fs::canonicalize(path).map_err(err)?;
        if !actual
            .to_string_lossy()
            .eq_ignore_ascii_case(&expected.to_string_lossy())
        {
            return Err("recorder image mismatch".into());
        }
        let image = OpenOptions::new()
            .read(true)
            .share_mode(1)
            .open(expected)
            .map_err(err)?;
        let mut result = Self {
            process,
            image,
            pid,
            start,
            expected_hash: hash.to_ascii_lowercase(),
        };
        result.check()?;
        Ok(result)
    }
    fn check(&mut self) -> R<()> {
        let (mut c, mut e, mut k, mut u) = Default::default();
        if unsafe { WaitForSingleObject(self.process.0, 0) } != 258
            || unsafe { GetProcessTimes(self.process.0, &mut c, &mut e, &mut k, &mut u) } == 0
            || c.ticks().to_string() != self.start
        {
            return Err("recorder exited or generation mismatched".into());
        }
        self.image.seek(SeekFrom::Start(0)).map_err(err)?;
        let mut h = Sha256::new()?;
        let mut remaining = MAX_BYTES;
        let mut bytes = [0u8; 65536];
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            if Instant::now() >= deadline {
                return Err("image hashing allowance exhausted".into());
            }
            let n = self.image.read(&mut bytes).map_err(err)?;
            if n == 0 {
                break;
            }
            if n as u64 > remaining {
                return Err("image byte allowance exhausted".into());
            }
            remaining -= n as u64;
            h.update(&bytes[..n])?;
        }
        if h.finish()? != self.expected_hash {
            return Err("recorder image hash mismatch".into());
        }
        Ok(())
    }
    fn heartbeat(&self, path: &Path, at: u64) -> R<(String, u64)> {
        let j = bounded_json(path, 8192)?;
        let ts = heartbeat(&j, self.pid, &self.start, at)?;
        let errors = match j.get("errors") {
            J::Null => 0,
            other => other.number()?,
        };
        Ok((ts, errors))
    }
}
fn heartbeat(j: &J, pid: u32, start: &str, at: u64) -> R<String> {
    if j.get("pid").number()? != u64::from(pid) || j.get("start").s()? != start {
        return Err("heartbeat identity mismatch".into());
    }
    let t = timestamp(j.get("at").s()?)?;
    if t < iso(at.saturating_sub(45 * TICKS_PER_SEC)).as_str()
        || t > iso(at + TICKS_PER_SEC).as_str()
    {
        return Err("heartbeat stale or future".into());
    }
    Ok(t.into())
}

#[derive(Clone)]
struct Key {
    pid: u32,
    start: String,
    hwnd: String,
    class: String,
}
impl Key {
    fn projection(&self, times: Vec<J>) -> J {
        json::obj(vec![
            ("pid", json::n(self.pid.into())),
            ("start", json::s(&self.start)),
            ("hwnd", json::s(&self.hwnd)),
            ("class", json::s(&self.class)),
            ("observations", J::Arr(times)),
        ])
    }
    fn matches(&self, j: &J, from: &str, to: &str) -> bool {
        let owner = j.get("owner");
        j.get("kind").s() == Ok("window")
            && j.get("class").s() == Ok(self.class.as_str())
            && j.get("hwnd").s() == Ok(self.hwnd.as_str())
            && owner.get("pid").number() == Ok(self.pid.into())
            && owner.get("start").s() == Ok(self.start.as_str())
            && decimal(&self.start).is_ok()
            && j.get("at")
                .s()
                .ok()
                .and_then(|t| timestamp(t).ok())
                .is_some_and(|t| t >= from && t <= to)
    }
}
fn file_identity(file: &File) -> R<(u32, u32, u32)> {
    winwatch::ffi::file_identity(file).map_err(|_| "stream identity unavailable".into())
}
struct Tail {
    file: File,
    path: PathBuf,
    id: (u32, u32, u32),
    offset: u64,
}
impl Tail {
    fn open(path: PathBuf) -> R<Self> {
        let file = File::open(&path).map_err(err)?;
        let offset = file.metadata().map_err(err)?.len();
        let id = file_identity(&file)?;
        Ok(Self {
            file,
            path,
            id,
            offset,
        })
    }
    fn read(&mut self, keys: &[Key], from: &str, to: &str) -> R<Vec<Vec<J>>> {
        let current = File::open(&self.path).map_err(err)?;
        if file_identity(&current)? != self.id {
            return Err("stream rotated; coverage incomplete".into());
        }
        let end = self.file.metadata().map_err(err)?.len();
        let length = end
            .checked_sub(self.offset)
            .ok_or("stream truncated; coverage incomplete")?;
        if length > MAX_BYTES {
            return Err("stream byte allowance exhausted".into());
        }
        self.file.seek(SeekFrom::Start(self.offset)).map_err(err)?;
        let result = select(
            BufReader::new((&mut self.file).take(length)),
            keys,
            from,
            to,
        )?;
        if file_identity(&File::open(&self.path).map_err(err)?)? != self.id
            || self.file.metadata().map_err(err)?.len() < end
        {
            return Err("stream changed; coverage incomplete".into());
        }
        Ok(result)
    }
}
fn select(mut input: impl BufRead, keys: &[Key], from: &str, to: &str) -> R<Vec<Vec<J>>> {
    let mut result = vec![Vec::new(); keys.len()];
    let mut total = 0;
    for _ in 0..MAX_LINES {
        let mut bytes = Vec::new();
        let n = Read::by_ref(&mut input)
            .take(MAX_LINE + 1)
            .read_until(b'\n', &mut bytes)
            .map_err(err)?;
        if n == 0 {
            return Ok(result);
        }
        total += n as u64;
        if total > MAX_BYTES || n as u64 > MAX_LINE {
            return Err("record allowance exhausted".into());
        }
        if bytes.last() != Some(&b'\n') {
            return Err("partial record; coverage incomplete".into());
        }
        let j = json::parse(std::str::from_utf8(&bytes).map_err(err)?)?;
        for (i, key) in keys.iter().enumerate() {
            if key.matches(&j, from, to) {
                result[i].push(json::s(j.get("at").s()?));
            }
        }
    }
    if input.fill_buf().map_err(err)?.is_empty() {
        Ok(result)
    } else {
        Err("record count allowance exhausted".into())
    }
}

fn encounter(args: &[String]) -> R<J> {
    if args.len() != 5 {
        return Err(
            "expected STORE RECORDER_PID RECORDER_START RECORDER_IMAGE RECORDER_SHA256".into(),
        );
    }
    let root = Path::new(&args[0]);
    let pid = args[1].parse::<u32>().map_err(err)?;
    let mut recorder = Recorder::open(pid, args[2].clone(), Path::new(&args[3]), args[4].clone())?;
    let begin = clock();
    let timer = Instant::now();
    let (before, errors_before) = recorder.heartbeat(&root.join("state.json"), begin)?;
    let mut tail = Tail::open(root.join("windows.jsonl"))?;
    let me = unsafe { GetCurrentProcessId() };
    let start = read_process(me).start.to_string();
    decimal(&start)?;
    let long = Window::new(me, &start, "visible")?;
    let hidden = Window::new(me, &start, "hidden")?;
    let short = Window::new(me, &start, "short")?;
    // These windows remain owned and allocated until all readback has finished.
    pump(Duration::from_millis(600));
    let from = iso(clock());
    long.show();
    pump(Duration::from_millis(600));
    long.hide();
    short.show();
    pump(Duration::from_millis(10));
    short.hide();
    let encounter_done = iso(clock());
    let mut after = String::new();
    let mut errors_after = errors_before;
    while timer.elapsed() < Duration::from_secs(40) {
        pump(Duration::from_millis(250));
        let (ts, errs) = recorder.heartbeat(&root.join("state.json"), clock())?;
        after = ts;
        errors_after = errs;
        if after > before && after > encounter_done {
            break;
        }
    }
    if after <= before || after <= encounter_done {
        return Err("heartbeat did not advance after encounter".into());
    }
    if errors_after > errors_before {
        return Err("recorder reported collection errors during encounter; coverage incomplete".into());
    }
    recorder.check()?;
    let end = clock();
    let elapsed_ticks = (timer.elapsed().as_nanos() / 100) as u64;
    if end < begin || end.saturating_sub(begin).abs_diff(elapsed_ticks) > 2 * TICKS_PER_SEC {
        return Err("clock discontinuity; temporal coverage incomplete".into());
    }
    let to = iso(end);
    let keys = [long.key.clone(), hidden.key.clone(), short.key.clone()];
    let mut observations = tail.read(&keys, &from, &to)?.into_iter();
    let visible = observations.next().unwrap();
    let hidden = observations.next().unwrap();
    let short = observations.next().unwrap();
    let qualified = !visible.is_empty() && hidden.is_empty();
    Ok(json::obj(vec![
        ("schema", json::s("winwatch-owned-window-encounter/v1")),
        ("qualified_encounter", J::Bool(qualified)),
        ("from", json::s(from)),
        ("through", json::s(to)),
        ("heartbeat_before", json::s(before)),
        ("heartbeat_after", json::s(after)),
        ("recorder_pid", json::n(pid.into())),
        ("recorder_start", json::s(&recorder.start)),
        ("recorder_image_sha256", json::s(&recorder.expected_hash)),
        ("producer_per_record_authenticated", J::Bool(false)),
        ("visible", keys[0].projection(visible)),
        ("hidden", keys[1].projection(hidden)),
        ("short_show", keys[2].projection(short)),
    ]))
}
fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.len() != 6 {
        eprintln!(
            "usage: capture-witness FRESH_OUTPUT STORE RECORDER_PID RECORDER_START RECORDER_IMAGE RECORDER_SHA256"
        );
        std::process::exit(2);
    }
    // Reserve output before any physical effect. No existing artifact is overwritten.
    let mut output = match OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&args[0])
    {
        Ok(f) => f,
        Err(_) => {
            eprintln!("fresh output unavailable");
            std::process::exit(2);
        }
    };
    let (body, code) = match encounter(&args[1..]) {
        Ok(body) => {
            let code = if body.get("qualified_encounter") == &J::Bool(true) {
                0
            } else {
                1
            };
            (body, code)
        }
        Err(e) => (
            json::obj(vec![
                ("qualified_encounter", J::Bool(false)),
                ("incomplete", json::s(e)),
            ]),
            2,
        ),
    };
    if writeln!(output, "{}", body.dump()).is_err() {
        eprintln!("output write unavailable");
        std::process::exit(2);
    }
    std::process::exit(code);
}

#[cfg(test)]
mod tests {
    use super::*;
    fn key() -> Key {
        Key {
            pid: 42,
            start: "134368294219677823".into(),
            hwnd: "0xab".into(),
            class: "WinwatchWitness_owned_nonce".into(),
        }
    }
    fn row() -> J {
        json::parse(r#"{"kind":"window","at":"2026-10-19T00:00:01.000Z","hwnd":"0xab","class":"WinwatchWitness_owned_nonce","owner":{"pid":42,"start":"134368294219677823"},"title":"FOREIGN_SENTINEL","chain":[{"cmdline":"FOREIGN_SENTINEL"}],"consoles":[{"title":"FOREIGN_SENTINEL"}]}"#).unwrap()
    }
    const FROM: &str = "2026-10-19T00:00:00.000Z";
    const TO: &str = "2026-10-19T00:00:02.000Z";
    #[test]
    fn exact_identity_and_safe_projection_discriminate_harmful_neighbors() {
        let k = key();
        let good = row();
        assert!(k.matches(&good, FROM, TO));
        let candidates = [
            ("pid", json::n(43)),
            ("start", json::s("134368294219677824")),
            ("start", json::s("0")),
        ];
        for (field, value) in candidates {
            let mut bad = good.clone();
            if let J::Obj(o) = &mut bad {
                if let J::Obj(owner) = o.get_mut("owner").unwrap() {
                    owner.insert(field.into(), value);
                }
            }
            assert!(!k.matches(&bad, FROM, TO));
        }
        for (field, value) in [
            ("hwnd", "0xac"),
            ("class", "other"),
            ("kind", "console-host"),
            ("at", "2026-10-18T23:59:59.999Z"),
            ("at", "2026-10-19T00:00:02.001Z"),
        ] {
            let mut bad = good.clone();
            if let J::Obj(o) = &mut bad {
                o.insert(field.into(), json::s(value));
            }
            assert!(!k.matches(&bad, FROM, TO));
        }
        let selected = select(
            std::io::Cursor::new(format!("{}\n", good.dump())),
            std::slice::from_ref(&k),
            FROM,
            TO,
        )
        .unwrap();
        let safe = k.projection(selected[0].clone()).dump();
        assert!(!safe.contains("FOREIGN_SENTINEL"));
        assert!(!safe.contains("title"));
        assert!(!safe.contains("chain"));
        assert!(!safe.contains("consoles"));
        let nested = json::obj(vec![
            ("kind", json::s("window")),
            ("chain", J::Arr(vec![good])),
        ]);
        assert!(!k.matches(&nested, FROM, TO));
    }
    #[test]
    fn invalid_and_exhausted_inputs_are_incomplete_without_raw_output() {
        let k = key();
        let good = row().dump();
        for bad in [
            format!("{good}"),
            format!("{good} trailing\n"),
            "{\"kind\":1,\"kind\":2}\n".into(),
            "FOREIGN_SENTINEL\n".into(),
            format!("{}\n", "x".repeat(MAX_LINE as usize)),
        ] {
            let e = select(
                std::io::Cursor::new(bad),
                std::slice::from_ref(&k),
                FROM,
                TO,
            )
            .unwrap_err();
            assert!(!e.contains("FOREIGN_SENTINEL"));
        }
        let too_many = "null\n".repeat(MAX_LINES + 1);
        assert!(select(std::io::Cursor::new(too_many), &[k], FROM, TO).is_err());
    }
    #[test]
    fn heartbeat_requires_exact_generation_and_fresh_time() {
        let k = key();
        let now = winwatch::record::UNIX_EPOCH_TICKS + 1_792_368_001 * TICKS_PER_SEC;
        let valid = json::obj(vec![
            ("pid", json::n(42)),
            ("start", json::s(&k.start)),
            ("at", json::s(iso(now))),
            ("last_error", json::s("FOREIGN_SENTINEL")),
        ]);
        assert_eq!(heartbeat(&valid, 42, &k.start, now).unwrap(), iso(now));
        assert!(heartbeat(&valid, 42, "134368294219677824", now).is_err());
        assert!(heartbeat(&valid, 43, &k.start, now).is_err());
        assert!(heartbeat(&valid, 42, &k.start, now + 46 * TICKS_PER_SEC).is_err());
        assert!(heartbeat(&valid, 42, &k.start, now - 2 * TICKS_PER_SEC).is_err());
    }
    #[test]
    fn owned_stream_rotation_truncation_and_byte_bounds_are_not_success() {
        let root = PathBuf::from(
            std::env::var_os("WINWATCH_TEST_ROOT").expect("owned test artifact directory required"),
        )
        .join(format!("stream-{}", nonce().unwrap()));
        fs::create_dir(&root).unwrap();
        let path = root.join("windows.jsonl");
        fs::write(&path, b"old\n").unwrap();
        let mut tail = Tail::open(path.clone()).unwrap();
        fs::rename(&path, root.join("windows.jsonl.1")).unwrap();
        fs::write(&path, b"new\n").unwrap();
        assert!(
            tail.read(&[key()], FROM, TO)
                .unwrap_err()
                .contains("rotated")
        );
        let mut tail = Tail::open(path.clone()).unwrap();
        fs::write(&path, b"").unwrap();
        assert!(
            tail.read(&[key()], FROM, TO)
                .unwrap_err()
                .contains("truncated")
        );
        let line = format!("null{}\n", " ".repeat(4092));
        let too_large = line.repeat(MAX_LINES);
        assert!(
            select(std::io::Cursor::new(too_large), &[key()], FROM, TO)
                .unwrap_err()
                .contains("allowance")
        );
        // Retain the owned inputs; qualification cleanup never removes a foreign store.
    }
}
