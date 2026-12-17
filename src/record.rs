//! Text helpers: JSON strings, UTC times from FILETIME ticks, and command lines with likely secrets masked.

/// FILETIME ticks (100 ns since 1601) at the Unix epoch.
pub const UNIX_EPOCH_TICKS: u64 = 116_444_736_000_000_000;
pub const TICKS_PER_SEC: u64 = 10_000_000;
/// Command lines are kept to this many characters.
pub const CMDLINE_MAX: usize = 4096;

/// `s` as a JSON string literal.
pub fn js(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// `Some(s)` as a JSON string, `None` as null.
pub fn js_opt(s: Option<&str>) -> String {
    s.map_or_else(|| "null".to_string(), js)
}

/// FILETIME ticks as an ISO 8601 UTC time with milliseconds, e.g. 2026-10-17T08:30:00.123Z.
pub fn iso(ticks: u64) -> String {
    let unix_ms = ticks.saturating_sub(UNIX_EPOCH_TICKS) / 10_000;
    let secs = unix_ms / 1000;
    let (y, m, d) = civil(secs / 86_400);
    let rem = secs % 86_400;
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}.{:03}Z",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60,
        unix_ms % 1000
    )
}

#[cfg(windows)]
pub(crate) fn timestamp_shape(value: &str) -> bool {
    value.len() == 24
        && value.bytes().enumerate().all(|(index, byte)| match index {
            4 | 7 => byte == b'-',
            10 => byte == b'T',
            13 | 16 => byte == b':',
            19 => byte == b'.',
            23 => byte == b'Z',
            _ => byte.is_ascii_digit(),
        })
}

/// Days since 1970-01-01 as (year, month, day) in the proleptic Gregorian calendar.
fn civil(days: u64) -> (i64, u32, u32) {
    let z = days as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let y = yoe + era * 400 + i64::from(m <= 2);
    (y, m, d)
}

/// Flags whose next argument is a secret.
const SECRET_FLAGS: [&str; 8] = [
    "--token",
    "--password",
    "--passwd",
    "--api-key",
    "--apikey",
    "--secret",
    "--auth",
    "--bearer",
];
/// Words that, before `=` or `:` in one argument, make what follows a secret.
const SECRET_KEYS: [&str; 7] = [
    "token", "password", "passwd", "secret", "apikey", "api_key", "api-key",
];
/// Prefixes of credential formats.
const SECRET_PREFIXES: [&str; 9] = [
    "sk-",
    "ghp_",
    "gho_",
    "ghs_",
    "github_pat_",
    "xoxb-",
    "xoxp-",
    "AKIA",
    "eyJ",
];

/// A command line as recorded: arguments that look like credentials are replaced by `[redacted]`, and the whole is
/// cut at CMDLINE_MAX characters. Spaces between arguments are kept, so the rest reads as it was given.
pub fn redact(cmdline: &str) -> String {
    let mut out = String::with_capacity(cmdline.len().min(CMDLINE_MAX));
    let mut after_flag = false;
    for (i, part) in cmdline.split(' ').enumerate() {
        if i > 0 {
            out.push(' ');
        }
        let bare = part.trim_matches(|c| c == '"' || c == '\'');
        let lower = bare.to_ascii_lowercase();
        if after_flag && !bare.is_empty() {
            out.push_str("[redacted]");
            after_flag = false;
            continue;
        }
        if SECRET_FLAGS.contains(&lower.as_str()) {
            after_flag = true;
            out.push_str(part);
            continue;
        }
        if let Some(cut) = key_value_cut(&lower) {
            out.push_str(&part[..cut + (part.len() - part.trim_start_matches(['"', '\'']).len())]);
            out.push_str("[redacted]");
            continue;
        }
        if bare.len() >= 20 && SECRET_PREFIXES.iter().any(|p| bare.starts_with(p)) {
            out.push_str("[redacted]");
            continue;
        }
        out.push_str(part);
    }
    if out.chars().count() > CMDLINE_MAX {
        out = out.chars().take(CMDLINE_MAX).collect();
        out.push_str("...");
    }
    out
}

/// Where the value begins (just after `=` or `:`) when the argument is `<secret key>=<value>`,
/// including nested assignments like `-p:SigningPassword=x` or `--env=GITHUB_TOKEN=x`.
fn key_value_cut(lower: &str) -> Option<usize> {
    if lower.contains("://") {
        return None;
    }
    let mut start = 0usize;
    for (idx, ch) in lower.char_indices() {
        if ch == '=' || ch == ':' {
            let key = lower[start..idx].trim_start_matches(['-', '/']);
            let tail = &lower[idx + 1..];
            if !tail.is_empty() && tail != "[redacted]" && SECRET_KEYS.iter().any(|k| key.ends_with(k)) {
                return Some(idx + 1);
            }
            start = idx + 1;
        } else if ch == ',' || ch == ';' {
            start = idx + 1;
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn iso_reads_filetime() {
        assert_eq!(iso(UNIX_EPOCH_TICKS), "1970-01-01T00:00:00.000Z");
        // 2026-10-17T08:30:00.123Z
        let t = UNIX_EPOCH_TICKS + (1_792_225_800 * 1000 + 123) * 10_000;
        assert_eq!(iso(t), "2026-10-17T08:30:00.123Z");
        let leap = UNIX_EPOCH_TICKS + 951_782_400 * TICKS_PER_SEC; // 2000-02-29
        assert_eq!(&iso(leap)[..10], "2000-02-29");
    }

    #[test]
    fn js_escapes() {
        assert_eq!(js("a\"b\\c\n\u{1}"), "\"a\\\"b\\\\c\\n\\u0001\"");
        assert_eq!(js_opt(None), "null");
    }

    #[test]
    fn redact_masks_secrets_and_keeps_the_rest() {
        assert_eq!(redact("git.exe -C repo status"), "git.exe -C repo status");
        assert_eq!(
            redact("tool --token abc123 next"),
            "tool --token [redacted] next"
        );
        assert_eq!(
            redact("tool --password=hunter2 x"),
            "tool --password=[redacted] x"
        );
        assert_eq!(redact("tool API_KEY:zzz"), "tool API_KEY:[redacted]");
        assert_eq!(
            redact("curl -H sk-abcdefghijklmnopqrstuv"),
            "curl -H [redacted]"
        );
        assert_eq!(redact("tar.exe -xf a.tar"), "tar.exe -xf a.tar");
        assert_eq!(redact("x \"--token\" \"q\""), "x \"--token\" [redacted]");
        let long = "a".repeat(CMDLINE_MAX + 10);
        assert_eq!(redact(&long).chars().count(), CMDLINE_MAX + 3);
    }
}
