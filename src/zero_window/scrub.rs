//! Command-line scrubbing for alert records: the recorder's credential redaction plus URL credentials,
//! authorization schemes and encoded shell payloads, cut to a fixed alert length.

use crate::record::redact;

/// Alert command lines are kept to this many characters.
pub const ALERT_CMDLINE_MAX: usize = 1024;
const MASK: &str = "[redacted]";

/// Words after which the next argument is a credential (an `Authorization:` header value, for example).
const SCHEME_WORDS: [&str; 2] = ["bearer", "basic"];
/// PowerShell encoded-command parameters: the payload is opaque and can carry credentials.
const ENCODED_FLAGS: [&str; 6] = [
    "-encodedcommand",
    "-enc",
    "-ec",
    "/encodedcommand",
    "/enc",
    "/ec",
];
/// Additional argument names whose value is a credential, beyond the recorder's redaction rules.
const EXTRA_KEYS: [&str; 8] = [
    "credential",
    "credentials",
    "private_key",
    "private-key",
    "access_key",
    "access-key",
    "client_secret",
    "sig",
];
/// URL query/fragment parameters whose value is a credential.
const QUERY_KEYS: [&str; 17] = [
    "token",
    "access_token",
    "refresh_token",
    "id_token",
    "password",
    "passwd",
    "secret",
    "client_secret",
    "apikey",
    "api_key",
    "key",
    "sig",
    "x-amz-signature",
    "x-amz-security-token",
    "x-amz-credential",
    "x-goog-signature",
    "x-goog-credential",
];

fn is_powershell_cmdline(cmdline: &str) -> bool {
    let Some(first) = cmdline.split(' ').find(|s| !s.is_empty()) else {
        return false;
    };
    let bare = first.trim_matches(|c| c == '"' || c == '\'').to_ascii_lowercase();
    let base = bare.rsplit(['/', '\\']).next().unwrap_or(&bare);
    let stem = base.strip_suffix(".exe").unwrap_or(base);
    matches!(stem, "powershell" | "pwsh")
}

/// Matches PowerShell `-EncodedCommand` parameter aliases and prefixes (`-ec`, `-enc`, ...,
/// `-encodedcommand`, plus `-e`/`-en` on PowerShell command lines and `/` forms).
fn is_encoded_flag(lower: &str, powershell: bool) -> bool {
    let Some(name) = lower.strip_prefix('-').or_else(|| lower.strip_prefix('/')) else {
        return false;
    };
    if name == "ec" {
        return true;
    }
    if name.len() >= 3 && "encodedcommand".starts_with(name) {
        return true;
    }
    powershell && !name.is_empty() && "encodedcommand".starts_with(name)
}

/// Inline encoded-command argument (`-enc:BASE64` or `-EncodedCommand=BASE64`).
fn encoded_inline_cut(lower: &str, powershell: bool) -> Option<usize> {
    let sep = lower.find(['=', ':'])?;
    let flag = &lower[..sep];
    let tail = &lower[sep + 1..];
    (!tail.is_empty() && tail != MASK && is_encoded_flag(flag, powershell)).then_some(sep + 1)
}

/// A command line as an alert carries it. Every rule of [`redact`] applies, and additionally:
/// URL user information and credential query/fragment parameters, the value after `Bearer`/`Basic`,
/// PowerShell `-EncodedCommand` payloads and a few more credential-named `key=value` arguments
/// become `[redacted]`. The result is cut at [`ALERT_CMDLINE_MAX`] characters. Scrubbing an
/// already scrubbed line returns it unchanged.
pub fn scrub(cmdline: &str) -> String {
    let powershell = is_powershell_cmdline(cmdline);
    let mut out = String::with_capacity(cmdline.len().min(ALERT_CMDLINE_MAX));
    let mut mask_next = false;
    for (i, part) in cmdline.split(' ').enumerate() {
        if i > 0 {
            out.push(' ');
        }
        let bare = part.trim_matches(|c| c == '"' || c == '\'');
        let lower = bare.to_ascii_lowercase();
        if mask_next && !bare.is_empty() {
            // Surrounding quotes stay, so the rest of the line still reads as it was given.
            let lead = part.len() - part.trim_start_matches(['"', '\'']).len();
            let trail = part.len() - part.trim_end_matches(['"', '\'']).len();
            out.push_str(&part[..lead]);
            out.push_str(MASK);
            out.push_str(&part[part.len() - trail..]);
            mask_next = false;
            continue;
        }
        if SCHEME_WORDS.contains(&lower.as_str())
            || ENCODED_FLAGS.contains(&lower.as_str())
            || is_encoded_flag(&lower, powershell)
        {
            mask_next = true;
            out.push_str(part);
            continue;
        }
        if let Some(cut) = encoded_inline_cut(&lower, powershell) {
            let lead = part.len() - part.trim_start_matches(['"', '\'']).len();
            let trail = part.len() - part.trim_end_matches(['"', '\'']).len();
            out.push_str(&part[..lead + cut]);
            out.push_str(MASK);
            out.push_str(&part[part.len() - trail..]);
            continue;
        }
        if let Some(cut) = extra_key_cut(&lower) {
            let lead = part.len() - part.trim_start_matches(['"', '\'']).len();
            out.push_str(&part[..lead + cut]);
            out.push_str(MASK);
            continue;
        }
        out.push_str(&scrub_url(part));
    }
    let mut out = redact(&out);
    if out.chars().count() > ALERT_CMDLINE_MAX {
        out = out.chars().take(ALERT_CMDLINE_MAX).collect();
        out.push_str("...");
    }
    out
}

/// Where the value begins in `<extra key>=<value>` (including nested `-p:Key=Val` / `--env=Key=Val`).
fn extra_key_cut(lower: &str) -> Option<usize> {
    if lower.contains("://") {
        return None;
    }
    let mut start = 0usize;
    for (idx, ch) in lower.char_indices() {
        if ch == '=' || ch == ':' {
            let key = lower[start..idx].trim_start_matches(['-', '/']);
            let tail = &lower[idx + 1..];
            if !tail.is_empty() && tail != MASK && EXTRA_KEYS.contains(&key) {
                return Some(idx + 1);
            }
            start = idx + 1;
        } else if ch == ',' || ch == ';' {
            start = idx + 1;
        }
    }
    None
}

/// Masks `user:password@` and credential query/fragment values in every `scheme://` URL inside one argument.
fn scrub_url(part: &str) -> String {
    if !part.contains("://") {
        return part.to_owned();
    }
    let mut out = String::with_capacity(part.len());
    let mut cursor = 0usize;
    while let Some(rel) = part[cursor..].find("://") {
        let authority_start = cursor + rel + 3;
        out.push_str(&part[cursor..authority_start]);
        let rest = &part[authority_start..];
        let url_end = rest
            .find(['"', '\'', ',', ';'])
            .unwrap_or(rest.len());
        let url_body = &rest[..url_end];
        let authority_len = url_body.find(['/', '?', '#']).unwrap_or(url_body.len());
        let authority = &url_body[..authority_len];
        match authority.rfind('@') {
            Some(at) if &authority[..at] != MASK => {
                out.push_str(MASK);
                out.push_str(&authority[at..]);
            }
            _ => out.push_str(authority),
        }
        let tail = &url_body[authority_len..];
        let (before_frag, frag) = match tail.find('#') {
            Some(h) => (&tail[..h], Some(&tail[h + 1..])),
            None => (tail, None),
        };
        match before_frag.find('?') {
            Some(q) => {
                out.push_str(&before_frag[..=q]);
                let params: Vec<String> = before_frag[q + 1..].split('&').map(scrub_param).collect();
                out.push_str(&params.join("&"));
            }
            None => out.push_str(before_frag),
        }
        if let Some(frag) = frag {
            out.push('#');
            let params: Vec<String> = frag.split('&').map(scrub_param).collect();
            out.push_str(&params.join("&"));
        }
        cursor = authority_start + url_end;
    }
    out.push_str(&part[cursor..]);
    out
}

fn scrub_param(param: &str) -> String {
    match param.split_once('=') {
        Some((key, value))
            if !value.is_empty() && QUERY_KEYS.contains(&key.to_ascii_lowercase().as_str()) =>
        {
            format!("{key}={MASK}")
        }
        _ => param.to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keeps_ordinary_command_lines() {
        for line in [
            "cmd.exe /c echo hello",
            "python.exe -I worker.py --jobs 8",
            "git.exe -C repo fetch https://example.invalid/repo.git",
        ] {
            assert_eq!(scrub(line), line);
        }
    }

    #[test]
    fn masks_recorder_rules_too() {
        assert_eq!(
            scrub("tool --token abc123 --password=hunter2 next"),
            "tool --token [redacted] --password=[redacted] next"
        );
        assert_eq!(
            scrub("curl -H ghp_abcdefghijklmnopqrstuvwxyz0123"),
            "curl -H [redacted]"
        );
    }

    #[test]
    fn masks_url_credentials_and_query_secrets() {
        assert_eq!(
            scrub("git clone https://alice:s3cr3t@example.invalid/r.git"),
            "git clone https://[redacted]@example.invalid/r.git"
        );
        assert_eq!(
            scrub("fetch \"https://h.invalid/p?x=1&access_token=abc&sig=zz#frag\""),
            "fetch \"https://h.invalid/p?x=1&access_token=[redacted]&sig=[redacted]#frag\""
        );
        assert_eq!(
            scrub("fetch http://h.invalid/p?page=2"),
            "fetch http://h.invalid/p?page=2"
        );
    }

    #[test]
    fn masks_authorization_schemes_and_encoded_commands() {
        assert_eq!(
            scrub("curl -H \"Authorization: Bearer abc.def.ghi\" http://h.invalid"),
            "curl -H \"Authorization: Bearer [redacted]\" http://h.invalid"
        );
        assert_eq!(
            scrub("pwsh.exe -NoProfile -EncodedCommand SQBFAFgAIAAoAGkAdwByACkA"),
            "pwsh.exe -NoProfile -EncodedCommand [redacted]"
        );
        assert_eq!(
            scrub("powershell -enc ZQBjAGgAbwA="),
            "powershell -enc [redacted]"
        );
    }

    #[test]
    fn masks_extra_credential_keys() {
        assert_eq!(
            scrub("agent --client_secret=xyz --credential:abc --private-key=pem sort-key=name"),
            "agent --client_secret=[redacted] --credential:[redacted] --private-key=[redacted] sort-key=name"
        );
    }

    #[test]
    fn scrubbing_is_idempotent_and_bounded() {
        let once = scrub("x --token a https://u:p@h.invalid/?token=t Bearer b -enc c credential=d");
        assert_eq!(scrub(&once), once);
        let long = format!("tool {}", "a".repeat(ALERT_CMDLINE_MAX * 2));
        assert_eq!(scrub(&long).chars().count(), ALERT_CMDLINE_MAX + 3);
    }
}
