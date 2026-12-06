//! Small helpers shared by every module: random tokens, hashing, text cleaning, iCalendar and vCard line handling.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use rand::RngCore;
use regex::Regex;
use sha2::{Digest, Sha256};
use std::sync::OnceLock;

/// A failure with a stable machine code and a text for the assistant.
#[derive(Clone, PartialEq, Eq)]
pub struct Error {
    pub code: &'static str,
    pub message: String,
}

/// A failure that says what went wrong and gives it a code a client can test.
pub fn coded(code: &'static str, message: impl Into<String>) -> Error {
    Error {
        code,
        message: message.into(),
    }
}

impl Error {
    pub fn as_str(&self) -> &str {
        &self.message
    }
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::fmt::Debug for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Error")
            .field("code", &self.code)
            .field("message", &self.message)
            .finish()
    }
}

impl std::error::Error for Error {}

impl std::ops::Deref for Error {
    type Target = str;

    fn deref(&self) -> &str {
        &self.message
    }
}

impl From<String> for Error {
    fn from(message: String) -> Error {
        Error { code: "error", message }
    }
}

impl From<&str> for Error {
    fn from(message: &str) -> Error {
        Error {
            code: "error",
            message: message.to_string(),
        }
    }
}

impl From<Error> for String {
    fn from(e: Error) -> String {
        e.message
    }
}

/// Result type of everything a tool does: the error text is shown to the assistant, its code to the client.
pub type Res<T> = Result<T, Error>;

pub fn random_bytes<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    rand::rng().fill_bytes(&mut b);
    b
}

/// A network timeout. The default is the given number of seconds; `MAILCP_NET_TIMEOUT` (seconds, may be fractional)
/// replaces every one of them, which is how the tests face a server that never answers.
pub fn net_timeout(default_secs: u64) -> std::time::Duration {
    std::env::var("MAILCP_NET_TIMEOUT")
        .ok()
        .and_then(|v| v.trim().parse::<f64>().ok())
        .filter(|s| *s > 0.0 && *s <= 600.0)
        .map(std::time::Duration::from_secs_f64)
        .unwrap_or(std::time::Duration::from_secs(default_secs))
}

/// The first wait before a new attempt (then three times longer): one second, shorter under `MAILCP_NET_TIMEOUT`.
fn retry_step() -> std::time::Duration {
    if std::env::var("MAILCP_NET_TIMEOUT").is_ok() {
        std::time::Duration::from_millis(100)
    } else {
        std::time::Duration::from_secs(1)
    }
}

/// Whether a failure is the network's and may pass: a server that does not answer, a connection cut. A refused
/// login or a refused request is not, and asking again would change nothing.
pub fn is_transient(e: &str) -> bool {
    let low = e.to_lowercase();
    if low.contains("login refused") || low.contains("only https") {
        return false;
    }
    [
        "cannot reach",
        "cannot send",
        "cannot resolve",
        "timed out",
        "timeout",
        "reset",
        "broken pipe",
        "eof",
        "connection closed",
        "temporarily unavailable",
        "no data",
    ]
    .iter()
    .any(|k| low.contains(k))
}

/// Runs `f` up to `attempts` times while it fails for a reason of the network, waiting longer each time (1 s, 3 s,
/// 9 s...). Only for what can safely be asked again: never a send that the server may have accepted.
pub fn retry_transient<T>(attempts: usize, mut f: impl FnMut() -> Res<T>) -> Res<T> {
    let mut wait = retry_step();
    let mut tries = 0;
    loop {
        tries += 1;
        match f() {
            Err(e) if tries < attempts && is_transient(&e) => {
                std::thread::sleep(wait);
                wait *= 3;
            }
            Err(e) if tries > 1 => return Err(format!("{e} (after {tries} attempts)").into()),
            other => return other,
        }
    }
}

/// An unguessable URL-safe token of 256 bits.
pub fn token() -> String {
    URL_SAFE_NO_PAD.encode(random_bytes::<32>())
}

pub fn sha256_hex(s: &str) -> String {
    Sha256::digest(s.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

pub fn uuid4() -> String {
    let mut b = random_bytes::<16>();
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    let h: String = b.iter().map(|x| format!("{x:02x}")).collect();
    format!(
        "{}-{}-{}-{}-{}",
        &h[0..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..32]
    )
}

fn re(cell: &'static OnceLock<Regex>, pattern: &str) -> &'static Regex {
    cell.get_or_init(|| {
        // The patterns are constants of this file, checked by the tests.
        Regex::new(pattern).unwrap_or_else(|e| panic!("bad pattern {pattern}: {e}"))
    })
}

pub fn unescape_html(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(i) = rest.find('&') {
        out.push_str(&rest[..i]);
        rest = &rest[i..];
        if let Some(j) = rest.find(';').filter(|j| *j <= 10) {
            let name = &rest[1..j];
            let rep = match name {
                "amp" => Some('&'),
                "lt" => Some('<'),
                "gt" => Some('>'),
                "quot" => Some('"'),
                "apos" => Some('\''),
                "nbsp" => Some(' '),
                _ => name
                    .strip_prefix('#')
                    .and_then(|n| {
                        n.strip_prefix(['x', 'X'])
                            .map_or_else(|| n.parse::<u32>().ok(), |h| u32::from_str_radix(h, 16).ok())
                    })
                    .and_then(char::from_u32),
            };
            if let Some(c) = rep {
                out.push(c);
                rest = &rest[j + 1..];
                continue;
            }
        }
        out.push('&');
        rest = &rest[1..];
    }
    out.push_str(rest);
    out
}

/// Text that came from outside (a mail, a calendar, a contact), made harmless before a model reads it:
/// HTML removed (block tags keep their line breaks), entities decoded, control and bidirectional characters
/// dropped, length bounded.
pub fn clean_text(t: &str, max: usize) -> String {
    static BLOCK: OnceLock<Regex> = OnceLock::new();
    static SCRIPT: OnceLock<Regex> = OnceLock::new();
    static TAG: OnceLock<Regex> = OnceLock::new();
    static CTRL: OnceLock<Regex> = OnceLock::new();
    static BLANKS: OnceLock<Regex> = OnceLock::new();
    let t = t.replace("<!--", "‹!--").replace("-->", "--›");
    let t = re(&BLOCK, r"(?i)<\s*(br|/p|/div|/li|/h[1-6])\b[^>]*>").replace_all(&t, "\n");
    let t = re(&SCRIPT, r"(?is)<(script|style)\b.*?</(script|style)\s*>").replace_all(&t, "");
    let t = re(&TAG, r"<[^>]*>").replace_all(&t, "");
    let t = unescape_html(&t).replace("\r\n", "\n").replace('\r', "\n");
    let t = re(
        &CTRL,
        "[\u{0}-\u{8}\u{b}-\u{1f}\u{7f}-\u{9f}\u{200b}-\u{200f}\u{202a}-\u{202e}\u{2066}-\u{2069}\u{feff}]",
    )
    .replace_all(&t, "");
    let t = re(&BLANKS, r"\n{3,}").replace_all(&t, "\n\n");
    let t = t.trim();
    truncate(t, max)
}

/// The text of a mail body: control and bidirectional characters dropped, blank runs collapsed, length bounded.
/// Angle brackets are kept (a plain text mail writes its links as `<https://…>`).
pub fn plain_text(t: &str, max: usize) -> String {
    static CTRL: OnceLock<Regex> = OnceLock::new();
    static BLANKS: OnceLock<Regex> = OnceLock::new();
    let t = t.replace("\r\n", "\n").replace('\r', "\n");
    let t = re(
        &CTRL,
        "[\u{0}-\u{8}\u{b}-\u{1f}\u{7f}-\u{9f}\u{200b}-\u{200f}\u{202a}-\u{202e}\u{2066}-\u{2069}\u{feff}]",
    )
    .replace_all(&t, "");
    let t = re(&BLANKS, r"\n{3,}").replace_all(&t, "\n\n");
    truncate(t.trim(), max)
}

/// A mail body without what it quotes: the quoted lines (`>`), the reply header ("On … wrote:", "Le … a écrit :",
/// "-----Original Message-----", "De : … Envoyé : …") and everything after it.
pub fn without_quoted(body: &str) -> String {
    static CUT: OnceLock<Regex> = OnceLock::new();
    static HEADER: OnceLock<Regex> = OnceLock::new();
    let cut = re(
        &CUT,
        r"(?i)^\s*(on .{0,200}wrote\s*:|le .{0,200}a écrit\s*:|-{2,}\s*(original message|message d'origine|forwarded message|message transféré)\s*-*|_{10,})\s*$",
    );
    let header = re(&HEADER, r"(?i)^\s*(from|de)\s*:");
    let body = body.replace("\r\n", "\n").replace('\r', "\n");
    let lines: Vec<&str> = body.lines().map(str::trim_end).collect();
    let mut kept: Vec<&str> = Vec::new();
    for (i, l) in lines.iter().enumerate() {
        // A "From:" or "De :" line followed by "Sent:", "Date:", "Envoyé :", "To:"… opens a quoted header block.
        let block = header.is_match(l)
            && lines.get(i + 1).is_some_and(|n| {
                let n = n.trim_start().to_lowercase();
                ["sent", "date", "envoyé", "to", "à", "subject", "objet"]
                    .iter()
                    .any(|k| n.starts_with(&format!("{k}:")) || n.starts_with(&format!("{k} :")))
            });
        if cut.is_match(l) || block {
            break;
        }
        if !l.trim_start().starts_with('>') {
            kept.push(l);
        }
    }
    kept.join("\n").trim().to_string()
}

/// One line of at most `max` characters: the start of a text, quoted history left out, spaces collapsed.
pub fn preview(body: &str, max: usize) -> String {
    let flat = without_quoted(body).split_whitespace().collect::<Vec<_>>().join(" ");
    if flat.chars().count() > max {
        let cut: String = flat.chars().take(max).collect();
        format!("{}…", cut.trim_end())
    } else {
        flat
    }
}

/// Invisible formatting characters (Unicode category Cf) that can disguise text: soft hyphen, Arabic marks, the
/// zero-width and directional controls (U+200B-U+200F, U+202A-U+202E, U+2060-U+206F), the byte order mark, the
/// interlinear annotation marks, and the tag characters.
fn is_format_char(c: char) -> bool {
    matches!(c,
        '\u{ad}' | '\u{600}'..='\u{605}' | '\u{61c}' | '\u{6dd}' | '\u{70f}' | '\u{890}'..='\u{891}' | '\u{8e2}'
        | '\u{180e}' | '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{2064}'
        | '\u{2066}'..='\u{206f}' | '\u{feff}' | '\u{fff9}'..='\u{fffb}' | '\u{110bd}' | '\u{110cd}'
        | '\u{13430}'..='\u{1343f}' | '\u{1bca0}'..='\u{1bca3}' | '\u{1d173}'..='\u{1d17a}' | '\u{e0001}'
        | '\u{e0020}'..='\u{e007f}')
}

/// The text without its invisible formatting characters (tag characters, zero-width and directional marks, soft hyphen...:
/// see `is_format_char`), which can carry hidden instructions or disguise a word. Line breaks and spaces are kept.
pub fn without_format_chars(t: &str) -> String {
    t.chars().filter(|c| !is_format_char(*c)).collect()
}

/// A name given by a remote client, made safe to store, show and log: control characters (line breaks included), the
/// Unicode line and paragraph separators and the invisible formatting characters (right-to-left override, zero-width
/// characters...) are removed, spaces are trimmed, and it is cut at `max` characters.
pub fn clean_name(name: &str, max: usize) -> String {
    let kept: String = name
        .chars()
        .filter(|c| !c.is_control() && !matches!(c, '\u{2028}' | '\u{2029}') && !is_format_char(*c))
        .collect();
    let cut: String = kept.trim().chars().take(max).collect();
    cut.trim_end().to_string()
}

/// At most `max` characters, then " (truncated)".
pub fn truncate(t: &str, max: usize) -> String {
    if t.chars().count() > max {
        let cut: String = t.chars().take(max).collect();
        format!("{cut} (truncated)")
    } else {
        t.to_string()
    }
}

// ---- iCalendar and vCard lines (RFC 5545 and 6350) ----

/// Joins the folded lines of a calendar or card object and normalises line ends to "\n".
pub fn unfold(s: &str) -> String {
    static FOLD: OnceLock<Regex> = OnceLock::new();
    re(&FOLD, r"\r?\n[ \t]").replace_all(s, "").replace("\r\n", "\n")
}

/// Folds a content line at 75 bytes, never inside a UTF-8 sequence.
pub fn fold(line: &str) -> String {
    let mut b = line.as_bytes();
    let mut out: Vec<String> = Vec::new();
    let mut first = true;
    loop {
        let limit = if first { 75 } else { 74 };
        if b.len() <= limit {
            out.push(String::from_utf8_lossy(b).into_owned());
            break;
        }
        let mut cut = limit;
        while cut > 0 && (b[cut] & 0xC0) == 0x80 {
            cut -= 1;
        }
        out.push(String::from_utf8_lossy(&b[..cut]).into_owned());
        b = &b[cut..];
        first = false;
    }
    out.join("\r\n ")
}

pub fn fold_all(lines: &[String]) -> String {
    let mut s = lines.iter().map(|l| fold(l)).collect::<Vec<_>>().join("\r\n");
    s.push_str("\r\n");
    s
}

/// Escapes a text value for a content line.
pub fn escape_text(t: &str) -> String {
    t.replace('\\', "\\\\")
        .replace("\r\n", "\\n")
        .replace('\n', "\\n")
        .replace(',', "\\,")
        .replace(';', "\\;")
}

/// The reverse: `\n`, `\,`, `\;` and `\\` become the characters they code.
pub fn unescape_text(v: &str) -> String {
    let mut out = String::with_capacity(v.len());
    let mut it = v.chars();
    while let Some(c) = it.next() {
        if c == '\\' {
            match it.next() {
                Some('n' | 'N') => out.push('\n'),
                Some(o) => out.push(o),
                None => out.push('\\'),
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// The property name of a content line, upper-cased, without parameters or group prefix.
pub fn prop_name(line: &str) -> String {
    let head = line.split([';', ':']).next().unwrap_or("");
    let head = head.rsplit('.').next().unwrap_or(head);
    head.to_ascii_uppercase()
}

/// Values of every line of a property in an unfolded object (parameters are dropped, text unescaped).
pub fn fields(obj: &str, name: &str) -> Vec<String> {
    obj.split('\n')
        .filter(|l| prop_name(l) == name)
        .filter_map(|l| l.split_once(':').map(|(_, v)| unescape_text(v.trim_end_matches('\r'))))
        .collect()
}

/// The relations of a card (vCard RELATED or X-RELATED): (type, kind, value) where kind is "name" for a text value,
/// "uid" for a `urn:uuid:` reference (the value is the bare uid) and "uri" for any other URI. A line without a type
/// is `other`. The writers use X-RELATED: mailbox.org (Open-Xchange) drops the standard RELATED property when it
/// stores a card, but keeps X- properties.
pub fn related_of(obj: &str) -> Vec<(String, &'static str, String)> {
    let mut out = Vec::new();
    for l in obj.split('\n').filter(|l| {
        let n = prop_name(l);
        n == "RELATED" || n == "X-RELATED"
    }) {
        let Some((head, value)) = l.split_once(':') else {
            continue;
        };
        let value = value.trim_end_matches('\r').trim();
        if value.is_empty() {
            continue;
        }
        let params: Vec<(String, String)> = head
            .split(';')
            .skip(1)
            .filter_map(|p| {
                p.split_once('=')
                    .map(|(k, v)| (k.trim().to_ascii_uppercase(), v.trim().trim_matches('"').to_string()))
            })
            .collect();
        let get = |k: &str| {
            params
                .iter()
                .filter(|(n, _)| n == k)
                .map(|(_, v)| v.as_str())
                .collect::<Vec<_>>()
        };
        let kind = get("TYPE")
            .iter()
            .flat_map(|t| t.split(','))
            .map(|t| t.trim().to_lowercase())
            .find(|t| !t.is_empty())
            .unwrap_or_else(|| "other".into());
        let is_text = get("VALUE").iter().any(|v| v.eq_ignore_ascii_case("text"));
        let (how, v) = if is_text {
            ("name", unescape_text(value))
        } else if let Some(id) = value.strip_prefix("urn:uuid:") {
            ("uid", id.to_string())
        } else if value.contains(':') {
            ("uri", value.to_string())
        } else {
            ("name", unescape_text(value))
        };
        out.push((kind, how, v));
    }
    out
}

/// The raw value (no unescaping) and the parameters part of the first line of a property.
pub fn field_raw(obj: &str, name: &str) -> Option<(String, String)> {
    obj.split('\n').find(|l| prop_name(l) == name).and_then(|l| {
        l.split_once(':').map(|(k, v)| {
            (
                k.split_once(';').map(|(_, p)| p).unwrap_or("").to_string(),
                v.trim_end_matches('\r').to_string(),
            )
        })
    })
}

pub fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// Decodes `application/x-www-form-urlencoded` data or a query string.
pub fn form(s: &str) -> std::collections::HashMap<String, String> {
    s.split('&')
        .filter(|p| !p.is_empty())
        .map(|p| {
            let (k, v) = p.split_once('=').unwrap_or((p, ""));
            (percent_decode(k), percent_decode(v))
        })
        .collect()
}

pub fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'+' => out.push(b' '),
            b'%' if i + 2 < b.len() => {
                let h = std::str::from_utf8(&b[i + 1..i + 3])
                    .ok()
                    .and_then(|h| u8::from_str_radix(h, 16).ok());
                if let Some(v) = h {
                    out.push(v);
                    i += 2;
                } else {
                    out.push(b'%');
                }
            }
            c => out.push(c),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

pub fn percent_encode(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

pub fn html_escape(s: &str) -> String {
    xml_escape(s).replace('\'', "&#39;")
}

/// Writes `body` to `path` so that a crash leaves either the old file or the new one, never a part of it: a private
/// (0600) sibling file, written and synced, renamed over `path`, then the directory synced so the rename survives.
pub fn write_private_atomic(path: &std::path::Path, body: &[u8]) -> Res<()> {
    use std::io::Write;
    let mut name = path.file_name().map(|n| n.to_os_string()).unwrap_or_default();
    name.push(".tmp");
    let tmp = path.with_file_name(name);
    let fail = |e: std::io::Error| format!("cannot write {}: {e}", path.display());
    // A leftover from a crash could have wider permissions, which a reopen would keep: start from a new file.
    let _ = std::fs::remove_file(&tmp);
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(&tmp).map_err(fail)?;
    f.write_all(body).map_err(fail)?;
    f.sync_all().map_err(fail)?;
    drop(f);
    std::fs::rename(&tmp, path).map_err(fail)?;
    #[cfg(unix)]
    if let Some(dir) = path.parent() {
        let dir = if dir.as_os_str().is_empty() {
            std::path::Path::new(".")
        } else {
            dir
        };
        // The file is already in place: a directory that cannot be synced
        // (some file systems refuse it) must not turn a done write into an error.
        let _ = std::fs::File::open(dir).and_then(|d| d.sync_all());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cleans_html_and_controls() {
        let t = clean_text("<p>Hello&nbsp;<b>you</b></p><script>x()</script>\u{202e}ok", 100);
        assert_eq!(t, "Hello you\nok");
    }

    #[test]
    fn truncates() {
        assert_eq!(truncate("abcdef", 3), "abc (truncated)");
    }

    #[test]
    fn folds_and_unfolds() {
        let long = format!("NOTE:{}", "é".repeat(80));
        let folded = fold(&long);
        assert!(folded.split("\r\n").all(|l| l.len() <= 75));
        assert_eq!(unfold(&folded), long);
    }

    #[test]
    fn escapes_round_trip() {
        let t = "a,b;c\\d\ne";
        assert_eq!(unescape_text(&escape_text(t)), t);
    }

    #[test]
    fn reads_fields() {
        let o = "BEGIN:VCARD\nitem1.EMAIL;TYPE=INTERNET:a@x.org\nFN:Ada\\, L\nEND:VCARD";
        assert_eq!(fields(o, "EMAIL"), vec!["a@x.org"]);
        assert_eq!(fields(o, "FN"), vec!["Ada, L"]);
    }

    #[test]
    fn decodes_forms() {
        let f = form("a=b%20c&d=e+f&g=%C3%A9");
        assert_eq!(f["a"], "b c");
        assert_eq!(f["d"], "e f");
        assert_eq!(f["g"], "é");
    }

    #[test]
    fn uuid_shape() {
        let u = uuid4();
        assert_eq!(u.len(), 36);
        assert_eq!(&u[14..15], "4");
    }

    #[test]
    fn a_client_name_loses_control_characters_and_is_cut() {
        assert_eq!(
            clean_name("  Claude\r\nFAKE: line\t\u{0}x\u{2028}y ", 80),
            "ClaudeFAKE: linexy"
        );
        assert_eq!(clean_name(&"a".repeat(500), 80).chars().count(), 80);
        assert_eq!(clean_name("\n\r", 80), "");
        // Right-to-left override, zero-width space and joiner, byte order mark, soft hyphen, tag character.
        assert_eq!(
            clean_name("Cla\u{202e}ude\u{200b}\u{200d}\u{feff}\u{ad}\u{e0041}", 80),
            "Claude"
        );
        assert_eq!(clean_name("Écriture", 3), "Écr");
    }

    #[test]
    fn the_docs_sit_on_their_own_functions() {
        let src = include_str!("util.rs");
        let doc = "/// At most `max` characters, then \" (truncated)\".\npub fn truncate(";
        assert!(src.contains(doc));
    }

    #[test]
    fn quoted_history_and_signature_are_cut() {
        let body =
            "Thanks, see you at 10.\n\n> old line\n\nOn Mon, 1 Jan 2026, Bob <bob@example.com> wrote:\n> earlier\nmore";
        assert_eq!(without_quoted(body), "Thanks, see you at 10.");
        let fr = "Oui.\n\nLe lun. 1 janv. 2026 à 10:00, Bob <bob@example.com> a écrit :\n> avant";
        assert_eq!(without_quoted(fr), "Oui.");
        // The signature stays: it carries phone numbers.
        assert_eq!(
            without_quoted("Hello\n-- \nAnn, example.com"),
            "Hello\n--\nAnn, example.com"
        );
        let outlook = "Ok\n\nDe : Bob\nEnvoyé : lundi\nObjet : x\n\nancien";
        assert_eq!(without_quoted(outlook), "Ok");
        let orig = "Ok\n-----Original Message-----\nFrom: Bob\nold";
        assert_eq!(without_quoted(orig), "Ok");
        // A sentence that merely starts with "From" or "Le" is kept.
        assert_eq!(
            without_quoted("From now on I work Mondays.\nLe point est clair."),
            "From now on I work Mondays.\nLe point est clair."
        );
    }

    #[test]
    fn a_preview_is_one_short_line() {
        let p = preview("Line one\n\n   line   two is long enough", 12);
        assert_eq!(p, "Line one lin…");
        assert_eq!(preview("short", 50), "short");
    }

    #[test]
    fn only_a_failure_of_the_network_is_asked_again_and_the_waits_grow() {
        assert!(is_transient("cannot reach imap.example.com:993: connection timed out"));
        assert!(!is_transient("login refused by imap.example.com: bad password"));
        assert!(!is_transient("`uid` is required"));
        let mut calls = 0;
        let r: Res<u8> = retry_transient(3, || {
            calls += 1;
            if calls < 3 {
                Err("cannot reach x: timed out".into())
            } else {
                Ok(7)
            }
        });
        assert_eq!(r, Ok(7));
        let mut calls = 0;
        let r: Res<u8> = retry_transient(3, || {
            calls += 1;
            Err("login refused by x".into())
        });
        assert_eq!((calls, r), (1, Err("login refused by x".into())));
        let mut calls = 0;
        let e = retry_transient::<u8>(2, || {
            calls += 1;
            Err("read timed out".into())
        })
        .expect_err("gives up");
        assert!(calls == 2 && e.contains("after 2 attempts"), "{calls} {e}");
    }
}
