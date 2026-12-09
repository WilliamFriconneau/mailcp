//! Files uploaded over HTTP to be attached to a mail later: `POST <mcp address>/attachments` with the same bearer token
//! as the MCP endpoint, then the id that comes back goes in `attachment_ids` of send_mail, reply_mail, forward_mail or
//! create_draft. A file is kept under a random id (the name the client gave is only written in a small sidecar),
//! belongs to the person who uploaded it, can be used once and is deleted after 24 hours at the latest.

use crate::app::App;
use crate::http::{Req, Resp};
use crate::state::now;
use crate::util::{self, Error, Res, coded};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::path::{Path, PathBuf};

/// The most a file may hold, in bytes.
pub const MAX_FILE: usize = 25 * 1024 * 1024;
/// What the multipart framing may add to the file in a request.
pub const MAX_OVERHEAD: usize = 64 * 1024;
/// How long an id stays valid, in seconds.
pub const TTL: i64 = 24 * 3600;
/// Files one person may keep waiting.
const MAX_PENDING: usize = 20;
/// Ids one call may use.
pub const MAX_IDS: usize = 10;
/// How long an upload link stays valid, in seconds.
pub const LINK_TTL: i64 = 15 * 60;

/// A one-time upload link: for an assistant that reaches the MCP endpoint through OAuth and so has no token to give curl.
#[derive(Serialize, Deserialize)]
struct Ticket {
    person: String,
    expires: i64,
}

/// The shape of an upload link secret, checked before a body is read.
pub fn looks_like_ticket(t: &str) -> bool {
    valid_id(t)
}

fn ticket_path(dir: &Path, t: &str) -> PathBuf {
    dir.join(format!("{t}.ticket"))
}

/// A new upload link secret for `person`, and when it expires.
pub fn new_ticket(dir: &Path, person: &str) -> Res<(String, i64)> {
    std::fs::create_dir_all(dir).map_err(|e| format!("cannot keep the link: {e}"))?;
    sweep(dir);
    let t = new_id();
    let expires = now() + LINK_TTL;
    let body = serde_json::to_vec(&Ticket {
        person: person.to_string(),
        expires,
    })
    .map_err(|e| e.to_string())?;
    util::write_private_atomic(&ticket_path(dir, &t), &body)?;
    Ok((t, expires))
}

/// The person of a valid link, which is used up whatever happens next. None when unknown, expired or used.
fn take_ticket(dir: &Path, t: &str) -> Option<String> {
    if !valid_id(t) {
        return None;
    }
    let taken = dir.join(format!("{t}.ticket.used"));
    // Only one taker wins the rename.
    std::fs::rename(ticket_path(dir, t), &taken).ok()?;
    let ticket: Option<Ticket> = std::fs::read(&taken).ok().and_then(|b| serde_json::from_slice(&b).ok());
    let _ = std::fs::remove_file(&taken);
    ticket.filter(|k| k.expires > now()).map(|k| k.person)
}

#[derive(Serialize, Deserialize, Clone, Debug)]
struct Meta {
    person: String,
    filename: String,
    content_type: String,
    size: usize,
    expires: i64,
}

/// What an upload gave back.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stored {
    pub id: String,
    pub filename: String,
    pub size: usize,
    pub content_type: String,
    pub expires: i64,
}

/// The folder of the uploads, inside the data directory.
pub fn dir_of(data_dir: &Path) -> PathBuf {
    data_dir.join("uploads")
}

/// An id is 24 random bytes in lowercase hexadecimal: nothing else is ever turned into a path.
fn valid_id(id: &str) -> bool {
    id.len() == 48 && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn new_id() -> String {
    util::random_bytes::<24>().iter().map(|b| format!("{b:02x}")).collect()
}

fn meta_path(dir: &Path, id: &str) -> PathBuf {
    dir.join(format!("{id}.json"))
}

fn claim_path(dir: &Path, id: &str) -> PathBuf {
    dir.join(format!("{id}.claim"))
}

fn data_path(dir: &Path, id: &str) -> PathBuf {
    dir.join(format!("{id}.bin"))
}

/// The temporary file a write leaves behind until it is renamed in place.
fn tmp_of(p: &Path) -> PathBuf {
    let mut name = p.file_name().map(|n| n.to_os_string()).unwrap_or_default();
    name.push(".tmp");
    p.with_file_name(name)
}

fn remove_all(dir: &Path, id: &str) {
    for p in [meta_path(dir, id), claim_path(dir, id), data_path(dir, id)] {
        let _ = std::fs::remove_file(tmp_of(&p));
        let _ = std::fs::remove_file(p);
    }
}

fn read_meta(path: &Path) -> Option<Meta> {
    serde_json::from_slice(&std::fs::read(path).ok()?).ok()
}

/// A file name the client gave, made safe: no folder part, no control or invisible characters, at most 120 characters
/// (the extension is kept), never empty.
pub fn sanitize_filename(raw: &str) -> String {
    let base = raw.rsplit(['/', '\\']).next().unwrap_or("");
    let cleaned = util::clean_name(base, 4096);
    let cleaned: String = cleaned
        .chars()
        .map(|c| {
            if matches!(c, '"' | '<' | '>' | ':' | '|' | '?' | '*') {
                '_'
            } else {
                c
            }
        })
        .collect();
    let cleaned = cleaned
        .trim_matches(|c: char| c == '.' || c.is_whitespace())
        .to_string();
    if cleaned.is_empty() {
        return "attachment".into();
    }
    if cleaned.chars().count() <= 120 {
        return cleaned;
    }
    let (stem, ext) = match cleaned.rfind('.') {
        Some(i) if cleaned[i..].chars().count() <= 16 => (&cleaned[..i], &cleaned[i..]),
        _ => (cleaned.as_str(), ""),
    };
    let keep = 120 - ext.chars().count();
    format!("{}{ext}", stem.chars().take(keep).collect::<String>())
}

/// The type of a file: from its extension, else from its first bytes, else `application/octet-stream`.
pub fn detect_type(filename: &str, data: &[u8]) -> String {
    let ext = filename
        .rsplit_once('.')
        .map(|(_, e)| e.to_ascii_lowercase())
        .unwrap_or_default();
    let by_ext = match ext.as_str() {
        "pdf" => "application/pdf",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "svg" => "image/svg+xml",
        "txt" | "log" => "text/plain",
        "md" => "text/markdown",
        "csv" => "text/csv",
        "html" | "htm" => "text/html",
        "ics" => "text/calendar",
        "json" => "application/json",
        "xml" => "application/xml",
        "zip" => "application/zip",
        "gz" => "application/gzip",
        "tar" => "application/x-tar",
        "7z" => "application/x-7z-compressed",
        "doc" => "application/msword",
        "docx" => "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        "xls" => "application/vnd.ms-excel",
        "xlsx" => "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        "ppt" => "application/vnd.ms-powerpoint",
        "pptx" => "application/vnd.openxmlformats-officedocument.presentationml.presentation",
        "odt" => "application/vnd.oasis.opendocument.text",
        "ods" => "application/vnd.oasis.opendocument.spreadsheet",
        "odp" => "application/vnd.oasis.opendocument.presentation",
        "mp3" => "audio/mpeg",
        "wav" => "audio/wav",
        "mp4" => "video/mp4",
        _ => "",
    };
    if !by_ext.is_empty() {
        return by_ext.into();
    }
    let magic: &[(&[u8], &str)] = &[
        (b"%PDF-", "application/pdf"),
        (b"\x89PNG\r\n\x1a\n", "image/png"),
        (b"\xff\xd8\xff", "image/jpeg"),
        (b"GIF87a", "image/gif"),
        (b"GIF89a", "image/gif"),
        (b"PK\x03\x04", "application/zip"),
        (b"\x1f\x8b", "application/gzip"),
    ];
    magic
        .iter()
        .find(|(m, _)| data.starts_with(m))
        .map_or("application/octet-stream", |(_, t)| t)
        .into()
}

/// Removes what has expired, and what a crash left without its other half. Never reads a file's content.
pub fn sweep(dir: &Path) {
    let Ok(entries) = std::fs::read_dir(dir) else { return };
    let t = now();
    let mut ids = std::collections::BTreeSet::new();
    for e in entries.flatten() {
        let name = e.file_name().to_string_lossy().into_owned();
        if let Some((id, _)) = name.split_once('.')
            && valid_id(id)
        {
            ids.insert(id.to_string());
        }
    }
    for id in &ids {
        let ticket = ticket_path(dir, id);
        if ticket.exists() {
            let expired = std::fs::read(&ticket)
                .ok()
                .and_then(|b| serde_json::from_slice::<Ticket>(&b).ok())
                .is_none_or(|k| k.expires <= t);
            if expired {
                let _ = std::fs::remove_file(&ticket);
            }
            continue;
        }
        // A link being taken right now is left alone: only a leftover of some minutes goes.
        let used = dir.join(format!("{id}.ticket.used"));
        let old = std::fs::metadata(&used)
            .and_then(|m| m.modified())
            .ok()
            .and_then(|m| m.elapsed().ok())
            .is_some_and(|age| age.as_secs() > 300);
        if old {
            let _ = std::fs::remove_file(&used);
        }
    }
    for id in ids {
        if ticket_path(dir, &id).exists() {
            continue;
        }
        let meta = read_meta(&meta_path(dir, &id)).or_else(|| read_meta(&claim_path(dir, &id)));
        let stale = match meta {
            Some(m) => m.expires <= t,
            // Without a sidecar: an upload being written, or the remains of one. Left an hour, it goes.
            None => {
                let data = data_path(dir, &id);
                std::fs::metadata(&data)
                    .or_else(|_| std::fs::metadata(tmp_of(&data)))
                    .and_then(|m| m.modified())
                    .ok()
                    .and_then(|m| m.elapsed().ok())
                    .is_none_or(|age| age.as_secs() > 3600)
            }
        };
        if stale {
            remove_all(dir, &id);
        }
    }
}

fn pending(dir: &Path, person: &str) -> usize {
    std::fs::read_dir(dir)
        .map(|rd| {
            rd.flatten()
                .filter(|e| e.file_name().to_string_lossy().ends_with(".json"))
                .filter(|e| read_meta(&e.path()).is_some_and(|m| m.person == person))
                .count()
        })
        .unwrap_or(0)
}

/// Keeps a file for `person`. The error carries the HTTP status to answer.
pub fn save(dir: &Path, person: &str, filename: &str, data: &[u8]) -> Result<Stored, (u16, Error)> {
    if data.is_empty() {
        return Err((400, "the file is empty".into()));
    }
    if data.len() > MAX_FILE {
        return Err((
            413,
            coded(
                "attachment_too_big",
                format!("the file is over {} MB", MAX_FILE / 1024 / 1024),
            ),
        ));
    }
    let io = |e: std::io::Error| (500, Error::from(format!("cannot keep the file: {e}")));
    std::fs::create_dir_all(dir).map_err(io)?;
    sweep(dir);
    if pending(dir, person) >= MAX_PENDING {
        return Err((
            429,
            format!("{MAX_PENDING} files are already waiting: send them, or wait for them to expire").into(),
        ));
    }
    let filename = sanitize_filename(filename);
    let id = new_id();
    let meta = Meta {
        person: person.to_string(),
        content_type: detect_type(&filename, data),
        filename,
        size: data.len(),
        expires: now() + TTL,
    };
    // The content first: an id exists only once its sidecar does.
    util::write_private_atomic(&data_path(dir, &id), data).map_err(|e| (500, e))?;
    let side = serde_json::to_vec(&meta).map_err(|e| (500, Error::from(e.to_string())))?;
    if let Err(e) = util::write_private_atomic(&meta_path(dir, &id), &side) {
        remove_all(dir, &id);
        return Err((500, e));
    }
    Ok(Stored {
        id,
        filename: meta.filename,
        size: meta.size,
        content_type: meta.content_type,
        expires: meta.expires,
    })
}

/// A file taken for a send: nobody else can take it until it is `commit`ted (deleted) or dropped (given back).
pub struct Claim {
    dir: PathBuf,
    id: String,
    pub filename: String,
    pub content_type: String,
    pub data: Vec<u8>,
    done: bool,
}

impl Claim {
    /// The send succeeded: the file is deleted for good.
    pub fn commit(mut self) {
        self.done = true;
        remove_all(&self.dir, &self.id);
    }
}

impl Drop for Claim {
    fn drop(&mut self) {
        if !self.done {
            let _ = std::fs::rename(claim_path(&self.dir, &self.id), meta_path(&self.dir, &self.id));
        }
    }
}

/// Takes the file of `id` if it is `person`'s, not expired and not taken. Every refusal says the same thing.
pub fn claim(dir: &Path, person: &str, id: &str) -> Res<Claim> {
    let unknown = || {
        format!(
            "attachment_id `{}` is unknown, expired or already used",
            util::clean_name(id, 60)
        )
    };
    if dir.as_os_str().is_empty() || !valid_id(id) {
        return Err(unknown().into());
    }
    let meta = read_meta(&meta_path(dir, id)).ok_or_else(unknown)?;
    if meta.person != person {
        return Err(unknown().into());
    }
    if meta.expires <= now() {
        remove_all(dir, id);
        return Err(unknown().into());
    }
    // Only one taker wins the rename.
    std::fs::rename(meta_path(dir, id), claim_path(dir, id)).map_err(|_| unknown())?;
    let mut c = Claim {
        dir: dir.to_path_buf(),
        id: id.to_string(),
        filename: meta.filename,
        content_type: meta.content_type,
        data: Vec::new(),
        done: false,
    };
    c.data = std::fs::read(data_path(dir, id)).map_err(|_| unknown())?;
    Ok(c)
}

// ---- the HTTP side -------------------------------------------------------------------------------------------------

/// True for `/attachments` and `/mcp/<person>/attachments`.
pub fn is_upload_path(path: &str) -> bool {
    let p = path.trim_end_matches('/');
    p == "/attachments"
        || p.strip_prefix("/mcp/").is_some_and(|r| {
            r.strip_suffix("/attachments")
                .is_some_and(|n| !n.is_empty() && !n.contains('/'))
        })
}

fn find(hay: &[u8], needle: &[u8], from: usize) -> Option<usize> {
    if needle.is_empty() || from > hay.len() {
        return None;
    }
    hay[from..]
        .windows(needle.len())
        .position(|w| w == needle)
        .map(|i| i + from)
}

/// The value of `key=` in a header such as `form-data; name="file"; filename="a.pdf"`.
fn header_param(header: &str, key: &str) -> Option<String> {
    let low = header.to_ascii_lowercase();
    let mut from = 0;
    while let Some(i) = low[from..].find(key) {
        let at = from + i;
        let before_ok = at == 0 || matches!(low.as_bytes()[at - 1], b';' | b' ' | b'\t');
        let rest = &header[at + key.len()..];
        if before_ok && let Some(v) = rest.trim_start().strip_prefix('=') {
            let v = v.trim_start();
            if let Some(q) = v.strip_prefix('"') {
                let mut out = String::new();
                let mut chars = q.chars();
                while let Some(c) = chars.next() {
                    match c {
                        '\\' => out.extend(chars.next()),
                        '"' => break,
                        c => out.push(c),
                    }
                }
                return Some(out);
            }
            return Some(v.split(';').next().unwrap_or("").trim().to_string());
        }
        from = at + key.len();
    }
    None
}

/// The `file` field of a multipart/form-data body: its file name (if any) and its bytes.
pub fn multipart_file<'a>(content_type: &str, body: &'a [u8]) -> Option<(Option<String>, &'a [u8])> {
    let boundary = header_param(content_type, "boundary").filter(|b| !b.is_empty())?;
    let delim = format!("--{boundary}").into_bytes();
    let mut next = vec![b'\r', b'\n'];
    next.extend_from_slice(&delim);
    let mut p = find(body, &delim, 0)? + delim.len();
    loop {
        if body.get(p..p + 2) == Some(b"--") || p >= body.len() {
            return None;
        }
        if body.get(p..p + 2) != Some(b"\r\n") {
            return None;
        }
        let head_start = p + 2;
        let head_end = find(body, b"\r\n\r\n", head_start)?;
        let head = String::from_utf8_lossy(&body[head_start..head_end]).into_owned();
        let data_start = head_end + 4;
        let end = find(body, &next, data_start)?;
        let disposition = head
            .lines()
            .find(|l| l.to_ascii_lowercase().starts_with("content-disposition:"))
            .unwrap_or("");
        if header_param(disposition, "name").as_deref() == Some("file") {
            return Some((header_param(disposition, "filename"), &body[data_start..end]));
        }
        p = end + next.len();
    }
}

/// Uploads are for the private network: Tailscale marks what comes in through Funnel, from the public internet.
pub const PRIVATE_ONLY: &str = "uploads are taken on the private network only, not through the public address";

pub fn from_funnel(headers: &std::collections::HashMap<String, String>) -> bool {
    headers
        .get("tailscale-funnel-request")
        .is_some_and(|v| !v.trim().is_empty())
}

fn error(status: u16, message: &str) -> Resp {
    Resp::json(status, &json!({"error": message}))
}

/// `POST /attachments` or `POST /mcp/<person>/attachments`: the same bearer token as the MCP endpoint, a
/// multipart/form-data body with one `file` field (or the raw file with an `X-Filename` header).
pub fn handle(app: &App, req: &Req, person: Option<&str>) -> Resp {
    let person = person.map(str::to_lowercase);
    if from_funnel(&req.headers) {
        return error(403, PRIVATE_ONLY);
    }
    if req.method != "POST" {
        return Resp::empty(405).with("Allow", "POST");
    }
    let dir = uploads_dir(app);
    // A one-time link given by the attachment_upload_link tool, or the bearer token of a connection.
    let ticket = req.query.get("ticket").map(String::as_str).unwrap_or("");
    let owner = if !ticket.is_empty() {
        let Some(owner) = take_ticket(&dir, ticket) else {
            return error(
                401,
                "this upload link is unknown, expired or already used: ask attachment_upload_link for a new one",
            );
        };
        if person.as_ref().is_some_and(|p| *p != owner) {
            return error(403, "this link belongs to another person");
        }
        if !app.limits.hit(&format!("upload-link:{owner}"), 120, 3600) {
            return error(429, "too many uploads: try again later");
        }
        owner
    } else {
        let Some(conn) = req.bearer().and_then(|t| app.store.authenticate(&t)) else {
            return error(401, "unauthorized")
                .with("WWW-Authenticate", &crate::mcp::challenge(app, req, person.as_deref()));
        };
        if person.as_ref().is_some_and(|p| *p != conn.person) {
            return error(403, "this connection belongs to another person");
        }
        let r = &conn.rights;
        if !r.areas.iter().any(|a| a == "mail") || r.level() == crate::state::Level::ReadOnly {
            return error(
                403,
                "this connection may not write or send mail: its owner did not grant it",
            );
        }
        if !app.limits.hit(&format!("upload:{}", conn.id), 120, 3600) {
            return error(429, "too many uploads: try again later");
        }
        conn.person
    };
    let ctype = req.header("content-type");
    let (name, data): (Option<String>, &[u8]) = if ctype.to_ascii_lowercase().starts_with("multipart/form-data") {
        match multipart_file(ctype, &req.body) {
            Some(x) => x,
            None => return error(400, "the body needs a multipart field named `file`"),
        }
    } else {
        let n = req.header("x-filename");
        if n.trim().is_empty() {
            return error(
                400,
                "send multipart/form-data with a `file` field, or the raw file with an X-Filename header",
            );
        }
        // Percent-encoded, as a header can only carry ASCII; a `+` stays a `+`.
        (Some(util::percent_decode(&n.replace('+', "%2B"))), &req.body)
    };
    match save(&dir, &owner, name.as_deref().unwrap_or(""), data) {
        Ok(s) => {
            eprintln!("upload by {owner}: {} bytes", s.size);
            let expires = chrono::DateTime::from_timestamp(s.expires, 0)
                .map(|d| d.to_rfc3339_opts(chrono::SecondsFormat::Secs, true))
                .unwrap_or_default();
            Resp::json(
                200,
                &json!({"attachment_id": s.id, "filename": s.filename, "size": s.size,
                        "content_type": s.content_type, "expires_at": expires}),
            )
        }
        Err((status, m)) => error(status, &m),
    }
}

pub fn uploads_dir(app: &App) -> PathBuf {
    dir_of(&app.cfg.data_dir)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http::Origin;
    use crate::state::{Rights, Store};

    fn temp() -> PathBuf {
        std::env::temp_dir().join(format!("mailcp-uploads-{}", util::token()))
    }

    fn app_in(dir: &Path) -> App {
        let mut cfg = crate::config::Config::load(None).expect("config");
        cfg.data_dir = dir.to_path_buf();
        App::new(cfg, Store::open(None).expect("store"))
    }

    fn multipart(boundary: &str, name: &str, filename: &str, data: &[u8]) -> Vec<u8> {
        let mut b = format!(
            "--{boundary}\r\nContent-Disposition: form-data; name=\"note\"\r\n\r\nignored\r\n--{boundary}\r\nContent-Disposition: form-data; name=\"{name}\"; filename=\"{filename}\"\r\nContent-Type: application/octet-stream\r\n\r\n"
        )
        .into_bytes();
        b.extend_from_slice(data);
        b.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
        b
    }

    fn post(path: &str, token: Option<&str>, ctype: &str, body: Vec<u8>, extra: &[(&str, &str)]) -> Req {
        let mut headers = std::collections::HashMap::new();
        headers.insert("content-type".to_string(), ctype.to_string());
        if let Some(t) = token {
            headers.insert("authorization".to_string(), format!("Bearer {t}"));
        }
        for (k, v) in extra {
            headers.insert(k.to_string(), v.to_string());
        }
        Req {
            method: "POST".into(),
            path: path.into(),
            query: Default::default(),
            headers,
            body,
            ip: "203.0.113.1".into(),
            origin: Origin::Public,
        }
    }

    fn upload(app: &App, path: &str, token: Option<&str>, name: &str, data: &[u8]) -> Resp {
        let body = multipart("XbX", "file", name, data);
        crate::app::route(app, post(path, token, "multipart/form-data; boundary=XbX", body, &[]))
    }

    fn json_of(r: &Resp) -> serde_json::Value {
        serde_json::from_slice(&r.body).expect("json")
    }

    #[test]
    fn an_upload_answers_with_an_id_and_keeps_the_file_under_it() {
        let dir = temp();
        let app = app_in(&dir);
        let token = app.store.issue_key("ann", "k", Rights::all(), 180).expect("key");
        let data: Vec<u8> = (0..300_000u32).map(|i| (i % 251) as u8).collect();
        let r = upload(&app, "/mcp/ann/attachments", Some(&token), "Report 1.pdf", &data);
        assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
        let v = json_of(&r);
        let id = v["attachment_id"].as_str().expect("id").to_string();
        assert!(id.len() >= 32 && valid_id(&id), "{id}");
        assert_eq!(v["filename"], "Report 1.pdf");
        assert_eq!(v["size"], 300_000);
        assert_eq!(v["content_type"], "application/pdf");
        let exp = chrono::DateTime::parse_from_rfc3339(v["expires_at"].as_str().expect("date")).expect("rfc3339");
        let left = exp.timestamp() - now();
        assert!((TTL - 5..=TTL).contains(&left), "{left}");
        // The file is on disk under the id only; the name the client gave is not in any file name.
        let names: Vec<String> = std::fs::read_dir(dir_of(&dir))
            .expect("dir")
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        assert!(
            names.iter().all(|n| n.starts_with(&id) && !n.contains("Report")),
            "{names:?}"
        );
        assert_eq!(std::fs::read(data_path(&dir_of(&dir), &id)).expect("data"), data);
        // The same path without a person name, and a raw body with X-Filename, work too.
        let raw = post(
            "/attachments",
            Some(&token),
            "application/octet-stream",
            b"hello".to_vec(),
            &[("x-filename", "notes%20today+1.txt")],
        );
        let r = crate::app::route(&app, raw);
        assert_eq!(r.status, 200);
        assert_eq!(json_of(&r)["filename"], "notes today+1.txt");
        assert_eq!(json_of(&r)["content_type"], "text/plain");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_missing_or_wrong_token_is_refused_like_on_the_mcp_endpoint() {
        let dir = temp();
        let app = app_in(&dir);
        let token = app.store.issue_key("ann", "k", Rights::all(), 180).expect("key");
        for t in [None, Some("not-a-token")] {
            let r = upload(&app, "/mcp/ann/attachments", t, "a.txt", b"x");
            assert_eq!(r.status, 401);
            assert!(r.headers.iter().any(|(k, _)| k == "WWW-Authenticate"));
        }
        // A token of another person on someone else's address, and a read-only key.
        assert_eq!(
            upload(&app, "/mcp/bob/attachments", Some(&token), "a.txt", b"x").status,
            403
        );
        let ro = Rights {
            read_only: true,
            ..Rights::all()
        };
        let ro = app.store.issue_key("ann", "ro", ro, 180).expect("key");
        assert_eq!(
            upload(&app, "/mcp/ann/attachments", Some(&ro), "a.txt", b"x").status,
            403
        );
        let mut get = post("/mcp/ann/attachments", Some(&token), "text/plain", vec![], &[]);
        get.method = "GET".into();
        assert_eq!(crate::app::route(&app, get).status, 405);
        assert!(!dir_of(&dir).exists() || std::fs::read_dir(dir_of(&dir)).expect("dir").count() == 0);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn an_upload_through_the_public_funnel_address_is_refused_even_with_a_good_token() {
        let dir = temp();
        let app = app_in(&dir);
        let token = app.store.issue_key("ann", "k", Rights::all(), 180).expect("key");
        let body = multipart("XbX", "file", "a.txt", b"x");
        let req = post(
            "/mcp/ann/attachments",
            Some(&token),
            "multipart/form-data; boundary=XbX",
            body,
            &[("tailscale-funnel-request", "?1")],
        );
        let r = crate::app::route(&app, req);
        assert_eq!(r.status, 403);
        assert!(String::from_utf8_lossy(&r.body).contains("private network"));
        assert!(!dir_of(&dir).exists() || std::fs::read_dir(dir_of(&dir)).expect("dir").count() == 0);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn an_upload_link_works_once_for_its_person_only_and_not_after_it_expires() {
        let dir = temp();
        let app = app_in(&dir);
        let up = dir_of(&dir);
        let send = |path: &str, data: &[u8]| {
            let body = multipart("XbX", "file", "a.pdf", data);
            let mut req = post(path, None, "multipart/form-data; boundary=XbX", body, &[]);
            if let Some((p, q)) = path.split_once('?') {
                req.path = p.into();
                req.query = util::form(q);
            }
            crate::app::route(&app, req)
        };
        let (t, exp) = new_ticket(&up, "ann").expect("link");
        assert!(valid_id(&t) && (LINK_TTL - 5..=LINK_TTL).contains(&(exp - now())));
        let r = send(&format!("/attachments?ticket={t}"), b"%PDF-1 data");
        assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
        let id = json_of(&r)["attachment_id"].as_str().expect("id").to_string();
        assert!(claim(&up, "ann", &id).is_ok());
        // Used once: refused after.
        assert_eq!(send(&format!("/attachments?ticket={t}"), b"x").status, 401);
        // Another person's address, a made-up link, an expired one, a path in place of a link.
        let (t2, _) = new_ticket(&up, "ann").expect("link");
        assert_eq!(send(&format!("/mcp/bob/attachments?ticket={t2}"), b"x").status, 403);
        assert_eq!(
            send(&format!("/attachments?ticket={}", "a".repeat(48)), b"x").status,
            401
        );
        assert_eq!(send("/attachments?ticket=../../etc/passwd", b"x").status, 401);
        let (t3, _) = new_ticket(&up, "ann").expect("link");
        let k = Ticket {
            person: "ann".into(),
            expires: now() - 1,
        };
        std::fs::write(ticket_path(&up, &t3), serde_json::to_vec(&k).expect("json")).expect("write");
        assert_eq!(send(&format!("/attachments?ticket={t3}"), b"x").status, 401);
        // Through the public address, even a good link is refused.
        let (t4, _) = new_ticket(&up, "ann").expect("link");
        let body = multipart("XbX", "file", "a.pdf", b"x");
        let mut req = post(
            "/attachments",
            None,
            "multipart/form-data; boundary=XbX",
            body,
            &[("tailscale-funnel-request", "?1")],
        );
        req.query = util::form(&format!("ticket={t4}"));
        assert_eq!(crate::app::route(&app, req).status, 403);
        // The sweep removes an expired link and leaves a valid one.
        let k = Ticket {
            person: "ann".into(),
            expires: now() - 1,
        };
        let (t5, _) = new_ticket(&up, "ann").expect("link");
        std::fs::write(ticket_path(&up, &t5), serde_json::to_vec(&k).expect("json")).expect("write");
        sweep(&up);
        assert!(!ticket_path(&up, &t5).exists() && ticket_path(&up, &t4).exists());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn more_than_25_mb_is_refused_with_413_and_nothing_is_kept() {
        let dir = temp();
        let app = app_in(&dir);
        let token = app.store.issue_key("ann", "k", Rights::all(), 180).expect("key");
        let big = vec![7u8; MAX_FILE + 1];
        let r = upload(&app, "/mcp/ann/attachments", Some(&token), "big.bin", &big);
        assert_eq!(r.status, 413);
        let ok = vec![7u8; MAX_FILE];
        assert_eq!(
            upload(&app, "/mcp/ann/attachments", Some(&token), "max.bin", &ok).status,
            200
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_body_without_a_file_is_refused() {
        let dir = temp();
        let app = app_in(&dir);
        let token = app.store.issue_key("ann", "k", Rights::all(), 180).expect("key");
        let body = multipart("XbX", "other", "a.txt", b"x");
        let r = crate::app::route(
            &app,
            post(
                "/attachments",
                Some(&token),
                "multipart/form-data; boundary=XbX",
                body,
                &[],
            ),
        );
        assert_eq!(r.status, 400);
        let r = crate::app::route(
            &app,
            post(
                "/attachments",
                Some(&token),
                "application/octet-stream",
                b"x".to_vec(),
                &[],
            ),
        );
        assert_eq!(r.status, 400);
        assert_eq!(upload(&app, "/attachments", Some(&token), "empty.txt", b"").status, 400);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_file_name_is_cleaned_before_it_is_kept() {
        assert_eq!(sanitize_filename("../../etc/passwd"), "passwd");
        assert_eq!(sanitize_filename("..\\..\\windows\\evil.exe"), "evil.exe");
        assert_eq!(sanitize_filename("/abs/path/a b.txt"), "a b.txt");
        assert_eq!(sanitize_filename("re\r\nport\u{0}\u{7f}.pdf"), "report.pdf");
        assert_eq!(sanitize_filename("fa\u{202e}txt.exe"), "fatxt.exe");
        assert_eq!(sanitize_filename("a\"b<c>.txt"), "a_b_c_.txt");
        assert_eq!(sanitize_filename(".."), "attachment");
        assert_eq!(sanitize_filename(""), "attachment");
        assert_eq!(sanitize_filename("  \t "), "attachment");
        let long = format!("{}.docx", "n".repeat(500));
        let s = sanitize_filename(&long);
        assert_eq!(s.chars().count(), 120);
        assert!(s.ends_with(".docx"));
        // Through the upload itself.
        let dir = temp();
        let st = save(&dir, "ann", "../../etc/passwd", b"x").expect("saved");
        assert_eq!(st.filename, "passwd");
        let names: Vec<String> = std::fs::read_dir(&dir)
            .expect("dir")
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        assert!(names.iter().all(|n| n.starts_with(&st.id)), "{names:?}");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn the_type_comes_from_the_extension_then_the_first_bytes() {
        assert_eq!(detect_type("a.PDF", b""), "application/pdf");
        assert_eq!(detect_type("a.csv", b"\x89PNG\r\n\x1a\n"), "text/csv");
        assert_eq!(detect_type("noext", b"\x89PNG\r\n\x1a\n.."), "image/png");
        assert_eq!(detect_type("a.weird", b"%PDF-1.7"), "application/pdf");
        assert_eq!(detect_type("a.weird", b"abc"), "application/octet-stream");
    }

    #[test]
    fn an_id_is_for_its_owner_only_and_works_once() {
        let dir = temp();
        let st = save(&dir, "ann", "a.txt", b"hello").expect("saved");
        let e = claim(&dir, "bob", &st.id).map(|_| ()).expect_err("other person");
        assert!(e.contains("unknown, expired or already used"), "{e}");
        for bad in ["", "../x", "short", &"g".repeat(48), &st.id.to_uppercase()] {
            assert!(claim(&dir, "ann", bad).is_err(), "{bad}");
        }
        // Refused for another person, it is still there for its owner.
        let c = claim(&dir, "ann", &st.id).expect("owner");
        assert_eq!((c.filename.as_str(), c.data.as_slice()), ("a.txt", &b"hello"[..]));
        // Taken: nobody else gets it meanwhile; given back when the send fails.
        assert!(claim(&dir, "ann", &st.id).is_err());
        drop(c);
        let c = claim(&dir, "ann", &st.id).expect("given back");
        // Sent: gone.
        c.commit();
        assert!(claim(&dir, "ann", &st.id).is_err());
        assert_eq!(std::fs::read_dir(&dir).expect("dir").count(), 0);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn an_expired_id_is_refused_and_swept() {
        let dir = temp();
        let st = save(&dir, "ann", "a.txt", b"hello").expect("saved");
        let old = save(&dir, "ann", "b.txt", b"hello").expect("saved");
        let mut m = read_meta(&meta_path(&dir, &old.id)).expect("meta");
        m.expires = now() - 1;
        std::fs::write(meta_path(&dir, &old.id), serde_json::to_vec(&m).expect("json")).expect("write");
        let e = claim(&dir, "ann", &old.id).map(|_| ()).expect_err("expired");
        assert!(e.contains("expired"), "{e}");
        assert!(!data_path(&dir, &old.id).exists());
        // The sweep of the next upload removes the others that expired, and an orphan that is old enough.
        let third = save(&dir, "ann", "c.txt", b"hello").expect("saved");
        let mut m = read_meta(&meta_path(&dir, &third.id)).expect("meta");
        m.expires = now() - 5;
        std::fs::write(meta_path(&dir, &third.id), serde_json::to_vec(&m).expect("json")).expect("write");
        save(&dir, "ann", "d.txt", b"hello").expect("saved");
        assert!(!data_path(&dir, &third.id).exists() && !meta_path(&dir, &third.id).exists());
        assert!(claim(&dir, "ann", &st.id).is_ok());
        // What a crash left half written goes once it is old enough, and not before.
        let fresh = tmp_of(&data_path(&dir, &"a".repeat(48)));
        std::fs::write(&fresh, b"x").expect("write");
        sweep(&dir);
        assert!(fresh.exists());
        let old = tmp_of(&data_path(&dir, &"b".repeat(48)));
        std::fs::write(&old, b"x").expect("write");
        let f = std::fs::File::options().write(true).open(&old).expect("open");
        f.set_modified(std::time::SystemTime::now() - std::time::Duration::from_secs(7200))
            .expect("mtime");
        sweep(&dir);
        assert!(!old.exists());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_person_cannot_pile_up_files() {
        let dir = temp();
        for _ in 0..MAX_PENDING {
            save(&dir, "ann", "a.txt", b"x").expect("saved");
        }
        assert_eq!(save(&dir, "ann", "a.txt", b"x").expect_err("full").0, 429);
        assert!(save(&dir, "bob", "a.txt", b"x").is_ok());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_multipart_body_is_read_whatever_the_order_the_quoting_or_the_content() {
        let nasty = b"line\r\n--Xb not a delimiter\r\n\r\nmore\x00\xff";
        let body = multipart("XbX", "file", "a\\\"b;c.txt", nasty);
        let (name, data) = multipart_file("multipart/form-data; boundary=XbX", &body).expect("file");
        assert_eq!(name.as_deref(), Some("a\"b;c.txt"));
        assert_eq!(data, &nasty[..]);
        let quoted = multipart_file("multipart/form-data; boundary=\"XbX\"", &body);
        assert!(quoted.is_some());
        assert!(multipart_file("multipart/form-data", &body).is_none());
        assert!(multipart_file("multipart/form-data; boundary=XbX", b"--XbX--\r\n").is_none());
    }

    #[test]
    fn only_the_upload_paths_are_upload_paths() {
        for p in ["/attachments", "/attachments/", "/mcp/ann/attachments"] {
            assert!(is_upload_path(p), "{p}");
        }
        for p in [
            "/mcp",
            "/mcp/ann",
            "/mcp/attachments",
            "/mcp//attachments",
            "/mcp/a/b/attachments",
            "/x/attachments",
        ] {
            assert!(!is_upload_path(p), "{p}");
        }
    }
}
