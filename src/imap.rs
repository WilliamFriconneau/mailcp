//! A small IMAP4rev1 client over TLS: just the commands the tools need, with literals both ways, folder names in
//! modified UTF-7, and a pool that keeps a few connections open between two calls.

use crate::util::{Res, coded};
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

type Tls = rustls::StreamOwned<rustls::ClientConnection, TcpStream>;

const IDLE_LIMIT: Duration = Duration::from_secs(240);
const MAX_IDLE: usize = 4;
const MARK: char = '\u{0}';

/// Where and as whom to connect.
#[derive(Clone)]
pub struct Login {
    pub host: String,
    pub port: u16,
    pub user: String,
    /// The password, or the access token when `xoauth` is set.
    pub password: String,
    /// Sign in with SASL XOAUTH2 (Google, Microsoft) instead of LOGIN.
    pub xoauth: bool,
}

impl std::fmt::Debug for Login {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Login")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("user", &self.user)
            .field("password", &"<hidden>")
            .field("xoauth", &self.xoauth)
            .finish()
    }
}

impl Login {
    /// What identifies a pooled connection: the server and the user, not the secret. A session that is open stays
    /// good when the access token that opened it expires, and a new token must not leave a new connection behind.
    fn key(&self) -> PoolKey {
        (self.host.clone(), self.port, self.user.clone())
    }
}

/// A piece of a command: plain text, or a literal sent after the server's go-ahead.
pub enum Seg {
    T(String),
    L(Vec<u8>),
}

pub fn t(s: &str) -> Seg {
    Seg::T(s.to_string())
}

/// An IMAP string argument: quoted when it is plain ASCII, a literal otherwise.
pub fn string(s: &str) -> Vec<Seg> {
    if s.bytes().all(|b| (0x20..0x7f).contains(&b)) {
        vec![Seg::T(format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\"")))]
    } else {
        vec![Seg::L(s.as_bytes().to_vec())]
    }
}

/// A folder name as the wire wants it: modified UTF-7, quoted.
pub fn folder(name: &str) -> Seg {
    Seg::T(format!(
        "\"{}\"",
        utf7_encode(name).replace('\\', "\\\\").replace('"', "\\\"")
    ))
}

/// A line the server sent, with each literal cut out and replaced by a marker character.
#[derive(Debug, Default, Clone)]
pub struct Line {
    pub text: String,
    pub lits: Vec<Vec<u8>>,
}

#[derive(Debug, Clone, Default)]
pub struct Head {
    pub uid: u32,
    pub flags: Vec<String>,
    pub raw: Vec<u8>,
}

#[derive(Debug, Clone, Default)]
pub struct FolderInfo {
    pub name: String,
    pub attrs: Vec<String>,
}

pub struct Imap {
    stream: Tls,
    buf: Vec<u8>,
    pos: usize,
    tag: u32,
    caps: Vec<String>,
    selected: Option<(String, bool)>,
    pub broken: bool,
}

/// Certificates of an authority to trust besides the public ones, from the PEM file named by `MAILCP_EXTRA_CA`: for a
/// mail or calendar server of your own with a certificate you made, and for tests. Unset, nothing changes. A file that
/// cannot be read is a start-up problem worth seeing: it is reported once and ignored.
pub fn extra_roots() -> Vec<Vec<u8>> {
    static ROOTS: OnceLock<Vec<Vec<u8>>> = OnceLock::new();
    ROOTS
        .get_or_init(|| {
            let Some(path) = std::env::var("MAILCP_EXTRA_CA").ok().filter(|p| !p.is_empty()) else {
                return Vec::new();
            };
            let text = match std::fs::read_to_string(&path) {
                Ok(t) => t,
                Err(e) => {
                    eprintln!("MAILCP_EXTRA_CA: cannot read {path}: {e}");
                    return Vec::new();
                }
            };
            use base64::Engine;
            let mut out = Vec::new();
            for block in text.split("-----BEGIN CERTIFICATE-----").skip(1) {
                let body = block.split("-----END CERTIFICATE-----").next().unwrap_or("");
                let clean: String = body.chars().filter(|c| !c.is_whitespace()).collect();
                match base64::engine::general_purpose::STANDARD.decode(clean) {
                    Ok(der) => out.push(der),
                    Err(e) => eprintln!("MAILCP_EXTRA_CA: a certificate in {path} is not valid: {e}"),
                }
            }
            out
        })
        .clone()
}

pub fn tls_config() -> Arc<rustls::ClientConfig> {
    static CONFIG: OnceLock<Arc<rustls::ClientConfig>> = OnceLock::new();
    CONFIG
        .get_or_init(|| {
            let mut roots = rustls::RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            for der in extra_roots() {
                let _ = roots.add(rustls::pki_types::CertificateDer::from(der));
            }
            let provider = Arc::new(rustls::crypto::ring::default_provider());
            let cfg = rustls::ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .map(|b| b.with_root_certificates(roots).with_no_client_auth());
            match cfg {
                Ok(c) => Arc::new(c),
                Err(e) => panic!("TLS setup failed: {e}"),
            }
        })
        .clone()
}

/// Header block followed by the start of the body, as one message the parser can read.
fn join_preview(head: &mut Vec<u8>, body: &[u8]) {
    if !head.ends_with(b"\r\n\r\n") && !head.ends_with(b"\n\n") {
        head.extend_from_slice(b"\r\n");
    }
    head.extend_from_slice(body);
}

impl Imap {
    /// Connects and logs in. A server that does not answer is tried up to three times, with growing waits; a refused
    /// login is not tried again.
    pub fn connect(l: &Login) -> Res<Imap> {
        crate::util::retry_transient(3, || Imap::connect_once(l))
    }

    fn connect_once(l: &Login) -> Res<Imap> {
        let addr = (l.host.as_str(), l.port)
            .to_socket_addrs()
            .map_err(|e| format!("cannot resolve {}: {e}", l.host))?
            .next()
            .ok_or_else(|| format!("no address for {}", l.host))?;
        let tcp = TcpStream::connect_timeout(&addr, crate::util::net_timeout(15))
            .map_err(|e| format!("cannot reach {}:{}: {e}", l.host, l.port))?;
        let _ = tcp.set_read_timeout(Some(crate::util::net_timeout(90)));
        let _ = tcp.set_write_timeout(Some(crate::util::net_timeout(60)));
        let name = rustls::pki_types::ServerName::try_from(l.host.clone())
            .map_err(|e| format!("bad host name {}: {e}", l.host))?;
        let conn = rustls::ClientConnection::new(tls_config(), name).map_err(|e| format!("TLS: {e}"))?;
        let mut c = Imap {
            stream: rustls::StreamOwned::new(conn, tcp),
            buf: Vec::new(),
            pos: 0,
            tag: 0,
            caps: Vec::new(),
            selected: None,
            broken: false,
        };
        let greeting = c.read_line()?;
        if !greeting.text.starts_with("* OK") && !greeting.text.starts_with("* PREAUTH") {
            return Err(format!("unexpected greeting from {}: {}", l.host, greeting.text).into());
        }
        if l.xoauth {
            c.authenticate_xoauth2(&l.user, &l.password)
                .map_err(|e| format!("login refused by {}: {e}", l.host))?;
        } else {
            let mut cmd = vec![t("LOGIN ")];
            cmd.extend(string(&l.user));
            cmd.push(t(" "));
            cmd.extend(string(&l.password));
            c.run(cmd).map_err(|e| format!("login refused by {}: {e}", l.host))?;
        }
        let (lines, _) = c.run(vec![t("CAPABILITY")])?;
        c.caps = lines
            .iter()
            .filter_map(|l| l.text.strip_prefix("* CAPABILITY "))
            .flat_map(|s| s.split_whitespace().map(|w| w.to_ascii_uppercase()))
            .collect();
        Ok(c)
    }

    /// `AUTHENTICATE XOAUTH2` with the initial response. On a refusal the server sends a `+` line with a JSON error;
    /// the client answers with an empty line and the tagged NO follows (RFC 4959 and the providers' guides).
    fn authenticate_xoauth2(&mut self, user: &str, token: &str) -> Res<()> {
        self.tag += 1;
        let tag = format!("a{}", self.tag);
        let line = format!(
            "{tag} AUTHENTICATE XOAUTH2 {}\r\n",
            crate::auth::xoauth2_initial_response(user, token)
        );
        self.write(line.as_bytes())?;
        let this = std::cell::RefCell::new(self);
        auth_dialogue(&tag, &mut || Ok(this.borrow_mut().read_line()?.text), &mut |b| {
            this.borrow_mut().write(b)
        })
    }

    fn has(&self, cap: &str) -> bool {
        self.caps.iter().any(|c| c == cap)
    }

    fn fill(&mut self) -> Res<()> {
        if self.pos > 0 && self.pos == self.buf.len() {
            self.buf.clear();
            self.pos = 0;
        }
        let mut chunk = [0u8; 16384];
        match self.stream.read(&mut chunk) {
            Ok(0) => {
                self.broken = true;
                Err("the server closed the connection".into())
            }
            Ok(n) => {
                self.buf.extend_from_slice(&chunk[..n]);
                Ok(())
            }
            Err(e) => {
                self.broken = true;
                Err(format!("connection error: {e}").into())
            }
        }
    }

    /// Reads up to the next CRLF, which is not part of the result.
    fn raw_line(&mut self) -> Res<Vec<u8>> {
        loop {
            if let Some(i) = self.buf[self.pos..].windows(2).position(|w| w == b"\r\n") {
                let line = self.buf[self.pos..self.pos + i].to_vec();
                self.pos += i + 2;
                return Ok(line);
            }
            self.fill()?;
        }
    }

    fn raw_exact(&mut self, n: usize) -> Res<Vec<u8>> {
        while self.buf.len() - self.pos < n {
            self.fill()?;
        }
        let out = self.buf[self.pos..self.pos + n].to_vec();
        self.pos += n;
        Ok(out)
    }

    /// One logical line, literals included.
    fn read_line(&mut self) -> Res<Line> {
        let mut out = Line::default();
        loop {
            let raw = self.raw_line()?;
            let s = String::from_utf8_lossy(&raw).into_owned();
            let literal = s.strip_suffix('}').and_then(|h| {
                let i = h.rfind('{')?;
                let n = h[i + 1..].trim_end_matches('+');
                n.parse::<usize>().ok().map(|n| (i, n))
            });
            match literal {
                Some((i, n)) if n <= 64 * 1024 * 1024 => {
                    out.text.push_str(&s[..i]);
                    out.text.push(MARK);
                    out.lits.push(self.raw_exact(n)?);
                }
                _ => {
                    out.text.push_str(&s);
                    return Ok(out);
                }
            }
        }
    }

    fn write(&mut self, b: &[u8]) -> Res<()> {
        self.stream.write_all(b).and_then(|_| self.stream.flush()).map_err(|e| {
            self.broken = true;
            format!("connection error: {e}").into()
        })
    }

    /// Runs one command and returns the untagged lines and the text of the tagged answer.
    pub fn run(&mut self, cmd: Vec<Seg>) -> Res<(Vec<Line>, String)> {
        self.tag += 1;
        let tag = format!("a{}", self.tag);
        let mut pending = format!("{tag} ").into_bytes();
        for seg in cmd {
            match seg {
                Seg::T(s) => pending.extend_from_slice(s.as_bytes()),
                Seg::L(b) => {
                    pending.extend_from_slice(format!("{{{}}}\r\n", b.len()).as_bytes());
                    self.write(&pending)?;
                    pending.clear();
                    // Wait for the go-ahead.
                    loop {
                        let l = self.read_line()?;
                        if l.text.starts_with('+') {
                            break;
                        }
                        if let Some(rest) = l.text.strip_prefix(&format!("{tag} ")) {
                            return Err(rest.to_string().into());
                        }
                    }
                    pending.extend_from_slice(&b);
                }
            }
        }
        pending.extend_from_slice(b"\r\n");
        self.write(&pending)?;
        let mut untagged = Vec::new();
        loop {
            let l = self.read_line()?;
            if let Some(rest) = l.text.strip_prefix(&format!("{tag} ")) {
                let (status, text) = rest.split_once(' ').unwrap_or((rest, ""));
                return if status.eq_ignore_ascii_case("OK") {
                    Ok((untagged, text.to_string()))
                } else {
                    Err(format!("{status} {text}").into())
                };
            }
            if l.text.starts_with("* BYE") {
                self.broken = true;
            }
            untagged.push(l);
        }
    }

    pub fn noop(&mut self) -> Res<()> {
        self.run(vec![t("NOOP")]).map(|_| ())
    }

    pub fn select(&mut self, name: &str, write: bool) -> Res<()> {
        if self.selected.as_ref().is_some_and(|(n, w)| n == name && (*w || !write)) {
            // Still selected: a NOOP shows what arrived since.
            return self.noop();
        }
        let cmd = vec![t(if write { "SELECT " } else { "EXAMINE " }), folder(name)];
        match self.run(cmd) {
            Ok(_) => {
                self.selected = Some((name.to_string(), write));
                Ok(())
            }
            Err(e) => {
                self.selected = None;
                Err(coded(
                    "invalid_folder",
                    format!("folder not found or not readable: {name} ({e})"),
                ))
            }
        }
    }

    /// UIDs matching the criteria, oldest first.
    pub fn uid_search(&mut self, criteria: Vec<Seg>) -> Res<Vec<u32>> {
        let mut cmd = vec![t("UID SEARCH ")];
        cmd.extend(criteria);
        let (lines, _) = self.run(cmd)?;
        let mut uids: Vec<u32> = lines
            .iter()
            .filter_map(|l| l.text.strip_prefix("* SEARCH"))
            .flat_map(|s| {
                s.split_whitespace()
                    .filter_map(|n| n.parse().ok())
                    .collect::<Vec<u32>>()
            })
            .collect();
        uids.sort_unstable();
        Ok(uids)
    }

    fn fetch(&mut self, uids: &[u32], items: &str) -> Res<Vec<Head>> {
        if uids.is_empty() {
            return Ok(vec![]);
        }
        let set = uids.iter().map(u32::to_string).collect::<Vec<_>>().join(",");
        let (lines, _) = self.run(vec![Seg::T(format!("UID FETCH {set} ({items})"))])?;
        let mut out = Vec::new();
        for l in lines {
            if !l.text.contains(" FETCH ") {
                continue;
            }
            let uid = number_after(&l.text, "UID ").unwrap_or(0);
            let flags = l
                .text
                .find("FLAGS (")
                .and_then(|i| {
                    let rest = &l.text[i + 7..];
                    rest.find(')')
                        .map(|j| rest[..j].split_whitespace().map(str::to_string).collect())
                })
                .unwrap_or_default();
            out.push(Head {
                uid,
                flags,
                raw: l.lits.into_iter().next().unwrap_or_default(),
            });
        }
        Ok(out)
    }

    /// The whole header and the start of the body (4 KiB), enough for a one-line preview. Nothing is marked as
    /// read. Header and body are fetched apart: the first bytes of a raw message can be all transport headers
    /// (Received, DKIM, ARC run past 4 KiB at large providers), which would leave no sender, subject or date.
    pub fn fetch_previews(&mut self, uids: &[u32]) -> Res<Vec<Head>> {
        let mut heads = self.fetch(uids, "UID FLAGS BODY.PEEK[HEADER]")?;
        // Without the body the list still has its senders, subjects and dates, only no preview.
        let bodies = self.fetch(uids, "UID BODY.PEEK[TEXT]<0.4096>").unwrap_or_default();
        for h in &mut heads {
            if let Some(b) = bodies.iter().find(|b| b.uid == h.uid) {
                join_preview(&mut h.raw, &b.raw);
            }
        }
        Ok(heads)
    }

    /// Chosen header lines of several messages, with their flags.
    pub fn fetch_fields(&mut self, uids: &[u32], fields: &str) -> Res<Vec<Head>> {
        self.fetch(uids, &format!("UID FLAGS BODY.PEEK[HEADER.FIELDS ({fields})]"))
    }

    /// Says clearly when a message is not in the selected folder (a STORE or a MOVE on a missing uid answers OK
    /// and does nothing, which would pass for success).
    pub fn require_uid(&mut self, uid: u32) -> Res<()> {
        let found = self.uid_search(vec![Seg::T(format!("UID {uid}"))])?;
        if found.contains(&uid) {
            Ok(())
        } else {
            let folder = self
                .selected
                .as_ref()
                .map_or("the folder", |(n, _)| n.as_str())
                .to_string();
            Err(coded(
                "not_found",
                format!(
                    "mail {uid} not found in {folder}: it may have been moved or deleted; list the folder again for the current ids"
                ),
            ))
        }
    }

    /// The whole message, without marking it as read.
    pub fn fetch_message(&mut self, uid: u32) -> Res<Option<Head>> {
        Ok(self
            .fetch(&[uid], "UID FLAGS BODY.PEEK[]")?
            .into_iter()
            .find(|h| h.uid == uid))
    }

    pub fn fetch_header_fields(&mut self, uid: u32, fields: &str) -> Res<Vec<u8>> {
        Ok(self
            .fetch(&[uid], &format!("UID BODY.PEEK[HEADER.FIELDS ({fields})]"))?
            .into_iter()
            .next()
            .map(|h| h.raw)
            .unwrap_or_default())
    }

    pub fn store(&mut self, uid: u32, op: &str, flags: &str) -> Res<()> {
        self.run(vec![Seg::T(format!("UID STORE {uid} {op} ({flags})"))])
            .map(|_| ())
    }

    pub fn store_all(&mut self, op: &str, flags: &str) -> Res<()> {
        self.run(vec![Seg::T(format!("STORE 1:* {op} ({flags})"))]).map(|_| ())
    }

    /// Moves a message of the selected folder. Nothing is lost on a refusal: the copy comes first.
    pub fn move_uid(&mut self, uid: u32, to: &str) -> Res<()> {
        if self.has("MOVE") {
            return self
                .run(vec![Seg::T(format!("UID MOVE {uid} ")), folder(to)])
                .map(|_| ())
                .map_err(|e| format!("move to {to} refused: {e}").into());
        }
        let caps = self.caps.clone();
        let this = std::cell::RefCell::new(self);
        move_by_copy(
            &caps,
            uid,
            to,
            &mut || {
                this.borrow_mut()
                    .run(vec![Seg::T(format!("UID COPY {uid} ")), folder(to)])
                    .map(|_| ())
            },
            &mut |c| this.borrow_mut().run(vec![Seg::T(c.to_string())]).map(|_| ()),
        )
    }

    /// Copies a message of the selected folder to another folder (on Gmail, a folder is a label: this adds it).
    pub fn copy_uid(&mut self, uid: u32, to: &str) -> Res<()> {
        self.run(vec![Seg::T(format!("UID COPY {uid} ")), folder(to)])
            .map(|_| ())
            .map_err(|e| format!("copy to {to} refused: {e}").into())
    }

    /// Removes a message from the selected folder (on Gmail, from a label folder this removes the label only).
    pub fn remove_uid(&mut self, uid: u32) -> Res<()> {
        let caps = self.caps.clone();
        delete_one(&caps, uid, &mut |c| self.run(vec![Seg::T(c.to_string())]).map(|_| ()))
    }

    pub fn list(&mut self) -> Res<Vec<FolderInfo>> {
        let (lines, _) = self.run(vec![t("LIST \"\" \"*\"")])?;
        let mut out = Vec::new();
        for l in lines {
            let Some(rest) = l.text.strip_prefix("* LIST ") else {
                continue;
            };
            let Some(close) = rest.find(')') else { continue };
            let attrs = rest[1..close].split_whitespace().map(str::to_string).collect();
            let rest = rest[close + 1..].trim_start();
            // The hierarchy delimiter, then the name.
            let (_, rest) = parse_string(rest, &l.lits, &mut 0);
            let (name, _) = parse_string(rest.trim_start(), &l.lits, &mut 0);
            out.push(FolderInfo {
                name: utf7_decode(&name),
                attrs,
            });
        }
        Ok(out)
    }

    /// The first folder carrying a special-use attribute (`\Sent`, `\Drafts`…), or the fallback name.
    pub fn special(&mut self, attr: &str, fallback: &str) -> Res<String> {
        Ok(self
            .list()?
            .into_iter()
            .find(|f| f.attrs.iter().any(|a| a.eq_ignore_ascii_case(attr)))
            .map(|f| f.name)
            .unwrap_or_else(|| fallback.to_string()))
    }

    /// (messages, unseen)
    pub fn status(&mut self, name: &str) -> Res<(u32, u32)> {
        let (lines, _) = self.run(vec![t("STATUS "), folder(name), t(" (MESSAGES UNSEEN)")])?;
        let text = lines
            .iter()
            .map(|l| l.text.as_str())
            .find(|s| s.starts_with("* STATUS"))
            .unwrap_or("");
        Ok((
            number_after(text, "MESSAGES ").unwrap_or(0),
            number_after(text, "UNSEEN ").unwrap_or(0),
        ))
    }

    pub fn create(&mut self, name: &str) -> Res<()> {
        self.run(vec![t("CREATE "), folder(name)])
            .map_err(|e| format!("cannot create {name}: {e}"))?;
        let _ = self.run(vec![t("SUBSCRIBE "), folder(name)]);
        Ok(())
    }

    pub fn rename(&mut self, from: &str, to: &str) -> Res<()> {
        self.run(vec![t("RENAME "), folder(from), t(" "), folder(to)])
            .map(|_| ())
            .map_err(|e| format!("rename refused: {e}").into())
    }

    pub fn delete_folder(&mut self, name: &str) -> Res<()> {
        self.selected = None;
        let _ = self.run(vec![t("UNSELECT")]);
        self.run(vec![t("DELETE "), folder(name)])
            .map(|_| ())
            .map_err(|e| format!("deletion refused: {e}").into())
    }

    pub fn append(&mut self, name: &str, flags: &str, message: &[u8]) -> Res<()> {
        self.run(vec![
            t("APPEND "),
            folder(name),
            Seg::T(format!(" ({flags}) ")),
            Seg::L(message.to_vec()),
        ])
        .map(|_| ())
        .map_err(|e| format!("cannot store the message in {name}: {e}").into())
    }

    /// (used KB, total KB) of the storage quota, if the server tells.
    pub fn quota(&mut self) -> Res<Option<(u64, u64)>> {
        if !self.has("QUOTA") {
            return Ok(None);
        }
        let (lines, _) = self.run(vec![t("GETQUOTAROOT INBOX")])?;
        for l in lines {
            if let Some(i) = l.text.find("STORAGE ") {
                let mut n = l.text[i + 8..].split_whitespace();
                let used = n.next().and_then(|x| x.parse().ok());
                let total = n.next().map(|x| x.trim_end_matches(')')).and_then(|x| x.parse().ok());
                if let (Some(u), Some(t)) = (used, total) {
                    return Ok(Some((u, t)));
                }
            }
        }
        Ok(None)
    }

    pub fn logout(mut self) {
        let _ = self.run(vec![t("LOGOUT")]);
    }
}

/// A server that keeps asking for more during XOAUTH2 is not followed for ever: the error challenge is answered at most
/// `MAX_AUTH_TURNS` times.
const MAX_AUTH_TURNS: u8 = 3;

/// The most lines read, of any kind, while waiting for the answer to `AUTHENTICATE`: a server that only sends untagged
/// lines would otherwise keep the connection busy for ever (each read has its own timeout, which a trickle never trips).
const MAX_AUTH_LINES: usize = 50;

/// The XOAUTH2 dialogue after the initial response: untagged lines are skipped, a `+` challenge (a JSON error) is
/// answered with an empty line, and the tagged answer ends it. Bounded in turns and in lines read.
fn auth_dialogue(tag: &str, read: &mut dyn FnMut() -> Res<String>, write: &mut dyn FnMut(&[u8]) -> Res<()>) -> Res<()> {
    let mut turns = 0u8;
    for _ in 0..MAX_AUTH_LINES {
        let text = read()?;
        if text.starts_with('+') {
            count_turn(&mut turns)?;
            write(b"\r\n")?;
            continue;
        }
        if let Some(rest) = text.strip_prefix(&format!("{tag} ")) {
            let (status, text) = rest.split_once(' ').unwrap_or((rest, ""));
            return if status.eq_ignore_ascii_case("OK") {
                Ok(())
            } else {
                Err(format!("{status} {text}").into())
            };
        }
    }
    Err(format!("the server sent more than {MAX_AUTH_LINES} lines during the sign-in without answering").into())
}

fn count_turn(turns: &mut u8) -> Res<()> {
    *turns += 1;
    if *turns > MAX_AUTH_TURNS {
        return Err("the server kept asking for more during the sign-in".into());
    }
    Ok(())
}

fn number_after(s: &str, key: &str) -> Option<u32> {
    let i = s.find(key)? + key.len();
    let digits: String = s[i..].chars().take_while(char::is_ascii_digit).collect();
    digits.parse().ok()
}

/// Reads an IMAP string (quoted, NIL, atom, or a literal marker) and returns it with what follows.
fn parse_string<'a>(s: &'a str, lits: &[Vec<u8>], next_lit: &mut usize) -> (String, &'a str) {
    if let Some(rest) = s.strip_prefix(MARK) {
        let v = lits
            .get(*next_lit)
            .map(|b| String::from_utf8_lossy(b).into_owned())
            .unwrap_or_default();
        *next_lit += 1;
        return (v, rest);
    }
    if let Some(body) = s.strip_prefix('"') {
        let mut out = String::new();
        let mut esc = false;
        for (i, c) in body.char_indices() {
            if esc {
                out.push(c);
                esc = false;
            } else if c == '\\' {
                esc = true;
            } else if c == '"' {
                return (out, &body[i + 1..]);
            } else {
                out.push(c);
            }
        }
        return (out, "");
    }
    let end = s.find(' ').unwrap_or(s.len());
    let word = &s[..end];
    (
        if word.eq_ignore_ascii_case("NIL") {
            String::new()
        } else {
            word.to_string()
        },
        &s[end..],
    )
}

/// Modified UTF-7 (RFC 3501 §5.1.3) to text.
pub fn utf7_decode(s: &str) -> String {
    let mut out = String::new();
    let mut rest = s;
    while let Some(i) = rest.find('&') {
        out.push_str(&rest[..i]);
        rest = &rest[i + 1..];
        let Some(j) = rest.find('-') else {
            out.push('&');
            break;
        };
        if j == 0 {
            out.push('&');
        } else {
            let b64 = rest[..j].replace(',', "/");
            let bytes = decode_b64(&b64);
            let units: Vec<u16> = bytes
                .as_chunks::<2>()
                .0
                .iter()
                .map(|c| u16::from_be_bytes([c[0], c[1]]))
                .collect();
            out.push_str(&String::from_utf16_lossy(&units));
        }
        rest = &rest[j + 1..];
    }
    out.push_str(rest);
    out
}

/// Text to modified UTF-7.
pub fn utf7_encode(s: &str) -> String {
    let mut out = String::new();
    let mut run: Vec<u16> = Vec::new();
    let flush = |run: &mut Vec<u16>, out: &mut String| {
        if run.is_empty() {
            return;
        }
        let bytes: Vec<u8> = run.iter().flat_map(|u| u.to_be_bytes()).collect();
        out.push('&');
        out.push_str(&encode_b64(&bytes).replace('/', ","));
        out.push('-');
        run.clear();
    };
    for c in s.chars() {
        if ('\u{20}'..='\u{7e}').contains(&c) {
            flush(&mut run, &mut out);
            if c == '&' {
                out.push_str("&-");
            } else {
                out.push(c);
            }
        } else {
            let mut buf = [0u16; 2];
            run.extend_from_slice(c.encode_utf16(&mut buf));
        }
    }
    flush(&mut run, &mut out);
    out
}

fn encode_b64(b: &[u8]) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD_NO_PAD.encode(b)
}

fn decode_b64(s: &str) -> Vec<u8> {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD_NO_PAD
        .decode(s.trim_end_matches('='))
        .unwrap_or_default()
}

// ---- the pool ----

type PoolKey = (String, u16, String);

#[derive(Default)]
pub struct Pool {
    idle: Mutex<HashMap<PoolKey, Vec<(Imap, Instant)>>>,
}

pub struct Lease {
    conn: Option<Imap>,
    login: Login,
    pool: &'static Pool,
}

impl std::ops::Deref for Lease {
    type Target = Imap;
    fn deref(&self) -> &Imap {
        // A lease always holds its connection until it is dropped.
        self.conn
            .as_ref()
            .unwrap_or_else(|| unreachable!("lease without connection"))
    }
}

impl std::ops::DerefMut for Lease {
    fn deref_mut(&mut self) -> &mut Imap {
        self.conn
            .as_mut()
            .unwrap_or_else(|| unreachable!("lease without connection"))
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        if let Some(c) = self.conn.take() {
            if c.broken {
                return;
            }
            let mut idle = self.pool.idle.lock().unwrap_or_else(|e| e.into_inner());
            let list = idle.entry(self.login.key()).or_default();
            if list.len() < MAX_IDLE {
                list.push((c, Instant::now()));
            }
        }
    }
}

impl Pool {
    /// A connection kept open since an earlier call if there is a live one, a new one otherwise.
    pub fn get(&'static self, login: &Login) -> Res<Lease> {
        loop {
            let taken = {
                let mut idle = self.idle.lock().unwrap_or_else(|e| e.into_inner());
                let list = idle.entry(login.key()).or_default();
                list.retain(|(_, since)| since.elapsed() < IDLE_LIMIT);
                list.pop()
            };
            match taken {
                Some((mut c, _)) => {
                    if c.noop().is_ok() {
                        return Ok(Lease {
                            conn: Some(c),
                            login: login.clone(),
                            pool: self,
                        });
                    }
                }
                None => {
                    return Ok(Lease {
                        conn: Some(Imap::connect(login)?),
                        login: login.clone(),
                        pool: self,
                    });
                }
            }
        }
    }
}

/// The command that removes one message flagged \\Deleted. Without UIDPLUS the only choice is the global EXPUNGE, which
/// would also purge the messages the person flagged \\Deleted: refused instead.
fn uid_expunge(caps: &[String], uid: u32) -> Res<String> {
    if caps.iter().any(|c| c == "UIDPLUS") {
        Ok(format!("UID EXPUNGE {uid}"))
    } else {
        Err("this server does not support UIDPLUS: deletion refused so as not to purge other messages".into())
    }
}

/// Flags one message \\Deleted and expunges that message only. `exec` runs one command. If the expunge fails, the flag
/// is taken off again, so that the message is not left to be purged by a later, global expunge; the error says what the
/// state is.
fn delete_one(caps: &[String], uid: u32, exec: &mut dyn FnMut(&str) -> Res<()>) -> Res<()> {
    // Checked before anything is changed, so that a refusal leaves nothing behind.
    let expunge = uid_expunge(caps, uid)?;
    exec(&format!("UID STORE {uid} +FLAGS (\\Deleted)"))?;
    if let Err(e) = exec(&expunge) {
        let undone = exec(&format!("UID STORE {uid} -FLAGS (\\Deleted)")).is_ok();
        return Err(format!(
            "the message could not be removed ({e}); {}",
            if undone {
                "the \\Deleted flag was taken off again, it is still in place"
            } else {
                "it is still in place and may still carry the \\Deleted flag"
            }
        )
        .into());
    }
    Ok(())
}

/// Moves by copy, flag and expunge (a server without MOVE). The copy is made only once the removal is known to be
/// possible; if the removal then fails, the message exists in both folders, and the error says so.
fn move_by_copy(
    caps: &[String],
    uid: u32,
    to: &str,
    copy: &mut dyn FnMut() -> Res<()>,
    exec: &mut dyn FnMut(&str) -> Res<()>,
) -> Res<()> {
    uid_expunge(caps, uid)?;
    copy().map_err(|e| format!("copy to {to} refused: {e}"))?;
    delete_one(caps, uid, exec).map_err(|e| format!("copied to {to}, but not removed from this folder: {e}").into())
}

#[cfg(test)]
mod tests {
    #[test]
    fn preview_keeps_headers_past_four_kib() {
        let mut head = Vec::new();
        for i in 0..80 {
            head.extend_from_slice(format!("Received: from relay{i}.example.net by mx.example.org\r\n").as_bytes());
        }
        head.extend_from_slice(b"From: Alice <alice@example.org>\r\nSubject: =?UTF-8?Q?S=C3=A9curit=C3=A9?=\r\n");
        head.extend_from_slice(b"Date: Wed, 2 Dec 2026 15:42:51 +0000\r\nContent-Type: text/plain\r\n\r\n");
        assert!(head.len() > 4096);
        join_preview(&mut head, b"Hello there");
        let m = mail_parser::MessageParser::new().parse(&head).expect("parsed");
        assert_eq!(m.subject(), Some("Sécurité"));
        assert_eq!(
            m.from().and_then(|l| l.first()).and_then(|a| a.address()),
            Some("alice@example.org")
        );
        assert!(m.date().is_some());
        assert_eq!(m.body_text(0).as_deref().map(str::trim), Some("Hello there"));
    }

    use super::*;

    #[test]
    fn without_uidplus_no_global_expunge_is_ever_issued() {
        let with = vec!["IMAP4REV1".to_string(), "UIDPLUS".to_string()];
        assert_eq!(uid_expunge(&with, 42).expect("ok"), "UID EXPUNGE 42");
        let without = vec!["IMAP4REV1".to_string(), "IDLE".to_string()];
        let e = uid_expunge(&without, 42).expect_err("refused");
        assert!(
            e.contains("does not support UIDPLUS") && e.contains("not to purge other messages"),
            "{e}"
        );
    }

    fn run_delete(caps: &[&str], fail_on: Option<&str>) -> (Res<()>, Vec<String>) {
        let caps: Vec<String> = caps.iter().map(ToString::to_string).collect();
        let mut seen = Vec::new();
        let r = delete_one(&caps, 7, &mut |c| {
            seen.push(c.to_string());
            if fail_on.is_some_and(|f| c.starts_with(f)) {
                Err("NO".into())
            } else {
                Ok(())
            }
        });
        (r, seen)
    }

    #[test]
    fn a_failed_expunge_takes_the_deleted_flag_off_again() {
        let (r, seen) = run_delete(&["UIDPLUS"], Some("UID EXPUNGE"));
        let e = r.expect_err("failed");
        assert_eq!(
            seen,
            [
                "UID STORE 7 +FLAGS (\\Deleted)",
                "UID EXPUNGE 7",
                "UID STORE 7 -FLAGS (\\Deleted)"
            ]
        );
        assert!(e.contains("taken off again") && e.contains("still in place"), "{e}");
    }

    #[test]
    fn a_failed_expunge_says_so_when_the_flag_cannot_be_taken_off() {
        let (r, _) = run_delete(&["UIDPLUS"], Some("UID "));
        // The first command already fails: nothing was changed and the error is the server's.
        assert!(r.is_err());
        let caps = vec!["UIDPLUS".to_string()];
        let mut n = 0;
        let e = delete_one(&caps, 7, &mut |_| {
            n += 1;
            if n == 1 { Ok(()) } else { Err("NO".into()) }
        })
        .expect_err("failed");
        assert!(e.contains("may still carry"), "{e}");
    }

    #[test]
    fn no_global_expunge_is_ever_issued_by_remove_or_move() {
        for caps in [&["IMAP4REV1"][..], &["UIDPLUS"], &["MOVE"], &["MOVE", "UIDPLUS"]] {
            let (r, seen) = run_delete(caps, None);
            assert_eq!(r.is_ok(), caps.contains(&"UIDPLUS"));
            assert!(seen.iter().all(|c| c.starts_with("UID ")), "{caps:?}: {seen:?}");
            let caps: Vec<String> = caps.iter().map(ToString::to_string).collect();
            let mut cmds = Vec::new();
            let mut copied = false;
            let r = move_by_copy(
                &caps,
                7,
                "Archive",
                &mut || {
                    copied = true;
                    Ok(())
                },
                &mut |c| {
                    cmds.push(c.to_string());
                    Ok(())
                },
            );
            assert!(cmds.iter().all(|c| c.starts_with("UID ")), "{caps:?}: {cmds:?}");
            // Without UIDPLUS: refused, and not even the copy was made.
            assert_eq!((r.is_ok(), copied), (caps.contains(&"UIDPLUS".to_string()), r.is_ok()));
        }
    }

    #[test]
    fn utf7_round_trip() {
        for name in ["INBOX", "Envoyés", "Dossier & co", "日本語/Été", "a&b"] {
            assert_eq!(utf7_decode(&utf7_encode(name)), name, "{name}");
        }
        assert_eq!(utf7_encode("Envoyés"), "Envoy&AOk-s");
        assert_eq!(utf7_decode("Brouillons &- co"), "Brouillons & co");
    }

    #[test]
    fn strings_and_numbers() {
        let (a, rest) = parse_string("\"a \\\"b\\\"\" tail", &[], &mut 0);
        assert_eq!(a, "a \"b\"");
        assert_eq!(rest, " tail");
        let (n, _) = parse_string("NIL x", &[], &mut 0);
        assert_eq!(n, "");
        assert_eq!(number_after("* 3 FETCH (UID 4521 FLAGS ())", "UID "), Some(4521));
    }

    #[test]
    fn a_login_never_prints_its_secret_and_the_pool_ignores_it() {
        let l = |t: &str| Login {
            host: "imap.example.org".into(),
            port: 993,
            user: "a@example.org".into(),
            password: t.into(),
            xoauth: true,
        };
        let shown = format!("{:?}", l("ya29.secret-token"));
        assert!(!shown.contains("secret-token") && shown.contains("<hidden>") && shown.contains("a@example.org"));
        assert_eq!(
            l("token-1").key(),
            l("token-2").key(),
            "a new token is the same pool entry"
        );
        let mut other = l("token-1");
        other.user = "b@example.org".into();
        assert_ne!(other.key(), l("token-1").key());
    }

    #[test]
    fn a_server_sending_endless_untagged_lines_is_given_up_on() {
        let mut read_count = 0usize;
        let mut sent = 0usize;
        let e = auth_dialogue(
            "a1",
            &mut || {
                read_count += 1;
                Ok("* OK still thinking".to_string())
            },
            &mut |_| {
                sent += 1;
                Ok(())
            },
        )
        .expect_err("gives up");
        assert!(e.contains("more than 50 lines"), "{e}");
        assert_eq!((read_count, sent), (MAX_AUTH_LINES, 0));
        // An answer within the cap still works, noise before it included, as does a refusal after one challenge.
        let mut lines = vec!["* CAPABILITY X".to_string(); 10];
        lines.push("a1 OK done".into());
        lines.reverse();
        assert!(auth_dialogue("a1", &mut || Ok(lines.pop().expect("line")), &mut |_| Ok(())).is_ok());
        let mut lines = vec![
            "+ eyJzdGF0dXMiOiI0MDEifQ==".to_string(),
            "a1 NO AUTHENTICATE failed".into(),
        ];
        lines.reverse();
        let mut replies = Vec::new();
        let e = auth_dialogue("a1", &mut || Ok(lines.pop().expect("line")), &mut |b| {
            replies.push(b.to_vec());
            Ok(())
        })
        .expect_err("refused");
        assert_eq!(
            (e.as_str(), replies),
            ("NO AUTHENTICATE failed", vec![b"\r\n".to_vec()])
        );
    }

    #[test]
    fn the_xoauth2_dialogue_is_capped_at_three_turns() {
        let mut n = 0;
        for _ in 0..3 {
            assert!(count_turn(&mut n).is_ok());
        }
        assert!(count_turn(&mut n).is_err());
    }

    #[test]
    fn quoting() {
        assert!(matches!(string("plain")[0], Seg::T(_)));
        assert!(matches!(string("café")[0], Seg::L(_)));
    }
}
