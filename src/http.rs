//! HTTP in and out without a socket in the way of the logic: a request and a response are plain values, and a
//! small server loop (one thread per request) turns them into bytes.

use crate::util;
use std::collections::HashMap;
use std::io::Read;
use std::sync::Arc;

const MAX_BODY: u64 = 14 * 1024 * 1024;
/// The OAuth endpoints are open to anyone before any authentication, and their bodies are small forms or JSON.
const MAX_OAUTH_BODY: u64 = 64 * 1024;

fn body_cap(path: &str) -> u64 {
    if path.starts_with("/oauth/") {
        MAX_OAUTH_BODY
    } else if crate::uploads::is_upload_path(path) {
        (crate::uploads::MAX_FILE + crate::uploads::MAX_OVERHEAD) as u64
    } else {
        MAX_BODY
    }
}

/// Which door the request came through, and what that door proves about the visitor.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Origin {
    /// The public address: nothing is believed about the visitor.
    Public,
    /// Behind Tailscale serve: the tailnet login, if the sender is the trusted proxy.
    Tailnet(Option<String>),
    /// Behind Home Assistant ingress: the Home Assistant user name, if the sender is the trusted proxy.
    Ingress(Option<String>),
}

#[derive(Clone, Debug)]
pub struct Req {
    pub method: String,
    pub path: String,
    pub query: HashMap<String, String>,
    /// Lowercase names.
    pub headers: HashMap<String, String>,
    pub body: Vec<u8>,
    pub ip: String,
    pub origin: Origin,
}

impl Req {
    pub fn header(&self, name: &str) -> &str {
        self.headers.get(name).map_or("", String::as_str)
    }

    /// The address the visitor typed (X-Forwarded-Host if a proxy set it, else Host).
    pub fn host(&self) -> &str {
        let f = self.header("x-forwarded-host");
        if f.is_empty() {
            self.header("host")
        } else {
            f.split(',').next().unwrap_or("").trim()
        }
    }

    pub fn form(&self) -> HashMap<String, String> {
        util::form(&String::from_utf8_lossy(&self.body))
    }

    pub fn json(&self) -> Option<serde_json::Value> {
        serde_json::from_slice(&self.body).ok()
    }

    /// `Authorization: Bearer …`
    pub fn bearer(&self) -> Option<String> {
        let h = self.header("authorization").trim();
        let (scheme, token) = h.split_once(' ')?;
        (scheme.eq_ignore_ascii_case("bearer") && !token.trim().is_empty()).then(|| token.trim().to_string())
    }
}

#[derive(Clone, Debug)]
pub struct Resp {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Resp {
    pub fn json(status: u16, v: &serde_json::Value) -> Resp {
        Resp {
            status,
            headers: vec![
                ("Content-Type".into(), "application/json".into()),
                ("Cache-Control".into(), "no-store".into()),
            ],
            body: v.to_string().into_bytes(),
        }
    }

    pub fn html(status: u16, body: String) -> Resp {
        Resp {
            status,
            headers: vec![
                ("Content-Type".into(), "text/html; charset=utf-8".into()),
                ("Cache-Control".into(), "no-store".into()),
                ("X-Frame-Options".into(), "DENY".into()),
                ("Referrer-Policy".into(), "no-referrer".into()),
                (
                    "Content-Security-Policy".into(),
                    "default-src 'none'; img-src data:; style-src 'unsafe-inline'; form-action 'self' https:; frame-ancestors 'none'; base-uri 'none'".into(),
                ),
            ],
            body: body.into_bytes(),
        }
    }

    /// Narrows where a form of this page may send the browser (what is `'self' https:` for the consent page).
    pub fn with_form_action(mut self, sources: &str) -> Resp {
        for (k, v) in &mut self.headers {
            if k.eq_ignore_ascii_case("content-security-policy") {
                *v = v.replace("form-action 'self' https:;", &format!("form-action {sources};"));
            }
        }
        self
    }

    pub fn text(status: u16, body: &str) -> Resp {
        Resp {
            status,
            headers: vec![("Content-Type".into(), "text/plain; charset=utf-8".into())],
            body: body.as_bytes().to_vec(),
        }
    }

    pub fn empty(status: u16) -> Resp {
        Resp {
            status,
            headers: vec![],
            body: vec![],
        }
    }

    pub fn redirect(to: &str) -> Resp {
        Resp::empty(302).with("Location", to)
    }

    pub fn with(mut self, name: &str, value: &str) -> Resp {
        self.headers.push((name.into(), value.into()));
        self
    }
}

pub type Handler = Arc<dyn Fn(Req) -> Resp + Send + Sync>;

/// What a listener believes about the proxy in front of it.
#[derive(Clone)]
pub struct Door {
    pub kind: DoorKind,
    /// Addresses whose identity headers are believed.
    pub trusted: Vec<String>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum DoorKind {
    Public,
    Tailnet,
    Ingress,
}

fn peer_ip(rq: &tiny_http::Request) -> String {
    rq.remote_addr().map(|a| a.ip().to_string()).unwrap_or_default()
}

fn is_private(ip: &str) -> bool {
    ip.parse::<std::net::IpAddr>().is_ok_and(|a| match a {
        std::net::IpAddr::V4(v) => v.is_private() || v.is_loopback() || v.is_link_local(),
        std::net::IpAddr::V6(v) => v.is_loopback() || (v.segments()[0] & 0xfe00) == 0xfc00,
    })
}

type Built = Result<(tiny_http::Request, Req), Box<(tiny_http::Request, Resp)>>;

/// The address the per-IP limits count. Behind a proxy it is in X-Forwarded-For, and only believed from a private sender.
/// Each proxy appends the address it saw, so the rightmost entry is the one added by our trusted proxy; the entries to
/// its left are written by the client and can be anything.
fn client_ip(peer: &str, headers: &HashMap<String, String>) -> String {
    if is_private(peer) {
        headers
            .get("x-forwarded-for")
            .and_then(|v| v.rsplit(',').next())
            .map(str::trim)
            // Anything that is not an address (garbage, a name, an empty entry) is not believed.
            .filter(|s| s.parse::<std::net::IpAddr>().is_ok())
            .map_or_else(|| peer.to_string(), str::to_string)
    } else {
        peer.to_string()
    }
}

/// The headers by lowercase name. A field that comes on several lines is one list (RFC 7230, section 3.2.2): the values
/// are joined with a comma, in order. For X-Forwarded-For this keeps the entry added last, by the proxy, at the right.
fn collect_headers<'a>(lines: impl Iterator<Item = (&'a str, &'a str)>) -> HashMap<String, String> {
    let mut headers: HashMap<String, String> = HashMap::new();
    for (name, value) in lines {
        let name = name.to_ascii_lowercase();
        if name == "x-forwarded-for"
            && let Some(old) = headers.get_mut(&name)
        {
            old.push_str(", ");
            old.push_str(value);
        } else {
            headers.insert(name, value.to_string());
        }
    }
    headers
}

fn build(mut rq: tiny_http::Request, door: &Door) -> Built {
    let headers = collect_headers(
        rq.headers()
            .iter()
            .map(|h| (h.field.as_str().as_str(), h.value.as_str())),
    );
    let url = rq.url().to_string();
    let (path, q) = url.split_once('?').unwrap_or((&url, ""));
    let (path, query) = (util::percent_decode(path), util::form(q));
    let mut body = Vec::new();
    let cap = body_cap(&path);
    // An upload may be big: it is not even read from the public internet, nor from someone who does not show a token.
    if crate::uploads::is_upload_path(&path) {
        if crate::uploads::from_funnel(&headers) {
            return Err(Box::new((rq, Resp::text(403, crate::uploads::PRIVATE_ONLY))));
        }
        if !headers.get("authorization").is_some_and(|h| h.trim().len() > 7)
            && !query
                .get("ticket")
                .is_some_and(|t| crate::uploads::looks_like_ticket(t))
        {
            return Err(Box::new((rq, Resp::text(401, "unauthorized"))));
        }
    }
    if let Some(n) = rq.body_length()
        && n as u64 > cap
    {
        return Err(Box::new((rq, Resp::text(413, "request too large"))));
    }
    let _ = rq.as_reader().take(cap + 1).read_to_end(&mut body);
    if body.len() as u64 > cap {
        return Err(Box::new((rq, Resp::text(413, "request too large"))));
    }
    let peer = peer_ip(&rq);
    let trusted = door.trusted.iter().any(|t| t == &peer);
    let ip = client_ip(&peer, &headers);
    let origin = match door.kind {
        DoorKind::Public => Origin::Public,
        DoorKind::Tailnet => Origin::Tailnet(
            trusted
                .then(|| headers.get("tailscale-user-login").map(|s| s.to_lowercase()))
                .flatten()
                .filter(|s| !s.is_empty()),
        ),
        DoorKind::Ingress => Origin::Ingress(
            trusted
                .then(|| {
                    headers
                        .get("x-remote-user-name")
                        .or_else(|| headers.get("x-remote-user-id"))
                        .map(|s| s.to_lowercase())
                })
                .flatten()
                .filter(|s| !s.is_empty()),
        ),
    };
    let req = Req {
        method: rq.method().as_str().to_ascii_uppercase(),
        path,
        query,
        headers,
        body,
        ip,
        origin,
    };
    Ok((rq, req))
}

fn send(rq: tiny_http::Request, r: Resp) {
    let mut response = tiny_http::Response::from_data(r.body).with_status_code(r.status);
    for (k, v) in r.headers {
        if let Ok(h) = tiny_http::Header::from_bytes(k.as_bytes(), v.as_bytes()) {
            response.add_header(h);
        }
    }
    let _ = rq.respond(response);
}

/// Home Assistant shows the page in a frame of its own: the page may be framed by its own origin (and only that).
fn allow_framing(mut r: Resp) -> Resp {
    r.headers.retain(|(k, _)| !k.eq_ignore_ascii_case("x-frame-options"));
    for (k, v) in &mut r.headers {
        if k.eq_ignore_ascii_case("content-security-policy") {
            *v = v.replace("frame-ancestors 'none'", "frame-ancestors 'self'");
        }
    }
    r
}

/// Serves forever: one thread per request, so a slow mailbox never holds the others.
pub fn serve(listen: &str, door: Door, handler: Handler) -> Result<(), String> {
    let server = tiny_http::Server::http(listen).map_err(|e| format!("cannot listen on {listen}: {e}"))?;
    for rq in server.incoming_requests() {
        let (door, handler) = (door.clone(), handler.clone());
        std::thread::spawn(move || match build(rq, &door) {
            Ok((rq, req)) => {
                let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| handler(req)))
                    .unwrap_or_else(|_| Resp::text(500, "internal error"));
                send(
                    rq,
                    if door.kind == DoorKind::Ingress {
                        allow_framing(r)
                    } else {
                        r
                    },
                );
            }
            Err(b) => send(b.0, b.1),
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn xff(v: &str) -> HashMap<String, String> {
        HashMap::from([("x-forwarded-for".to_string(), v.to_string())])
    }

    #[test]
    fn the_rightmost_forwarded_address_is_the_visitor_seen_by_the_proxy() {
        assert_eq!(
            client_ip("172.30.32.2", &xff("1.1.1.1, 2.2.2.2, 203.0.113.9")),
            "203.0.113.9"
        );
        assert_eq!(client_ip("172.30.32.2", &xff("203.0.113.9")), "203.0.113.9");
        assert_eq!(client_ip("172.30.32.2", &xff("6.6.6.6,  203.0.113.9 ")), "203.0.113.9");
    }

    #[test]
    fn the_header_is_ignored_from_a_public_sender_or_when_empty() {
        assert_eq!(client_ip("198.51.100.4", &xff("1.1.1.1")), "198.51.100.4");
        assert_eq!(client_ip("172.30.32.2", &xff("")), "172.30.32.2");
        assert_eq!(client_ip("172.30.32.2", &HashMap::new()), "172.30.32.2");
    }

    #[test]
    fn oauth_bodies_are_capped_at_64_kb_before_authentication() {
        assert_eq!(body_cap("/oauth/register"), 64 * 1024);
        assert_eq!(body_cap("/oauth/token"), 64 * 1024);
        assert_eq!(body_cap("/mcp"), 14 * 1024 * 1024);
        assert_eq!(body_cap("/"), 14 * 1024 * 1024);
        assert_eq!(body_cap("/mcp/ann/attachments"), 25 * 1024 * 1024 + 64 * 1024);
        assert_eq!(body_cap("/attachments"), 25 * 1024 * 1024 + 64 * 1024);
    }

    #[test]
    fn repeated_forwarded_lines_are_joined_and_the_last_entry_wins() {
        let h = collect_headers(
            [
                ("X-Forwarded-For", "6.6.6.6"),
                ("Host", "a"),
                ("x-forwarded-for", "203.0.113.9"),
            ]
            .into_iter(),
        );
        assert_eq!(h["x-forwarded-for"], "6.6.6.6, 203.0.113.9");
        assert_eq!(h["host"], "a");
        assert_eq!(client_ip("172.30.32.2", &h), "203.0.113.9");
    }

    #[test]
    fn an_entry_that_is_not_an_address_is_ignored() {
        for v in ["1.1.1.1, garbage", "1.1.1.1, 2.2.2.2:80", "unknown", "1.1.1.1,"] {
            assert_eq!(client_ip("172.30.32.2", &xff(v)), "172.30.32.2", "{v}");
        }
        assert_eq!(client_ip("172.30.32.2", &xff("x, 2001:db8::1")), "2001:db8::1");
    }

    /// One raw request to a real server on this machine: the status line of the answer.
    fn status_of(port: u16, request: &[u8]) -> String {
        use std::io::Write;
        let mut s = std::net::TcpStream::connect(("127.0.0.1", port)).expect("connect");
        s.set_read_timeout(Some(std::time::Duration::from_secs(10)))
            .expect("timeout");
        // The server may answer and close before the whole body is sent: a failed write is fine.
        let _ = s.write_all(request);
        let mut out = Vec::new();
        let mut buf = [0u8; 512];
        while !out.windows(2).any(|w| w == b"\r\n") {
            match s.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => out.extend_from_slice(&buf[..n]),
            }
        }
        String::from_utf8_lossy(&out).lines().next().unwrap_or("").to_string()
    }

    #[test]
    fn build_refuses_a_big_oauth_body_before_the_handler_but_not_elsewhere() {
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .expect("bind")
            .local_addr()
            .expect("addr")
            .port();
        let handler: Handler = Arc::new(|_| Resp::text(200, "ok"));
        let door = Door {
            kind: DoorKind::Public,
            trusted: vec![],
        };
        std::thread::spawn(move || {
            let _ = serve(&format!("127.0.0.1:{port}"), door, handler);
        });
        std::thread::sleep(std::time::Duration::from_millis(300));
        let post = |path: &str, n: usize| {
            let mut r = format!("POST {path} HTTP/1.1\r\nHost: x\r\nContent-Length: {n}\r\nConnection: close\r\n\r\n")
                .into_bytes();
            r.extend(std::iter::repeat_n(b'a', n));
            status_of(port, &r)
        };
        assert!(post("/oauth/register", 70 * 1024).contains("413"));
        assert!(post("/oauth/token", 64 * 1024 + 1).contains("413"));
        assert!(post("/oauth/token", 64 * 1024).contains("200"));
        assert!(post("/mcp", 70 * 1024).contains("200"));
    }

    #[test]
    fn an_upload_without_a_token_is_refused_and_one_over_25_mb_is_refused_before_it_is_read() {
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .expect("bind")
            .local_addr()
            .expect("addr")
            .port();
        let handler: Handler = Arc::new(|_| Resp::text(200, "ok"));
        let door = Door {
            kind: DoorKind::Public,
            trusted: vec![],
        };
        std::thread::spawn(move || {
            let _ = serve(&format!("127.0.0.1:{port}"), door, handler);
        });
        std::thread::sleep(std::time::Duration::from_millis(300));
        let head = |auth: &str, n: usize| {
            format!(
                "POST /mcp/ann/attachments HTTP/1.1\r\nHost: x\r\n{auth}Content-Length: {n}\r\nConnection: close\r\n\r\n"
            )
        };
        let bearer = "Authorization: Bearer abc\r\n";
        // No token: refused without reading the body. A token: the handler answers. Too big: refused on the length alone.
        let with_body = |auth: &str, n: usize| {
            let mut r = head(auth, n).into_bytes();
            r.extend(std::iter::repeat_n(b'a', n));
            r
        };
        let st = status_of(port, &with_body("", 100));
        assert!(st.contains("401"), "{st}");
        assert!(status_of(port, &with_body("", 70 * 1024)).contains("401"));
        let st = status_of(port, head(bearer, 30 * 1024 * 1024).as_bytes());
        assert!(st.contains("413"), "{st}");
        let funnel = "Authorization: Bearer abc\r\nTailscale-Funnel-Request: ?1\r\n";
        assert!(status_of(port, head(funnel, 30 * 1024 * 1024).as_bytes()).contains("403"));
        let link = |t: &str| {
            format!(
                "POST /attachments?ticket={t} HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello"
            )
        };
        assert!(status_of(port, link(&"a".repeat(48)).as_bytes()).contains("200"));
        assert!(status_of(port, link("abc").as_bytes()).contains("401"));
        let mut small = head(bearer, 5).into_bytes();
        small.extend_from_slice(b"hello");
        assert!(status_of(port, &small).contains("200"));
    }
}
