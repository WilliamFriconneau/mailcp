//! A minimal HTTPS/1.1 client for WebDAV: any method (PROPFIND, REPORT, MKCOL…), one request per connection,
//! bodies with a length or chunked. General HTTP libraries refuse the WebDAV methods, hence this.

use crate::util::Res;
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::Duration;

const MAX_ANSWER: usize = 64 * 1024 * 1024;

pub struct Answer {
    pub status: u16,
    /// Lowercase names.
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Answer {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|(k, _)| k == name).map(|(_, v)| v.as_str())
    }
}

/// `https://host[:port]/path?query` -> (host, port, path and query)
fn split(url: &str) -> Res<(String, u16, String)> {
    let rest = url
        .strip_prefix("https://")
        .ok_or_else(|| format!("only https:// addresses are used: {url}"))?;
    let (authority, path) = rest
        .split_once('/')
        .map(|(a, p)| (a, format!("/{p}")))
        .unwrap_or((rest, "/".into()));
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) if p.chars().all(|c| c.is_ascii_digit()) && !p.is_empty() => {
            (h, p.parse().map_err(|_| format!("bad port in {url}"))?)
        }
        _ => (authority, 443),
    };
    if host.is_empty() || host.contains(['@', ' ']) {
        return Err(format!("bad address: {url}").into());
    }
    Ok((host.to_string(), port, path))
}

/// Plain `http://` is read only for a local test server, and only when the caller allowed it: the host must be a
/// loopback IP address (127.0.0.1 or [::1], never a name), so that nothing travels in clear over a network.
fn split_loopback(url: &str) -> Res<(String, u16, String)> {
    let rest = url
        .strip_prefix("http://")
        .ok_or_else(|| format!("only https:// addresses are used: {url}"))?;
    let (authority, path) = rest
        .split_once('/')
        .map(|(a, p)| (a, format!("/{p}")))
        .unwrap_or((rest, "/".into()));
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) if !h.ends_with(':') && !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()) => {
            (h, p.parse().map_err(|_| format!("bad port in {url}"))?)
        }
        _ => (authority, 80),
    };
    let ip = host.trim_start_matches('[').trim_end_matches(']');
    if !ip.parse::<std::net::IpAddr>().is_ok_and(|a| a.is_loopback()) {
        return Err(format!("only https:// addresses are used: {url}").into());
    }
    Ok((ip.to_string(), port, path))
}

trait Io: Read + Write {}
impl<T: Read + Write> Io for T {}

/// HTTPS only.
pub fn request(method: &str, url: &str, headers: &[(String, String)], body: &[u8], timeout: Duration) -> Res<Answer> {
    request_inner(method, url, headers, body, timeout, false)
}

fn request_inner(
    method: &str,
    url: &str,
    headers: &[(String, String)],
    body: &[u8],
    timeout: Duration,
    allow_loopback: bool,
) -> Res<Answer> {
    request_limited(method, url, headers, body, timeout, allow_loopback, MAX_ANSWER, None)
}

/// HTTPS only, for a page of someone else's (a published calendar): the answer is cut off beyond `max_body` bytes
/// (an error), and the whole exchange must end within twice the timeout.
pub fn request_capped(url: &str, headers: &[(String, String)], timeout: Duration, max_body: usize) -> Res<Answer> {
    request_limited(
        "GET",
        url,
        headers,
        b"",
        timeout,
        cfg!(test),
        max_body,
        Some(std::time::Instant::now() + timeout * 2),
    )
}

/// The entry of the OAuth and Graph clients. HTTPS only too: the loopback exception exists in test builds only (a fake
/// token server), and is not compiled into the program at all.
pub fn request_oauth(
    method: &str,
    url: &str,
    headers: &[(String, String)],
    body: &[u8],
    timeout: Duration,
) -> Res<Answer> {
    request_inner(method, url, headers, body, timeout, cfg!(test))
}

/// A request that only reads or asks (GET, PROPFIND, REPORT...) is asked again, up to three times with growing waits,
/// when the network fails (no answer, connection cut). One that changes something is sent once: it may have arrived.
#[allow(clippy::too_many_arguments)]
fn request_limited(
    method: &str,
    url: &str,
    headers: &[(String, String)],
    body: &[u8],
    timeout: Duration,
    allow_loopback: bool,
    max_body: usize,
    deadline: Option<std::time::Instant>,
) -> Res<Answer> {
    let safe = ["GET", "HEAD", "OPTIONS", "PROPFIND", "REPORT"].contains(&method);
    crate::util::retry_transient(if safe { 3 } else { 1 }, || {
        request_once(method, url, headers, body, timeout, allow_loopback, max_body, deadline)
    })
}

#[allow(clippy::too_many_arguments)]
fn request_once(
    method: &str,
    url: &str,
    headers: &[(String, String)],
    body: &[u8],
    timeout: Duration,
    allow_loopback: bool,
    max_body: usize,
    deadline: Option<std::time::Instant>,
) -> Res<Answer> {
    let plain = url.starts_with("http://");
    if plain && !allow_loopback {
        return Err(format!("only https:// addresses are used: {url}").into());
    }
    let (host, port, path) = if plain { split_loopback(url)? } else { split(url)? };
    let addr = (host.as_str(), port)
        .to_socket_addrs()
        .map_err(|e| format!("cannot resolve {host}: {e}"))?
        .next()
        .ok_or_else(|| format!("no address for {host}"))?;
    let tcp = TcpStream::connect_timeout(&addr, crate::util::net_timeout(15))
        .map_err(|e| format!("cannot reach {host}:{port}: {e}"))?;
    let _ = tcp.set_read_timeout(Some(if std::env::var("MAILCP_NET_TIMEOUT").is_ok() {
        crate::util::net_timeout(60)
    } else {
        timeout
    }));
    let _ = tcp.set_write_timeout(Some(crate::util::net_timeout(60)));
    let mut s: Box<dyn Io> = if plain {
        Box::new(tcp)
    } else {
        let name =
            rustls::pki_types::ServerName::try_from(host.clone()).map_err(|e| format!("bad host name {host}: {e}"))?;
        let conn = rustls::ClientConnection::new(crate::imap::tls_config(), name).map_err(|e| format!("TLS: {e}"))?;
        Box::new(rustls::StreamOwned::new(conn, tcp))
    };

    let mut head = format!(
        "{method} {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\nUser-Agent: mailcp\r\nAccept-Encoding: identity\r\nContent-Length: {}\r\n",
        body.len()
    );
    for (k, v) in headers {
        if k.contains(['\r', '\n', ':']) || v.contains(['\r', '\n']) {
            return Err("bad header".into());
        }
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    head.push_str("\r\n");
    s.write_all(head.as_bytes())
        .and_then(|_| s.write_all(body))
        .and_then(|_| s.flush())
        .map_err(|e| format!("cannot send to {host}: {e}"))?;

    let mut raw = Vec::new();
    let mut chunk = [0u8; 16384];
    let (status, headers, body_start) = loop {
        if let Some(i) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            let text = String::from_utf8_lossy(&raw[..i]).into_owned();
            let mut lines = text.split("\r\n");
            let status = lines
                .next()
                .and_then(|l| l.split_whitespace().nth(1))
                .and_then(|c| c.parse::<u16>().ok())
                .ok_or("bad answer from the server")?;
            let hs: Vec<(String, String)> = lines
                .filter_map(|l| {
                    l.split_once(':')
                        .map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_string()))
                })
                .collect();
            break (status, hs, i + 4);
        }
        match s.read(&mut chunk) {
            Ok(0) => return Err("the server closed the connection".into()),
            Ok(n) => raw.extend_from_slice(&chunk[..n]),
            Err(e) => return Err(format!("cannot read from {host}: {e}").into()),
        }
    };
    let get = |n: &str| headers.iter().find(|(k, _)| k == n).map(|(_, v)| v.clone());
    let mut body = raw[body_start..].to_vec();
    let no_body = method == "HEAD" || status == 204 || status == 304 || (100..200).contains(&status);
    if no_body {
        body.clear();
    } else if get("transfer-encoding").is_some_and(|t| t.to_ascii_lowercase().contains("chunked")) {
        body = read_chunked(&mut s, body, max_body, deadline)?;
    } else {
        let want = get("content-length").and_then(|v| v.parse::<usize>().ok());
        if want.is_some_and(|w| w > max_body) {
            return Err("the answer is too large".into());
        }
        loop {
            if deadline.is_some_and(|d| std::time::Instant::now() > d) {
                return Err("the server is too slow".into());
            }
            if want.is_some_and(|w| body.len() >= w) {
                body.truncate(want.unwrap_or(0));
                break;
            }
            if body.len() > max_body {
                return Err("the answer is too large".into());
            }
            match s.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => body.extend_from_slice(&chunk[..n]),
                // A server that closes without a close_notify: what came is all there is.
                Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => break,
                Err(e) => return Err(format!("cannot read from {host}: {e}").into()),
            }
        }
    }
    Ok(Answer { status, headers, body })
}

fn read_chunked(
    s: &mut impl Read,
    mut buf: Vec<u8>,
    max_body: usize,
    deadline: Option<std::time::Instant>,
) -> Res<Vec<u8>> {
    let mut out = Vec::new();
    let mut tmp = [0u8; 16384];
    let mut more = |buf: &mut Vec<u8>| -> Res<()> {
        if deadline.is_some_and(|d| std::time::Instant::now() > d) {
            return Err("the server is too slow".into());
        }
        match s.read(&mut tmp) {
            Ok(0) => Err("the answer was cut short".into()),
            Ok(n) => {
                buf.extend_from_slice(&tmp[..n]);
                Ok(())
            }
            Err(e) => Err(format!("cannot read the answer: {e}").into()),
        }
    };
    loop {
        let line_end = loop {
            if let Some(i) = buf.windows(2).position(|w| w == b"\r\n") {
                break i;
            }
            more(&mut buf)?;
        };
        let size_text = String::from_utf8_lossy(&buf[..line_end]).into_owned();
        let size = usize::from_str_radix(size_text.split(';').next().unwrap_or("").trim(), 16)
            .map_err(|_| "bad chunk size".to_string())?;
        buf.drain(..line_end + 2);
        if size == 0 {
            return Ok(out);
        }
        while buf.len() < size + 2 {
            more(&mut buf)?;
        }
        out.extend_from_slice(&buf[..size]);
        buf.drain(..size + 2);
        if out.len() > max_body {
            return Err("the answer is too large".into());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_addresses() {
        assert_eq!(
            split("https://dav.example.org/caldav/").expect("url"),
            ("dav.example.org".into(), 443, "/caldav/".into())
        );
        assert_eq!(split("https://h:8443").expect("url"), ("h".into(), 8443, "/".into()));
        assert!(split("http://h/").is_err());
        assert!(split("https://user@h/").is_err());
    }

    #[test]
    fn plain_http_is_for_the_machine_itself() {
        assert_eq!(
            split_loopback("http://127.0.0.1:8080/token").expect("url"),
            ("127.0.0.1".into(), 8080, "/token".into())
        );
        assert_eq!(
            split_loopback("http://[::1]:9/x").expect("v6"),
            ("::1".into(), 9, "/x".into())
        );
        // A name is never trusted, not even localhost; neither is another address.
        for bad in [
            "http://localhost:8080/",
            "http://example.org/",
            "http://127.0.0.1.example.org/",
            "http://10.0.0.1/",
            "http://[::2]/",
            "http://0.0.0.0/",
        ] {
            assert!(split_loopback(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn production_requests_refuse_plain_http_even_to_the_machine_itself() {
        let no = |u: &str| {
            let e = request("GET", u, &[], b"", Duration::from_secs(1)).err().expect(u);
            assert!(e.contains("only https"), "{e}");
        };
        no("http://127.0.0.1:1/");
        no("http://[::1]:1/");
        no("http://example.org/");
        // The OAuth entry refuses what is not loopback, in test builds too.
        let e = request_oauth("GET", "http://example.org/", &[], b"", Duration::from_secs(1))
            .err()
            .expect("remote");
        assert!(e.contains("only https"), "{e}");
    }

    #[test]
    fn reads_chunked_bodies() {
        let mut rest: &[u8] = b"lo\r\n6\r\n world\r\n0\r\n\r\n";
        let out = read_chunked(&mut rest, b"5\r\nhel".to_vec(), MAX_ANSWER, None).expect("chunks");
        assert_eq!(out, b"hello world");
    }
}
