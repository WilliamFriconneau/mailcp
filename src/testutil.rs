//! Test helpers: a small HTTP server on this machine that answers each request with the next canned answer.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};

/// Every request received, whole (head and body).
pub type Seen = Arc<Mutex<Vec<String>>>;

/// Answers each request with the next (status, body) and keeps what it received. The answers are made by `make` from the
/// port, so that a page can point to the next one. Returns the base address (`http://127.0.0.1:<port>`).
pub fn fake_server_with(make: impl FnOnce(u16) -> Vec<(u16, String)>) -> (String, Seen) {
    let l = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = l.local_addr().expect("addr").port();
    let answers = make(port);
    let seen: Seen = Arc::new(Mutex::new(Vec::new()));
    let log = seen.clone();
    std::thread::spawn(move || {
        for (status, body) in answers {
            let Ok((mut s, _)) = l.accept() else { return };
            let mut raw = Vec::new();
            let mut buf = [0u8; 4096];
            loop {
                let n = s.read(&mut buf).unwrap_or(0);
                if n == 0 {
                    break;
                }
                raw.extend_from_slice(&buf[..n]);
                let text = String::from_utf8_lossy(&raw).into_owned();
                if let Some((head, rest)) = text.split_once("\r\n\r\n") {
                    let want = head
                        .lines()
                        .find_map(|l| {
                            l.to_ascii_lowercase()
                                .strip_prefix("content-length:")
                                .map(|v| v.trim().parse::<usize>().unwrap_or(0))
                        })
                        .unwrap_or(0);
                    if rest.len() >= want {
                        log.lock().expect("log").push(text);
                        break;
                    }
                }
            }
            let reply = format!(
                "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = s.write_all(reply.as_bytes());
        }
    });
    (format!("http://127.0.0.1:{port}"), seen)
}

pub fn fake_server(answers: Vec<(u16, String)>) -> (String, Seen) {
    fake_server_with(|_| answers)
}

/// A Graph client on a fake server (`base`), tokens from `token_url`.
pub fn graph_on(base: &str, token_url: &str) -> crate::graph::Graph {
    let s = crate::auth::Session::new(
        crate::auth::Provider::Microsoft,
        crate::auth::Endpoints {
            auth_url: String::new(),
            token_url: token_url.into(),
            userinfo_url: String::new(),
        },
        crate::auth::Client {
            id: "x".into(),
            secret: String::new(),
        },
        ("ann", "w"),
        &crate::state::OAuthLink {
            provider: "microsoft".into(),
            refresh_token: "r".into(),
            needs_reconnect: false,
            drive_notes: false,
        },
        None,
    );
    crate::graph::Graph::with_base(s, &format!("{base}/v1.0"))
}

/// A signed-in Google session whose tokens come from `token_url`.
pub fn google_session(token_url: &str) -> std::sync::Arc<crate::auth::Session> {
    crate::auth::Session::new(
        crate::auth::Provider::Google,
        crate::auth::Endpoints {
            auth_url: String::new(),
            token_url: token_url.into(),
            userinfo_url: String::new(),
        },
        crate::auth::Client {
            id: "x".into(),
            secret: "s".into(),
        },
        ("ann", "g"),
        &crate::state::OAuthLink {
            provider: "google".into(),
            refresh_token: "r".into(),
            needs_reconnect: false,
            drive_notes: true,
        },
        None,
    )
}
