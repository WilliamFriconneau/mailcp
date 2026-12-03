//! mailcp: an MCP server for mail, calendars, tasks and contacts, with sign-in for Claude on the web.

mod app;
mod auth;
mod config;
mod dav;
mod drive;
mod graph;
mod http;
mod httpc;
mod i18n;
mod ics;
mod imap;
mod mcp;
mod oauth;
mod provider;
mod seal;
mod state;
#[cfg(test)]
mod testutil;
mod tools;
mod uploads;
mod util;
mod web;
mod winzones;
mod xml;

use app::App;
use config::Config;
use http::{Door, DoorKind, Handler};
use state::{Account, Store, slug};
use std::sync::Arc;

fn run() -> Result<(), String> {
    let mut options = std::env::var("MAILCP_OPTIONS")
        .ok()
        .or_else(|| Some("/data/options.json".to_string()));
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        match a.as_str() {
            "--options" => options = args.next(),
            "--tools" => {
                // The table of the README.
                println!("| Tool | Area | Does |\n|---|---|---|");
                for t in tools::all() {
                    let kind = match t.kind {
                        tools::Kind::Read => "reads",
                        tools::Kind::Write => "changes",
                        tools::Kind::Send => "sends",
                    };
                    let first = t.description.split(". ").next().unwrap_or("").trim_end_matches('.');
                    println!("| `{}` | {} ({kind}) | {first} |", t.name, t.area);
                }
                return Ok(());
            }
            "--version" => {
                println!("mailcp {}", env!("CARGO_PKG_VERSION"));
                return Ok(());
            }
            other => return Err(format!("unknown argument {other} (usage: mailcp [--options FILE])")),
        }
    }
    let cfg = Config::load(options.as_deref())?;
    std::fs::create_dir_all(&cfg.data_dir).map_err(|e| format!("cannot create {}: {e}", cfg.data_dir.display()))?;
    let store = Store::open_with(Some(cfg.data_dir.clone()), Some(cfg.key_plan()))?;
    uploads::sweep(&uploads::dir_of(&cfg.data_dir));
    let seeds: Vec<Account> = cfg
        .seeds
        .iter()
        .map(|s| Account {
            id: slug(&s.label),
            person: s.person.clone(),
            label: s.label.clone(),
            user: s.user.clone(),
            password: s.password.clone(),
            display_name: s.display_name.clone(),
            imap_host: s.imap_host.clone(),
            imap_port: s.imap_port,
            smtp_host: s.smtp_host.clone(),
            smtp_port: s.smtp_port,
            dav_url: s.dav_url.clone(),
            timezone: s.timezone.clone(),
            from_options: true,
            oauth: None,
            kind: String::new(),
        })
        .collect();
    store.sync_seeds(&seeds)?;
    if cfg.public_url().is_empty() {
        eprintln!("warning: `public_url` is not set; Claude on the web cannot find this server");
    }
    eprintln!("mailcp {} starting", env!("CARGO_PKG_VERSION"));
    let (public, consent, ingress) = (
        cfg.listen.clone(),
        cfg.consent_listen.clone(),
        cfg.ingress_listen.clone(),
    );
    let doors = [
        (
            public,
            Door {
                kind: DoorKind::Public,
                trusted: vec![],
            },
        ),
        (
            consent,
            Door {
                kind: DoorKind::Tailnet,
                trusted: cfg.identity_trust.clone(),
            },
        ),
        (
            ingress,
            Door {
                kind: DoorKind::Ingress,
                trusted: vec![cfg.ingress_trust.clone()],
            },
        ),
    ];
    let app = Arc::new(App::new(cfg, store));
    // A listener that stops, by an error or a panic, stops the program with an error: the supervisor then starts it again.
    let (done, stopped) = std::sync::mpsc::channel::<Result<(), String>>();
    for (listen, door) in doors {
        let (app, done) = (app.clone(), done.clone());
        let handler: Handler = Arc::new(move |req| app::route(&app, req));
        std::thread::Builder::new()
            .name(LISTENER.into())
            .spawn(move || {
                let _ = done.send(http::serve(&listen, door, handler));
            })
            .map_err(|e| format!("cannot start a listener: {e}"))?;
    }
    match stopped.recv() {
        Ok(Ok(())) => Err("a listener stopped".to_string()),
        Ok(Err(e)) => Err(e),
        Err(_) => Err("the listeners are gone".to_string()),
    }
}

/// The name of the threads that accept connections.
const LISTENER: &str = "mailcp-listener";

fn main() {
    // A panic in the code that accepts connections must not leave a program that answers nothing: it exits with an error.
    // (A panic while answering one request is caught there and gives a 500; the program goes on.)
    let default = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        default(info);
        if std::thread::current().name() == Some(LISTENER) {
            eprintln!("mailcp: a listener panicked, exiting");
            std::process::exit(101);
        }
    }));
    if let Err(e) = run() {
        eprintln!("mailcp: {e}");
        std::process::exit(1);
    }
}
