//! mailcp: an MCP server for mail, calendars, tasks and contacts, with sign-in for Claude on the web.

mod app;
mod auth;
mod config;
mod dav;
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
    let store = Store::open(Some(cfg.data_dir.clone()))?;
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
    let mut threads = Vec::new();
    for (listen, door) in doors {
        let app = app.clone();
        let handler: Handler = Arc::new(move |req| app::route(&app, req));
        threads.push(std::thread::spawn(move || http::serve(&listen, door, handler)));
    }
    for t in threads {
        t.join().map_err(|_| "a listener stopped".to_string())??;
    }
    Ok(())
}

fn main() {
    if let Err(e) = run() {
        eprintln!("mailcp: {e}");
        std::process::exit(1);
    }
}
