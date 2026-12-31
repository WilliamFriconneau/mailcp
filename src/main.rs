//! mailcp: an MCP server for mail, calendars, tasks and contacts, with sign-in for Claude on the web.

mod app;
mod auth;
mod backups;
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
mod signin;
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
    let mut show: Option<String> = None;
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        match a.as_str() {
            "backup-show" => show = Some(args.next().ok_or("usage: mailcp backup-show <file>")?),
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
            other => {
                return Err(format!(
                    "unknown argument {other} (usage: mailcp [--options FILE] | mailcp backup-show <file>)"
                ));
            }
        }
    }
    let cfg = Config::load(options.as_deref())?;
    if let Some(file) = show {
        return backup_show(&cfg, &file);
    }
    std::fs::create_dir_all(&cfg.data_dir).map_err(|e| format!("cannot create {}: {e}", cfg.data_dir.display()))?;
    let store = Store::open_with(Some(cfg.data_dir.clone()), Some(cfg.key_plan()))?;
    tidy(&cfg, &store);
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
    // Once a day while the program runs: the safety copies older than 30 days are removed.
    {
        let app = app.clone();
        std::thread::Builder::new()
            .name("mailcp-daily".into())
            .spawn(move || {
                loop {
                    std::thread::sleep(std::time::Duration::from_secs(86_400));
                    tidy(&app.cfg, &app.store);
                }
            })
            .map_err(|e| format!("cannot start the daily clean-up: {e}"))?;
    }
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

/// Removes what has outlived its time (journal lines and safety copies older than 30 days) and seals the safety copies
/// still in clear. Run at the start and once a day.
fn tidy(cfg: &Config, store: &Store) {
    match store.purge_journal() {
        Ok(0) => {}
        Ok(n) => eprintln!("journal: {n} line(s) older than 30 days removed"),
        Err(e) => eprintln!("journal: cannot remove old lines: {e}"),
    }
    if let Some(key) = store.seal_key() {
        let r = backups::sweep(&cfg.backups_dir(), &key, state::now());
        if r.purged + r.sealed + r.failed > 0 {
            eprintln!(
                "safety copies: {} sealed, {} removed (older than {} days), {} could not be handled",
                r.sealed,
                r.purged,
                backups::KEEP_DAYS,
                r.failed
            );
        }
    }
}

/// `mailcp backup-show <file>`: the clear text of a safety copy (sealed or not), with the configured key, to restore by hand.
fn backup_show(cfg: &Config, file: &str) -> Result<(), String> {
    print!("{}", backup_text(cfg, file)?);
    Ok(())
}

fn backup_text(cfg: &Config, file: &str) -> Result<String, String> {
    backup_text_with(cfg, file, std::path::Path::new(seal::ADDON_KEY_FILE))
}

/// Which key file `backup-show` reads: the configured one; else the key of an earlier version next to the state (not moved
/// yet); else, only when no key file is configured, the place of the add-on (`addon_key`). A shell opened in the add-on
/// container (`docker exec`) has not the `MAILCP_KEY_FILE` that `run.sh` exports to the server, and must still work. The
/// server itself never looks at the add-on's place: only this command does.
fn backup_key_file(cfg: &Config, addon_key: &std::path::Path) -> std::path::PathBuf {
    let legacy = cfg.data_dir.join("state.key");
    if cfg.key_file.exists() {
        cfg.key_file.clone()
    } else if legacy.exists() {
        legacy
    } else if !cfg.key_file_set && addon_key.exists() {
        addon_key.to_path_buf()
    } else {
        cfg.key_file.clone()
    }
}

fn backup_text_with(cfg: &Config, file: &str, addon_key: &std::path::Path) -> Result<String, String> {
    let key_file = backup_key_file(cfg, addon_key);
    let key = seal::read_key(&key_file).map_err(|e| {
        if key_file.exists() {
            e.to_string()
        } else {
            format!(
                "{e}. Point the command at the key file: in the Home Assistant add-on run `MAILCP_KEY_FILE={} mailcp backup-show /data/backups/<person>/<mailbox>/<file>`; elsewhere set MAILCP_KEY_FILE to the key file, or key_file in the options",
                seal::ADDON_KEY_FILE
            )
        }
    })?;
    backups::show(std::path::Path::new(file), &key).map_err(|e| {
        match other_key_hint(cfg, &key_file, &key, addon_key, file) {
            Some(hint) => format!("{e}. {hint}"),
            None => e.to_string(),
        }
    })
}

/// When the copy does not open, and another key file that differs from the one used exists (the key of the data folder
/// next to the one of the add-on, after a way back to an earlier version), say which command to try.
fn other_key_hint(
    cfg: &Config,
    used: &std::path::Path,
    key: &seal::SealKey,
    addon_key: &std::path::Path,
    file: &str,
) -> Option<String> {
    let mut candidates = vec![cfg.key_file.clone(), cfg.data_dir.join("state.key")];
    if !cfg.key_file_set {
        candidates.push(addon_key.to_path_buf());
    }
    candidates
        .into_iter()
        .filter(|c| c.exists() && !seal::same_file(c, used))
        .find(|c| seal::read_key(c).is_ok_and(|k| k != *key))
        .map(|c| {
            format!(
                "Another key file exists, {}, and it differs from {} that was used: the copy may have been sealed with it. Try `MAILCP_KEY_FILE={} mailcp backup-show {file}`",
                c.display(),
                used.display(),
                c.display()
            )
        })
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backup_show_reads_a_sealed_copy_and_a_copy_in_clear_with_the_configured_key() {
        let root = std::env::temp_dir().join(format!("mailcp-show-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let (data, keys) = (root.join("data"), root.join("share"));
        let key_file = keys.join("state.key");
        std::fs::create_dir_all(&data).expect("dir");
        let options = root.join("options.json");
        std::fs::write(
            &options,
            serde_json::json!({"data_dir": data, "key_file": key_file}).to_string(),
        )
        .expect("options");
        let cfg = Config::load(options.to_str()).expect("config");
        // The key is made by the start, then a tool writes a copy.
        let store = Store::open_with(Some(cfg.data_dir.clone()), Some(cfg.key_plan())).expect("store");
        let key = store.seal_key().expect("key");
        let dir = cfg.backups_dir().join("ann").join("home");
        backups::write(
            &dir,
            "ann",
            "home",
            &key,
            "20261203-101500-contact-bob.vcf",
            "FN:Bob Example",
        )
        .expect("copy");
        let sealed = dir.join("20261203-101500-contact-bob.vcf");
        assert!(std::fs::read_to_string(&sealed).expect("file").starts_with("enc:v2:"));
        assert_eq!(
            backup_text(&cfg, sealed.to_str().expect("path")).expect("shown"),
            "FN:Bob Example"
        );
        std::fs::write(dir.join("20200101-000000-old.vcf"), "FN:Old").expect("clear");
        assert_eq!(
            backup_text(&cfg, dir.join("20200101-000000-old.vcf").to_str().expect("path")).expect("clear"),
            "FN:Old"
        );
        assert!(backup_text(&cfg, dir.join("missing").to_str().expect("path")).is_err());
        // Without the key file (nor an earlier key) there is nothing to open a sealed copy with.
        std::fs::remove_file(&key_file).expect("rm");
        assert!(backup_text(&cfg, sealed.to_str().expect("path")).is_err());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn backup_show_finds_the_key_of_the_add_on_when_no_key_file_is_configured_and_says_the_command_otherwise() {
        let root = std::env::temp_dir().join(format!("mailcp-show-addon-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let (data, share) = (root.join("data"), root.join("share"));
        std::fs::create_dir_all(&data).expect("dir");
        std::fs::create_dir_all(&share).expect("dir");
        let addon_key = share.join("state.key");
        let key = util::random_bytes::<32>();
        std::fs::write(&addon_key, key).expect("key");
        let dir = data.join("backups").join("ann").join("home");
        backups::write(
            &dir,
            "ann",
            "home",
            &key,
            "20261203-101500-contact-bob.vcf",
            "FN:Bob Example",
        )
        .expect("copy");
        let copy = dir.join("20261203-101500-contact-bob.vcf");
        let copy = copy.to_str().expect("path");
        let load = |json: serde_json::Value| {
            let options = root.join("options.json");
            std::fs::write(&options, json.to_string()).expect("options");
            Config::load(options.to_str()).expect("config")
        };
        // As in `docker exec` in the add-on: only the data folder is configured, there is no key next to the state.
        let cfg = load(serde_json::json!({"data_dir": data}));
        assert!(!cfg.key_file_set);
        assert_eq!(
            backup_text_with(&cfg, copy, &addon_key).expect("shown"),
            "FN:Bob Example"
        );
        // Without the key of the add-on: an error that names the exact command.
        let e = backup_text_with(&cfg, copy, &share.join("missing")).expect_err("no key");
        assert!(
            e.contains("cannot read the key file")
                && e.contains("MAILCP_KEY_FILE=/share/mailcp/state.key mailcp backup-show /data/backups/"),
            "{e}"
        );
        // A key file that was configured and is missing is not replaced by the add-on's: the choice is respected.
        let cfg = load(serde_json::json!({"data_dir": data, "key_file": root.join("elsewhere").join("state.key")}));
        assert!(cfg.key_file_set);
        assert!(backup_text_with(&cfg, copy, &addon_key).is_err());
        // The key next to the state, when there is one, comes before the add-on's.
        std::fs::write(data.join("state.key"), util::random_bytes::<32>()).expect("other key");
        let cfg = load(serde_json::json!({"data_dir": data}));
        assert!(
            backup_text_with(&cfg, copy, &addon_key).is_err(),
            "the key of the data folder is used first"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn backup_show_hints_at_the_other_key_file_when_a_copy_does_not_open_and_two_keys_differ() {
        let root = std::env::temp_dir().join(format!("mailcp-show-two-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let (data, share) = (root.join("data"), root.join("share"));
        std::fs::create_dir_all(&data).expect("dir");
        std::fs::create_dir_all(&share).expect("dir");
        let (addon_key, a, b) = (
            share.join("state.key"),
            util::random_bytes::<32>(),
            util::random_bytes::<32>(),
        );
        std::fs::write(&addon_key, a).expect("a");
        std::fs::write(data.join("state.key"), b).expect("b");
        let dir = data.join("backups").join("ann").join("home");
        backups::write(
            &dir,
            "ann",
            "home",
            &a,
            "20261203-101500-contact-bob.vcf",
            "FN:Bob Example",
        )
        .expect("copy");
        let copy = dir.join("20261203-101500-contact-bob.vcf");
        let copy = copy.to_str().expect("path");
        let options = root.join("options.json");
        std::fs::write(&options, serde_json::json!({"data_dir": data}).to_string()).expect("options");
        let cfg = Config::load(options.to_str()).expect("config");
        // The key of the data folder is used first and is not the one of the copy: the hint names the other one.
        let e = backup_text_with(&cfg, copy, &addon_key).expect_err("wrong key");
        assert!(
            e.contains("cannot be decrypted")
                && e.contains(&format!("MAILCP_KEY_FILE={} mailcp backup-show", addon_key.display())),
            "{e}"
        );
        // And with that key, it opens.
        std::fs::remove_file(data.join("state.key")).expect("rm");
        assert_eq!(
            backup_text_with(&cfg, copy, &addon_key).expect("opens"),
            "FN:Bob Example"
        );
        // Only one key file: no hint, the plain error.
        std::fs::write(data.join("state.key"), b).expect("b");
        std::fs::remove_file(&addon_key).expect("rm");
        let e = backup_text_with(&cfg, copy, &addon_key).expect_err("wrong key");
        assert!(
            e.contains("cannot be decrypted") && !e.contains("Another key file"),
            "{e}"
        );
        let _ = std::fs::remove_dir_all(&root);
    }
}
