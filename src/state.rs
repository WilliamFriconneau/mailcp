//! What the server remembers between runs: the mailboxes of each person, the clients that registered, and the
//! connections people approved. One JSON file, written whole after every change, readable by this program only.
//! Tokens and codes are kept as hashes: a copy of the file cannot be used to connect.

use crate::seal::{self, SealKey};
use crate::util::{self, Res, sha256_hex};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Mutex;

pub const ACCESS_TTL: i64 = 3600;
pub const REFRESH_TTL: i64 = 90 * 86_400;
/// The lifetimes, in days, offered for an access key; the default is the third.
pub const KEY_DAYS: [i64; 4] = [30, 90, 180, 365];
pub const KEY_DAYS_DEFAULT: i64 = 180;
/// The `client_id` of the connection of an access key.
pub const KEY_CLIENT: &str = "key";
/// A key made before keys expired holds a token that lasts "forever": anything past this is such a token.
const NEVER: i64 = i64::MAX / 4;
pub const CODE_TTL: i64 = 300;
pub const INVITE_TTL: i64 = 3600;
const MAX_CLIENTS: usize = 200;
const MAX_INVITES: usize = 20;

pub fn now() -> i64 {
    chrono::Utc::now().timestamp()
}

/// One mailbox of one person: the login and the servers (empty fields mean the server defaults).
#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct Account {
    pub id: String,
    pub person: String,
    pub label: String,
    pub user: String,
    pub password: String,
    #[serde(default)]
    pub display_name: String,
    #[serde(default)]
    pub imap_host: String,
    #[serde(default)]
    pub imap_port: u16,
    #[serde(default)]
    pub smtp_host: String,
    #[serde(default)]
    pub smtp_port: u16,
    #[serde(default)]
    pub dav_url: String,
    #[serde(default)]
    pub timezone: String,
    /// Listed in the add-on options: edited there, not on the page.
    #[serde(default)]
    pub from_options: bool,
    /// Signed in with Google or Microsoft instead of a password (then `password` is empty).
    #[serde(default)]
    pub oauth: Option<OAuthLink>,
    /// `ics` for a calendar published at an address (read only, no mail, no login); empty for a mailbox. The address of
    /// the calendar is kept in `password`, so that it is sealed in the file like one: it often carries a secret.
    #[serde(default)]
    pub kind: String,
}

/// The `kind` of a calendar subscription.
pub const KIND_ICS: &str = "ics";

impl Account {
    pub fn is_ics(&self) -> bool {
        self.kind == KIND_ICS
    }

    /// The address of a calendar subscription (empty for a mailbox).
    pub fn ics_url(&self) -> &str {
        if self.is_ics() { &self.password } else { "" }
    }
}

/// The sign-in of a mailbox at Google or Microsoft. The refresh token is kept in the state file like a password
/// is (mode 0600, never shown, never logged, never sent through MCP).
#[derive(Serialize, Deserialize, Clone, Default, PartialEq, Eq)]
pub struct OAuthLink {
    /// `google` or `microsoft`.
    pub provider: String,
    pub refresh_token: String,
    /// The provider refused the refresh token (`invalid_grant`): the person must sign in again on the page.
    #[serde(default)]
    pub needs_reconnect: bool,
    /// Google only: the sign-in was made with the meeting notes option, so the Drive scope for the Meet files was
    /// asked for and granted. Off for every sign-in made before the option existed.
    #[serde(default)]
    pub drive_notes: bool,
}

impl std::fmt::Debug for OAuthLink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OAuthLink")
            .field("provider", &self.provider)
            .field("refresh_token", &"<hidden>")
            .field("needs_reconnect", &self.needs_reconnect)
            .field("drive_notes", &self.drive_notes)
            .finish()
    }
}

/// What a connection may do. `areas` is a subset of mail, send, calendar, contacts; a read-only connection
/// can read what its areas cover and change nothing, and can never send.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Rights {
    pub areas: Vec<String>,
    pub read_only: bool,
    /// Ids of the mailboxes it reaches; empty means every mailbox of the person, those added later included.
    #[serde(default)]
    pub accounts: Vec<String>,
}

pub const AREAS: [&str; 4] = ["mail", "send", "calendar", "contacts"];

/// The zones a person ticks: the areas without the right to send, which the level decides.
pub const ZONES: [&str; 3] = ["mail", "calendar", "contacts"];

/// How far a connection may act. Stored as before (`read_only` and the `send` area), so rights saved by an earlier
/// version keep their meaning: a connection that is not read only and has no `send` area is `Drafts`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Level {
    /// Looks, changes and sends nothing.
    ReadOnly,
    /// Reads, sorts and writes drafts; no tool that sends (send, reply, forward, send a draft, invite).
    Drafts,
    /// Everything, sending included.
    Full,
}

impl Level {
    pub fn as_str(self) -> &'static str {
        match self {
            Level::ReadOnly => "readonly",
            Level::Drafts => "drafts",
            Level::Full => "full",
        }
    }

    pub fn parse(s: &str) -> Option<Level> {
        match s {
            "readonly" => Some(Level::ReadOnly),
            "drafts" => Some(Level::Drafts),
            "full" => Some(Level::Full),
            _ => None,
        }
    }
}

impl Rights {
    /// Full access: every area, not read only, every mailbox of the person (those added later included). This is what a
    /// new connection or key has unless its owner restricts it in the advanced settings; the assistant then allows or
    /// refuses each tool on its side. A stored connection keeps the rights it was given.
    pub fn all() -> Rights {
        Rights {
            areas: AREAS.iter().map(|a| a.to_string()).collect(),
            read_only: false,
            accounts: vec![],
        }
    }

    /// The level these rights amount to.
    pub fn level(&self) -> Level {
        if self.read_only {
            Level::ReadOnly
        } else if self.areas.iter().any(|a| a == "send") {
            Level::Full
        } else {
            Level::Drafts
        }
    }

    /// The zones (mail, calendar, contacts) these rights reach.
    pub fn zones(&self) -> Vec<&'static str> {
        ZONES
            .iter()
            .copied()
            .filter(|z| self.areas.iter().any(|a| a == z))
            .collect()
    }

    /// Rights from a level, zones and mailboxes. Only `Full` carries the `send` area, and a read-only connection
    /// reaches every zone it is given: its zones are not a choice of tools.
    pub fn build(level: Level, zones: &[&str], accounts: Vec<String>) -> Rights {
        let areas = AREAS
            .iter()
            .filter(|a| match **a {
                "send" => level == Level::Full,
                z => zones.contains(&z),
            })
            .map(|a| a.to_string())
            .collect();
        Rights {
            areas,
            read_only: level == Level::ReadOnly,
            accounts,
        }
    }

    /// True for exactly the rights of `all()`.
    pub fn is_full(&self) -> bool {
        *self == Rights::all()
    }
}

impl Default for Rights {
    fn default() -> Rights {
        Rights::all()
    }
}

impl Rights {
    pub fn summary(&self) -> String {
        let a = if self.areas.is_empty() {
            "nothing".to_string()
        } else {
            self.areas.join(", ")
        };
        let ro = if self.read_only { ", read only" } else { "" };
        let acc = if self.accounts.is_empty() {
            "all mailboxes".to_string()
        } else {
            format!("{} mailbox(es)", self.accounts.len())
        };
        format!("{a}{ro}; {acc}")
    }
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Client {
    pub name: String,
    pub redirect_uris: Vec<String>,
    pub created: i64,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Code {
    pub client_id: String,
    pub person: String,
    pub redirect_uri: String,
    pub challenge: String,
    pub expires: i64,
    pub rights: Rights,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Connection {
    pub id: String,
    pub person: String,
    pub client_id: String,
    pub client_name: String,
    pub rights: Rights,
    pub created: i64,
    #[serde(default)]
    pub last_used: i64,
    /// When the owner last approved it (a new approval renews it); `created` for a connection saved before this existed.
    #[serde(default)]
    pub approved: i64,
    /// A name the owner gave it; the name of the client when empty.
    #[serde(default)]
    pub label: String,
    /// For an access key: the lifetime, in days, chosen when it was made or last renewed (offered again when it is
    /// renewed). 0 for any other connection.
    #[serde(default)]
    pub key_days: i64,
}

impl Connection {
    /// Whether this is the connection of an access key (a key made on the page) and not of an assistant that signed in.
    pub fn is_key(&self) -> bool {
        self.client_id == KEY_CLIENT
    }
}

/// One line of the journal of a connection: a tool call or an exchange of tokens. Never a mail, an argument or a secret:
/// what was done, on which mailbox, and whether it worked (`detail` is a short fixed word on failure).
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct AuditEntry {
    pub ts: i64,
    /// The connection (empty when the request did not reach one).
    pub conn: String,
    /// The client, by name.
    pub client: String,
    #[serde(default)]
    pub client_id: String,
    /// A tool name, or `oauth:code` / `oauth:refresh` for an exchange of tokens.
    pub tool: String,
    /// The mailbox it aimed at, by id.
    pub account: String,
    pub ok: bool,
    #[serde(default)]
    pub detail: String,
    /// The idempotency key of a send, if one was given (never recipients or content).
    #[serde(default)]
    pub key: String,
}

/// A consent page that was shown and not yet answered, kept so that a restart does not lose it. The nonce itself is
/// not kept, only its hash, and the digest binds the client, the return address and the PKCE challenge it was shown for.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct StoredConsent {
    pub person: String,
    pub expires: i64,
    pub digest: String,
}

/// What became of a send with a given key.
#[derive(Serialize, Deserialize, Clone, Debug)]
struct SendRecord {
    ts: i64,
    /// Empty while the send is running.
    result: String,
}

/// The answer to "may this send start?".
#[derive(Debug, PartialEq, Eq)]
pub enum SendStart {
    /// Nothing was sent with this key: go on.
    New,
    /// It was sent already; the answer given then.
    Done(String),
    /// Another call with this key is running right now.
    Running,
}

const SEND_KEEP: i64 = 7 * 86_400;
/// A send that did not finish in this time is taken as lost (the program stopped): a new try is allowed.
const SEND_RUNNING: i64 = 180;
const MAX_SENDS: usize = 1000;
const MAX_CONSENTS: usize = 500;

/// How many lines are kept: per connection for tool calls, in all for exchanges of tokens.
pub const AUDIT_MAX: usize = 200;

/// How long a line of the journal is kept, whatever the number of lines: 30 days.
pub const AUDIT_KEEP: i64 = 30 * 86_400;

#[derive(Serialize, Deserialize, Clone, Debug)]
struct Token {
    conn: String,
    expires: i64,
}

/// Where a secret is kept, as the associated data of its encryption: the account and the field.
/// Renaming a person or an account id must re-seal its secrets, or the next start cannot decrypt them.
fn place(person: &str, id: &str, field: &str) -> String {
    format!("account/{person}/{id}/{field}")
}

#[derive(Serialize, Deserialize, Default, Debug)]
struct Data {
    accounts: Vec<Account>,
    clients: HashMap<String, Client>,
    codes: HashMap<String, Code>,
    connections: HashMap<String, Connection>,
    access: HashMap<String, Token>,
    refresh: HashMap<String, Token>,
    /// Hash of an invitation code -> (person, expires).
    invites: HashMap<String, (String, i64)>,
    /// Connection id -> its last tool calls, oldest first.
    #[serde(default)]
    audit: HashMap<String, Vec<AuditEntry>>,
    /// The last exchanges of tokens (and their failures), oldest first.
    #[serde(default)]
    oauth_log: Vec<AuditEntry>,
    /// Pending consent pages: hash of the nonce -> what was shown.
    #[serde(default)]
    consents: HashMap<String, StoredConsent>,
    /// Sends by key (hash of person, mailbox and key): what stops a send from going out twice.
    #[serde(default)]
    sends: HashMap<String, SendRecord>,
}

/// Drops the lines of the journal (tool calls and exchanges of tokens) older than 30 days; how many were dropped.
fn prune_journal(d: &mut Data, now: i64) -> usize {
    let oldest = now - AUDIT_KEEP;
    let before = d.audit.values().map(Vec::len).sum::<usize>() + d.oauth_log.len();
    for v in d.audit.values_mut() {
        v.retain(|e| e.ts >= oldest);
    }
    d.audit.retain(|_, v| !v.is_empty());
    d.oauth_log.retain(|e| e.ts >= oldest);
    before - (d.audit.values().map(Vec::len).sum::<usize>() + d.oauth_log.len())
}

/// Whether a line of the journal is older than 30 days, without reading the whole journal: every list is kept oldest first,
/// so its first line is its oldest, and a line that has just been added is its last. Called at every line written; the
/// full pass of `prune_journal` runs only when this says yes (and at the start and once a day, whatever this says).
fn journal_has_old(d: &Data, now: i64) -> bool {
    let oldest = now - AUDIT_KEEP;
    let old = |v: &[AuditEntry]| v.first().is_some_and(|e| e.ts < oldest) || v.last().is_some_and(|e| e.ts < oldest);
    d.audit.values().any(|v| old(v)) || old(&d.oauth_log)
}

pub struct Store {
    path: Option<PathBuf>,
    /// Seals the passwords and refresh tokens in the file; none for a store kept in memory.
    key: Option<SealKey>,
    data: Mutex<Data>,
}

/// Lowercase letters, digits and dashes: the address of a mailbox in the tools.
pub fn slug(s: &str) -> String {
    let mut out = String::new();
    for c in s.to_lowercase().chars() {
        if c.is_ascii_alphanumeric() {
            out.push(c);
        } else if !out.ends_with('-') {
            out.push('-');
        }
    }
    out.trim_matches('-').to_string()
}

impl Store {
    /// The state in `dir` (none: kept in memory only), the key next to it.
    #[cfg(test)]
    pub fn open(dir: Option<PathBuf>) -> Res<Store> {
        let plan = dir.as_deref().map(seal::KeyPlan::beside);
        Self::open_with(dir, plan)
    }

    /// The state in `dir`, the key where `plan` says.
    pub fn open_with(dir: Option<PathBuf>, plan: Option<seal::KeyPlan>) -> Res<Store> {
        let path = dir.as_ref().map(|d| d.join("state.json"));
        let mut key = None;
        let mut data = Data::default();
        let mut migrate = false;
        if let (Some(dir), Some(p), Some(plan)) = (&dir, &path, &plan) {
            let raw = if p.exists() {
                Some(std::fs::read_to_string(p).map_err(|e| format!("cannot read {}: {e}", p.display()))?)
            } else {
                None
            };
            std::fs::create_dir_all(dir).map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
            if let Some(raw) = &raw {
                data = serde_json::from_str(raw).map_err(|e| format!("invalid {}: {e}", p.display()))?;
            }
            // Whether the file holds sealed secrets is read from the secret fields, not from the text: a label that
            // happens to contain the prefix says nothing.
            let sealed_in_file = data.accounts.iter().any(|a| {
                seal::is_sealed(&a.password) || a.oauth.as_ref().is_some_and(|l| seal::is_sealed(&l.refresh_token))
            });
            let opens = |k: &SealKey| {
                data.accounts.iter().all(|a| {
                    seal::unseal(k, &place(&a.person, &a.id, "password"), &a.password).is_ok()
                        && a.oauth.as_ref().is_none_or(|l| {
                            seal::unseal(k, &place(&a.person, &a.id, "refresh_token"), &l.refresh_token).is_ok()
                        })
                })
            };
            // The safety copies are encrypted with the same key: one of them tells which key made them. A key that is
            // lost while only copies are sealed must not be made again in silence.
            let sample = crate::backups::sealed_sample(&crate::backups::root_of(dir));
            let opens_copy = |k: &SealKey| sample.as_ref().is_none_or(|s| s.opens(k));
            let probe = seal::Probe {
                secrets: sealed_in_file,
                copies: sample.is_some(),
                opens_secrets: &opens,
                opens_copy: &opens_copy,
            };
            let (k, outcome) = seal::open_key(plan, &probe)?;
            if outcome == seal::KeyOutcome::Reset {
                // The old key is gone: what it sealed cannot be read. Every sealed secret is emptied and the
                // mailboxes are marked to reconnect. Nothing secret is written to the log.
                let (mut emptied, mut reconnect) = (0, 0);
                for a in &mut data.accounts {
                    if seal::is_sealed(&a.password) {
                        a.password = String::new();
                        emptied += 1;
                    }
                    if let Some(l) = a.oauth.as_mut()
                        && seal::is_sealed(&l.refresh_token)
                    {
                        l.refresh_token = String::new();
                        l.needs_reconnect = true;
                        emptied += 1;
                        reconnect += 1;
                    }
                }
                eprintln!(
                    "reset_secrets: a new encryption key was made; {emptied} stored secret(s) were emptied ({reconnect} mailbox(es) to reconnect on the page, the others to add again; the safety copies made with the old key can no longer be read). Set reset_secrets back to false"
                );
                migrate = true;
            }
            // Secrets are clear in memory; one still in clear in the file (an earlier version) is sealed by
            // the rewrite that follows.
            for a in &mut data.accounts {
                migrate |= seal::needs_rewrite(&a.password)
                    || a.oauth.as_ref().is_some_and(|l| seal::needs_rewrite(&l.refresh_token));
                a.password = seal::unseal(&k, &place(&a.person, &a.id, "password"), &a.password)?;
                let (person, id) = (a.person.clone(), a.id.clone());
                if let Some(l) = a.oauth.as_mut() {
                    l.refresh_token = seal::unseal(&k, &place(&person, &id, "refresh_token"), &l.refresh_token)?;
                }
            }
            key = Some(k);
            // A key made before keys expired (a token that lasts forever) now lasts 180 days from this start; it has to be
            // renewed once on the page before then, and the value of the key does not change.
            let t = now();
            for k in data.access.values_mut().filter(|k| k.expires >= NEVER) {
                if let Some(c) = data.connections.get_mut(&k.conn).filter(|c| c.is_key()) {
                    k.expires = t + KEY_DAYS_DEFAULT * 86_400;
                    c.key_days = KEY_DAYS_DEFAULT;
                    migrate = true;
                }
            }
            // A line older than 30 days is dropped at the start; the file is rewritten without it.
            migrate |= prune_journal(&mut data, now()) > 0;
        }
        let store = Store {
            path,
            key,
            data: Mutex::new(data),
        };
        if migrate {
            store.write(|_| ())?;
        }
        Ok(store)
    }

    /// The key that seals secrets and safety copies; none for a store kept in memory.
    pub fn seal_key(&self) -> Option<SealKey> {
        self.key
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Data> {
        self.data.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn save(&self, d: &Data) -> Res<()> {
        let Some(p) = &self.path else { return Ok(()) };
        if let Some(dir) = p.parent() {
            std::fs::create_dir_all(dir).map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
        }
        let mut value = serde_json::to_value(d).map_err(|e| e.to_string())?;
        if let Some(key) = &self.key {
            for a in value["accounts"].as_array_mut().into_iter().flatten() {
                let (person, id) = (
                    a["person"].as_str().unwrap_or("").to_string(),
                    a["id"].as_str().unwrap_or("").to_string(),
                );
                if let Some(pw) = a["password"].as_str().map(str::to_string) {
                    a["password"] = serde_json::Value::String(seal::seal(key, &place(&person, &id, "password"), &pw)?);
                }
                if let Some(t) = a["oauth"]["refresh_token"].as_str().map(str::to_string) {
                    a["oauth"]["refresh_token"] =
                        serde_json::Value::String(seal::seal(key, &place(&person, &id, "refresh_token"), &t)?);
                }
            }
        }
        let body = serde_json::to_vec_pretty(&value).map_err(|e| e.to_string())?;
        // Synced file, rename, synced directory: a crash leaves the old state or the new one, whole.
        util::write_private_atomic(p, &body)
    }

    fn write<R>(&self, f: impl FnOnce(&mut Data) -> R) -> Res<R> {
        let mut d = self.lock();
        let r = f(&mut d);
        self.save(&d)?;
        Ok(r)
    }

    // ---- mailboxes ----

    pub fn accounts_of(&self, person: &str) -> Vec<Account> {
        self.lock()
            .accounts
            .iter()
            .filter(|a| a.person == person)
            .cloned()
            .collect()
    }

    pub fn account(&self, person: &str, id: &str) -> Option<Account> {
        self.lock()
            .accounts
            .iter()
            .find(|a| a.person == person && a.id == id)
            .cloned()
    }

    /// Adds or replaces (same person, same id) a mailbox. A new one gets a free id made of its label.
    pub fn put_account(&self, mut a: Account) -> Res<Account> {
        self.write(|d| {
            if a.id.is_empty() {
                let base = if slug(&a.label).is_empty() {
                    "mailbox".into()
                } else {
                    slug(&a.label)
                };
                let mut id = base.clone();
                let mut n = 2;
                while d.accounts.iter().any(|x| x.person == a.person && x.id == id) {
                    id = format!("{base}-{n}");
                    n += 1;
                }
                a.id = id;
            }
            if let Some(x) = d.accounts.iter_mut().find(|x| x.person == a.person && x.id == a.id) {
                *x = a.clone();
            } else {
                d.accounts.push(a.clone());
            }
            a
        })
    }

    /// Keeps the refresh token the provider just rotated.
    pub fn set_refresh_token(&self, person: &str, id: &str, token: &str) -> Res<()> {
        self.write(|d| {
            if let Some(l) = d
                .accounts
                .iter_mut()
                .find(|a| a.person == person && a.id == id)
                .and_then(|a| a.oauth.as_mut())
            {
                l.refresh_token = token.to_string();
            }
        })
    }

    /// Marks a mailbox as to reconnect (or as reconnected).
    pub fn set_reconnect(&self, person: &str, id: &str, needed: bool) -> Res<()> {
        self.write(|d| {
            if let Some(l) = d
                .accounts
                .iter_mut()
                .find(|a| a.person == person && a.id == id)
                .and_then(|a| a.oauth.as_mut())
            {
                l.needs_reconnect = needed;
            }
        })
    }

    pub fn remove_account(&self, person: &str, id: &str) -> Res<bool> {
        self.write(|d| {
            let n = d.accounts.len();
            d.accounts
                .retain(|a| !(a.person == person && a.id == id && !a.from_options));
            d.accounts.len() != n
        })
    }

    /// Makes the mailboxes of the options the truth: added or updated, and removed once dropped from the options.
    pub fn sync_seeds(&self, seeds: &[Account]) -> Res<()> {
        self.write(|d| {
            d.accounts
                .retain(|a| !a.from_options || seeds.iter().any(|s| s.person == a.person && s.id == a.id));
            for s in seeds {
                if let Some(x) = d.accounts.iter_mut().find(|x| x.person == s.person && x.id == s.id) {
                    *x = s.clone();
                } else {
                    d.accounts.push(s.clone());
                }
            }
        })
    }

    // ---- clients (RFC 7591) ----

    pub fn register_client(&self, name: &str, redirect_uris: Vec<String>) -> Res<String> {
        self.write(|d| {
            if d.clients.len() >= MAX_CLIENTS {
                // The oldest registrations without a connection go first.
                let used: Vec<String> = d.connections.values().map(|c| c.client_id.clone()).collect();
                let mut idle: Vec<(i64, String)> = d
                    .clients
                    .iter()
                    .filter(|(id, _)| !used.contains(id))
                    .map(|(id, c)| (c.created, id.clone()))
                    .collect();
                idle.sort();
                for (_, id) in idle.into_iter().take(20) {
                    d.clients.remove(&id);
                }
            }
            if d.clients.len() >= MAX_CLIENTS {
                return Err("too many registered clients".to_string().into());
            }
            let id = format!("mcp_{}", &util::token()[..24]);
            d.clients.insert(
                id.clone(),
                Client {
                    name: util::clean_name(name, 80),
                    redirect_uris,
                    created: now(),
                },
            );
            Ok(id)
        })?
    }

    pub fn client(&self, id: &str) -> Option<Client> {
        self.lock().clients.get(id).cloned()
    }

    // ---- invitations: a code made on the page, typed on the public consent page ----

    pub fn invite_create(&self, person: &str) -> Res<Option<String>> {
        self.write(|d| {
            let t = now();
            d.invites.retain(|_, (_, exp)| *exp > t);
            if d.invites.len() >= MAX_INVITES {
                return None;
            }
            const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
            let raw = util::random_bytes::<10>();
            let code: String = raw.iter().map(|b| ALPHABET[(*b & 31) as usize] as char).collect();
            d.invites
                .insert(sha256_hex(&code), (person.to_string(), t + INVITE_TTL));
            Some(code)
        })
    }

    /// A code is read as typed: case and dashes do not matter.
    fn invite_key(code: &str) -> String {
        sha256_hex(
            &code
                .to_ascii_uppercase()
                .replace(['-', ' '], "")
                .replace('O', "0")
                .replace(['I', 'L'], "1"),
        )
    }

    /// Whose invitation this is, without using it up.
    pub fn invite_person(&self, code: &str) -> Option<String> {
        let t = now();
        self.lock()
            .invites
            .get(&Self::invite_key(code))
            .filter(|(_, exp)| *exp > t)
            .map(|(p, _)| p.clone())
    }

    pub fn invite_take(&self, code: &str) -> Res<Option<String>> {
        self.write(|d| {
            let t = now();
            d.invites
                .remove(&Self::invite_key(code))
                .filter(|(_, exp)| *exp > t)
                .map(|(p, _)| p)
        })
    }

    // ---- codes, tokens, connections ----

    pub fn put_code(&self, code: &str, c: Code) -> Res<()> {
        self.write(|d| {
            let t = now();
            d.codes.retain(|_, c| c.expires > t);
            d.codes.insert(sha256_hex(code), c);
        })
    }

    /// A code is good once.
    pub fn take_code(&self, code: &str) -> Res<Option<Code>> {
        self.write(|d| d.codes.remove(&sha256_hex(code)))
    }

    /// Makes (or renews the rights of) the connection of this person and client, and issues its tokens.
    pub fn issue(&self, person: &str, client_id: &str, rights: Rights) -> Res<(String, String)> {
        self.write(|d| {
            let t = now();
            let name = d.clients.get(client_id).map(|c| c.name.clone()).unwrap_or_default();
            let conn_id = format!("{}-{}", slug(person), slug(client_id));
            let existing = d.connections.get(&conn_id).map(|c| (c.created, c.label.clone()));
            d.connections.insert(
                conn_id.clone(),
                Connection {
                    id: conn_id.clone(),
                    person: person.to_string(),
                    client_id: client_id.to_string(),
                    client_name: name,
                    rights,
                    created: existing.as_ref().map_or(t, |e| e.0),
                    last_used: t,
                    approved: t,
                    label: existing.map(|e| e.1).unwrap_or_default(),
                    key_days: 0,
                },
            );
            // A new approval replaces the tokens of the same connection.
            d.access.retain(|_, k| k.conn != conn_id);
            d.refresh.retain(|_, k| k.conn != conn_id);
            Self::mint(d, &conn_id)
        })
    }

    /// A key for a tool that does not sign in (a script, a local assistant): a connection with a token that lasts `days`
    /// (one of `KEY_DAYS`), shown once. The page can renew it, with the same value, and it is revoked like any other
    /// connection. Once expired it is refused like any expired token, and its connection stays to be renewed or revoked.
    pub fn issue_key(&self, person: &str, name: &str, rights: Rights, days: i64) -> Res<String> {
        if !KEY_DAYS.contains(&days) {
            return Err(format!("a key lasts 30, 90, 180 or 365 days (got {days})").into());
        }
        self.write(|d| {
            let t = now();
            let base = format!("key-{}-{}", slug(person), slug(name));
            let mut id = base.clone();
            while d.connections.contains_key(&id) {
                id = format!("{base}-{}", util::token()[..4].to_lowercase().replace(['-', '_'], "x"));
            }
            d.connections.insert(
                id.clone(),
                Connection {
                    id: id.clone(),
                    person: person.to_string(),
                    client_id: KEY_CLIENT.into(),
                    client_name: format!("Key: {}", util::clean_name(name, 60)),
                    rights,
                    created: t,
                    last_used: 0,
                    approved: t,
                    label: String::new(),
                    key_days: days,
                },
            );
            let k = util::token();
            d.access.insert(
                sha256_hex(&k),
                Token {
                    conn: id,
                    expires: t + days * 86_400,
                },
            );
            k
        })
    }

    /// Moves the expiry of the key of a connection, to test an expired key or one that is about to expire.
    #[cfg(test)]
    pub fn set_key_expiry_for_test(&self, conn_id: &str, expires: i64) {
        let mut d = self.lock();
        for k in d.access.values_mut().filter(|k| k.conn == conn_id) {
            k.expires = expires;
        }
    }

    /// When the key of this connection expires (none for a connection that is not a key).
    pub fn key_expires(&self, conn_id: &str) -> Option<i64> {
        let d = self.lock();
        if !d.connections.get(conn_id)?.is_key() {
            return None;
        }
        d.access.values().find(|k| k.conn == conn_id).map(|k| k.expires)
    }

    /// Pushes the expiry of a key to `days` from now (one of `KEY_DAYS`). The value of the key does not change. Only the
    /// owner of the connection, or an administrator (`all`), may; `None` when there is no such key for this person.
    /// Returns the new expiry.
    pub fn renew_key(&self, conn_id: &str, person: &str, all: bool, days: i64) -> Res<Option<i64>> {
        if !KEY_DAYS.contains(&days) {
            return Err(format!("a key lasts 30, 90, 180 or 365 days (got {days})").into());
        }
        self.write(|d| {
            let c = d.connections.get_mut(conn_id)?;
            if !c.is_key() || !(all || c.person == person) {
                return None;
            }
            let expires = now() + days * 86_400;
            let mut found = false;
            for k in d.access.values_mut().filter(|k| k.conn == conn_id) {
                k.expires = expires;
                found = true;
            }
            if !found {
                return None;
            }
            c.key_days = days;
            Some(expires)
        })
    }

    fn mint(d: &mut Data, conn: &str) -> (String, String) {
        let t = now();
        // An expired token is dropped, except that of an access key: it stays so that the key can be renewed.
        let keep: Vec<String> = d
            .connections
            .values()
            .filter(|c| c.is_key())
            .map(|c| c.id.clone())
            .collect();
        d.access.retain(|_, k| k.expires > t || keep.contains(&k.conn));
        d.refresh.retain(|_, k| k.expires > t);
        let (a, r) = (util::token(), util::token());
        d.access.insert(
            sha256_hex(&a),
            Token {
                conn: conn.to_string(),
                expires: t + ACCESS_TTL,
            },
        );
        d.refresh.insert(
            sha256_hex(&r),
            Token {
                conn: conn.to_string(),
                expires: t + REFRESH_TTL,
            },
        );
        (a, r)
    }

    /// A refresh token is good once: it is replaced by the next one.
    pub fn refresh(&self, token: &str, client_id: &str) -> Res<Option<(String, String)>> {
        self.write(|d| {
            let k = d.refresh.remove(&sha256_hex(token))?;
            if k.expires <= now() {
                return None;
            }
            let c = d.connections.get(&k.conn)?;
            if c.client_id != client_id {
                return None;
            }
            Some(Self::mint(d, &k.conn))
        })
    }

    /// The connection behind an access token, if it is valid.
    pub fn authenticate(&self, token: &str) -> Option<Connection> {
        let h = sha256_hex(token);
        let mut d = self.lock();
        let k = d.access.get(&h)?.clone();
        if k.expires <= now() {
            return None;
        }
        let c = d.connections.get_mut(&k.conn)?;
        // Written to disk with the next change, not at every call.
        c.last_used = now();
        Some(c.clone())
    }

    pub fn connections_of(&self, person: &str, all: bool) -> Vec<Connection> {
        let mut v: Vec<Connection> = self
            .lock()
            .connections
            .values()
            .filter(|c| all || c.person == person)
            .cloned()
            .collect();
        v.sort_by_key(|c| std::cmp::Reverse(c.last_used));
        v
    }

    /// Changes what a connection may do. It applies at once: rights are read at every call.
    /// Changes the rights of a connection, and renames it when a name is given (an empty one goes back to the name of
    /// the client).
    pub fn update_connection(&self, conn_id: &str, label: Option<&str>, rights: Rights) -> Res<bool> {
        self.write(|d| match d.connections.get_mut(conn_id) {
            Some(c) => {
                c.rights = rights;
                if let Some(l) = label {
                    c.label = util::clean_name(l, 60);
                }
                true
            }
            None => false,
        })
    }

    // ---- consent pages that survive a restart ----

    pub fn put_consent(&self, nonce: &str, c: StoredConsent) -> Res<()> {
        self.write(|d| {
            let t = now();
            d.consents.retain(|_, c| c.expires > t);
            if d.consents.len() < MAX_CONSENTS {
                d.consents.insert(sha256_hex(nonce), c);
            }
        })
    }

    /// A consent page still good (not expired), as kept.
    pub fn consent(&self, nonce: &str) -> Option<StoredConsent> {
        self.lock()
            .consents
            .get(&sha256_hex(nonce))
            .filter(|c| c.expires > now())
            .cloned()
    }

    pub fn drop_consent(&self, nonce: &str) {
        let _ = self.write(|d| d.consents.remove(&sha256_hex(nonce)));
    }

    // ---- sends that must not go out twice ----

    fn send_id(person: &str, account: &str, key: &str) -> String {
        sha256_hex(&format!("{person}\n{account}\n{key}"))
    }

    /// Reserves the keys of a send. If one of them was sent already, says so (with the answer given then).
    pub fn send_begin(&self, person: &str, account: &str, keys: &[String]) -> Res<SendStart> {
        self.write(|d| {
            let t = now();
            d.sends.retain(|_, r| r.ts > t - SEND_KEEP);
            let ids: Vec<String> = keys.iter().map(|k| Self::send_id(person, account, k)).collect();
            for id in &ids {
                if let Some(r) = d.sends.get(id) {
                    if !r.result.is_empty() {
                        return SendStart::Done(r.result.clone());
                    }
                    if r.ts > t - SEND_RUNNING {
                        return SendStart::Running;
                    }
                }
            }
            if d.sends.len() + ids.len() > MAX_SENDS
                && let Some(oldest) = d.sends.iter().min_by_key(|(_, r)| r.ts).map(|(k, _)| k.clone())
            {
                d.sends.remove(&oldest);
            }
            for id in ids {
                d.sends.insert(
                    id,
                    SendRecord {
                        ts: t,
                        result: String::new(),
                    },
                );
            }
            SendStart::New
        })
    }

    /// The send went out: its keys now answer with `result`.
    pub fn send_done(&self, person: &str, account: &str, keys: &[String], result: &str) {
        let _ = self.write(|d| {
            for k in keys {
                d.sends.insert(
                    Self::send_id(person, account, k),
                    SendRecord {
                        ts: now(),
                        result: if result.is_empty() {
                            "sent".into()
                        } else {
                            result.to_string()
                        },
                    },
                );
            }
        });
    }

    /// The send failed before anything went out: the keys can be used again.
    pub fn send_abort(&self, person: &str, account: &str, keys: &[String]) {
        let _ = self.write(|d| {
            for k in keys {
                let id = Self::send_id(person, account, k);
                if d.sends.get(&id).is_some_and(|r| r.result.is_empty()) {
                    d.sends.remove(&id);
                }
            }
        });
    }

    /// Adds a line to the journal of a connection. A journal that cannot be written never stops a call.
    pub fn record_call(&self, e: AuditEntry) {
        let _ = self.write(|d| {
            let v = d.audit.entry(e.conn.clone()).or_default();
            v.push(e);
            if v.len() > AUDIT_MAX {
                v.drain(..v.len() - AUDIT_MAX);
            }
            if journal_has_old(d, now()) {
                prune_journal(d, now());
            }
        });
    }

    /// Adds an exchange of tokens (a failure included) to the journal.
    pub fn record_oauth(&self, e: AuditEntry) {
        let _ = self.write(|d| {
            d.oauth_log.push(e);
            if d.oauth_log.len() > AUDIT_MAX {
                let n = d.oauth_log.len() - AUDIT_MAX;
                d.oauth_log.drain(..n);
            }
            if journal_has_old(d, now()) {
                prune_journal(d, now());
            }
        });
    }

    /// Drops the lines of the journal older than 30 days (done once a day while the program runs); how many.
    pub fn purge_journal(&self) -> Res<usize> {
        self.purge_journal_at(now())
    }

    fn purge_journal_at(&self, now: i64) -> Res<usize> {
        let mut d = self.lock();
        let n = prune_journal(&mut d, now);
        if n > 0 {
            self.save(&d)?;
        }
        Ok(n)
    }

    /// What the page shows under a connection: its tool calls and the exchanges of its client, newest first. A line older
    /// than 30 days is not shown, even if it has not been removed yet.
    pub fn journal_of(&self, conn_id: &str, client_id: &str) -> Vec<AuditEntry> {
        let d = self.lock();
        let oldest = now() - AUDIT_KEEP;
        let mut v: Vec<AuditEntry> = d.audit.get(conn_id).cloned().unwrap_or_default();
        v.extend(
            d.oauth_log
                .iter()
                .filter(|e| {
                    e.conn == conn_id || (e.conn.is_empty() && !e.client_id.is_empty() && e.client_id == client_id)
                })
                .cloned(),
        );
        v.retain(|e| e.ts >= oldest);
        // Newest first; of two lines in the same second, the one written later.
        let mut indexed: Vec<(usize, AuditEntry)> = v.into_iter().enumerate().collect();
        indexed.sort_by_key(|(i, e)| std::cmp::Reverse((e.ts, *i)));
        indexed.truncate(AUDIT_MAX);
        indexed.into_iter().map(|(_, e)| e).collect()
    }

    /// For the administrator view: counts and times per person and per client, over the last 30 days of the journal.
    /// No mailbox address, no tool argument, no mail content; a person is named by their identifier.
    pub fn summary(&self, admins: &[String], last_backup: Option<i64>) -> serde_json::Value {
        use std::collections::BTreeMap;
        let d = self.lock();
        let t = now();
        let mut people: BTreeMap<String, serde_json::Value> = BTreeMap::new();
        let mut names: Vec<&String> = d
            .accounts
            .iter()
            .map(|a| &a.person)
            .chain(d.connections.values().map(|c| &c.person))
            .collect();
        names.sort();
        names.dedup();
        for p in names {
            let conns: Vec<&Connection> = d.connections.values().filter(|c| &c.person == p).collect();
            let mine = d.accounts.iter().filter(|a| &a.person == p);
            people.insert(
                p.clone(),
                serde_json::json!({
                    "role": if admins.iter().any(|a| a == p) { "admin" } else { "user" },
                    "mailboxes": mine.clone().filter(|a| !a.is_ics()).count(),
                    "calendar_subscriptions": mine.clone().filter(|a| a.is_ics()).count(),
                    "mailboxes_to_reconnect": mine.filter(|a| a.oauth.as_ref().is_some_and(|o| o.needs_reconnect)).count(),
                    "connections": conns.iter().filter(|c| !c.is_key()).count(),
                    "keys": conns.iter().filter(|c| c.is_key()).count(),
                    "last_used": conns.iter().map(|c| c.last_used).max().unwrap_or(0),
                }),
            );
        }
        let oldest = t - AUDIT_KEEP;
        let mut per_day: BTreeMap<String, (usize, usize)> = BTreeMap::new();
        let mut per_client: BTreeMap<String, (usize, usize)> = BTreeMap::new();
        for e in d
            .audit
            .values()
            .flatten()
            .chain(d.oauth_log.iter())
            .filter(|e| e.ts >= oldest)
        {
            let day = chrono::DateTime::from_timestamp(e.ts, 0)
                .map(|x| x.format("%Y-%m-%d").to_string())
                .unwrap_or_default();
            let bad = usize::from(!e.ok);
            let a = per_day.entry(day).or_default();
            a.0 += 1;
            a.1 += bad;
            let c = per_client.entry(e.client.clone()).or_default();
            c.0 += 1;
            c.1 += bad;
        }
        let rows = |m: BTreeMap<String, (usize, usize)>, k: &str| -> Vec<serde_json::Value> {
            m.into_iter()
                .map(|(n, (calls, errors))| serde_json::json!({ k: n, "calls": calls, "errors": errors }))
                .collect()
        };
        serde_json::json!({
            "generated": t,
            "version": env!("CARGO_PKG_VERSION"),
            "people": people,
            "calls_per_day": rows(per_day, "day"),
            "calls_per_client": rows(per_client, "client"),
            "active_tokens": {
                "access": d.access.values().filter(|x| x.expires > t).count(),
                "refresh": d.refresh.values().filter(|x| x.expires > t).count(),
            },
            "registered_clients": d.clients.len(),
            "last_backup": last_backup,
            "journal_note": "calls come from the journal: at most 200 lines per connection, 30 days",
        })
    }

    /// For the health check, with nothing personal: how many mailboxes, how many failed exchanges of tokens in the
    /// last 24 hours, and when a tool last worked (a call that reached a mailbox).
    pub fn health(&self) -> (usize, usize, Option<i64>) {
        let d = self.lock();
        let since = now() - 86_400;
        let errors = d.oauth_log.iter().filter(|e| !e.ok && e.ts >= since).count();
        let last = d
            .audit
            .values()
            .flatten()
            .filter(|e| e.ok && e.tool != "list_accounts")
            .map(|e| e.ts)
            .max();
        (d.accounts.len(), errors, last)
    }

    pub fn revoke(&self, conn_id: &str, person: &str, all: bool) -> Res<bool> {
        self.write(|d| {
            let ok = d.connections.get(conn_id).is_some_and(|c| all || c.person == person);
            if ok {
                d.connections.remove(conn_id);
                d.audit.remove(conn_id);
                d.access.retain(|_, k| k.conn != conn_id);
                d.refresh.retain(|_, k| k.conn != conn_id);
            }
            ok
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn acct(person: &str, label: &str) -> Account {
        Account {
            person: person.into(),
            label: label.into(),
            user: "u@example.org".into(),
            password: "pw".into(),
            ..Account::default()
        }
    }

    #[test]
    fn the_refresh_token_is_kept_and_flagged_and_never_printed() {
        let s = Store::open(None).expect("store");
        let mut a = acct("ann", "Gmail");
        a.password = String::new();
        a.oauth = Some(OAuthLink {
            provider: "google".into(),
            refresh_token: "rt-secret-1".into(),
            needs_reconnect: false,
            drive_notes: false,
        });
        let a = s.put_account(a).expect("put");
        s.set_refresh_token("ann", &a.id, "rt-secret-2").expect("set");
        s.set_reconnect("ann", &a.id, true).expect("flag");
        let got = s.account("ann", &a.id).expect("account").oauth.expect("link");
        assert_eq!(got.refresh_token, "rt-secret-2");
        assert!(got.needs_reconnect);
        assert!(!format!("{got:?}").contains("rt-secret"));
    }

    #[test]
    fn a_sign_in_saved_before_the_option_existed_has_it_off_and_the_option_is_kept() {
        let old = r#"{"id":"g","person":"ann","label":"G","user":"a@example.org","password":"","oauth":{"provider":"google","refresh_token":"rt"}}"#;
        let a: Account = serde_json::from_str(old).expect("old state");
        assert!(!a.oauth.expect("link").drive_notes);
        let on = OAuthLink {
            provider: "google".into(),
            refresh_token: "rt".into(),
            needs_reconnect: false,
            drive_notes: true,
        };
        let back: OAuthLink = serde_json::from_str(&serde_json::to_string(&on).expect("json")).expect("back");
        assert!(back.drive_notes);
    }

    #[test]
    fn a_password_mailbox_reads_back_without_oauth() {
        let raw = r#"{"id":"a","person":"ann","label":"A","user":"a@example.org","password":"pw"}"#;
        let a: Account = serde_json::from_str(raw).expect("old state");
        assert!(a.oauth.is_none() && a.password == "pw");
    }

    fn temp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("mailcp-state-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).expect("dir");
        d
    }

    fn secret_account() -> Account {
        Account {
            person: "ann".into(),
            label: "Gmail".into(),
            user: "ann@example.org".into(),
            password: "app-password-fake".into(),
            oauth: Some(OAuthLink {
                provider: "google".into(),
                refresh_token: "1//refresh-fake".into(),
                needs_reconnect: false,
                drive_notes: false,
            }),
            ..Account::default()
        }
    }

    #[test]
    fn the_state_is_written_whole_and_private_and_a_leftover_temp_file_is_harmless() {
        let dir = temp("atomic");
        // A crash in the middle of an earlier write left a cut temporary file.
        std::fs::write(dir.join("state.json.tmp"), b"{\"acc").expect("leftover");
        let s = Store::open(Some(dir.clone())).expect("open");
        s.put_account(secret_account()).expect("put");
        assert!(!dir.join("state.json.tmp").exists(), "renamed, not copied");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = |f: &str| std::fs::metadata(dir.join(f)).expect("meta").permissions().mode() & 0o777;
            assert_eq!((mode("state.json"), mode("state.key")), (0o600, 0o600));
        }
        let again = Store::open(Some(dir)).expect("reopen");
        assert_eq!(
            again.account("ann", "gmail").expect("account").password,
            "app-password-fake"
        );
    }

    #[test]
    fn a_label_holding_the_prefix_does_not_make_a_plaintext_file_look_encrypted() {
        // An old file, secrets in clear, no key yet; the label happens to hold "enc:v1:".
        let dir = temp("label");
        let mut a = acct("ann", "enc:v1: work");
        a.id = "a".into();
        a.password = "pw-fake".into();
        let raw = serde_json::to_string(&Data {
            accounts: vec![a],
            ..Data::default()
        })
        .expect("json");
        std::fs::write(dir.join("state.json"), &raw).expect("write");
        let s = Store::open(Some(dir.clone())).expect("opens: nothing is encrypted yet");
        assert_eq!(s.account("ann", "a").expect("account").password, "pw-fake");
        let after = std::fs::read_to_string(dir.join("state.json")).expect("file");
        assert!(!after.contains("pw-fake"), "migrated to encrypted");
        assert!(dir.join("state.key").exists());
    }

    #[test]
    fn secrets_are_encrypted_in_the_file_and_read_back_in_clear() {
        let dir = temp("enc");
        let s = Store::open(Some(dir.clone())).expect("open");
        s.put_account(secret_account()).expect("put");
        s.set_refresh_token("ann", "gmail", "1//rotated-fake").expect("rotate");
        let raw = std::fs::read_to_string(dir.join("state.json")).expect("file");
        assert!(raw.contains("enc:v2:"));
        for clear in ["app-password-fake", "1//refresh-fake", "1//rotated-fake"] {
            assert!(!raw.contains(clear), "{clear} must not be in the file");
        }
        assert!(raw.contains("ann@example.org"), "only the secrets are sealed");
        drop(s);
        let again = Store::open(Some(dir.clone())).expect("reopen");
        let a = again.account("ann", "gmail").expect("account");
        assert_eq!(a.password, "app-password-fake");
        assert_eq!(a.oauth.expect("link").refresh_token, "1//rotated-fake");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_state_file_from_an_earlier_version_is_read_then_rewritten_encrypted() {
        let dir = temp("legacy");
        let legacy = r#"{"accounts":[{"id":"home","person":"ann","label":"Home","user":"a@example.org","password":"old-clear-password"}],
            "clients":{},"codes":{},"connections":{},"access":{},"refresh":{},"invites":{}}"#;
        std::fs::write(dir.join("state.json"), legacy).expect("write");
        let s = Store::open(Some(dir.clone())).expect("open");
        assert_eq!(s.account("ann", "home").expect("a").password, "old-clear-password");
        let raw = std::fs::read_to_string(dir.join("state.json")).expect("file");
        assert!(!raw.contains("old-clear-password") && raw.contains("enc:v2:"));
        assert!(dir.join("state.key").exists());
        drop(s);
        assert_eq!(
            Store::open(Some(dir.clone()))
                .expect("again")
                .account("ann", "home")
                .expect("a")
                .password,
            "old-clear-password"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_first_version_secret_is_read_then_rewritten_bound_to_its_account_and_field() {
        let dir = temp("aad");
        let key = seal::load_key(&dir.join("state.key"), false).expect("key");
        let mut ann = acct("ann", "Home");
        ann.id = "home".into();
        ann.password = seal::seal_v1(&key, "pw-ann-fake");
        let mut bob = acct("bob", "Home");
        bob.id = "home".into();
        bob.password = "pw-bob-fake".into();
        let raw = |accounts| {
            serde_json::to_string(&Data {
                accounts,
                ..Data::default()
            })
            .expect("json")
        };
        std::fs::write(dir.join("state.json"), raw(vec![ann.clone(), bob])).expect("write");
        let s = Store::open(Some(dir.clone())).expect("open");
        assert_eq!(s.account("ann", "home").expect("a").password, "pw-ann-fake");
        drop(s);
        // Rewritten: no first-version value is left, and the secrets still read back.
        let file = std::fs::read_to_string(dir.join("state.json")).expect("file");
        assert!(!file.contains("enc:v1:") && file.contains("enc:v2:"));
        let again = Store::open(Some(dir.clone())).expect("again");
        assert_eq!(again.account("ann", "home").expect("a").password, "pw-ann-fake");
        assert_eq!(again.account("bob", "home").expect("b").password, "pw-bob-fake");
        drop(again);
        // Ann's sealed password pasted into bob's account (same id, other person) does not open.
        let mut d: serde_json::Value = serde_json::from_str(&file).expect("json");
        let ann_pw = d["accounts"][0]["password"].clone();
        d["accounts"][1]["password"] = ann_pw;
        std::fs::write(dir.join("state.json"), d.to_string()).expect("write");
        let e = Store::open(Some(dir.clone())).err().expect("does not open");
        assert!(e.contains("cannot be decrypted"), "{e}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_lost_or_wrong_key_is_an_error_not_an_empty_start() {
        let dir = temp("lost");
        let s = Store::open(Some(dir.clone())).expect("open");
        s.put_account(secret_account()).expect("put");
        drop(s);
        let key = std::fs::read(dir.join("state.key")).expect("key");
        std::fs::remove_file(dir.join("state.key")).expect("rm");
        let e = Store::open(Some(dir.clone())).err().expect("no key");
        assert!(e.contains("state.key") && e.contains("missing"), "{e}");
        assert!(
            !dir.join("state.key").exists(),
            "no new key was made over sealed secrets"
        );
        std::fs::write(dir.join("state.key"), vec![7u8; 32]).expect("other key");
        assert!(
            Store::open(Some(dir.clone()))
                .err()
                .expect("wrong key")
                .contains("cannot be decrypted")
        );
        std::fs::write(dir.join("state.key"), key).expect("restore");
        assert!(Store::open(Some(dir.clone())).is_ok());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn slugs() {
        assert_eq!(slug("Mon Compte Perso!"), "mon-compte-perso");
    }

    #[test]
    fn mailboxes_are_per_person_with_free_ids() {
        let s = Store::open(None).expect("store");
        let a = s.put_account(acct("ann", "Home")).expect("put");
        let b = s.put_account(acct("ann", "Home")).expect("put");
        let c = s.put_account(acct("bob", "Home")).expect("put");
        assert_eq!(
            (a.id.as_str(), b.id.as_str(), c.id.as_str()),
            ("home", "home-2", "home")
        );
        assert_eq!(s.accounts_of("ann").len(), 2);
        assert_eq!(s.accounts_of("bob").len(), 1);
        assert!(s.account("bob", "home-2").is_none());
    }

    #[test]
    fn options_mailboxes_cannot_be_removed_by_the_page() {
        let s = Store::open(None).expect("store");
        let mut seed = acct("ann", "Work");
        seed.id = "work".into();
        seed.from_options = true;
        s.sync_seeds(&[seed]).expect("sync");
        assert!(!s.remove_account("ann", "work").expect("remove"));
        s.sync_seeds(&[]).expect("sync");
        assert!(s.accounts_of("ann").is_empty());
    }

    #[test]
    fn a_client_name_is_cleaned_before_it_is_stored() {
        let s = Store::open(None).expect("store");
        let evil = format!("Claude\r\napproved: FAKE for bob{}", "x".repeat(200));
        let cid = s.register_client(&evil, vec![]).expect("client");
        let (a, _) = s.issue("ann", &cid, Rights::all()).expect("issue");
        let name = s.authenticate(&a).expect("conn").client_name;
        assert!(!name.contains(['\r', '\n']), "{name:?}");
        assert_eq!(name.chars().count(), 80);
        assert!(name.starts_with("Claudeapproved: FAKE"));
    }

    #[test]
    fn tokens_codes_and_revocation() {
        let s = Store::open(None).expect("store");
        let cid = s
            .register_client("Claude", vec!["https://claude.ai/cb".into()])
            .expect("client");
        let (a, r) = s.issue("ann", &cid, Rights::all()).expect("issue");
        assert_eq!(s.authenticate(&a).expect("conn").person, "ann");
        let (a2, _r2) = s.refresh(&r, &cid).expect("refresh").expect("valid");
        assert!(
            s.refresh(&r, &cid).expect("again").is_none(),
            "refresh tokens are good once"
        );
        assert!(s.authenticate(&a2).is_some());
        let conn = s.connections_of("ann", false).remove(0);
        assert!(
            !s.revoke(&conn.id, "bob", false).expect("revoke"),
            "not the connection of bob"
        );
        assert!(s.revoke(&conn.id, "ann", false).expect("revoke"));
        assert!(s.authenticate(&a2).is_none());
    }

    #[test]
    fn invitations_are_read_as_typed() {
        let s = Store::open(None).expect("store");
        let code = s.invite_create("ann").expect("create").expect("room");
        let typed = format!(" {}-{} ", code[..5].to_lowercase(), &code[5..]);
        assert_eq!(s.invite_take(&typed).expect("take").as_deref(), Some("ann"));
        assert!(s.invite_take(&code).expect("take").is_none(), "once only");
    }
    // ---- where the key lives ----

    fn plan_in(dir: &std::path::Path, key: &std::path::Path, reset: bool) -> seal::KeyPlan {
        seal::KeyPlan {
            file: key.to_path_buf(),
            legacy: Some(dir.join("state.key")),
            reset,
        }
    }

    #[cfg(unix)]
    fn mode_of(p: &std::path::Path) -> u32 {
        use std::os::unix::fs::PermissionsExt;
        std::fs::metadata(p).expect("meta").permissions().mode() & 0o777
    }

    #[test]
    fn the_key_of_an_earlier_version_moves_out_of_the_data_directory_and_the_old_state_still_opens() {
        let dir = temp("keymove");
        let share = temp("keymove-share").join("mailcp");
        let newkey = share.join("state.key");
        // State and key as the current version writes them: the key next to the state.
        let s = Store::open(Some(dir.clone())).expect("open");
        s.put_account(secret_account()).expect("put");
        drop(s);
        let before = std::fs::read(dir.join("state.key")).expect("key");
        let s = Store::open_with(Some(dir.clone()), Some(plan_in(&dir, &newkey, false))).expect("moves");
        let a = s.account("ann", "gmail").expect("account");
        assert_eq!(a.password, "app-password-fake");
        assert_eq!(a.oauth.expect("link").refresh_token, "1//refresh-fake");
        assert_eq!(std::fs::read(&newkey).expect("new key"), before, "the same 32 bytes");
        assert!(
            !dir.join("state.key").exists(),
            "the old key is gone from the data directory"
        );
        #[cfg(unix)]
        assert_eq!((mode_of(&share), mode_of(&newkey)), (0o700, 0o600));
        drop(s);
        // Idempotent: a second start changes nothing and a third one too.
        for _ in 0..2 {
            let s = Store::open_with(Some(dir.clone()), Some(plan_in(&dir, &newkey, false))).expect("again");
            assert_eq!(s.account("ann", "gmail").expect("a").password, "app-password-fake");
            assert_eq!(std::fs::read(&newkey).expect("key"), before);
            assert!(!dir.join("state.key").exists());
        }
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(share.parent().expect("parent"));
    }

    #[test]
    fn a_move_interrupted_after_the_copy_is_finished_by_the_next_start() {
        let dir = temp("keyhalf");
        let share = temp("keyhalf-share").join("mailcp");
        let newkey = share.join("state.key");
        let s = Store::open(Some(dir.clone())).expect("open");
        s.put_account(secret_account()).expect("put");
        drop(s);
        // The crash happened between the copy and the removal: both files exist and are equal.
        std::fs::create_dir_all(&share).expect("dir");
        std::fs::copy(dir.join("state.key"), &newkey).expect("copy");
        let s = Store::open_with(Some(dir.clone()), Some(plan_in(&dir, &newkey, false))).expect("finishes");
        assert_eq!(s.account("ann", "gmail").expect("a").password, "app-password-fake");
        assert!(newkey.exists() && !dir.join("state.key").exists());
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(share.parent().expect("parent"));
    }

    #[test]
    fn two_different_keys_are_an_explicit_error_and_nothing_is_overwritten() {
        let dir = temp("keytwo");
        let share = temp("keytwo-share").join("mailcp");
        let newkey = share.join("state.key");
        let s = Store::open(Some(dir.clone())).expect("open");
        s.put_account(secret_account()).expect("put");
        drop(s);
        let old = std::fs::read(dir.join("state.key")).expect("key");
        std::fs::create_dir_all(&share).expect("dir");
        std::fs::write(&newkey, vec![9u8; 32]).expect("other key");
        for reset in [false, true] {
            let e = Store::open_with(Some(dir.clone()), Some(plan_in(&dir, &newkey, reset)))
                .err()
                .expect("refused");
            assert!(e.contains("two different") && e.contains("nothing was changed"), "{e}");
            assert_eq!(std::fs::read(&newkey).expect("new"), vec![9u8; 32]);
            assert_eq!(std::fs::read(dir.join("state.key")).expect("old"), old);
        }
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(share.parent().expect("parent"));
    }

    #[test]
    fn a_first_start_makes_the_key_at_the_configured_place_with_private_modes() {
        let dir = temp("keyfirst");
        let share = temp("keyfirst-share").join("a").join("b");
        let newkey = share.join("state.key");
        let s = Store::open_with(Some(dir.clone()), Some(plan_in(&dir, &newkey, false))).expect("open");
        s.put_account(secret_account()).expect("put");
        assert_eq!(std::fs::read(&newkey).expect("key").len(), 32);
        assert!(!dir.join("state.key").exists(), "nothing next to the state");
        #[cfg(unix)]
        assert_eq!((mode_of(&share), mode_of(&newkey)), (0o700, 0o600));
        assert_eq!(
            s.seal_key().expect("key").to_vec(),
            std::fs::read(&newkey).expect("key")
        );
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(share.parent().and_then(|p| p.parent()).expect("parent"));
    }

    #[test]
    fn going_back_then_forward_with_a_mailbox_added_in_between_stops_with_the_way_out_and_the_way_out_works() {
        let dir = temp("keyback");
        let share = temp("keyback-share").join("mailcp");
        let newkey = share.join("state.key");
        // The current version, no secret yet: it makes its key in the share folder.
        drop(Store::open_with(Some(dir.clone()), Some(plan_in(&dir, &newkey, false))).expect("open"));
        let shared = std::fs::read(&newkey).expect("key");
        // Back to the earlier version: it looks only in the data folder, makes its own key there and seals a mailbox.
        let s = Store::open(Some(dir.clone())).expect("earlier version");
        s.put_account(secret_account()).expect("put");
        drop(s);
        let own = std::fs::read(dir.join("state.key")).expect("its key");
        assert_ne!(own, shared);
        // Forward again: two keys; the message names the one that opens state.json and what to delete.
        let e = Store::open_with(Some(dir.clone()), Some(plan_in(&dir, &newkey, false)))
            .err()
            .expect("stops");
        assert!(
            e.contains(&format!(
                "{} is the one that opens everything that is encrypted",
                dir.join("state.key").display()
            )) && e.contains(&format!("keep it and delete {}", newkey.display())),
            "{e}"
        );
        assert_eq!(std::fs::read(&newkey).expect("untouched"), shared);
        assert_eq!(std::fs::read(dir.join("state.key")).expect("untouched"), own);
        // What it says to do: delete the other one. The start then moves the key and the mailbox opens.
        std::fs::remove_file(&newkey).expect("rm");
        let s = Store::open_with(Some(dir.clone()), Some(plan_in(&dir, &newkey, false))).expect("starts");
        assert_eq!(
            s.account("ann", "gmail").expect("account").password,
            "app-password-fake"
        );
        assert_eq!(std::fs::read(&newkey).expect("moved"), own);
        assert!(!dir.join("state.key").exists());
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(share.parent().expect("parent"));
    }

    /// A state with no secret in `state.json` (a mailbox without password nor token) and one safety copy sealed by the key
    /// of `plan_in(dir, key)`.
    fn state_with_only_a_sealed_copy(dir: &std::path::Path, key: &std::path::Path) -> (String, String) {
        let s = Store::open_with(Some(dir.to_path_buf()), Some(plan_in(dir, key, false))).expect("open");
        let mut a = acct("ann", "Work");
        a.id = "work".into();
        a.password = String::new();
        s.put_account(a).expect("put");
        let stamp = chrono::DateTime::from_timestamp(now() - 86_400, 0)
            .expect("time")
            .format("%Y%m%d-%H%M%S")
            .to_string();
        let file = format!("{stamp}-event-1.ics");
        let copy = crate::backups::root_of(dir).join("ann").join("work");
        crate::backups::write(
            &copy,
            "ann",
            "work",
            &s.seal_key().expect("key"),
            &file,
            "SUMMARY:Dentist",
        )
        .expect("copy");
        (copy.join(&file).to_string_lossy().into_owned(), file)
    }

    #[test]
    fn a_lost_or_cut_key_is_not_made_again_in_silence_while_sealed_safety_copies_exist() {
        // No secret in state.json, so only the copies depend on the key. For each state of the key file that is lost,
        // the start stops and says so; nothing is replaced, and the copy stays readable once the key is back.
        for junk in [None, Some(&b""[..]), Some(&b"short"[..])] {
            let dir = temp("keycopies");
            let key = dir.join("k").join("state.key");
            let (copy, _) = state_with_only_a_sealed_copy(&dir, &key);
            let good = std::fs::read(&key).expect("key");
            match junk {
                None => std::fs::remove_file(&key).expect("lost"),
                Some(j) => std::fs::write(&key, j).expect("cut"),
            }
            let e = Store::open_with(Some(dir.clone()), Some(plan_in(&dir, &key, false)))
                .err()
                .unwrap_or_else(|| panic!("{junk:?}: the start made a new key in silence"));
            assert!(
                e.contains("safety copies") && e.contains("reset_secrets") && e.contains("restore"),
                "{e}"
            );
            match junk {
                None => assert!(!key.exists(), "no new key was made"),
                Some(j) => assert_eq!(std::fs::read(&key).expect("untouched"), j),
            }
            // The key back: the start works and the copy opens.
            std::fs::write(&key, &good).expect("restored");
            let s = Store::open_with(Some(dir.clone()), Some(plan_in(&dir, &key, false))).expect("starts");
            assert_eq!(
                crate::backups::show(std::path::Path::new(&copy), &s.seal_key().expect("key")).expect("opens"),
                "SUMMARY:Dentist"
            );
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    #[test]
    fn reset_secrets_may_make_a_new_key_over_sealed_copies_and_keeps_the_old_file() {
        let dir = temp("keycopies-reset");
        let key = dir.join("k").join("state.key");
        let (copy, _) = state_with_only_a_sealed_copy(&dir, &key);
        std::fs::write(&key, b"cut").expect("cut");
        let s = Store::open_with(Some(dir.clone()), Some(plan_in(&dir, &key, true))).expect("reset");
        assert_eq!(std::fs::read(&key).expect("new").len(), 32);
        let kept: Vec<_> = std::fs::read_dir(key.parent().expect("dir"))
            .expect("dir")
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().starts_with("state.key.old-"))
            .collect();
        assert_eq!(kept.len(), 1);
        assert_eq!(std::fs::read(kept[0].path()).expect("kept"), b"cut");
        // The copy made with the lost key cannot be read any more: said, not hidden.
        assert!(crate::backups::show(std::path::Path::new(&copy), &s.seal_key().expect("key")).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn going_back_after_safety_copies_were_sealed_says_that_neither_key_opens_everything_and_names_the_facts() {
        let dir = temp("keyback-copies");
        let share = temp("keyback-copies-share").join("mailcp");
        let newkey = share.join("state.key");
        // The current version: a sealed copy, made with the key of the share folder.
        let (copy, _) = state_with_only_a_sealed_copy(&dir, &newkey);
        let shared = std::fs::read(&newkey).expect("key");
        // Back to the earlier version, which knows nothing of copies: its own key in the data folder, a mailbox sealed.
        let own = util::random_bytes::<32>();
        std::fs::write(dir.join("state.key"), own).expect("its key");
        let s = Store::open(Some(dir.clone())).expect("earlier version");
        s.put_account(secret_account()).expect("put");
        drop(s);
        let e = Store::open_with(Some(dir.clone()), Some(plan_in(&dir, &newkey, false)))
            .err()
            .expect("stops");
        let (o, n) = (dir.join("state.key"), newkey.clone());
        assert!(
            !e.contains("Nothing is encrypted") && !e.contains("neither key is in use"),
            "no false claim: {e}"
        );
        assert!(
            e.contains(&format!(
                "{} opens the stored secrets and does not open a safety copy",
                o.display()
            )) && e.contains(&format!(
                "{} does not open the stored secrets and opens a safety copy",
                n.display()
            )),
            "{e}"
        );
        assert!(
            e.contains("Neither opens everything") && e.contains("reset_secrets does not resolve"),
            "{e}"
        );
        assert_eq!(
            (std::fs::read(&n).expect("n"), std::fs::read(&o).expect("o")),
            (shared.clone(), own.to_vec())
        );
        // The advice: keep the key of the secrets, and keep the other file apart to read the copies by hand.
        let apart = dir.join("apart.key");
        std::fs::copy(&newkey, &apart).expect("apart");
        std::fs::remove_file(&newkey).expect("rm");
        let s = Store::open_with(Some(dir.clone()), Some(plan_in(&dir, &newkey, false))).expect("starts");
        assert_eq!(
            s.account("ann", "gmail").expect("account").password,
            "app-password-fake"
        );
        // The copy is not readable with the key that stayed, and is with the one kept apart.
        assert!(crate::backups::show(std::path::Path::new(&copy), &s.seal_key().expect("key")).is_err());
        let kept = seal::read_key(&apart).expect("kept");
        assert_eq!(
            crate::backups::show(std::path::Path::new(&copy), &kept).expect("opens"),
            "SUMMARY:Dentist"
        );
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(share.parent().expect("parent"));
    }

    #[test]
    fn a_restore_without_the_key_stops_the_start_and_says_what_to_do() {
        let dir = temp("keymissing");
        let share = temp("keymissing-share").join("mailcp");
        let newkey = share.join("state.key");
        let s = Store::open_with(Some(dir.clone()), Some(plan_in(&dir, &newkey, false))).expect("open");
        s.put_account(secret_account()).expect("put");
        drop(s);
        // The add-on backup holds state.json only: the key stayed in the share folder of the other machine.
        std::fs::remove_dir_all(&share).expect("rm");
        let e = Store::open_with(Some(dir.clone()), Some(plan_in(&dir, &newkey, false)))
            .err()
            .expect("stops");
        assert!(
            e.contains("missing") && e.contains("reset_secrets") && e.contains("MAILCP_RESET_SECRETS=1"),
            "{e}"
        );
        assert!(e.contains("/share/mailcp/state.key"), "{e}");
        assert!(!newkey.exists(), "no new key was made over sealed secrets");
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(share.parent().expect("parent"));
    }

    #[test]
    fn reset_secrets_starts_over_with_a_new_key_and_empty_secrets_and_is_harmless_when_left_on() {
        let dir = temp("keyreset");
        let share = temp("keyreset-share").join("mailcp");
        let newkey = share.join("state.key");
        let s = Store::open_with(Some(dir.clone()), Some(plan_in(&dir, &newkey, false))).expect("open");
        let mut mailbox = secret_account();
        mailbox.id = "gmail".into();
        s.put_account(mailbox).expect("put");
        let mut plain = acct("ann", "Work");
        plain.id = "work".into();
        plain.password = "work-password-fake".into();
        s.put_account(plain).expect("put");
        let conn = s.issue_key("ann", "k", Rights::all(), 180).expect("key");
        drop(s);
        let old_key = std::fs::read(&newkey).expect("key");
        std::fs::remove_file(&newkey).expect("lost");
        let s = Store::open_with(Some(dir.clone()), Some(plan_in(&dir, &newkey, true))).expect("reset");
        let new_key = std::fs::read(&newkey).expect("new key");
        assert_eq!(new_key.len(), 32);
        assert_ne!(new_key, old_key);
        let g = s.account("ann", "gmail").expect("a");
        assert_eq!(g.password, "");
        let link = g.oauth.expect("link");
        assert_eq!(link.refresh_token, "");
        assert!(link.needs_reconnect, "marked to reconnect");
        assert_eq!(s.account("ann", "work").expect("w").password, "");
        assert!(
            s.authenticate(&conn).is_some(),
            "what is not a secret is kept: keys, connections"
        );
        // The file holds no sealed value of the old key any more.
        let raw = std::fs::read_to_string(dir.join("state.json")).expect("file");
        assert!(!raw.contains("work-password-fake") && !raw.contains("1//refresh-fake"));
        #[cfg(unix)]
        assert_eq!((mode_of(&share), mode_of(&newkey)), (0o700, 0o600));
        // A secret entered again is sealed with the new key; the option left on does not empty it at the next start.
        s.set_refresh_token("ann", "gmail", "1//entered-again").expect("token");
        s.set_reconnect("ann", "gmail", false).expect("flag");
        drop(s);
        let s = Store::open_with(Some(dir.clone()), Some(plan_in(&dir, &newkey, true))).expect("left on");
        assert_eq!(
            s.account("ann", "gmail").expect("a").oauth.expect("l").refresh_token,
            "1//entered-again"
        );
        assert_eq!(
            std::fs::read(&newkey).expect("key"),
            new_key,
            "the key was not replaced"
        );
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(share.parent().expect("parent"));
    }

    #[test]
    fn reset_secrets_also_covers_a_key_that_is_there_but_wrong() {
        let dir = temp("keywrong");
        let key = dir.join("k").join("state.key");
        let s = Store::open_with(Some(dir.clone()), Some(plan_in(&dir, &key, false))).expect("open");
        s.put_account(secret_account()).expect("put");
        drop(s);
        std::fs::write(&key, vec![5u8; 32]).expect("wrong key");
        let e = Store::open_with(Some(dir.clone()), Some(plan_in(&dir, &key, false)))
            .err()
            .expect("stops");
        assert!(e.contains("cannot be decrypted") && e.contains("reset_secrets"), "{e}");
        let s = Store::open_with(Some(dir.clone()), Some(plan_in(&dir, &key, true))).expect("reset");
        assert_eq!(s.account("ann", "gmail").expect("a").password, "");
        let _ = std::fs::remove_dir_all(&dir);
    }
    // ---- the journal keeps 30 days ----

    fn line(conn: &str, ts: i64, tool: &str) -> AuditEntry {
        AuditEntry {
            ts,
            conn: conn.into(),
            client: "Claude".into(),
            client_id: "mcp_x".into(),
            tool: tool.into(),
            account: "home".into(),
            ok: true,
            ..AuditEntry::default()
        }
    }

    #[test]
    fn a_journal_line_of_31_days_is_dropped_and_one_of_29_days_is_kept_and_shown() {
        let s = Store::open(None).expect("store");
        let t = now();
        let day = 86_400;
        s.record_call(line("c1", t - 31 * day, "old_call"));
        s.record_call(line("c1", t - 29 * day, "recent_call"));
        let mut old_oauth = line("", t - 31 * day, "oauth:refresh");
        old_oauth.conn = String::new();
        s.record_oauth(old_oauth);
        s.record_oauth(line("", t - 29 * day, "oauth:code"));
        let shown: Vec<String> = s.journal_of("c1", "mcp_x").into_iter().map(|e| e.tool).collect();
        assert_eq!(shown, ["oauth:code", "recent_call"], "newest first, nothing of 31 days");
        let d = s.lock();
        assert_eq!(d.audit["c1"].len(), 1, "removed when written, not only hidden");
        assert_eq!(d.oauth_log.len(), 1);
    }

    #[test]
    fn journal_lines_older_than_30_days_are_removed_at_the_start_and_an_old_state_stays_readable() {
        let dir = temp("journal");
        let t = now();
        let day = 86_400;
        // A state as the current version writes it: lines of every age, the line cap not reached.
        let entry = |ts: i64, tool: &str| serde_json::json!({"ts": ts, "conn": "c1", "client": "Claude", "tool": tool, "account": "home", "ok": true});
        let raw = serde_json::json!({
            "accounts": [], "clients": {}, "codes": {}, "connections": {}, "access": {}, "refresh": {}, "invites": {},
            "audit": {"c1": [entry(t - 90 * day, "ancient"), entry(t - 31 * day, "old"), entry(t - 29 * day, "recent")],
                      "c2": [entry(t - 40 * day, "only_old")]},
            "oauth_log": [entry(t - 31 * day, "oauth_old"), entry(t - 1, "oauth_new")]
        });
        std::fs::write(dir.join("state.json"), raw.to_string()).expect("write");
        let s = Store::open(Some(dir.clone())).expect("opens");
        let tools = |c: &str| -> Vec<String> { s.journal_of(c, "").into_iter().map(|e| e.tool).collect() };
        assert_eq!(tools("c1"), ["oauth_new", "recent"]);
        assert!(tools("c2").is_empty());
        drop(s);
        // The file itself was rewritten without them.
        let file = std::fs::read_to_string(dir.join("state.json")).expect("file");
        for gone in ["ancient", "\"old\"", "only_old", "oauth_old"] {
            assert!(!file.contains(gone), "{gone} is still in the file");
        }
        assert!(file.contains("recent") && file.contains("oauth_new"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_daily_purge_removes_what_aged_and_writes_nothing_when_there_is_nothing() {
        let dir = temp("journal-daily");
        let s = Store::open(Some(dir.clone())).expect("open");
        let t = now();
        s.record_call(line("c1", t - 29 * 86_400, "a"));
        s.record_call(line("c1", t - 100, "b"));
        s.record_oauth(line("", t - 29 * 86_400, "oauth:code"));
        assert_eq!(s.purge_journal().expect("purge"), 0);
        // Two days later: the 29 day old lines are 31 days old.
        assert_eq!(s.purge_journal_at(t + 2 * 86_400).expect("purge"), 2);
        let file = std::fs::read_to_string(dir.join("state.json")).expect("file");
        assert!(!file.contains("oauth:code") && file.contains("\"tool\": \"b\""));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_journal_is_scanned_only_when_its_first_or_last_line_is_old() {
        let t = now();
        let day = 86_400;
        let mut d = Data::default();
        assert!(!journal_has_old(&d, t), "an empty journal");
        d.audit
            .insert("c1".into(), vec![line("c1", t - 29 * day, "a"), line("c1", t, "b")]);
        d.oauth_log = vec![line("", t - 5, "oauth:code")];
        assert!(!journal_has_old(&d, t), "nothing older than 30 days");
        // The oldest line of one connection among several, then the line just added, then the exchanges of tokens.
        d.audit
            .insert("c2".into(), vec![line("c2", t - 31 * day, "old"), line("c2", t, "new")]);
        assert!(journal_has_old(&d, t));
        d.audit.remove("c2");
        d.audit.insert(
            "c3".into(),
            vec![line("c3", t, "new"), line("c3", t - 31 * day, "added late")],
        );
        assert!(journal_has_old(&d, t));
        d.audit.remove("c3");
        d.oauth_log.insert(0, line("", t - 31 * day, "oauth:old"));
        assert!(journal_has_old(&d, t));
        // Two days on, the 29 day old line of c1 has become 31 days old.
        d.oauth_log.clear();
        assert!(journal_has_old(&d, t + 2 * day) && !journal_has_old(&d, t));
    }

    #[test]
    fn a_line_written_removes_the_old_lines_of_every_connection_as_before() {
        let s = Store::open(None).expect("store");
        let t = now();
        let day = 86_400;
        s.lock().audit.insert(
            "c2".into(),
            vec![line("c2", t - 40 * day, "old"), line("c2", t - 2 * day, "kept")],
        );
        s.lock().oauth_log = vec![line("", t - 35 * day, "oauth:old"), line("", t - 1, "oauth:new")];
        // A line for ANOTHER connection: the journal of c2 and the exchanges are cleaned all the same.
        s.record_call(line("c1", t, "now"));
        let d = s.lock();
        assert_eq!(d.audit["c2"].len(), 1);
        assert_eq!(d.audit["c2"][0].tool, "kept");
        assert_eq!(d.oauth_log.len(), 1);
        assert_eq!(d.audit["c1"].len(), 1);
    }

    #[test]
    fn the_cap_of_lines_still_holds_next_to_the_age() {
        let s = Store::open(None).expect("store");
        let t = now();
        for i in 0..(AUDIT_MAX as i64 + 20) {
            s.record_call(line("c1", t - i, "call"));
        }
        assert_eq!(s.lock().audit["c1"].len(), AUDIT_MAX);
    }
    // ---- access keys expire ----

    fn near(a: i64, b: i64) -> bool {
        (a - b).abs() <= 5
    }

    #[test]
    fn a_key_lasts_the_chosen_number_of_days_and_only_those_are_offered() {
        let s = Store::open(None).expect("store");
        for days in KEY_DAYS {
            let k = s
                .issue_key("ann", &format!("k{days}"), Rights::all(), days)
                .expect("key");
            let c = s.authenticate(&k).expect("valid");
            assert!(c.is_key() && c.key_days == days);
            let exp = s.key_expires(&c.id).expect("expiry");
            assert!(near(exp, now() + days * 86_400), "{days}");
        }
        assert_eq!(KEY_DAYS, [30, 90, 180, 365]);
        assert_eq!(KEY_DAYS_DEFAULT, 180);
        for bad in [0, -1, 7, 45, 366, i64::MAX] {
            assert!(s.issue_key("ann", "bad", Rights::all(), bad).is_err(), "{bad}");
        }
        assert_eq!(
            s.connections_of("ann", false).len(),
            4,
            "a refused duration makes nothing"
        );
        // Not a key: no expiry to show.
        let cid = s.register_client("Claude", vec![]).expect("client");
        s.issue("ann", &cid, Rights::all()).expect("issue");
        let signed = s
            .connections_of("ann", false)
            .into_iter()
            .find(|c| !c.is_key())
            .expect("conn");
        assert_eq!(s.key_expires(&signed.id), None);
    }

    #[test]
    fn an_expired_key_is_refused_but_its_connection_stays_and_a_renewal_brings_the_same_key_back() {
        let s = Store::open(None).expect("store");
        let key = s.issue_key("ann", "script", Rights::all(), 30).expect("key");
        let id = s.authenticate(&key).expect("works").id;
        let before = s.key_expires(&id).expect("expiry");
        s.set_key_expiry_for_test(&id, now() - 10);
        assert!(
            s.authenticate(&key).is_none(),
            "an expired key is refused like any expired token"
        );
        // The connection is still there to be renewed or revoked, and other sign-ins do not sweep its token away.
        assert!(s.connections_of("ann", false).iter().any(|c| c.id == id));
        let cid = s.register_client("Claude", vec![]).expect("client");
        s.issue("ann", &cid, Rights::all()).expect("issue");
        let (_, r) = s.issue("ann", &cid, Rights::all()).expect("issue again");
        assert!(s.refresh(&r, &cid).expect("refresh").is_some());
        assert!(s.authenticate(&key).is_none() && s.key_expires(&id).is_some());
        // Renewed: the very same value works again, with the lifetime chosen, counted from now.
        let until = s.renew_key(&id, "ann", false, 365).expect("renew").expect("found");
        assert!(near(until, now() + 365 * 86_400) && until > before);
        assert_eq!(s.key_expires(&id), Some(until));
        assert_eq!(s.authenticate(&key).expect("works again").id, id);
        assert_eq!(
            s.connections_of("ann", false)
                .iter()
                .find(|c| c.id == id)
                .expect("c")
                .key_days,
            365
        );
    }

    #[test]
    fn a_key_is_renewed_by_its_owner_or_an_administrator_only_and_for_an_offered_lifetime() {
        let s = Store::open(None).expect("store");
        let key = s.issue_key("ann", "script", Rights::all(), 90).expect("key");
        let id = s.authenticate(&key).expect("works").id;
        let at = s.key_expires(&id).expect("expiry");
        assert_eq!(
            s.renew_key(&id, "bob", false, 365).expect("refused"),
            None,
            "another person"
        );
        assert_eq!(s.key_expires(&id), Some(at));
        assert!(s.renew_key(&id, "ann", false, 45).is_err(), "not an offered lifetime");
        assert_eq!(s.renew_key("no-such", "ann", false, 90).expect("none"), None);
        assert!(s.renew_key(&id, "root", true, 365).expect("admin").is_some());
        // The connection of an assistant that signed in is not a key and is not renewed.
        let cid = s.register_client("Claude", vec![]).expect("client");
        s.issue("ann", &cid, Rights::all()).expect("issue");
        let other = s
            .connections_of("ann", false)
            .into_iter()
            .find(|c| !c.is_key())
            .expect("c");
        assert_eq!(s.renew_key(&other.id, "ann", false, 90).expect("none"), None);
    }

    #[test]
    fn a_key_without_expiry_from_the_current_version_gets_180_days_once_and_keeps_its_value() {
        let dir = temp("keys-migrate");
        let t = now();
        let hash = sha256_hex("key-value-fake");
        // A state as the current version writes it: the key has a token that lasts "forever", the connection has no
        // `key_days`; an assistant that signed in has its own tokens, which must stay as they are.
        let raw = serde_json::json!({
            "accounts": [], "clients": {}, "codes": {}, "invites": {},
            "connections": {
                "key-ann-script": {"id": "key-ann-script", "person": "ann", "client_id": "key", "client_name": "Key: script",
                    "rights": {"areas": ["mail"], "read_only": false}, "created": t - 1000, "last_used": 0, "approved": t - 1000},
                "ann-mcp": {"id": "ann-mcp", "person": "ann", "client_id": "mcp_x", "client_name": "Claude",
                    "rights": {"areas": ["mail"], "read_only": false}, "created": t - 1000}
            },
            "access": {hash.clone(): {"conn": "key-ann-script", "expires": i64::MAX / 2},
                       "othertoken": {"conn": "ann-mcp", "expires": t + 1800}},
            "refresh": {"refreshhash": {"conn": "ann-mcp", "expires": t + 80 * 86_400}}
        });
        std::fs::write(dir.join("state.json"), raw.to_string()).expect("write");
        let s = Store::open(Some(dir.clone())).expect("the current format loads");
        let c = s.authenticate("key-value-fake").expect("the same key still works");
        assert_eq!((c.id.as_str(), c.key_days), ("key-ann-script", 180));
        let exp = s.key_expires("key-ann-script").expect("expiry");
        assert!(near(exp, t + 180 * 86_400), "{exp}");
        assert_eq!(s.key_expires("ann-mcp"), None);
        drop(s);
        // Written to the file, and not pushed again by the next start.
        let again = Store::open(Some(dir.clone())).expect("again");
        assert_eq!(again.key_expires("key-ann-script"), Some(exp));
        let file = std::fs::read_to_string(dir.join("state.json")).expect("file");
        assert!(!file.contains(&(i64::MAX / 2).to_string()));
        assert!(
            file.contains("othertoken") && file.contains("refreshhash"),
            "OAuth tokens are untouched"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
