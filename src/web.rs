//! The page of the server, for the people who use it: their mailboxes, the connections they approved (revoked
//! with one button), invitation codes for Claude on the web, and keys for local tools. It is reached through
//! Home Assistant (ingress) or Tailscale serve, never through the public address.

use crate::app::App;
use crate::auth::{self, Provider};
use crate::http::{Origin, Req, Resp};
use crate::imap::Imap;
use crate::state::{AREAS, Account, OAuthLink, Rights, now, slug};
use crate::util::{html_escape, truncate};
use chrono::TimeZone;

const MAX_MAILBOXES: usize = 10;

/// Where the browser may be sent after a form of the page: the page itself and the sign-in pages of the providers (the
/// Microsoft sign-in of personal accounts may pass through login.live.com).
const FORM_ACTION: &str = "'self' https://accounts.google.com https://login.microsoftonline.com https://login.live.com";

const STYLE: &str = "\
:root{color-scheme:light dark;--fg:#1c1c1e;--bg:#f6f6f8;--card:#fff;--mute:#6b6b73;--line:#dcdce2;--acc:#2f6fed;--bad:#c62828;--ok:#1b7f3b}\
@media(prefers-color-scheme:dark){:root{--fg:#ececf0;--bg:#141417;--card:#1f1f24;--mute:#9a9aa5;--line:#34343c;--acc:#6b9bff;--bad:#ff7b72;--ok:#56d364}}\
body{font:15px/1.5 system-ui,sans-serif;background:var(--bg);color:var(--fg);margin:0;padding:1rem}\
main{max-width:46rem;margin:0 auto}h1{font-size:1.4rem}h2{font-size:1.1rem;margin-top:2rem}\
section,.card{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:.8rem 1rem;margin:.7rem 0}\
.mute{color:var(--mute)}.bad{color:var(--bad)}.ok{color:var(--ok)}code,.code{font:1.05rem ui-monospace,monospace;word-break:break-all}\
.code{display:block;padding:.6rem;border:1px dashed var(--line);border-radius:8px;margin:.5rem 0}\
input,select{font:inherit;padding:.35rem .5rem;border:1px solid var(--line);border-radius:6px;background:var(--bg);color:var(--fg);max-width:100%;box-sizing:border-box}\
input[type=text],input[type=password],input[type=email]{width:100%}label{display:block;margin:.3rem 0}\
button{font:inherit;padding:.4rem .9rem;border:0;border-radius:6px;background:var(--acc);color:#fff;cursor:pointer}\
button.plain{background:transparent;color:var(--fg);border:1px solid var(--line)}button.danger{background:var(--bad)}\
p.tight{margin:.25rem 0}.needsw{transition:opacity .15s}form:has(input[name=readonly]:checked) .needsw{opacity:.35;pointer-events:none;text-decoration:line-through}.row{display:flex;gap:.6rem;align-items:center;justify-content:space-between;flex-wrap:wrap}.sub{margin-left:1.4rem}\
details{margin:.5rem 0}summary{cursor:pointer;color:var(--mute)}form{margin:0}";

/// The frame of every page.
pub fn shell(title: &str, body: &str) -> String {
    format!(
        "<!doctype html><html lang=en><head><meta charset=utf-8><meta name=viewport content=\"width=device-width,initial-scale=1\">\
         <title>{}</title><style>{STYLE}</style></head><body><main>{body}</main></body></html>",
        html_escape(title)
    )
}

fn note_box(note: &str) -> String {
    if note.is_empty() {
        String::new()
    } else {
        format!("<section>{}</section>", html_escape(note))
    }
}

fn ago(ts: i64) -> String {
    if ts <= 0 {
        return "never".into();
    }
    let d = now() - ts;
    match d {
        ..60 => "just now".into(),
        60..3600 => format!("{} min ago", d / 60),
        3600..86400 => format!("{} h ago", d / 3600),
        _ => format!("{} days ago", d / 86400),
    }
}

fn date(ts: i64) -> String {
    chrono::Utc
        .timestamp_opt(ts, 0)
        .single()
        .map(|d| d.format("%Y-%m-%d").to_string())
        .unwrap_or_default()
}

/// The rights part of a form: areas, read only, mailboxes. The same names serve the consent page, the edit form of a
/// connection and the key form, and `rights_from_form` reads them back.
pub fn rights_fields(r: &Rights, accounts: &[Account]) -> String {
    let rows = [
        ("mail", "Mail", "read, search and sort mails and folders", ""),
        (
            "send",
            "Send mail",
            "send, reply, forward, send drafts, send invitations",
            " needsw",
        ),
        ("calendar", "Calendars and tasks", "events, free slots, tasks", ""),
        ("contacts", "Contacts", "contacts, groups, birthdays", ""),
    ];
    let mut h = String::new();
    for (k, name, desc, class) in rows {
        h.push_str(&format!(
            "<p class=\"tight{class}\"><label><input type=checkbox name=area_{k} value=1{}> <b>{name}</b> <span class=mute>{desc}{}</span></label></p>",
            if r.areas.iter().any(|a| a == k) { " checked" } else { "" },
            if k == "send" { " (not with read only)" } else { "" },
        ));
    }
    h.push_str(&format!(
        "<p class=tight><label><input type=checkbox name=readonly value=1{}> <b>Read only</b> <span class=mute>it can look, never change or send</span></label></p>",
        if r.read_only { " checked" } else { "" }
    ));
    h.push_str(&format!(
        "<p class=tight><label><input type=checkbox name=all value=1{}> <b>All mailboxes</b>, those added later included</label></p>",
        if r.accounts.is_empty() { " checked" } else { "" }
    ));
    for a in accounts {
        h.push_str(&format!(
            "<p class=\"tight sub\"><label><input type=checkbox name=\"acct_{}\" value=1{}> {} <span class=mute>{}</span></label></p>",
            html_escape(&a.id),
            if r.accounts.contains(&a.id) { " checked" } else { "" },
            html_escape(&a.label),
            html_escape(&a.user)
        ));
    }
    h
}

pub fn rights_from_form(q: &std::collections::HashMap<String, String>, accounts: &[Account]) -> Result<Rights, String> {
    let read_only = q.contains_key("readonly");
    let areas: Vec<String> = AREAS
        .iter()
        // A read-only connection never sends, whatever the form says.
        .filter(|a| q.contains_key(&format!("area_{a}")) && !(read_only && **a == "send"))
        .map(|a| a.to_string())
        .collect();
    let all = q.contains_key("all");
    let chosen: Vec<String> = accounts
        .iter()
        .filter(|a| q.contains_key(&format!("acct_{}", a.id)))
        .map(|a| a.id.clone())
        .collect();
    if areas.is_empty() || (!all && chosen.is_empty()) {
        return Err("Tick at least one area and one mailbox: without them the assistant gets nothing.".into());
    }
    Ok(Rights {
        areas,
        read_only,
        accounts: if all { vec![] } else { chosen },
    })
}

fn dashboard(app: &App, req: &Req, person: &str, note: &str, secret: Option<String>) -> Resp {
    let cfg = &app.cfg;
    let mut h = format!(
        "<h1>Mail for assistants</h1><p class=mute>Signed in as <b>{}</b>.</p>{}",
        html_escape(person),
        note_box(note)
    );
    if let Some(s) = secret {
        h.push_str(&s);
    }

    // Mailboxes.
    h.push_str("<h2>Your mailboxes</h2>");
    let mine = app.store.accounts_of(person);
    if mine.is_empty() {
        h.push_str("<section class=mute>No mailbox yet. Add one below.</section>");
    }
    for a in &mine {
        let actions = if a.from_options {
            "<span class=mute>set in the add-on options</span>".to_string()
        } else {
            format!(
                "<form method=post action=accounts/remove><input type=hidden name=id value=\"{id}\"><label><input type=checkbox name=confirm value=1 required> sure</label><button class='plain danger'>Remove</button></form>",
                id = html_escape(&a.id)
            )
        };
        let (kind, reconnect) = match &a.oauth {
            Some(l) => (
                format!(
                    " · {} sign-in",
                    Provider::parse(&l.provider).map_or("OAuth", Provider::label)
                ),
                if l.needs_reconnect {
                    format!(
                        "<p class=bad><b>To reconnect.</b> The provider no longer accepts the saved sign-in. \
                         <form method=post action=connect/start target=_blank><input type=hidden name=provider value=\"{}\"><input type=hidden name=reconnect value=\"{id}\"><button>Reconnect</button></form></p>",
                        html_escape(&l.provider),
                        id = html_escape(&a.id)
                    )
                } else {
                    String::new()
                },
            ),
            None => (String::new(), String::new()),
        };
        h.push_str(&format!(
            "<section><div class=row><div><b>{}</b> <span class=mute>{}{kind} · id <code>{}</code></span></div><div class=row>\
             <form method=post action=accounts/test><input type=hidden name=id value=\"{id}\"><button class=plain>Test</button></form>{actions}</div></div>{reconnect}</section>",
            html_escape(&a.label),
            html_escape(&a.user),
            html_escape(&a.id),
            id = html_escape(&a.id),
        ));
    }
    if mine.len() < MAX_MAILBOXES {
        h.push_str(&format!(
            "<section><b>Add a mailbox</b><form method=post action=accounts/add>\
             <label>Name <input type=text name=label placeholder=\"Home, Work…\" required maxlength=60></label>\
             <label>Address <input type=email name=user required></label>\
             <label>Password <input type=password name=password autocomplete=new-password required></label>\
             <p class=mute>An application password if the provider has two-step verification.</p>\
             <details><summary>Servers and options</summary>\
             <label>Name shown in sent mail <input type=text name=display_name></label>\
             <label>IMAP server <input type=text name=imap_host placeholder=\"{ih}\"></label>\
             <label>IMAP port <input type=text name=imap_port placeholder=\"{ip}\" size=6></label>\
             <label>SMTP server <input type=text name=smtp_host placeholder=\"{sh}\"></label>\
             <label>SMTP port <input type=text name=smtp_port placeholder=\"{sp}\" size=6></label>\
             <label>Calendar and contacts server (CalDAV/CardDAV) <input type=text name=dav_url placeholder=\"{dv}\"></label>\
             <label>Time zone <input type=text name=timezone placeholder=\"{tz}\"></label></details>\
             <button>Add and test</button></form></section>",
            ih = html_escape(&cfg.defaults.imap_host),
            ip = cfg.defaults.imap_port,
            sh = html_escape(&cfg.defaults.smtp_host),
            sp = cfg.defaults.smtp_port,
            dv = html_escape(&cfg.defaults.dav_url),
            tz = cfg.timezone,
        ));
    }

    if mine.len() < MAX_MAILBOXES {
        h.push_str(&connect_section(app));
    }

    // Connections.
    h.push_str("<h2>Connections</h2>");
    let conns = app.store.connections_of(person, app.is_admin(person));
    if conns.is_empty() {
        h.push_str("<section class=mute>No assistant is connected.</section>");
    }
    for c in conns {
        let owner = if c.person == person {
            String::new()
        } else {
            format!(" · of {}", html_escape(&c.person))
        };
        let theirs = app.store.accounts_of(&c.person);
        h.push_str(&format!(
            "<section><div class=row><div><b>{}</b>{owner}<br><span class=mute>{} · since {} · used {}</span></div>\
             <form method=post action=connections/revoke><input type=hidden name=id value=\"{id}\"><label><input type=checkbox name=confirm value=1 required> sure</label><button class=danger>Revoke</button></form></div>\
             <details><summary>Change what it may do</summary><form method=post action=connections/update><input type=hidden name=id value=\"{id}\">{fields}<button>Save</button></form></details></section>",
            html_escape(&c.client_name),
            html_escape(&c.rights.summary()),
            date(c.created),
            ago(c.last_used),
            id = html_escape(&c.id),
            fields = rights_fields(&c.rights, &theirs),
        ));
    }

    // Claude on the web.
    let url = if cfg.public_url().is_empty() {
        "(set public_url in the options)".to_string()
    } else {
        format!("{}/mcp/{person}", cfg.public_url())
    };
    h.push_str(&format!(
        "<h2>Connect Claude on the web</h2><section><p>In Claude, add a custom connector with this address:</p><span class=code>{}</span>\
         <p>When Claude asks you to sign in, a page opens where you type an invitation code, then choose what it may do.</p>\
         <form method=post action=invite><button>Make an invitation code</button></form>{}</section>",
        html_escape(&url),
        if cfg.consent_url().is_empty() { String::new() } else { format!("<p class=mute>This page, from your private network: {}</p>", html_escape(&cfg.consent_url())) }
    ));

    // Keys.
    h.push_str(&format!(
        "<h2>Keys for local tools</h2><section><p class=mute>For a tool that cannot sign in (a script, a command-line assistant): a key it sends as <code>Authorization: Bearer …</code>. It does not expire; revoke it above.</p>\
         <form method=post action=keys/create><label>Name <input type=text name=name required maxlength=60></label>{}<button>Make a key</button></form></section>",
        rights_fields(
            &Rights { areas: vec!["mail".into(), "calendar".into(), "contacts".into()], read_only: false, accounts: vec![] },
            &mine
        )
    ));
    // The forms of this page post to itself; the sign-in buttons are sent on to the two providers only.
    Resp::html(200, shell("Mail for assistants", &absolute(&h, &prefix(req)))).with_form_action(FORM_ACTION)
}

/// The address of the page as the browser sees it: Home Assistant ingress serves it under a prefix it names in a header.
fn prefix(req: &Req) -> String {
    let p = req.header("x-ingress-path").trim_end_matches('/');
    if p.starts_with("/api/hassio_ingress/") && !p.contains(['"', '<', '>', ' ']) {
        p.to_string()
    } else {
        String::new()
    }
}

/// Form addresses are written relative; they are made absolute so they hold wherever the page is shown.
fn absolute(html: &str, prefix: &str) -> String {
    let mut out = html.to_string();
    for a in [
        "accounts/remove",
        "accounts/test",
        "accounts/add",
        "connect/start",
        "connect/paste",
        "connections/revoke",
        "keys/create",
        "invite",
    ] {
        out = out.replace(&format!("action={a}>"), &format!("action=\"{prefix}/{a}\">"));
        out = out.replace(&format!("action={a} "), &format!("action=\"{prefix}/{a}\" "));
    }
    out
}

/// Add a Google or Microsoft account. The sign-in opens in a tab of its own (the providers refuse to be framed, and the
/// page may be shown inside Home Assistant); the field to paste the address of that tab is always shown.
fn connect_section(app: &App) -> String {
    let mut h = String::from("<section><b>Add a Google or Microsoft account</b>");
    let mut buttons = String::new();
    for p in [Provider::Google, Provider::Microsoft] {
        if app.cfg.oauth_client(p).is_some() {
            buttons.push_str(&format!(
                "<form method=post action=connect/start target=_blank><input type=hidden name=provider value={}><button>Add a {} account</button></form>",
                p.as_str(),
                p.label()
            ));
        } else {
            buttons.push_str(&format!("<p class=mute>{}.</p>", html_escape(&auth::not_configured(p))));
        }
    }
    h.push_str(&format!("<div class=row>{buttons}</div>"));
    h.push_str(
        "<p class=mute>The sign-in opens in a new tab. After signing in, copy the address of the tab and paste it here. \
         (If the new tab shows this page again, nothing more is needed.)</p>\
         <form method=post action=connect/paste><label>Address of the tab after the sign-in \
         <input type=text name=url autocomplete=off placeholder=\"https://…/connect/callback?code=…&state=…\"></label>\
         <button>Finish adding the account</button></form>",
    );
    h.push_str(&format!(
        "<details><summary>Address to declare at Google and Microsoft</summary><p><span class=code>{}</span></p>\
         <p class=mute>It must be declared exactly like this as the redirect URI of the application (see the add-on documentation).</p></details></section>",
        html_escape(&app.cfg.redirect_uri())
    ));
    h
}

/// Whether a mailbox address is one of the addresses the provider gave for the account (case does not matter).
fn is_one_of(user: &str, emails: &[String]) -> bool {
    emails.iter().any(|e| e.eq_ignore_ascii_case(user))
}

/// The mailbox a finished sign-in belongs to, if it is one that exists: the one being reconnected (it must be the same
/// account), or, for a new sign-in, a mailbox of the same provider with the same address. `emails` are all the addresses
/// the provider knows the account by: a mailbox made with the sign-in name is recognised by `mail` and the other way round.
fn known_account<'a>(
    mine: &'a [Account],
    reconnect: Option<&str>,
    provider: &str,
    emails: &[String],
) -> Result<Option<&'a Account>, String> {
    match reconnect {
        Some(id) => {
            let a = mine
                .iter()
                .find(|a| a.id == id && a.oauth.is_some())
                .ok_or("The mailbox to reconnect no longer exists.")?;
            if !is_one_of(&a.user, emails) {
                return Err(format!(
                    "You signed in as {}, but this mailbox is {}. Sign in with that account.",
                    emails.first().map_or("another account", String::as_str),
                    a.user
                ));
            }
            Ok(Some(a))
        }
        None => Ok(mine
            .iter()
            .find(|a| a.oauth.as_ref().is_some_and(|l| l.provider == provider) && is_one_of(&a.user, emails))),
    }
}

/// Ends a Google or Microsoft sign-in: the code is exchanged, the address of the account read, and the mailbox
/// created (or, when it is a known one, reconnected). Returns what to tell the person.
fn finish_connect(
    app: &App,
    person: &str,
    code: Option<String>,
    state: Option<String>,
    error: Option<String>,
) -> Result<String, String> {
    if let Some(e) = error {
        // What the provider (or whoever built the address) wrote is not shown: only a known code is.
        const KNOWN: [&str; 9] = [
            "access_denied",
            "invalid_request",
            "unauthorized_client",
            "unsupported_response_type",
            "invalid_scope",
            "server_error",
            "temporarily_unavailable",
            "interaction_required",
            "login_required",
        ];
        return Err(if KNOWN.contains(&e.as_str()) {
            format!("The provider ended the sign-in ({e}).")
        } else {
            "The provider ended the sign-in.".to_string()
        });
    }
    let (Some(code), Some(state)) = (code, state) else {
        return Err(
            "This address holds no sign-in code. Copy the whole address of the tab, once the sign-in is done.".into(),
        );
    };
    let flow = app
        .flows
        .take(&state, person)
        .ok_or("This sign-in is unknown or has expired (it lasts 10 minutes and works once). Start it again.")?;
    let provider = flow.provider;
    let client = app
        .cfg
        .oauth_client(provider)
        .ok_or_else(|| auth::not_configured(provider))?;
    let ep = provider.endpoints();
    let tokens =
        auth::exchange_code(&ep, &client, &app.cfg.redirect_uri(), &code, &flow.verifier).map_err(|e| e.message())?;
    let refresh = tokens.refresh_token.clone().ok_or_else(|| {
        format!(
            "{} sent no refresh token. Remove this application from the access of your {} account, then sign in again.",
            provider.label(),
            provider.label()
        )
    })?;
    let emails = auth::account_emails(provider, &ep, &tokens.access_token)?;
    let email = emails[0].clone();
    let link = OAuthLink {
        provider: provider.as_str().into(),
        refresh_token: refresh,
        needs_reconnect: false,
    };
    let mine = app.store.accounts_of(person);
    let known = known_account(&mine, flow.reconnect.as_deref(), &link.provider, &emails)?.cloned();
    let reconnected = known.is_some();
    let account = match known {
        Some(mut a) => {
            a.oauth = Some(link);
            a
        }
        None => {
            if mine.len() >= MAX_MAILBOXES {
                return Err("Too many mailboxes.".into());
            }
            Account {
                person: person.to_string(),
                label: truncate(&email, 60),
                user: email.clone(),
                oauth: Some(link),
                ..Account::default()
            }
        }
    };
    let saved = app.store.put_account(account)?;
    let test = check(&saved, app).unwrap_or_else(|e| format!("{}: added, but the test failed ({e})", saved.label));
    Ok(format!(
        "{} {}. {test} Its id is {}.",
        if reconnected { "Reconnected" } else { "Added" },
        email,
        saved.id
    ))
}

fn secret_box(title: &str, value: &str, hint: &str) -> String {
    format!(
        "<section><b>{}</b><span class=code>{}</span><p class=mute>{}</p></section>",
        html_escape(title),
        html_escape(value),
        html_escape(hint)
    )
}

fn back(req: &Req, note: &str) -> Resp {
    Resp::redirect(&format!(
        "{}/?note={}",
        prefix(req),
        crate::util::percent_encode(&truncate(note, 200))
    ))
}

fn account_from_form(person: &str, f: &std::collections::HashMap<String, String>) -> Result<Account, String> {
    let get = |k: &str| f.get(k).map(|s| s.trim().to_string()).unwrap_or_default();
    let port = |k: &str| -> Result<u16, String> {
        let v = get(k);
        if v.is_empty() {
            Ok(0)
        } else {
            v.parse().map_err(|_| format!("{k} must be a number"))
        }
    };
    let (label, user, password) = (
        get("label"),
        get("user"),
        f.get("password").cloned().unwrap_or_default(),
    );
    if label.is_empty() || user.is_empty() || password.is_empty() {
        return Err("name, address and password are required".into());
    }
    if !user.contains('@') {
        return Err("the address must look like name@domain".into());
    }
    let tz = get("timezone");
    if !tz.is_empty() && tz.parse::<chrono_tz::Tz>().is_err() {
        return Err(format!("unknown time zone: {tz}"));
    }
    let dav = get("dav_url");
    if !dav.is_empty() && !dav.starts_with("https://") {
        return Err("the calendar and contacts server must be an https:// address".into());
    }
    Ok(Account {
        id: String::new(),
        person: person.to_string(),
        label: truncate(&label, 60),
        user,
        password,
        display_name: get("display_name"),
        imap_host: get("imap_host"),
        imap_port: port("imap_port")?,
        smtp_host: get("smtp_host"),
        smtp_port: port("smtp_port")?,
        dav_url: dav.trim_end_matches('/').to_string(),
        timezone: tz,
        from_options: false,
        oauth: None,
    })
}

/// Tries to sign in to the mail server and to find the calendars: what the person needs to know before saving.
fn check(a: &Account, app: &App) -> Result<String, String> {
    let mb = app.mailbox(a);
    if let Some(e) = &mb.setup_error {
        return Err(e.clone());
    }
    Imap::connect(&mb.mail_login()?)?.logout();
    let cal = match &mb.graph {
        Some(g) => g.calendars().map(|c| c.len()),
        None => mb.dav.calendars().map(|c| c.len()),
    };
    let cal = match cal {
        Ok(n) => format!("{n} calendar(s)"),
        Err(e) => format!("calendars not reachable ({e})"),
    };
    Ok(format!("{}: mail login works; {cal}.", a.label))
}

pub fn handle(app: &App, req: &Req) -> Resp {
    // The page is never on the public address.
    let Some(person) = (match &req.origin {
        Origin::Public => return Resp::text(404, "not found"),
        _ => app.person_of(req),
    }) else {
        return Resp::text(
            403,
            "Your identity is not known here. For Tailscale, add your login to `tailnet_users` in the options.",
        );
    };
    let path = req.path.trim_end_matches('/');
    if req.method == "GET" && path.is_empty() {
        let note = req.query.get("note").cloned().unwrap_or_default();
        return dashboard(app, req, &person, &note, None);
    }
    // Where Google and Microsoft send the browser back to (through Tailscale serve); a state only this person holds.
    if req.method == "GET" && path == "/connect/callback" {
        let (code, state, error) = auth::parse_return(&format!("?{}", raw_query(req)));
        return match finish_connect(app, &person, code, state, error) {
            Ok(m) | Err(m) => back(req, &m),
        };
    }
    if req.method != "POST" {
        return Resp::text(404, "not found");
    }
    if !crate::oauth::same_origin(req) {
        return Resp::text(403, "This request did not come from the page.");
    }
    let f = req.form();
    let id = f.get("id").map(String::as_str).unwrap_or("");
    match path {
        "/accounts/add" => {
            if app.store.accounts_of(&person).len() >= MAX_MAILBOXES {
                return back(req, "Too many mailboxes.");
            }
            let a = match account_from_form(&person, &f) {
                Ok(a) => a,
                Err(e) => return back(req, &e),
            };
            match check(&a, app) {
                Ok(msg) => match app.store.put_account(a) {
                    Ok(saved) => back(req, &format!("Added. {msg} Its id is {}.", saved.id)),
                    Err(e) => back(req, &e),
                },
                Err(e) => back(req, &format!("Not added: {e}")),
            }
        }
        "/accounts/test" => match app.store.account(&person, id) {
            Some(a) => match check(&a, app) {
                Ok(m) => back(req, &m),
                Err(e) => back(req, &format!("{}: {e}", a.label)),
            },
            None => back(req, "Unknown mailbox."),
        },
        "/connect/start" => {
            let Some(provider) = f.get("provider").and_then(|p| Provider::parse(p)) else {
                return Resp::text(400, "unknown provider");
            };
            let Some(client) = app.cfg.oauth_client(provider) else {
                return back(req, &auth::not_configured(provider));
            };
            let reconnect = f.get("reconnect").filter(|r| !r.is_empty()).cloned();
            if let Some(r) = &reconnect
                && app.store.account(&person, r).is_none_or(|a| a.oauth.is_none())
            {
                return back(req, "Unknown mailbox.");
            }
            if reconnect.is_none() && app.store.accounts_of(&person).len() >= MAX_MAILBOXES {
                return back(req, "Too many mailboxes.");
            }
            let Some((state, challenge)) = app.flows.start(&person, provider, reconnect) else {
                return back(req, "Too many sign-ins are waiting: finish or wait ten minutes.");
            };
            Resp::redirect(&auth::authorize_url(
                provider,
                &provider.endpoints(),
                &client.id,
                &app.cfg.redirect_uri(),
                &state,
                &challenge,
            ))
        }
        "/connect/paste" => {
            let text = f.get("url").map(String::as_str).unwrap_or("");
            let (code, state, error) = auth::parse_return(text);
            match finish_connect(app, &person, code, state, error) {
                Ok(m) | Err(m) => back(req, &m),
            }
        }
        "/connections/update" => {
            let Some(c) = app
                .store
                .connections_of(&person, app.is_admin(&person))
                .into_iter()
                .find(|c| c.id == id)
            else {
                return back(req, "Unknown connection.");
            };
            match rights_from_form(&f, &app.store.accounts_of(&c.person)) {
                Ok(r) => match app.store.update_rights(&c.id, r) {
                    Ok(true) => back(req, "Rights changed. It applies at once."),
                    _ => back(req, "Unknown connection."),
                },
                Err(e) => back(req, &e),
            }
        }
        "/accounts/remove" | "/connections/revoke" if !f.contains_key("confirm") => {
            back(req, "Tick the box to confirm.")
        }
        "/accounts/remove" => match app.store.remove_account(&person, id) {
            Ok(true) => back(req, "Mailbox removed."),
            Ok(false) => back(req, "This mailbox cannot be removed here."),
            Err(e) => back(req, &e),
        },
        "/connections/revoke" => match app.store.revoke(id, &person, app.is_admin(&person)) {
            Ok(true) => back(req, "Connection revoked."),
            _ => back(req, "Unknown connection."),
        },
        "/invite" => match app.store.invite_create(&person) {
            Ok(Some(code)) => {
                let shown = format!("{}-{}", &code[..5], &code[5..]);
                dashboard(
                    app,
                    req,
                    &person,
                    "",
                    Some(secret_box(
                        "Invitation code",
                        &shown,
                        "Good for one hour, once. Type it on the page Claude opens; it is shown only now.",
                    )),
                )
            }
            Ok(None) => back(req, "Too many invitations are waiting."),
            Err(e) => back(req, &e),
        },
        "/keys/create" => {
            let name = f.get("name").map(|s| s.trim()).unwrap_or("");
            if name.is_empty() {
                return back(req, "A key needs a name.");
            }
            let rights = match rights_from_form(&f, &app.store.accounts_of(&person)) {
                Ok(r) => r,
                Err(e) => return back(req, &e),
            };
            match app.store.issue_key(&person, name, rights) {
                Ok(k) => dashboard(
                    app,
                    req,
                    &person,
                    "",
                    Some(secret_box(
                        &format!("Key “{name}”"),
                        &k,
                        "Shown only now. Send it as Authorization: Bearer <key> to /mcp (or /mcp/<your name>).",
                    )),
                ),
                Err(e) => back(req, &e),
            }
        }
        _ => Resp::text(404, "not found"),
    }
}

/// The query string of a request as it came (decoded once already into `query`: it is put back together).
fn raw_query(req: &Req) -> String {
    req.query
        .iter()
        .map(|(k, v)| format!("{}={}", crate::util::percent_encode(k), crate::util::percent_encode(v)))
        .collect::<Vec<_>>()
        .join("&")
}

#[allow(dead_code)]
fn _slug(s: &str) -> String {
    slug(s)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;
    use crate::state::Store;
    use std::collections::HashMap;

    fn app() -> App {
        let cfg = Config::load(None).expect("config");
        App::new(cfg, Store::open(None).expect("store"))
    }

    fn req(method: &str, path: &str, body: &str, origin: Origin) -> Req {
        Req {
            method: method.into(),
            path: path.into(),
            query: HashMap::new(),
            headers: [("sec-fetch-site".to_string(), "same-origin".to_string())].into(),
            body: body.as_bytes().to_vec(),
            ip: "10.0.0.2".into(),
            origin,
        }
    }

    #[test]
    fn the_page_is_not_on_the_public_address() {
        let a = app();
        assert_eq!(handle(&a, &req("GET", "/", "", Origin::Public)).status, 404);
        assert_eq!(handle(&a, &req("GET", "/", "", Origin::Ingress(None))).status, 403);
        assert_eq!(
            handle(
                &a,
                &req("GET", "/", "", Origin::Tailnet(Some("nobody@example.org".into())))
            )
            .status,
            403
        );
    }

    #[test]
    fn each_person_sees_only_their_own_things() {
        let a = app();
        for (p, l) in [("ann", "Ann home"), ("bob", "Bob home")] {
            a.store
                .put_account(Account {
                    person: p.into(),
                    label: l.into(),
                    user: format!("{p}@example.org"),
                    password: "pw".into(),
                    ..Default::default()
                })
                .expect("put");
        }
        let cid = a.store.register_client("Claude", vec![]).expect("client");
        a.store.issue("bob", &cid, Rights::all()).expect("issue");
        let r = handle(&a, &req("GET", "/", "", Origin::Ingress(Some("ann".into()))));
        let html = String::from_utf8_lossy(&r.body).into_owned();
        assert!(html.contains("Ann home") && !html.contains("Bob home") && html.contains("No assistant is connected"));
        // Ann cannot revoke Bob's connection.
        let conn = a.store.connections_of("bob", false).remove(0);
        handle(
            &a,
            &req(
                "POST",
                "/connections/revoke",
                &format!("id={}&confirm=1", conn.id),
                Origin::Ingress(Some("ann".into())),
            ),
        );
        assert_eq!(a.store.connections_of("bob", false).len(), 1);
        handle(
            &a,
            &req(
                "POST",
                "/connections/revoke",
                &format!("id={}&confirm=1", conn.id),
                Origin::Ingress(Some("bob".into())),
            ),
        );
        assert!(a.store.connections_of("bob", false).is_empty());
    }

    #[test]
    fn under_ingress_redirects_and_forms_keep_the_prefix() {
        let a = app();
        let mut r = req("POST", "/accounts/test", "id=x", Origin::Ingress(Some("ann".into())));
        r.headers
            .insert("x-ingress-path".into(), "/api/hassio_ingress/TOKEN".into());
        let resp = handle(&a, &r);
        let loc = resp
            .headers
            .iter()
            .find(|(k, _)| k == "Location")
            .map(|(_, v)| v.clone())
            .expect("location");
        assert!(loc.starts_with("/api/hassio_ingress/TOKEN/?note="), "{loc}");
        let mut g = req("GET", "/", "", Origin::Ingress(Some("ann".into())));
        g.headers
            .insert("x-ingress-path".into(), "/api/hassio_ingress/TOKEN".into());
        let html = String::from_utf8_lossy(&handle(&a, &g).body).into_owned();
        assert!(html.contains("action=\"/api/hassio_ingress/TOKEN/invite\""), "{html}");
        // A hostile prefix is ignored.
        g.headers.insert("x-ingress-path".into(), "/x\"><script>".into());
        assert!(!String::from_utf8_lossy(&handle(&a, &g).body).contains("<script>"));
    }

    #[test]
    fn read_only_never_sends_and_rights_can_be_changed_afterwards() {
        let a = app();
        a.store
            .put_account(Account {
                person: "ann".into(),
                label: "Home".into(),
                user: "ann@example.org".into(),
                password: "pw".into(),
                ..Default::default()
            })
            .expect("put");
        let cid = a.store.register_client("Claude", vec![]).expect("client");
        let (token, _) = a
            .store
            .issue(
                "ann",
                &cid,
                Rights {
                    areas: vec!["mail".into(), "send".into()],
                    read_only: false,
                    accounts: vec![],
                },
            )
            .expect("issue");
        let conn = a.store.connections_of("ann", false).remove(0);
        // Read only ticked together with Send: send is dropped.
        let r = handle(
            &a,
            &req(
                "POST",
                "/connections/update",
                &format!("id={}&area_mail=1&area_send=1&readonly=1&all=1", conn.id),
                Origin::Ingress(Some("ann".into())),
            ),
        );
        assert_eq!(r.status, 302);
        let now = a.store.authenticate(&token).expect("still valid");
        assert_eq!(
            now.rights,
            Rights {
                areas: vec!["mail".into()],
                read_only: true,
                accounts: vec![]
            }
        );
        // Nothing ticked: refused, rights unchanged.
        handle(
            &a,
            &req(
                "POST",
                "/connections/update",
                &format!("id={}&all=1", conn.id),
                Origin::Ingress(Some("ann".into())),
            ),
        );
        assert_eq!(a.store.authenticate(&token).expect("valid").rights.areas, vec!["mail"]);
        // Someone else cannot change it.
        handle(
            &a,
            &req(
                "POST",
                "/connections/update",
                &format!("id={}&area_contacts=1&all=1", conn.id),
                Origin::Ingress(Some("bob".into())),
            ),
        );
        assert_eq!(a.store.authenticate(&token).expect("valid").rights.areas, vec!["mail"]);
        // The page offers the change.
        let html = String::from_utf8_lossy(&handle(&a, &req("GET", "/", "", Origin::Ingress(Some("ann".into())))).body)
            .into_owned();
        assert!(html.contains("connections/update") && html.contains("needsw"));
    }

    fn app_with_clients() -> App {
        let mut cfg = Config::load(None).expect("config");
        cfg.google_client_id = "gid.apps.example".into();
        cfg.google_client_secret = "gsecret".into();
        cfg.microsoft_client_id = "ms-client-id".into();
        cfg.consent_url = "https://node.example.ts.net:8796".into();
        App::new(cfg, Store::open(None).expect("store"))
    }

    fn location(r: &Resp) -> String {
        r.headers
            .iter()
            .find(|(k, _)| k == "Location")
            .map(|(_, v)| v.clone())
            .unwrap_or_default()
    }

    fn page(a: &App, person: &str) -> String {
        String::from_utf8_lossy(&handle(a, &req("GET", "/", "", Origin::Ingress(Some(person.into())))).body)
            .into_owned()
    }

    #[test]
    fn a_reconnection_accepts_the_sign_in_name_or_the_mail_address_whatever_the_case() {
        let acct = |id: &str, user: &str, provider: &str| Account {
            id: id.into(),
            person: "ann".into(),
            label: id.into(),
            user: user.into(),
            oauth: Some(OAuthLink {
                provider: provider.into(),
                refresh_token: "r".into(),
                needs_reconnect: true,
            }),
            ..Default::default()
        };
        // Graph says: sign-in name ada@example.net, mail Ada@Example.org (they differ).
        let me = serde_json::json!({"userPrincipalName": "ada@example.net", "mail": "Ada@Example.org"});
        let emails = auth::emails_from_userinfo(Provider::Microsoft, &me);
        assert_eq!(emails, vec!["ada@example.net", "Ada@Example.org"]);
        // A mailbox made earlier with `mail`, one made with the sign-in name: both are reconnected.
        let by_mail = [acct("old", "ada@example.ORG", "microsoft")];
        assert_eq!(
            known_account(&by_mail, Some("old"), "microsoft", &emails)
                .expect("ok")
                .map(|a| a.id.clone())
                .as_deref(),
            Some("old")
        );
        let by_upn = [acct("new", "ADA@example.net", "microsoft")];
        assert!(
            known_account(&by_upn, Some("new"), "microsoft", &emails)
                .expect("ok")
                .is_some()
        );
        // Without being asked to reconnect, the same recognition applies, for the same provider only.
        assert!(
            known_account(&by_mail, None, "microsoft", &emails)
                .expect("ok")
                .is_some()
        );
        assert!(known_account(&by_mail, None, "google", &emails).expect("ok").is_none());
        // Another account is refused, and says so.
        let other = [acct("x", "someone@example.org", "microsoft")];
        let e = known_account(&other, Some("x"), "microsoft", &emails).expect_err("another account");
        assert!(
            e.contains("someone@example.org") && e.contains("ada@example.net"),
            "{e}"
        );
        assert!(known_account(&other, Some("gone"), "microsoft", &emails).is_err());
        // A new mailbox is made with the sign-in name.
        assert_eq!(
            auth::email_from_userinfo(Provider::Microsoft, &me).as_deref(),
            Some("ada@example.net")
        );
    }

    #[test]
    fn the_page_may_only_send_forms_to_itself_and_the_two_providers() {
        let a = app_with_clients();
        let r = handle(&a, &req("GET", "/", "", Origin::Ingress(Some("ann".into()))));
        let csp = r
            .headers
            .iter()
            .find(|(k, _)| k == "Content-Security-Policy")
            .map(|(_, v)| v.clone())
            .expect("csp");
        assert!(
            csp.contains("form-action 'self' https://accounts.google.com https://login.microsoftonline.com"),
            "{csp}"
        );
        assert!(
            !csp.contains("https:;") && !csp.contains("https: "),
            "no blanket https: in {csp}"
        );
        // The consent page of the MCP sign-in keeps what it needs: it sends the browser back to the assistant.
        let consent = Resp::html(200, String::new());
        assert!(
            consent
                .headers
                .iter()
                .any(|(_, v)| v.contains("form-action 'self' https:;"))
        );
    }

    #[test]
    fn the_page_offers_both_providers_a_tab_of_its_own_and_an_always_visible_paste_field() {
        let a = app_with_clients();
        let html = page(&a, "ann");
        assert!(html.contains("Add a Google account") && html.contains("Add a Microsoft account"));
        assert!(html.contains("target=_blank"), "the sign-in opens in a top-level tab");
        assert!(html.contains("copy the address of the tab and paste it here"));
        assert!(html.contains("name=url") && html.contains("connect/paste"));
        assert!(
            html.contains("https://node.example.ts.net:8796/connect/callback"),
            "the address to declare is shown"
        );
        // Not configured: the buttons are replaced by what to fill in, the paste field stays.
        let bare = page(&app(), "ann");
        assert!(!bare.contains("Add a Google account") && bare.contains("google_client_id"));
        assert!(bare.contains("microsoft_client_id") && bare.contains("name=url"));
        assert!(bare.contains("http://localhost/connect/callback"));
    }

    #[test]
    fn starting_a_sign_in_redirects_to_the_provider_with_state_and_pkce() {
        let a = app_with_clients();
        let r = handle(
            &a,
            &req(
                "POST",
                "/connect/start",
                "provider=google",
                Origin::Ingress(Some("ann".into())),
            ),
        );
        assert_eq!(r.status, 302);
        let loc = location(&r);
        assert!(
            loc.starts_with("https://accounts.google.com/o/oauth2/v2/auth?"),
            "{loc}"
        );
        for want in [
            "client_id=gid.apps.example",
            "code_challenge_method=S256",
            "state=",
            "code_challenge=",
            "access_type=offline",
        ] {
            assert!(loc.contains(want), "{want} in {loc}");
        }
        assert!(!loc.contains("gsecret"), "the secret never goes through the browser");
        let m = handle(
            &a,
            &req(
                "POST",
                "/connect/start",
                "provider=microsoft",
                Origin::Ingress(Some("ann".into())),
            ),
        );
        assert!(location(&m).starts_with("https://login.microsoftonline.com/common/oauth2/v2.0/authorize?"));
        assert!(!location(&m).contains("client_secret"));
        // Unknown provider, or not set up: nothing is started.
        assert_eq!(
            handle(
                &a,
                &req(
                    "POST",
                    "/connect/start",
                    "provider=yahoo",
                    Origin::Ingress(Some("ann".into()))
                )
            )
            .status,
            400
        );
        let r = handle(
            &app(),
            &req(
                "POST",
                "/connect/start",
                "provider=google",
                Origin::Ingress(Some("ann".into())),
            ),
        );
        assert!(location(&r).contains("note=") && !location(&r).contains("accounts.google.com"));
    }

    #[test]
    fn a_pasted_address_is_checked_before_anything_is_exchanged() {
        let a = app_with_clients();
        let paste = |text: &str, who: &str| {
            let r = handle(
                &a,
                &req(
                    "POST",
                    "/connect/paste",
                    &format!("url={}", crate::util::percent_encode(text)),
                    Origin::Ingress(Some(who.into())),
                ),
            );
            crate::util::percent_decode(&location(&r))
        };
        assert!(paste("", "ann").contains("holds no sign-in code"));
        assert!(paste("https://x/connect/callback?error=access_denied&state=s", "ann").contains("(access_denied)"));
        let odd = paste(
            "https://x/connect/callback?error=Click+http%3A%2F%2Fevil.example+now&state=s",
            "ann",
        );
        assert!(odd.contains("ended the sign-in.") && !odd.contains("evil"), "{odd}");
        assert!(
            paste("https://x/connect/callback?code=c&state=never-started", "ann").contains("unknown or has expired")
        );
        // A state started by ann is not usable by bob, and a failed try uses it up.
        let r = handle(
            &a,
            &req(
                "POST",
                "/connect/start",
                "provider=google",
                Origin::Ingress(Some("ann".into())),
            ),
        );
        let state = crate::util::form(location(&r).split_once('?').expect("query").1)["state"].clone();
        let tab = format!("https://node.example.ts.net:8796/connect/callback?state={state}&code=c");
        assert!(paste(&tab, "bob").contains("unknown or has expired"));
        assert!(
            a.flows.take(&state, "ann").is_some(),
            "bob did not use up ann's sign-in"
        );
    }

    #[test]
    fn a_mailbox_to_reconnect_is_shown_with_its_button_and_a_password_one_is_not() {
        let a = app_with_clients();
        a.store
            .put_account(Account {
                person: "ann".into(),
                label: "Gmail".into(),
                user: "ann@example.org".into(),
                oauth: Some(OAuthLink {
                    provider: "google".into(),
                    refresh_token: "rt-secret".into(),
                    needs_reconnect: true,
                }),
                ..Default::default()
            })
            .expect("put");
        a.store
            .put_account(Account {
                person: "ann".into(),
                label: "Plain".into(),
                user: "plain@example.org".into(),
                password: "pw".into(),
                ..Default::default()
            })
            .expect("put");
        let html = page(&a, "ann");
        assert!(html.contains("To reconnect") && html.contains("name=reconnect") && html.contains("Google sign-in"));
        assert_eq!(html.matches("To reconnect").count(), 1);
        assert!(
            !html.contains("rt-secret") && !html.contains("gsecret"),
            "no secret on the page"
        );
        // Reconnecting starts a flow for that mailbox only.
        let r = handle(
            &a,
            &req(
                "POST",
                "/connect/start",
                "provider=google&reconnect=gmail",
                Origin::Ingress(Some("ann".into())),
            ),
        );
        assert!(location(&r).starts_with("https://accounts.google.com/"));
        let r = handle(
            &a,
            &req(
                "POST",
                "/connect/start",
                "provider=google&reconnect=plain",
                Origin::Ingress(Some("ann".into())),
            ),
        );
        assert!(
            location(&r).contains("note="),
            "a password mailbox has nothing to reconnect"
        );
    }

    #[test]
    fn a_form_without_the_page_headers_is_refused() {
        let a = app();
        let mut r = req("POST", "/invite", "", Origin::Ingress(Some("ann".into())));
        r.headers.clear();
        assert_eq!(handle(&a, &r).status, 403);
    }

    #[test]
    fn keys_and_invitations_are_shown_once() {
        let a = app();
        let r = handle(&a, &req("POST", "/invite", "", Origin::Ingress(Some("ann".into()))));
        assert!(String::from_utf8_lossy(&r.body).contains("Invitation code"));
        let r = handle(
            &a,
            &req(
                "POST",
                "/keys/create",
                "name=script&area_mail=1&all=1",
                Origin::Ingress(Some("ann".into())),
            ),
        );
        let html = String::from_utf8_lossy(&r.body).into_owned();
        let key = html
            .split("<span class=code>")
            .nth(1)
            .and_then(|s| s.split('<').next())
            .expect("key")
            .to_string();
        assert_eq!(a.store.authenticate(&key).expect("valid").rights.areas, vec!["mail"]);
    }
}
