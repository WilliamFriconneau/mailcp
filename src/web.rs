//! The page of the server, for the people who use it: their mailboxes (added from the address alone), the assistants
//! connected to them, invitation codes for Claude on the web, and keys for local tools. It is reached through Home
//! Assistant (ingress) or Tailscale serve, never through the public address.
//!
//! The page is in French unless the browser asks for English (`i18n`). It has no script: what needs a second step
//! (detecting the provider, confirming a deletion) is a page the server renders, so the policy of the page stays as strict
//! as before (`default-src 'none'`, styles inline, images only from the page itself, forms to itself and to the two sign-in pages).

use crate::app::App;
use crate::auth::{self, Provider};
use crate::http::{Origin, Req, Resp};
use crate::i18n::Lang;
use crate::imap::Imap;
use crate::provider::{self, Kind, Servers, Source};
use crate::state::{Account, Connection, KEY_DAYS, KEY_DAYS_DEFAULT, Level, OAuthLink, Rights, ZONES, now};
use crate::tr;
use crate::util::{Res, html_escape, truncate};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use chrono::TimeZone;
use std::collections::HashMap;
use std::sync::OnceLock;

const MAX_MAILBOXES: usize = 10;

/// Where the browser may be sent after a form of the page: the page itself and the sign-in pages of the providers (the
/// Microsoft sign-in of personal accounts may pass through login.live.com).
const FORM_ACTION: &str = "'self' https://accounts.google.com https://login.microsoftonline.com https://login.live.com";

/// Colours: text on its background is at least 4.5:1 (WCAG AA) in both schemes, the edges of fields and buttons 3:1.
const STYLE: &str = "\
:root{color-scheme:light dark;--fg:#1a1d23;--bg:#f4f5f7;--card:#fff;--mute:#4f5663;--line:#d0d4dc;--field:#6b7280;--acc:#1a56c4;--on-acc:#fff;--bad:#a8231b;--on-bad:#fff;--ok:#14692b;--okbg:#e4f4e8;--badbg:#fdeceb}\
@media(prefers-color-scheme:dark){:root{--fg:#e9ebf0;--bg:#101217;--card:#1a1d25;--mute:#a7aebb;--line:#363b47;--field:#7c8494;--acc:#8ab4ff;--on-acc:#0a1226;--bad:#ff938a;--on-bad:#2a0705;--ok:#7ee08f;--okbg:#14291a;--badbg:#3a1917}}\
*{box-sizing:border-box}\
body{font:16px/1.55 system-ui,-apple-system,'Segoe UI',Roboto,sans-serif;background:var(--bg);color:var(--fg);margin:0;padding:1rem}\
main{max-width:44rem;margin:0 auto}h1{font-size:1.5rem;line-height:1.25;margin:.5rem 0 .25rem}h2{font-size:1.15rem;margin:2rem 0 .25rem}\
p{margin:.4rem 0}a{color:var(--acc)}form{margin:0}\
.card{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:1rem;margin:.75rem 0}\
.mute{color:var(--mute)}.hint{color:var(--mute);font-size:.9rem;margin:.25rem 0}.bad{color:var(--bad)}.ok{color:var(--ok)}\
.head{display:flex;gap:.5rem 1rem;justify-content:space-between;align-items:flex-start;flex-wrap:wrap}\
.title{font-weight:650;font-size:1.05rem;overflow-wrap:anywhere}.addr{color:var(--mute);overflow-wrap:anywhere}\
.facts{display:grid;grid-template-columns:max-content 1fr;gap:.15rem 1rem;margin:.75rem 0 .5rem}.facts dt{color:var(--mute)}.facts dd{margin:0}\
.badge{display:inline-block;padding:.1rem .6rem;border-radius:999px;font-size:.9rem;font-weight:600;border:1px solid var(--line)}\
.badge.ok{background:var(--okbg);color:var(--ok);border-color:transparent}.badge.bad{background:var(--badbg);color:var(--bad);border-color:transparent}\
.actions{display:flex;gap:.5rem;flex-wrap:wrap;margin-top:.9rem}\
button,.btn{font:inherit;font-weight:600;min-height:2.75rem;padding:.5rem 1.1rem;border:1px solid transparent;border-radius:8px;background:var(--acc);color:var(--on-acc);cursor:pointer;text-decoration:none;display:inline-flex;align-items:center;justify-content:center}\
button.plain,.btn.plain{background:transparent;color:var(--fg);border-color:var(--field)}\
button.danger{background:var(--bad);color:var(--on-bad)}button.plain.danger{background:transparent;color:var(--bad);border-color:var(--bad)}\
a:focus-visible,button:focus-visible,input:focus-visible,summary:focus-visible{outline:3px solid var(--acc);outline-offset:2px}\
label{display:block;margin:.8rem 0 .25rem;font-weight:600}label.check{display:flex;gap:.6rem;align-items:flex-start;font-weight:400;margin:.4rem 0}\
label.check .mute{display:block}input[type=checkbox]{width:1.25rem;height:1.25rem;flex:none;margin:.15rem 0 0;accent-color:var(--acc)}\
input[type=text],input[type=email],input[type=password]{width:100%;font:inherit;min-height:2.75rem;padding:.5rem .7rem;border:1px solid var(--field);border-radius:8px;background:var(--card);color:var(--fg)}\
input::placeholder{color:var(--mute);opacity:1}\
.grid{display:grid;grid-template-columns:1fr 7rem;gap:0 .75rem}\
@media(max-width:32rem){.grid{grid-template-columns:1fr}body{padding:.75rem}.card{padding:.85rem}.actions>*,.actions form{flex:1 1 100%}.actions button,.actions .btn{width:100%}}\
details.adv{margin-top:1rem;border-top:1px solid var(--line);padding-top:.35rem}summary{cursor:pointer;color:var(--mute);font-weight:600;padding:.5rem 0}\
.note{padding:.75rem 1rem;border-radius:10px;border:1px solid var(--line);margin:.75rem 0;overflow-wrap:anywhere;background:var(--card)}\
.note.ok{background:var(--okbg);border-color:var(--ok)}.note.err{background:var(--badbg);border-color:var(--bad)}\
.confirm{border:2px solid var(--bad)}.result ul{margin:.4rem 0 0;padding-left:1.2rem}\
code,.code{font:1rem ui-monospace,SFMono-Regular,Menlo,monospace;overflow-wrap:anywhere}\
.code{display:block;padding:.6rem;border:1px dashed var(--field);border-radius:8px;margin:.5rem 0}\
.sub{margin-left:1.8rem}\
table.log{width:100%;border-collapse:collapse;font-size:.9rem}table.log th,table.log td{text-align:left;padding:.2rem .5rem .2rem 0;border-bottom:1px solid var(--line);vertical-align:top}\
fieldset{border:0;margin:1.1rem 0 0;padding:0;min-width:0}legend{font-weight:650;padding:0;margin-bottom:.2rem}\
label.opt{display:flex;gap:.7rem;align-items:flex-start;font-weight:400;border:1px solid var(--line);border-radius:10px;padding:.65rem .8rem;margin:.4rem 0;cursor:pointer}\
label.opt:has(input:checked){border-color:var(--acc);box-shadow:inset 0 0 0 1px var(--acc)}label.opt .mute{display:block}\
input[type=radio]{width:1.25rem;height:1.25rem;flex:none;margin:.15rem 0 0;accent-color:var(--acc)}\
.zones,.boxlist{transition:opacity .15s}.only-ro{display:none}\
.rights:has(input[name=level][value=readonly]:checked) .zones{opacity:.45;filter:grayscale(1);pointer-events:none}\
.rights:has(input[name=level][value=readonly]:checked) .zones .only-ro{display:block}\
.rights:has(input[name=all]:checked) .boxlist{opacity:.45;filter:grayscale(1);pointer-events:none}\
.sum{display:none;margin-top:1rem;padding:.6rem .8rem;border-radius:10px;background:var(--okbg);color:var(--fg)}\
.rights:has(input[name=level][value=full]:checked) .s-full,.rights:has(input[name=level][value=drafts]:checked) .s-drafts,.rights:has(input[name=level][value=readonly]:checked) .s-readonly{display:block}\
.who{border:1px solid var(--line);border-radius:12px;padding:.8rem 1rem;margin:.75rem 0;background:var(--card)}\
.cname{font-size:1.4rem;font-weight:700;line-height:1.25;overflow-wrap:anywhere}";

/// The icon of the browser tab, written in the page itself: the public listener keeps answering 404 to everything that
/// is not the protocol, and the same page works behind the Home Assistant prefix. The PNG is for browsers that show no
/// SVG icon.
fn icon_links() -> &'static str {
    static LINKS: OnceLock<String> = OnceLock::new();
    LINKS.get_or_init(|| {
        format!(
            "<link rel=icon type=image/png sizes=32x32 href=\"data:image/png;base64,{}\">\
             <link rel=icon type=image/svg+xml sizes=any href=\"data:image/svg+xml;base64,{}\">",
            STANDARD.encode(include_bytes!("../assets/favicon-32.png")),
            STANDARD.encode(include_bytes!("../assets/favicon.svg"))
        )
    })
}

/// The frame of every page.
pub fn shell(l: Lang, title: &str, body: &str) -> String {
    format!(
        "<!doctype html><html lang={}><head><meta charset=utf-8><meta name=viewport content=\"width=device-width,initial-scale=1\">\
         <title>{}</title>{}<style>{STYLE}</style></head><body><main>{body}</main></body></html>",
        l.code(),
        html_escape(title),
        icon_links()
    )
}

/// A page as a response: it depends on the language of the browser.
fn html(l: Lang, title: &str, body: &str, req: &Req) -> Resp {
    Resp::html(200, shell(l, title, &absolute(body, &prefix(req))))
        .with_form_action(FORM_ACTION)
        .with("Vary", "Accept-Language")
}

fn note_box(note: &str, kind: &str) -> String {
    if note.is_empty() {
        String::new()
    } else {
        let class = match kind {
            "ok" => " ok",
            "err" => " err",
            _ => "",
        };
        format!("<div class=\"note{class}\" role=status>{}</div>", html_escape(note))
    }
}

fn ago(l: Lang, ts: i64) -> String {
    if ts <= 0 {
        return l.t("jamais", "never").into();
    }
    let d = now() - ts;
    match d {
        ..60 => l.t("à l'instant", "just now").into(),
        60..3600 => tr!(l, "il y a {} min", "{} min ago", d / 60),
        3600..86400 => tr!(l, "il y a {} h", "{} h ago", d / 3600),
        _ => tr!(l, "il y a {} j", "{} days ago", d / 86400),
    }
}

fn provider_name(l: Lang, a: &Account) -> String {
    match &a.oauth {
        Some(link) => Provider::parse(&link.provider)
            .map_or("OAuth", Provider::label)
            .to_string(),
        None => l.t("Mot de passe", "Password").to_string(),
    }
}

/// What a connection may do, in a few words; `boxes` names the mailboxes it reaches (all of them when empty).
fn rights_summary(l: Lang, r: &Rights, boxes: &[String]) -> String {
    let level = match r.level() {
        Level::Full => l.t("Tout (lecture, brouillons, envoi)", "Everything (read, drafts, send)"),
        Level::Drafts => l.t("Brouillons sans envoi", "Drafts, no sending"),
        Level::ReadOnly => l.t("Lecture seule", "Read only"),
    };
    let zones: Vec<&str> = r
        .zones()
        .iter()
        .map(|z| match *z {
            "mail" => l.t("courrier", "mail"),
            "calendar" => l.t("agendas et tâches", "calendars and tasks"),
            _ => l.t("contacts", "contacts"),
        })
        .collect();
    let zones = if zones.len() == ZONES.len() || r.read_only {
        l.t("toutes les zones", "all areas").to_string()
    } else if zones.is_empty() {
        l.t("aucune zone", "no area").to_string()
    } else {
        zones.join(", ")
    };
    let boxes = if r.accounts.is_empty() {
        l.t("toutes les boîtes", "all mailboxes").to_string()
    } else if boxes.is_empty() {
        tr!(l, "{} boîte(s)", "{} mailbox(es)", r.accounts.len())
    } else {
        boxes.join(", ")
    };
    format!("{level} · {zones} · {boxes}")
}

/// What the rights form shows ticked. A new connection starts with every tool and no mailbox chosen: the person
/// must pick the mailboxes it reaches.
pub struct Choice {
    pub level: Level,
    pub zones: Vec<&'static str>,
    pub all: bool,
    pub accounts: Vec<String>,
}

impl Choice {
    /// The start of a new connection or key: everything, mailboxes to choose.
    pub fn fresh() -> Choice {
        Choice {
            level: Level::Full,
            zones: ZONES.to_vec(),
            all: false,
            accounts: vec![],
        }
    }

    /// The rights a connection has now.
    pub fn of(r: &Rights) -> Choice {
        Choice {
            level: r.level(),
            // Read only reaches every zone: its zones are not a choice.
            zones: if r.read_only { ZONES.to_vec() } else { r.zones() },
            all: r.accounts.is_empty(),
            accounts: r.accounts.clone(),
        }
    }
}

impl Choice {
    /// What a submitted form shows, as it was ticked (not checked): the page is shown again with it when the form
    /// was refused, so nothing is lost.
    pub fn from_form(q: &HashMap<String, String>, accounts: &[Account]) -> Choice {
        let level = q
            .get("level")
            .and_then(|v| Level::parse(v))
            .unwrap_or(if q.contains_key("readonly") {
                Level::ReadOnly
            } else {
                Level::Full
            });
        Choice {
            level,
            zones: ZONES
                .iter()
                .copied()
                .filter(|z| level == Level::ReadOnly || q.contains_key(&format!("area_{z}")))
                .collect(),
            all: q.contains_key("all"),
            accounts: accounts
                .iter()
                .filter(|a| q.contains_key(&format!("acct_{}", a.id)))
                .map(|a| a.id.clone())
                .collect(),
        }
    }
}

/// The rights part of a form: the level (one choice), the zones and the mailboxes. The consent page, the edit form of
/// a connection and the key form all show this, and `rights_from_form` reads it back. Read only greys the zones, and
/// "all mailboxes" greys the list, with CSS alone (`:has()`); the server applies the same rules whatever the browser did.
pub fn rights_fields(l: Lang, c: &Choice, accounts: &[Account]) -> String {
    let level = |v: Level, name: &str, desc: &str| {
        format!(
            "<label class=opt><input type=radio name=level value={}{}><span><b>{name}</b><span class=mute>{desc}</span></span></label>",
            v.as_str(),
            if c.level == v { " checked" } else { "" },
        )
    };
    let mut h = String::from("<div class=rights>");
    h.push_str(&format!(
        "<fieldset><legend>{}</legend>{}{}{}</fieldset>",
        l.t("Niveau d'accès", "Access level"),
        level(
            Level::Full,
            l.t("Tout (lecture, brouillons, envoi)", "Everything (read, drafts, send)"),
            l.t(
                "L'assistant lit, trie, écrit et envoie des mails, gère agenda, tâches et contacts.",
                "The assistant reads, sorts, writes and sends mail, and manages calendar, tasks and contacts.",
            ),
        ),
        level(
            Level::Drafts,
            l.t("Brouillons sans envoi", "Drafts, no sending"),
            l.t(
                "L'assistant lit, trie et prépare des brouillons ; aucun mail ne part sans vous, aucune invitation non plus.",
                "The assistant reads, sorts and prepares drafts; no mail leaves without you, and no invitation either.",
            ),
        ),
        level(
            Level::ReadOnly,
            l.t("Lecture seule", "Read only"),
            l.t(
                "L'assistant peut seulement consulter : il ne modifie ni n'envoie rien.",
                "The assistant can only look: it changes and sends nothing.",
            ),
        ),
    ));
    h.push_str(&format!(
        "<fieldset class=zones><legend>{}</legend>",
        l.t("Zones accessibles", "Areas it reaches")
    ));
    for (k, name, desc) in [
        (
            "mail",
            l.t("Courrier", "Mail"),
            l.t("mails et dossiers", "mails and folders"),
        ),
        (
            "calendar",
            l.t("Agendas et tâches", "Calendars and tasks"),
            l.t("événements, créneaux libres, tâches", "events, free slots, tasks"),
        ),
        (
            "contacts",
            l.t("Contacts", "Contacts"),
            l.t("contacts, groupes, anniversaires", "contacts, groups, birthdays"),
        ),
    ] {
        h.push_str(&format!(
            "<label class=check><input type=checkbox name=area_{k} value=1{}><span><b>{name}</b> <span class=mute>{desc}</span></span></label>",
            if c.zones.contains(&k) { " checked" } else { "" },
        ));
    }
    h.push_str(&format!(
        "<p class=\"hint only-ro\">{}</p></fieldset>",
        l.t(
            "En lecture seule, toutes les zones sont consultables.",
            "Read only reaches every area, for reading.",
        )
    ));
    h.push_str(&format!(
        "<fieldset><legend>{}</legend>",
        l.t("Boîtes mail", "Mailboxes")
    ));
    h.push_str(&format!(
        "<label class=opt><input type=checkbox name=all value=1{}><span><b>{}</b><span class=mute>{}</span></span></label>",
        if c.all { " checked" } else { "" },
        l.t(
            "Toutes les boîtes, y compris les futures",
            "All mailboxes, future ones included"
        ),
        l.t(
            "La connexion suivra les boîtes que vous ajouterez plus tard.",
            "The connection will follow the mailboxes you add later."
        ),
    ));
    h.push_str("<div class=boxlist>");
    if accounts.is_empty() {
        h.push_str(&format!(
            "<p class=hint>{}</p>",
            l.t(
                "Aucune boîte pour l'instant : ajoutez-en une sur la page de ce serveur.",
                "No mailbox yet: add one on the page of this server.",
            )
        ));
    }
    for a in accounts {
        h.push_str(&format!(
            "<label class=\"check sub\"><input type=checkbox name=\"acct_{}\" value=1{}><span>{} <span class=mute>{}</span></span></label>",
            html_escape(&a.id),
            if c.accounts.contains(&a.id) { " checked" } else { "" },
            html_escape(&a.label),
            if a.is_ics() {
                l.t("agenda en lecture seule", "read-only calendar").to_string()
            } else {
                html_escape(&a.user)
            }
        ));
    }
    h.push_str("</div></fieldset>");
    h.push_str(&format!(
        "<div class=\"sum s-full\"><b>{}</b> {}</div><div class=\"sum s-drafts\"><b>{}</b> {}</div><div class=\"sum s-readonly\"><b>{}</b> {}</div>",
        l.t("Résumé.", "Summary."),
        l.t(
            "L'assistant peut lire, classer, rédiger, envoyer et supprimer, dans les zones cochées.",
            "The assistant can read, sort, write, send and delete, in the ticked areas.",
        ),
        l.t("Résumé.", "Summary."),
        l.t(
            "L'assistant peut lire, classer et créer des brouillons, dans les zones cochées. Il ne peut rien envoyer.",
            "The assistant can read, sort and create drafts, in the ticked areas. It cannot send anything.",
        ),
        l.t("Résumé.", "Summary."),
        l.t(
            "L'assistant peut seulement consulter, dans toutes les zones. Il ne peut rien modifier ni envoyer.",
            "The assistant can only look, in every area. It cannot change or send anything.",
        ),
    ));
    h.push_str("</div>");
    h
}

/// Reads `rights_fields` back. The rules are the server's, not the browser's: read only reaches every zone and
/// never sends, whatever else was sent; only the full level sends. A form from before the level existed (read only
/// and a `send` area) still reads as it did.
pub fn rights_from_form(l: Lang, q: &HashMap<String, String>, accounts: &[Account]) -> Result<Rights, String> {
    let level = match q.get("level") {
        Some(v) => {
            Level::parse(v).ok_or_else(|| l.t("Niveau d'accès inconnu.", "Unknown access level.").to_string())?
        }
        None if q.contains_key("readonly") => Level::ReadOnly,
        None if q.contains_key("area_send") => Level::Full,
        None => Level::Drafts,
    };
    let zones: Vec<&str> = if level == Level::ReadOnly {
        ZONES.to_vec()
    } else {
        ZONES
            .iter()
            .copied()
            .filter(|z| q.contains_key(&format!("area_{z}")))
            .collect()
    };
    if zones.is_empty() {
        return Err(l
            .t(
                "Cochez au moins une zone (courrier, agendas et tâches, contacts) : sans cela l'assistant n'obtient rien.",
                "Tick at least one area (mail, calendars and tasks, contacts): without it the assistant gets nothing.",
            )
            .into());
    }
    let all = q.contains_key("all");
    let chosen: Vec<String> = accounts
        .iter()
        .filter(|a| q.contains_key(&format!("acct_{}", a.id)))
        .map(|a| a.id.clone())
        .collect();
    if !all && chosen.is_empty() {
        return Err(l
            .t(
                "Cochez au moins une boîte mail, ou « Toutes les boîtes » : sans cela l'assistant n'a accès à aucune boîte.",
                "Tick at least one mailbox, or \"All mailboxes\": without it the assistant reaches no mailbox.",
            )
            .into());
    }
    Ok(Rights::build(level, &zones, if all { vec![] } else { chosen }))
}

/// The advanced settings of a form of rights.
fn advanced_rights(l: Lang, c: &Choice, accounts: &[Account]) -> String {
    format!(
        "<details class=adv open><summary>{}</summary>{}</details>",
        l.t("Droits", "Rights"),
        rights_fields(l, c, accounts)
    )
}

/// What the page shows above the list of mailboxes after an action.
#[derive(Default)]
struct Banner {
    text: String,
    /// "ok", "err" or "" (neutral).
    kind: &'static str,
    /// Ready-made html (a test result, a secret shown once).
    extra: String,
}

impl Banner {
    fn note(text: &str, kind: &'static str) -> Banner {
        Banner {
            text: text.into(),
            kind,
            extra: String::new(),
        }
    }

    fn extra(html: String) -> Banner {
        Banner {
            extra: html,
            ..Banner::default()
        }
    }
}

/// The meeting notes option of a Google sign-in: read access to the Drive files of Google Meet (notes made by Gemini).
/// Not ticked unless it is already on, so that a reconnection keeps it.
fn drive_notes_option(l: Lang, on: bool) -> String {
    format!(
        "<label class=check><input type=checkbox name=drive_notes value=1{}><span><b>{}</b> <span class=mute>{}</span></span></label>",
        if on { " checked" } else { "" },
        l.t(
            "Notes de réunion (Drive, lecture seule)",
            "Meeting notes (Drive, read only)"
        ),
        l.t(
            "Facultatif. Autorise la lecture des Google Docs de notes créés par Google Meet (Gemini), rien d'autre dans Drive. Désactivé par défaut.",
            "Optional. Lets mailCP read the Google Docs of notes made by Google Meet (Gemini), nothing else in Drive. Off by default.",
        ),
    )
}

/// The card of one mailbox: what it is, whether it works, and what can be done with it.
fn mailbox_card(l: Lang, a: &Account, with_actions: bool) -> String {
    let needs_reconnect = a.oauth.as_ref().is_some_and(|o| o.needs_reconnect);
    // A password (or calendar address) emptied by `reset_secrets`: it cannot be signed in again, only added again.
    let secret_lost = a.oauth.is_none() && a.password.is_empty();
    let state = if needs_reconnect || secret_lost {
        format!(
            "<span class=\"badge bad\">{}</span>",
            l.t("À reconnecter", "To reconnect")
        )
    } else {
        "<span class=\"badge ok\">OK</span>".to_string()
    };
    let id = html_escape(&a.id);
    let kind = if a.is_ics() {
        l.t(
            "Agenda publié par adresse (lecture seule)",
            "Calendar published by address (read only)",
        )
        .to_string()
    } else {
        provider_name(l, a)
    };
    let mut h = format!(
        "<section class=card id=\"box-{id}\"><div class=head><div><div class=title>{}</div><div class=addr>{}</div></div><div>{state}</div></div>\
         <dl class=facts><dt>{}</dt><dd>{}</dd><dt>{}</dt><dd>{}</dd></dl>",
        html_escape(&a.label),
        html_escape(&a.user),
        if a.is_ics() {
            l.t("Type", "Type")
        } else {
            l.t("Connexion", "Sign-in")
        },
        html_escape(&kind),
        l.t("État", "Status"),
        if secret_lost {
            l.t(
                "À reconnecter : le secret enregistré a été effacé (réinitialisation des secrets). Supprimez cette boîte et ajoutez-la de nouveau.",
                "To reconnect: the saved secret was emptied (secrets reset). Delete this mailbox and add it again.",
            )
        } else if needs_reconnect {
            l.t(
                "À reconnecter : le fournisseur n'accepte plus la connexion enregistrée.",
                "To reconnect: the provider no longer accepts the saved sign-in.",
            )
        } else {
            l.t("OK", "OK")
        },
    );
    if a.oauth.as_ref().is_some_and(|k| k.drive_notes) {
        h.push_str(&format!(
            "<dl class=facts><dt>{}</dt><dd>{}</dd></dl>",
            l.t("Notes de réunion", "Meeting notes"),
            l.t("Activées (Drive, lecture seule)", "On (Drive, read only)"),
        ));
    }
    if !with_actions {
        return h;
    }
    h.push_str("<div class=actions>");
    let google = a
        .oauth
        .as_ref()
        .is_some_and(|k| Provider::parse(&k.provider) == Some(Provider::Google));
    let drive_on = a.oauth.as_ref().is_some_and(|k| k.drive_notes);
    if needs_reconnect && let Some(link) = &a.oauth {
        // The option is carried over: a reconnection does not drop it.
        h.push_str(&format!(
            "<form method=post action=connect/start target=_blank><input type=hidden name=provider value=\"{}\"><input type=hidden name=reconnect value=\"{id}\"><input type=hidden name=login_hint value=\"{}\">{}<button>{}</button></form>",
            html_escape(&link.provider),
            html_escape(&a.user),
            if google { drive_notes_option(l, drive_on) } else { String::new() },
            l.t("Reconnecter", "Reconnect"),
        ));
    } else if google
        && !drive_on
        && let Some(link) = &a.oauth
    {
        // A mailbox that works: sign in again with the option on, keeping everything else of the mailbox.
        h.push_str(&format!(
            "<form method=post action=connect/start target=_blank><input type=hidden name=provider value=\"{}\"><input type=hidden name=reconnect value=\"{id}\"><input type=hidden name=login_hint value=\"{}\"><input type=hidden name=drive_notes value=1><button class=plain>{}</button></form>",
            html_escape(&link.provider),
            html_escape(&a.user),
            l.t(
                "Activer les notes de réunion (Drive)",
                "Turn on meeting notes (Drive)"
            ),
        ));
    }
    h.push_str(&format!(
        "<form method=post action=accounts/test><input type=hidden name=id value=\"{id}\"><button class=plain>{}</button></form>",
        l.t("Tester", "Test")
    ));
    if !a.from_options {
        h.push_str(&format!(
            "<form method=post action=accounts/edit><input type=hidden name=id value=\"{id}\"><button class=plain>{}</button></form>",
            l.t("Modifier", "Edit")
        ));
    }
    if a.from_options {
        h.push_str(&format!(
            "</div><p class=hint>{}</p>",
            l.t(
                "Définie dans la configuration de l'add-on : modifiable là-bas",
                "Defined in the add-on configuration: edit it there",
            )
        ));
    } else {
        h.push_str(&format!(
            "<form method=post action=accounts/remove><input type=hidden name=id value=\"{id}\"><button class=\"plain danger\">{}</button></form></div>",
            l.t("Supprimer", "Delete")
        ));
    }
    h.push_str("</section>");
    h
}

/// Adding a calendar published at an address (ICS): a name and the address.
fn ics_card(l: Lang) -> String {
    format!(
        "<details class=adv><summary>{}</summary><section class=card>\
         <form method=post action=accounts/ics><label for=icsname>{}</label>\
         <input type=text id=icsname name=name required maxlength=60 placeholder=\"{}\">\
         <label for=icsurl>{}</label>\
         <input type=text id=icsurl name=url required inputmode=url autocapitalize=none spellcheck=false placeholder=\"https://calendar.example.com/team.ics\" autocomplete=off>\
         <p class=hint>{}</p><div class=actions><button>{}</button></div></form></section></details>",
        l.t("Ajouter un agenda publié par adresse (ICS)", "Add a calendar published by address (ICS)"),
        l.t("Nom de l'agenda", "Calendar name"),
        l.t("Équipe", "Team"),
        l.t("Adresse https:// ou webcal://", "https:// or webcal:// address"),
        l.t(
            "Lecture seule : les assistants le consultent avec les autres agendas (événements, créneaux libres), sans pouvoir le modifier. L'adresse est gardée chiffrée et n'est jamais affichée.",
            "Read only: assistants see it with the other calendars (events, free slots) and cannot change it. The address is kept encrypted and never shown.",
        ),
        l.t("Ajouter l'agenda", "Add the calendar"),
    )
}

/// The first step of adding a mailbox: the address.
fn add_card(l: Lang) -> String {
    format!(
        "<section class=card><div class=title>{}</div>\
         <form method=post action=accounts/detect><label for=email>{}</label>\
         <input type=email id=email name=email required autocomplete=email inputmode=email autocapitalize=none spellcheck=false placeholder=\"vous@example.com\">\
         <p class=hint>{}</p><div class=actions><button>{}</button></div></form></section>",
        l.t("Ajouter une boîte", "Add a mailbox"),
        l.t("Adresse mail", "Email address"),
        l.t(
            "Le serveur reconnaît le fournisseur (Gmail, Outlook, autre) et vous propose la bonne connexion.",
            "The server recognises the provider (Gmail, Outlook, other) and offers the right way to sign in.",
        ),
        l.t("Continuer", "Continue"),
    )
}

fn dashboard(app: &App, req: &Req, person: &str, banner: &Banner) -> Resp {
    let l = Lang::of(req);
    let cfg = &app.cfg;
    let mut h = format!(
        "<h1>{}</h1><p class=mute>{}</p>{}{}",
        l.t("Boîtes mail des assistants", "Mail for assistants"),
        tr!(
            l,
            "Connecté en tant que <b>{}</b>. Les assistants (Claude…) lisent et écrivent dans ces boîtes.",
            "Signed in as <b>{}</b>. Assistants (Claude…) read and write in these mailboxes.",
            html_escape(person)
        ),
        note_box(&banner.text, banner.kind),
        banner.extra
    );
    h.push_str(&format!(
        "<p class=hint>{}</p>",
        l.t(
            "Une boîte connectée donne à l'assistant que vous autorisez l'accès à ses mails, agendas et contacts, selon les droits choisis. Les mots de passe enregistrés ne sont jamais réaffichés : on ne peut que les remplacer.",
            "A connected mailbox gives the assistant you allow access to its mail, calendars and contacts, within the rights you choose. Saved passwords are never shown again: they can only be replaced.",
        )
    ));

    // Mailboxes.
    h.push_str(&format!("<h2>{}</h2>", l.t("Vos boîtes", "Your mailboxes")));
    let mine = app.store.accounts_of(person);
    if mine.is_empty() {
        h.push_str(&format!(
            "<section class=\"card mute\">{}</section>",
            l.t(
                "Aucune boîte pour l'instant. Ajoutez-en une ci-dessous.",
                "No mailbox yet. Add one below."
            )
        ));
    }
    for a in &mine {
        h.push_str(&mailbox_card(l, a, true));
    }
    if mine.len() < MAX_MAILBOXES {
        h.push_str(&add_card(l));
        h.push_str(&ics_card(l));
        h.push_str(&format!(
            "<details class=adv><summary>{}</summary><p class=hint>{}</p><p><span class=code>{}</span></p>{}</details>",
            l.t("Aide pour Google et Microsoft", "Help for Google and Microsoft"),
            l.t(
                "Cette adresse doit être déclarée telle quelle comme URI de redirection de l'application (voir la documentation de l'add-on).",
                "It must be declared exactly like this as the redirect URI of the application (see the add-on documentation).",
            ),
            html_escape(&cfg.redirect_uri()),
            paste_form(l),
        ));
    } else {
        h.push_str(&format!(
            "<p class=hint>{}</p>",
            tr!(
                l,
                "Maximum atteint : {MAX_MAILBOXES} boîtes.",
                "Limit reached: {MAX_MAILBOXES} mailboxes."
            )
        ));
    }

    // Connections.
    h.push_str(&format!(
        "<h2>{}</h2>",
        l.t("Assistants connectés", "Connected assistants")
    ));
    let conns = app.store.connections_of(person, app.is_admin(person));
    if conns.is_empty() {
        h.push_str(&format!(
            "<section class=\"card mute\">{}</section>",
            l.t("Aucun assistant n'est connecté.", "No assistant is connected.")
        ));
    }
    for c in conns {
        h.push_str(&connection_card(app, l, person, &c));
    }

    // Claude on the web.
    let url = if cfg.public_url().is_empty() {
        l.t(
            "(renseignez public_url dans les options)",
            "(set public_url in the options)",
        )
        .to_string()
    } else {
        format!("{}/mcp/{person}", cfg.public_url())
    };
    h.push_str(&format!(
        "<h2>{}</h2><section class=card><p>{}</p><span class=code>{}</span><p>{}</p>\
         <form method=post action=invite><div class=actions><button>{}</button></div></form>{}</section>",
        l.t("Connecter Claude sur le web", "Connect Claude on the web"),
        l.t(
            "Dans Claude, ajoutez un connecteur personnalisé avec cette adresse :",
            "In Claude, add a custom connector with this address:"
        ),
        html_escape(&url),
        l.t(
            "Quand Claude demande de se connecter, une page s'ouvre où l'on saisit un code d'invitation. Sur la page de consentement, tous les outils sont proposés par défaut ; vous choisissez le niveau, les zones et les boîtes.",
            "When Claude asks you to sign in, a page opens where you type an invitation code. On the consent page every tool is offered by default; you choose the level, the areas and the mailboxes.",
        ),
        l.t("Créer un code d'invitation", "Make an invitation code"),
        if cfg.consent_url().is_empty() {
            String::new()
        } else {
            format!(
                "<p class=hint>{}</p>",
                tr!(
                    l,
                    "Cette page, depuis votre réseau privé : {}",
                    "This page, from your private network: {}",
                    html_escape(&cfg.consent_url())
                )
            )
        }
    ));

    // Keys.
    h.push_str(&format!(
        "<h2>{}</h2><section class=card><p class=mute>{}</p>\
         <form method=post action=keys/create><label for=keyname>{}</label><input type=text id=keyname name=name required maxlength=60>\
         <label for=keydays>{}</label><select id=keydays name=days>{}</select>{}\
         <div class=actions><button>{}</button></div></form></section>",
        l.t("Clés pour outils locaux", "Keys for local tools"),
        l.t(
            "Pour un outil qui ne peut pas se connecter (script, assistant en ligne de commande) : une clé envoyée en en-tête Authorization: Bearer. Elle expire à la fin de la durée choisie (180 jours par défaut) ; sa date d'expiration est affichée plus haut et le bouton Renouveler la repousse sans changer la clé. Révoquez-la plus haut.",
            "For a tool that cannot sign in (a script, a command-line assistant): a key it sends as Authorization: Bearer. It expires at the end of the lifetime you choose (180 days by default); its expiry date is shown above, and the Renew button pushes it back without changing the key. Revoke it above.",
        ),
        l.t("Nom", "Name"),
        l.t("Durée de validité", "Lifetime"),
        key_days_options(l, KEY_DAYS_DEFAULT),
        advanced_rights(l, &Choice::fresh(), &mine),
        l.t("Créer une clé", "Make a key"),
    ));
    h.push_str(&settings_card(app, l, person));
    html(l, l.t("Boîtes mail des assistants", "Mail for assistants"), &h, req)
}

/// What is set for the whole add-on, read only: it is changed in the add-on options.
fn settings_card(app: &App, l: Lang, person: &str) -> String {
    let cfg = &app.cfg;
    let mut addrs = vec![cfg.public_url().to_string()];
    addrs.extend(cfg.extra_public_urls.iter().cloned());
    addrs.retain(|a| !a.is_empty());
    let addrs = if addrs.is_empty() {
        l.t("(aucune)", "(none)").to_string()
    } else {
        addrs.iter().map(|a| html_escape(a)).collect::<Vec<_>>().join("<br>")
    };
    format!(
        "<h2>{}</h2><section class=card><dl class=facts><dt>{}</dt><dd>{}</dd><dt>{}</dt><dd>{}</dd><dt>{}</dt><dd>{}</dd></dl>\
         <p class=hint>{}</p></section>",
        l.t("Réglages", "Settings"),
        l.t("Adresses publiques", "Public addresses"),
        addrs,
        l.t("Fuseau horaire par défaut", "Default time zone"),
        html_escape(&cfg.timezone.to_string()),
        l.t("Votre rôle", "Your role"),
        if app.is_admin(person) {
            l.t("administrateur", "administrator")
        } else {
            l.t("utilisateur", "user")
        },
        l.t(
            "Ces réglages se changent dans les options de l'add-on.",
            "These settings are changed in the add-on options."
        ),
    )
}

/// A moment, to the minute, in UTC.
fn datetime(ts: i64) -> String {
    chrono::Utc
        .timestamp_opt(ts, 0)
        .single()
        .map(|d| d.format("%Y-%m-%d %H:%M UTC").to_string())
        .unwrap_or_default()
}

/// The first characters of a client id: enough to tell two clients of the same name apart.
fn short_id(client_id: &str) -> String {
    if client_id == "key" {
        return "-".into();
    }
    client_id.chars().take(6).collect()
}

/// The name of a lifetime offered for a key.
fn key_days_label(l: Lang, days: i64) -> String {
    if days == 365 {
        l.t("1 an (365 jours)", "1 year (365 days)").to_string()
    } else {
        tr!(l, "{days} jours", "{days} days")
    }
}

/// The `<option>`s of the lifetimes of a key, `selected` ticked (the default when it is not one of them).
fn key_days_options(l: Lang, selected: i64) -> String {
    let selected = if KEY_DAYS.contains(&selected) {
        selected
    } else {
        KEY_DAYS_DEFAULT
    };
    KEY_DAYS
        .iter()
        .map(|d| {
            format!(
                "<option value={d}{}>{}</option>",
                if *d == selected { " selected" } else { "" },
                key_days_label(l, *d)
            )
        })
        .collect()
}

/// The lifetime a form asks for: `default` when it does not say, an error when it is not one of the offered ones.
fn key_days_from_form(l: Lang, f: &HashMap<String, String>, default: i64) -> Result<i64, String> {
    match f.get("days").map(|d| d.trim()).filter(|d| !d.is_empty()) {
        None => Ok(default),
        Some(d) => d
            .parse::<i64>()
            .ok()
            .filter(|d| KEY_DAYS.contains(d))
            .ok_or_else(|| l.t("Durée de validité inconnue.", "Unknown lifetime.").to_string()),
    }
}

/// A key warns this long before it expires.
const KEY_WARN: i64 = 14 * 86_400;

/// For the connection of a key: when it expires (a warning under 14 days, and once expired), and the button to renew it
/// with the same value.
fn key_block(app: &App, l: Lang, c: &Connection) -> String {
    let Some(expires) = app.store.key_expires(&c.id) else {
        return String::new();
    };
    let left = expires - now();
    let (state, warn) = if left <= 0 {
        (
            format!(
                "<span class=bad>{}</span> <span class=\"badge bad\">{}</span>",
                tr!(l, "Expirée le {}", "Expired on {}", datetime(expires)),
                l.t("Expirée", "Expired")
            ),
            true,
        )
    } else {
        let days = (left + 86_399) / 86_400;
        let text = tr!(l, "{} (dans {} jours)", "{} (in {} days)", datetime(expires), days);
        if left < KEY_WARN {
            (
                format!(
                    "<span class=bad>{text}</span> <span class=\"badge bad\">{}</span>",
                    l.t("Expire bientôt", "Expires soon")
                ),
                true,
            )
        } else {
            (text, false)
        }
    };
    let id = html_escape(&c.id);
    format!(
        "<dl class=facts><dt>{}</dt><dd>{state}</dd></dl>\
         <form method=post action=connections/renew><input type=hidden name=id value=\"{id}\">\
         <label for=\"d-{id}\">{}</label><select id=\"d-{id}\" name=days>{}</select>\
         <div class=actions><button{}>{}</button></div>\
         <p class=hint>{}</p></form>",
        l.t("Expire le", "Expires on"),
        l.t("Durée de validité", "Lifetime"),
        key_days_options(l, c.key_days),
        if warn { "" } else { " class=plain" },
        l.t("Renouveler", "Renew"),
        l.t(
            "Repousse l'expiration de cette même clé à partir d'aujourd'hui. La valeur de la clé ne change pas : l'outil qui l'utilise n'a rien à reconfigurer.",
            "Pushes the expiry of this same key back, counting from today. The value of the key does not change: the tool that uses it has nothing to reconfigure.",
        )
    )
}

fn connection_card(app: &App, l: Lang, person: &str, c: &Connection) -> String {
    let owner = if c.person == person {
        String::new()
    } else {
        tr!(l, " · de {}", " · of {}", html_escape(&c.person))
    };
    let badge = if c.rights.is_full() {
        String::new()
    } else {
        format!(" <span class=badge>{}</span>", l.t("Restreint", "Restricted"))
    };
    let id = html_escape(&c.id);
    let mine = app.store.accounts_of(&c.person);
    let names: Vec<String> = mine
        .iter()
        .filter(|a| c.rights.accounts.contains(&a.id))
        .map(|a| a.label.clone())
        .collect();
    let title = if c.label.is_empty() { &c.client_name } else { &c.label };
    let approved = if c.approved > 0 { c.approved } else { c.created };
    format!(
        "<section class=card><div class=head><div><div class=title>{}{badge}</div><div class=addr>{}{owner}</div></div>\
         <form method=post action=connections/revoke><input type=hidden name=id value=\"{id}\"><button class=\"plain danger\">{}</button></form></div>\
         <dl class=facts><dt>{}</dt><dd>{}</dd><dt>{}</dt><dd><code>{}</code></dd><dt>{}</dt><dd>{}</dd><dt>{}</dt><dd>{}</dd></dl>{}\
         <details class=adv><summary>{}</summary><form method=post action=connections/update><input type=hidden name=id value=\"{id}\">\
         <label for=\"n-{id}\">{}</label><input type=text id=\"n-{id}\" name=label maxlength=60 value=\"{}\" placeholder=\"{}\">{}\
         <div class=actions><button>{}</button></div></form></details>{}</section>",
        html_escape(title),
        html_escape(&rights_summary(l, &c.rights, &names)),
        l.t("Révoquer", "Revoke"),
        l.t("Client", "Client"),
        html_escape(&c.client_name),
        l.t("Identifiant", "Client id"),
        html_escape(&short_id(&c.client_id)),
        l.t("Approuvée le", "Approved on"),
        datetime(approved),
        l.t("Dernière utilisation", "Last used"),
        ago(l, c.last_used),
        key_block(app, l, c),
        l.t("Renommer et modifier les droits", "Rename and change rights"),
        l.t("Nom de la connexion", "Connection name"),
        html_escape(&c.label),
        html_escape(&c.client_name),
        rights_fields(l, &Choice::of(&c.rights), &mine),
        l.t("Enregistrer", "Save"),
        audit_block(app, l, c),
    )
}

/// The journal of a connection, folded: when, which tool, which mailbox, and whether it worked. No mail content.
fn audit_block(app: &App, l: Lang, c: &Connection) -> String {
    let all = app.store.journal_of(&c.id, &c.client_id);
    let shown = 50;
    let mut rows = String::new();
    for e in all.iter().take(shown) {
        let outcome = if e.ok {
            format!("<span class=ok>{}</span>", l.t("OK", "OK"))
        } else {
            format!(
                "<span class=bad>{}{}</span>",
                l.t("Erreur", "Error"),
                if e.detail.is_empty() {
                    String::new()
                } else {
                    format!(" ({})", html_escape(&e.detail))
                }
            )
        };
        let outcome = if e.ok && e.detail == "duplicate" {
            format!(
                "<span class=ok>{}</span>",
                l.t("OK, déjà envoyé : rien renvoyé", "OK, already sent: nothing sent again")
            )
        } else {
            outcome
        };
        rows.push_str(&format!(
            "<tr><td>{}</td><td><code>{}</code>{}</td><td>{}</td><td>{}</td></tr>",
            datetime_s(e.ts),
            html_escape(&e.tool),
            if e.key.is_empty() {
                String::new()
            } else {
                format!(
                    " <span class=mute>{} <code>{}</code></span>",
                    l.t("clé", "key"),
                    html_escape(&e.key)
                )
            },
            html_escape(&e.account),
            outcome
        ));
    }
    let body = if rows.is_empty() {
        format!(
            "<p class=hint>{}</p>",
            l.t("Aucune activité enregistrée.", "No activity recorded.")
        )
    } else {
        format!(
            "<table class=log><thead><tr><th>{}</th><th>{}</th><th>{}</th><th></th></tr></thead><tbody>{rows}</tbody></table><p class=hint>{}</p>",
            l.t("Date (UTC)", "Date (UTC)"),
            l.t("Outil", "Tool"),
            l.t("Boîte", "Mailbox"),
            tr!(
                l,
                "Les {} dernières actions, sans le contenu des mails.",
                "The last {} actions, without the content of any mail.",
                all.len().min(shown)
            ),
        )
    };
    format!(
        "<details class=adv><summary>{} ({})</summary>{body}</details>",
        l.t("Journal d'activité", "Activity log"),
        all.len()
    )
}

fn datetime_s(ts: i64) -> String {
    chrono::Utc
        .timestamp_opt(ts, 0)
        .single()
        .map(|d| d.format("%Y-%m-%d %H:%M:%S").to_string())
        .unwrap_or_default()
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
        "accounts/detect",
        "accounts/remove",
        "accounts/test",
        "accounts/add",
        "accounts/ics",
        "connect/start",
        "connect/paste",
        "connections/revoke",
        "connections/update",
        "connections/renew",
        "keys/create",
        "invite",
    ] {
        out = out.replace(&format!("action={a}>"), &format!("action=\"{prefix}/{a}\">"));
        out = out.replace(&format!("action={a} "), &format!("action=\"{prefix}/{a}\" "));
    }
    out
}

// ---- adding a mailbox, step two ----

/// What the second step shows: the address, who runs it, and the values of the form to fill.
struct AddView<'a> {
    email: &'a str,
    kind: Kind,
    /// Values of the form (the label, the servers…), found or typed.
    values: HashMap<String, String>,
    /// Where the servers came from; `None`: not found, the add-on defaults are shown to check.
    source: Option<Source>,
    note: String,
}

fn value(v: &AddView, k: &str) -> String {
    html_escape(v.values.get(k).map_or("", String::as_str))
}

fn add_step(app: &App, req: &Req, l: Lang, v: &AddView) -> Resp {
    let email = html_escape(v.email);
    let mut h = format!(
        "<h1>{}</h1>{}<section class=card><div class=head><div><div class=hint>{}</div><div class=title>{email}</div></div>\
         <a class=\"btn plain\" href=\"{}/\">{}</a></div>",
        l.t("Ajouter une boîte", "Add a mailbox"),
        v.note,
        l.t("Adresse mail", "Email address"),
        prefix(req),
        l.t("Changer d'adresse", "Change address"),
    );
    let label = format!(
        "<label for=label>{} <span class=mute>({})</span></label><input type=text id=label name=label maxlength=60 value=\"{}\" placeholder=\"{email}\">\
         <p class=hint>{}</p>",
        l.t("Nom de la boîte", "Mailbox name"),
        l.t("facultatif", "optional"),
        value(v, "label"),
        l.t("Par défaut, l'adresse.", "The address by default."),
    );
    match v.kind {
        Kind::Google | Kind::Microsoft => {
            let p = if v.kind == Kind::Google {
                Provider::Google
            } else {
                Provider::Microsoft
            };
            h.push_str(&format!(
                "<p>{}</p>",
                tr!(
                    l,
                    "Cette adresse est gérée par <b>{}</b>. La connexion se fait sur le site du fournisseur : mailCP ne voit jamais votre mot de passe.",
                    "This address is run by <b>{}</b>. You sign in on the provider's site: mailCP never sees your password.",
                    p.label()
                )
            ));
            if app.cfg.oauth_client(p).is_some() {
                let notes = if p == Provider::Google {
                    drive_notes_option(l, false)
                } else {
                    String::new()
                };
                h.push_str(&format!(
                    "<form method=post action=connect/start target=_blank><input type=hidden name=provider value={}>\
                     <input type=hidden name=login_hint value=\"{email}\">{label}{notes}\
                     <div class=actions><button>{}</button></div></form>\
                     <p class=hint>{}</p>",
                    p.as_str(),
                    tr!(l, "Se connecter avec {}", "Sign in with {}", p.label()),
                    l.t(
                        "La connexion s'ouvre dans un nouvel onglet. Une fois terminée, revenez ici : si cet onglet ne se met pas à jour, collez ci-dessous l'adresse de l'autre onglet.",
                        "The sign-in opens in a new tab. When it is done, come back here: if this tab does not update, paste the address of the other tab below.",
                    ),
                ));
                h.push_str(&paste_form(l));
            } else {
                h.push_str(&format!(
                    "<div class=\"note err\">{}</div>",
                    html_escape(&auth::not_configured_in(p, l))
                ));
            }
        }
        Kind::Other => {
            let found = match v.source {
                Some(Source::Typed) => format!(
                    "<p class=hint>{}</p>",
                    tr!(
                        l,
                        "Serveurs : {} (réception), {} (envoi).",
                        "Servers: {} (incoming), {} (outgoing).",
                        value(v, "imap_host"),
                        value(v, "smtp_host")
                    )
                ),
                Some(_) => format!(
                    "<p class=hint>{}</p>",
                    tr!(
                        l,
                        "Serveurs trouvés automatiquement : {} (réception), {} (envoi).",
                        "Servers found automatically: {} (incoming), {} (outgoing).",
                        value(v, "imap_host"),
                        value(v, "smtp_host")
                    )
                ),
                None => format!(
                    "<div class=\"note err\">{}</div>",
                    l.t(
                        "Les serveurs de ce fournisseur n'ont pas été trouvés. Vérifiez-les dans les réglages avancés ci-dessous (ce sont ceux par défaut de l'add-on).",
                        "This provider's servers were not found. Check them in the advanced settings below (they are the add-on defaults).",
                    )
                ),
            };
            let d = &app.cfg.defaults;
            h.push_str(&format!(
                "<p>{}</p>{found}<form method=post action=accounts/add><input type=hidden name=user value=\"{email}\">\
                 <label for=password>{}</label><input type=password id=password name=password autocomplete=new-password required>\
                 <p class=hint>{}</p>{label}\
                 <details class=adv{}><summary>{}</summary>\
                 <label for=imap_host>{}</label><div class=grid><div><input type=text id=imap_host name=imap_host value=\"{}\" placeholder=\"{}\" autocapitalize=none></div>\
                 <div><input type=text name=imap_port aria-label=\"{}\" inputmode=numeric value=\"{}\" placeholder=\"{}\"></div></div>\
                 <label for=smtp_host>{}</label><div class=grid><div><input type=text id=smtp_host name=smtp_host value=\"{}\" placeholder=\"{}\" autocapitalize=none></div>\
                 <div><input type=text name=smtp_port aria-label=\"{}\" inputmode=numeric value=\"{}\" placeholder=\"{}\"></div></div>\
                 <label for=dav_url>{}</label><input type=text id=dav_url name=dav_url value=\"{}\" placeholder=\"{}\" autocapitalize=none>\
                 <label for=display_name>{}</label><input type=text id=display_name name=display_name value=\"{}\">\
                 <label for=timezone>{}</label><input type=text id=timezone name=timezone value=\"{}\" placeholder=\"{}\"></details>\
                 <div class=actions><button>{}</button></div></form>",
                l.t(
                    "Cette adresse se connecte avec un mot de passe.",
                    "This address signs in with a password.",
                ),
                l.t("Mot de passe", "Password"),
                l.t(
                    "Utilisez un mot de passe d'application si la validation en deux étapes est active.",
                    "Use an application password if two-step verification is on.",
                ),
                if matches!(v.source, None | Some(Source::Typed)) { " open" } else { "" },
                l.t("Réglages avancés", "Advanced settings"),
                l.t("Serveur IMAP (réception)", "IMAP server (incoming)"),
                value(v, "imap_host"),
                html_escape(&d.imap_host),
                l.t("Port IMAP", "IMAP port"),
                value(v, "imap_port"),
                d.imap_port,
                l.t("Serveur SMTP (envoi)", "SMTP server (outgoing)"),
                value(v, "smtp_host"),
                html_escape(&d.smtp_host),
                l.t("Port SMTP", "SMTP port"),
                value(v, "smtp_port"),
                d.smtp_port,
                l.t(
                    "Serveur d'agendas et de contacts (CalDAV/CardDAV)",
                    "Calendar and contacts server (CalDAV/CardDAV)"
                ),
                value(v, "dav_url"),
                html_escape(&d.dav_url),
                l.t("Nom affiché dans les mails envoyés", "Name shown in sent mail"),
                value(v, "display_name"),
                l.t("Fuseau horaire", "Time zone"),
                value(v, "timezone"),
                app.cfg.timezone,
                l.t("Ajouter et tester", "Add and test"),
            ));
        }
    }
    h.push_str("</section>");
    html(l, l.t("Ajouter une boîte", "Add a mailbox"), &h, req)
}

/// The field to paste the address of the sign-in tab into, for when the page cannot be told that it ended.
fn paste_form(l: Lang) -> String {
    format!(
        "<details class=adv><summary>{}</summary><form method=post action=connect/paste><label for=url>{}</label>\
         <input type=text id=url name=url autocomplete=off placeholder=\"https://…/connect/callback?code=…&amp;state=…\">\
         <div class=actions><button class=plain>{}</button></div></form></details>",
        l.t("Terminer la connexion à la main", "Finish the sign-in by hand"),
        l.t(
            "Adresse de l'onglet après la connexion",
            "Address of the tab after the sign-in"
        ),
        l.t("Terminer l'ajout", "Finish adding"),
    )
}

// ---- confirming a deletion ----

/// What a page of confirmation says and posts.
struct Confirm<'a> {
    /// The card of the thing, as html.
    card: &'a str,
    question: &'a str,
    detail: &'a str,
    /// The form address (relative) and the id it posts.
    action: &'a str,
    id: &'a str,
    button: &'a str,
}

/// The page that asks again before something is removed: a second button, the first only leads here.
fn confirm_page(req: &Req, l: Lang, c: &Confirm) -> Resp {
    let h = format!(
        "<h1>{question}</h1><section class=\"card confirm\" role=alertdialog aria-labelledby=confirm-title aria-describedby=confirm-text>\
         <div id=confirm-title class=hint>{}</div>{card}<p id=confirm-text>{detail}</p>\
         <form method=post action={action}><input type=hidden name=id value=\"{}\"><input type=hidden name=confirm value=1>\
         <div class=actions><button class=danger>{button}</button><a class=\"btn plain\" href=\"{}/\">{}</a></div></form></section>",
        l.t("Cette action est définitive.", "This cannot be undone."),
        html_escape(c.id),
        prefix(req),
        l.t("Annuler", "Cancel"),
        question = c.question,
        card = c.card,
        detail = c.detail,
        action = c.action,
        button = c.button,
    );
    html(l, c.question, &h, req)
}

// ---- Google and Microsoft sign-ins ----

/// Whether a mailbox address is one of the addresses the provider gave for the account (case does not matter).
fn is_one_of(user: &str, emails: &[String]) -> bool {
    emails.iter().any(|e| e.eq_ignore_ascii_case(user))
}

/// The mailbox a finished sign-in belongs to, if it is one that exists: the one being reconnected (it must be the same
/// account), or, for a new sign-in, a mailbox of the same provider with the same address. `emails` are all the addresses
/// the provider knows the account by: a mailbox made with the sign-in name is recognised by `mail` and the other way round.
fn known_account<'a>(
    l: Lang,
    mine: &'a [Account],
    reconnect: Option<&str>,
    provider: &str,
    emails: &[String],
) -> Result<Option<&'a Account>, String> {
    match reconnect {
        Some(id) => {
            let a = mine.iter().find(|a| a.id == id && a.oauth.is_some()).ok_or(l.t(
                "La boîte à reconnecter n'existe plus.",
                "The mailbox to reconnect no longer exists.",
            ))?;
            if !is_one_of(&a.user, emails) {
                return Err(tr!(
                    l,
                    "Vous vous êtes connecté avec {}, mais cette boîte est {}. Connectez-vous avec ce compte.",
                    "You signed in as {}, but this mailbox is {}. Sign in with that account.",
                    emails
                        .first()
                        .map_or(l.t("un autre compte", "another account"), String::as_str),
                    a.user
                ));
            }
            Ok(Some(a))
        }
        None => Ok(mine
            .iter()
            .find(|a| a.oauth.as_ref().is_some_and(|k| k.provider == provider) && is_one_of(&a.user, emails))),
    }
}

/// Ends a Google or Microsoft sign-in: the code is exchanged, the address of the account read, and the mailbox
/// created (or, when it is a known one, reconnected). Returns what to tell the person.
fn finish_connect(
    app: &App,
    l: Lang,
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
            tr!(
                l,
                "Le fournisseur a interrompu la connexion ({e}).",
                "The provider ended the sign-in ({e})."
            )
        } else {
            l.t(
                "Le fournisseur a interrompu la connexion.",
                "The provider ended the sign-in.",
            )
            .to_string()
        });
    }
    let (Some(code), Some(state)) = (code, state) else {
        return Err(l
            .t(
                "Cette adresse ne contient aucun code de connexion. Copiez l'adresse complète de l'onglet, une fois la connexion terminée.",
                "This address holds no sign-in code. Copy the whole address of the tab, once the sign-in is done.",
            )
            .into());
    };
    let flow = app.flows.take(&state, person).ok_or(l.t(
        "Cette connexion est inconnue ou a expiré (elle dure 10 minutes et ne sert qu'une fois). Recommencez.",
        "This sign-in is unknown or has expired (it lasts 10 minutes and works once). Start it again.",
    ))?;
    let provider = flow.provider;
    let client = app
        .cfg
        .oauth_client(provider)
        .ok_or_else(|| auth::not_configured_in(provider, l))?;
    let ep = provider.endpoints();
    let tokens =
        auth::exchange_code(&ep, &client, &app.cfg.redirect_uri(), &code, &flow.verifier).map_err(|e| e.message())?;
    let refresh = tokens.refresh_token.clone().ok_or_else(|| {
        tr!(
            l,
            "{p} n'a pas envoyé de jeton de renouvellement. Retirez cette application de l'accès de votre compte {p}, puis reconnectez-vous.",
            "{p} sent no refresh token. Remove this application from the access of your {p} account, then sign in again.",
            p = provider.label()
        )
    })?;
    let emails = auth::account_emails(provider, &ep, &tokens.access_token)?;
    let email = emails[0].clone();
    let link = OAuthLink {
        provider: provider.as_str().into(),
        refresh_token: refresh,
        needs_reconnect: false,
        // What Google says it granted, not only what was asked: the person may untick it on Google's page.
        drive_notes: provider == Provider::Google && tokens.grants_drive_notes(flow.drive_notes),
    };
    let mine = app.store.accounts_of(person);
    let known = known_account(l, &mine, flow.reconnect.as_deref(), &link.provider, &emails)?.cloned();
    let reconnected = known.is_some();
    let account = match known {
        Some(mut a) => {
            a.oauth = Some(link);
            a
        }
        None => {
            if mine.len() >= MAX_MAILBOXES {
                return Err(l.t("Trop de boîtes.", "Too many mailboxes.").into());
            }
            let name = flow.label.trim();
            Account {
                person: person.to_string(),
                label: truncate(if name.is_empty() { &email } else { name }, 60),
                user: email.clone(),
                oauth: Some(link),
                ..Account::default()
            }
        }
    };
    let saved = app.store.put_account(account)?;
    let test = match check(&saved, app) {
        Ok(c) => check_line(l, &c),
        Err(e) => tr!(
            l,
            "ajoutée, mais le test a échoué ({e})",
            "added, but the test failed ({e})"
        ),
    };
    Ok(tr!(
        l,
        "{} : {email}. {test}",
        "{} {email}. {test}",
        if reconnected {
            "Boîte reconnectée"
        } else {
            "Boîte ajoutée"
        }
    ))
}

fn secret_box(title: &str, value: &str, hint: &str) -> String {
    format!(
        "<section class=card><div class=title>{}</div><span class=code>{}</span><p class=hint>{}</p></section>",
        html_escape(title),
        html_escape(value),
        html_escape(hint)
    )
}

fn back_kind(req: &Req, note: &str, kind: &str) -> Resp {
    Resp::redirect(&format!(
        "{}/?note={}&k={kind}",
        prefix(req),
        crate::util::percent_encode(&truncate(note, 300))
    ))
}

fn account_from_form(l: Lang, person: &str, f: &HashMap<String, String>) -> Result<Account, String> {
    let get = |k: &str| f.get(k).map(|s| s.trim().to_string()).unwrap_or_default();
    let port = |k: &str| -> Result<u16, String> {
        let v = get(k);
        if v.is_empty() {
            Ok(0)
        } else {
            v.parse()
                .map_err(|_| tr!(l, "{k} doit être un nombre", "{k} must be a number"))
        }
    };
    let (user, password) = (get("user"), f.get("password").cloned().unwrap_or_default());
    if user.is_empty() || password.is_empty() {
        return Err(l
            .t(
                "L'adresse et le mot de passe sont nécessaires.",
                "The address and the password are required.",
            )
            .into());
    }
    if provider::domain_of(&user).is_none() {
        return Err(l
            .t(
                "L'adresse doit ressembler à nom@domaine.",
                "The address must look like name@domain.",
            )
            .into());
    }
    // The name is optional: the address is used.
    let label = match get("label") {
        n if n.is_empty() => user.clone(),
        n => n,
    };
    let tz = get("timezone");
    if !tz.is_empty() && tz.parse::<chrono_tz::Tz>().is_err() {
        return Err(tr!(l, "fuseau horaire inconnu : {tz}", "unknown time zone: {tz}"));
    }
    let dav = get("dav_url");
    if !dav.is_empty() && !dav.starts_with("https://") {
        return Err(l
            .t(
                "le serveur d'agendas et de contacts doit être une adresse https://",
                "the calendar and contacts server must be an https:// address",
            )
            .into());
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
        kind: String::new(),
    })
}

/// What a test found out.
struct Check {
    /// Signing in to the mail server.
    mail: Res<()>,
    /// How many calendars were found.
    calendars: Res<usize>,
    /// How many address books were found (not asked of a Microsoft sign-in).
    books: Option<Res<usize>>,
}

/// Tries to sign in to the mail server and to find the calendars: what the person needs to know before saving.
fn check(a: &Account, app: &App) -> Res<Check> {
    let mb = app.mailbox(a);
    if let Some(e) = &mb.setup_error {
        return Err(e.clone().into());
    }
    let mail = mb
        .mail_login()
        .and_then(|login| Imap::connect(&login))
        .map(Imap::logout);
    let calendars = match &mb.graph {
        Some(g) => g.calendars().map(|c| c.len()),
        None => mb.dav.calendars().map(|c| c.len()),
    };
    let books = if mb.graph.is_some() {
        None
    } else {
        Some(mb.dav.address_books().map(|c| c.len()))
    };
    Ok(Check { mail, calendars, books })
}

/// The result in one sentence, for the line shown after an addition.
fn check_line(l: Lang, c: &Check) -> String {
    let mail = match &c.mail {
        Ok(()) => l.t("courrier OK", "mail OK").to_string(),
        Err(e) => tr!(l, "courrier : échec ({e})", "mail: failed ({e})"),
    };
    let cal = match &c.calendars {
        Ok(n) => tr!(l, "{n} agenda(s)", "{n} calendar(s)"),
        Err(e) => tr!(l, "agendas injoignables ({e})", "calendars not reachable ({e})"),
    };
    let books = match &c.books {
        Some(Ok(n)) => format!(" ; {}", tr!(l, "{n} carnet(s)", "{n} address book(s)")),
        Some(Err(_)) => format!(" ; {}", l.t("carnets injoignables", "address books not reachable")),
        None => String::new(),
    };
    format!("{mail} ; {cal}{books}.")
}

/// The result of a test, as a card a person can read: one line per thing tried.
fn check_card(l: Lang, a: &Account, c: &Res<Check>) -> String {
    let line = |ok: bool, text: String| {
        format!(
            "<li class={}><b>{}</b> {}</li>",
            if ok { "ok" } else { "bad" },
            if ok { l.t("OK", "OK") } else { l.t("Échec", "Failed") },
            html_escape(&text)
        )
    };
    let items = match c {
        Err(e) => line(false, e.to_string()),
        Ok(c) => {
            let mail = match &c.mail {
                Ok(()) => line(
                    true,
                    l.t(
                        "Réception du courrier : la connexion fonctionne.",
                        "Mail: the login works.",
                    )
                    .into(),
                ),
                Err(e) => line(false, tr!(l, "Réception du courrier : {e}", "Mail: {e}")),
            };
            let cal = match &c.calendars {
                Ok(n) => line(true, tr!(l, "Agendas : {n} trouvé(s).", "Calendars: {n} found.")),
                Err(e) => line(
                    false,
                    tr!(l, "Agendas : injoignables ({e})", "Calendars: not reachable ({e})"),
                ),
            };
            let books = match &c.books {
                Some(Ok(n)) => line(
                    true,
                    tr!(l, "Carnets d'adresses : {n} trouvé(s).", "Address books: {n} found."),
                ),
                Some(Err(e)) => line(
                    false,
                    tr!(
                        l,
                        "Carnets d'adresses : injoignables ({e})",
                        "Address books: not reachable ({e})"
                    ),
                ),
                None => String::new(),
            };
            format!("{mail}{cal}{books}")
        }
    };
    format!(
        "<section class=\"card result\" role=status><div class=title>{}</div><ul>{items}</ul></section>",
        tr!(l, "Test de « {} »", "Test of “{}”", html_escape(&a.label))
    )
}

pub fn handle(app: &App, req: &Req) -> Resp {
    let l = Lang::of(req);
    // The page is never on the public address.
    let Some(person) = (match &req.origin {
        Origin::Public => return Resp::text(404, "not found"),
        _ => app.person_of(req),
    }) else {
        return Resp::text(
            403,
            l.t(
                "Votre identité n'est pas connue ici. Pour Tailscale, ajoutez votre identifiant à `tailnet_users` dans les options.",
                "Your identity is not known here. For Tailscale, add your login to `tailnet_users` in the options.",
            ),
        );
    };
    let path = req.path.trim_end_matches('/');
    // Read only, for administrators: counts and times, never what a mail says.
    if req.method == "GET" && path == "/admin/summary" {
        if !app.is_admin(&person) {
            return Resp::text(403, "administrators only");
        }
        let last = crate::backups::newest_copy(&app.cfg.backups_dir());
        return Resp::json(200, &app.store.summary(&app.cfg.admins, last));
    }
    if req.method == "GET" && path.is_empty() {
        let note = req.query.get("note").cloned().unwrap_or_default();
        let kind = match req.query.get("k").map(String::as_str) {
            Some("ok") => "ok",
            Some("err") => "err",
            _ => "",
        };
        return dashboard(app, req, &person, &Banner::note(&note, kind));
    }
    // Where Google and Microsoft send the browser back to (through Tailscale serve); a state only this person holds.
    if req.method == "GET" && path == "/connect/callback" {
        let (code, state, error) = auth::parse_return(&format!("?{}", raw_query(req)));
        return match finish_connect(app, l, &person, code, state, error) {
            Ok(m) => back_kind(req, &m, "ok"),
            Err(m) => back_kind(req, &m, "err"),
        };
    }
    if req.method != "POST" {
        return Resp::text(404, "not found");
    }
    if !crate::oauth::same_origin(req) {
        return Resp::text(
            403,
            l.t(
                "Cette requête ne vient pas de la page.",
                "This request did not come from the page.",
            ),
        );
    }
    let f = req.form();
    let id = f.get("id").map(String::as_str).unwrap_or("");
    let err = |m: &str| back_kind(req, m, "err");
    match path {
        "/accounts/detect" => detect_step(app, req, l, &person, &f),
        "/accounts/add" => add_mailbox(app, req, l, &person, &f),
        "/accounts/ics" => add_ics(app, req, l, &person, &f),
        "/accounts/test" => match app.store.account(&person, id) {
            Some(a) if a.is_ics() => {
                crate::ics::forget(a.ics_url());
                let shown = match ics_events_soon(app, &a) {
                    Ok(n) => (
                        true,
                        tr!(
                            l,
                            "Agenda lu : {n} événement(s) dans les 30 prochains jours.",
                            "Calendar read: {n} event(s) in the next 30 days."
                        ),
                    ),
                    Err(e) => (false, e.to_string()),
                };
                let card = format!(
                    "<section class=\"card result\" role=status><div class=title>{}</div><ul><li class={}><b>{}</b> {}</li></ul></section>",
                    tr!(l, "Test de « {} »", "Test of “{}”", html_escape(&a.label)),
                    if shown.0 { "ok" } else { "bad" },
                    if shown.0 {
                        l.t("OK", "OK")
                    } else {
                        l.t("Échec", "Failed")
                    },
                    html_escape(&shown.1)
                );
                dashboard(app, req, &person, &Banner::extra(card))
            }
            Some(a) => {
                let c = check(&a, app);
                dashboard(app, req, &person, &Banner::extra(check_card(l, &a, &c)))
            }
            None => err(l.t("Boîte inconnue.", "Unknown mailbox.")),
        },
        "/accounts/edit" => edit_account(app, req, l, &person, &f),
        "/accounts/remove" => match app.store.account(&person, id) {
            None => err(l.t("Boîte inconnue.", "Unknown mailbox.")),
            Some(a) if a.from_options => err(l.t(
                "Cette boîte est définie dans la configuration de l'add-on : modifiez-la là-bas.",
                "This mailbox is defined in the add-on configuration: edit it there.",
            )),
            Some(a) if !f.contains_key("confirm") => confirm_page(
                req,
                l,
                &Confirm {
                    card: &mailbox_card(l, &a, false),
                    question: l.t("Supprimer cette boîte ?", "Delete this mailbox?"),
                    detail: &html_escape(&tr!(
                        l,
                        "La boîte « {} » sera retirée de ce serveur : les assistants n'y auront plus accès. Vos mails, agendas et contacts chez le fournisseur ne sont pas supprimés.{}",
                        "The mailbox “{}” will be removed from this server: assistants lose access to it. Your mails, calendars and contacts at the provider are not deleted.{}",
                        a.label,
                        if a.oauth.is_some() {
                            l.t(
                                " L'autorisation donnée à mailCP reste visible dans votre compte Google ou Microsoft : vous pouvez l'y retirer aussi.",
                                " The permission given to mailCP stays visible in your Google or Microsoft account: you can remove it there too.",
                            )
                        } else {
                            ""
                        }
                    )),
                    action: "accounts/remove",
                    id: &a.id,
                    button: l.t("Confirmer la suppression", "Confirm deletion"),
                },
            ),
            Some(_) => match app.store.remove_account(&person, id) {
                Ok(true) => back_kind(req, l.t("Boîte supprimée.", "Mailbox deleted."), "ok"),
                Ok(false) => err(l.t(
                    "Cette boîte ne peut pas être supprimée ici.",
                    "This mailbox cannot be deleted here.",
                )),
                Err(e) => err(&e),
            },
        },
        "/connect/start" => {
            let Some(provider) = f.get("provider").and_then(|p| Provider::parse(p)) else {
                return Resp::text(400, "unknown provider");
            };
            let Some(client) = app.cfg.oauth_client(provider) else {
                return err(&auth::not_configured_in(provider, l));
            };
            let reconnect = f.get("reconnect").filter(|r| !r.is_empty()).cloned();
            let mine = app.store.accounts_of(&person);
            // The sign-in page of the provider opens on the address typed (or on the mailbox being reconnected).
            let mut hint = f
                .get("login_hint")
                .map(|h| h.trim().to_string())
                .filter(|h| provider::domain_of(h).is_some());
            if let Some(r) = &reconnect {
                match mine.iter().find(|a| &a.id == r && a.oauth.is_some()) {
                    Some(a) => hint = Some(a.user.clone()),
                    None => return err(l.t("Boîte inconnue.", "Unknown mailbox.")),
                }
            }
            if reconnect.is_none() && mine.len() >= MAX_MAILBOXES {
                return err(l.t("Trop de boîtes.", "Too many mailboxes."));
            }
            let label = f.get("label").map(|s| truncate(s.trim(), 60)).unwrap_or_default();
            // The meeting notes option (Google only): ticked on the page, off unless asked.
            let drive_notes = provider == Provider::Google
                && f.get("drive_notes")
                    .is_some_and(|v| matches!(v.as_str(), "1" | "on" | "true" | "yes"));
            let Some((state, challenge)) = app.flows.start(&person, provider, reconnect, &label, drive_notes) else {
                return err(l.t(
                    "Trop de connexions sont en attente : terminez-les ou patientez dix minutes.",
                    "Too many sign-ins are waiting: finish or wait ten minutes.",
                ));
            };
            Resp::redirect(&auth::authorize_url(
                provider,
                &provider.endpoints(),
                &client.id,
                &app.cfg.redirect_uri(),
                &state,
                &challenge,
                hint.as_deref(),
                drive_notes,
            ))
        }
        "/connect/paste" => {
            let text = f.get("url").map(String::as_str).unwrap_or("");
            let (code, state, error) = auth::parse_return(text);
            match finish_connect(app, l, &person, code, state, error) {
                Ok(m) => back_kind(req, &m, "ok"),
                Err(m) => back_kind(req, &m, "err"),
            }
        }
        "/connections/update" => {
            let Some(c) = app
                .store
                .connections_of(&person, app.is_admin(&person))
                .into_iter()
                .find(|c| c.id == id)
            else {
                return err(l.t("Connexion inconnue.", "Unknown connection."));
            };
            match rights_from_form(l, &f, &app.store.accounts_of(&c.person)) {
                Ok(r) => match app
                    .store
                    .update_connection(&c.id, f.get("label").map(String::as_str), r)
                {
                    Ok(true) => back_kind(
                        req,
                        l.t(
                            "Droits modifiés. C'est effectif tout de suite.",
                            "Rights changed. It applies at once.",
                        ),
                        "ok",
                    ),
                    _ => err(l.t("Connexion inconnue.", "Unknown connection.")),
                },
                Err(e) => err(&e),
            }
        }
        "/connections/revoke" => {
            let Some(c) = app
                .store
                .connections_of(&person, app.is_admin(&person))
                .into_iter()
                .find(|c| c.id == id)
            else {
                return err(l.t("Connexion inconnue.", "Unknown connection."));
            };
            if !f.contains_key("confirm") {
                return confirm_page(
                    req,
                    l,
                    &Confirm {
                        card: &format!(
                            "<div class=title>{}</div><div class=addr>{}</div>",
                            html_escape(&c.client_name),
                            html_escape(&rights_summary(l, &c.rights, &[]))
                        ),
                        question: l.t("Révoquer cette connexion ?", "Revoke this connection?"),
                        detail: l.t(
                            "L'assistant perdra l'accès à vos boîtes tout de suite. Il pourra se reconnecter avec un nouveau code d'invitation.",
                            "The assistant loses access to your mailboxes at once. It can sign in again with a new invitation code.",
                        ),
                        action: "connections/revoke",
                        id: &c.id,
                        button: l.t("Confirmer la révocation", "Confirm revocation"),
                    },
                );
            }
            match app.store.revoke(id, &person, app.is_admin(&person)) {
                Ok(true) => back_kind(req, l.t("Connexion révoquée.", "Connection revoked."), "ok"),
                _ => err(l.t("Connexion inconnue.", "Unknown connection.")),
            }
        }
        "/connections/renew" => {
            // The same access as the other actions on a connection: its owner, or an administrator.
            let Some(c) = app
                .store
                .connections_of(&person, app.is_admin(&person))
                .into_iter()
                .find(|c| c.id == id)
            else {
                return err(l.t("Connexion inconnue.", "Unknown connection."));
            };
            if !c.is_key() {
                return err(l.t(
                    "Seule une clé d'accès se renouvelle : un assistant connecté se reconnecte de lui-même.",
                    "Only an access key is renewed: a connected assistant signs in again by itself.",
                ));
            }
            let days = match key_days_from_form(l, &f, if c.key_days > 0 { c.key_days } else { KEY_DAYS_DEFAULT }) {
                Ok(d) => d,
                Err(e) => return err(&e),
            };
            match app.store.renew_key(&c.id, &person, app.is_admin(&person), days) {
                Ok(Some(until)) => back_kind(
                    req,
                    &tr!(
                        l,
                        "Clé renouvelée jusqu'au {}. Sa valeur n'a pas changé.",
                        "Key renewed until {}. Its value has not changed.",
                        datetime(until)
                    ),
                    "ok",
                ),
                _ => err(l.t("Connexion inconnue.", "Unknown connection.")),
            }
        }
        "/invite" => match app.store.invite_create(&person) {
            Ok(Some(code)) => {
                let shown = format!("{}-{}", &code[..5], &code[5..]);
                dashboard(
                    app,
                    req,
                    &person,
                    &Banner::extra(secret_box(
                        l.t("Code d'invitation", "Invitation code"),
                        &shown,
                        l.t(
                            "Valable une heure, une seule fois. Saisissez-le sur la page que Claude ouvre ; il n'est affiché que maintenant.",
                            "Good for one hour, once. Type it on the page Claude opens; it is shown only now.",
                        ),
                    )),
                )
            }
            Ok(None) => err(l.t("Trop d'invitations en attente.", "Too many invitations are waiting.")),
            Err(e) => err(&e),
        },
        "/keys/create" => {
            let name = f.get("name").map(|s| s.trim()).unwrap_or("");
            if name.is_empty() {
                return err(l.t("Une clé a besoin d'un nom.", "A key needs a name."));
            }
            let rights = match rights_from_form(l, &f, &app.store.accounts_of(&person)) {
                Ok(r) => r,
                Err(e) => return err(&e),
            };
            let days = match key_days_from_form(l, &f, KEY_DAYS_DEFAULT) {
                Ok(d) => d,
                Err(e) => return err(&e),
            };
            match app.store.issue_key(&person, name, rights, days) {
                Ok(k) => dashboard(
                    app,
                    req,
                    &person,
                    &Banner::extra(secret_box(
                        &tr!(l, "Clé « {name} »", "Key “{name}”"),
                        &k,
                        &tr!(
                            l,
                            "Affichée une seule fois. Valable {days} jours, jusqu'au {until} : le bouton Renouveler de la page la repousse sans changer la clé. Envoyez-la en Authorization: Bearer <clé> à /mcp (ou /mcp/<votre nom>).",
                            "Shown only now. Good for {days} days, until {until}: the Renew button on the page pushes that back without changing the key. Send it as Authorization: Bearer <key> to /mcp (or /mcp/<your name>).",
                            until = datetime(now() + days * 86_400)
                        ),
                    )),
                ),
                Err(e) => err(&e),
            }
        }
        _ => Resp::text(404, "not found"),
    }
}

/// Step one of adding a mailbox: who runs this address, then the right second step.
fn detect_step(app: &App, req: &Req, l: Lang, person: &str, f: &HashMap<String, String>) -> Resp {
    let err = |m: &str| back_kind(req, m, "err");
    let email = f.get("email").map(|s| s.trim()).unwrap_or("");
    let Some(domain) = provider::domain_of(email) else {
        return err(l.t(
            "Cette adresse ne semble pas valide : elle doit ressembler à nom@domaine.",
            "This address does not look valid: it must look like name@domain.",
        ));
    };
    let mine = app.store.accounts_of(person);
    if mine.len() >= MAX_MAILBOXES {
        return err(l.t("Trop de boîtes.", "Too many mailboxes."));
    }
    if let Some(a) = mine.iter().find(|a| a.user.eq_ignore_ascii_case(email)) {
        return err(&tr!(
            l,
            "Cette adresse est déjà ajoutée, sous le nom « {} ».",
            "This address is already added, as “{}”.",
            a.label
        ));
    }
    if !app.limits.hit(&format!("detect:{person}"), 30, 600) {
        return err(l.t(
            "Trop de demandes : patientez quelques minutes.",
            "Too many requests: wait a few minutes.",
        ));
    }
    let kind = provider::detect(&domain, &*app.net.mx);
    let mut values = HashMap::new();
    let mut source = None;
    if kind == Kind::Other
        && let Some((s, src)) = provider::discover(email, &domain, &*app.net.fetch)
    {
        values = servers_values(&s);
        source = Some(src);
    }
    add_step(
        app,
        req,
        l,
        &AddView {
            email,
            kind,
            values,
            source,
            note: String::new(),
        },
    )
}

fn servers_values(s: &Servers) -> HashMap<String, String> {
    HashMap::from([
        ("imap_host".to_string(), s.imap_host.clone()),
        ("imap_port".to_string(), s.imap_port.to_string()),
        ("smtp_host".to_string(), s.smtp_host.clone()),
        ("smtp_port".to_string(), s.smtp_port.to_string()),
    ])
}

/// Step two for a password mailbox: it is tried before it is saved, and a failure shows the form again, filled in.
/// How many events a subscription has in the next 30 days (reads it afresh).
fn ics_events_soon(app: &App, a: &Account) -> Res<usize> {
    let tz = a.timezone.parse().unwrap_or(app.cfg.timezone);
    let now = chrono::Utc::now();
    crate::ics::events(
        &crate::ics::Source {
            name: a.label.clone(),
            url: a.ics_url().to_string(),
        },
        now,
        now + chrono::Duration::days(30),
        tz,
    )
    .map(|e| e.len())
}

/// The form to change a mailbox (nothing secret is filled in: an empty password field keeps the saved one) and, when sent,
/// the change: tried first, saved only if the login still works.
fn edit_account(app: &App, req: &Req, l: Lang, person: &str, f: &HashMap<String, String>) -> Resp {
    let err = |m: &str| back_kind(req, m, "err");
    let id = f.get("id").map(String::as_str).unwrap_or("");
    let Some(old) = app.store.account(person, id).filter(|a| !a.from_options) else {
        return err(l.t(
            "Cette boîte ne peut pas être modifiée ici.",
            "This mailbox cannot be edited here.",
        ));
    };
    let get = |k: &str| f.get(k).map(|s| s.trim().to_string()).unwrap_or_default();
    let password_box = old.oauth.is_none() && !old.is_ics();
    let form = |note: &str| -> Resp {
        let v = |k: &str, cur: &str| html_escape(f.get(k).map(String::as_str).unwrap_or(cur));
        let num = |n: u16| if n == 0 { String::new() } else { n.to_string() };
        let mut h = format!(
            "<h1>{}</h1>{note}<section class=card><div class=title>{}</div><form method=post action=accounts/edit>\
             <input type=hidden name=id value=\"{}\"><input type=hidden name=save value=1>\
             <label for=label>{}</label><input type=text id=label name=label maxlength=60 value=\"{}\">",
            l.t("Modifier une boîte", "Edit a mailbox"),
            html_escape(&old.user),
            html_escape(&old.id),
            l.t("Nom", "Name"),
            v("label", &old.label),
        );
        if old.is_ics() {
            h.push_str(&format!(
                "<label for=url>{}</label><input type=password id=url name=url autocomplete=off placeholder=\"{}\">",
                l.t("Nouvelle adresse de l'agenda", "New calendar address"),
                l.t(
                    "Vide : on garde l'adresse enregistrée",
                    "Empty: the saved address is kept"
                ),
            ));
        } else {
            if password_box {
                h.push_str(&format!(
                    "<label for=password>{}</label><input type=password id=password name=password autocomplete=new-password placeholder=\"{}\">",
                    l.t("Nouveau mot de passe", "New password"),
                    l.t("Vide : on garde le mot de passe enregistré", "Empty: the saved password is kept"),
                ));
                h.push_str(&format!(
                    "<label for=imap_host>{}</label><div class=grid><div><input type=text id=imap_host name=imap_host value=\"{}\" autocapitalize=none></div>\
                     <div><input type=text name=imap_port aria-label=\"{}\" inputmode=numeric value=\"{}\"></div></div>\
                     <label for=smtp_host>{}</label><div class=grid><div><input type=text id=smtp_host name=smtp_host value=\"{}\" autocapitalize=none></div>\
                     <div><input type=text name=smtp_port aria-label=\"{}\" inputmode=numeric value=\"{}\"></div></div>\
                     <label for=dav_url>{}</label><input type=text id=dav_url name=dav_url value=\"{}\" autocapitalize=none>",
                    l.t("Serveur IMAP (réception)", "IMAP server (incoming)"),
                    v("imap_host", &old.imap_host),
                    l.t("Port IMAP", "IMAP port"),
                    v("imap_port", &num(old.imap_port)),
                    l.t("Serveur SMTP (envoi)", "SMTP server (outgoing)"),
                    v("smtp_host", &old.smtp_host),
                    l.t("Port SMTP", "SMTP port"),
                    v("smtp_port", &num(old.smtp_port)),
                    l.t("Serveur d'agendas et de contacts (CalDAV/CardDAV)", "Calendar and contacts server (CalDAV/CardDAV)"),
                    v("dav_url", &old.dav_url),
                ));
            }
            h.push_str(&format!(
                "<label for=display_name>{}</label><input type=text id=display_name name=display_name value=\"{}\">\
                 <label for=timezone>{}</label><input type=text id=timezone name=timezone value=\"{}\" placeholder=\"{}\">",
                l.t("Nom affiché dans les mails envoyés", "Name shown in sent mail"),
                v("display_name", &old.display_name),
                l.t("Fuseau horaire", "Time zone"),
                v("timezone", &old.timezone),
                app.cfg.timezone,
            ));
        }
        h.push_str(&format!(
            "<div class=actions><button>{}</button><a class=\"btn plain\" href=\"{}/\">{}</a></div></form></section>",
            l.t("Tester et enregistrer", "Test and save"),
            prefix(req),
            l.t("Annuler", "Cancel"),
        ));
        html(l, l.t("Modifier une boîte", "Edit a mailbox"), &h, req)
    };
    if f.get("save").is_none() {
        return form("");
    }
    let bad = |m: &str| form(&format!("<div class=\"note err\" role=alert>{}</div>", html_escape(m)));
    let mut a = old.clone();
    let label = crate::util::clean_name(&get("label"), 60);
    if !label.is_empty() {
        a.label = label;
    }
    if old.is_ics() {
        let url = f.get("url").map(|u| u.trim().to_string()).unwrap_or_default();
        if !url.is_empty() {
            match crate::ics::normalize_url(&url) {
                Ok(u) => {
                    a.user = u
                        .strip_prefix("https://")
                        .unwrap_or("")
                        .split(['/', '?', '#'])
                        .next()
                        .unwrap_or("")
                        .to_ascii_lowercase();
                    a.password = u;
                }
                Err(e) => return bad(&tr!(l, "Adresse refusée : {e}.", "Address refused: {e}.")),
            }
            crate::ics::forget(a.ics_url());
            if let Err(e) = ics_events_soon(app, &a) {
                return bad(&tr!(l, "Non enregistré : {e}.", "Not saved: {e}."));
            }
        }
    } else {
        let tz = get("timezone");
        if !tz.is_empty() && tz.parse::<chrono_tz::Tz>().is_err() {
            return bad(&tr!(l, "fuseau horaire inconnu : {tz}", "unknown time zone: {tz}"));
        }
        a.timezone = tz;
        a.display_name = get("display_name");
        if password_box {
            let port = |k: &str| get(k).parse::<u16>().ok().or_else(|| get(k).is_empty().then_some(0));
            let (Some(ip), Some(sp)) = (port("imap_port"), port("smtp_port")) else {
                return bad(l.t("Un port doit être un nombre.", "A port must be a number."));
            };
            let dav = get("dav_url");
            if !dav.is_empty() && !dav.starts_with("https://") {
                return bad(l.t(
                    "le serveur d'agendas et de contacts doit être une adresse https://",
                    "the calendar and contacts server must be an https:// address",
                ));
            }
            a.imap_host = get("imap_host");
            a.imap_port = ip;
            a.smtp_host = get("smtp_host");
            a.smtp_port = sp;
            a.dav_url = dav.trim_end_matches('/').to_string();
            if let Some(pw) = f.get("password").filter(|p| !p.is_empty()) {
                a.password = pw.clone();
            }
            let touched = a.password != old.password
                || a.imap_host != old.imap_host
                || a.imap_port != old.imap_port
                || a.smtp_host != old.smtp_host
                || a.smtp_port != old.smtp_port
                || a.dav_url != old.dav_url;
            if touched {
                match check(&a, app) {
                    Ok(c) if c.mail.is_ok() => {}
                    Ok(c) => return bad(&tr!(l, "Non enregistré : {}", "Not saved: {}", check_line(l, &c))),
                    Err(e) => return bad(&tr!(l, "Non enregistré : {e}", "Not saved: {e}")),
                }
            }
        }
    }
    match app.store.put_account(a) {
        Ok(saved) => back_kind(
            req,
            &tr!(
                l,
                "Boîte modifiée : {}.",
                "Mailbox updated: {}.",
                html_escape(&saved.label)
            ),
            "ok",
        ),
        Err(e) => back_kind(req, &e, "err"),
    }
}

fn add_ics(app: &App, req: &Req, l: Lang, person: &str, f: &HashMap<String, String>) -> Resp {
    let err = |m: &str| back_kind(req, m, "err");
    if app.store.accounts_of(person).len() >= MAX_MAILBOXES {
        return err(l.t("Trop de boîtes.", "Too many mailboxes."));
    }
    let name = crate::util::clean_name(f.get("name").map_or("", String::as_str), 60);
    if name.is_empty() {
        return err(l.t("Donnez un nom à l'agenda.", "Give the calendar a name."));
    }
    let url = match crate::ics::normalize_url(f.get("url").map_or("", String::as_str)) {
        Ok(u) => u,
        Err(e) => {
            return err(&tr!(
                l,
                "Adresse refusée : {e}. Utilisez une adresse https:// (ou webcal://) publique.",
                "Address refused: {e}. Use a public https:// (or webcal://) address."
            ));
        }
    };
    let host = url
        .strip_prefix("https://")
        .or_else(|| url.get(8..))
        .unwrap_or("")
        .split(['/', '?', '#'])
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    let a = Account {
        person: person.to_string(),
        label: name,
        user: host,
        password: url,
        kind: crate::state::KIND_ICS.into(),
        ..Account::default()
    };
    // Read once before it is kept: an address that gives nothing is told now, not at the first question.
    crate::ics::forget(a.ics_url());
    let n = match ics_events_soon(app, &a) {
        Ok(n) => n,
        Err(e) => {
            return err(&tr!(l, "Agenda non ajouté : {e}.", "Calendar not added: {e}."));
        }
    };
    match app.store.put_account(a) {
        Ok(saved) => back_kind(
            req,
            &tr!(
                l,
                "Agenda ajouté : {n} événement(s) dans les 30 prochains jours. Identifiant : {}.",
                "Calendar added: {n} event(s) in the next 30 days. Its id is {}.",
                saved.id
            ),
            "ok",
        ),
        Err(e) => err(&e),
    }
}

fn add_mailbox(app: &App, req: &Req, l: Lang, person: &str, f: &HashMap<String, String>) -> Resp {
    let err = |m: &str| back_kind(req, m, "err");
    let mine = app.store.accounts_of(person);
    if mine.len() >= MAX_MAILBOXES {
        return err(l.t("Trop de boîtes.", "Too many mailboxes."));
    }
    let a = match account_from_form(l, person, f) {
        Ok(a) => a,
        Err(e) => return err(&e),
    };
    if mine.iter().any(|x| x.user.eq_ignore_ascii_case(&a.user)) {
        return err(&tr!(
            l,
            "Cette adresse est déjà ajoutée.",
            "This address is already added."
        ));
    }
    let failed = match check(&a, app) {
        Ok(c) if c.mail.is_ok() => {
            return match app.store.put_account(a) {
                Ok(saved) => back_kind(
                    req,
                    &tr!(
                        l,
                        "Boîte ajoutée. {} Identifiant : {}.",
                        "Mailbox added. {} Its id is {}.",
                        check_line(l, &c),
                        saved.id
                    ),
                    "ok",
                ),
                Err(e) => err(&e),
            };
        }
        Ok(c) => check_line(l, &c),
        Err(e) => e.to_string(),
    };
    let mut values = f.clone();
    values.remove("password");
    let typed = f.get("imap_host").is_some_and(|h| !h.trim().is_empty());
    add_step(
        app,
        req,
        l,
        &AddView {
            email: &a.user,
            kind: Kind::Other,
            values,
            source: typed.then_some(Source::Typed),
            note: format!(
                "<div class=\"note err\" role=alert>{}</div>",
                html_escape(&tr!(
                    l,
                    "Boîte non ajoutée : {failed} Vérifiez le mot de passe (un mot de passe d'application si la validation en deux étapes est active) et les serveurs.",
                    "Mailbox not added: {failed} Check the password (an application password if two-step verification is on) and the servers."
                ))
            ),
        },
    )
}

/// The query string of a request as it came (decoded once already into `query`: it is put back together).
fn raw_query(req: &Req) -> String {
    req.query
        .iter()
        .map(|(k, v)| format!("{}={}", crate::util::percent_encode(k), crate::util::percent_encode(v)))
        .collect::<Vec<_>>()
        .join("&")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;
    use crate::state::Store;

    fn app() -> App {
        let cfg = Config::load(None).expect("config");
        App::new(cfg, Store::open(None).expect("store"))
    }

    /// A request with the headers of a form of the page; `lang` is the `Accept-Language` of the browser.
    fn req_in(lang: &str, method: &str, path: &str, body: &str, origin: Origin) -> Req {
        let mut headers: HashMap<String, String> = [("sec-fetch-site".to_string(), "same-origin".to_string())].into();
        if !lang.is_empty() {
            headers.insert("accept-language".into(), lang.into());
        }
        Req {
            method: method.into(),
            path: path.into(),
            query: HashMap::new(),
            headers,
            body: body.as_bytes().to_vec(),
            ip: "10.0.0.2".into(),
            origin,
        }
    }

    /// French, the default.
    fn req(method: &str, path: &str, body: &str, origin: Origin) -> Req {
        req_in("", method, path, body, origin)
    }

    fn ann() -> Origin {
        Origin::Ingress(Some("ann".into()))
    }

    fn body(r: &Resp) -> String {
        String::from_utf8_lossy(&r.body).into_owned()
    }

    fn location(r: &Resp) -> String {
        r.headers
            .iter()
            .find(|(k, _)| k == "Location")
            .map(|(_, v)| v.clone())
            .unwrap_or_default()
    }

    fn page(a: &App, person: &str) -> String {
        body(&handle(a, &req("GET", "/", "", Origin::Ingress(Some(person.into())))))
    }

    fn put(a: &App, person: &str, label: &str, user: &str) {
        a.store
            .put_account(Account {
                person: person.into(),
                label: label.into(),
                user: user.into(),
                password: "pw".into(),
                ..Default::default()
            })
            .expect("put");
    }

    /// An app whose DNS and autoconfig answers are given: nothing leaves the machine.
    fn app_with_net(mx: &'static [&'static str], autoconfig: Option<&'static str>) -> App {
        let mut a = app_with_clients();
        a.net = provider::Net {
            mx: Box::new(move |_| mx.iter().map(|h| h.to_string()).collect()),
            fetch: Box::new(move |u| autoconfig.filter(|_| u.contains("/.well-known/")).map(str::to_string)),
        };
        a
    }

    fn detect_page(a: &App, lang: &str, email: &str) -> String {
        let r = handle(
            a,
            &req_in(
                lang,
                "POST",
                "/accounts/detect",
                &format!("email={}", crate::util::percent_encode(email)),
                ann(),
            ),
        );
        assert_eq!(r.status, 200, "{}", location(&r));
        body(&r)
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
    fn the_summary_is_for_administrators_on_the_private_door_and_has_no_content() {
        let mut a = app();
        a.cfg.admins = vec!["boss".into()];
        put(&a, "boss", "Main", "boss-login-secret");
        put(&a, "anna", "Work", "anna-login-secret");
        let get = |origin: Origin| handle(&a, &req("GET", "/admin/summary", "", origin));
        assert_eq!(get(Origin::Public).status, 404);
        assert_eq!(get(Origin::Ingress(Some("anna".into()))).status, 403);
        let r = get(Origin::Ingress(Some("boss".into())));
        assert_eq!(r.status, 200);
        let b = body(&r);
        let v: serde_json::Value = serde_json::from_str(&b).expect("json");
        assert_eq!(v["people"]["boss"]["role"], "admin");
        assert_eq!(v["people"]["anna"]["role"], "user");
        assert_eq!(v["people"]["anna"]["mailboxes"], 1);
        assert!(
            !b.contains("login-secret") && !b.contains("Work"),
            "no address, no label: {b}"
        );
        // Read only: a POST is not a route.
        assert_eq!(
            handle(
                &a,
                &req("POST", "/admin/summary", "", Origin::Ingress(Some("boss".into())))
            )
            .status,
            404
        );
    }

    #[test]
    fn editing_a_mailbox_never_shows_the_secret_and_keeps_it_when_left_empty() {
        let a = app();
        put(&a, "anna", "Work", "anna@example.org");
        let me = || Origin::Ingress(Some("anna".into()));
        let html = body(&handle(&a, &req("POST", "/accounts/edit", "id=work", me())));
        // The body only: the icon in the head is base64, which can hold any two letters.
        let form = html.split_once("<main>").expect("main").1;
        assert!(
            form.contains("name=password") && !form.contains("pw"),
            "no secret in the form"
        );
        let r = handle(
            &a,
            &req(
                "POST",
                "/accounts/edit",
                "id=work&save=1&label=Office&timezone=Europe%2FParis&password=",
                me(),
            ),
        );
        assert!(location(&r).contains("k=ok"), "{}", location(&r));
        let saved = a.store.account("anna", "work").expect("account");
        assert_eq!((saved.label.as_str(), saved.password.as_str()), ("Office", "pw"));
        assert_eq!(saved.timezone, "Europe/Paris");
        // A bad time zone is refused and nothing changes.
        let r = handle(
            &a,
            &req(
                "POST",
                "/accounts/edit",
                "id=work&save=1&label=X&timezone=Nowhere%2FLand",
                me(),
            ),
        );
        assert_eq!(r.status, 200);
        assert_eq!(a.store.account("anna", "work").expect("account").label, "Office");
        // Someone else cannot edit it.
        let other = Origin::Ingress(Some("bob".into()));
        let r = handle(&a, &req("POST", "/accounts/edit", "id=work&save=1&label=Hacked", other));
        assert!(location(&r).contains("k=err"));
        assert_eq!(a.store.account("anna", "work").expect("account").label, "Office");
    }

    #[test]
    fn the_page_tells_the_risk_and_shows_the_settings_read_only() {
        let a = app();
        let p = page(&a, "anna");
        assert!(p.contains("ne sont jamais réaffichés"), "risk sentence");
        assert!(p.contains("Réglages") && !p.contains("action=settings"));
    }

    #[test]
    fn each_person_sees_only_their_own_things() {
        let a = app();
        put(&a, "ann", "Ann home", "ann@example.org");
        put(&a, "bob", "Bob home", "bob@example.org");
        let cid = a.store.register_client("Claude", vec![]).expect("client");
        a.store.issue("bob", &cid, Rights::all()).expect("issue");
        let html = page(&a, "ann");
        assert!(html.contains("Ann home") && !html.contains("Bob home") && html.contains("Aucun assistant"));
        // Ann cannot revoke Bob's connection, with or without the confirmation.
        let conn = a.store.connections_of("bob", false).remove(0);
        for form in [format!("id={}&confirm=1", conn.id), format!("id={}", conn.id)] {
            handle(&a, &req("POST", "/connections/revoke", &form, ann()));
            assert_eq!(a.store.connections_of("bob", false).len(), 1);
        }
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
        let mut r = req("POST", "/accounts/test", "id=x", ann());
        r.headers
            .insert("x-ingress-path".into(), "/api/hassio_ingress/TOKEN".into());
        let resp = handle(&a, &r);
        assert!(
            location(&resp).starts_with("/api/hassio_ingress/TOKEN/?note="),
            "{}",
            location(&resp)
        );
        let mut g = req("GET", "/", "", ann());
        g.headers
            .insert("x-ingress-path".into(), "/api/hassio_ingress/TOKEN".into());
        let html = body(&handle(&a, &g));
        for action in ["invite", "accounts/detect", "keys/create"] {
            assert!(
                html.contains(&format!("action=\"/api/hassio_ingress/TOKEN/{action}\"")),
                "{action}"
            );
        }
        // A hostile prefix is ignored.
        g.headers.insert("x-ingress-path".into(), "/x\"><script>".into());
        assert!(!body(&handle(&a, &g)).contains("<script>"));
    }

    #[test]
    fn a_new_connection_or_key_has_every_tool_and_must_name_a_mailbox() {
        // The default of the type, and of the forms.
        assert_eq!(Rights::default(), Rights::all());
        assert!(Rights::all().is_full());
        assert_eq!(Rights::all().areas, vec!["mail", "send", "calendar", "contacts"]);
        assert!(!Rights::all().read_only && Rights::all().accounts.is_empty());
        let a = app();
        put(&a, "ann", "Home", "ann@example.org");
        let html = page(&a, "ann");
        // The form of a key: every tool and every area ticked, no mailbox chosen.
        let key_form = html
            .split("action=\"/keys/create\"")
            .nth(1)
            .or_else(|| html.split("action=keys/create").nth(1))
            .expect("key form");
        let key_form = key_form.split("</form>").next().expect("end");
        for want in [
            "name=level value=full checked",
            "name=area_mail value=1 checked",
            "name=area_calendar value=1 checked",
            "name=area_contacts value=1 checked",
        ] {
            assert!(key_form.contains(want), "{want}");
        }
        assert!(!key_form.contains("name=all value=1 checked") && !key_form.contains("name=acct_home value=1 checked"));
        // No mailbox ticked: refused.
        let r = handle(
            &a,
            &req(
                "POST",
                "/keys/create",
                "name=script&level=full&area_mail=1&area_calendar=1&area_contacts=1",
                ann(),
            ),
        );
        assert!(!body(&r).contains("<span class=code>"));
        // All mailboxes ticked, as the form sends it: a key with full access.
        let r = handle(
            &a,
            &req(
                "POST",
                "/keys/create",
                "name=script&level=full&area_mail=1&area_calendar=1&area_contacts=1&all=1",
                ann(),
            ),
        );
        let key = body(&r)
            .split("<span class=code>")
            .nth(1)
            .and_then(|s| s.split('<').next())
            .expect("key")
            .to_string();
        assert!(a.store.authenticate(&key).expect("valid").rights.is_full());
        // Restricting still works.
        let r = handle(
            &a,
            &req("POST", "/keys/create", "name=ro&level=drafts&area_mail=1&all=1", ann()),
        );
        let key = body(&r)
            .split("<span class=code>")
            .nth(1)
            .and_then(|s| s.split('<').next())
            .expect("key")
            .to_string();
        let got = a.store.authenticate(&key).expect("valid").rights;
        assert!(!got.is_full() && !got.read_only && got.areas == vec!["mail"]);
        assert_eq!(got.level(), Level::Drafts);
    }

    #[test]
    fn an_existing_connection_keeps_its_rights_whatever_the_new_defaults() {
        let a = app();
        let old = Rights {
            areas: vec!["mail".into()],
            read_only: true,
            accounts: vec![],
        };
        let cid = a.store.register_client("Claude", vec![]).expect("client");
        let (token, _) = a.store.issue("ann", &cid, old.clone()).expect("issue");
        // Showing the page, refreshing, even saving nothing else does not widen it.
        page(&a, "ann");
        assert_eq!(a.store.authenticate(&token).expect("valid").rights, old);
        assert!(page(&a, "ann").contains("Restreint"), "it is shown as restricted");
        // The state of an earlier version (rights written as they were) is read back unchanged.
        let stored: Rights =
            serde_json::from_str(r#"{"areas":["mail","calendar","contacts"],"read_only":false}"#).expect("old file");
        assert_eq!(stored.areas, vec!["mail", "calendar", "contacts"]);
        assert!(!stored.is_full() && stored.accounts.is_empty());
    }

    #[test]
    fn the_server_applies_the_level_whatever_the_browser_sent() {
        let l = Lang::Fr;
        let acc = vec![Account {
            id: "home".into(),
            ..Account::default()
        }];
        let form = |s: &str| -> HashMap<String, String> {
            s.split('&')
                .map(|p| {
                    let (k, v) = p.split_once('=').unwrap_or((p, ""));
                    (k.to_string(), v.to_string())
                })
                .collect()
        };
        // Read only: the greyed zones and a ticked "send" change nothing; it reaches every zone and sends nothing.
        let r = rights_from_form(l, &form("level=readonly&area_mail=1&area_send=1&acct_home=1"), &acc).expect("ok");
        assert_eq!(r.level(), Level::ReadOnly);
        assert_eq!(r.zones(), vec!["mail", "calendar", "contacts"]);
        assert!(!r.areas.iter().any(|a| a == "send") && r.accounts == vec!["home"]);
        // A forged "send" under the drafts level is dropped.
        let r = rights_from_form(l, &form("level=drafts&area_send=1&area_mail=1&all=1"), &acc).expect("ok");
        assert_eq!(r.areas, vec!["mail"]);
        assert_eq!(r.level(), Level::Drafts);
        // Without a zone or a mailbox: a clear refusal in the language asked for.
        let e = rights_from_form(l, &form("level=full&all=1"), &acc).expect_err("no zone");
        assert!(e.contains("au moins une zone"), "{e}");
        let e = rights_from_form(l, &form("level=full&area_mail=1"), &acc).expect_err("no mailbox");
        assert!(e.contains("au moins une boîte"), "{e}");
        assert!(rights_from_form(l, &form("level=root&area_mail=1&all=1"), &acc).is_err());
        // "All mailboxes" wins over ticked ones.
        let r = rights_from_form(l, &form("level=full&area_mail=1&all=1&acct_home=1"), &acc).expect("ok");
        assert!(r.accounts.is_empty());
    }

    #[test]
    fn a_calendar_subscription_is_added_by_address_kept_secret_and_tested() {
        let a = app();
        // Refused: not https, and addresses of a private network. Nothing is stored.
        for bad in [
            "http://calendar.example.com/a.ics",
            "https://192.168.1.2/a.ics",
            "https://localhost/a.ics",
            "",
        ] {
            let r = handle(
                &a,
                &req(
                    "POST",
                    "/accounts/ics",
                    &format!("name=Team&url={}", crate::util::percent_encode(bad)),
                    ann(),
                ),
            );
            assert!(location(&r).contains("k=err"), "{bad}: {}", location(&r));
        }
        let r = handle(
            &a,
            &req(
                "POST",
                "/accounts/ics",
                "name=&url=https%3A%2F%2Fcalendar.example.com%2Fa.ics",
                ann(),
            ),
        );
        assert!(location(&r).contains("k=err"));
        assert!(a.store.accounts_of("ann").is_empty());
        // One that is kept (as the form would have made it; the fetch needs the network).
        let feed = "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nUID:a\r\nDTSTART:20991207T090000Z\r\nSUMMARY:Standup\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
        let (base, _) = crate::testutil::fake_server_with(|_| vec![(200, feed.to_string())]);
        let secret = format!("{base}/private/SECRET-TOKEN-1234.ics");
        a.store
            .put_account(Account {
                person: "ann".into(),
                label: "Team".into(),
                user: "calendar.example.com".into(),
                password: secret.clone(),
                kind: crate::state::KIND_ICS.into(),
                ..Account::default()
            })
            .expect("put");
        let html = page(&a, "ann");
        assert!(html.contains("Team") && html.contains("lecture seule"), "{html}");
        assert!(
            !html.contains("SECRET-TOKEN"),
            "the address of a calendar is never shown"
        );
        let r = handle(&a, &req("POST", "/accounts/test", "id=team", ann()));
        assert!(body(&r).contains("Agenda lu"), "{}", body(&r));
        assert!(!body(&r).contains("SECRET-TOKEN"));
    }

    /// The names of the tools a token is offered.
    fn offered(a: &App, token: &str) -> Vec<String> {
        let mut r = req(
            "POST",
            "/mcp",
            r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#,
            Origin::Public,
        );
        r.headers.insert("authorization".into(), format!("Bearer {token}"));
        let v: serde_json::Value = serde_json::from_slice(&crate::mcp::handle(a, &r, None).body).expect("json");
        v["result"]["tools"]
            .as_array()
            .expect("tools")
            .iter()
            .map(|t| t["name"].as_str().unwrap_or("").to_string())
            .collect()
    }

    #[test]
    fn choosing_everything_on_the_page_is_stored_and_the_send_tools_follow() {
        let a = app();
        put(&a, "ann", "Home", "ann@example.org");
        let cid = a.store.register_client("Claude", vec![]).expect("client");
        // Approved with everything.
        let (token, _) = a.store.issue("ann", &cid, Rights::all()).expect("issue");
        let id = a.store.connections_of("ann", false).remove(0).id;
        let can_send = |a: &App| {
            let n = offered(a, &token);
            (
                n.contains(&"send_mail".to_string()),
                n.contains(&"send_draft".to_string()),
                n.contains(&"create_draft".to_string()),
            )
        };
        assert_eq!(can_send(&a), (true, true, true));
        let update = |f: &str| {
            let r = handle(&a, &req("POST", "/connections/update", &format!("id={id}&{f}"), ann()));
            assert_eq!(r.status, 302);
            assert!(location(&r).contains("k=ok"), "{}", location(&r));
        };
        // Down to read only, then to drafts, then back to everything, each stored and effective at once.
        update("level=readonly&all=1");
        assert_eq!(a.store.connections_of("ann", false)[0].rights.level(), Level::ReadOnly);
        assert_eq!(can_send(&a), (false, false, false));
        update("level=drafts&area_mail=1&area_calendar=1&area_contacts=1&all=1");
        assert_eq!(can_send(&a), (false, false, true));
        update("level=full&area_mail=1&area_calendar=1&area_contacts=1&all=1");
        let rights = a.store.connections_of("ann", false).remove(0).rights;
        assert_eq!(rights, Rights::all());
        assert_eq!(can_send(&a), (true, true, true));
        // The page shows it, and a second change from "everything" is stored too.
        assert!(page(&a, "ann").contains("name=level value=full checked"));
        update("level=full&area_mail=1&all=1");
        let rights = a.store.connections_of("ann", false).remove(0).rights;
        assert_eq!((rights.level(), rights.zones()), (Level::Full, vec!["mail"]));
        // Back to every area: the same rights as at the start.
        update("level=full&area_mail=1&area_calendar=1&area_contacts=1&acct_home=1&label=x");
        assert_eq!(can_send(&a), (true, true, true));
        // A refused form changes nothing.
        let r = handle(
            &a,
            &req("POST", "/connections/update", &format!("id={id}&level=readonly"), ann()),
        );
        assert!(location(&r).contains("k=err"));
        assert_eq!(can_send(&a), (true, true, true));
    }

    #[test]
    fn the_log_of_a_connection_shows_sends_with_their_key_and_no_recipient() {
        let a = app();
        put(&a, "ann", "Home", "ann@example.org");
        let cid = a.store.register_client("Claude", vec![]).expect("client");
        a.store.issue("ann", &cid, Rights::all()).expect("issue");
        let conn = a.store.connections_of("ann", false).remove(0);
        a.store.record_call(crate::state::AuditEntry {
            ts: now(),
            conn: conn.id.clone(),
            client: "Claude".into(),
            client_id: cid.clone(),
            tool: "send_mail".into(),
            account: "home".into(),
            ok: true,
            detail: String::new(),
            key: "key-123".into(),
        });
        let html = page(&a, "ann");
        assert!(
            html.contains("send_mail") && html.contains("<code>key-123</code>") && html.contains("Journal d'activité"),
            "{html}"
        );
    }

    #[test]
    fn a_connection_shows_its_facts_and_can_be_renamed() {
        let a = app();
        put(&a, "ann", "Home", "ann@example.org");
        let cid = a.store.register_client("Claude", vec![]).expect("client");
        a.store.issue("ann", &cid, Rights::all()).expect("issue");
        let conn = a.store.connections_of("ann", false).remove(0);
        let html = page(&a, "ann");
        assert!(html.contains(&format!("<code>{}</code>", &cid[..6])), "short client id");
        assert!(
            html.contains("UTC") && html.contains("Approuvée le"),
            "approval date and time"
        );
        let r = handle(
            &a,
            &req(
                "POST",
                "/connections/update",
                &format!("id={}&label=mailCP+pro&level=drafts&area_mail=1&acct_home=1", conn.id),
                ann(),
            ),
        );
        assert_eq!(r.status, 302);
        let conn = a.store.connections_of("ann", false).remove(0);
        assert_eq!(
            (conn.label.as_str(), conn.rights.level()),
            ("mailCP pro", Level::Drafts)
        );
        let html = page(&a, "ann");
        assert!(
            html.contains("<div class=title>mailCP pro") && html.contains("Brouillons sans envoi · courrier · Home")
        );
        // A new approval keeps the name the owner gave.
        a.store.issue("ann", &cid, Rights::all()).expect("again");
        assert_eq!(a.store.connections_of("ann", false).remove(0).label, "mailCP pro");
    }

    #[test]
    fn read_only_never_sends_and_rights_can_be_changed_afterwards() {
        let a = app();
        put(&a, "ann", "Home", "ann@example.org");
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
                &format!("id={}&level=readonly&area_mail=1&all=1", conn.id),
                ann(),
            ),
        );
        assert_eq!(r.status, 302);
        let now = a.store.authenticate(&token).expect("still valid");
        assert_eq!(
            now.rights,
            Rights {
                areas: vec!["mail".into(), "calendar".into(), "contacts".into()],
                read_only: true,
                accounts: vec![]
            }
        );
        // No area under a level that needs a choice, or no mailbox: refused, rights unchanged.
        handle(
            &a,
            &req(
                "POST",
                "/connections/update",
                &format!("id={}&level=drafts&all=1", conn.id),
                ann(),
            ),
        );
        handle(
            &a,
            &req(
                "POST",
                "/connections/update",
                &format!("id={}&level=drafts&area_mail=1", conn.id),
                ann(),
            ),
        );
        assert!(a.store.authenticate(&token).expect("valid").rights.read_only);
        // Someone else cannot change it.
        handle(
            &a,
            &req(
                "POST",
                "/connections/update",
                &format!("id={}&level=full&area_contacts=1&all=1", conn.id),
                Origin::Ingress(Some("bob".into())),
            ),
        );
        assert!(a.store.authenticate(&token).expect("valid").rights.read_only);
        // The page offers the change, inside the advanced settings.
        let html = page(&a, "ann");
        assert!(html.contains("connections/update") && html.contains("name=level value=readonly checked"));
    }

    fn app_with_clients() -> App {
        let mut cfg = Config::load(None).expect("config");
        cfg.google_client_id = "gid.apps.example".into();
        cfg.google_client_secret = "gsecret".into();
        cfg.microsoft_client_id = "ms-client-id".into();
        cfg.consent_url = "https://node.example.org:8796".into();
        App::new(cfg, Store::open(None).expect("store"))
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
                drive_notes: false,
            }),
            ..Default::default()
        };
        let l = Lang::En;
        // Graph says: sign-in name ada@example.net, mail Ada@Example.org (they differ).
        let me = serde_json::json!({"userPrincipalName": "ada@example.net", "mail": "Ada@Example.org"});
        let emails = auth::emails_from_userinfo(Provider::Microsoft, &me);
        assert_eq!(emails, vec!["ada@example.net", "Ada@Example.org"]);
        // A mailbox made earlier with `mail`, one made with the sign-in name: both are reconnected.
        let by_mail = [acct("old", "ada@example.ORG", "microsoft")];
        assert_eq!(
            known_account(l, &by_mail, Some("old"), "microsoft", &emails)
                .expect("ok")
                .map(|a| a.id.clone())
                .as_deref(),
            Some("old")
        );
        let by_upn = [acct("new", "ADA@example.net", "microsoft")];
        assert!(
            known_account(l, &by_upn, Some("new"), "microsoft", &emails)
                .expect("ok")
                .is_some()
        );
        // Without being asked to reconnect, the same recognition applies, for the same provider only.
        assert!(
            known_account(l, &by_mail, None, "microsoft", &emails)
                .expect("ok")
                .is_some()
        );
        assert!(
            known_account(l, &by_mail, None, "google", &emails)
                .expect("ok")
                .is_none()
        );
        // Another account is refused, and says so.
        let other = [acct("x", "someone@example.org", "microsoft")];
        let e = known_account(l, &other, Some("x"), "microsoft", &emails).expect_err("another account");
        assert!(
            e.contains("someone@example.org") && e.contains("ada@example.net"),
            "{e}"
        );
        assert!(known_account(l, &other, Some("gone"), "microsoft", &emails).is_err());
        // A new mailbox is made with the sign-in name.
        assert_eq!(
            auth::email_from_userinfo(Provider::Microsoft, &me).as_deref(),
            Some("ada@example.net")
        );
    }

    #[test]
    fn every_page_carries_its_icon_and_the_policy_lets_it_show() {
        let a = app_with_clients();
        let page = handle(&a, &req("GET", "/", "", ann()));
        let html = String::from_utf8_lossy(&page.body).into_owned();
        assert_eq!(html.matches("<link rel=icon ").count(), 2);
        // The consent page has the same frame.
        assert!(shell(Lang::En, "x", "").contains("<link rel=icon "));
        for (kind, file) in [
            ("png", &include_bytes!("../assets/favicon-32.png")[..]),
            ("svg+xml", &include_bytes!("../assets/favicon.svg")[..]),
        ] {
            let data = html
                .split(&format!("href=\"data:image/{kind};base64,"))
                .nth(1)
                .and_then(|s| s.split('"').next())
                .expect("icon");
            assert_eq!(STANDARD.decode(data).expect("base64"), file);
        }
        let csp = &page
            .headers
            .iter()
            .find(|(k, _)| k == "Content-Security-Policy")
            .expect("csp")
            .1;
        assert!(csp.contains("default-src 'none'; img-src data:;"), "{csp}");
    }

    #[test]
    fn the_page_may_only_send_forms_to_itself_and_the_two_providers() {
        let a = app_with_clients();
        for r in [
            handle(&a, &req("GET", "/", "", ann())),
            handle(&a, &req("POST", "/accounts/test", "id=none", ann())),
        ] {
            let csp = r
                .headers
                .iter()
                .find(|(k, _)| k == "Content-Security-Policy")
                .map(|(_, v)| v.clone());
            if let Some(csp) = csp {
                assert!(
                    csp.contains("form-action 'self' https://accounts.google.com https://login.microsoftonline.com"),
                    "{csp}"
                );
                assert!(csp.contains("default-src 'none'") && csp.contains("style-src 'unsafe-inline'"));
                assert!(
                    !csp.contains("script-src") && !csp.contains("https:;") && !csp.contains("https: "),
                    "{csp}"
                );
            }
        }
        // The consent page of the MCP sign-in keeps what it needs: it sends the browser back to the assistant.
        let consent = Resp::html(200, String::new());
        assert!(
            consent
                .headers
                .iter()
                .any(|(_, v)| v.contains("form-action 'self' https:;"))
        );
        // No script and no external resource on the page.
        let html = page(&a, "ann");
        assert!(!html.contains("<script") && !html.contains("http://") && !html.contains("src="));
        assert!(!html.contains("url(") && !html.contains("@import"));
    }

    #[test]
    fn the_language_follows_the_browser_french_by_default() {
        let a = app();
        let fr = body(&handle(&a, &req("GET", "/", "", ann())));
        assert!(fr.contains("<html lang=fr>") && fr.contains("Ajouter une boîte") && fr.contains("Adresse mail"));
        let en_req = req_in("en-GB,en;q=0.9", "GET", "/", "", ann());
        let r = handle(&a, &en_req);
        let en = body(&r);
        assert!(en.contains("<html lang=en>") && en.contains("Add a mailbox") && en.contains("Email address"));
        assert!(!en.contains("Ajouter une boîte") && !fr.contains("Add a mailbox"));
        assert!(r.headers.iter().any(|(k, v)| k == "Vary" && v == "Accept-Language"));
        let mixed = body(&handle(&a, &req_in("fr-FR,fr;q=0.9,en;q=0.5", "GET", "/", "", ann())));
        assert!(mixed.contains("<html lang=fr>"));
        let other = body(&handle(&a, &req_in("de-DE", "GET", "/", "", ann())));
        assert!(other.contains("<html lang=fr>"));
        // The messages after an action follow it too.
        let note = |lang: &str| location(&handle(&a, &req_in(lang, "POST", "/accounts/test", "id=none", ann())));
        assert!(crate::util::percent_decode(&note("")).contains("Boîte inconnue"));
        assert!(crate::util::percent_decode(&note("en")).contains("Unknown mailbox"));
    }

    #[test]
    fn the_old_form_and_the_sure_box_are_gone() {
        let a = app_with_clients();
        put(&a, "ann", "Home", "ann@example.org");
        let cid = a.store.register_client("Claude", vec![]).expect("client");
        a.store.issue("ann", &cid, Rights::all()).expect("issue");
        let html = page(&a, "ann");
        assert!(
            !html.contains("name=confirm") && !html.contains(" sure"),
            "no box to tick"
        );
        assert!(
            !html.contains("Add a mailbox") && !html.contains("Servers and options") && !html.contains("name=password")
        );
        // One field to start, one button.
        assert_eq!(html.matches("name=email").count(), 1);
        assert!(html.contains("Continuer") && html.contains("accounts/detect"));
    }

    #[test]
    fn a_gmail_address_goes_to_google_with_the_address_as_hint() {
        let a = app_with_net(&[], None);
        let html = detect_page(&a, "", "Ann@Gmail.com");
        assert!(html.contains("Se connecter avec Google") && html.contains("<b>Google</b>"));
        assert!(html.contains("name=login_hint value=\"Ann@Gmail.com\""));
        assert!(!html.contains("name=password"), "no password for Google");
        assert!(html.contains("target=_blank"), "the sign-in opens in a tab of its own");
        // The name is optional.
        assert!(html.contains("name=label") && !html.contains("name=label maxlength=60 required"));
        assert!(html.contains("facultatif"));
        // Starting it sends the hint and the name chosen to the provider and the flow.
        let r = handle(
            &a,
            &req(
                "POST",
                "/connect/start",
                "provider=google&login_hint=ann%40gmail.com&label=Perso",
                ann(),
            ),
        );
        let loc = location(&r);
        assert!(
            loc.starts_with("https://accounts.google.com/o/oauth2/v2/auth?"),
            "{loc}"
        );
        assert!(loc.contains("login_hint=ann%40gmail.com"), "{loc}");
        let state = crate::util::form(loc.split_once('?').expect("query").1)["state"].clone();
        assert_eq!(a.flows.take(&state, "ann").expect("flow").label, "Perso");
        // English on request.
        assert!(detect_page(&a, "en", "ann@gmail.com").contains("Sign in with Google"));
    }

    #[test]
    fn microsoft_addresses_and_domains_with_microsoft_mail_exchangers_go_to_microsoft() {
        let a = app_with_net(&[], None);
        for e in ["ann@hotmail.fr", "ann@outlook.com", "ann@live.com", "ann@msn.com"] {
            let html = detect_page(&a, "", e);
            assert!(html.contains("Se connecter avec Microsoft"), "{e}");
            assert!(html.contains(&format!("name=login_hint value=\"{e}\"")));
        }
        let ms = app_with_net(&["example-org.mail.protection.outlook.com."], None);
        assert!(detect_page(&ms, "", "ann@example.org").contains("Se connecter avec Microsoft"));
        let ws = app_with_net(&["aspmx.l.google.com."], None);
        assert!(detect_page(&ws, "", "ann@example.org").contains("Se connecter avec Google"));
        let loc = location(&handle(
            &ms,
            &req(
                "POST",
                "/connect/start",
                "provider=microsoft&login_hint=ann%40example.org",
                ann(),
            ),
        ));
        assert!(loc.contains("login_hint=ann%40example.org") && loc.contains("login.microsoftonline.com"));
    }

    #[test]
    fn another_provider_gets_a_password_field_and_its_servers_filled_in() {
        let a = app_with_net(
            &["mx1.example.net"],
            Some(include_str!("../tests/fixtures/autoconfig.xml")),
        );
        let html = detect_page(&a, "", "ann@example.org");
        assert!(
            html.contains("type=password")
                && html.contains("mot de passe d'application si la validation en deux étapes est active")
        );
        assert!(
            html.contains("name=imap_host value=\"imap.example.org\"")
                && html.contains("name=smtp_host value=\"smtp.example.org\"")
        );
        assert!(html.contains("name=smtp_port") && html.contains("value=\"465\""));
        assert!(html.contains("<details class=adv><summary>Réglages avancés"), "folded");
        assert!(!html.contains("Se connecter avec"), "no sign-in button");
        assert!(html.contains("name=user value=\"ann@example.org\""));
        // A known provider needs no autoconfig.
        let known = detect_page(&a, "", "ann@mailbox.org");
        assert!(known.contains("name=imap_host value=\"imap.mailbox.org\""));
        // Nothing found: the settings are shown open, with a warning, and a mailbox is never made without being tried.
        let none = app_with_net(&["mx1.example.net"], None);
        let html = detect_page(&none, "", "ann@example.net");
        assert!(html.contains("<details class=adv open>") && html.contains("n'ont pas été trouvés"));
        // English.
        assert!(
            detect_page(&a, "en", "ann@example.org").contains("application password if two-step verification is on")
        );
    }

    #[test]
    fn a_bad_or_known_address_is_refused_before_anything_is_looked_up() {
        let a = app_with_net(&[], None);
        put(&a, "ann", "Home", "ann@example.org");
        for (form, want) in [
            ("email=", "ne semble pas valide"),
            ("email=ann", "ne semble pas valide"),
            ("email=ann%40example.org", "déjà ajoutée"),
            ("email=ANN%40Example.org", "déjà ajoutée"),
        ] {
            let r = handle(&a, &req("POST", "/accounts/detect", form, ann()));
            assert_eq!(r.status, 302, "{form}");
            assert!(crate::util::percent_decode(&location(&r)).contains(want), "{form}");
        }
    }

    #[test]
    fn a_mailbox_without_a_name_is_named_by_its_address() {
        let f = |s: &str| crate::util::form(s);
        let a = account_from_form(Lang::Fr, "ann", &f("user=ann%40example.org&password=pw&label=")).expect("account");
        assert_eq!(
            (a.label.as_str(), a.user.as_str()),
            ("ann@example.org", "ann@example.org")
        );
        let a =
            account_from_form(Lang::Fr, "ann", &f("user=ann%40example.org&password=pw&label=Perso")).expect("account");
        assert_eq!(a.label, "Perso");
        for bad in [
            "user=ann%40example.org&password=",
            "user=ann&password=pw",
            "user=ann%40example.org&password=pw&imap_port=x",
            "user=ann%40example.org&password=pw&dav_url=http%3A%2F%2Fx.example.org",
        ] {
            assert!(account_from_form(Lang::Fr, "ann", &f(bad)).is_err(), "{bad}");
        }
    }

    #[test]
    fn deleting_a_mailbox_asks_for_a_real_confirmation() {
        let a = app();
        put(&a, "ann", "Home", "ann@example.org");
        let card = page(&a, "ann");
        assert!(card.contains("Supprimer") && card.contains("accounts/remove") && card.contains("Tester"));
        // The first button only leads to the question: nothing is deleted.
        let r = handle(&a, &req("POST", "/accounts/remove", "id=home", ann()));
        assert_eq!(r.status, 200);
        let html = body(&r);
        assert!(html.contains("Confirmer la suppression") && html.contains("Annuler") && html.contains("Home"));
        assert!(html.contains("name=confirm value=1") && html.contains("alertdialog"));
        assert!(a.store.account("ann", "home").is_some());
        // An empty or false confirmation does not count either way: only the second button's form deletes.
        assert!(handle(&a, &req("POST", "/accounts/remove", "id=home&other=1", ann())).status == 200);
        assert!(a.store.account("ann", "home").is_some());
        // Someone else cannot confirm it.
        handle(
            &a,
            &req(
                "POST",
                "/accounts/remove",
                "id=home&confirm=1",
                Origin::Ingress(Some("bob".into())),
            ),
        );
        assert!(a.store.account("ann", "home").is_some());
        // Confirmed: gone.
        let r = handle(&a, &req("POST", "/accounts/remove", "id=home&confirm=1", ann()));
        assert_eq!(r.status, 302);
        assert!(crate::util::percent_decode(&location(&r)).contains("Boîte supprimée"));
        assert!(a.store.account("ann", "home").is_none());
        // English.
        put(&a, "ann", "Home", "ann@example.org");
        let en = body(&handle(&a, &req_in("en", "POST", "/accounts/remove", "id=home", ann())));
        assert!(en.contains("Confirm deletion") && en.contains("Cancel"));
    }

    #[test]
    fn revoking_a_connection_asks_too() {
        let a = app();
        let cid = a.store.register_client("Claude", vec![]).expect("client");
        let (token, _) = a.store.issue("ann", &cid, Rights::all()).expect("issue");
        let conn = a.store.connections_of("ann", false).remove(0);
        let r = handle(
            &a,
            &req("POST", "/connections/revoke", &format!("id={}", conn.id), ann()),
        );
        assert!(body(&r).contains("Confirmer la révocation"));
        assert!(a.store.authenticate(&token).is_some());
    }

    #[test]
    fn a_mailbox_of_the_add_on_options_says_so_and_cannot_be_deleted() {
        let a = app();
        a.store
            .sync_seeds(&[Account {
                id: "work".into(),
                person: "ann".into(),
                label: "Work".into(),
                user: "ann@example.org".into(),
                password: "pw".into(),
                from_options: true,
                ..Default::default()
            }])
            .expect("seed");
        let html = page(&a, "ann");
        assert!(html.contains("Définie dans la configuration de l'add-on : modifiable là-bas"));
        assert!(!html.contains("accounts/remove") && !html.contains("Supprimer"));
        assert!(html.contains("Tester"));
        assert!(page_en(&a).contains("Defined in the add-on configuration: edit it there"));
        // Even a hand-made request does not delete it.
        let r = handle(&a, &req("POST", "/accounts/remove", "id=work&confirm=1", ann()));
        assert_eq!(r.status, 302);
        assert!(a.store.account("ann", "work").is_some());
    }

    fn page_en(a: &App) -> String {
        body(&handle(a, &req_in("en", "GET", "/", "", ann())))
    }

    #[test]
    fn a_mailbox_shows_its_name_address_kind_and_state() {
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
                    drive_notes: false,
                }),
                ..Default::default()
            })
            .expect("put");
        put(&a, "ann", "Plain", "plain@example.org");
        let html = page(&a, "ann");
        assert!(html.contains("À reconnecter") && html.contains("name=reconnect") && html.contains("Reconnecter"));
        assert_eq!(html.matches("badge bad").count(), 1);
        assert!(html.contains("<dd>Google</dd>") && html.contains("<dd>Mot de passe</dd>"));
        assert!(html.contains("badge ok\">OK"));
        assert!(html.contains("ann@example.org") && html.contains("plain@example.org"));
        assert!(
            !html.contains("rt-secret") && !html.contains("gsecret"),
            "no secret on the page"
        );
        // Reconnecting starts a flow for that mailbox only, on that address.
        let r = handle(
            &a,
            &req("POST", "/connect/start", "provider=google&reconnect=gmail", ann()),
        );
        assert!(location(&r).starts_with("https://accounts.google.com/"));
        assert!(location(&r).contains("login_hint=ann%40example.org"));
        let r = handle(
            &a,
            &req("POST", "/connect/start", "provider=google&reconnect=plain", ann()),
        );
        assert!(location(&r).contains("note=") && !location(&r).contains("accounts.google.com"));
    }

    #[test]
    fn the_test_button_shows_a_readable_result() {
        // A Google mailbox on a server where the sign-in is not set up: the test says so, in words.
        let a = app();
        a.store
            .put_account(Account {
                person: "ann".into(),
                label: "Gmail".into(),
                user: "ann@example.org".into(),
                oauth: Some(OAuthLink {
                    provider: "google".into(),
                    refresh_token: "rt".into(),
                    needs_reconnect: false,
                    drive_notes: false,
                }),
                ..Default::default()
            })
            .expect("put");
        let r = handle(&a, &req("POST", "/accounts/test", "id=gmail", ann()));
        assert_eq!(r.status, 200);
        let html = body(&r);
        assert!(html.contains("Test de « Gmail »") && html.contains("Échec") && html.contains("google_client_id"));
        let c = Check {
            mail: Ok(()),
            calendars: Err("down".into()),
            books: None,
        };
        assert_eq!(check_line(Lang::Fr, &c), "courrier OK ; agendas injoignables (down).");
        let ok = check_card(
            Lang::En,
            &Account {
                label: "A".into(),
                ..Default::default()
            },
            &Ok(Check {
                mail: Ok(()),
                calendars: Ok(2),
                books: Some(Ok(1)),
            }),
        );
        assert!(
            ok.contains("Mail: the login works.")
                && ok.contains("Calendars: 2 found.")
                && ok.contains("Address books: 1 found.")
        );
    }

    #[test]
    fn a_failed_addition_shows_the_form_again_without_the_password() {
        let a = app();
        // A server that cannot be reached (no such host name): the mailbox is not saved.
        let r = handle(
            &a,
            &req(
                "POST",
                "/accounts/add",
                "user=ann%40example.org&password=hunter2&imap_host=imap.invalid&imap_port=993&smtp_host=smtp.invalid&smtp_port=465",
                ann(),
            ),
        );
        assert_eq!(r.status, 200);
        let html = body(&r);
        assert!(html.contains("Boîte non ajoutée") && html.contains("name=imap_host value=\"imap.invalid\""));
        assert!(!html.contains("hunter2"), "the password is not sent back");
        assert!(a.store.accounts_of("ann").is_empty());
    }

    #[test]
    fn keys_and_invitations_are_shown_once() {
        let a = app();
        let r = handle(&a, &req("POST", "/invite", "", ann()));
        assert!(body(&r).contains("Code d&#39;invitation"));
        let r = handle(&a, &req("POST", "/keys/create", "name=script&area_mail=1&all=1", ann()));
        let html = body(&r);
        let key = html
            .split("<span class=code>")
            .nth(1)
            .and_then(|s| s.split('<').next())
            .expect("key")
            .to_string();
        assert_eq!(a.store.authenticate(&key).expect("valid").rights.areas, vec!["mail"]);
    }

    #[test]
    fn a_pasted_address_is_checked_before_anything_is_exchanged() {
        let a = app_with_clients();
        let paste = |text: &str, who: &str| {
            let r = handle(
                &a,
                &req_in(
                    "en",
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
        let r = handle(&a, &req("POST", "/connect/start", "provider=google", ann()));
        let state = crate::util::form(location(&r).split_once('?').expect("query").1)["state"].clone();
        let tab = format!("https://node.example.org:8796/connect/callback?state={state}&code=c");
        assert!(paste(&tab, "bob").contains("unknown or has expired"));
        assert!(
            a.flows.take(&state, "ann").is_some(),
            "bob did not use up ann's sign-in"
        );
        // In French by default.
        let fr = handle(&a, &req("POST", "/connect/paste", "url=", ann()));
        assert!(crate::util::percent_decode(&location(&fr)).contains("aucun code de connexion"));
    }

    #[test]
    fn starting_a_sign_in_redirects_to_the_provider_with_state_and_pkce() {
        let a = app_with_clients();
        let r = handle(&a, &req("POST", "/connect/start", "provider=google", ann()));
        assert_eq!(r.status, 302);
        let loc = location(&r);
        for want in [
            "https://accounts.google.com/o/oauth2/v2/auth?",
            "client_id=gid.apps.example",
            "code_challenge_method=S256",
            "state=",
            "code_challenge=",
            "access_type=offline",
        ] {
            assert!(loc.contains(want), "{want} in {loc}");
        }
        assert!(
            !loc.contains("gsecret") && !loc.contains("login_hint"),
            "no secret, and no hint when none was given"
        );
        let m = handle(&a, &req("POST", "/connect/start", "provider=microsoft", ann()));
        assert!(location(&m).starts_with("https://login.microsoftonline.com/common/oauth2/v2.0/authorize?"));
        assert!(!location(&m).contains("client_secret"));
        // A hint that is not an address is dropped.
        let bad = handle(
            &a,
            &req(
                "POST",
                "/connect/start",
                "provider=google&login_hint=x%26scope%3Dy",
                ann(),
            ),
        );
        assert!(!location(&bad).contains("login_hint"));
        // Unknown provider, or not set up: nothing is started.
        assert_eq!(
            handle(&a, &req("POST", "/connect/start", "provider=yahoo", ann())).status,
            400
        );
        let r = handle(&app(), &req("POST", "/connect/start", "provider=google", ann()));
        assert!(location(&r).contains("note=") && !location(&r).contains("accounts.google.com"));
    }

    #[test]
    fn the_meeting_notes_option_is_off_unless_ticked_and_is_google_only() {
        let a = app_with_clients();
        let start = |form: &str| location(&handle(&a, &req("POST", "/connect/start", form, ann())));
        let off = start("provider=google");
        assert!(
            !off.contains("drive.meet") && !off.contains("include_granted_scopes"),
            "{off}"
        );
        let on = start("provider=google&drive_notes=1");
        for want in [
            "auth%2Fdrive.meet.readonly",
            "include_granted_scopes=true",
            "https%3A%2F%2Fmail.google.com%2F",
            "auth%2Fcalendar",
            "auth%2Fcarddav",
        ] {
            assert!(on.contains(want), "{want} in {on}");
        }
        for not_ticked in ["drive_notes=0", "drive_notes=", "drive_notes=maybe"] {
            assert!(
                !start(&format!("provider=google&{not_ticked}")).contains("drive.meet"),
                "{not_ticked}"
            );
        }
        assert!(!start("provider=microsoft&drive_notes=1").contains("drive"));
        // The page offers it unticked for a Google address, and not at all for a Microsoft one.
        let html = detect_page(&a, "", "ann@gmail.com");
        assert!(html.contains("name=drive_notes value=1>"), "unticked by default");
        assert!(html.contains("Notes de réunion (Drive, lecture seule)"));
        assert!(!html.contains("drive_notes value=1 checked"));
        assert!(detect_page(&a, "en", "ann@gmail.com").contains("Meeting notes (Drive, read only)"));
        assert!(!detect_page(&a, "", "ann@outlook.com").contains("drive_notes"));
    }

    #[test]
    fn a_google_mailbox_can_turn_the_option_on_and_a_reconnection_keeps_it() {
        let a = app_with_clients();
        let google = |label: &str, user: &str, drive_notes: bool, needs_reconnect: bool| Account {
            person: "ann".into(),
            label: label.into(),
            user: user.into(),
            oauth: Some(OAuthLink {
                provider: "google".into(),
                refresh_token: "rt-secret".into(),
                needs_reconnect,
                drive_notes,
            }),
            ..Default::default()
        };
        a.store
            .put_account(google("Plain", "p@example.org", false, false))
            .expect("put");
        let html = page(&a, "ann");
        assert!(
            html.contains("Activer les notes de réunion (Drive)"),
            "offered to a mailbox that works"
        );
        assert!(html.contains("name=drive_notes value=1><button class=plain>"));
        assert!(!html.contains("Activées"));
        // On: shown, not offered again.
        a.store
            .put_account(google("Notes", "n@example.org", true, false))
            .expect("put");
        let html = page(&a, "ann");
        assert_eq!(
            html.matches("Activer les notes de réunion").count(),
            1,
            "only the mailbox without it"
        );
        assert!(html.contains("Activées (Drive, lecture seule)"));
        // To reconnect with it on: the reconnect form carries the box already ticked.
        a.store
            .put_account(google("Broken", "b@example.org", true, true))
            .expect("put");
        let html = page(&a, "ann");
        assert!(
            html.contains("name=drive_notes value=1 checked"),
            "kept on reconnection"
        );
        // Turning it on starts a flow for that mailbox only, with the Drive scope added to the others.
        let r = handle(
            &a,
            &req(
                "POST",
                "/connect/start",
                "provider=google&reconnect=plain&drive_notes=1",
                ann(),
            ),
        );
        let loc = location(&r);
        assert!(
            loc.contains("login_hint=p%40example.org") && loc.contains("auth%2Fdrive.meet.readonly"),
            "{loc}"
        );
        assert!(loc.contains("auth%2Fcalendar") && loc.contains("include_granted_scopes=true"));
        assert!(!html.contains("rt-secret"));
    }

    #[test]
    fn without_provider_keys_the_step_says_what_to_fill_in() {
        let a = app();
        let html = detect_page(&a, "", "ann@gmail.com");
        assert!(html.contains("google_client_id") && !html.contains("Se connecter avec Google"));
        assert!(
            page(&a, "ann").contains("http://localhost/connect/callback"),
            "the address to declare is shown"
        );
    }

    #[test]
    fn a_form_without_the_page_headers_is_refused() {
        let a = app();
        let mut r = req("POST", "/invite", "", ann());
        r.headers.clear();
        assert_eq!(handle(&a, &r).status, 403);
    }
    // ---- access keys: lifetime, expiry date, renewal ----

    fn make_key(a: &App, who: Origin, form: &str) -> (String, Resp) {
        let r = handle(a, &req("POST", "/keys/create", form, who));
        let key = body(&r)
            .split("<span class=code>")
            .nth(1)
            .and_then(|t| t.split('<').next())
            .unwrap_or("")
            .to_string();
        (key, r)
    }

    const KEY_FORM: &str = "name=script&level=full&area_mail=1&area_calendar=1&area_contacts=1&all=1";

    #[test]
    fn the_key_form_offers_30_90_180_and_365_days_with_180_chosen_in_both_languages() {
        let a = app();
        for (lang, labels, label) in [
            (
                "",
                ["30 jours", "90 jours", "180 jours", "1 an (365 jours)"],
                "Durée de validité",
            ),
            (
                "en",
                ["30 days", "90 days", "180 days", "1 year (365 days)"],
                "Lifetime",
            ),
        ] {
            let html = body(&handle(&a, &req_in(lang, "GET", "/", "", ann())));
            let form = html.split("name=days").nth(1).expect("the lifetime of the key");
            let select = form.split("</select>").next().expect("select");
            assert!(html.contains(label), "{lang}");
            for (value, text) in [30, 90, 180, 365].iter().zip(labels) {
                assert!(
                    select.contains(&format!("<option value={value}")) && select.contains(text),
                    "{lang} {value}"
                );
            }
            assert!(
                select.contains("<option value=180 selected>"),
                "{lang}: 180 days by default"
            );
            assert_eq!(select.matches(" selected").count(), 1);
        }
    }

    #[test]
    fn a_key_made_with_each_lifetime_expires_then_and_a_bad_lifetime_makes_no_key() {
        let a = app();
        for days in [30, 90, 180, 365] {
            let (key, _) = make_key(&a, ann(), &format!("{KEY_FORM}&days={days}"));
            let c = a.store.authenticate(&key).expect("valid");
            let left = a.store.key_expires(&c.id).expect("expiry") - now();
            assert!((left - days * 86_400).abs() <= 5, "{days}");
        }
        // No lifetime in the form (an old page): the default, 180 days.
        let (key, _) = make_key(&a, ann(), KEY_FORM);
        let c = a.store.authenticate(&key).expect("valid");
        assert!((a.store.key_expires(&c.id).expect("expiry") - now() - 180 * 86_400).abs() <= 5);
        let n = a.store.connections_of("ann", false).len();
        for bad in ["45", "0", "-5", "999", "abc"] {
            let (key, r) = make_key(&a, ann(), &format!("{KEY_FORM}&days={bad}"));
            assert!(key.is_empty(), "{bad}");
            assert_eq!(r.status, 302, "{bad}");
            assert!(
                crate::util::percent_decode(&location(&r)).contains("Durée de validité inconnue"),
                "{bad}"
            );
        }
        assert_eq!(a.store.connections_of("ann", false).len(), n, "no key was made");
    }

    #[test]
    fn the_page_shows_the_expiry_of_a_key_warns_under_14_days_and_keeps_an_expired_key_to_renew() {
        let a = app();
        let (key, r) = make_key(&a, ann(), &format!("{KEY_FORM}&days=90"));
        // The page that shows the key says until when it is good.
        let shown = body(&r);
        assert!(
            shown.contains("Valable 90 jours, jusqu&#39;au") || shown.contains("Valable 90 jours, jusqu'au"),
            "{shown}"
        );
        let id = a.store.authenticate(&key).expect("valid").id;
        let exp = a.store.key_expires(&id).expect("expiry");
        let when = chrono::DateTime::from_timestamp(exp, 0)
            .expect("t")
            .format("%Y-%m-%d %H:%M UTC")
            .to_string();
        // Far from the expiry: the date and the number of days, no warning.
        let html = page(&a, "ann");
        assert!(
            html.contains("Expire le") && html.contains(&when) && html.contains("dans 90 jours"),
            "{html}"
        );
        assert!(!html.contains("Expire bientôt") && !html.contains(">Expirée<"));
        assert!(html.contains("action=\"/connections/renew\"") || html.contains("action=connections/renew"));
        assert!(html.contains("Renouveler"));
        // The English page, same facts.
        let en = page_en(&a);
        assert!(en.contains("Expires on") && en.contains(&when) && en.contains("in 90 days") && en.contains("Renew"));
        // Under 14 days: the warning, in both languages.
        a.store.set_key_expiry_for_test(&id, now() + 13 * 86_400);
        assert!(page(&a, "ann").contains("Expire bientôt") && page_en(&a).contains("Expires soon"));
        a.store.set_key_expiry_for_test(&id, now() + 15 * 86_400);
        assert!(!page(&a, "ann").contains("Expire bientôt"));
        // Expired: refused, but the connection is on the page, marked, with its Renew button and its Revoke button.
        a.store.set_key_expiry_for_test(&id, now() - 60);
        assert!(a.store.authenticate(&key).is_none());
        let html = page(&a, "ann");
        assert!(
            html.contains("Expirée le")
                && html.contains(">Expirée<")
                && html.contains("Renouveler")
                && html.contains("Révoquer")
        );
        let en = page_en(&a);
        assert!(en.contains("Expired on") && en.contains(">Expired<") && en.contains("Renew") && en.contains("Revoke"));
        assert!(html.contains(&format!("value=\"{id}\"")));
    }

    #[test]
    fn renewing_a_key_pushes_back_the_expiry_of_the_same_key_which_works_before_and_after() {
        let a = app();
        let (key, _) = make_key(&a, ann(), &format!("{KEY_FORM}&days=30"));
        let id = a.store.authenticate(&key).expect("works before").id;
        let before = a.store.key_expires(&id).expect("expiry");
        // The lifetime chosen on the card is the new one, counted from today.
        let r = handle(
            &a,
            &req("POST", "/connections/renew", &format!("id={id}&days=365"), ann()),
        );
        assert_eq!(r.status, 302);
        assert!(
            crate::util::percent_decode(&location(&r)).contains("Clé renouvelée jusqu'au"),
            "{}",
            location(&r)
        );
        let after = a.store.key_expires(&id).expect("expiry");
        assert!(after > before && (after - now() - 365 * 86_400).abs() <= 5);
        assert_eq!(
            a.store.authenticate(&key).expect("works after").id,
            id,
            "the same value of the key"
        );
        // English message; no lifetime in the form: the one of the key.
        let r = handle(
            &a,
            &req_in("en", "POST", "/connections/renew", &format!("id={id}"), ann()),
        );
        assert!(
            crate::util::percent_decode(&location(&r)).contains("Key renewed until"),
            "{}",
            location(&r)
        );
        // An expired key comes back by the same action.
        a.store.set_key_expiry_for_test(&id, now() - 5);
        assert!(a.store.authenticate(&key).is_none());
        handle(
            &a,
            &req("POST", "/connections/renew", &format!("id={id}&days=90"), ann()),
        );
        assert!(a.store.authenticate(&key).is_some());
        // An unknown lifetime changes nothing.
        let at = a.store.key_expires(&id);
        let r = handle(
            &a,
            &req("POST", "/connections/renew", &format!("id={id}&days=45"), ann()),
        );
        assert!(crate::util::percent_decode(&location(&r)).contains("Durée de validité inconnue"));
        assert_eq!(a.store.key_expires(&id), at);
    }

    #[test]
    fn renewing_is_refused_to_another_person_to_a_cross_site_request_and_for_a_connection_that_is_not_a_key() {
        let a = app();
        let (key, _) = make_key(&a, ann(), &format!("{KEY_FORM}&days=30"));
        let id = a.store.authenticate(&key).expect("works").id;
        let at = a.store.key_expires(&id);
        // Bob is not an administrator: Ann's key is unknown to him, and nothing changes.
        let bob = Origin::Ingress(Some("bob".into()));
        let r = handle(
            &a,
            &req("POST", "/connections/renew", &format!("id={id}&days=365"), bob),
        );
        assert!(
            crate::util::percent_decode(&location(&r)).contains("Connexion inconnue"),
            "{}",
            location(&r)
        );
        assert_eq!(a.store.key_expires(&id), at);
        // A request that did not come from the page.
        let mut cross = req("POST", "/connections/renew", &format!("id={id}&days=365"), ann());
        cross.headers.insert("sec-fetch-site".into(), "cross-site".into());
        assert_eq!(handle(&a, &cross).status, 403);
        assert_eq!(a.store.key_expires(&id), at);
        // The public address never reaches the page.
        let public = req(
            "POST",
            "/connections/renew",
            &format!("id={id}&days=365"),
            Origin::Public,
        );
        assert_eq!(handle(&a, &public).status, 404);
        assert_eq!(a.store.key_expires(&id), at);
        // A connection of an assistant that signed in is not renewed.
        let cid = a.store.register_client("Claude", vec![]).expect("client");
        a.store.issue("ann", &cid, Rights::all()).expect("issue");
        let other = a
            .store
            .connections_of("ann", false)
            .into_iter()
            .find(|c| !c.is_key())
            .expect("c");
        let r = handle(
            &a,
            &req("POST", "/connections/renew", &format!("id={}&days=90", other.id), ann()),
        );
        assert!(
            crate::util::percent_decode(&location(&r)).contains("Seule une clé"),
            "{}",
            location(&r)
        );
        // The form of the page keeps the prefix under Home Assistant ingress.
        let mut g = req("GET", "/", "", ann());
        g.headers
            .insert("x-ingress-path".into(), "/api/hassio_ingress/TOKEN".into());
        assert!(body(&handle(&a, &g)).contains("action=\"/api/hassio_ingress/TOKEN/connections/renew\""));
    }
}
