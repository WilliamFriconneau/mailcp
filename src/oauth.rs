//! OAuth 2.1 for remote MCP clients (Claude on the web and its apps), which call the server from their own
//! infrastructure and need a public address.
//!
//! - Discovery: `/.well-known/oauth-protected-resource` and `/.well-known/oauth-authorization-server`; a 401 on
//!   `/mcp` points to them.
//! - Registration (RFC 7591): only redirect addresses of known clients.
//! - Authorization: on the public address the person signs in with their account ([`crate::signin`]) when it is set up,
//!   else types an invitation code made on the page, and the consent page opens; on the private door the tailnet
//!   login opens it directly. The person chooses what the connection may do: which
//!   areas, read-only or not, which mailboxes. Everything is allowed by default (the assistant allows or refuses each
//!   tool on its side); restricting is possible in the advanced settings of the page.
//! - Token: authorization code with PKCE S256, then refresh tokens that rotate.

use crate::app::{App, Consent};
use crate::http::{Origin, Req, Resp};
use crate::i18n::Lang;
use crate::state::{ACCESS_TTL, AuditEntry, CODE_TTL, Code, now};
use crate::util::{self, html_escape, percent_encode, sha256_hex};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

/// Redirect addresses accepted by default: the callbacks of Claude, ChatGPT and Le Chat.
const REDIRECTS: [&str; 4] = [
    "https://claude.ai/api/mcp/auth_callback",
    "https://claude.com/api/mcp/auth_callback",
    "https://chatgpt.com/connector_platform_oauth_redirect",
    "https://callback.mistral.ai/v1/integrations_auth/oauth2_callback",
];
const CHATGPT_PREFIX: &str = "https://chatgpt.com/connector/oauth/";
const CONSENT_TTL: i64 = 600;

fn redirect_allowed(app: &App, uri: &str) -> bool {
    if REDIRECTS.contains(&uri) || app.cfg.extra_redirects.iter().any(|r| r == uri) {
        return true;
    }
    if let Some(id) = uri.strip_prefix(CHATGPT_PREFIX) {
        return (1..=128).contains(&id.len())
            && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
    }
    // A program on the same machine as the person (a command-line assistant): a loopback address, any port.
    for host in ["http://localhost:", "http://127.0.0.1:", "http://[::1]:"] {
        if let Some(rest) = uri.strip_prefix(host) {
            let (port, path) = rest.split_once('/').unwrap_or((rest, ""));
            return !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) && !path.contains("..");
        }
    }
    false
}

fn oauth_error(status: u16, code: &str, desc: &str) -> Resp {
    Resp::json(status, &json!({"error": code, "error_description": desc}))
}

fn public(app: &App, req: &Req) -> String {
    app.cfg.public_url_for(req.host())
}

pub fn protected_resource(app: &App, req: &Req, person: Option<&str>) -> Resp {
    let suffix = person.map(|p| format!("/{}", p.to_lowercase())).unwrap_or_default();
    Resp::json(
        200,
        &json!({"resource": format!("{}/mcp{suffix}", public(app, req)), "authorization_servers": [public(app, req)],
                "bearer_methods_supported": ["header"], "scopes_supported": ["mail"]}),
    )
}

pub fn authorization_server(app: &App, req: &Req) -> Resp {
    let p = public(app, req);
    Resp::json(
        200,
        &json!({"issuer": p,
                // Every authorization response, an error included, carries `iss` (RFC 9207).
                "authorization_response_iss_parameter_supported": true,
                "authorization_endpoint": format!("{p}/oauth/authorize"),
                "token_endpoint": format!("{p}/oauth/token"),
                "registration_endpoint": format!("{p}/oauth/register"),
                "response_types_supported": ["code"],
                "grant_types_supported": ["authorization_code", "refresh_token"],
                "code_challenge_methods_supported": ["S256"],
                "token_endpoint_auth_methods_supported": ["none"],
                "scopes_supported": ["mail"]}),
    )
}

pub fn register(app: &App, req: &Req) -> Resp {
    if req.method != "POST" {
        return Resp::empty(405);
    }
    if !app.limits.hit(&format!("register:{}", req.ip), 5, 60) {
        return oauth_error(429, "slow_down", "too many registrations");
    }
    let Some(body) = req.json() else {
        return oauth_error(400, "invalid_client_metadata", "a JSON body is expected");
    };
    let uris: Vec<String> = body["redirect_uris"]
        .as_array()
        .map(|a| a.iter().filter_map(Value::as_str).map(str::to_string).collect())
        .unwrap_or_default();
    if uris.is_empty() || uris.len() > 5 {
        return oauth_error(
            400,
            "invalid_redirect_uri",
            "one to five redirect addresses are expected",
        );
    }
    if let Some(bad) = uris.iter().find(|u| !redirect_allowed(app, u)) {
        return oauth_error(
            400,
            "invalid_redirect_uri",
            &format!("this redirect address is not accepted: {bad}"),
        );
    }
    let clean = util::clean_name(body["client_name"].as_str().unwrap_or(""), 80);
    let name = if clean.is_empty() { "MCP client" } else { clean.as_str() };
    match app.store.register_client(name, uris.clone()) {
        Ok(id) => Resp::json(
            201,
            &json!({"client_id": id, "client_name": name, "redirect_uris": uris,
                    "grant_types": ["authorization_code", "refresh_token"], "response_types": ["code"],
                    "token_endpoint_auth_method": "none"}),
        ),
        Err(e) => oauth_error(400, "invalid_client_metadata", &e),
    }
}

// ---- the consent page ----

fn page(l: Lang, title: &str, body: &str) -> Resp {
    Resp::html(200, crate::web::shell(l, title, body)).with("Vary", "Accept-Language")
}

/// The consent page: its form may go to this server and, through the redirect that follows, to the return
/// address of the client (a loopback address included).
fn consent_resp_for(l: Lang, redirect: &str, title: &str, body: &str) -> Resp {
    let sources = match origin_of(redirect) {
        Some(o) => format!("'self' {o}"),
        None => "'self'".to_string(),
    };
    page(l, title, body).with_form_action(&sources)
}

fn error_page(l: Lang, status: u16, message: &str) -> Resp {
    let title = l.t("Connexion impossible", "Cannot connect");
    let mut r = Resp::html(
        status,
        crate::web::shell(l, title, &format!("<h1>{title}</h1><p>{}</p>", html_escape(message))),
    )
    .with("Vary", "Accept-Language");
    r.status = status;
    r
}

/// The approval page is too old, or the server restarted since it was shown: nothing is lost, the assistant asks again.
fn expired_page(l: Lang) -> Resp {
    let title = l.t("Demande expirée", "Request expired");
    Resp::html(
        400,
        crate::web::shell(
            l,
            title,
            &format!(
                "<h1>{title}</h1><div class=who><p>{}</p><p class=hint>{}</p></div>",
                l.t(
                    "La demande a expiré, relancez la connexion depuis votre assistant.",
                    "The request has expired: start the connection again from your assistant.",
                ),
                l.t(
                    "Cela arrive quand la page est restée ouverte longtemps ou que le serveur a redémarré. Rien n'a été autorisé.",
                    "This happens when the page stayed open for a long time or the server restarted. Nothing was allowed.",
                ),
            ),
        ),
    )
    .with("Vary", "Accept-Language")
}

/// The fields of the authorization request that travel with the page.
const FIELDS: [&str; 7] = [
    "response_type",
    "client_id",
    "redirect_uri",
    "state",
    "code_challenge",
    "code_challenge_method",
    "resource",
];

fn digest(q: &std::collections::HashMap<String, String>) -> String {
    sha256_hex(
        &FIELDS
            .iter()
            .map(|k| q.get(*k).map(String::as_str).unwrap_or(""))
            .collect::<Vec<_>>()
            .join("\n"),
    )
}

pub fn same_origin(req: &Req) -> bool {
    match req.header("sec-fetch-site") {
        "same-origin" | "none" => return true,
        "" => {}
        _ => return false,
    }
    let origin = req.header("origin");
    let host = if req.header("x-forwarded-host").is_empty() {
        req.header("host")
    } else {
        req.header("x-forwarded-host")
    };
    !origin.is_empty() && origin.split("://").nth(1).is_some_and(|o| o == host)
}

pub fn authorize(app: &App, req: &Req) -> Resp {
    let q = if req.method == "POST" {
        req.form()
    } else {
        req.query.clone()
    };
    let get = |k: &str| q.get(k).map(String::as_str).unwrap_or("");
    let l = Lang::of(req);
    // An address that cannot be trusted is never redirected to: an error page instead.
    let Some(client) = app.store.client(get("client_id")) else {
        return error_page(
            l,
            400,
            l.t(
                "Cette demande de connexion n'est pas valide : client inconnu. Recommencez depuis votre assistant.",
                "This connection request is not valid: unknown client. Start again from your assistant.",
            ),
        );
    };
    let redirect = get("redirect_uri");
    if !client.redirect_uris.iter().any(|u| u == redirect) {
        return error_page(
            l,
            400,
            l.t(
                "Cette demande de connexion n'est pas valide : adresse de retour inconnue.",
                "This connection request is not valid: unknown return address.",
            ),
        );
    }
    let back = |extra: &str| send_back(redirect, get("state"), &public(app, req), extra);
    if get("response_type") != "code" || get("code_challenge_method") != "S256" || get("code_challenge").len() < 43 {
        return back("error=invalid_request");
    }
    let bind = digest(&q);
    let now_t = now();
    let ip_key = format!("invite:{}", req.ip);

    // Who is approving: a tailnet login, or an invitation code typed on the public page.
    let tailnet_person = match &req.origin {
        Origin::Tailnet(Some(_)) => match app.person_of(req) {
            Some(p) => Some(p),
            None => {
                return error_page(
                    l,
                    403,
                    l.t(
                        "Cet identifiant Tailscale n'est pas autorisé à connecter un assistant.",
                        "This Tailscale login is not allowed to connect an assistant.",
                    ),
                );
            }
        },
        Origin::Tailnet(None) => {
            return error_page(
                l,
                403,
                l.t(
                    "L'identité de ce visiteur n'est pas connue.",
                    "The identity of this visitor is not known.",
                ),
            );
        }
        _ => None,
    };

    // The second step: the consent page was submitted.
    if let Some(nonce) = q.get("nonce") {
        if !same_origin(req) {
            return error_page(
                l,
                403,
                l.t(
                    "Cette autorisation ne vient pas de la page de consentement.",
                    "This approval did not come from the consent page.",
                ),
            );
        }
        let person = {
            let mut m = app.consents.lock().unwrap_or_else(|e| e.into_inner());
            // A page shown before a restart: its record was kept, and is read again.
            if !m.contains_key(nonce.as_str())
                && let Some(kept) = app.store.consent(nonce)
            {
                m.insert(
                    nonce.clone(),
                    Consent {
                        person: kept.person,
                        expires: kept.expires,
                        digest: kept.digest,
                        approved: None,
                    },
                );
            }
            match m.get(nonce.as_str()) {
                Some(c) if c.expires > now_t && c.digest == bind => {
                    if let Some(location) = &c.approved {
                        // Already approved: the browser lost the first redirect (sent again, not a new code).
                        return Resp::redirect(location);
                    }
                    c.person.clone()
                }
                Some(_) => {
                    m.remove(nonce.as_str());
                    app.store.drop_consent(nonce);
                    return expired_page(l);
                }
                // Unknown: the page is too old (more than ten minutes) or never existed.
                None => return expired_page(l),
            }
        };
        if get("decision") != "allow" {
            app.store.drop_consent(nonce);
            app.consents
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(nonce.as_str());
            return back("error=access_denied");
        }
        let rights = match crate::web::rights_from_form(l, &q, &app.store.accounts_of(&person)) {
            Ok(r) => r,
            Err(e) => {
                return consent_page(
                    app,
                    l,
                    &person,
                    &client.name,
                    &q,
                    nonce,
                    Some((
                        format!("<div class=\"note err\" role=alert>{}</div>", html_escape(&e)),
                        crate::web::Choice::from_form(&q, &app.store.accounts_of(&person)),
                    )),
                );
            }
        };
        let code = util::token();
        let stored = app.store.put_code(
            &code,
            Code {
                client_id: get("client_id").to_string(),
                person: person.clone(),
                redirect_uri: redirect.to_string(),
                challenge: get("code_challenge").to_string(),
                expires: now_t + CODE_TTL,
                rights: rights.clone(),
            },
        );
        if stored.is_err() {
            return error_page(
                l,
                500,
                l.t(
                    "L'autorisation n'a pas pu être enregistrée.",
                    "The approval could not be saved.",
                ),
            );
        }
        let sent = back(&format!("code={code}"));
        if let Some(c) = app
            .consents
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get_mut(nonce.as_str())
        {
            c.approved = sent
                .headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("location"))
                .map(|(_, v)| v.clone());
        }
        app.store.drop_consent(nonce);
        eprintln!(
            "approved: {} for {person} ({})",
            util::clean_name(&client.name, 80),
            rights.summary()
        );
        return sent;
    }

    // The first step: who is asking. A connector added with /mcp/<person> is for that person only.
    let wrong = |p: &str| wrong_person(l, &public(app, req), get("resource"), p);
    if let Some(r) = tailnet_person.as_deref().and_then(wrong) {
        return r;
    }
    let person = if let Some(p) = tailnet_person {
        p
    } else if req.method == "POST" && q.contains_key("invite") {
        if app.limits.blocked(&ip_key, 10, 900) {
            return error_page(
                l,
                429,
                l.t(
                    "Trop de codes erronés. Réessayez dans un quart d'heure.",
                    "Too many wrong codes. Try again in a quarter of an hour.",
                ),
            );
        }
        // Looked at before it is used up: a code for someone else stays good.
        if let Some(r) = app.store.invite_person(get("invite")).as_deref().and_then(wrong) {
            return r;
        }
        match app.store.invite_take(get("invite")) {
            Ok(Some(p)) => p,
            _ => {
                app.limits.hit(&ip_key, 10, 900);
                return invite_form(
                    l,
                    &client.name,
                    &q,
                    &format!(
                        "<div class=\"note err\">{}</div>",
                        l.t(
                            "Ce code n'est pas valide, ou il a déjà servi.",
                            "This code is not valid, or it was already used."
                        )
                    ),
                );
            }
        }
    } else if req.method == "GET" && crate::signin::enabled(&app.cfg) && get("idp") != "invite" {
        return start_signin(app, req, l, &client.name, &q);
    } else {
        return invite_form(l, &client.name, &q, "");
    };
    open_consent(app, l, &person, &client.name, &q)
}

fn send_back(redirect: &str, state: &str, issuer: &str, extra: &str) -> Resp {
    let sep = if redirect.contains('?') { '&' } else { '?' };
    Resp::redirect(&format!(
        "{redirect}{sep}{extra}&state={}&iss={}",
        percent_encode(state),
        percent_encode(issuer)
    ))
}

/// The refusal of an approval by `person` for a connector added with the address of someone else.
fn wrong_person(l: Lang, public: &str, resource: &str, person: &str) -> Option<Resp> {
    let wanted = resource
        .strip_prefix(&format!("{public}/mcp/"))?
        .trim_end_matches('/')
        .to_lowercase();
    (wanted != person).then(|| {
        error_page(
            l,
            403,
            &crate::tr!(
                l,
                "Ce connecteur est pour {wanted}, et cette autorisation est pour {person}. Ajoutez le connecteur avec votre propre adresse.",
                "This connector is for {wanted}, and this approval is for {person}. Add the connector with your own address.",
            ),
        )
    })
}

fn start_signin(app: &App, req: &Req, l: Lang, client: &str, q: &std::collections::HashMap<String, String>) -> Resp {
    if !app.limits.hit(&format!("signin:{}", req.ip), 20, 60) {
        return error_page(
            l,
            429,
            l.t(
                "Trop d'essais, patientez une minute.",
                "Too many attempts, wait a minute.",
            ),
        );
    }
    let request = FIELDS
        .iter()
        .filter_map(|k| q.get(*k).map(|v| (k.to_string(), v.clone())))
        .collect();
    match app.signins.start(&app.cfg, &public(app, req), client, request) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("sign-in not started: {e}");
            invite_form(
                l,
                client,
                q,
                &format!(
                    "<div class=\"note err\">{}</div>",
                    l.t(
                        "La connexion par compte est indisponible pour le moment.",
                        "Signing in with an account is not available right now."
                    )
                ),
            )
        }
    }
}

/// The return from the sign-in provider: the consent page for a listed account.
pub fn signed_in(app: &App, req: &Req) -> Resp {
    use crate::signin::Outcome;
    if req.method != "GET" {
        return Resp::empty(405);
    }
    let l = Lang::of(req);
    let expired = || expired_page(l);
    let resp = match app.signins.finish(&app.cfg, req) {
        Outcome::Expired => expired(),
        Outcome::Failed(e) => {
            eprintln!("sign-in failed: {e}");
            error_page(
                l,
                502,
                l.t(
                    "La connexion par compte a échoué. Relancez la connexion depuis votre assistant.",
                    "Signing in failed. Start the connection again from your assistant.",
                ),
            )
        }
        Outcome::Refused { request } => {
            let get = |k: &str| request.get(k).map(String::as_str).unwrap_or("");
            match app.store.client(get("client_id")) {
                Some(c) if c.redirect_uris.iter().any(|u| u == get("redirect_uri")) => send_back(
                    get("redirect_uri"),
                    get("state"),
                    &public(app, req),
                    "error=access_denied",
                ),
                _ => expired(),
            }
        }
        Outcome::NotAllowed { subject, request } => {
            let subject = util::clean_name(&subject, 80);
            eprintln!("sign-in refused: account {subject} is not listed in oidc_people");
            let title = l.t("Compte non autorisé", "Account not allowed");
            let again = FIELDS
                .iter()
                .filter_map(|k| request.get(*k).map(|v| format!("{k}={}", percent_encode(v))))
                .collect::<Vec<_>>()
                .join("&");
            let mut r = Resp::html(
                403,
                crate::web::shell(
                    l,
                    title,
                    &format!(
                        "<h1>{title}</h1><p>{}</p><p class=hint>{} <code>{}</code></p><p><a href=\"/oauth/authorize?{}\">{}</a></p>",
                        l.t(
                            "Ce compte existe, mais il n'est pas autorisé sur ce serveur.",
                            "This account exists, but it is not allowed on this server."
                        ),
                        l.t("Identifiant du compte :", "Account identifier:"),
                        html_escape(&subject),
                        html_escape(&format!("{again}&idp=invite")),
                        l.t("Utiliser un code d'invitation", "Use an invitation code"),
                    ),
                ),
            )
            .with("Vary", "Accept-Language");
            r.status = 403;
            r
        }
        Outcome::Person { person, request } => {
            let get = |k: &str| request.get(k).map(String::as_str).unwrap_or("");
            match app.store.client(get("client_id")) {
                Some(c) if c.redirect_uris.iter().any(|u| u == get("redirect_uri")) => {
                    wrong_person(l, &public(app, req), get("resource"), &person)
                        .unwrap_or_else(|| open_consent(app, l, &person, &c.name, &request))
                }
                _ => expired(),
            }
        }
    };
    crate::signin::clear_cookie(resp)
}

/// Records what is about to be shown, and shows the consent page.
fn open_consent(app: &App, l: Lang, person: &str, client: &str, q: &std::collections::HashMap<String, String>) -> Resp {
    let bind = digest(q);
    let now_t = now();
    let nonce = util::token();
    {
        let mut m = app.consents.lock().unwrap_or_else(|e| e.into_inner());
        m.retain(|_, c| c.expires > now_t);
        if m.len() >= 500 {
            return error_page(
                l,
                429,
                l.t(
                    "Trop d'autorisations en attente, réessayez plus tard.",
                    "Too many pending approvals, try again later.",
                ),
            );
        }
        // Kept in the state too, so that a restart while the page is open does not lose it.
        let _ = app.store.put_consent(
            &nonce,
            crate::state::StoredConsent {
                person: person.to_string(),
                expires: now_t + CONSENT_TTL,
                digest: bind.clone(),
            },
        );
        m.insert(
            nonce.clone(),
            Consent {
                person: person.to_string(),
                expires: now_t + CONSENT_TTL,
                digest: bind,
                approved: None,
            },
        );
    }
    consent_page(app, l, person, client, q, &nonce, None)
}

fn hidden(q: &std::collections::HashMap<String, String>) -> String {
    FIELDS
        .iter()
        .map(|k| {
            format!(
                "<input type=hidden name={k} value=\"{}\">",
                html_escape(q.get(*k).map(String::as_str).unwrap_or(""))
            )
        })
        .collect()
}

fn invite_form(l: Lang, client: &str, q: &std::collections::HashMap<String, String>, note: &str) -> Resp {
    page(
        l,
        l.t("Connexion", "Connect"),
        &format!(
            "<h1>{}</h1><p>{}</p>{note}\
             <form method=post>{}<label for=invite>{}</label><input id=invite name=invite type=text autocomplete=off autofocus placeholder=\"XXXXX-XXXXX\">\
             <div class=actions><button>{}</button></div></form>",
            crate::tr!(l, "Connecter {}", "Connect {}", html_escape(client)),
            l.t(
                "Saisissez le code d'invitation créé sur la page de ce serveur (valable une heure, une seule fois).",
                "Type the invitation code made on the page of this server (it is good for an hour and once).",
            ),
            hidden(q),
            l.t("Code d'invitation", "Invitation code"),
            l.t("Continuer", "Continue"),
        ),
    )
}

/// The origin (scheme, host, port) of a return address, for the form-action of the consent page: after the
/// form is sent the browser is redirected there, and form-action also governs that redirect. `None` when the
/// address is not a plain http(s) origin.
fn origin_of(uri: &str) -> Option<String> {
    let (scheme, rest) = uri.split_once("://")?;
    if scheme != "https" && scheme != "http" {
        return None;
    }
    let host = rest.split(['/', '?', '#']).next().unwrap_or("");
    let ok = !host.is_empty()
        && !host.contains('@')
        && host.bytes().all(|b| b.is_ascii_alphanumeric() || b".-:[]".contains(&b));
    ok.then(|| format!("{scheme}://{host}"))
}

/// The consent page: who asks, what they would be allowed to do (every tool, every area by default, mailboxes to
/// choose), and two buttons. The level, the zones and the mailboxes are the same form as on the page of the owner.
fn consent_page(
    app: &App,
    l: Lang,
    person: &str,
    client: &str,
    q: &std::collections::HashMap<String, String>,
    nonce: &str,
    retry: Option<(String, crate::web::Choice)>,
) -> Resp {
    let mine = app.store.accounts_of(person);
    // After a refused form: what was wrong, and the choices as they were ticked.
    let (note, choice) = retry.unwrap_or_else(|| (String::new(), crate::web::Choice::fresh()));
    let fields = crate::web::rights_fields(l, &choice, &mine);
    consent_resp_for(
        l,
        q.get("redirect_uri").map(String::as_str).unwrap_or(""),
        l.t("Autoriser une connexion", "Allow a connection"),
        &format!(
            "<h1>{title}</h1>\
             <div class=who><div class=hint>{app_label}</div><div class=cname>{c}</div>\
             <p>{ask}</p></div>{note}\
             <form method=post action=/oauth/authorize>{hidden}<input type=hidden name=nonce value=\"{nonce}\">{fields}\
             <div class=actions><button name=decision value=allow>{allow}</button><button class=plain name=decision value=deny>{refuse}</button></div></form>\
             <p class=hint>{revoke}</p>",
            title = l.t("Autoriser une connexion", "Allow a connection"),
            app_label = l.t("Assistant qui demande l'accès", "Assistant asking for access"),
            c = html_escape(client),
            ask = crate::tr!(
                l,
                "L'assistant demande à utiliser les mails, agendas, tâches et contacts de <b>{p}</b>. Choisissez ce qu'il peut faire, puis autorisez ou refusez.",
                "The assistant asks to use the mail, calendars, tasks and contacts of <b>{p}</b>. Choose what it may do, then allow or refuse.",
                p = html_escape(person)
            ),
            hidden = hidden(q),
            nonce = html_escape(nonce),
            allow = l.t("Autoriser", "Allow"),
            refuse = l.t("Refuser", "Refuse"),
            revoke = l.t(
                "Vous pourrez modifier ou révoquer cette connexion à tout moment depuis la page de ce serveur.",
                "You can change or revoke this connection at any time from the page of this server."
            ),
        ),
    )
}

// ---- tokens ----

pub fn token(app: &App, req: &Req) -> Resp {
    if req.method != "POST" {
        return Resp::empty(405);
    }
    let key = format!("token:{}", req.ip);
    if app.limits.blocked(&key, 30, 900) {
        return oauth_error(429, "slow_down", "too many failed attempts").with("Retry-After", "900");
    }
    let r = exchange(app, req);
    if r.status == 400 || r.status == 401 {
        app.limits.hit(&key, 30, 900);
    }
    r
}

fn exchange(app: &App, req: &Req) -> Resp {
    let f = req.form();
    let get = |k: &str| f.get(k).map(String::as_str).unwrap_or("");
    let client_id = if get("client_id").is_empty() {
        // client_secret_basic: the id is in the Authorization header.
        req.header("authorization")
            .strip_prefix("Basic ")
            .and_then(|b| base64::engine::general_purpose::STANDARD.decode(b.trim()).ok())
            .and_then(|b| String::from_utf8(b).ok())
            .and_then(|s| s.split(':').next().map(String::from))
            .unwrap_or_default()
    } else {
        get("client_id").to_string()
    };
    let Some(client) = app.store.client(&client_id) else {
        note_exchange(app, "", "", "?", "", false, "invalid_client");
        return oauth_error(401, "invalid_client", "unknown client");
    };
    // What the journal gets: the client, the kind of exchange and the outcome. Never a code, a token or a verifier.
    let name = util::clean_name(&client.name, 80);
    let (grant, fail) = match get("grant_type") {
        "authorization_code" => ("code", "invalid_grant"),
        "refresh_token" => ("refresh", "invalid_grant"),
        _ => ("?", "unsupported_grant_type"),
    };
    let failed = |why: &str| note_exchange(app, "", &client_id, grant, &name, false, why);
    let (tokens, conn) = match get("grant_type") {
        "authorization_code" => {
            let Ok(Some(code)) = app.store.take_code(get("code")) else {
                failed("unknown-or-used-code");
                return oauth_error(400, "invalid_grant", "unknown or used code");
            };
            let computed = URL_SAFE_NO_PAD.encode(Sha256::digest(get("code_verifier").as_bytes()));
            if code.client_id != client_id
                || code.redirect_uri != get("redirect_uri")
                || code.expires < now()
                || computed != code.challenge
            {
                failed("code-expired-or-mismatch");
                return oauth_error(400, "invalid_grant", "code expired or not for this client");
            }
            let conn = format!(
                "{}-{}",
                crate::state::slug(&code.person),
                crate::state::slug(&client_id)
            );
            (app.store.issue(&code.person, &client_id, code.rights), conn)
        }
        "refresh_token" => match app.store.refresh(get("refresh_token"), &client_id) {
            Ok(Some(t)) => (Ok(t), String::new()),
            _ => {
                failed("unknown-used-or-revoked-refresh");
                return oauth_error(400, "invalid_grant", "unknown, used or revoked refresh token");
            }
        },
        _ => {
            failed(fail);
            return oauth_error(400, "unsupported_grant_type", "authorization_code or refresh_token");
        }
    };
    match tokens {
        Ok((access, refresh)) => {
            note_exchange(app, &conn, &client_id, grant, &name, true, "");
            Resp::json(
                200,
                &json!({"access_token": access, "token_type": "Bearer", "expires_in": ACCESS_TTL, "refresh_token": refresh, "scope": "mail"}),
            )
        }
        Err(_) => {
            failed("storage");
            oauth_error(500, "server_error", "storage failed")
        }
    }
}

/// One line in the journal for an exchange of tokens.
fn note_exchange(app: &App, conn: &str, client_id: &str, grant: &str, client: &str, ok: bool, detail: &str) {
    app.store.record_oauth(AuditEntry {
        ts: now(),
        conn: conn.to_string(),
        client: client.to_string(),
        client_id: client_id.to_string(),
        tool: format!("oauth:{grant}"),
        account: String::new(),
        ok,
        detail: detail.to_string(),
        key: String::new(),
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;
    use crate::state::Rights;
    use crate::state::Store;
    use std::collections::HashMap;

    fn app() -> App {
        let mut cfg = Config::load(None).expect("config");
        cfg.public_url = "https://mail.example.org".into();
        App::new(cfg, Store::open(None).expect("store"))
    }

    fn post(path: &str, body: &str, origin: Origin) -> Req {
        Req {
            method: "POST".into(),
            path: path.into(),
            query: HashMap::new(),
            headers: [
                ("sec-fetch-site".to_string(), "same-origin".to_string()),
                ("accept-language".to_string(), "en".to_string()),
            ]
            .into(),
            body: body.as_bytes().to_vec(),
            ip: "203.0.113.9".into(),
            origin,
        }
    }

    fn pkce() -> (String, String) {
        let verifier = "v".repeat(50);
        (
            verifier.clone(),
            URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes())),
        )
    }

    fn get_with_host(path: &str, host: &str, forwarded: &str) -> Req {
        let mut r = post(path, "", Origin::Public);
        r.method = "GET".into();
        if !host.is_empty() {
            r.headers.insert("host".into(), host.into());
        }
        if !forwarded.is_empty() {
            r.headers.insert("x-forwarded-host".into(), forwarded.into());
        }
        r
    }

    #[test]
    fn two_public_addresses_each_get_their_own_metadata() {
        let mut cfg = Config::load(None).expect("config");
        cfg.public_url = "https://old.example.net".into();
        cfg.extra_public_urls = vec!["https://mail.example.org".into()];
        let a = App::new(cfg, Store::open(None).expect("store"));
        let meta = |host: &str, fwd: &str| -> Value {
            let r = authorization_server(&a, &get_with_host("/.well-known/oauth-authorization-server", host, fwd));
            serde_json::from_slice(&r.body).expect("json")
        };
        // The main address keeps working as before.
        let m = meta("old.example.net", "");
        assert_eq!(m["issuer"], "https://old.example.net");
        assert_eq!(m["token_endpoint"], "https://old.example.net/oauth/token");
        // The new one: Host, or X-Forwarded-Host behind a proxy.
        for (h, f) in [
            ("mail.example.org", ""),
            ("127.0.0.1:8795", "mail.example.org"),
            ("MAIL.example.org", ""),
        ] {
            let m = meta(h, f);
            assert_eq!(m["issuer"], "https://mail.example.org", "{h} {f}");
            assert_eq!(m["authorization_endpoint"], "https://mail.example.org/oauth/authorize");
            assert_eq!(m["registration_endpoint"], "https://mail.example.org/oauth/register");
        }
        // A forged or unknown host is never echoed.
        for (h, f) in [
            ("evil.example", ""),
            ("x", "evil.example"),
            ("mail.example.org:80", ""),
            ("", ""),
        ] {
            assert_eq!(meta(h, f)["issuer"], "https://old.example.net", "{h} {f}");
        }
        // The protected resource and the 401 challenge follow the address too.
        let r = protected_resource(&a, &get_with_host("/x", "mail.example.org", ""), Some("ann"));
        let v: Value = serde_json::from_slice(&r.body).expect("json");
        assert_eq!(v["resource"], "https://mail.example.org/mcp/ann");
        assert_eq!(v["authorization_servers"][0], "https://mail.example.org");
        let c = crate::mcp::challenge(&a, &get_with_host("/mcp", "mail.example.org", ""), Some("ann"));
        assert!(
            c.contains("https://mail.example.org/.well-known/oauth-protected-resource/mcp/ann"),
            "{c}"
        );
        let c = crate::mcp::challenge(&a, &get_with_host("/mcp", "old.example.net", ""), Some("ann"));
        assert!(c.contains("https://old.example.net/.well-known/"), "{c}");
    }

    #[test]
    fn redirects() {
        let a = app();
        assert!(redirect_allowed(&a, "https://claude.ai/api/mcp/auth_callback"));
        assert!(redirect_allowed(&a, "http://localhost:34567/callback"));
        assert!(!redirect_allowed(&a, "https://evil.example/cb"));
        assert!(!redirect_allowed(&a, "http://localhost.evil.example:80/cb"));
        assert!(!redirect_allowed(&a, "https://chatgpt.com/connector/oauth/../x"));
    }

    #[test]
    fn full_flow_with_an_invitation_code() {
        let a = app();
        a.store
            .put_account(crate::state::Account {
                person: "ann".into(),
                label: "Home".into(),
                user: "ann@example.org".into(),
                password: "pw".into(),
                ..Default::default()
            })
            .expect("account");
        // Registration.
        let r = register(
            &a,
            &post(
                "/oauth/register",
                r#"{"client_name":"Claude","redirect_uris":["https://claude.ai/api/mcp/auth_callback"]}"#,
                Origin::Public,
            ),
        );
        assert_eq!(r.status, 201);
        let client: Value = serde_json::from_slice(&r.body).expect("json");
        let cid = client["client_id"].as_str().expect("id").to_string();
        let (verifier, challenge) = pkce();
        let auth = format!(
            "response_type=code&client_id={cid}&redirect_uri={}&state=s1&code_challenge={challenge}&code_challenge_method=S256",
            percent_encode("https://claude.ai/api/mcp/auth_callback")
        );
        // The page asks for a code; a wrong one is refused.
        let r = authorize(
            &a,
            &post("/oauth/authorize", &format!("{auth}&invite=WRONG"), Origin::Public),
        );
        assert!(String::from_utf8_lossy(&r.body).contains("not valid"));
        // A right one opens the consent page.
        let code = a.store.invite_create("ann").expect("invite").expect("room");
        let r = authorize(
            &a,
            &post("/oauth/authorize", &format!("{auth}&invite={code}"), Origin::Public),
        );
        let html = String::from_utf8_lossy(&r.body).into_owned();
        let nonce = html
            .split("name=nonce value=\"")
            .nth(1)
            .and_then(|s| s.split('"').next())
            .expect("nonce")
            .to_string();
        // The approval: mail and calendar, read only, that one mailbox.
        let approve = format!("{auth}&nonce={nonce}&decision=allow&area_mail=1&area_calendar=1&readonly=1&acct_home=1");
        let r = authorize(&a, &post("/oauth/authorize", &approve, Origin::Public));
        assert_eq!(r.status, 302);
        let loc = r
            .headers
            .iter()
            .find(|(k, _)| k == "Location")
            .map(|(_, v)| v.clone())
            .expect("location");
        assert!(
            loc.starts_with("https://claude.ai/api/mcp/auth_callback?code=")
                && loc.contains("state=s1")
                && loc.contains("iss=")
        );
        let code = loc
            .split("code=")
            .nth(1)
            .and_then(|s| s.split('&').next())
            .expect("code")
            .to_string();
        // The code is exchanged once.
        let body = format!(
            "grant_type=authorization_code&client_id={cid}&code={code}&code_verifier={verifier}&redirect_uri={}",
            percent_encode("https://claude.ai/api/mcp/auth_callback")
        );
        let r = token(&a, &post("/oauth/token", &body, Origin::Public));
        assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
        let t: Value = serde_json::from_slice(&r.body).expect("json");
        let conn = a
            .store
            .authenticate(t["access_token"].as_str().expect("access"))
            .expect("valid");
        assert_eq!(
            conn.rights,
            Rights {
                areas: vec!["mail".into(), "calendar".into(), "contacts".into()],
                read_only: true,
                accounts: vec!["home".into()]
            }
        );
        // The exchange is in the journal of the connection; a failed one (wrong code) is too, and neither holds a secret.
        let j = a.store.journal_of(&conn.id, &conn.client_id);
        assert_eq!((j[0].tool.as_str(), j[0].ok), ("oauth:code", true));
        let bad = format!(
            "grant_type=authorization_code&client_id={}&code=nope&code_verifier=nope",
            conn.client_id
        );
        assert_eq!(token(&a, &post("/oauth/token", &bad, Origin::Public)).status, 400);
        let j = a.store.journal_of(&conn.id, &conn.client_id);
        assert_eq!((j[0].tool.as_str(), j[0].ok), ("oauth:code", false));
        let text = format!("{j:?}");
        assert!(!text.contains("nope") && !text.contains(t["access_token"].as_str().expect("access")));
        assert_eq!(a.store.health().1, 1, "one failed exchange in the last 24 hours");
        assert_eq!(
            token(&a, &post("/oauth/token", &body, Origin::Public)).status,
            400,
            "a code is good once"
        );
        // The invitation is spent too.
        let again = authorize(
            &a,
            &post("/oauth/authorize", &format!("{auth}&invite={code}"), Origin::Public),
        );
        assert!(String::from_utf8_lossy(&again.body).contains("not valid"));
        // A refresh keeps the rights.
        let body = format!(
            "grant_type=refresh_token&client_id={cid}&refresh_token={}",
            t["refresh_token"].as_str().expect("refresh")
        );
        let r = token(&a, &post("/oauth/token", &body, Origin::Public));
        assert_eq!(r.status, 200);
        let t2: Value = serde_json::from_slice(&r.body).expect("json");
        assert_eq!(
            a.store
                .authenticate(t2["access_token"].as_str().expect("access"))
                .expect("valid")
                .rights,
            conn.rights
        );
    }

    #[test]
    fn an_assistant_connection_has_every_tool_by_default_and_must_name_a_mailbox() {
        let a = app();
        a.store
            .put_account(crate::state::Account {
                person: "ann".into(),
                label: "Home".into(),
                user: "ann@example.org".into(),
                password: "pw".into(),
                ..Default::default()
            })
            .expect("account");
        let r = register(
            &a,
            &post(
                "/oauth/register",
                r#"{"client_name":"Claude","redirect_uris":["https://claude.ai/api/mcp/auth_callback"]}"#,
                Origin::Public,
            ),
        );
        let cid = serde_json::from_slice::<Value>(&r.body).expect("json")["client_id"]
            .as_str()
            .expect("id")
            .to_string();
        let (_, challenge) = pkce();
        let auth = format!(
            "response_type=code&client_id={cid}&redirect_uri={}&state=s1&code_challenge={challenge}&code_challenge_method=S256",
            percent_encode("https://claude.ai/api/mcp/auth_callback")
        );
        let code = a.store.invite_create("ann").expect("invite").expect("room");
        // French by default: no Accept-Language here.
        let mut req = post("/oauth/authorize", &format!("{auth}&invite={code}"), Origin::Public);
        req.headers.remove("accept-language");
        let html = String::from_utf8_lossy(&authorize(&a, &req).body).into_owned();
        assert!(html.contains("<html lang=fr>") && html.contains("Autoriser") && html.contains("Refuser"));
        // Every tool by default: the full level and every area ticked, and no mailbox chosen yet.
        for want in [
            "name=level value=full checked",
            "name=area_mail value=1 checked",
            "name=area_calendar value=1 checked",
            "name=area_contacts value=1 checked",
        ] {
            assert!(html.contains(want), "{want}");
        }
        assert!(html.contains("name=level value=drafts>") && html.contains("name=level value=readonly>"));
        assert!(
            !html.contains("name=all value=1 checked"),
            "all mailboxes is not ticked by default"
        );
        assert!(
            !html.contains("name=acct_home value=1 checked"),
            "no mailbox is ticked by default"
        );
        assert!(
            html.contains("Lecture seule") && html.contains("Brouillons sans envoi") && html.contains("Tout (lecture")
        );
        let nonce = html
            .split("name=nonce value=\"")
            .nth(1)
            .and_then(|s| s.split('"').next())
            .expect("nonce")
            .to_string();
        // Allowing with no mailbox ticked is refused, with a clear message, and the page is shown again with the choices.
        let none = format!("{auth}&nonce={nonce}&decision=allow&level=drafts&area_mail=1");
        let r = authorize(&a, &post("/oauth/authorize", &none, Origin::Public));
        assert_eq!(r.status, 200);
        let again = String::from_utf8_lossy(&r.body).into_owned();
        assert!(again.contains("Tick at least one mailbox"), "{again}");
        assert!(
            again.contains("name=level value=drafts checked") && !again.contains("name=area_calendar value=1 checked")
        );
        // Allow with one mailbox ticked (the nonce is still good): full access to that mailbox.
        let approve = format!(
            "{auth}&nonce={nonce}&decision=allow&level=full&area_mail=1&area_calendar=1&area_contacts=1&acct_home=1"
        );
        let r = authorize(&a, &post("/oauth/authorize", &approve, Origin::Public));
        assert_eq!(r.status, 302);
        let loc = r
            .headers
            .iter()
            .find(|(k, _)| k == "Location")
            .map(|(_, v)| v.clone())
            .expect("location");
        let code = loc
            .split("code=")
            .nth(1)
            .and_then(|s| s.split('&').next())
            .expect("code");
        let stored = a.store.take_code(code).expect("store").expect("code");
        assert_eq!(stored.rights.level(), crate::state::Level::Full);
        assert_eq!(stored.rights.accounts, vec!["home"], "{:?}", stored.rights);
    }

    #[test]
    fn an_unknown_approval_after_a_restart_is_a_clear_page_not_an_error() {
        let a = app();
        let r = register(
            &a,
            &post(
                "/oauth/register",
                r#"{"client_name":"Claude","redirect_uris":["https://claude.ai/api/mcp/auth_callback"]}"#,
                Origin::Public,
            ),
        );
        let cid = serde_json::from_slice::<Value>(&r.body).expect("json")["client_id"]
            .as_str()
            .expect("id")
            .to_string();
        let form = format!(
            "response_type=code&client_id={cid}&redirect_uri={}&state=s&code_challenge={}&code_challenge_method=S256&nonce=unknown&decision=allow&level=full&area_mail=1&all=1",
            percent_encode("https://claude.ai/api/mcp/auth_callback"),
            "a".repeat(43)
        );
        let mut req = post("/oauth/authorize", &form, Origin::Public);
        req.headers.remove("accept-language");
        let r = authorize(&a, &req);
        let html = String::from_utf8_lossy(&r.body).into_owned();
        assert_eq!(r.status, 400);
        assert!(
            html.contains("La demande a expiré, relancez la connexion depuis votre assistant"),
            "{html}"
        );
        assert!(!html.contains("Connexion impossible"));
    }

    #[test]
    fn a_consent_page_survives_a_restart_and_an_old_one_is_expired() {
        let dir = std::env::temp_dir().join(format!("mailcp-consent-{}", util::token()));
        let make = |dir: &std::path::Path| {
            let mut cfg = Config::load(None).expect("config");
            cfg.public_url = "https://mail.example.org".into();
            App::new(cfg, Store::open(Some(dir.to_path_buf())).expect("store"))
        };
        let a = make(&dir);
        let r = register(
            &a,
            &post(
                "/oauth/register",
                r#"{"client_name":"Claude","redirect_uris":["https://claude.ai/api/mcp/auth_callback"]}"#,
                Origin::Public,
            ),
        );
        let cid = serde_json::from_slice::<Value>(&r.body).expect("json")["client_id"]
            .as_str()
            .expect("id")
            .to_string();
        a.store
            .put_account(crate::state::Account {
                person: "ann".into(),
                label: "Home".into(),
                user: "ann@example.com".into(),
                password: "pw".into(),
                ..Default::default()
            })
            .expect("account");
        let (_, challenge) = pkce();
        let auth = format!(
            "response_type=code&client_id={cid}&redirect_uri={}&state=s1&code_challenge={challenge}&code_challenge_method=S256",
            percent_encode("https://claude.ai/api/mcp/auth_callback")
        );
        let code = a.store.invite_create("ann").expect("invite").expect("room");
        let html = String::from_utf8_lossy(
            &authorize(
                &a,
                &post("/oauth/authorize", &format!("{auth}&invite={code}"), Origin::Public),
            )
            .body,
        )
        .into_owned();
        let nonce = html
            .split("name=nonce value=\"")
            .nth(1)
            .and_then(|s| s.split('"').next())
            .expect("nonce")
            .to_string();
        let approve = format!(
            "{auth}&nonce={nonce}&decision=allow&level=full&area_mail=1&area_calendar=1&area_contacts=1&acct_home=1"
        );
        drop(a);
        // The server restarts: a new App on the same state, with no memory of the page.
        let b = make(&dir);
        assert!(b.consents.lock().expect("lock").is_empty());
        let r = authorize(&b, &post("/oauth/authorize", &approve, Origin::Public));
        assert_eq!(r.status, 302, "{}", String::from_utf8_lossy(&r.body));
        assert!(r.headers.iter().any(|(k, v)| k == "Location" && v.contains("code=")));
        // An approved page is not valid again after another restart (no second code).
        drop(b);
        let c = make(&dir);
        let r = authorize(&c, &post("/oauth/authorize", &approve, Origin::Public));
        assert_eq!(r.status, 400);
        assert!(String::from_utf8_lossy(&r.body).contains("expired"));
        // A page past its time is expired for real.
        c.store
            .put_consent(
                "old-nonce",
                crate::state::StoredConsent {
                    person: "ann".into(),
                    expires: now() - 1,
                    digest: "x".into(),
                },
            )
            .expect("put");
        assert!(c.store.consent("old-nonce").is_none());
        let late = format!("{auth}&nonce=old-nonce&decision=allow&level=full&area_mail=1&all=1");
        assert_eq!(
            authorize(&c, &post("/oauth/authorize", &late, Origin::Public)).status,
            400
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_connector_for_one_person_refuses_the_code_of_another() {
        let a = app();
        let r = register(
            &a,
            &post(
                "/oauth/register",
                r#"{"redirect_uris":["https://claude.ai/api/mcp/auth_callback"]}"#,
                Origin::Public,
            ),
        );
        let cid = serde_json::from_slice::<Value>(&r.body).expect("json")["client_id"]
            .as_str()
            .expect("id")
            .to_string();
        let q = format!(
            "response_type=code&client_id={cid}&redirect_uri=https%3A%2F%2Fclaude.ai%2Fapi%2Fmcp%2Fauth_callback&code_challenge={}&code_challenge_method=S256&resource={}",
            "a".repeat(43),
            percent_encode("https://mail.example.org/mcp/bob")
        );
        let code = a.store.invite_create("ann").expect("invite").expect("room");
        let r = authorize(
            &a,
            &post("/oauth/authorize", &format!("{q}&invite={code}"), Origin::Public),
        );
        assert_eq!(r.status, 403);
        assert!(String::from_utf8_lossy(&r.body).contains("for bob"));
        // Ann's code was not burned, and works for Ann's own address.
        let q2 = q.replace("mcp%2Fbob", "mcp%2Fann");
        let r = authorize(
            &a,
            &post("/oauth/authorize", &format!("{q2}&invite={code}"), Origin::Public),
        );
        assert!(String::from_utf8_lossy(&r.body).contains("name=nonce"));
    }

    #[test]
    fn a_wrong_return_address_is_never_redirected_to() {
        let a = app();
        let r = register(
            &a,
            &post(
                "/oauth/register",
                r#"{"redirect_uris":["https://claude.ai/api/mcp/auth_callback"]}"#,
                Origin::Public,
            ),
        );
        let cid = serde_json::from_slice::<Value>(&r.body).expect("json")["client_id"]
            .as_str()
            .expect("id")
            .to_string();
        let q = format!(
            "response_type=code&client_id={cid}&redirect_uri=https%3A%2F%2Fevil.example%2Fcb&code_challenge={}&code_challenge_method=S256",
            "a".repeat(43)
        );
        let r = authorize(&a, &post("/oauth/authorize", &q, Origin::Public));
        assert_eq!(r.status, 400);
        assert!(r.headers.iter().all(|(k, _)| k != "Location"));
    }

    #[test]
    fn a_tailnet_login_opens_the_consent_page_without_a_code() {
        let a = app();
        let r = register(
            &a,
            &post(
                "/oauth/register",
                r#"{"redirect_uris":["https://claude.ai/api/mcp/auth_callback"]}"#,
                Origin::Public,
            ),
        );
        let cid = serde_json::from_slice::<Value>(&r.body).expect("json")["client_id"]
            .as_str()
            .expect("id")
            .to_string();
        let q = format!(
            "response_type=code&client_id={cid}&redirect_uri=https%3A%2F%2Fclaude.ai%2Fapi%2Fmcp%2Fauth_callback&code_challenge={}&code_challenge_method=S256",
            "a".repeat(43)
        );
        // Unknown login: refused.
        let r = authorize(
            &a,
            &post(
                "/oauth/authorize",
                &q,
                Origin::Tailnet(Some("stranger@example.org".into())),
            ),
        );
        assert_eq!(r.status, 403);
    }
    #[test]
    fn the_consent_page_lets_the_form_reach_a_loopback_return_address_and_a_resent_form_goes_back_there() {
        let a = app();
        let cb = "http://127.0.0.1:28417/mcp-auth";
        let r = register(
            &a,
            &post(
                "/oauth/register",
                &format!(r#"{{"client_name":"Local","redirect_uris":["{cb}"]}}"#),
                Origin::Public,
            ),
        );
        assert_eq!(r.status, 201);
        let cid = serde_json::from_slice::<Value>(&r.body).expect("json")["client_id"]
            .as_str()
            .expect("id")
            .to_string();
        let (_, challenge) = pkce();
        let auth = format!(
            "response_type=code&client_id={cid}&redirect_uri={}&state=s1&code_challenge={challenge}&code_challenge_method=S256",
            percent_encode(cb)
        );
        let code = a.store.invite_create("ann").expect("invite").expect("room");
        let r = authorize(
            &a,
            &post("/oauth/authorize", &format!("{auth}&invite={code}"), Origin::Public),
        );
        let csp = r
            .headers
            .iter()
            .find(|(k, _)| k == "Content-Security-Policy")
            .map(|(_, v)| v.clone())
            .expect("csp");
        // The browser applies form-action to the redirect that follows the form: the return address must be in it.
        assert!(csp.contains("form-action 'self' http://127.0.0.1:28417;"), "{csp}");
        assert!(!csp.contains("https:;"), "{csp}");
        let html = String::from_utf8_lossy(&r.body).into_owned();
        let nonce = html
            .split("name=nonce value=\"")
            .nth(1)
            .and_then(|s| s.split('"').next())
            .expect("nonce")
            .to_string();
        let approve = format!("{auth}&nonce={nonce}&decision=allow&area_mail=1&all=1");
        let first = authorize(&a, &post("/oauth/authorize", &approve, Origin::Public));
        assert_eq!(first.status, 302);
        let loc = |r: &Resp| {
            r.headers
                .iter()
                .find(|(k, _)| k == "Location")
                .map(|(_, v)| v.clone())
                .expect("location")
        };
        assert!(loc(&first).starts_with("http://127.0.0.1:28417/mcp-auth?code="));
        // The same form sent again (the browser did not follow the first redirect): same place, no new code.
        let again = authorize(&a, &post("/oauth/authorize", &approve, Origin::Public));
        assert_eq!(again.status, 302);
        assert_eq!(loc(&again), loc(&first));
    }

    #[test]
    fn origin_of_keeps_scheme_host_and_port_only() {
        assert_eq!(
            origin_of("http://127.0.0.1:28417/mcp-auth?x=1").as_deref(),
            Some("http://127.0.0.1:28417")
        );
        assert_eq!(
            origin_of("https://claude.ai/api/mcp/auth_callback").as_deref(),
            Some("https://claude.ai")
        );
        assert_eq!(origin_of("http://[::1]:9/cb").as_deref(), Some("http://[::1]:9"));
        assert_eq!(origin_of("javascript:alert(1)"), None);
        assert_eq!(origin_of("https://a b/"), None);
        assert_eq!(origin_of("https://u@evil.example/"), None);
    }

    /// A sign-in provider on this machine: its metadata, and a token answer for the account `sub` that carries the
    /// nonce the test read from the address the browser was sent to.
    fn provider(sub: &'static str) -> (String, std::sync::Arc<std::sync::Mutex<String>>) {
        let server = tiny_http::Server::http("127.0.0.1:0").expect("bind");
        let base = format!("http://{}", server.server_addr().to_ip().expect("addr"));
        let nonce = std::sync::Arc::new(std::sync::Mutex::new(String::new()));
        let (issuer, seen) = (base.clone(), nonce.clone());
        std::thread::spawn(move || {
            for rq in server.incoming_requests() {
                let body = if rq.url().starts_with("/.well-known/") {
                    json!({"issuer": issuer, "authorization_endpoint": format!("{issuer}/authorize"),
                           "token_endpoint": format!("{issuer}/token")})
                } else {
                    let claims = json!({"iss": issuer, "aud": ["mail-client"], "sub": sub, "exp": now() + 60,
                                        "nonce": seen.lock().expect("nonce").clone()});
                    json!({"id_token": format!("e30.{}.sig", URL_SAFE_NO_PAD.encode(claims.to_string()))})
                };
                let _ = rq.respond(tiny_http::Response::from_string(body.to_string()));
            }
        });
        (base, nonce)
    }

    fn header<'a>(r: &'a Resp, name: &str) -> &'a str {
        r.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map_or("", |(_, v)| v)
    }

    fn param(url: &str, name: &str) -> String {
        url.split(['?', '&'])
            .find_map(|p| p.strip_prefix(&format!("{name}=")))
            .unwrap_or("")
            .to_string()
    }

    /// Starts a sign-in for a new client and comes back from the provider. Returns the answer and the client.
    fn sign_in(sub: &'static str, resource: &str, cookie: bool) -> (App, Resp, String) {
        sign_in_with_nonce(sub, resource, cookie, false)
    }

    /// Like `sign_in`, with a provider that puts another nonce in its identity token when `wrong_nonce` is true.
    fn sign_in_with_nonce(sub: &'static str, resource: &str, cookie: bool, wrong_nonce: bool) -> (App, Resp, String) {
        let (issuer, nonce) = provider(sub);
        let mut cfg = Config::load(None).expect("config");
        cfg.public_url = "https://mail.example.org".into();
        cfg.oidc_issuer = issuer.clone();
        cfg.oidc_client_id = "mail-client".into();
        cfg.oidc_people = vec![("1234".into(), "ann".into())];
        let a = App::new(cfg, Store::open(None).expect("store"));
        let redirect = "https://chatgpt.com/connector/oauth/abc";
        let client = a
            .store
            .register_client("ChatGPT", vec![redirect.into()])
            .expect("client");
        let (_, challenge) = pkce();
        let mut r = post("/oauth/authorize", "", Origin::Public);
        r.method = "GET".into();
        r.query = [
            ("response_type", "code"),
            ("client_id", client.as_str()),
            ("redirect_uri", redirect),
            ("state", "xyz"),
            ("code_challenge", challenge.as_str()),
            ("code_challenge_method", "S256"),
            ("resource", resource),
        ]
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
        let sent = authorize(&a, &r);
        assert_eq!(sent.status, 302);
        let to = header(&sent, "location").to_string();
        assert!(to.starts_with(&format!("{issuer}/authorize?")), "{to}");
        assert_eq!(param(&to, "login_hint"), "app%3AChatGPT");
        assert_eq!(
            param(&to, "redirect_uri"),
            "https%3A%2F%2Fmail.example.org%2Foauth%2Floculus%2Fcallback"
        );
        *nonce.lock().expect("nonce") = if wrong_nonce {
            "wrong-nonce".into()
        } else {
            param(&to, "nonce")
        };
        let set = header(&sent, "set-cookie").to_string();
        assert!(set.contains("HttpOnly; Secure; SameSite=Lax"), "{set}");
        let mut back = post(crate::signin::CALLBACK_PATH, "", Origin::Public);
        back.method = "GET".into();
        back.query = [("code", "c0de"), ("state", &param(&to, "state"))]
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        if cookie {
            back.headers
                .insert("cookie".into(), set.split(';').next().unwrap_or("").into());
        }
        let shown = signed_in(&a, &back);
        (a, shown, client)
    }

    #[test]
    fn a_listed_account_reaches_consent_and_gets_tokens() {
        let (a, shown, client) = sign_in("1234", "https://mail.example.org/mcp", true);
        let page = String::from_utf8_lossy(&shown.body).into_owned();
        assert_eq!(shown.status, 200, "{page}");
        assert!(page.contains("action=/oauth/authorize"), "{page}");
        let nonce = page
            .split("name=nonce value=\"")
            .nth(1)
            .and_then(|r| r.split('"').next())
            .expect("nonce");
        let (verifier, challenge) = pkce();
        let body = format!(
            "response_type=code&client_id={client}&redirect_uri={}&state=xyz&code_challenge={challenge}&code_challenge_method=S256&resource={}&nonce={nonce}&decision=allow&level=full&area_mail=1&all=1",
            percent_encode("https://chatgpt.com/connector/oauth/abc"),
            percent_encode("https://mail.example.org/mcp"),
        );
        let ok = authorize(&a, &post("/oauth/authorize", &body, Origin::Public));
        assert_eq!(ok.status, 302, "{}", String::from_utf8_lossy(&ok.body));
        let code = param(header(&ok, "location"), "code");
        let t = token(
            &a,
            &post(
                "/oauth/token",
                &format!(
                    "grant_type=authorization_code&client_id={client}&code={code}&code_verifier={verifier}&redirect_uri={}",
                    percent_encode("https://chatgpt.com/connector/oauth/abc")
                ),
                Origin::Public,
            ),
        );
        assert_eq!(t.status, 200, "{}", String::from_utf8_lossy(&t.body));
    }

    #[test]
    fn other_accounts_and_other_browsers_open_nothing() {
        let no_consent = |r: &Resp| !String::from_utf8_lossy(&r.body).contains("name=nonce");
        // An account that exists at the provider but is not listed.
        let (a, shown, _) = sign_in("9999", "", true);
        assert_eq!(shown.status, 403);
        assert!(no_consent(&shown) && a.consents.lock().expect("lock").is_empty());
        assert!(String::from_utf8_lossy(&shown.body).contains("9999"));
        // A return address opened in a browser that did not start the sign-in.
        let (a, shown, _) = sign_in("1234", "", false);
        assert_eq!(shown.status, 400);
        assert!(no_consent(&shown) && a.consents.lock().expect("lock").is_empty());
        // A listed account on the connector of someone else.
        let (a, shown, _) = sign_in("1234", "https://mail.example.org/mcp/bob", true);
        assert_eq!(shown.status, 403);
        assert!(no_consent(&shown) && a.consents.lock().expect("lock").is_empty());
    }

    #[test]
    fn a_wrong_nonce_or_an_unknown_state_opens_nothing() {
        let no_consent = |r: &Resp| !String::from_utf8_lossy(&r.body).contains("name=nonce");
        // The identity token carries another nonce: the sign-in fails.
        let (a, shown, _) = sign_in_with_nonce("1234", "", true, true);
        assert_eq!(shown.status, 502);
        assert!(no_consent(&shown) && a.consents.lock().expect("lock").is_empty());
        // An unknown state, even with a cookie that echoes it.
        let mut back = post(crate::signin::CALLBACK_PATH, "", Origin::Public);
        back.method = "GET".into();
        back.query.insert("code".into(), "c0de".into());
        back.query.insert("state".into(), "unknown-state".into());
        back.headers
            .insert("cookie".into(), "mailcp_signin=unknown-state".into());
        let r = signed_in(&a, &back);
        assert_eq!(r.status, 400);
        assert!(no_consent(&r) && a.consents.lock().expect("lock").is_empty());
    }

    #[test]
    fn existing_connections_and_invitation_codes_keep_working_with_sign_in_on() {
        let (issuer, _nonce) = provider("1234");
        let mut cfg = Config::load(None).expect("config");
        cfg.public_url = "https://mail.example.org".into();
        cfg.oidc_issuer = issuer;
        cfg.oidc_client_id = "mail-client".into();
        cfg.oidc_people = vec![("1234".into(), "ann".into())];
        let a = App::new(cfg, Store::open(None).expect("store"));
        let redirect = "https://chatgpt.com/connector/oauth/abc";
        let client = a
            .store
            .register_client("ChatGPT", vec![redirect.into()])
            .expect("client");
        let (verifier, challenge) = pkce();
        let auth = format!(
            "response_type=code&client_id={client}&redirect_uri={}&state=s1&code_challenge={challenge}&code_challenge_method=S256",
            percent_encode(redirect)
        );
        // An invitation code, the way existing connections were made, still opens the consent page.
        let code = a.store.invite_create("ann").expect("invite").expect("room");
        let page = authorize(
            &a,
            &post("/oauth/authorize", &format!("{auth}&invite={code}"), Origin::Public),
        );
        assert_eq!(page.status, 200, "{}", String::from_utf8_lossy(&page.body));
        let html = String::from_utf8_lossy(&page.body).into_owned();
        let nonce = html
            .split("name=nonce value=\"")
            .nth(1)
            .and_then(|r| r.split('"').next())
            .expect("nonce");
        let body = format!("{auth}&nonce={nonce}&decision=allow&level=full&area_mail=1&all=1");
        let ok = authorize(&a, &post("/oauth/authorize", &body, Origin::Public));
        assert_eq!(ok.status, 302, "{}", String::from_utf8_lossy(&ok.body));
        let granted = param(header(&ok, "location"), "code");
        let t = token(
            &a,
            &post(
                "/oauth/token",
                &format!(
                    "grant_type=authorization_code&client_id={client}&code={granted}&code_verifier={verifier}&redirect_uri={}",
                    percent_encode(redirect)
                ),
                Origin::Public,
            ),
        );
        assert_eq!(t.status, 200, "{}", String::from_utf8_lossy(&t.body));
        let tokens: Value = serde_json::from_slice(&t.body).expect("json");
        assert!(
            a.store
                .authenticate(tokens["access_token"].as_str().expect("access"))
                .is_some()
        );
        // The refresh token of the connection stays good.
        let r = token(
            &a,
            &post(
                "/oauth/token",
                &format!(
                    "grant_type=refresh_token&client_id={client}&refresh_token={}",
                    tokens["refresh_token"].as_str().expect("refresh")
                ),
                Origin::Public,
            ),
        );
        assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    }
}
