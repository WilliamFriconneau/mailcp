//! Signing in with an account, for the person who connects an assistant: this server is an OpenID Connect client
//! (authorization code with PKCE) of one identity provider, and only the accounts listed in `oidc_people` are let in,
//! each as one person. The consent page of [`crate::oauth`] comes next. Creating an account at the provider is not
//! enough to reach a mailbox.
//!
//! Nothing here is specific to a provider or to mail: another MCP server can take this file and its four settings.

use crate::config::Config;
use crate::http::{Req, Resp};
use crate::httpc;
use crate::state::now;
use crate::util::{self, Res, percent_encode};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::Mutex;
use std::time::Duration;

pub const CALLBACK_PATH: &str = "/oauth/loculus/callback";
const COOKIE: &str = "mailcp_signin";
const COOKIE_PATH: &str = "/oauth/loculus";
const PENDING_TTL: i64 = 600;
const MAX_PENDING: usize = 500;

/// A sign-in on its way at the provider.
struct Pending {
    verifier: String,
    nonce: String,
    redirect_uri: String,
    /// The authorization request of the assistant, taken up again after the sign-in.
    request: HashMap<String, String>,
    expires: i64,
}

#[derive(Default)]
pub struct Signins(Mutex<HashMap<String, Pending>>);

/// How a sign-in ended. `request` is the authorization request of the assistant it belongs to.
pub enum Outcome {
    /// An account that is listed: the person it opens.
    Person {
        person: String,
        request: HashMap<String, String>,
    },
    /// The account exists at the provider but is not listed here. `subject` is its identifier there.
    NotAllowed {
        subject: String,
        request: HashMap<String, String>,
    },
    /// The person cancelled, or the provider refused.
    Refused { request: HashMap<String, String> },
    /// Unknown, too old, or not started in this browser.
    Expired,
    /// The provider could not be read.
    Failed(String),
}

struct Endpoints {
    authorization: String,
    token: String,
}

/// Account sign-in is on when the provider and the client are set. An empty `oidc_people` lets nobody in.
pub fn enabled(cfg: &Config) -> bool {
    !cfg.oidc_issuer.is_empty() && !cfg.oidc_client_id.is_empty()
}

fn discover(issuer: &str) -> Res<Endpoints> {
    let url = format!("{}/.well-known/openid-configuration", issuer.trim_end_matches('/'));
    let a = httpc::request_oauth("GET", &url, &[], b"", Duration::from_secs(15))?;
    if a.status != 200 {
        return Err(format!("the sign-in provider answered {}", a.status).into());
    }
    let v: Value = serde_json::from_slice(&a.body).map_err(|_| "unreadable provider metadata".to_string())?;
    if v["issuer"].as_str() != Some(issuer) {
        return Err("the provider announces another issuer than oidc_issuer".into());
    }
    let address = |key: &str| -> Res<String> {
        v[key]
            .as_str()
            .filter(|u| u.starts_with("https://") || (cfg!(test) && u.starts_with("http://127.0.0.1:")))
            .map(str::to_string)
            .ok_or_else(|| format!("the provider gives no usable {key}").into())
    };
    Ok(Endpoints {
        authorization: address("authorization_endpoint")?,
        token: address("token_endpoint")?,
    })
}

/// The name of the assistant, for the sign-in screen of a provider that shows it (`login_hint=app:<name>`).
fn app_hint(client: &str) -> Option<String> {
    let name = util::clean_name(client, 60);
    (!name.is_empty() && !name.contains(['/', '@', '<', '>'])).then(|| format!("app:{name}"))
}

impl Signins {
    /// Sends the browser to the provider. `public` is the address of this server the visitor used.
    pub fn start(&self, cfg: &Config, public: &str, client: &str, request: HashMap<String, String>) -> Res<Resp> {
        let ep = discover(&cfg.oidc_issuer)?;
        let (state, nonce, verifier) = (util::token(), util::token(), util::token());
        let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
        let redirect_uri = format!("{public}{CALLBACK_PATH}");
        let mut url = format!(
            "{}?response_type=code&client_id={}&redirect_uri={}&scope={}&state={state}&nonce={nonce}&code_challenge={challenge}&code_challenge_method=S256",
            ep.authorization,
            percent_encode(&cfg.oidc_client_id),
            percent_encode(&redirect_uri),
            percent_encode("openid profile email"),
        );
        if let Some(hint) = app_hint(client) {
            url.push_str(&format!("&login_hint={}", percent_encode(&hint)));
        }
        {
            let mut m = self.0.lock().unwrap_or_else(|e| e.into_inner());
            let t = now();
            m.retain(|_, p| p.expires > t);
            if m.len() >= MAX_PENDING {
                return Err("too many sign-ins in progress, try again later".into());
            }
            m.insert(
                state.clone(),
                Pending {
                    verifier,
                    nonce,
                    redirect_uri,
                    request,
                    expires: t + PENDING_TTL,
                },
            );
        }
        Ok(Resp::redirect(&url)
            .with("Cache-Control", "no-store")
            .with("Set-Cookie", &cookie(&state, PENDING_TTL)))
    }

    /// The return from the provider.
    pub fn finish(&self, cfg: &Config, req: &Req) -> Outcome {
        let get = |k: &str| req.query.get(k).map(String::as_str).unwrap_or("");
        let state = get("state");
        // Only in the browser that started it: a return address sent to someone else opens nothing.
        if state.is_empty() || cookie_of(req) != state {
            return Outcome::Expired;
        }
        let taken = self.0.lock().unwrap_or_else(|e| e.into_inner()).remove(state);
        let Some(p) = taken.filter(|p| p.expires > now()) else {
            return Outcome::Expired;
        };
        let given_issuer = get("iss");
        if !given_issuer.is_empty() && given_issuer != cfg.oidc_issuer {
            return Outcome::Failed("the sign-in provider names another issuer".into());
        }
        if !get("error").is_empty() || get("code").is_empty() {
            return Outcome::Refused { request: p.request };
        }
        match claims(cfg, get("code"), &p) {
            Ok(c) => match person_of(cfg, &c) {
                Some(person) => Outcome::Person {
                    person,
                    request: p.request,
                },
                None => Outcome::NotAllowed {
                    subject: c["sub"].as_str().unwrap_or("").to_string(),
                    request: p.request,
                },
            },
            Err(e) => Outcome::Failed(e.to_string()),
        }
    }
}

fn cookie(value: &str, max_age: i64) -> String {
    format!("{COOKIE}={value}; HttpOnly; Secure; SameSite=Lax; Path={COOKIE_PATH}; Max-Age={max_age}")
}

/// Removes the cookie of the sign-in.
pub fn clear_cookie(r: Resp) -> Resp {
    r.with("Set-Cookie", &cookie("", 0))
}

fn cookie_of(req: &Req) -> &str {
    req.header("cookie")
        .split(';')
        .filter_map(|p| p.trim().split_once('='))
        .find(|(k, _)| *k == COOKIE)
        .map_or("", |(_, v)| v)
}

/// Exchanges the code and checks the identity token. It comes straight from the token endpoint over TLS, which OpenID
/// Connect Core (ID token validation) accepts in place of its signature; issuer, audience, expiry and nonce are checked.
fn claims(cfg: &Config, code: &str, p: &Pending) -> Res<Value> {
    let ep = discover(&cfg.oidc_issuer)?;
    let mut form = vec![
        ("grant_type", "authorization_code"),
        ("code", code),
        ("redirect_uri", p.redirect_uri.as_str()),
        ("code_verifier", p.verifier.as_str()),
    ];
    let mut headers = vec![(
        "Content-Type".to_string(),
        "application/x-www-form-urlencoded".to_string(),
    )];
    if cfg.oidc_client_secret.is_empty() {
        form.push(("client_id", cfg.oidc_client_id.as_str()));
    } else {
        let basic = STANDARD.encode(format!(
            "{}:{}",
            percent_encode(&cfg.oidc_client_id),
            percent_encode(&cfg.oidc_client_secret)
        ));
        headers.push(("Authorization".to_string(), format!("Basic {basic}")));
    }
    let body = form
        .iter()
        .map(|(k, v)| format!("{k}={}", percent_encode(v)))
        .collect::<Vec<_>>()
        .join("&");
    let a = httpc::request_oauth("POST", &ep.token, &headers, body.as_bytes(), Duration::from_secs(15))?;
    if a.status != 200 {
        return Err(format!("the sign-in provider refused the code ({})", a.status).into());
    }
    let v: Value = serde_json::from_slice(&a.body).map_err(|_| "unreadable token answer".to_string())?;
    let payload = v["id_token"]
        .as_str()
        .and_then(|t| t.split('.').nth(1))
        .and_then(|s| URL_SAFE_NO_PAD.decode(s.trim_end_matches('=')).ok())
        .ok_or("no identity token")?;
    let c: Value = serde_json::from_slice(&payload).map_err(|_| "unreadable identity token".to_string())?;
    let client = cfg.oidc_client_id.as_str();
    let audience = match &c["aud"] {
        Value::String(a) => a == client,
        Value::Array(list) => list.iter().any(|a| a.as_str() == Some(client)),
        _ => false,
    };
    if c["iss"].as_str() != Some(cfg.oidc_issuer.as_str())
        || !audience
        || c["exp"].as_i64().unwrap_or(0) <= now()
        || c["nonce"].as_str() != Some(p.nonce.as_str())
        || c["sub"].as_str().unwrap_or("").is_empty()
    {
        return Err("the identity token is not for this sign-in".into());
    }
    Ok(c)
}

/// The person an account opens: listed by its identifier at the provider (`sub`). Nobody else is let in.
fn person_of(cfg: &Config, claims: &Value) -> Option<String> {
    let subject = claims["sub"].as_str()?;
    cfg.oidc_people
        .iter()
        .find(|(id, _)| id == subject)
        .map(|(_, person)| person.clone())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn cfg(people: &[(&str, &str)]) -> Config {
        let mut c = Config::load(None).expect("config");
        c.oidc_people = people.iter().map(|(a, b)| (a.to_string(), b.to_string())).collect();
        c
    }

    #[test]
    fn only_listed_accounts_open_a_person() {
        let c = cfg(&[("1234", "ann")]);
        let of = |v: Value| person_of(&c, &v);
        assert_eq!(of(json!({"sub": "1234"})).as_deref(), Some("ann"));
        // A verified e-mail address is not the identifier: creating an account proves nothing.
        assert_eq!(
            of(json!({"sub": "9", "email": "ann@example.org", "email_verified": true})),
            None
        );
        assert_eq!(of(json!({"sub": "2002"})), None);
        assert_eq!(of(json!({})), None);
    }

    #[test]
    fn sign_in_is_on_as_soon_as_the_provider_and_the_client_are_set() {
        let mut c = Config::load(None).expect("config");
        assert!(!enabled(&c));
        c.oidc_issuer = "https://id.example.org".into();
        assert!(!enabled(&c));
        c.oidc_client_id = "me".into();
        assert!(enabled(&c));
        // An empty list lets nobody in instead of falling back to an invitation code.
        assert!(c.oidc_people.is_empty());
    }

    #[test]
    fn the_hint_is_a_plain_name_or_nothing() {
        assert_eq!(app_hint("ChatGPT").as_deref(), Some("app:ChatGPT"));
        assert_eq!(app_hint("https://evil.example"), None);
        assert_eq!(app_hint(""), None);
    }
}
