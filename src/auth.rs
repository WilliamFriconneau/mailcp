//! Signing in to a Google or Microsoft mailbox with OAuth 2.0 (authorization code with PKCE) instead of a password:
//! the authorization address, the exchange of the code, access tokens that are cached and renewed from the refresh
//! token, and the SASL XOAUTH2 string for IMAP and SMTP.
//!
//! Nothing here writes a token to a log or to an error text: a token only goes to the provider's own servers.

use crate::config::Config;
use crate::httpc;
use crate::state::{Account, OAuthLink, Store, now};
use crate::util::{self, Res, percent_encode};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Provider {
    Google,
    Microsoft,
}

/// The kinds of server a token is for. Google: one token covers all. Microsoft: a token covers one resource, so mail
/// (outlook.office.com) and Graph (graph.microsoft.com) each get their own, from the same refresh token.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Resource {
    Mail,
    Dav,
    Graph,
    /// Google Drive (meeting notes). Google: the same token as everything else.
    Drive,
}

#[derive(Clone, Debug)]
pub struct Endpoints {
    pub auth_url: String,
    pub token_url: String,
    pub userinfo_url: String,
}

pub const RECONNECT: &str = "this mailbox must be reconnected: open the page of this server and press Reconnect";

const GOOGLE_SCOPES: &str = "openid email https://mail.google.com/ https://www.googleapis.com/auth/calendar https://www.googleapis.com/auth/carddav";
/// Read access to the files Google Meet made in Drive (notes, transcripts). A restricted scope: it is asked for only
/// when the person ticks the option, never with the others. Not `drive.readonly`: it reaches the Meet files only.
pub const DRIVE_MEET_SCOPE: &str = "https://www.googleapis.com/auth/drive.meet.readonly";
const MS_MAIL_SCOPES: &str =
    "https://outlook.office.com/IMAP.AccessAsUser.All https://outlook.office.com/SMTP.Send offline_access";
const MS_GRAPH_SCOPES: &str = "https://graph.microsoft.com/User.Read https://graph.microsoft.com/Calendars.ReadWrite https://graph.microsoft.com/Tasks.ReadWrite https://graph.microsoft.com/Contacts.ReadWrite offline_access";

impl Provider {
    pub fn parse(s: &str) -> Option<Provider> {
        match s.to_ascii_lowercase().as_str() {
            "google" => Some(Provider::Google),
            "microsoft" => Some(Provider::Microsoft),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Provider::Google => "google",
            Provider::Microsoft => "microsoft",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Provider::Google => "Google",
            Provider::Microsoft => "Microsoft",
        }
    }

    pub fn imap(self) -> (&'static str, u16) {
        match self {
            Provider::Google => ("imap.gmail.com", 993),
            Provider::Microsoft => ("outlook.office365.com", 993),
        }
    }

    pub fn smtp(self) -> (&'static str, u16) {
        match self {
            Provider::Google => ("smtp.gmail.com", 587),
            Provider::Microsoft => ("smtp-mail.outlook.com", 587),
        }
    }

    pub fn endpoints(self) -> Endpoints {
        match self {
            Provider::Google => Endpoints {
                auth_url: "https://accounts.google.com/o/oauth2/v2/auth".into(),
                token_url: test_override("GOOGLE_TOKEN_URL")
                    .unwrap_or_else(|| "https://oauth2.googleapis.com/token".into()),
                userinfo_url: "https://openidconnect.googleapis.com/v1/userinfo".into(),
            },
            Provider::Microsoft => Endpoints {
                auth_url: "https://login.microsoftonline.com/common/oauth2/v2.0/authorize".into(),
                token_url: "https://login.microsoftonline.com/common/oauth2/v2.0/token".into(),
                userinfo_url: "https://graph.microsoft.com/v1.0/me".into(),
            },
        }
    }

    /// Everything asked at once when the person signs in. Microsoft: Graph first, so the token that comes with the
    /// code is the one that reads the address of the account.
    pub fn authorize_scopes(self) -> String {
        match self {
            Provider::Google => GOOGLE_SCOPES.to_string(),
            Provider::Microsoft => format!("{MS_GRAPH_SCOPES} {MS_MAIL_SCOPES}"),
        }
    }

    /// The same, with the meeting notes option: Google adds the Drive scope for the Meet files. Microsoft has no such
    /// option, and ignores it.
    pub fn authorize_scopes_with(self, drive_notes: bool) -> String {
        match self {
            Provider::Google if drive_notes => format!("{GOOGLE_SCOPES} {DRIVE_MEET_SCOPE}"),
            _ => self.authorize_scopes(),
        }
    }

    /// The scopes of one access token (Microsoft only: a token is for one resource). Google: none, one token for all.
    fn refresh_scope(self, r: Resource) -> Option<&'static str> {
        match (self, r) {
            (Provider::Google, _) => None,
            (Provider::Microsoft, Resource::Graph) => Some(MS_GRAPH_SCOPES),
            (Provider::Microsoft, _) => Some(MS_MAIL_SCOPES),
        }
    }
}

/// The application registered by the owner at the provider.
#[derive(Clone)]
pub struct Client {
    pub id: String,
    pub secret: String,
}

impl std::fmt::Debug for Client {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Client")
            .field("id", &self.id)
            .field("secret", &"<hidden>")
            .finish()
    }
}

impl Config {
    /// The client of a provider, if its options are filled in.
    pub fn oauth_client(&self, p: Provider) -> Option<Client> {
        let (id, secret) = match p {
            Provider::Google => (&self.google_client_id, &self.google_client_secret),
            Provider::Microsoft => (&self.microsoft_client_id, &String::new()),
        };
        // Google needs the secret of a web client; Microsoft is a public client.
        (!id.is_empty() && (p == Provider::Microsoft || !secret.is_empty())).then(|| Client {
            id: id.clone(),
            secret: secret.clone(),
        })
    }
}

/// Debug builds only (what `cargo build` makes, never the release binary): an address or a value read from
/// `MAILCP_TEST_<name>` that stands in for a Google server, so that the end-to-end test can put fake servers in its
/// place. The release build ignores these variables altogether.
pub fn test_override(name: &str) -> Option<String> {
    if !cfg!(debug_assertions) {
        return None;
    }
    std::env::var(format!("MAILCP_TEST_{name}"))
        .ok()
        .filter(|v| !v.is_empty())
}

pub fn not_configured(p: Provider) -> String {
    match p {
        Provider::Google => {
            "Google sign-in is not set up: fill google_client_id and google_client_secret in the add-on options".into()
        }
        Provider::Microsoft => "Microsoft sign-in is not set up: fill microsoft_client_id in the add-on options".into(),
    }
}

/// The same, for the page, in the language of the browser.
pub fn not_configured_in(p: Provider, l: crate::i18n::Lang) -> String {
    match (l, p) {
        (crate::i18n::Lang::En, _) => not_configured(p),
        (_, Provider::Google) => {
            "La connexion Google n'est pas configurée : renseignez google_client_id et google_client_secret dans les options de l'add-on".into()
        }
        (_, Provider::Microsoft) => {
            "La connexion Microsoft n'est pas configurée : renseignez microsoft_client_id dans les options de l'add-on".into()
        }
    }
}

// ---- PKCE and the authorization address ----

/// (code_verifier, code_challenge) of RFC 7636, method S256.
pub fn pkce() -> (String, String) {
    let verifier = URL_SAFE_NO_PAD.encode(util::random_bytes::<32>());
    let challenge = challenge_of(&verifier);
    (verifier, challenge)
}

pub fn challenge_of(verifier: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()))
}

#[allow(clippy::too_many_arguments)]
pub fn authorize_url(
    p: Provider,
    ep: &Endpoints,
    client_id: &str,
    redirect: &str,
    state: &str,
    challenge: &str,
    login_hint: Option<&str>,
    drive_notes: bool,
) -> String {
    let mut q = vec![
        ("client_id", client_id.to_string()),
        ("redirect_uri", redirect.to_string()),
        ("response_type", "code".to_string()),
        ("scope", p.authorize_scopes_with(drive_notes)),
        ("state", state.to_string()),
        ("code_challenge", challenge.to_string()),
        ("code_challenge_method", "S256".to_string()),
    ];
    match p {
        // `offline` and `consent`: without them Google may not send a refresh token.
        Provider::Google => {
            q.push(("access_type", "offline".into()));
            q.push(("prompt", "consent".into()));
            // Incremental authorization: what the account already granted is kept next to the Drive scope.
            if drive_notes {
                q.push(("include_granted_scopes", "true".into()));
            }
        }
        Provider::Microsoft => {
            q.push(("response_mode", "query".into()));
            q.push(("prompt", "select_account".into()));
        }
    }
    // The address the person typed: the sign-in page of the provider opens on that account.
    if let Some(h) = login_hint.filter(|h| !h.is_empty()) {
        q.push(("login_hint", h.to_string()));
    }
    let body: Vec<String> = q.iter().map(|(k, v)| format!("{k}={}", percent_encode(v))).collect();
    format!("{}?{}", ep.auth_url, body.join("&"))
}

/// What the person pastes (the address of the tab after signing in, or only its query) or the callback receives:
/// (code, state, error).
pub fn parse_return(text: &str) -> (Option<String>, Option<String>, Option<String>) {
    let t = text.trim();
    let query = match t.split_once('?') {
        Some((_, q)) => q,
        None => t,
    };
    let query = query.split('#').next().unwrap_or("");
    let f = util::form(query);
    let get = |k: &str| f.get(k).map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
    (get("code"), get("state"), get("error"))
}

// ---- the token endpoint ----

#[derive(Debug)]
pub enum TokenError {
    /// The refresh token (or code) is no good any more: the person must sign in again.
    Reconnect(String),
    Other(String),
}

impl TokenError {
    pub fn message(&self) -> String {
        match self {
            TokenError::Reconnect(m) | TokenError::Other(m) => m.clone(),
        }
    }
}

#[derive(Debug)]
pub struct Tokens {
    pub access_token: String,
    pub expires_in: i64,
    pub refresh_token: Option<String>,
    /// The scopes the provider says it granted (space separated), when it says.
    pub scope: Option<String>,
}

impl Tokens {
    /// Whether the person granted the Drive scope for meeting notes. A provider that does not list its scopes is
    /// believed on what was asked.
    pub fn grants_drive_notes(&self, asked: bool) -> bool {
        match &self.scope {
            Some(s) => s.split_whitespace().any(|x| x == DRIVE_MEET_SCOPE),
            None => asked,
        }
    }
}

fn form_body(f: &[(&str, &str)]) -> String {
    f.iter()
        .map(|(k, v)| format!("{k}={}", percent_encode(v)))
        .collect::<Vec<_>>()
        .join("&")
}

/// The text of an error answer, without anything that could be a token.
fn describe(v: &Value) -> String {
    let err = v["error"].as_str().unwrap_or("error");
    let desc = v["error_description"].as_str().unwrap_or("");
    let first = desc.lines().next().unwrap_or("");
    util::truncate(&format!("{err}: {first}"), 200)
}

fn token_call(url: &str, form: &[(&str, &str)]) -> Result<Tokens, TokenError> {
    let a = httpc::request_oauth(
        "POST",
        url,
        &[
            (
                "Content-Type".to_string(),
                "application/x-www-form-urlencoded".to_string(),
            ),
            ("Accept".to_string(), "application/json".to_string()),
        ],
        form_body(form).as_bytes(),
        Duration::from_secs(30),
    )
    .map_err(|e| TokenError::Other(e.to_string()))?;
    let v: Value = serde_json::from_slice(&a.body).unwrap_or(Value::Null);
    if a.status == 200
        && let Some(t) = v["access_token"].as_str()
    {
        return Ok(Tokens {
            access_token: t.to_string(),
            expires_in: v["expires_in"].as_i64().unwrap_or(3600),
            refresh_token: v["refresh_token"]
                .as_str()
                .filter(|s| !s.is_empty())
                .map(str::to_string),
            scope: v["scope"].as_str().map(str::to_string),
        });
    }
    let code = v["error"].as_str().unwrap_or("");
    let text = format!("the provider refused the sign-in ({})", describe(&v));
    if matches!(code, "invalid_grant" | "interaction_required" | "consent_required") {
        Err(TokenError::Reconnect(text))
    } else if a.status >= 400 || !code.is_empty() {
        Err(TokenError::Other(text))
    } else {
        Err(TokenError::Other(format!(
            "the provider answered {} without a token",
            a.status
        )))
    }
}

pub fn exchange_code(
    ep: &Endpoints,
    client: &Client,
    redirect: &str,
    code: &str,
    verifier: &str,
) -> Result<Tokens, TokenError> {
    let mut f = vec![
        ("grant_type", "authorization_code"),
        ("code", code),
        ("redirect_uri", redirect),
        ("client_id", client.id.as_str()),
        ("code_verifier", verifier),
    ];
    if !client.secret.is_empty() {
        f.push(("client_secret", client.secret.as_str()));
    }
    token_call(&ep.token_url, &f)
}

pub fn refresh_call(
    ep: &Endpoints,
    client: &Client,
    refresh_token: &str,
    scope: Option<&str>,
) -> Result<Tokens, TokenError> {
    let mut f = vec![
        ("grant_type", "refresh_token"),
        ("refresh_token", refresh_token),
        ("client_id", client.id.as_str()),
    ];
    if !client.secret.is_empty() {
        f.push(("client_secret", client.secret.as_str()));
    }
    if let Some(s) = scope {
        f.push(("scope", s));
    }
    token_call(&ep.token_url, &f)
}

/// The addresses an account is known by, the one to use first: from the answer of userinfo (Google) or Graph `/me`
/// (Microsoft: the sign-in name, then `mail`). A mailbox created earlier may carry either, so a reconnection accepts both.
pub fn emails_from_userinfo(p: Provider, v: &Value) -> Vec<String> {
    let pick = |k: &str| {
        v[k].as_str()
            .map(str::trim)
            .filter(|s| s.contains('@'))
            .map(str::to_string)
    };
    match p {
        // An address Google has not verified is not an identity.
        Provider::Google => {
            let verified = match &v["email_verified"] {
                Value::Bool(b) => *b,
                Value::String(s) => s.eq_ignore_ascii_case("true"),
                _ => false,
            };
            verified.then(|| pick("email")).flatten().into_iter().collect()
        }
        // The sign-in name is set by the directory; `mail` is an attribute a user may be able to edit, so it comes
        // second, and only for recognising a mailbox that already exists.
        Provider::Microsoft => {
            let mut v: Vec<String> = pick("userPrincipalName").into_iter().collect();
            if let Some(m) = pick("mail")
                && !v.iter().any(|x| x.eq_ignore_ascii_case(&m))
            {
                v.push(m);
            }
            v
        }
    }
}

/// The address to create a mailbox with.
#[cfg(test)]
pub fn email_from_userinfo(p: Provider, v: &Value) -> Option<String> {
    emails_from_userinfo(p, v).into_iter().next()
}

pub fn account_emails(p: Provider, ep: &Endpoints, access_token: &str) -> Res<Vec<String>> {
    let a = httpc::request_oauth(
        "GET",
        &ep.userinfo_url,
        &[
            ("Authorization".to_string(), format!("Bearer {access_token}")),
            ("Accept".to_string(), "application/json".to_string()),
        ],
        b"",
        Duration::from_secs(30),
    )?;
    if a.status != 200 {
        return Err(format!(
            "cannot read the address of the account (the provider answered {})",
            a.status
        )
        .into());
    }
    let v: Value = serde_json::from_slice(&a.body).map_err(|_| "unreadable answer from the provider".to_string())?;
    let v = emails_from_userinfo(p, &v);
    if v.is_empty() {
        return Err("the provider did not give a verified email address for this account".into());
    }
    Ok(v)
}

// ---- SASL XOAUTH2 ----

/// The initial client response of XOAUTH2 (before base64).
pub fn xoauth2_string(user: &str, token: &str) -> String {
    format!("user={user}\x01auth=Bearer {token}\x01\x01")
}

/// The same, in base64, as `AUTHENTICATE XOAUTH2` sends it.
pub fn xoauth2_initial_response(user: &str, token: &str) -> String {
    STANDARD.encode(xoauth2_string(user, token))
}

// ---- the session of a mailbox ----

struct Inner {
    refresh: String,
    reconnect: bool,
    tokens: HashMap<Resource, (String, i64)>,
}

/// The access tokens of one mailbox, kept until they expire and renewed from its refresh token.
pub struct Session {
    pub serial: u64,
    pub provider: Provider,
    endpoints: Endpoints,
    client: Client,
    person: String,
    id: String,
    store: Option<Arc<Store>>,
    inner: Mutex<Inner>,
}

impl Session {
    pub fn new(
        provider: Provider,
        endpoints: Endpoints,
        client: Client,
        who: (&str, &str),
        link: &OAuthLink,
        store: Option<Arc<Store>>,
    ) -> Arc<Session> {
        static SERIAL: AtomicU64 = AtomicU64::new(1);
        Arc::new(Session {
            serial: SERIAL.fetch_add(1, Ordering::Relaxed),
            provider,
            endpoints,
            client,
            person: who.0.to_string(),
            id: who.1.to_string(),
            store,
            inner: Mutex::new(Inner {
                refresh: link.refresh_token.clone(),
                reconnect: link.needs_reconnect,
                tokens: HashMap::new(),
            }),
        })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn matches(&self, link: &OAuthLink) -> bool {
        let i = self.lock();
        i.refresh == link.refresh_token && i.reconnect == link.needs_reconnect
    }

    #[cfg(test)]
    pub fn needs_reconnect(&self) -> bool {
        self.lock().reconnect
    }

    /// Forgets the cached access token of a resource: the server refused it.
    pub fn invalidate(&self, r: Resource) {
        let key = if self.provider == Provider::Google {
            Resource::Mail
        } else {
            r
        };
        self.lock().tokens.remove(&key);
    }

    /// A valid access token for the resource: the cached one, or a new one. A refresh token the provider refuses
    /// marks the mailbox as to reconnect.
    pub fn token(&self, r: Resource) -> Res<String> {
        let key = if self.provider == Provider::Google {
            Resource::Mail
        } else {
            r
        };
        let mut i = self.lock();
        if i.reconnect {
            return Err(RECONNECT.into());
        }
        if let Some((t, exp)) = i.tokens.get(&key)
            && *exp > now() + 60
        {
            return Ok(t.clone());
        }
        match refresh_call(
            &self.endpoints,
            &self.client,
            &i.refresh,
            self.provider.refresh_scope(key),
        ) {
            Ok(t) => {
                i.tokens.insert(key, (t.access_token.clone(), now() + t.expires_in));
                if let Some(new) = t.refresh_token
                    && new != i.refresh
                {
                    i.refresh = new.clone();
                    if let Some(s) = &self.store
                        && let Err(e) = s.set_refresh_token(&self.person, &self.id, &new)
                    {
                        eprintln!("cannot keep the new refresh token of {}: {e}", self.id);
                    }
                }
                Ok(t.access_token)
            }
            Err(TokenError::Reconnect(m)) => {
                i.reconnect = true;
                i.tokens.clear();
                if let Some(s) = &self.store
                    && let Err(e) = s.set_reconnect(&self.person, &self.id, true)
                {
                    eprintln!("cannot flag {} to reconnect: {e}", self.id);
                }
                eprintln!("mailbox {} of {} must be reconnected: {m}", self.id, self.person);
                Err(format!("{RECONNECT} ({m})").into())
            }
            Err(TokenError::Other(m)) => Err(m.into()),
        }
    }
}

/// One session per mailbox, replaced when the mailbox is reconnected.
pub fn session_for(a: &Account, cfg: &Config, store: &Arc<Store>) -> Res<Arc<Session>> {
    type Registry = Mutex<HashMap<(String, String), Arc<Session>>>;
    static ALL: OnceLock<Registry> = OnceLock::new();
    let link = a.oauth.as_ref().ok_or("this mailbox uses a password")?;
    let provider = Provider::parse(&link.provider).ok_or_else(|| format!("unknown provider {}", link.provider))?;
    let mut all = ALL
        .get_or_init(|| Mutex::new(HashMap::new()))
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let key = (a.person.clone(), a.id.clone());
    if let Some(s) = all.get(&key)
        && s.provider == provider
        && s.matches(link)
    {
        return Ok(s.clone());
    }
    let client = cfg.oauth_client(provider).ok_or_else(|| not_configured(provider))?;
    let s = Session::new(
        provider,
        provider.endpoints(),
        client,
        (&a.person, &a.id),
        link,
        Some(store.clone()),
    );
    all.insert(key, s.clone());
    Ok(s)
}

// ---- sign-ins in progress ----

pub const FLOW_TTL: i64 = 600;
const MAX_FLOWS: usize = 20;

/// A sign-in started on the page and not yet finished. Kept in memory only.
pub struct Flow {
    pub person: String,
    pub provider: Provider,
    pub verifier: String,
    pub expires: i64,
    /// The mailbox to reconnect, if it is not a new one.
    pub reconnect: Option<String>,
    /// The name the person gave the new mailbox; empty: its address.
    pub label: String,
    /// The person ticked the meeting notes option (Google only): the Drive scope was asked for.
    pub drive_notes: bool,
}

#[derive(Default)]
pub struct Flows(Mutex<HashMap<String, Flow>>);

impl Flows {
    /// Starts a sign-in: its `state` and the PKCE challenge to put in the authorization address.
    pub fn start(
        &self,
        person: &str,
        provider: Provider,
        reconnect: Option<String>,
        label: &str,
        drive_notes: bool,
    ) -> Option<(String, String)> {
        let mut m = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let t = now();
        m.retain(|_, f| f.expires > t);
        if m.values().filter(|f| f.person == person).count() >= MAX_FLOWS {
            return None;
        }
        let state = util::token();
        let (verifier, challenge) = pkce();
        m.insert(
            state.clone(),
            Flow {
                person: person.to_string(),
                provider,
                verifier,
                expires: t + FLOW_TTL,
                reconnect,
                label: label.to_string(),
                drive_notes: drive_notes && provider == Provider::Google,
            },
        );
        Some((state, challenge))
    }

    /// The flow of this state, used up: good once, for the person who started it, before it expires.
    pub fn take(&self, state: &str, person: &str) -> Option<Flow> {
        let mut m = self.0.lock().unwrap_or_else(|e| e.into_inner());
        // Someone else's state is left alone: a wrong person must not be able to use up a sign-in that is not theirs.
        if m.get(state)?.person != person {
            return None;
        }
        let f = m.remove(state)?;
        (f.expires > now()).then_some(f)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn link(rt: &str) -> OAuthLink {
        OAuthLink {
            provider: "google".into(),
            refresh_token: rt.into(),
            needs_reconnect: false,
            drive_notes: false,
        }
    }

    /// A token server on this machine (see `testutil`): the address of its `/token` and the requests it got.
    fn fake_server(answers: Vec<(u16, String)>) -> (String, crate::testutil::Seen) {
        let (base, seen) = crate::testutil::fake_server(answers);
        (format!("{base}/token"), seen)
    }

    fn session(token_url: &str, provider: Provider, store: Option<Arc<Store>>, rt: &str) -> Arc<Session> {
        Session::new(
            provider,
            Endpoints {
                auth_url: String::new(),
                token_url: token_url.into(),
                userinfo_url: String::new(),
            },
            Client {
                id: "cid".into(),
                secret: if provider == Provider::Google {
                    "sec".into()
                } else {
                    String::new()
                },
            },
            ("ann", "gmail"),
            &link(rt),
            store,
        )
    }

    #[test]
    fn xoauth2_is_user_bearer_and_two_control_a() {
        let raw = xoauth2_string("someuser@example.com", "ya29.fake-token");
        assert_eq!(
            raw,
            "user=someuser@example.com\u{1}auth=Bearer ya29.fake-token\u{1}\u{1}"
        );
        let b64 = xoauth2_initial_response("someuser@example.com", "ya29.fake-token");
        assert_eq!(STANDARD.decode(&b64).expect("base64"), raw.as_bytes());
        assert!(!b64.contains('\n') && !b64.contains(' '));
        // The prefix is the same for any token: the base64 of "user=a@b.c\x01auth=Bearer ".
        assert!(b64.starts_with("dXNlcj1zb21ldXNlckBleGFtcGxlLmNvbQFhdXRoPUJlYXJlciB5YTI5"));
    }

    #[test]
    fn pkce_challenge_is_the_s256_of_the_verifier() {
        // The example of RFC 7636, appendix B.
        assert_eq!(
            challenge_of("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"),
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        );
        let (v, c) = pkce();
        assert!(v.len() >= 43 && v.len() <= 128);
        assert_eq!(challenge_of(&v), c);
        assert_ne!(pkce().0, v);
    }

    #[test]
    fn the_authorization_address_carries_state_pkce_and_the_provider_scopes() {
        let g = authorize_url(
            Provider::Google,
            &Provider::Google.endpoints(),
            "cid.apps.example",
            "https://node.example.org:8796/connect/callback",
            "st4te",
            "chal",
            Some("ann+x@example.org"),
            false,
        );
        assert!(g.contains("login_hint=ann%2Bx%40example.org"), "{g}");
        assert!(g.starts_with("https://accounts.google.com/o/oauth2/v2/auth?"));
        for want in [
            "state=st4te",
            "code_challenge=chal",
            "code_challenge_method=S256",
            "response_type=code",
            "access_type=offline",
            "prompt=consent",
            "redirect_uri=https%3A%2F%2Fnode.example.org%3A8796%2Fconnect%2Fcallback",
            "https%3A%2F%2Fmail.google.com%2F",
            "auth%2Fcalendar",
            "auth%2Fcarddav",
        ] {
            assert!(g.contains(want), "{want} in {g}");
        }
        let m = authorize_url(
            Provider::Microsoft,
            &Provider::Microsoft.endpoints(),
            "cid",
            "https://x/cb",
            "s",
            "c",
            None,
            false,
        );
        assert!(!m.contains("login_hint"));
        assert!(m.contains("login.microsoftonline.com/common/oauth2/v2.0/authorize"));
        for want in [
            "outlook.office.com%2FIMAP.AccessAsUser.All",
            "outlook.office.com%2FSMTP.Send",
            "offline_access",
            "Calendars.ReadWrite",
            "Tasks.ReadWrite",
            "Contacts.ReadWrite",
            "User.Read",
        ] {
            assert!(m.contains(want), "{want} in {m}");
        }
        assert!(!m.contains("client_secret") && !g.contains("client_secret"));
    }

    #[test]
    fn the_drive_scope_is_asked_only_with_the_option_and_only_by_google() {
        let url =
            |p: Provider, drive: bool| authorize_url(p, &p.endpoints(), "cid", "https://x/cb", "s", "c", None, drive);
        let off = url(Provider::Google, false);
        assert!(
            !off.contains("drive") && !off.contains("include_granted_scopes"),
            "{off}"
        );
        assert_eq!(
            Provider::Google.authorize_scopes_with(false),
            Provider::Google.authorize_scopes()
        );
        let on = url(Provider::Google, true);
        assert!(
            on.contains("auth%2Fdrive.meet.readonly") && on.contains("include_granted_scopes=true"),
            "{on}"
        );
        assert!(
            !on.contains("auth%2Fdrive.readonly") && !on.contains("auth%2Fdrive&"),
            "never the whole Drive"
        );
        assert!(on.contains("https%3A%2F%2Fmail.google.com%2F"), "the other scopes stay");
        assert_eq!(url(Provider::Microsoft, true), url(Provider::Microsoft, false));
    }

    #[test]
    fn the_grant_is_read_from_what_google_says_it_granted() {
        let t = |scope: Option<&str>| Tokens {
            access_token: "at".into(),
            expires_in: 1,
            refresh_token: None,
            scope: scope.map(str::to_string),
        };
        let both = format!("openid email {DRIVE_MEET_SCOPE}");
        assert!(t(Some(&both)).grants_drive_notes(false));
        // Asked for, but unticked on Google's page: not granted.
        assert!(!t(Some("openid email https://mail.google.com/")).grants_drive_notes(true));
        // Not asked for: only what the answer lists counts, and without a list, what was asked.
        assert!(!t(None).grants_drive_notes(false) && t(None).grants_drive_notes(true));
        assert!(!t(Some("https://www.googleapis.com/auth/drive.meet.readonly.x")).grants_drive_notes(true));
    }

    #[test]
    fn the_token_answer_keeps_its_scopes() {
        let (url, _) = fake_server(vec![(
            200,
            format!(
                r#"{{"access_token":"at","expires_in":3599,"refresh_token":"rt","scope":"openid {DRIVE_MEET_SCOPE}"}}"#
            ),
        )]);
        let ep = Endpoints {
            auth_url: String::new(),
            token_url: url,
            userinfo_url: String::new(),
        };
        let client = Client {
            id: "c".into(),
            secret: "s".into(),
        };
        let t = exchange_code(&ep, &client, "https://x/cb", "code", "v").expect("tokens");
        assert!(t.grants_drive_notes(false));
    }

    #[test]
    fn what_comes_back_is_read_from_an_address_or_a_query() {
        let (c, s, e) =
            parse_return("https://node.example.org:8796/connect/callback?state=abc&code=4%2F0AX&scope=x#frag");
        assert_eq!((c.as_deref(), s.as_deref(), e), (Some("4/0AX"), Some("abc"), None));
        let (c, s, _) = parse_return("  code=1&state=2 ");
        assert_eq!((c.as_deref(), s.as_deref()), (Some("1"), Some("2")));
        let (c, _, e) = parse_return("http://localhost/connect/callback?error=access_denied&state=2");
        assert_eq!((c, e.as_deref()), (None, Some("access_denied")));
    }

    #[test]
    fn a_flow_is_good_once_for_its_person() {
        let f = Flows::default();
        let (state, _) = f.start("ann", Provider::Google, None, "", false).expect("start");
        assert!(f.take(&state, "bob").is_none(), "not bob's");
        assert!(f.take(&state, "ann").is_some(), "bob's failed try did not use it up");
        assert!(f.take(&state, "ann").is_none(), "good once");
        let (state, _) = f.start("ann", Provider::Google, None, "", false).expect("start");
        assert!(f.take(&state, "ann").is_some());
        let (state, _) = f
            .start("ann", Provider::Microsoft, Some("work".into()), "Work", true)
            .expect("start");
        let got = f.take(&state, "ann").expect("flow");
        assert_eq!(
            (got.provider, got.reconnect.as_deref(), got.label.as_str()),
            (Provider::Microsoft, Some("work"), "Work")
        );
        assert!(!got.drive_notes, "the Drive option is Google's only");
        assert!(f.take(&state, "ann").is_none());
        assert!(f.take("unknown", "ann").is_none());
    }

    #[test]
    fn userinfo_gives_the_address() {
        let g = serde_json::json!({"sub": "1", "email": "ada@example.org", "email_verified": true});
        assert_eq!(
            email_from_userinfo(Provider::Google, &g).as_deref(),
            Some("ada@example.org")
        );
        for bad in [
            serde_json::json!({"email": "ada@example.org"}),
            serde_json::json!({"email": "ada@example.org", "email_verified": false}),
            serde_json::json!({"email": "ada@example.org", "email_verified": "false"}),
        ] {
            assert_eq!(email_from_userinfo(Provider::Google, &bad), None, "{bad}");
        }
        let g = serde_json::json!({"email": "ada@example.org", "email_verified": "true"});
        assert!(email_from_userinfo(Provider::Google, &g).is_some());
        let m = serde_json::json!({"displayName": "Ada", "mail": null, "userPrincipalName": "ada@example.net"});
        assert_eq!(
            email_from_userinfo(Provider::Microsoft, &m).as_deref(),
            Some("ada@example.net")
        );
        let m = serde_json::json!({"mail": "boss@example.org", "userPrincipalName": "ada@example.net"});
        assert_eq!(
            email_from_userinfo(Provider::Microsoft, &m).as_deref(),
            Some("ada@example.net"),
            "the sign-in name wins over the editable mail attribute"
        );
        let m = serde_json::json!({"mail": "ada@example.org"});
        assert_eq!(
            email_from_userinfo(Provider::Microsoft, &m).as_deref(),
            Some("ada@example.org")
        );
        assert_eq!(email_from_userinfo(Provider::Google, &serde_json::json!({})), None);
    }

    #[test]
    fn an_access_token_is_cached_until_it_expires() {
        let (url, seen) = fake_server(vec![
            (
                200,
                r#"{"access_token":"at-1","expires_in":3600,"token_type":"Bearer"}"#.into(),
            ),
            (200, r#"{"access_token":"at-2","expires_in":3600}"#.into()),
        ]);
        let s = session(&url, Provider::Google, None, "rt-1");
        assert_eq!(s.token(Resource::Mail).expect("first"), "at-1");
        // Cached: Google has one token for mail and calendars, so no second call.
        assert_eq!(s.token(Resource::Dav).expect("cached"), "at-1");
        assert_eq!(seen.lock().expect("seen").len(), 1);
        {
            let mut i = s.lock();
            i.tokens.insert(Resource::Mail, ("at-1".into(), now() + 10));
        }
        assert_eq!(
            s.token(Resource::Mail).expect("renewed"),
            "at-2",
            "about to expire: renewed"
        );
        let first = seen.lock().expect("seen")[0].clone();
        assert!(first.contains("grant_type=refresh_token") && first.contains("refresh_token=rt-1"));
        assert!(first.contains("client_id=cid") && first.contains("client_secret=sec"));
        assert!(!first.contains("scope="), "Google: no scope on a refresh");
    }

    #[test]
    fn microsoft_gets_one_token_per_resource_from_the_same_refresh_token() {
        let (url, seen) = fake_server(vec![
            (
                200,
                r#"{"access_token":"mail-at","expires_in":3600,"refresh_token":"rt-2"}"#.into(),
            ),
            (
                200,
                r#"{"access_token":"graph-at","expires_in":3600,"refresh_token":"rt-3"}"#.into(),
            ),
        ]);
        let store = Arc::new(Store::open(None).expect("store"));
        let mut a = Account {
            id: "work".into(),
            person: "ann".into(),
            label: "work".into(),
            user: "ann@example.org".into(),
            ..Default::default()
        };
        a.oauth = Some(OAuthLink {
            provider: "microsoft".into(),
            refresh_token: "rt-1".into(),
            needs_reconnect: false,
            drive_notes: false,
        });
        store.put_account(a).expect("put");
        let s = Session::new(
            Provider::Microsoft,
            Endpoints {
                auth_url: String::new(),
                token_url: url,
                userinfo_url: String::new(),
            },
            Client {
                id: "cid".into(),
                secret: String::new(),
            },
            ("ann", "work"),
            &OAuthLink {
                provider: "microsoft".into(),
                refresh_token: "rt-1".into(),
                needs_reconnect: false,
                drive_notes: false,
            },
            Some(store.clone()),
        );
        assert_eq!(s.token(Resource::Mail).expect("mail"), "mail-at");
        assert_eq!(s.token(Resource::Graph).expect("graph"), "graph-at");
        assert_eq!(s.token(Resource::Mail).expect("cached"), "mail-at");
        let seen = seen.lock().expect("seen");
        assert!(
            seen[0].contains("outlook.office.com") && !seen[0].contains("graph.microsoft.com"),
            "{}",
            seen[0]
        );
        assert!(
            seen[1].contains("graph.microsoft.com") && seen[1].contains("refresh_token=rt-2"),
            "{}",
            seen[1]
        );
        assert!(!seen[0].contains("client_secret"), "a public client has no secret");
        // The rotated refresh token was kept.
        assert_eq!(
            store.account("ann", "work").expect("a").oauth.expect("l").refresh_token,
            "rt-3"
        );
    }

    #[test]
    fn invalid_grant_marks_the_mailbox_to_reconnect() {
        let (url, seen) = fake_server(vec![(
            400,
            r#"{"error":"invalid_grant","error_description":"Token has been expired or revoked."}"#.into(),
        )]);
        let store = Arc::new(Store::open(None).expect("store"));
        let a = Account {
            id: "gmail".into(),
            person: "ann".into(),
            label: "gmail".into(),
            user: "ann@example.org".into(),
            oauth: Some(link("rt-dead")),
            ..Default::default()
        };
        store.put_account(a).expect("put");
        let s = session(&url, Provider::Google, Some(store.clone()), "rt-dead");
        let e = s.token(Resource::Mail).expect_err("refused");
        assert!(e.contains("reconnected") && !e.contains("rt-dead"), "{e}");
        assert!(s.needs_reconnect());
        assert!(
            store
                .account("ann", "gmail")
                .expect("a")
                .oauth
                .expect("l")
                .needs_reconnect
        );
        // No new call to the provider: the answer is immediate.
        assert!(s.token(Resource::Mail).is_err());
        assert_eq!(seen.lock().expect("seen").len(), 1);
    }

    #[test]
    fn another_failure_is_not_a_reconnect() {
        let (url, _) = fake_server(vec![(503, r#"{"error":"temporarily_unavailable"}"#.into())]);
        let s = session(&url, Provider::Google, None, "rt");
        let e = s.token(Resource::Mail).expect_err("failed");
        assert!(!e.contains("reconnected"));
        assert!(!s.needs_reconnect());
    }

    #[test]
    fn the_code_is_exchanged_with_the_verifier_and_no_secret_for_a_public_client() {
        let (url, seen) = fake_server(vec![(
            200,
            r#"{"access_token":"at","expires_in":3599,"refresh_token":"rt","scope":"x"}"#.into(),
        )]);
        let ep = Endpoints {
            auth_url: String::new(),
            token_url: url,
            userinfo_url: String::new(),
        };
        let client = Client {
            id: "pub".into(),
            secret: String::new(),
        };
        let t = exchange_code(&ep, &client, "https://x/cb", "the-code", "the-verifier").expect("tokens");
        assert_eq!(
            (t.access_token.as_str(), t.refresh_token.as_deref()),
            ("at", Some("rt"))
        );
        let body = seen.lock().expect("seen")[0].clone();
        for want in [
            "grant_type=authorization_code",
            "code=the-code",
            "code_verifier=the-verifier",
            "redirect_uri=https%3A%2F%2Fx%2Fcb",
        ] {
            assert!(body.contains(want), "{want} in {body}");
        }
        assert!(!body.contains("client_secret"));
    }

    #[test]
    fn a_google_client_needs_its_secret_a_microsoft_one_does_not() {
        let mut c = Config::load(None).expect("config");
        assert!(c.oauth_client(Provider::Google).is_none() && c.oauth_client(Provider::Microsoft).is_none());
        c.google_client_id = "g".into();
        assert!(c.oauth_client(Provider::Google).is_none());
        c.google_client_secret = "s".into();
        assert!(c.oauth_client(Provider::Google).is_some());
        c.microsoft_client_id = "m".into();
        assert_eq!(c.oauth_client(Provider::Microsoft).expect("ms").secret, "");
        assert!(!format!("{:?}", c.oauth_client(Provider::Google)).contains("\"s\""));
    }
}
