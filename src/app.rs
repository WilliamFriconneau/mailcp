//! The application: shared state, rate limits, and the routing of a request to the MCP endpoint, the OAuth
//! endpoints or the page.

use crate::auth::Flows;
use crate::config::Config;
use crate::http::{Origin, Req, Resp};
use crate::state::{Store, now};
use crate::{mcp, oauth, uploads, web};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

pub struct App {
    pub cfg: Config,
    pub store: Arc<Store>,
    pub limits: Limiter,
    /// Pending approvals: nonce -> what was shown to the person.
    pub consents: Mutex<HashMap<String, Consent>>,
    /// Account sign-ins of people connecting an assistant.
    pub signins: crate::signin::Signins,
    /// Google and Microsoft sign-ins started on the page and not yet finished.
    pub flows: Flows,
    /// The lookups the page makes to recognise a provider (DNS, autoconfig); replaced by answers in tests.
    pub net: crate::provider::Net,
}

pub struct Consent {
    pub person: String,
    pub expires: i64,
    /// A digest of the authorization request the page was shown for.
    pub digest: String,
    /// Once approved: where the browser was sent. A second submission of the same page (the browser did not
    /// follow the first redirect) is sent there again instead of failing.
    pub approved: Option<String>,
}

/// Counts events per key in a sliding window.
#[derive(Default)]
pub struct Limiter(Mutex<HashMap<String, Vec<i64>>>);

impl Limiter {
    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<String, Vec<i64>>> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Records an event; false when the key already had `max` events in the last `window` seconds.
    pub fn hit(&self, key: &str, max: usize, window: i64) -> bool {
        let t = now();
        let mut m = self.lock();
        if m.len() > 5000 {
            m.retain(|_, v| v.iter().any(|x| *x > t - 3600));
        }
        let v = m.entry(key.to_string()).or_default();
        v.retain(|x| *x > t - window);
        if v.len() >= max {
            return false;
        }
        v.push(t);
        true
    }

    /// True when the key has reached `max` events in the window, without recording one.
    pub fn blocked(&self, key: &str, max: usize, window: i64) -> bool {
        let t = now();
        self.lock()
            .get(key)
            .is_some_and(|v| v.iter().filter(|x| **x > t - window).count() >= max)
    }
}

impl App {
    pub fn new(cfg: Config, store: Store) -> App {
        App {
            cfg,
            store: Arc::new(store),
            limits: Limiter::default(),
            consents: Mutex::new(HashMap::new()),
            flows: Flows::default(),
            signins: Default::default(),
            net: crate::provider::Net::real(),
        }
    }

    /// A mailbox ready to use (for a signed-in one, with its tokens looked after).
    pub fn mailbox(&self, a: &crate::state::Account) -> crate::tools::Mailbox {
        crate::tools::Mailbox::resolve(a, &self.cfg, &self.store)
    }

    /// The person behind a request that came through the tailnet or Home Assistant door.
    pub fn person_of(&self, req: &Req) -> Option<String> {
        match &req.origin {
            Origin::Tailnet(Some(login)) => self.cfg.tailnet_users.get(login).cloned(),
            Origin::Ingress(Some(user)) => Some(user.clone()),
            _ => None,
        }
    }

    pub fn is_admin(&self, person: &str) -> bool {
        self.cfg.admins.iter().any(|a| a == person)
    }
}

/// The health check: counts and a time, nothing about a person (no address, no name).
fn health(app: &App) -> Resp {
    let (accounts, oauth_errors_24h, last_ok_provider_call) = app.store.health();
    Resp::json(
        200,
        &serde_json::json!({
            "ok": true,
            "version": env!("CARGO_PKG_VERSION"),
            "accounts": accounts,
            "oauth_errors_24h": oauth_errors_24h,
            "last_ok_provider_call": last_ok_provider_call,
        }),
    )
}

pub fn route(app: &App, req: Req) -> Resp {
    let path = req.path.trim_end_matches('/');
    // The upload of a file to attach to a mail, with the same authentication as the MCP endpoint next to it.
    if uploads::is_upload_path(path) {
        let name = path.strip_prefix("/mcp/").and_then(|r| r.strip_suffix("/attachments"));
        return uploads::handle(app, &req, name);
    }
    // Each person has an address of their own: /mcp/<person>.
    if let Some(name) = path.strip_prefix("/mcp/") {
        return mcp::handle(app, &req, Some(name));
    }
    if let Some(name) = path.strip_prefix("/.well-known/oauth-protected-resource/mcp/") {
        return oauth::protected_resource(app, &req, Some(name));
    }
    match path {
        "/health" => health(app),
        "/mcp" => mcp::handle(app, &req, None),
        "/.well-known/oauth-protected-resource" | "/.well-known/oauth-protected-resource/mcp" => {
            oauth::protected_resource(app, &req, None)
        }
        "/.well-known/oauth-authorization-server" | "/.well-known/openid-configuration" => {
            oauth::authorization_server(app, &req)
        }
        "/oauth/register" => oauth::register(app, &req),
        "/oauth/token" => oauth::token(app, &req),
        "/oauth/authorize" => oauth::authorize(app, &req),
        crate::signin::CALLBACK_PATH => oauth::signed_in(app, &req),
        _ => web::handle(app, &req),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http::Origin;
    use crate::state::{Account, AuditEntry, Store};

    fn get(app: &App, origin: Origin) -> serde_json::Value {
        let req = Req {
            method: "GET".into(),
            path: "/health".into(),
            query: Default::default(),
            headers: Default::default(),
            body: vec![],
            ip: "203.0.113.1".into(),
            origin,
        };
        let r = route(app, req);
        assert_eq!(r.status, 200);
        serde_json::from_slice(&r.body).expect("json")
    }

    #[test]
    fn health_counts_and_says_nothing_about_anyone() {
        let app = App::new(
            crate::config::Config::load(None).expect("config"),
            Store::open(None).expect("store"),
        );
        let v = get(&app, Origin::Public);
        assert_eq!(
            (v["ok"].clone(), v["accounts"].clone(), v["oauth_errors_24h"].clone()),
            (true.into(), 0.into(), 0.into())
        );
        assert!(v["last_ok_provider_call"].is_null() && v["version"].is_string());
        app.store
            .put_account(Account {
                person: "ann".into(),
                label: "Home".into(),
                user: "ann@example.com".into(),
                ..Account::default()
            })
            .expect("account");
        let entry = |ok: bool, tool: &str, ts: i64| AuditEntry {
            ts,
            conn: "c".into(),
            client: "Claude".into(),
            tool: tool.into(),
            ok,
            ..AuditEntry::default()
        };
        let now = crate::state::now();
        app.store.record_oauth(entry(false, "oauth:code", now));
        app.store.record_oauth(entry(false, "oauth:code", now - 2 * 86_400));
        app.store.record_call(entry(true, "list_mails", now - 5));
        let v = get(&app, Origin::Tailnet(None));
        assert_eq!(
            (v["accounts"].clone(), v["oauth_errors_24h"].clone()),
            (1.into(), 1.into())
        );
        assert_eq!(v["last_ok_provider_call"], serde_json::json!(now - 5));
        let text = v.to_string();
        assert!(
            !text.contains("ann") && !text.contains("Home") && !text.contains("example.com"),
            "{text}"
        );
    }
}
