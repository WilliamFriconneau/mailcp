//! The application: shared state, rate limits, and the routing of a request to the MCP endpoint, the OAuth
//! endpoints or the page.

use crate::auth::Flows;
use crate::config::Config;
use crate::http::{Origin, Req, Resp};
use crate::state::{Store, now};
use crate::{mcp, oauth, web};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

pub struct App {
    pub cfg: Config,
    pub store: Arc<Store>,
    pub limits: Limiter,
    /// Pending approvals: nonce -> what was shown to the person.
    pub consents: Mutex<HashMap<String, Consent>>,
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

pub fn route(app: &App, req: Req) -> Resp {
    let path = req.path.trim_end_matches('/');
    // Each person has an address of their own: /mcp/<person>.
    if let Some(name) = path.strip_prefix("/mcp/") {
        return mcp::handle(app, &req, Some(name));
    }
    if let Some(name) = path.strip_prefix("/.well-known/oauth-protected-resource/mcp/") {
        return oauth::protected_resource(app, Some(name));
    }
    match path {
        "/health" => Resp::json(
            200,
            &serde_json::json!({"ok": true, "version": env!("CARGO_PKG_VERSION")}),
        ),
        "/mcp" => mcp::handle(app, &req, None),
        "/.well-known/oauth-protected-resource" | "/.well-known/oauth-protected-resource/mcp" => {
            oauth::protected_resource(app, None)
        }
        "/.well-known/oauth-authorization-server" | "/.well-known/openid-configuration" => {
            oauth::authorization_server(app)
        }
        "/oauth/register" => oauth::register(app, &req),
        "/oauth/token" => oauth::token(app, &req),
        "/oauth/authorize" => oauth::authorize(app, &req),
        _ => web::handle(app, &req),
    }
}
