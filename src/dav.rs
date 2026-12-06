//! WebDAV, CalDAV and CardDAV over HTTPS with basic authentication: one request function, the discovery of the
//! home sets, and the listing of collections. Writes are retried when the server says it is busy.

use crate::auth::{Resource, Session};
use crate::httpc;
use crate::util::{self, Res, xml_escape};
use crate::xml::{self, DavItem};
use base64::Engine as _;
use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

pub const NS_CAL: &str = "urn:ietf:params:xml:ns:caldav";
pub const NS_CARD: &str = "urn:ietf:params:xml:ns:carddav";

#[derive(Debug, Clone)]
pub struct Resp {
    pub status: u16,
    pub body: String,
    pub etag: Option<String>,
    pub location: Option<String>,
}

impl Resp {
    /// The answer if the status is a success, an error naming what was asked otherwise.
    pub fn check(self, what: &str) -> Res<Resp> {
        if (200..300).contains(&self.status) {
            Ok(self)
        } else {
            Err(format!("{what}: the server answered {}", self.status).into())
        }
    }
}

enum Auth {
    /// The whole `Authorization` header value.
    Basic(String),
    /// A signed-in Google mailbox: a fresh access token at every request.
    Bearer(Arc<Session>),
}

pub struct Dav {
    base: String,
    auth: Auth,
    homes: Mutex<HashMap<&'static str, String>>,
    /// Where discovery starts when the server has no well-known address, and where the home is if discovery fails:
    /// kind -> (principal, fallback home).
    hints: HashMap<&'static str, (String, String)>,
}

/// One Dav per login, so the connections and the discovery are shared by the calls of the same mailbox.
pub fn dav_for(base: &str, user: &str, password: &str) -> Arc<Dav> {
    static ALL: OnceLock<Mutex<HashMap<String, Arc<Dav>>>> = OnceLock::new();
    let all = ALL.get_or_init(|| Mutex::new(HashMap::new()));
    let key = format!("{base}\n{user}\n{}", util::sha256_hex(password));
    let mut m = all.lock().unwrap_or_else(|e| e.into_inner());
    m.entry(key)
        .or_insert_with(|| Arc::new(Dav::new(base, user, password)))
        .clone()
}

/// One Dav per signed-in mailbox and server. `hints`: (kind, principal, fallback home) for a server whose discovery
/// does not start from a well-known address (Google CalDAV).
pub fn dav_oauth(base: &str, session: &Arc<Session>, hints: &[(&'static str, String, String)]) -> Arc<Dav> {
    static ALL: OnceLock<Mutex<HashMap<String, Arc<Dav>>>> = OnceLock::new();
    let all = ALL.get_or_init(|| Mutex::new(HashMap::new()));
    let key = format!("{base}\noauth\n{}", session.serial);
    let mut m = all.lock().unwrap_or_else(|e| e.into_inner());
    m.entry(key)
        .or_insert_with(|| {
            let mut d = Dav::with_auth(base, Auth::Bearer(session.clone()));
            d.hints = hints.iter().map(|(k, p, f)| (*k, (p.clone(), f.clone()))).collect();
            Arc::new(d)
        })
        .clone()
}

impl Dav {
    pub fn new(base: &str, user: &str, password: &str) -> Dav {
        Dav::with_auth(
            base,
            Auth::Basic(format!(
                "Basic {}",
                base64::engine::general_purpose::STANDARD.encode(format!("{user}:{password}"))
            )),
        )
    }

    fn with_auth(base: &str, auth: Auth) -> Dav {
        Dav {
            base: base.trim_end_matches('/').to_string(),
            auth,
            homes: Mutex::new(HashMap::new()),
            hints: HashMap::new(),
        }
    }

    fn authorization(&self) -> Res<String> {
        match &self.auth {
            Auth::Basic(h) => Ok(h.clone()),
            Auth::Bearer(s) => Ok(format!("Bearer {}", s.token(Resource::Dav)?)),
        }
    }

    /// A path of the server, or an absolute address on that same server: the password is never sent anywhere else.
    fn url(&self, path: &str) -> Res<String> {
        if path.starts_with("http://") || path.starts_with("https://") {
            let origin = self.base.splitn(4, '/').take(3).collect::<Vec<_>>().join("/");
            if path == origin || path.starts_with(&format!("{origin}/")) {
                Ok(path.to_string())
            } else {
                Err(format!("refused: {path} is not on the server of this mailbox").into())
            }
        } else if path.starts_with('/') {
            Ok(format!("{}{}", self.base, path))
        } else {
            Err(format!("refused: `{path}` is not a path of the server").into())
        }
    }

    /// Sends a request and returns whatever status came back (a busy server is waited for first).
    pub fn request(
        &self,
        method: &str,
        path: &str,
        body: Option<&str>,
        depth: Option<&str>,
        ctype: &str,
        extra: &[(&str, String)],
    ) -> Res<Resp> {
        let url = self.url(path)?;
        let mut hs: Vec<(String, String)> = vec![
            ("Authorization".into(), self.authorization()?),
            ("Content-Type".into(), ctype.into()),
        ];
        if let Some(d) = depth {
            hs.push(("Depth".into(), d.into()));
        }
        hs.extend(extra.iter().map(|(k, v)| ((*k).to_string(), v.clone())));
        let mut last = Err(crate::util::Error::from("no attempt"));
        let mut renewed = false;
        for attempt in 0..5u64 {
            let a = httpc::request(
                method,
                &url,
                &hs,
                body.unwrap_or("").as_bytes(),
                Duration::from_secs(120),
            )?;
            let resp = Resp {
                status: a.status,
                etag: a.header("etag").map(str::to_string),
                location: a.header("location").map(str::to_string),
                body: String::from_utf8_lossy(&a.body).into_owned(),
            };
            // A refused token that came from the cache (revoked early, say) is dropped and asked for again, once.
            if resp.status == 401
                && !renewed
                && let Auth::Bearer(s) = &self.auth
            {
                s.invalidate(Resource::Dav);
                hs[0].1 = self.authorization()?;
                renewed = true;
                continue;
            }
            // A busy server is waited for, then asked again.
            if (resp.status == 429 || resp.status == 503) && attempt < 4 {
                std::thread::sleep(Duration::from_secs(2 * (attempt + 1)));
                last = Ok(resp);
                continue;
            }
            return Ok(resp);
        }
        last
    }

    pub fn xml_request(&self, method: &str, path: &str, body: &str, depth: &str) -> Res<Resp> {
        self.request(
            method,
            path,
            Some(body),
            Some(depth),
            "application/xml; charset=utf-8",
            &[],
        )
    }

    pub fn get(&self, path: &str) -> Res<Resp> {
        self.request("GET", path, None, None, "text/plain", &[])?
            .check(&format!("read {path}"))
    }

    /// PUT with an optional precondition: `If-Match: etag` to replace, `If-None-Match: *` to create only.
    pub fn put(&self, path: &str, body: &str, ctype: &str, etag: Option<&str>, create_only: bool) -> Res<Resp> {
        let mut extra = Vec::new();
        if let Some(e) = etag {
            extra.push(("If-Match", e.to_string()));
        }
        if create_only {
            extra.push(("If-None-Match", "*".to_string()));
        }
        self.request("PUT", path, Some(body), None, ctype, &extra)?
            .check(&format!("write {path}"))
    }

    pub fn delete(&self, path: &str, etag: Option<&str>) -> Res<Resp> {
        let extra: Vec<(&str, String)> = etag.map(|e| vec![("If-Match", e.to_string())]).unwrap_or_default();
        self.request("DELETE", path, None, None, "text/plain", &extra)?
            .check(&format!("delete {path}"))
    }

    /// The calendar or address-book home of the user, found by the standard discovery and cached.
    fn home(&self, kind: &'static str) -> String {
        if let Some(h) = self.homes.lock().unwrap_or_else(|e| e.into_inner()).get(kind) {
            return h.clone();
        }
        let (well_known, fallback, prop, ns) = if kind == "calendar" {
            ("/.well-known/caldav", "/caldav/", "calendar-home-set", NS_CAL)
        } else {
            ("/.well-known/carddav", "/carddav/", "addressbook-home-set", NS_CARD)
        };
        let hint = self.hints.get(kind);
        let unreachable = std::cell::Cell::new(false);
        let found = self
            .discover(well_known, hint.map(|h| h.0.as_str()), prop, ns, &unreachable)
            .unwrap_or_else(|| hint.map_or(fallback, |h| h.1.as_str()).to_string());
        if unreachable.get() {
            // The server did not answer: the usual path is used for this call, and discovery starts again next time
            // rather than keeping a guess for good.
            return found;
        }
        self.homes
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(kind, found.clone());
        found
    }

    fn discover(
        &self,
        well_known: &str,
        principal_hint: Option<&str>,
        prop: &str,
        ns: &str,
        unreachable: &std::cell::Cell<bool>,
    ) -> Option<String> {
        let propfind = |path: &str, body: &str| match self.xml_request("PROPFIND", path, body, "0") {
            Ok(r) => Some(r),
            Err(e) => {
                unreachable.set(crate::util::is_transient(&e));
                None
            }
        };
        let ask = |path: &str, body: &str| -> Option<(String, Option<String>)> {
            let mut r = propfind(path, body)?;
            // The well-known address usually redirects; follow it once, by hand.
            if (300..400).contains(&r.status) {
                let to = r.location.clone()?;
                r = propfind(&to, body)?;
            }
            (r.status < 300).then_some(())?;
            Some((r.body, None))
        };
        let principal = match principal_hint {
            Some(p) => p.to_string(),
            None => {
                let (body, _) = ask(
                    well_known,
                    r#"<d:propfind xmlns:d="DAV:"><d:prop><d:current-user-principal/></d:prop></d:propfind>"#,
                )?;
                xml::Node::parse(&body)
                    .ok()?
                    .find("current-user-principal")?
                    .find_text("href")?
            }
        };
        let (body, _) = ask(
            &principal,
            &format!(r#"<d:propfind xmlns:d="DAV:" xmlns:x="{ns}"><d:prop><x:{prop}/></d:prop></d:propfind>"#),
        )?;
        xml::Node::parse(&body)
            .ok()?
            .find(prop)?
            .find_text("href")
            .filter(|h| !h.is_empty())
    }

    pub fn calendar_home(&self) -> String {
        self.home("calendar")
    }

    pub fn addressbook_home(&self) -> String {
        self.home("addressbook")
    }

    /// The collections of a home that are calendars (`calendar`) or address books (`addressbook`): (href, name).
    pub fn collections(&self, home: &str, kind: &str) -> Res<Vec<(String, String)>> {
        let r = self
            .xml_request(
                "PROPFIND",
                home,
                r#"<d:propfind xmlns:d="DAV:"><d:prop><d:resourcetype/><d:displayname/></d:prop></d:propfind>"#,
                "1",
            )?
            .check("list collections")?;
        Ok(xml::multistatus(&r.body)?
            .into_iter()
            .filter(|i| i.types.iter().any(|t| t == kind))
            .map(|i| {
                (
                    i.href.clone(),
                    if i.name.is_empty() {
                        last_segment(&i.href)
                    } else {
                        i.name
                    },
                )
            })
            .collect())
    }

    pub fn calendars(&self) -> Res<Vec<(String, String)>> {
        self.collections(&self.calendar_home(), "calendar")
    }

    pub fn address_books(&self) -> Res<Vec<(String, String)>> {
        self.collections(&self.addressbook_home(), "addressbook")
    }

    /// A `REPORT` and the items of its answer.
    pub fn report(&self, href: &str, body: &str) -> Res<Vec<DavItem>> {
        let r = self.xml_request("REPORT", href, body, "1")?.check("query")?;
        xml::multistatus(&r.body)
    }

    /// Every object (events or tasks, cards) of a collection with its address and entity tag.
    pub fn objects(&self, href: &str, query: &str) -> Res<Vec<DavItem>> {
        Ok(self
            .report(href, query)?
            .into_iter()
            .filter(|i| i.data.is_some())
            .collect())
    }
}

fn last_segment(href: &str) -> String {
    href.trim_end_matches('/').rsplit('/').next().unwrap_or("").to_string()
}

/// `calendar-query` for one component kind, optionally with a time range and the server-side expansion of
/// recurring events (both bounds as `YYYYMMDDTHHMMSSZ`).
pub fn calendar_query(component: &str, range: Option<(&str, &str)>, expand: bool, with_etag: bool) -> String {
    let (data, filter) = match range {
        Some((a, b)) => (
            if expand {
                format!(r#"<c:calendar-data><c:expand start="{a}" end="{b}"/></c:calendar-data>"#)
            } else {
                "<c:calendar-data/>".to_string()
            },
            format!(r#"<c:comp-filter name="{component}"><c:time-range start="{a}" end="{b}"/></c:comp-filter>"#),
        ),
        None => (
            "<c:calendar-data/>".to_string(),
            format!(r#"<c:comp-filter name="{component}"/>"#),
        ),
    };
    format!(
        r#"<c:calendar-query xmlns:d="DAV:" xmlns:c="{NS_CAL}"><d:prop>{}{data}</d:prop><c:filter><c:comp-filter name="VCALENDAR">{filter}</c:comp-filter></c:filter></c:calendar-query>"#,
        if with_etag { "<d:getetag/>" } else { "" }
    )
}

/// `calendar-query` for the event with this UID.
pub fn event_by_uid(uid: &str) -> String {
    format!(
        r#"<c:calendar-query xmlns:d="DAV:" xmlns:c="{NS_CAL}"><d:prop><d:getetag/><c:calendar-data/></d:prop><c:filter><c:comp-filter name="VCALENDAR"><c:comp-filter name="VEVENT"><c:prop-filter name="UID"><c:text-match>{}</c:text-match></c:prop-filter></c:comp-filter></c:comp-filter></c:filter></c:calendar-query>"#,
        xml_escape(uid)
    )
}

/// `addressbook-query` over a set of properties; an empty `text` lists the whole book.
pub fn card_query(text: &str) -> String {
    let filter = if text.is_empty() {
        String::new()
    } else {
        let t = xml_escape(text);
        let props: String = ["FN", "EMAIL", "TEL", "NICKNAME", "ORG"]
            .iter()
            .map(|n| {
                format!(
                    r#"<c:prop-filter name="{n}"><c:text-match collation="i;unicode-casemap" match-type="contains">{t}</c:text-match></c:prop-filter>"#
                )
            })
            .collect();
        format!(r#"<c:filter test="anyof">{props}</c:filter>"#)
    };
    format!(
        r#"<c:addressbook-query xmlns:d="DAV:" xmlns:c="{NS_CARD}"><d:prop><d:getetag/><c:address-data/></d:prop>{filter}</c:addressbook-query>"#
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_dav_address_over_plain_http_is_refused_even_on_the_machine_itself() {
        for base in [
            "http://127.0.0.1:1",
            "http://[::1]:1",
            "http://localhost:1",
            "http://dav.example.org",
        ] {
            let d = Dav::new(base, "u@example.org", "pw");
            let e = d.request("GET", "/x", None, None, "text/plain", &[]).expect_err(base);
            assert!(e.contains("only https"), "{base}: {e}");
            assert!(d.calendars().is_err() && d.address_books().is_err());
        }
    }

    #[test]
    fn queries_are_well_formed() {
        for q in [
            calendar_query("VEVENT", Some(("20261126T000000Z", "20261203T000000Z")), true, false),
            calendar_query("VTODO", None, false, true),
            event_by_uid("a&b"),
            card_query("Dupont & fils"),
            card_query(""),
        ] {
            xml::Node::parse(&q).expect(&q);
        }
        assert!(event_by_uid("a&b").contains("a&amp;b"));
    }
}
