//! What the page learns from an address alone: who runs the mailbox (Google, Microsoft or someone else), and, for
//! someone else, where its servers are. Nothing here is sent anywhere with a password: the lookups use the domain only.
//!
//! The network is injected (`mx` and `fetch` are parameters), so that the rules are tested without any.

use crate::xml::Node;
use std::net::{IpAddr, SocketAddr, TcpStream, UdpSocket};
use std::time::Duration;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Google,
    Microsoft,
    Other,
}

/// A valid address: its domain, in lowercase.
pub fn domain_of(email: &str) -> Option<String> {
    let (local, domain) = email.trim().split_once('@')?;
    if local.is_empty()
        || local.len() > 64
        || domain.contains('@')
        || local
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || "<>\",;".contains(c))
    {
        return None;
    }
    let domain = domain.to_ascii_lowercase();
    valid_host(&domain).then_some(domain)
}

/// A host name of letters, digits and hyphens, in at least two labels.
pub fn valid_host(h: &str) -> bool {
    h.len() <= 253
        && h.split('.').count() >= 2
        && h.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

/// Domains of the Microsoft consumer services: outlook, hotmail, live and msn, with `.com` or a country ending
/// (`outlook.fr`, `hotmail.co.uk`).
fn microsoft_consumer(domain: &str) -> bool {
    let l: Vec<&str> = domain.split('.').collect();
    let (name, tld) = match l.as_slice() {
        [n, t] => (*n, *t),
        [n, c, t] if matches!(*c, "co" | "com") => (*n, *t),
        _ => return false,
    };
    matches!(name, "outlook" | "hotmail" | "live" | "msn") && (tld == "com" || (tld.len() == 2 && tld != "co"))
}

/// Who runs the mailboxes of this domain. Known names first; otherwise the mail exchangers of the domain, asked through
/// `mx` (Google Workspace: `aspmx.l.google.com` and `*.google.com`; Microsoft 365: `*.mail.protection.outlook.com`).
pub fn detect(domain: &str, mx: &dyn Fn(&str) -> Vec<String>) -> Kind {
    if matches!(domain, "gmail.com" | "googlemail.com") {
        return Kind::Google;
    }
    if microsoft_consumer(domain) {
        return Kind::Microsoft;
    }
    let hosts: Vec<String> = mx(domain)
        .into_iter()
        .map(|h| h.trim().trim_end_matches('.').to_ascii_lowercase())
        .collect();
    if hosts
        .iter()
        .any(|h| h == "aspmx.l.google.com" || h.ends_with(".google.com"))
    {
        Kind::Google
    } else if hosts.iter().any(|h| h.ends_with(".mail.protection.outlook.com")) {
        Kind::Microsoft
    } else {
        Kind::Other
    }
}

/// Servers of a mailbox that signs in with a password. Both are reached over TLS from the first byte (IMAP 993, SMTP 465).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Servers {
    pub imap_host: String,
    pub imap_port: u16,
    pub smtp_host: String,
    pub smtp_port: u16,
}

/// Where a set of servers came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    Known,
    Autoconfig,
    /// Typed by the person.
    Typed,
}

/// Providers whose settings are published by themselves and that fit what the server speaks.
pub fn known_servers(domain: &str) -> Option<Servers> {
    let (imap, smtp) = match domain {
        "mailbox.org" => ("imap.mailbox.org", "smtp.mailbox.org"),
        "yahoo.com" | "yahoo.fr" | "yahoo.co.uk" | "ymail.com" => ("imap.mail.yahoo.com", "smtp.mail.yahoo.com"),
        "fastmail.com" | "fastmail.fm" => ("imap.fastmail.com", "smtp.fastmail.com"),
        "free.fr" => ("imap.free.fr", "smtp.free.fr"),
        "orange.fr" | "wanadoo.fr" => ("imap.orange.fr", "smtp.orange.fr"),
        "laposte.net" => ("imap.laposte.net", "smtp.laposte.net"),
        _ => return None,
    };
    Some(Servers {
        imap_host: imap.into(),
        imap_port: 993,
        smtp_host: smtp.into(),
        smtp_port: 465,
    })
}

/// Reads a Mozilla autoconfig file (`config-v1.1.xml`): the first IMAP server and the first SMTP server that use TLS
/// from the first byte, the only kind this server speaks. `%EMAILDOMAIN%` and the like are filled in.
pub fn parse_autoconfig(xml: &str, email: &str) -> Option<Servers> {
    let root = Node::parse(xml).ok()?;
    let (local, domain) = email.split_once('@')?;
    let fill = |s: &str| {
        s.trim()
            .replace("%EMAILADDRESS%", email)
            .replace("%EMAILLOCALPART%", local)
            .replace("%EMAILDOMAIN%", domain)
            .to_ascii_lowercase()
    };
    let pick = |tag: &str, kind: &str, socket: &[&str]| -> Option<(String, u16)> {
        let mut nodes = Vec::new();
        root.iter_named(tag, &mut nodes);
        nodes
            .into_iter()
            .filter(|n| n.attr("type") == Some(kind))
            .find_map(|n| {
                let st = n.find_text("socketType")?;
                let port: u16 = n.find_text("port")?.parse().ok()?;
                let host = fill(&n.find_text("hostname")?);
                (socket.iter().any(|s| st.eq_ignore_ascii_case(s)) && valid_host(&host)).then_some((host, port))
            })
    };
    let (imap_host, imap_port) = pick("incomingServer", "imap", &["SSL"])?;
    let (smtp_host, smtp_port) = pick("outgoingServer", "smtp", &["SSL"])?;
    Some(Servers {
        imap_host,
        imap_port,
        smtp_host,
        smtp_port,
    })
}

/// The servers of an address: the known providers, then the autoconfig file the domain publishes itself, asked through
/// `fetch` (address -> body of the answer).
pub fn discover(email: &str, domain: &str, fetch: &dyn Fn(&str) -> Option<String>) -> Option<(Servers, Source)> {
    if let Some(s) = known_servers(domain) {
        return Some((s, Source::Known));
    }
    let urls = [
        format!(
            "https://autoconfig.{domain}/mail/config-v1.1.xml?emailaddress={}",
            crate::util::percent_encode(email)
        ),
        format!("https://{domain}/.well-known/autoconfig/mail/config-v1.1.xml"),
    ];
    urls.iter()
        .filter_map(|u| fetch(u))
        .find_map(|xml| parse_autoconfig(&xml, email))
        .map(|s| (s, Source::Autoconfig))
}

/// The real `fetch`: a short HTTPS request, the body if it is an answer of reasonable size.
pub fn fetch_https(url: &str) -> Option<String> {
    let a = crate::httpc::request("GET", url, &[], &[], Duration::from_secs(6)).ok()?;
    (a.status == 200 && a.body.len() <= 100_000).then(|| String::from_utf8_lossy(&a.body).into_owned())
}

type MxLookup = Box<dyn Fn(&str) -> Vec<String> + Send + Sync>;
type Fetcher = Box<dyn Fn(&str) -> Option<String> + Send + Sync>;

/// The two lookups the page makes, so that a test can answer them without a network.
pub struct Net {
    /// Domain -> mail exchangers.
    pub mx: MxLookup,
    /// Address -> body of the answer.
    pub fetch: Fetcher,
}

impl Net {
    pub fn real() -> Net {
        Net {
            mx: Box::new(resolve_mx),
            fetch: Box::new(fetch_https),
        }
    }
}

// ---- the mail exchangers of a domain (DNS, RFC 1035) ----

/// The real `mx`: asks the resolvers of this machine. Empty when nobody answers.
pub fn resolve_mx(domain: &str) -> Vec<String> {
    for ns in nameservers().into_iter().take(3) {
        if let Some(v) = query_mx(ns, domain) {
            return v;
        }
    }
    Vec::new()
}

fn nameservers() -> Vec<IpAddr> {
    std::fs::read_to_string("/etc/resolv.conf")
        .unwrap_or_default()
        .lines()
        .filter_map(|l| l.trim().strip_prefix("nameserver"))
        .filter_map(|v| v.trim().split('%').next().and_then(|a| a.parse().ok()))
        .collect()
}

fn mx_question(domain: &str, id: u16) -> Vec<u8> {
    let mut q = Vec::new();
    q.extend_from_slice(&id.to_be_bytes());
    q.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]);
    for label in domain.split('.') {
        q.push(label.len() as u8);
        q.extend_from_slice(label.as_bytes());
    }
    q.extend_from_slice(&[0, 0, 15, 0, 1]);
    q
}

fn query_mx(ns: IpAddr, domain: &str) -> Option<Vec<String>> {
    let id = u16::from_be_bytes(crate::util::random_bytes::<2>());
    let q = mx_question(domain, id);
    let addr = SocketAddr::new(ns, 53);
    let sock = UdpSocket::bind(if ns.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" }).ok()?;
    sock.set_read_timeout(Some(Duration::from_secs(3))).ok()?;
    sock.connect(addr).ok()?;
    sock.send(&q).ok()?;
    let mut buf = [0u8; 4096];
    let n = sock.recv(&mut buf).ok()?;
    let answer = &buf[..n];
    // Truncated: ask again over TCP.
    if answer.get(2).is_some_and(|f| f & 0x02 != 0) {
        return parse_mx(&tcp_query(addr, &q)?, id);
    }
    parse_mx(answer, id)
}

fn tcp_query(addr: SocketAddr, q: &[u8]) -> Option<Vec<u8>> {
    use std::io::{Read, Write};
    let mut s = TcpStream::connect_timeout(&addr, Duration::from_secs(3)).ok()?;
    s.set_read_timeout(Some(Duration::from_secs(3))).ok()?;
    let mut msg = (q.len() as u16).to_be_bytes().to_vec();
    msg.extend_from_slice(q);
    s.write_all(&msg).ok()?;
    let mut len = [0u8; 2];
    s.read_exact(&mut len).ok()?;
    let mut body = vec![0u8; u16::from_be_bytes(len) as usize];
    s.read_exact(&mut body).ok()?;
    Some(body)
}

/// A name at `pos` (labels, or a pointer to earlier ones) and the position after it.
fn read_name(b: &[u8], mut pos: usize) -> Option<(String, usize)> {
    let mut name = String::new();
    let mut end = None;
    for _ in 0..64 {
        let len = *b.get(pos)? as usize;
        if len == 0 {
            return Some((name, end.unwrap_or(pos + 1)));
        }
        if len & 0xC0 == 0xC0 {
            let low = *b.get(pos + 1)? as usize;
            end.get_or_insert(pos + 2);
            pos = ((len & 0x3F) << 8) | low;
            continue;
        }
        let label = b.get(pos + 1..pos + 1 + len)?;
        if !name.is_empty() {
            name.push('.');
        }
        name.push_str(&String::from_utf8_lossy(label));
        pos += 1 + len;
    }
    None
}

/// The exchanger names of an answer to an MX question, best preference first. `None` for an answer that is not for this
/// question or that failed; an empty list when the domain has none.
pub fn parse_mx(b: &[u8], id: u16) -> Option<Vec<String>> {
    if b.len() < 12 || u16::from_be_bytes([b[0], b[1]]) != id || b[2] & 0x80 == 0 {
        return None;
    }
    match b[3] & 0x0F {
        0 => {}
        3 => return Some(Vec::new()),
        _ => return None,
    }
    let (qd, an) = (u16::from_be_bytes([b[4], b[5]]), u16::from_be_bytes([b[6], b[7]]));
    let mut pos = 12;
    for _ in 0..qd {
        pos = read_name(b, pos)?.1 + 4;
    }
    let mut found: Vec<(u16, String)> = Vec::new();
    for _ in 0..an {
        let (_, p) = read_name(b, pos)?;
        let head = b.get(p..p + 10)?;
        let (kind, rdlen) = (
            u16::from_be_bytes([head[0], head[1]]),
            u16::from_be_bytes([head[8], head[9]]) as usize,
        );
        let rdata = p + 10;
        if kind == 15 {
            let pref = u16::from_be_bytes([*b.get(rdata)?, *b.get(rdata + 1)?]);
            found.push((pref, read_name(b, rdata + 2)?.0));
        }
        pos = rdata + rdlen;
    }
    found.sort();
    Some(found.into_iter().map(|(_, h)| h).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn none(_: &str) -> Vec<String> {
        panic!("no DNS lookup expected")
    }

    fn mx_of(hosts: &'static [&'static str]) -> impl Fn(&str) -> Vec<String> {
        move |_| hosts.iter().map(|h| h.to_string()).collect()
    }

    #[test]
    fn known_names_need_no_lookup() {
        for d in ["gmail.com", "googlemail.com"] {
            assert_eq!(detect(d, &none), Kind::Google, "{d}");
        }
        for d in [
            "outlook.com",
            "outlook.fr",
            "hotmail.com",
            "hotmail.fr",
            "hotmail.co.uk",
            "live.com",
            "live.fr",
            "msn.com",
        ] {
            assert_eq!(detect(d, &none), Kind::Microsoft, "{d}");
        }
    }

    #[test]
    fn other_domains_are_looked_up_by_their_mail_exchangers() {
        assert_eq!(
            detect(
                "example.org",
                &mx_of(&["aspmx.l.google.com.", "alt1.aspmx.l.google.com."])
            ),
            Kind::Google
        );
        assert_eq!(detect("example.org", &mx_of(&["smtp.google.com"])), Kind::Google);
        assert_eq!(
            detect("example.org", &mx_of(&["ASPMX.L.GOOGLE.COM"])),
            Kind::Google,
            "case does not matter"
        );
        assert_eq!(
            detect("example.org", &mx_of(&["example-org.mail.protection.outlook.com."])),
            Kind::Microsoft
        );
        assert_eq!(
            detect("example.org", &mx_of(&["mx1.mailbox.org", "mx2.mailbox.org"])),
            Kind::Other
        );
        assert_eq!(detect("example.org", &mx_of(&[])), Kind::Other, "no record");
        // A name that only looks like the providers' is not theirs.
        assert_eq!(
            detect("example.org", &mx_of(&["mx.google.com.example.net"])),
            Kind::Other
        );
        assert_eq!(
            detect("example.org", &mx_of(&["mail.protection.outlook.com.example.net"])),
            Kind::Other
        );
        assert_eq!(detect("example.org", &mx_of(&["notgoogle.com"])), Kind::Other);
        // Names of the providers that are not theirs: a domain called live.example.org, or live.org.
        assert_eq!(detect("live.example.org", &mx_of(&[])), Kind::Other);
        assert_eq!(detect("live.org", &mx_of(&[])), Kind::Other);
        assert_eq!(detect("outlook.example.com", &mx_of(&[])), Kind::Other);
    }

    #[test]
    fn an_address_gives_a_domain() {
        assert_eq!(domain_of(" Ann@Example.ORG "), Some("example.org".into()));
        for bad in [
            "",
            "ann",
            "@example.org",
            "ann@",
            "ann@example",
            "a@b@example.org",
            "a b@example.org",
            "ann@exa mple.org",
            "ann@-x.org",
            "ann@x..org",
            "ann@x_y.org",
        ] {
            assert_eq!(domain_of(bad), None, "{bad}");
        }
    }

    const AUTOCONFIG: &str = r#"<?xml version="1.0"?>
<clientConfig version="1.1"><emailProvider id="example.org">
 <incomingServer type="pop3"><hostname>pop.example.org</hostname><port>995</port><socketType>SSL</socketType></incomingServer>
 <incomingServer type="imap"><hostname>imap.%EMAILDOMAIN%</hostname><port>143</port><socketType>STARTTLS</socketType></incomingServer>
 <incomingServer type="imap"><hostname>imap.%EMAILDOMAIN%</hostname><port>993</port><socketType>SSL</socketType><username>%EMAILADDRESS%</username></incomingServer>
 <outgoingServer type="smtp"><hostname>smtp.example.org</hostname><port>587</port><socketType>STARTTLS</socketType></outgoingServer>
 <outgoingServer type="smtp"><hostname>smtp.example.org</hostname><port>465</port><socketType>SSL</socketType></outgoingServer>
</emailProvider></clientConfig>"#;

    #[test]
    fn autoconfig_gives_the_servers_that_use_tls_from_the_first_byte() {
        let s = parse_autoconfig(AUTOCONFIG, "ann@example.org").expect("servers");
        assert_eq!(
            s,
            Servers {
                imap_host: "imap.example.org".into(),
                imap_port: 993,
                smtp_host: "smtp.example.org".into(),
                smtp_port: 465
            }
        );
        // Only STARTTLS for mail submission, or a host name that is not one: nothing is guessed.
        let only_starttls = AUTOCONFIG.replace("<port>465</port><socketType>SSL", "<port>465</port><socketType>plain");
        assert_eq!(parse_autoconfig(&only_starttls, "ann@example.org"), None);
        let odd = AUTOCONFIG.replace("imap.%EMAILDOMAIN%", "evil host/x");
        assert_eq!(parse_autoconfig(&odd, "ann@example.org"), None);
        assert_eq!(parse_autoconfig("not xml <<<", "ann@example.org"), None);
    }

    #[test]
    fn discovery_tries_known_providers_then_the_two_autoconfig_addresses() {
        let never = |_: &str| -> Option<String> { panic!("no request for a known provider") };
        let (s, src) = discover("ann@mailbox.org", "mailbox.org", &never).expect("known");
        assert_eq!(
            (s.imap_host.as_str(), s.smtp_port, src),
            ("imap.mailbox.org", 465, Source::Known)
        );

        let asked = std::cell::RefCell::new(Vec::new());
        let second = |u: &str| -> Option<String> {
            asked.borrow_mut().push(u.to_string());
            u.contains("/.well-known/").then(|| AUTOCONFIG.to_string())
        };
        let (s, src) = discover("ann@example.org", "example.org", &second).expect("autoconfig");
        assert_eq!((s.imap_host.as_str(), src), ("imap.example.org", Source::Autoconfig));
        let asked = asked.borrow();
        assert_eq!(asked.len(), 2);
        assert_eq!(
            asked[0],
            "https://autoconfig.example.org/mail/config-v1.1.xml?emailaddress=ann%40example.org"
        );
        assert_eq!(
            asked[1],
            "https://example.org/.well-known/autoconfig/mail/config-v1.1.xml"
        );
        assert!(discover("ann@example.org", "example.org", &|_: &str| None).is_none());
    }

    /// An answer as a resolver would write it: one question, two MX records, the names compressed.
    fn answer(id: u16) -> Vec<u8> {
        let mut b = Vec::new();
        b.extend_from_slice(&id.to_be_bytes());
        b.extend_from_slice(&[0x81, 0x80, 0, 1, 0, 2, 0, 0, 0, 0]);
        b.extend_from_slice(b"\x07example\x03org\x00\x00\x0f\x00\x01");
        // Preference 20 first, then 10: the order is put right.
        for (pref, host) in [(20u16, &b"\x03mx2\xc0\x0c"[..]), (10, &b"\x03mx1\xc0\x0c"[..])] {
            b.extend_from_slice(&[0xc0, 0x0c, 0, 15, 0, 1, 0, 0, 0, 60]);
            b.extend_from_slice(&((host.len() + 2) as u16).to_be_bytes());
            b.extend_from_slice(&pref.to_be_bytes());
            b.extend_from_slice(host);
        }
        b
    }

    #[test]
    fn a_dns_answer_is_read_and_a_wrong_one_is_not() {
        assert_eq!(
            parse_mx(&answer(7), 7),
            Some(vec!["mx1.example.org".to_string(), "mx2.example.org".into()])
        );
        assert_eq!(parse_mx(&answer(7), 8), None, "another question");
        let mut nx = answer(7);
        nx[3] = 0x83;
        assert_eq!(parse_mx(&nx, 7), Some(vec![]), "no such domain");
        let mut fail = answer(7);
        fail[3] = 0x82;
        assert_eq!(parse_mx(&fail, 7), None, "server failure");
        assert_eq!(parse_mx(&answer(7)[..30], 7), None, "cut short");
        // A pointer to itself does not loop.
        let mut looping = answer(7);
        looping[12] = 0xc0;
        looping[13] = 0x0c;
        assert_eq!(parse_mx(&looping, 7), None);
        let q = mx_question("example.org", 7);
        assert_eq!(&q[12..], b"\x07example\x03org\x00\x00\x0f\x00\x01");
    }
}
