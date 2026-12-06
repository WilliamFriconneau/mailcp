//! `today`: what needs the person's attention in one mailbox, in a few short lines.
//!
//! The criteria are simple and fixed, so the answer can be explained:
//! - important unread: unread mails of the last days (7 by default) that are starred, or come from a known contact
//!   (an address in the mailbox's contacts, only when the connection may read contacts), or are addressed directly
//!   (the mailbox's address is in To, with at most 3 recipients, and the mail is not from a mailing list or an
//!   automatic sender);
//! - awaiting a reply: a mail received from a third party between 1 and 14 days ago (or `days` when given, at least
//!   2), addressed directly, not from an automatic sender, not from one of the person's own addresses (the From of
//!   their sent mails), not marked answered, with no later mail of the person in Sent in the same thread (reply
//!   headers, or the same subject); one line per thread;
//! - events: today's events of the calendars, only when the connection may read calendars.

use super::mail::{body_of, first_sender, open, short_date};
use super::{Args, Kind, Mailbox, Tool, opt};
use crate::imap::{self, Imap};
use crate::util::{self, Res};
use chrono::{DateTime, Duration, Utc};
use mail_parser::MessageParser;
use serde_json::{Value, json};
use std::collections::HashSet;

pub fn tools() -> Vec<Tool> {
    vec![Tool {
        name: "today",
        area: "mail",
        kind: Kind::Read,
        description: "What needs attention now, per mailbox: important unread mails, threads awaiting your reply, today's events.",
        params: vec![
            opt(
                "days",
                "integer",
                "How far back to look, 1 to 30: unread mails 7 days by default, threads awaiting a reply 14 days by default",
            ),
            opt("account", "string", "One mailbox; all of them by default"),
        ],
        run: today,
    }]
}

const AUTOMATIC: [&str; 9] = [
    "noreply",
    "no-reply",
    "no_reply",
    "donotreply",
    "do-not-reply",
    "do_not_reply",
    "mailer-daemon",
    "notifications",
    "notification",
];

/// A machine address: a machine word before the @, a bounce or no-reply label in the domain, or the sending
/// subdomain of a mailing service (email., email03., txn-email., news.) in a domain of three labels or more.
fn is_machine_address(from: &str) -> bool {
    let (local, domain) = from.split_once('@').unwrap_or((from, ""));
    let labels: Vec<&str> = domain.split('.').collect();
    let machine_label =
        |l: &&str| ["noreply", "no-reply", "no_reply", "donotreply"].contains(l) || l.starts_with("bounce");
    let sending_label = |l: &str| {
        let base = l.trim_end_matches(|c: char| c.is_ascii_digit());
        [
            "email",
            "e-mail",
            "txn-email",
            "mailing",
            "news",
            "newsletter",
            "marketing",
            "promo",
        ]
        .contains(&base)
    };
    AUTOMATIC.iter().any(|k| local.contains(k))
        || ["info", "news", "newsletter", "marketing", "promo"].contains(&local)
        || local.starts_with("info-")
        || labels.iter().any(machine_label)
        || (labels.len() >= 3 && !is_two_level_suffix(&labels) && sending_label(labels[0]))
}

/// A domain like example.co.uk, where the first label is the name of the sender, not a sending subdomain.
fn is_two_level_suffix(labels: &[&str]) -> bool {
    labels.len() == 3 && ["co", "com", "ac", "gov", "gouv", "org", "net", "edu"].contains(&labels[1])
}

/// An answer to an invitation (accepted, declined, cancelled): a calendar notice, not a mail to answer.
fn is_calendar_notice(m: &mail_parser::Message<'_>) -> bool {
    let by_part = m.parts().any(|p| {
        p.content_type().is_some_and(|ct| {
            ct.ctype().eq_ignore_ascii_case("text")
                && ct.subtype().is_some_and(|s| s.eq_ignore_ascii_case("calendar"))
                && ct
                    .attribute("method")
                    .is_some_and(|v| ["reply", "cancel"].contains(&v.to_lowercase().as_str()))
        })
    });
    let subject = m.subject().unwrap_or("").trim().to_lowercase();
    let by_subject = [
        "accepté",
        "acceptée",
        "refusé",
        "refusée",
        "annulé",
        "annulée",
        "provisoirement accepté",
        "accepted",
        "declined",
        "canceled",
        "cancelled",
        "tentatively accepted",
    ]
    .iter()
    .any(|w| subject.strip_prefix(w).is_some_and(|r| r.trim_start().starts_with(':')));
    // A subject alone is not enough: "Refusé : devis" from a person has a body; a calendar answer has little or none.
    let short_body = super::mail::body_of(m).trim().chars().count() < 200;
    by_part || (by_subject && short_body)
}

/// A mail to a list or from a machine address: not a personal mail.
fn is_bulk(m: &mail_parser::Message<'_>, from: &str) -> bool {
    header(m, "List-Id").is_some()
        || header(m, "Precedence")
            .is_some_and(|p| ["bulk", "list", "junk"].iter().any(|k| p.to_lowercase().contains(k)))
        || header(m, "Auto-Submitted").is_some_and(|p| !p.trim().eq_ignore_ascii_case("no"))
        || is_machine_address(from)
        || is_calendar_notice(m)
}

/// Sent through a mailing service (newsletters, receipts, account alerts): nobody expects an answer to it.
fn is_automatic(m: &mail_parser::Message<'_>, from: &str) -> bool {
    is_bulk(m, from) || header(m, "List-Unsubscribe").is_some() || header(m, "Feedback-ID").is_some()
}

/// How many days back threads awaiting a reply are looked for: `days` when given, at least 2 since a mail awaits a
/// reply once it is a day old; 14 otherwise.
fn awaiting_window(given: Option<i64>) -> i64 {
    given.map_or(14, |d| d.max(2))
}

struct Seen {
    uid: u32,
    when: DateTime<Utc>,
    summary: Value,
    from: String,
    direct: bool,
    automatic: bool,
    notice: bool,
    starred: bool,
    answered: bool,
    message_id: String,
    subject_key: String,
}

/// A subject without its "Re:" / "Fwd:" prefixes, lower case: what makes two mails the same thread here.
pub fn subject_key(s: &str) -> String {
    let mut t = s.trim().to_lowercase();
    loop {
        let rest = ["re", "fw", "fwd", "tr", "réf", "aw", "wg"].iter().find_map(|p| {
            t.strip_prefix(p)
                .map(str::trim_start)
                .and_then(|r| r.strip_prefix(':'))
                .map(|r| r.trim_start().to_string())
        });
        match rest {
            Some(r) => t = r,
            None => return t,
        }
    }
}

/// The raw value of a header, by name.
fn header(m: &mail_parser::Message<'_>, name: &str) -> Option<String> {
    m.headers()
        .iter()
        .find(|h| h.raw_name().eq_ignore_ascii_case(name))
        .map(|h| String::from_utf8_lossy(h.raw_value()).trim().to_string())
}

fn read(c: &mut Imap, uids: &[u32], me: &str) -> Res<Vec<Seen>> {
    let mut out = Vec::new();
    for h in c.fetch_previews(uids)? {
        let Some(m) = MessageParser::new().parse(&h.raw) else {
            continue;
        };
        let flag = |f: &str| h.flags.iter().any(|x| x.eq_ignore_ascii_case(f));
        let from = super::mail::addresses(m.from())
            .first()
            .cloned()
            .unwrap_or_default()
            .to_lowercase();
        let to = super::mail::addresses(m.to());
        let direct = to.len() <= 3 && to.iter().any(|a| a.eq_ignore_ascii_case(me));
        let automatic = is_automatic(&m, &from);
        let date = short_date(&m);
        let when = m
            .date()
            .and_then(|d| DateTime::from_timestamp(d.to_timestamp(), 0))
            .unwrap_or_default();
        let mut summary = json!({"id": h.uid, "date": date, "from": first_sender(&m),
            "subject": util::clean_name(m.subject().unwrap_or(""), 120),
            "preview": util::preview(&body_of(&m), 100)});
        if flag("\\Flagged") {
            summary["starred"] = json!(true);
        }
        out.push(Seen {
            uid: h.uid,
            when,
            summary,
            from,
            direct,
            automatic,
            notice: is_calendar_notice(&m),
            starred: flag("\\Flagged"),
            answered: flag("\\Answered"),
            message_id: m.message_id().unwrap_or("").to_string(),
            subject_key: subject_key(m.subject().unwrap_or("")),
        });
    }
    Ok(out)
}

fn cap(mut v: Vec<Value>, n: usize) -> Vec<Value> {
    let extra = v.len().saturating_sub(n);
    v.truncate(n);
    if extra > 0 {
        v.push(json!({"more": extra}));
    }
    v
}

/// Threads whose last word is a third party's, with no answer in Sent.
fn awaiting(c: &mut Imap, me: &str, days: i64) -> Res<Vec<Value>> {
    let now = Utc::now();
    c.select("INBOX", false)?;
    let start = now - Duration::days(days);
    let since = start.format("%d-%b-%Y").to_string();
    let uids = c.uid_search(vec![imap::t(&format!("SINCE {since}"))])?;
    let uids: Vec<u32> = uids.into_iter().rev().take(150).collect();
    let mut candidates: Vec<Seen> = read(c, &uids, me)?
        .into_iter()
        .filter(|s| {
            !s.answered
                && s.direct
                && !s.automatic
                && !s.from.is_empty()
                && !s.from.eq_ignore_ascii_case(me)
                && (s.when >= start || s.when == DateTime::<Utc>::default())
                && now - s.when > Duration::hours(24)
        })
        .collect();
    if candidates.is_empty() {
        return Ok(vec![]);
    }
    let sent = c.special("\\Sent", "Sent")?;
    c.select(&sent, false)
        .map_err(|e| format!("the Sent folder ({sent}) cannot be read, so unanswered threads cannot be told: {e}"))?;
    let sent_uids: Vec<u32> = c
        .uid_search(vec![imap::t(&format!("SINCE {since}"))])?
        .into_iter()
        .rev()
        .take(200)
        .collect();
    let mut replies: Vec<(DateTime<Utc>, String, String)> = Vec::new();
    // The person's own addresses: what their sent mails carry in From (aliases, other services sending as them).
    let mut mine: HashSet<String> = HashSet::from([me.to_string()]);
    for h in c.fetch_fields(&sent_uids, "FROM SUBJECT DATE IN-REPLY-TO REFERENCES")? {
        if let Some(m) = MessageParser::new().parse_headers(&h.raw) {
            for a in super::mail::addresses(m.from()) {
                mine.insert(a.to_lowercase());
            }
            let when = m
                .date()
                .and_then(|d| DateTime::from_timestamp(d.to_timestamp(), 0))
                .unwrap_or_default();
            let refs = format!(
                "{} {}",
                m.in_reply_to()
                    .map(|l| l.iter().collect::<Vec<_>>().join(" "))
                    .unwrap_or_default(),
                m.references()
                    .map(|l| l.iter().collect::<Vec<_>>().join(" "))
                    .unwrap_or_default()
            );
            replies.push((when, subject_key(m.subject().unwrap_or("")), refs));
        }
    }
    candidates.retain(|s| !mine.contains(&s.from));
    candidates.retain(|s| {
        !replies.iter().any(|(when, key, refs)| {
            *when > s.when && (*key == s.subject_key || (!s.message_id.is_empty() && refs.contains(&s.message_id)))
        })
    });
    // One line per thread: the latest mail of it.
    candidates.sort_by_key(|s| std::cmp::Reverse(s.when));
    let mut threads = HashSet::new();
    candidates.retain(|s| threads.insert(s.subject_key.clone()));
    Ok(candidates.into_iter().map(|s| s.summary).collect())
}

fn important_unread(c: &mut Imap, me: &str, days: i64, known: Option<&HashSet<String>>) -> Res<Vec<Value>> {
    c.select("INBOX", false)?;
    // IMAP SINCE counts whole days; the exact window (days × 24 h) is applied on the dates read.
    let start = Utc::now() - Duration::days(days);
    let since = start.format("%d-%b-%Y").to_string();
    let uids: Vec<u32> = c
        .uid_search(vec![imap::t(&format!("SINCE {since} UNSEEN"))])?
        .into_iter()
        .rev()
        .take(150)
        .collect();
    let mut items = read(c, &uids, me)?;
    items.retain(|s| (s.when >= start || s.when == DateTime::<Utc>::default()) && !s.notice);
    items.sort_by_key(|s| std::cmp::Reverse(s.uid));
    let mut out = Vec::new();
    for s in items {
        let mut why = Vec::new();
        if s.starred {
            why.push("starred");
        }
        if known.is_some_and(|k| k.contains(&s.from)) {
            why.push("known contact");
        }
        if s.direct && !s.automatic {
            why.push("addressed to you");
        }
        if why.is_empty() {
            continue;
        }
        let mut r = s.summary;
        r["unread"] = json!(true);
        r["why"] = json!(why.join(", "));
        out.push(r);
    }
    Ok(out)
}

pub fn today(mb: &Mailbox, a: &Args) -> Res<Value> {
    let given = a.int("days");
    let days = given.unwrap_or(7);
    if !(1..=30).contains(&days) {
        return Err(format!("`days` must be between 1 and 30 (got {days})").into());
    }
    let awaiting_days = awaiting_window(given);
    let me = mb.user.to_lowercase();
    let mut notes: Vec<String> = Vec::new();
    let mut out = json!({"mailbox": mb.id, "address": mb.user,
        "windows": {"important_unread_days": days, "awaiting_reply_days": awaiting_days,
            "counted": "in periods of 24 hours back from now"}});
    let known = if mb.with_contacts {
        match super::contacts::known_addresses(mb) {
            Ok(k) => Some(k),
            Err(e) => {
                notes.push(format!(
                    "contacts unreadable, so \"known contact\" was not applied: {e}"
                ));
                None
            }
        }
    } else {
        None
    };
    let mut c = open(mb, "INBOX", false)?;
    out["important_unread"] = json!(cap(important_unread(&mut c, &me, days, known.as_ref())?, 15));
    match awaiting(&mut c, &me, awaiting_days) {
        Ok(v) => out["awaiting_reply"] = json!(cap(v, 15)),
        Err(e) => notes.push(e.to_string()),
    }
    drop(c);
    if mb.with_events {
        match super::calendar::today_events(mb) {
            Ok((events, skipped)) => {
                out["events"] = json!(cap(events, 20));
                for s in skipped {
                    notes.push(format!("calendar item skipped: {s}"));
                }
            }
            Err(e) => notes.push(format!("events unreadable: {e}")),
        }
    }
    if !notes.is_empty() {
        out["notes"] = json!(notes);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn auto(raw: &str) -> bool {
        let m = MessageParser::new().parse(raw.as_bytes()).expect("parsed");
        let from = super::super::mail::addresses(m.from())
            .first()
            .cloned()
            .unwrap_or_default()
            .to_lowercase();
        is_automatic(&m, &from)
    }

    #[test]
    fn machine_addresses_are_told_by_domain_too() {
        assert!(is_machine_address("x@noreply.example.gouv.fr"));
        assert!(is_machine_address("x@bounces.example.com"));
        assert!(is_machine_address("shop@email.example.com"));
        assert!(is_machine_address("shop@email03.account.example.com"));
        assert!(is_machine_address("reply@txn-email.example.com"));
        assert!(is_machine_address("info-shop@example.fr"));
        assert!(!is_machine_address("alice@example.com"));
        assert!(!is_machine_address("alice@email.com"));
        assert!(!is_machine_address("alice@mail.example.com"));
        assert!(!is_machine_address("information@example.com"));
        assert!(!is_machine_address("alice@email.co.uk"));
    }

    #[test]
    fn answers_to_invitations_are_notices() {
        let notice = |raw: &str| is_calendar_notice(&MessageParser::new().parse(raw.as_bytes()).expect("parsed"));
        assert!(notice("From: a@example.com\r\nSubject: Refusé : Point lundi\r\n\r\nb"));
        assert!(notice("From: a@example.com\r\nSubject: Annulé: Point lundi\r\n\r\nb"));
        assert!(notice("From: a@example.com\r\nSubject: Accepted: Weekly\r\n\r\nb"));
        assert!(notice(
            "From: a@example.com\r\nSubject: Point\r\nContent-Type: text/calendar; method=REPLY\r\n\r\nBEGIN:VCALENDAR"
        ));
        assert!(!notice(
            "From: a@example.com\r\nSubject: Refus de la proposition\r\n\r\nb"
        ));
        let long = "Bonjour, nous ne retenons pas votre devis pour les raisons suivantes. ".repeat(5);
        assert!(!notice(&format!(
            "From: a@example.com\r\nSubject: Refusé : devis\r\n\r\n{long}"
        )));
        assert!(!notice(
            "From: a@example.com\r\nSubject: Point\r\nContent-Type: text/calendar; method=COUNTER\r\n\r\nBEGIN:VCALENDAR"
        ));
        assert!(!notice(
            "From: a@example.com\r\nSubject: Point\r\nContent-Type: text/calendar; method=REQUEST\r\n\r\nBEGIN:VCALENDAR"
        ));
    }

    #[test]
    fn the_awaiting_window_follows_days() {
        assert_eq!(awaiting_window(None), 14);
        assert_eq!(awaiting_window(Some(1)), 2);
        assert_eq!(awaiting_window(Some(5)), 5);
    }

    #[test]
    fn a_machine_word_counts_only_before_the_at() {
        assert!(auto("From: X <notifications@example.com>\r\n\r\nb"));
        assert!(!auto("From: Bob <bob@notifications.example.com>\r\n\r\nb"));
        assert!(!auto("From: Bob <bob@noreply-tools.org>\r\n\r\nb"));
    }

    #[test]
    fn automatic_senders_are_told_apart() {
        assert!(auto("From: App <no_reply@example.com>\r\nSubject: x\r\n\r\nb"));
        assert!(auto(
            "From: Shop <news@example.com>\r\nList-Unsubscribe: <mailto:u@example.com>\r\n\r\nb"
        ));
        assert!(auto(
            "From: Shop <billing@example.com>\r\nFeedback-ID: 1:2:3:esp\r\n\r\nb"
        ));
        assert!(auto(
            "From: Bot <bot@example.com>\r\nAuto-Submitted: auto-generated\r\n\r\nb"
        ));
        assert!(auto("From: Bot <bot@example.com>\r\nPrecedence: bulk\r\n\r\nb"));
        assert!(!auto("From: Alice <alice@example.com>\r\nSubject: lunch?\r\n\r\nb"));
        assert!(!auto("From: Alice <alice@example.com>\r\nAuto-Submitted: no\r\n\r\nb"));
    }

    #[test]
    fn a_thread_is_known_by_its_subject_without_reply_prefixes() {
        assert_eq!(subject_key("RE: Re : Fwd: Budget 2027"), "budget 2027");
        assert_eq!(subject_key("Réf: Plan"), "plan");
        assert_eq!(subject_key("Remember the date"), "remember the date");
    }

    #[test]
    fn a_long_list_is_cut_with_the_number_left_out() {
        let v: Vec<Value> = (0..20).map(|i| json!({"id": i})).collect();
        let c = cap(v, 15);
        assert_eq!(c.len(), 16);
        assert_eq!(c[15], json!({"more": 5}));
    }

    #[test]
    fn the_days_window_is_bounded() {
        let g = crate::testutil::graph_on("http://127.0.0.1:1", "http://127.0.0.1:1/token");
        let mb = Mailbox::for_graph_test(g);
        let e = today(&mb, &Args(&json!({"days": 0}))).expect_err("refused");
        assert!(e.contains("between 1 and 30"), "{e}");
    }
}
