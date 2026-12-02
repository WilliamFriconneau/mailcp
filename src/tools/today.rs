//! `today`: what needs the person's attention in one mailbox, in a few short lines.
//!
//! The criteria are simple and fixed, so the answer can be explained:
//! - important unread: unread mails of the last days (7 by default) that are starred, or come from a known contact
//!   (an address in the mailbox's contacts, only when the connection may read contacts), or are addressed directly
//!   (the mailbox's address is in To, with at most 3 recipients, and the mail is not from a mailing list or an
//!   automatic sender);
//! - awaiting a reply: a mail received from a third party between 1 and 14 days ago, addressed directly, not marked
//!   answered, with no later mail of the person in Sent in the same thread (reply headers, or the same subject);
//!   one line per thread;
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
                "How far back to look for unread mails, 7 by default (1 to 30)",
            ),
            opt("account", "string", "One mailbox; all of them by default"),
        ],
        run: today,
    }]
}

const AUTOMATIC: [&str; 6] = [
    "noreply",
    "no-reply",
    "donotreply",
    "do-not-reply",
    "mailer-daemon",
    "notifications",
];

struct Seen {
    uid: u32,
    when: DateTime<Utc>,
    summary: Value,
    from: String,
    direct: bool,
    bulk: bool,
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
        let bulk = header(&m, "List-Id").is_some()
            || header(&m, "Precedence")
                .is_some_and(|p| ["bulk", "list", "junk"].iter().any(|k| p.to_lowercase().contains(k)))
            || header(&m, "Auto-Submitted").is_some_and(|p| !p.trim().eq_ignore_ascii_case("no"))
            || AUTOMATIC.iter().any(|k| from.contains(k));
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
            bulk,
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
fn awaiting(mb: &Mailbox, c: &mut Imap, me: &str) -> Res<Vec<Value>> {
    let now = Utc::now();
    c.select("INBOX", false)?;
    let since = (now - Duration::days(14)).format("%d-%b-%Y").to_string();
    let uids = c.uid_search(vec![imap::t(&format!("SINCE {since}"))])?;
    let uids: Vec<u32> = uids.into_iter().rev().take(150).collect();
    let mut candidates: Vec<Seen> = read(c, &uids, me)?
        .into_iter()
        .filter(|s| {
            !s.answered
                && s.direct
                && !s.bulk
                && !s.from.is_empty()
                && !s.from.eq_ignore_ascii_case(me)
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
    for h in c.fetch_fields(&sent_uids, "SUBJECT DATE IN-REPLY-TO REFERENCES")? {
        if let Some(m) = MessageParser::new().parse_headers(&h.raw) {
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
    candidates.retain(|s| {
        !replies.iter().any(|(when, key, refs)| {
            *when > s.when && (*key == s.subject_key || (!s.message_id.is_empty() && refs.contains(&s.message_id)))
        })
    });
    // One line per thread: the latest mail of it.
    candidates.sort_by_key(|s| std::cmp::Reverse(s.when));
    let mut threads = HashSet::new();
    let _ = mb;
    candidates.retain(|s| threads.insert(s.subject_key.clone()));
    Ok(candidates.into_iter().map(|s| s.summary).collect())
}

fn important_unread(c: &mut Imap, me: &str, days: i64, known: Option<&HashSet<String>>) -> Res<Vec<Value>> {
    c.select("INBOX", false)?;
    let since = (Utc::now() - Duration::days(days)).format("%d-%b-%Y").to_string();
    let uids: Vec<u32> = c
        .uid_search(vec![imap::t(&format!("SINCE {since} UNSEEN"))])?
        .into_iter()
        .rev()
        .take(150)
        .collect();
    let mut items = read(c, &uids, me)?;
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
        if s.direct && !s.bulk {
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
    let days = a.int("days").unwrap_or(7);
    if !(1..=30).contains(&days) {
        return Err(format!("`days` must be between 1 and 30 (got {days})"));
    }
    let me = mb.user.to_lowercase();
    let mut notes: Vec<String> = Vec::new();
    let mut out = json!({"mailbox": mb.id, "address": mb.user});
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
    match awaiting(mb, &mut c, &me) {
        Ok(v) => out["awaiting_reply"] = json!(cap(v, 15)),
        Err(e) => notes.push(e),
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
