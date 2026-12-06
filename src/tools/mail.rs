//! Mail tools: read, search, draft, send, reply, forward, sort, and the folders.

use super::{Args, Kind, MAIL_WARNING, Mailbox, P, Tool, idempotency, opt, req};
use crate::auth::Provider;
use crate::imap::{self, Imap, Seg, string, t};
use crate::uploads;
use crate::util::{self, Res, coded};
use base64::Engine as _;
use lettre::address::Envelope;
use lettre::message::header::{self, ContentType};
use lettre::message::{Attachment, Mailboxes, MultiPart, SinglePart};
use lettre::transport::smtp::authentication::{Credentials, Mechanism};
use lettre::{Address, Message, SmtpTransport, Transport};
use mail_parser::MessageParser;
use serde_json::{Value, json};
use std::str::FromStr;

/// How an assistant attaches a big file: base64 in a tool call does not fit, so the file goes over HTTP first.
const ATTACHMENT_IDS: &str = "Ids of files uploaded beforehand (up to 25 MB each), for files too big for base64 in `attachments`. Get a one-time link with attachment_upload_link, upload with curl -sS -F \"file=@report.pdf\" '<upload_url>' (or with the bearer token of this connection to <address of this MCP endpoint>/attachments); it answers {\"attachment_id\": \"...\"}: pass that id here. An id works once, for 24 hours, for the person who uploaded it";

pub fn tools() -> Vec<Tool> {
    use Kind::*;
    macro_rules! tool {
        ($name:literal, $kind:expr, $desc:literal, [$($p:expr),*], $f:expr) => {
            Tool { name: $name, area: "mail", kind: $kind, description: $desc, params: vec![$($p),*], run: $f }
        };
    }
    vec![
        tool!(
            "list_mails",
            Read,
            "Recent mails of a folder, newest first: id, date, sender, subject, one-line preview.",
            [
                opt("folder", "string", "Folder name, INBOX by default"),
                opt(
                    "days",
                    "integer",
                    "How many days back, 3 by default, between 1 and 3650"
                ),
                opt("unread_only", "boolean", "Only unread mails"),
                opt("cursor", "string", "The cursor given by the previous page"),
                opt(
                    "limit",
                    "integer",
                    "At most this many mails, 25 by default, 100 at most"
                )
            ],
            list_mails
        ),
        tool!(
            "search_mails",
            Read,
            "Search mails (sender, subject, text, dates, flags) in one mailbox or in all of them.",
            [
                opt(
                    "text",
                    "string",
                    "Text to find anywhere in the mail (sender, subject, body)"
                ),
                opt("from", "string", "Sender contains"),
                opt("to", "string", "Recipient contains"),
                opt("subject", "string", "Subject contains"),
                opt("since", "string", "From this day on, YYYY-MM-DD"),
                opt("before", "string", "Before this day, YYYY-MM-DD"),
                opt("unread", "boolean", "Only unread mails"),
                opt("flagged", "boolean", "Only starred mails"),
                opt("cursor", "string", "The cursor given by the previous page"),
                opt("has_attachments", "boolean", "Only mails with attachments"),
                opt("folder", "string", "Folder name, INBOX by default"),
                opt("limit", "integer", "At most this many, 30 by default, 100 at most"),
                opt(
                    "fields",
                    "strings",
                    "Only these keys of each result: id, date, from, subject, preview, unread, starred"
                ),
                opt(
                    "max_body_chars",
                    "integer",
                    "Longest preview, 100 characters by default; 0 leaves it out"
                )
            ],
            search_mails
        ),
        tool!(
            "read_mail",
            Read,
            "Read one mail as plain text, quoted history removed (full=true: everything). Marks nothing read.",
            [
                req("uid", "string", "The id from list_mails or search_mails"),
                opt("full", "boolean", "true: the whole text, quoted history included"),
                opt("folder", "string", "Folder name, INBOX by default"),
                opt(
                    "fields",
                    "strings",
                    "Only these keys in a JSON object: uid, from, to, cc, date, subject, attachments, body"
                ),
                opt(
                    "max_body_chars",
                    "integer",
                    "Longest body, 6000 characters by default (12000 with full)"
                )
            ],
            read_mail
        ),
        tool!(
            "get_attachments",
            Read,
            "List a mail's attachments; with `name`, return that one in base64 (5 MB at most).",
            [
                req("uid", "string", "The uid of the mail"),
                opt("name", "string", "Name of the attachment to download"),
                opt("folder", "string", "Folder name, INBOX by default")
            ],
            get_attachments
        ),
        tool!(
            "attachment_upload_link",
            Write,
            "One-time link (15 min, private network) to upload a file of up to 25 MB; the upload answers an id for `attachment_ids`.",
            [],
            attachment_upload_link
        ),
        tool!(
            "create_draft",
            Write,
            "Save a draft in Drafts. Nothing is sent. Files: see `attachment_ids`.",
            [
                req("to", "string", "One or more addresses, comma separated"),
                req("subject", "string", "Subject"),
                req("body", "string", "Plain text body"),
                opt("cc", "string", "Copy, comma separated"),
                opt(
                    "reply_to_uid",
                    "string",
                    "The uid of the mail this answers (keeps the thread)"
                ),
                opt("folder", "string", "Folder of the mail answered, INBOX by default"),
                opt("attachment_ids", "strings", ATTACHMENT_IDS)
            ],
            create_draft
        ),
        tool!(
            "send_mail",
            Send,
            "Send a mail; a copy goes to Sent. Big files: upload first, pass `attachment_ids`.",
            [
                req("to", "string", "One or more addresses, comma separated"),
                req("subject", "string", "Subject"),
                req("body", "string", "Plain text body"),
                opt("cc", "string", "Copy, comma separated"),
                opt("bcc", "string", "Hidden copy, comma separated"),
                opt("html", "string", "A formatted version of the body"),
                opt(
                    "attachments",
                    "attachments",
                    "Small files to attach: {name, content_base64, type}"
                ),
                opt("attachment_ids", "strings", ATTACHMENT_IDS),
                idempotency()
            ],
            send_mail
        ),
        tool!(
            "reply_mail",
            Send,
            "Reply in the same thread, original quoted; marks it answered. Big files: see `attachment_ids`.",
            [
                req("uid", "string", "The uid of the mail to answer"),
                req("body", "string", "Plain text body of the reply"),
                opt("reply_all", "boolean", "Also answer the other recipients"),
                opt("folder", "string", "Folder of the mail, INBOX by default"),
                opt("html", "string", "A formatted version of the reply"),
                opt(
                    "attachments",
                    "attachments",
                    "Small files to attach: {name, content_base64, type}"
                ),
                opt("attachment_ids", "strings", ATTACHMENT_IDS),
                idempotency()
            ],
            reply_mail
        ),
        tool!(
            "forward_mail",
            Send,
            "Forward a mail with its attachments; more files via `attachment_ids`.",
            [
                req("uid", "string", "The uid of the mail"),
                req("to", "string", "One or more addresses, comma separated"),
                opt("comment", "string", "A line written above the forwarded mail"),
                opt("folder", "string", "Folder of the mail, INBOX by default"),
                opt("attachment_ids", "strings", ATTACHMENT_IDS),
                idempotency()
            ],
            forward_mail
        ),
        tool!(
            "send_draft",
            Send,
            "Send a draft from Drafts, then remove it. If removal fails the answer is a success with a warning: do not resend.",
            [req("uid", "string", "The uid of the draft in Drafts"), idempotency()],
            send_draft
        ),
        tool!(
            "list_folders",
            Read,
            "List folders with their mail count, unread count and role.",
            [],
            list_folders
        ),
        tool!(
            "create_folder",
            Write,
            "Create a mail folder (a sub-folder is written Parent/Child).",
            [req("name", "string", "Folder name")],
            create_folder
        ),
        tool!(
            "rename_folder",
            Write,
            "Rename a mail folder.",
            [req("from", "string", "Current name"), req("to", "string", "New name")],
            rename_folder
        ),
        tool!(
            "delete_folder",
            Write,
            "Delete a mail folder, only if it is empty (move or archive its mails first).",
            [req("name", "string", "Folder name")],
            delete_folder
        ),
        tool!(
            "move_mail",
            Write,
            "Move one or several mails (`uids`) to a folder; `to` may be a role: Sent, Drafts, Trash, Junk, Archive.",
            [
                opt("uid", "string", "Mail id"),
                opt("uids", "strings", "Several mail ids: one result per id"),
                req("to", "string", "Destination folder"),
                opt("folder", "string", "Current folder, INBOX by default")
            ],
            move_mail
        ),
        tool!(
            "archive_mail",
            Write,
            "Move one or several mails (`uids`) to Archive.",
            [
                opt("uid", "string", "Mail id"),
                opt("uids", "strings", "Several mail ids: one result per id"),
                opt("folder", "string", "Current folder, INBOX by default")
            ],
            archive_mail
        ),
        tool!(
            "trash_mail",
            Write,
            "Move one or several mails (`uids`) to the trash; nothing is erased.",
            [
                opt("uid", "string", "Mail id"),
                opt("uids", "strings", "Several mail ids: one result per id"),
                opt("folder", "string", "Current folder, INBOX by default")
            ],
            trash_mail
        ),
        tool!(
            "mark_mail",
            Write,
            "Mark one or several mails (`uids`) read or unread, starred or not.",
            [
                opt("uid", "string", "Mail id"),
                opt("uids", "strings", "Several mail ids: one result per id"),
                opt("read", "boolean", "true: read, false: unread"),
                opt("flagged", "boolean", "true: starred, false: not starred"),
                opt("folder", "string", "Folder, INBOX by default")
            ],
            mark_mail
        ),
        tool!(
            "mark_folder_read",
            Write,
            "Mark every mail of a folder as read.",
            [opt("folder", "string", "Folder, INBOX by default")],
            mark_folder_read
        ),
        tool!(
            "tag_mail",
            Write,
            "Add or remove a keyword label on one or several mails (`uids`).",
            [
                opt("uid", "string", "Mail id"),
                opt("uids", "strings", "Several mail ids: one result per id"),
                req("label", "string", "The label"),
                opt("remove", "boolean", "true to remove it"),
                opt("folder", "string", "Folder, INBOX by default")
            ],
            tag_mail
        ),
        tool!(
            "mailbox_quota",
            Read,
            "Space used and available in the mailbox, if the server says.",
            [],
            quota
        ),
    ]
}

// ---- helpers ----

fn folder_arg<'a>(a: &'a Args) -> &'a str {
    a.or("folder", "INBOX")
}

/// Opens the folder: `write` selects it for changes.
pub(super) fn open(mb: &Mailbox, folder: &str, write: bool) -> Res<crate::imap::Lease> {
    let mut c = mb.imap()?;
    c.select(folder, write)?;
    Ok(c)
}

fn parse(raw: &[u8]) -> Res<mail_parser::Message<'_>> {
    MessageParser::new()
        .parse(raw)
        .ok_or_else(|| "this mail cannot be read".to_string().into())
}

fn display(l: Option<mail_parser::AddressList<'_>>) -> String {
    l.map(|l| {
        l.mailboxes()
            .map(|m| match (m.name().filter(|n| !n.is_empty()), m.address()) {
                (Some(n), Some(a)) => format!("{n} <{a}>"),
                (None, Some(a)) => a.to_string(),
                (Some(n), None) => n.to_string(),
                (None, None) => String::new(),
            })
            .filter(|s| !s.is_empty())
            .collect::<Vec<_>>()
            .join(", ")
    })
    .unwrap_or_default()
}

pub(super) fn addresses(l: Option<mail_parser::AddressList<'_>>) -> Vec<String> {
    l.map(|l| l.mailboxes().filter_map(|m| m.address().map(str::to_string)).collect())
        .unwrap_or_default()
}

/// What a list answer may weigh: beyond it the list stops and gives a cursor for the rest.
pub const MAX_REPLY: usize = 20_000;

/// The cursor of a list: opaque to the assistant, it holds the uid the next page starts below.
pub fn cursor_before(uid: u32) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(json!({"before": uid}).to_string())
}

fn cursor_of(a: &Args) -> Res<Option<u32>> {
    let Some(c) = a.str("cursor") else { return Ok(None) };
    let bad = || "`cursor` is not valid: start again without it".to_string();
    let raw = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(c)
        .map_err(|_| bad())?;
    let v: Value = serde_json::from_slice(&raw).map_err(|_| bad())?;
    let n = v["before"]
        .as_u64()
        .and_then(|n| u32::try_from(n).ok())
        .ok_or_else(bad)?;
    Ok(Some(n))
}

/// A UTC minute, `2026-12-02T09:11Z`: short, and sortable as text.
pub(super) fn short_date(m: &mail_parser::Message<'_>) -> String {
    m.date()
        .map(|d| {
            chrono::DateTime::from_timestamp(d.to_timestamp(), 0)
                .map(|t| t.format("%Y-%m-%dT%H:%MZ").to_string())
                .unwrap_or_default()
        })
        .unwrap_or_default()
}

pub(super) fn first_sender(m: &mail_parser::Message<'_>) -> String {
    let f = m.from().and_then(|l| l.first());
    let s = match f {
        Some(x) => match (x.name().filter(|n| !n.is_empty()), x.address()) {
            (Some(n), Some(a)) => format!("{n} <{a}>"),
            (None, Some(a)) => a.to_string(),
            (Some(n), None) => n.to_string(),
            _ => String::new(),
        },
        None => String::new(),
    };
    util::clean_name(&s, 80)
}

/// How a list of mails is shown: the keys kept, and the length of a preview. Both defaults are the old answer.
#[derive(Clone, Default)]
pub(super) struct ListOpts {
    pub fields: Option<Vec<String>>,
    pub preview_chars: usize,
}

impl ListOpts {
    pub fn standard() -> ListOpts {
        ListOpts {
            fields: None,
            preview_chars: 100,
        }
    }
}

/// The compact summary of mails: id, date, sender, subject, a one-line preview; `unread` and `starred` only when true.
fn summaries(c: &mut Imap, uids: &[u32], o: &ListOpts) -> Res<Vec<Value>> {
    let mut out: Vec<(u32, Value)> = Vec::new();
    for h in c.fetch_previews(uids)? {
        let m = MessageParser::new().parse(&h.raw);
        let flag = |f: &str| h.flags.iter().any(|x| x.eq_ignore_ascii_case(f));
        let mut r = json!({"id": h.uid});
        if let Some(m) = &m {
            r["date"] = json!(short_date(m));
            r["from"] = json!(first_sender(m));
            r["subject"] = json!(util::clean_name(m.subject().unwrap_or(""), 120));
            if o.preview_chars > 0 {
                r["preview"] = json!(util::preview(&body_of(m), o.preview_chars));
            }
        }
        if !flag("\\Seen") {
            r["unread"] = json!(true);
        }
        if flag("\\Flagged") {
            r["starred"] = json!(true);
        }
        if let Some(fields) = &o.fields {
            let mut kept = serde_json::Map::new();
            for f in fields {
                if let Some(v) = r.get(f) {
                    kept.insert(f.clone(), v.clone());
                }
            }
            r = Value::Object(kept);
        }
        out.push((h.uid, r));
    }
    out.sort_by_key(|(id, _)| std::cmp::Reverse(*id));
    Ok(out.into_iter().map(|(_, r)| r).collect())
}

/// How many of the items fit in `max` characters (at least one).
pub fn fit(items: &[Value], max: usize) -> usize {
    let mut size = 0;
    for (i, it) in items.iter().enumerate() {
        size += it.to_string().len() + 1;
        if size > max && i > 0 {
            return i;
        }
    }
    items.len()
}

/// A page of a list: the newest `limit` uids below `before`, summarised, cut at the size cap, with the cursor of the
/// next page when there is one.
fn page(c: &mut Imap, uids: Vec<u32>, limit: usize, before: Option<u32>, o: &ListOpts) -> Res<Value> {
    let below: Vec<u32> = uids.into_iter().filter(|u| before.is_none_or(|b| *u < b)).collect();
    let chosen = last_n(below.clone(), limit);
    let mut items = summaries(c, &chosen, o)?;
    let kept = fit(&items, MAX_REPLY);
    let cut = kept < items.len();
    items.truncate(kept);
    let last = items.last().and_then(|r| r["id"].as_u64()).unwrap_or(0) as u32;
    let more = below.iter().any(|u| *u < last);
    let mut out = json!({"mails": items});
    if more {
        let cur = cursor_before(last);
        out["next"] = json!(cur);
        out["note"] = json!(if cut {
            format!("tronqué, suite : cursor={cur}")
        } else {
            format!("suite : cursor={cur}")
        });
    }
    Ok(out)
}

/// "N days back" as an IMAP date. N is bounded: a huge value overflows the date arithmetic.
pub(super) fn since_days(days: i64) -> Res<String> {
    if !(1..=3650).contains(&days) {
        return Err(format!("`days` must be between 1 and 3650 (got {days})").into());
    }
    Ok((chrono::Utc::now() - chrono::Duration::days(days))
        .format("%d-%b-%Y")
        .to_string())
}

fn imap_date(day: &str) -> Res<String> {
    // By characters, not bytes: cutting inside a multi-byte character would panic.
    let head: String = day.chars().take(10).collect();
    let d = chrono::NaiveDate::parse_from_str(&head, "%Y-%m-%d")
        .map_err(|_| format!("`{day}` is not a date (use YYYY-MM-DD)"))?;
    Ok(d.format("%d-%b-%Y").to_string())
}

fn limit_of(a: &Args, default: i64) -> usize {
    a.int("limit").unwrap_or(default).clamp(1, 100) as usize
}

fn last_n(mut v: Vec<u32>, n: usize) -> Vec<u32> {
    if v.len() > n {
        v.drain(..v.len() - n);
    }
    v
}

// ---- reading ----

fn list_mails(mb: &Mailbox, a: &Args) -> Res<Value> {
    let mut c = open(mb, folder_arg(a), false)?;
    let since = since_days(a.int("days").unwrap_or(3))?;
    let unread = if a.bool("unread_only").unwrap_or(false) {
        " UNSEEN"
    } else {
        ""
    };
    let uids = c.uid_search(vec![imap::t(&format!("SINCE {since}{unread}"))])?;
    page(&mut c, uids, limit_of(a, 25), cursor_of(a)?, &ListOpts::standard())
}

fn search_mails(mb: &Mailbox, a: &Args) -> Res<Value> {
    let mut c = open(mb, folder_arg(a), false)?;
    let mut crit: Vec<Seg> = vec![t("CHARSET UTF-8")];
    let flag = |crit: &mut Vec<Seg>, s: &str| crit.push(Seg::T(format!(" {s}")));
    if let Some(d) = a.str("since") {
        flag(&mut crit, &format!("SINCE {}", imap_date(d)?));
    }
    if let Some(d) = a.str("before") {
        flag(&mut crit, &format!("BEFORE {}", imap_date(d)?));
    }
    if a.bool("unread").unwrap_or(false) {
        flag(&mut crit, "UNSEEN");
    }
    if a.bool("flagged").unwrap_or(false) {
        flag(&mut crit, "FLAGGED");
    }
    for (key, name) in [("from", "FROM"), ("to", "TO"), ("subject", "SUBJECT"), ("text", "TEXT")] {
        if let Some(v) = a.str(key) {
            flag(&mut crit, name);
            crit.push(t(" "));
            crit.extend(imap::string(v));
        }
    }
    if a.bool("has_attachments").unwrap_or(false) {
        flag(&mut crit, "HEADER Content-Type \"multipart/mixed\"");
    }
    if crit.len() == 1 {
        flag(&mut crit, "ALL");
    }
    let uids = c.uid_search(crit)?;
    let o = ListOpts {
        fields: fields_arg(a, &SEARCH_FIELDS)?,
        preview_chars: max_chars(a, 100)?,
    };
    page(&mut c, uids, limit_of(a, 30), cursor_of(a)?, &o)
}

/// The fields a caller may ask for, in order; an unknown one is refused with the list.
const READ_FIELDS: [&str; 8] = ["uid", "from", "to", "cc", "date", "subject", "attachments", "body"];
const SEARCH_FIELDS: [&str; 7] = ["id", "date", "from", "subject", "preview", "unread", "starred"];

fn fields_arg(a: &Args, accepted: &[&str]) -> Res<Option<Vec<String>>> {
    let Some(fields) = a.strings("fields") else {
        return Ok(None);
    };
    let mut out: Vec<String> = Vec::new();
    for f in fields {
        if !accepted.contains(&f.as_str()) {
            return Err(coded(
                "invalid_field",
                format!("unknown field `{f}`: accepted fields are {}", accepted.join(", ")),
            ));
        }
        if !out.contains(&f) {
            out.push(f);
        }
    }
    Ok(Some(out))
}

/// A character cap: absent gives the old default, a negative one is refused.
fn max_chars(a: &Args, default: usize) -> Res<usize> {
    match a.int("max_body_chars") {
        None => Ok(default),
        Some(n) if n >= 0 => Ok(usize::try_from(n).unwrap_or(usize::MAX)),
        Some(n) => Err(format!("`max_body_chars` must be 0 or more (got {n})").into()),
    }
}

pub(super) fn body_of(m: &mail_parser::Message<'_>) -> String {
    m.body_text(0).map(|b| b.into_owned()).unwrap_or_default()
}

fn attachments_of<'m>(m: &'m mail_parser::Message<'m>) -> Vec<mail_parser::MessagePart<'m>> {
    m.attachments().filter(|p| p.attachment_name().is_some()).collect()
}

fn read_mail(mb: &Mailbox, a: &Args) -> Res<Value> {
    let uid = a.uid("uid")?;
    let folder = folder_arg(a);
    let mut c = open(mb, folder, false)?;
    let h = c
        .fetch_message(uid)?
        .ok_or_else(|| coded("not_found", format!("mail {uid} not found in {folder}")))?;
    let m = parse(&h.raw)?;
    let fields = fields_arg(a, &READ_FIELDS)?;
    let atts: Vec<(String, u64)> = attachments_of(&m)
        .iter()
        .filter_map(|p| {
            p.attachment_name()
                .map(|n| (n.to_string(), p.decoded().len().div_ceil(1000) as u64))
        })
        .collect();
    let full = a.bool("full").unwrap_or(false);
    let source = if full {
        body_of(&m)
    } else {
        util::without_quoted(&body_of(&m))
    };
    let body = util::plain_text(&source, max_chars(a, if full { 12000 } else { 6000 })?);
    let date = m.date().map(|d| d.to_rfc822()).unwrap_or_default();
    if let Some(fields) = fields {
        let mut out = serde_json::Map::new();
        for f in fields {
            let v = match f.as_str() {
                "uid" => json!(uid),
                "from" => json!(display(m.from())),
                "to" => json!(display(m.to())),
                "cc" => json!(display(m.cc())),
                "date" => json!(date),
                "subject" => json!(m.subject().unwrap_or("")),
                "attachments" => json!(
                    atts.iter()
                        .map(|(name, size_kb)| json!({"name": name, "size_kb": size_kb}))
                        .collect::<Vec<_>>()
                ),
                "body" => json!(body),
                _ => unreachable!("fields_arg checked `{f}`"),
            };
            out.insert(f, v);
        }
        return Ok(Value::Object(out));
    }
    let names: Vec<String> = atts.iter().map(|(n, kb)| format!("{n} ({kb} KB)")).collect();
    let text = [
        MAIL_WARNING.to_string(),
        format!("From: {}", display(m.from())),
        format!("To: {}", display(m.to())),
        format!("Cc: {}", display(m.cc())),
        format!("Date: {date}"),
        format!("Subject: {}", m.subject().unwrap_or("")),
        format!(
            "Attachments: {}",
            if names.is_empty() {
                "none".into()
            } else {
                names.join(", ")
            }
        ),
        String::new(),
        body,
    ]
    .join("\n");
    Ok(Value::String(text))
}

fn get_attachments(mb: &Mailbox, a: &Args) -> Res<Value> {
    let uid = a.uid("uid")?;
    let wanted = a.str("name");
    let mut c = open(mb, folder_arg(a), false)?;
    let h = c
        .fetch_message(uid)?
        .ok_or_else(|| coded("not_found", format!("mail {uid} not found")))?;
    drop(c);
    let m = parse(&h.raw)?;
    let mut out = Vec::new();
    for p in attachments_of(&m) {
        let name = p.attachment_name().unwrap_or("").to_string();
        let data = p.decoded();
        let ty = p
            .content_type()
            .map(|c| format!("{}/{}", c.ctype(), c.subtype().unwrap_or("octet-stream")))
            .unwrap_or_else(|| "application/octet-stream".into());
        let mut r = json!({"name": name, "type": ty, "size": data.len()});
        if wanted == Some(name.as_str()) {
            if data.len() <= mb.max_attachment {
                r["content_base64"] = json!(base64::engine::general_purpose::STANDARD.encode(&*data));
            } else {
                r["error"] = json!(format!("more than {} MB", mb.max_attachment / 1_000_000));
            }
        }
        out.push(r);
    }
    Ok(Value::Array(out))
}

// ---- composing and sending ----

struct Att {
    name: String,
    data: Vec<u8>,
    ty: String,
}

struct Out<'a> {
    to: String,
    cc: String,
    bcc: String,
    subject: String,
    body: String,
    html: String,
    attachments: Vec<Att>,
    in_reply_to: String,
    references: String,
    extra: Option<&'a str>,
}

fn attachments_arg(mb: &Mailbox, a: &Args) -> Res<Vec<Att>> {
    let mut out = Vec::new();
    if let Some(Value::Array(list)) = a.value("attachments") {
        for item in list {
            let name = item
                .get("name")
                .and_then(Value::as_str)
                .ok_or("an attachment needs a `name`")?;
            let b64 = item
                .get("content_base64")
                .and_then(Value::as_str)
                .ok_or("an attachment needs `content_base64`")?;
            let data = base64::engine::general_purpose::STANDARD
                .decode(b64.trim())
                .map_err(|_| format!("`content_base64` of {name} is not valid base64"))?;
            if data.len() > mb.max_attachment {
                return Err(coded(
                    "attachment_too_big",
                    format!("attachment too big (over {} MB): {name}", mb.max_attachment / 1_000_000),
                ));
            }
            out.push(Att {
                name: name.to_string(),
                data,
                ty: item
                    .get("type")
                    .and_then(Value::as_str)
                    .unwrap_or("application/octet-stream")
                    .to_string(),
            });
        }
    }
    Ok(out)
}

/// The files of `attachment_ids`, taken for this send: kept aside until the send has gone through (`commit`ted), given back
/// if it fails. An id that is unknown, expired, used or someone else's stops the call before anything is sent.
fn uploaded(mb: &Mailbox, a: &Args) -> Res<(Vec<Att>, Vec<uploads::Claim>)> {
    // A value that is not a list of ids must not send the mail without its files.
    let ids = match a.0.get("attachment_ids") {
        None | Some(Value::Null) => vec![],
        Some(Value::Array(v)) if v.iter().all(Value::is_string) => a.strings("attachment_ids").unwrap_or_default(),
        // Some clients send a list as its JSON text.
        Some(Value::String(s)) if s.trim_start().starts_with('[') => match serde_json::from_str::<Vec<String>>(s) {
            Ok(v) => v
                .into_iter()
                .map(|x| x.trim().to_string())
                .filter(|x| !x.is_empty())
                .collect(),
            Err(_) => return Err("attachment_ids must be a list of ids (strings)".into()),
        },
        Some(Value::String(_)) => a.strings("attachment_ids").unwrap_or_default(),
        Some(_) => return Err("attachment_ids must be a list of ids (strings)".into()),
    };
    if ids.len() > uploads::MAX_IDS {
        return Err(format!("at most {} attachment_ids per mail", uploads::MAX_IDS).into());
    }
    let mut claims: Vec<uploads::Claim> = Vec::new();
    let mut total = 0;
    for (i, id) in ids.iter().enumerate() {
        if ids[..i].contains(id) {
            return Err(format!("attachment_id `{id}` is listed twice").into());
        }
        let c = uploads::claim(&mb.uploads, &mb.person, id)?;
        total += c.data.len();
        if total > uploads::MAX_FILE {
            return Err(coded(
                "attachment_too_big",
                format!(
                    "the attached files are over {} MB together",
                    uploads::MAX_FILE / 1024 / 1024
                ),
            ));
        }
        claims.push(c);
    }
    // The bytes move into the mail (no second copy of a 25 MB file); the claim keeps the rest.
    let atts = claims
        .iter_mut()
        .map(|c| Att {
            name: c.filename.clone(),
            data: std::mem::take(&mut c.data),
            ty: c.content_type.clone(),
        })
        .collect();
    Ok((atts, claims))
}

fn attachment_upload_link(mb: &Mailbox, _: &Args) -> Res<Value> {
    if mb.public_url.is_empty() {
        return Err("this server does not know its own address (public_url): upload with an access key instead".into());
    }
    let (t, expires) = uploads::new_ticket(&mb.uploads, &mb.person)?;
    let url = format!("{}/attachments?ticket={t}", mb.public_url.trim_end_matches('/'));
    let expires = chrono::DateTime::from_timestamp(expires, 0)
        .map(|d| d.to_rfc3339_opts(chrono::SecondsFormat::Secs, true))
        .unwrap_or_default();
    Ok(json!({
        "upload_url": url,
        "expires_at": expires,
        "curl": format!("curl -sS -F \"file=@<path of the file>\" '{url}'"),
        "then": "pass the attachment_id it answers in attachment_ids of send_mail, reply_mail, forward_mail or create_draft. The link works once, from the private network only, no token needed."
    }))
}

/// Every file of a call: those in `attachments` (base64) and those uploaded.
fn all_attachments(mb: &Mailbox, a: &Args) -> Res<(Vec<Att>, Vec<uploads::Claim>)> {
    let mut atts = attachments_arg(mb, a)?;
    let (more, claims) = uploaded(mb, a)?;
    atts.extend(more);
    Ok((atts, claims))
}

fn mailboxes(s: &str) -> Res<Mailboxes> {
    Mailboxes::from_str(s).map_err(|e| format!("bad address list `{s}`: {e}").into())
}

fn sender(mb: &Mailbox) -> Res<lettre::message::Mailbox> {
    let addr = Address::from_str(&mb.user).map_err(|e| format!("`{}` is not an address: {e}", mb.user))?;
    Ok(lettre::message::Mailbox::new(
        Some(mb.display_name.clone()).filter(|n| !n.is_empty()),
        addr,
    ))
}

fn compose(mb: &Mailbox, o: &Out) -> Res<Message> {
    let domain = mb.user.rsplit('@').next().unwrap_or("localhost");
    let mut b = Message::builder()
        .from(sender(mb)?)
        .subject(o.subject.clone())
        .date_now()
        .message_id(Some(format!("<{}@{domain}>", util::uuid4())));
    if !o.to.is_empty() {
        b = b.mailbox(header::To::from(mailboxes(&o.to)?));
    }
    if !o.cc.is_empty() {
        b = b.mailbox(header::Cc::from(mailboxes(&o.cc)?));
    }
    if !o.bcc.is_empty() {
        b = b.mailbox(header::Bcc::from(mailboxes(&o.bcc)?));
    }
    if !o.in_reply_to.is_empty() {
        b = b.in_reply_to(o.in_reply_to.clone());
    }
    if !o.references.is_empty() {
        b = b.references(o.references.clone());
    }
    let text = |s: &str| SinglePart::plain(s.to_string());
    let msg = if o.attachments.is_empty() {
        if o.html.is_empty() {
            b.header(ContentType::TEXT_PLAIN).body(o.body.clone())
        } else {
            b.multipart(MultiPart::alternative_plain_html(o.body.clone(), o.html.clone()))
        }
    } else {
        let mut mixed = if o.html.is_empty() {
            MultiPart::mixed().singlepart(text(&o.body))
        } else {
            MultiPart::mixed().multipart(MultiPart::alternative_plain_html(o.body.clone(), o.html.clone()))
        };
        for att in &o.attachments {
            let ty = ContentType::parse(&att.ty)
                .unwrap_or_else(|_| ContentType::parse("application/octet-stream").unwrap_or(ContentType::TEXT_PLAIN));
            mixed = mixed.singlepart(Attachment::new(att.name.clone()).body(att.data.clone(), ty));
        }
        b.multipart(mixed)
    };
    let msg = msg.map_err(|e| format!("cannot build the mail: {e}"))?;
    let _ = o.extra;
    Ok(msg)
}

/// The raw message without any Bcc header: that one is for the envelope only.
fn without_bcc(raw: &[u8]) -> Vec<u8> {
    let split = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap_or(raw.len());
    let (head, rest) = raw.split_at(split);
    let head = String::from_utf8_lossy(head).into_owned();
    let mut out = String::new();
    let mut skipping = false;
    for line in head.split("\r\n") {
        if line.starts_with(' ') || line.starts_with('\t') {
            if skipping {
                continue;
            }
        } else {
            skipping = line.to_ascii_lowercase().starts_with("bcc:");
            if skipping {
                continue;
            }
        }
        out.push_str(line);
        out.push_str("\r\n");
    }
    let mut v = out.trim_end_matches("\r\n").as_bytes().to_vec();
    v.extend_from_slice(rest);
    v
}

fn transport(mb: &Mailbox) -> Res<SmtpTransport> {
    let login = mb.mail_login()?;
    if login.xoauth {
        // Google and Microsoft: port 587 (STARTTLS), SASL XOAUTH2 with the access token.
        return Ok(SmtpTransport::starttls_relay(&mb.smtp_host)
            .map_err(|e| format!("bad SMTP server {}: {e}", mb.smtp_host))?
            .port(mb.smtp_port)
            .credentials(Credentials::new(login.user, login.password))
            .authentication(vec![Mechanism::Xoauth2])
            .timeout(Some(util::net_timeout(60)))
            .build());
    }
    let mut relay =
        SmtpTransport::relay(&mb.smtp_host).map_err(|e| format!("bad SMTP server {}: {e}", mb.smtp_host))?;
    let extra = crate::imap::extra_roots();
    if !extra.is_empty() {
        // A server with a certificate of its own authority (MAILCP_EXTRA_CA): trusted in addition to the public ones.
        use lettre::transport::smtp::client::{Certificate, Tls, TlsParameters};
        let mut tls = TlsParameters::builder(mb.smtp_host.clone());
        for der in extra {
            if let Ok(c) = Certificate::from_der(der) {
                tls = tls.add_root_certificate(c);
            }
        }
        relay = relay.tls(Tls::Wrapper(tls.build().map_err(|e| format!("TLS: {e}"))?));
    }
    Ok(relay
        .port(mb.smtp_port)
        .credentials(Credentials::new(login.user, login.password))
        .timeout(Some(util::net_timeout(60)))
        .build())
}

/// A mail the SMTP server accepted. What comes after (copy in Sent, flags, draft removal) may fail without undoing the
/// send: those failures are kept as warnings, never returned as an error, which would push the assistant to send again.
pub struct Sent {
    pub to: Vec<String>,
    pub warnings: Vec<String>,
}

impl Sent {
    fn new(to: Vec<String>) -> Self {
        Sent {
            to,
            warnings: Vec::new(),
        }
    }

    pub fn to(&self) -> String {
        self.to.join(", ")
    }

    /// Runs a step that follows the send; its failure becomes a warning.
    pub fn after(&mut self, what: &str, step: impl FnOnce() -> Res<()>) {
        if let Err(e) = step() {
            eprintln!("{what} failed after the send: {e}");
            self.warnings.push(format!("{what}: {e}"));
        }
    }

    /// The text to append to the answer: empty when all went well.
    pub fn note(&self) -> String {
        if self.warnings.is_empty() {
            String::new()
        } else {
            format!(
                " Warning: the mail WAS sent, but {}. Do not send it again.",
                self.warnings.join("; ")
            )
        }
    }
}

/// Checks that the SMTP server answers, trying again with growing waits: a send is never repeated, so this is the
/// place where a passing network failure is absorbed.
fn reachable(host: &str, port: u16) -> Res<()> {
    use std::net::ToSocketAddrs;
    util::retry_transient(3, || {
        let addr = (host, port)
            .to_socket_addrs()
            .map_err(|e| format!("cannot resolve {host}: {e}"))?
            .next()
            .ok_or_else(|| format!("no address for {host}"))?;
        std::net::TcpStream::connect_timeout(&addr, util::net_timeout(15))
            .map(|_| ())
            .map_err(|e| format!("cannot reach the SMTP server {host}:{port}: {e}. Nothing was sent").into())
    })
}

/// Sends an already formatted message to the envelope, and keeps a copy in Sent.
fn deliver(mb: &Mailbox, envelope: &Envelope, raw: &[u8]) -> Res<Sent> {
    let dests: Vec<String> = envelope.to().iter().map(ToString::to_string).collect();
    if dests.is_empty() {
        return Err("no recipient".into());
    }
    let relay = transport(mb)?;
    // The server is reached first, with new attempts: nothing is sent yet, so asking again is safe. The send itself
    // is made once: after it, nobody can tell whether the server took the mail.
    reachable(&mb.smtp_host, mb.smtp_port)?;
    relay.send_raw(envelope, raw).map_err(|e| {
        if e.is_permanent() || e.is_transient() {
            format!("the server did not accept the mail, nothing was sent: {e}")
        } else {
            format!(
                "the connection failed during the send ({e}): the mail may not have left. Look in Sent before sending it again; if it is not there, try again in a minute"
            )
        }
    })?;
    let mut sent = Sent::new(dests);
    // Gmail and Outlook file what goes through their SMTP server in Sent themselves: a copy would be a duplicate.
    if !mb.files_sent_mail() {
        // The mail is gone already; a failed copy must not look like a failed send.
        sent.after("it could not be copied to Sent", || {
            let mut c = mb.imap()?;
            let folder = c.special("\\Sent", "Sent")?;
            c.append(&folder, "\\Seen", raw)
        });
    }
    Ok(sent)
}

fn send(mb: &Mailbox, o: &Out) -> Res<Sent> {
    let msg = compose(mb, o)?;
    let raw = without_bcc(&msg.formatted());
    deliver(mb, msg.envelope(), &raw)
}

/// Sends a short text mail with one file attached (an invitation, say) and returns the recipients.
pub fn send_with_file(
    mb: &Mailbox,
    to: &str,
    subject: &str,
    body: &str,
    name: &str,
    data: Vec<u8>,
    ty: &str,
) -> Res<Sent> {
    send(
        mb,
        &Out {
            to: to.into(),
            cc: String::new(),
            bcc: String::new(),
            subject: subject.into(),
            body: body.into(),
            html: String::new(),
            attachments: vec![Att {
                name: name.into(),
                data,
                ty: ty.into(),
            }],
            in_reply_to: String::new(),
            references: String::new(),
            extra: None,
        },
    )
}

fn send_mail(mb: &Mailbox, a: &Args) -> Res<Value> {
    let (attachments, claims) = all_attachments(mb, a)?;
    let o = Out {
        to: a.need("to")?.into(),
        cc: a.or("cc", "").into(),
        bcc: a.or("bcc", "").into(),
        subject: a.str_raw("subject").unwrap_or("").into(),
        body: a.str_raw("body").unwrap_or("").into(),
        html: a.or("html", "").into(),
        attachments,
        in_reply_to: String::new(),
        references: String::new(),
        extra: None,
    };
    let d = send(mb, &o)?;
    claims.into_iter().for_each(uploads::Claim::commit);
    Ok(json!(format!(
        "mail sent to {}: \"{}\".{}",
        d.to(),
        o.subject,
        d.note()
    )))
}

fn quote(m: &mail_parser::Message<'_>) -> String {
    let body = util::plain_text(&body_of(m), 6000);
    format!(
        "\n\nOn {}, {} wrote:\n{}",
        m.date().map(|d| d.to_rfc822()).unwrap_or_default(),
        display(m.from()),
        body.split('\n')
            .map(|l| format!("> {l}"))
            .collect::<Vec<_>>()
            .join("\n")
    )
}

fn prefixed(subject: &str, prefixes: &[&str], add: &str) -> String {
    let low = subject.trim_start().to_lowercase();
    if prefixes.iter().any(|p| low.starts_with(p)) {
        subject.to_string()
    } else {
        format!("{add} {subject}")
    }
}

fn reply_mail(mb: &Mailbox, a: &Args) -> Res<Value> {
    let uid = a.uid("uid")?;
    let mut c = open(mb, folder_arg(a), true)?;
    let h = c
        .fetch_message(uid)?
        .ok_or_else(|| coded("not_found", format!("mail {uid} not found")))?;
    let m = parse(&h.raw)?;
    let reply_to = addresses(m.reply_to());
    let to = if reply_to.is_empty() {
        addresses(m.from())
    } else {
        reply_to
    };
    let me = mb.user.to_lowercase();
    let cc: Vec<String> = if a.bool("reply_all").unwrap_or(false) {
        addresses(m.to())
            .into_iter()
            .chain(addresses(m.cc()))
            .filter(|x| x.to_lowercase() != me && !to.contains(x))
            .collect()
    } else {
        vec![]
    };
    let id = m
        .message_id()
        .map(|i| format!("<{}>", i.trim_matches(['<', '>'])))
        .unwrap_or_default();
    let refs = m
        .references()
        .map(|r| {
            r.iter()
                .map(|x| format!("<{}>", x.trim_matches(['<', '>'])))
                .collect::<Vec<_>>()
                .join(" ")
        })
        .unwrap_or_default();
    let subject = prefixed(m.subject().unwrap_or(""), &["re:", "réf:", "ref:"], "Re:");
    let (attachments, claims) = all_attachments(mb, a)?;
    let o = Out {
        to: to.join(", "),
        cc: cc.join(", "),
        bcc: String::new(),
        subject: subject.clone(),
        body: format!("{}{}", a.str_raw("body").unwrap_or(""), quote(&m)),
        html: a.or("html", "").into(),
        attachments,
        in_reply_to: id.clone(),
        references: format!("{refs} {id}").trim().to_string(),
        extra: None,
    };
    let mut sent = send(mb, &o)?;
    claims.into_iter().for_each(uploads::Claim::commit);
    sent.after("the mail could not be flagged Answered", || {
        c.store(uid, "+FLAGS", "\\Answered")
    });
    Ok(json!(format!(
        "reply sent to {}: \"{subject}\".{}",
        sent.to(),
        sent.note()
    )))
}

fn forward_mail(mb: &Mailbox, a: &Args) -> Res<Value> {
    let uid = a.uid("uid")?;
    let mut c = open(mb, folder_arg(a), true)?;
    let h = c
        .fetch_message(uid)?
        .ok_or_else(|| coded("not_found", format!("mail {uid} not found")))?;
    let m = parse(&h.raw)?;
    let mut atts = Vec::new();
    for p in attachments_of(&m) {
        let data = p.decoded().into_owned();
        if data.len() <= mb.max_attachment {
            atts.push(Att {
                name: p.attachment_name().unwrap_or("attachment").to_string(),
                ty: p
                    .content_type()
                    .map(|c| format!("{}/{}", c.ctype(), c.subtype().unwrap_or("octet-stream")))
                    .unwrap_or_else(|| "application/octet-stream".into()),
                data,
            });
        }
    }
    let (more, claims) = uploaded(mb, a)?;
    atts.extend(more);
    let n = atts.len();
    let subject = prefixed(m.subject().unwrap_or(""), &["fwd:", "fw:", "tr:"], "Fwd:");
    let head = format!(
        "\n\n---------- Forwarded message ----------\nFrom: {}\nDate: {}\nSubject: {}\nTo: {}\n\n",
        display(m.from()),
        m.date().map(|d| d.to_rfc822()).unwrap_or_default(),
        m.subject().unwrap_or(""),
        display(m.to())
    );
    let o = Out {
        to: a.need("to")?.into(),
        cc: String::new(),
        bcc: String::new(),
        subject,
        body: format!(
            "{}{head}{}",
            a.str_raw("comment").unwrap_or(""),
            util::plain_text(&body_of(&m), 20000)
        ),
        html: String::new(),
        attachments: atts,
        in_reply_to: String::new(),
        references: String::new(),
        extra: None,
    };
    let mut sent = send(mb, &o)?;
    claims.into_iter().for_each(uploads::Claim::commit);
    sent.after("the mail could not be flagged Forwarded", || {
        c.store(uid, "+FLAGS", "$Forwarded")
    });
    Ok(json!(format!(
        "mail forwarded to {} ({n} attachment(s)).{}",
        sent.to(),
        sent.note()
    )))
}

fn create_draft(mb: &Mailbox, a: &Args) -> Res<Value> {
    let mut in_reply_to = String::new();
    if let Some(Ok(uid)) = a.str("reply_to_uid").map(|_| a.uid("reply_to_uid")) {
        let mut c = open(mb, folder_arg(a), false)?;
        let raw = c.fetch_header_fields(uid, "MESSAGE-ID")?;
        if let Some(m) = MessageParser::new().parse_headers(&raw)
            && let Some(id) = m.message_id()
        {
            in_reply_to = format!("<{}>", id.trim_matches(['<', '>']));
        }
    }
    let (attachments, claims) = uploaded(mb, a)?;
    let o = Out {
        to: a.need("to")?.into(),
        cc: a.or("cc", "").into(),
        bcc: String::new(),
        subject: a.str_raw("subject").unwrap_or("").into(),
        body: a.str_raw("body").unwrap_or("").into(),
        html: String::new(),
        attachments,
        references: in_reply_to.clone(),
        in_reply_to,
        extra: None,
    };
    let msg = compose(mb, &o)?;
    let mut c = mb.imap()?;
    let drafts = c.special("\\Drafts", "Drafts")?;
    c.append(&drafts, "\\Draft", &msg.formatted())?;
    claims.into_iter().for_each(uploads::Claim::commit);
    Ok(json!(format!(
        "draft put in {drafts} for {}: \"{}\". Nothing was sent.",
        o.to, o.subject
    )))
}

/// The envelope recipients of a draft (To, Cc, Bcc). One that is not an address fails the send, naming it: dropping it
/// quietly would send the mail to fewer people than the draft says.
fn draft_recipients(m: &mail_parser::Message<'_>) -> Res<Vec<Address>> {
    let mut all = Vec::new();
    for (field, list) in [("To", m.to()), ("Cc", m.cc()), ("Bcc", m.bcc())] {
        for mailbox in list.iter().flat_map(|l| l.mailboxes()) {
            match mailbox.address().map(str::trim).filter(|a| !a.is_empty()) {
                Some(a) => all.push(a.to_string()),
                None => {
                    return Err(format!(
                        "the draft has a recipient without an address in {field} (`{}`): nothing was sent",
                        mailbox.name().unwrap_or("").escape_debug()
                    )
                    .into());
                }
            }
        }
    }
    let to = all
        .into_iter()
        .map(|x| {
            Address::from_str(&x).map_err(|e| {
                format!(
                    "the draft has an invalid recipient `{}` ({e}): nothing was sent",
                    x.escape_debug()
                )
                .into()
            })
        })
        .collect::<Res<Vec<_>>>()?;
    if to.is_empty() {
        return Err("the draft has no recipient".into());
    }
    Ok(to)
}

fn send_draft(mb: &Mailbox, a: &Args) -> Res<Value> {
    let uid = a.uid("uid")?;
    let mut c = mb.imap()?;
    let drafts = c.special("\\Drafts", "Drafts")?;
    c.select(&drafts, true)?;
    let h = c
        .fetch_message(uid)?
        .ok_or_else(|| coded("not_found", format!("draft {uid} not found in {drafts}")))?;
    let m = parse(&h.raw)?;
    let to = draft_recipients(&m)?;
    let from = Address::from_str(&mb.user).map_err(|e| e.to_string())?;
    let envelope = Envelope::new(Some(from), to).map_err(|e| format!("bad recipients: {e}"))?;
    // A new date and identity: the draft may be old; and no Bcc header goes out.
    let raw = without_bcc(&h.raw);
    let split = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap_or(raw.len());
    let head = String::from_utf8_lossy(&raw[..split]).into_owned();
    let domain = mb.user.rsplit('@').next().unwrap_or("localhost");
    let mut fresh = String::new();
    let mut skipping = false;
    for line in head.split("\r\n") {
        if line.starts_with(' ') || line.starts_with('\t') {
            if skipping {
                continue;
            }
        } else {
            let low = line.to_ascii_lowercase();
            skipping = low.starts_with("date:") || low.starts_with("message-id:");
            if skipping {
                continue;
            }
        }
        fresh.push_str(line);
        fresh.push_str("\r\n");
    }
    fresh.push_str(&format!(
        "Date: {}\r\nMessage-ID: <{}@{domain}>",
        chrono::Utc::now().to_rfc2822(),
        util::uuid4()
    ));
    let mut out = fresh.into_bytes();
    out.extend_from_slice(&raw[split..]);
    let mut sent = deliver(mb, &envelope, &out)?;
    sent.after("the draft could not be deleted from Drafts", || {
        c.select(&drafts, true)?;
        c.remove_uid(uid)
    });
    Ok(json!(format!("draft sent to {}.{}", sent.to(), sent.note())))
}

// ---- folders and sorting ----

fn list_folders(mb: &Mailbox, _a: &Args) -> Res<Value> {
    let mut c = mb.imap()?;
    let mut out = Vec::new();
    for f in c.list()? {
        if f.attrs.iter().any(|a| a.eq_ignore_ascii_case("\\Noselect")) {
            continue;
        }
        let (mails, unread) = c.status(&f.name).unwrap_or((0, 0));
        let roles: &[&str] = if mb.provider == Some(Provider::Google) {
            &[
                "Sent",
                "Drafts",
                "Trash",
                "Junk",
                "Archive",
                "All",
                "Important",
                "Flagged",
            ]
        } else {
            &["Sent", "Drafts", "Trash", "Junk", "Archive"]
        };
        let role = roles
            .iter()
            .find(|r| f.attrs.iter().any(|a| a.eq_ignore_ascii_case(&format!("\\{r}"))))
            .copied()
            .unwrap_or("");
        out.push(json!({"folder": f.name, "mails": mails, "unread": unread, "role": role}));
    }
    Ok(Value::Array(out))
}

/// Gmail: the folders `INBOX` and `[Gmail]/…` (All Mail, Important, Starred, Sent, Drafts, Spam, Trash) are the system's;
/// every other folder is a label.
fn gmail_system_folder(c: &mut Imap, name: &str) -> Res<bool> {
    if name.eq_ignore_ascii_case("INBOX") || name.starts_with('[') {
        return Ok(true);
    }
    Ok(c.list()?.iter().any(|f| {
        f.name == name
            && f.attrs.iter().any(|a| {
                [
                    "\\All",
                    "\\Drafts",
                    "\\Important",
                    "\\Sent",
                    "\\Junk",
                    "\\Trash",
                    "\\Flagged",
                ]
                .iter()
                .any(|r| a.eq_ignore_ascii_case(r))
            })
    }))
}

fn guard_system_folder(mb: &Mailbox, c: &mut Imap, name: &str, what: &str) -> Res<()> {
    if mb.provider == Some(Provider::Google) && gmail_system_folder(c, name)? {
        return Err(format!(
            "{what} refused: \"{name}\" is a system folder of Gmail (only your own labels can be changed)"
        )
        .into());
    }
    Ok(())
}

fn create_folder(mb: &Mailbox, a: &Args) -> Res<Value> {
    let name = a.need("name")?;
    let mut c = mb.imap()?;
    if mb.provider == Some(Provider::Google) && (name.starts_with('[') || name.eq_ignore_ascii_case("INBOX")) {
        return Err(format!("\"{name}\" is reserved by Gmail: choose another label name").into());
    }
    c.create(name)?;
    Ok(json!(format!("folder created: {name}")))
}

fn rename_folder(mb: &Mailbox, a: &Args) -> Res<Value> {
    let (from, to) = (a.need("from")?, a.need("to")?);
    let mut c = mb.imap()?;
    guard_system_folder(mb, &mut c, from, "rename")?;
    guard_system_folder(mb, &mut c, to, "rename")?;
    c.rename(from, to)?;
    Ok(json!(format!("folder renamed: {from} -> {to}")))
}

fn delete_folder(mb: &Mailbox, a: &Args) -> Res<Value> {
    let name = a.need("name")?;
    let mut c = mb.imap()?;
    guard_system_folder(mb, &mut c, name, "deletion")?;
    let (n, _) = c
        .status(name)
        .map_err(|_| coded("invalid_folder", format!("folder not found: {name}")))?;
    if n > 0 {
        return Err(format!("folder \"{name}\" is not empty ({n} mails): refused").into());
    }
    c.delete_folder(name)?;
    Ok(json!(format!("empty folder deleted: {name}")))
}

/// `Sent`, `Trash`… name a role when no folder has that name.
fn resolve_role(mb: &Mailbox, c: &mut Imap, name: &str) -> Res<String> {
    let gmail = mb.provider == Some(Provider::Google);
    let role = match name.to_ascii_lowercase().as_str() {
        "all" | "all mail" if gmail => "\\All",
        "important" if gmail => "\\Important",
        "starred" if gmail => "\\Flagged",
        "sent" => "\\Sent",
        "drafts" => "\\Drafts",
        "trash" => "\\Trash",
        "junk" | "spam" => "\\Junk",
        "archive" => "\\Archive",
        _ => return Ok(name.to_string()),
    };
    c.special(role, name)
}

fn move_to(mb: &Mailbox, uid: u32, from: &str, to: &str) -> Res<String> {
    let mut c = mb.imap()?;
    let to = resolve_role(mb, &mut c, to)?;
    c.select(from, true)?;
    c.require_uid(uid)?;
    c.move_uid(uid, &to)?;
    Ok(to)
}

/// The ids of a batch: `uids` (numbers or strings), plus `uid` when both are given. None when `uids` is absent.
fn batch_ids(a: &Args) -> Res<Option<Vec<Value>>> {
    let Some(v) = a.value("uids") else { return Ok(None) };
    let mut ids: Vec<Value> = match v {
        Value::Array(l) => l.clone(),
        Value::String(s) => s.split(',').map(|x| json!(x.trim())).collect(),
        _ => return Err("`uids` must be a list of mail ids".into()),
    };
    ids.retain(|x| x.as_str().is_none_or(|s| !s.is_empty()));
    if let Some(u) = a.value("uid") {
        ids.insert(0, u.clone());
    }
    if ids.is_empty() {
        return Err("`uids` is empty: give at least one mail id".into());
    }
    if ids.len() > 100 {
        return Err("`uids`: 100 mails at most per call; split the list".into());
    }
    Ok(Some(ids))
}

/// Runs `one` for each id of a batch: one result per id, a failure on one does not stop the others. Without `uids`
/// it is the plain single call.
fn batch(mb: &Mailbox, a: &Args, one: fn(&Mailbox, &Args) -> Res<Value>) -> Res<Value> {
    let Some(ids) = batch_ids(a)? else {
        if a.value("uid").is_none() {
            return Err("`uid` (one mail) or `uids` (several) is required".into());
        }
        return one(mb, a);
    };
    let mut results = Vec::new();
    for id in ids {
        let mut args = a.0.clone();
        if let Some(o) = args.as_object_mut() {
            o.remove("uids");
            o.insert("uid".into(), id.clone());
        }
        match one(mb, &Args(&args)) {
            Ok(v) => results.push(json!({"id": id, "ok": true, "result": v})),
            Err(e) => results.push(json!({"id": id, "ok": false, "code": e.code, "error": e.message})),
        }
    }
    let failed = results.iter().filter(|r| r["ok"] == json!(false)).count();
    Ok(json!({"results": results, "failed": failed}))
}

fn move_mail(mb: &Mailbox, a: &Args) -> Res<Value> {
    batch(mb, a, move_mail_one)
}
fn archive_mail(mb: &Mailbox, a: &Args) -> Res<Value> {
    batch(mb, a, archive_mail_one)
}
fn trash_mail(mb: &Mailbox, a: &Args) -> Res<Value> {
    batch(mb, a, trash_mail_one)
}
fn mark_mail(mb: &Mailbox, a: &Args) -> Res<Value> {
    batch(mb, a, mark_mail_one)
}
fn tag_mail(mb: &Mailbox, a: &Args) -> Res<Value> {
    batch(mb, a, tag_mail_one)
}

fn move_mail_one(mb: &Mailbox, a: &Args) -> Res<Value> {
    let (uid, to) = (a.uid("uid")?, a.need("to")?);
    let to = move_to(mb, uid, folder_arg(a), to)?;
    Ok(json!(format!("mail {uid} moved to {to}")))
}

fn archive_mail_one(mb: &Mailbox, a: &Args) -> Res<Value> {
    let uid = a.uid("uid")?;
    let gmail = mb.provider == Some(Provider::Google);
    let archive = {
        let mut c = mb.imap()?;
        if gmail {
            // Gmail has no Archive folder: a mail is archived when it leaves the Inbox, and stays in All Mail.
            c.special("\\All", "[Gmail]/All Mail")?
        } else {
            let name = c.special("\\Archive", "Archive")?;
            if c.status(&name).is_err() {
                c.create(&name)?;
            }
            name
        }
    };
    if gmail && folder_arg(a) == archive {
        return Err(format!("mail {uid} is already in {archive}: nothing to archive").into());
    }
    move_to(mb, uid, folder_arg(a), &archive)?;
    Ok(json!(format!("mail {uid} archived in {archive}")))
}

fn trash_mail_one(mb: &Mailbox, a: &Args) -> Res<Value> {
    let uid = a.uid("uid")?;
    let trash = move_to(mb, uid, folder_arg(a), "trash")?;
    Ok(json!(format!("mail {uid} moved to the trash ({trash})")))
}

fn mark_mail_one(mb: &Mailbox, a: &Args) -> Res<Value> {
    let uid = a.uid("uid")?;
    let mut c = open(mb, folder_arg(a), true)?;
    c.require_uid(uid)?;
    for (key, flag) in [("read", "\\Seen"), ("flagged", "\\Flagged")] {
        if let Some(on) = a.bool(key) {
            c.store(uid, if on { "+FLAGS" } else { "-FLAGS" }, flag)?;
        }
    }
    Ok(json!(format!("mail {uid} updated")))
}

fn mark_folder_read(mb: &Mailbox, a: &Args) -> Res<Value> {
    let folder = folder_arg(a);
    let mut c = open(mb, folder, true)?;
    c.store_all("+FLAGS", "\\Seen")?;
    Ok(json!(format!("every mail of \"{folder}\" is marked read")))
}

fn tag_mail_one(mb: &Mailbox, a: &Args) -> Res<Value> {
    let (uid, label) = (a.uid("uid")?, a.need("label")?);
    if label.is_empty() || label.len() > 40 || !label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err("label: letters, digits, dash and underscore only (40 at most)".into());
    }
    let remove = a.bool("remove").unwrap_or(false);
    if mb.provider == Some(Provider::Google) {
        return gmail_label(mb, uid, folder_arg(a), label, remove);
    }
    let mut c = open(mb, folder_arg(a), true)?;
    c.require_uid(uid)?;
    c.store(uid, if remove { "-FLAGS" } else { "+FLAGS" }, label)?;
    Ok(json!(format!(
        "label {}: {label}",
        if remove { "removed" } else { "added" }
    )))
}

/// Gmail: a label is a folder. Adding it copies the mail into the label's folder (it stays where it is); removing it
/// takes the copy out of the label's folder, found by its Message-ID.
fn gmail_label(mb: &Mailbox, uid: u32, folder: &str, label: &str, remove: bool) -> Res<Value> {
    let mut c = open(mb, folder, true)?;
    if gmail_system_folder(&mut c, label)? {
        return Err(format!("\"{label}\" is a system folder of Gmail, not a label of yours").into());
    }
    if !remove {
        if c.status(label).is_err() {
            c.create(label)?;
        }
        c.select(folder, true)?;
        c.copy_uid(uid, label)?;
        return Ok(json!(format!("label added: {label} (the mail stays in {folder})")));
    }
    let raw = c.fetch_header_fields(uid, "MESSAGE-ID")?;
    let id = MessageParser::new()
        .parse_headers(&raw)
        .and_then(|m| m.message_id().map(str::to_string))
        .ok_or("this mail has no Message-ID: its label cannot be found")?;
    c.select(label, true)
        .map_err(|_| coded("invalid_folder", format!("label not found: {label}")))?;
    let mut crit = vec![t("HEADER Message-ID ")];
    crit.extend(string(&format!("<{}>", id.trim_matches(['<', '>']))));
    let found = c.uid_search(crit)?;
    if found.is_empty() {
        return Ok(json!(format!("the mail does not carry the label {label}")));
    }
    for u in found {
        c.remove_uid(u)?;
    }
    Ok(json!(format!("label removed: {label} (the mail is kept)")))
}

fn quota(mb: &Mailbox, _a: &Args) -> Res<Value> {
    Ok(match mb.imap()?.quota()? {
        Some((used, total)) => json!({"used_mb": (used as f64 / 1024.0 * 10.0).round() / 10.0,
                                      "total_mb": (total as f64 / 1024.0 * 10.0).round() / 10.0}),
        None => json!({"note": "the server does not report a quota"}),
    })
}

#[allow(dead_code)]
fn _unused(_: &P) {}

#[cfg(test)]
mod tests {
    use super::*;

    fn mailbox_with_uploads() -> (Mailbox, std::path::PathBuf) {
        let g = crate::testutil::graph_on("http://127.0.0.1:1", "http://127.0.0.1:1/token");
        let mut mb = Mailbox::for_graph_test(g);
        let dir = std::env::temp_dir().join(format!("mailcp-mail-uploads-{}", util::token()));
        mb.uploads = dir.clone();
        mb.max_attachment = 1000;
        (mb, dir)
    }

    fn sha(data: &[u8]) -> String {
        use sha2::Digest;
        sha2::Sha256::digest(data).iter().map(|b| format!("{b:02x}")).collect()
    }

    fn out_with(atts: Vec<Att>) -> Out<'static> {
        Out {
            to: "bob@example.org".into(),
            cc: String::new(),
            bcc: String::new(),
            subject: "Report".into(),
            body: "Hello Bob".into(),
            html: String::new(),
            attachments: atts,
            in_reply_to: String::new(),
            references: String::new(),
            extra: None,
        }
    }

    #[test]
    fn an_uploaded_file_becomes_a_mime_part_next_to_a_base64_one() {
        let (mb, dir) = mailbox_with_uploads();
        let big: Vec<u8> = (0..200_000u32).map(|i| (i * 7 % 256) as u8).collect();
        let st = uploads::save(&dir, "ann", "../Q3 report.pdf", &big).expect("saved");
        let small = base64::engine::general_purpose::STANDARD.encode(b"small file");
        let args = json!({"attachment_ids": [st.id], "attachments": [{"name": "note.txt", "content_base64": small, "type": "text/plain"}]});
        // The uploaded file is not held to the limit of the base64 ones (1000 bytes for this mailbox).
        let (atts, claims) = all_attachments(&mb, &Args(&args)).expect("attachments");
        assert_eq!(atts.len(), 2);
        let raw = compose(&mb, &out_with(atts)).expect("compose").formatted();
        let m = MessageParser::new().parse(&raw).expect("parsed");
        let parts: Vec<_> = m.attachments().collect();
        assert_eq!(parts.len(), 2);
        assert_eq!(parts[0].attachment_name(), Some("note.txt"));
        assert_eq!(&*parts[0].decoded(), b"small file");
        assert_eq!(parts[1].attachment_name(), Some("Q3 report.pdf"));
        let ty = parts[1].content_type().expect("type");
        assert_eq!((ty.ctype(), ty.subtype()), ("application", Some("pdf")));
        assert_eq!(sha(&parts[1].decoded()), sha(&big));
        assert!(!String::from_utf8_lossy(&raw).contains("../"));
        // Sent: the id is used up, a second send with it is refused.
        claims.into_iter().for_each(uploads::Claim::commit);
        let e = all_attachments(&mb, &Args(&args)).map(|_| ()).expect_err("used");
        assert!(e.contains("unknown, expired or already used"), "{e}");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn base64_attachments_work_as_before_and_keep_their_size_limit() {
        let (mb, _) = mailbox_with_uploads();
        let ok = base64::engine::general_purpose::STANDARD.encode(b"abc");
        let args = json!({"attachments": [{"name": "a.bin", "content_base64": ok}]});
        let (atts, claims) = all_attachments(&mb, &Args(&args)).expect("ok");
        assert_eq!((atts.len(), claims.len(), atts[0].data.as_slice()), (1, 0, &b"abc"[..]));
        let big = base64::engine::general_purpose::STANDARD.encode(vec![1u8; 2000]);
        let args = json!({"attachments": [{"name": "a.bin", "content_base64": big}]});
        assert!(
            all_attachments(&mb, &Args(&args))
                .err()
                .expect("too big")
                .contains("too big")
        );
    }

    #[test]
    fn a_bad_id_stops_the_send_before_anything_goes_out_and_a_failed_send_gives_the_file_back() {
        let (mb, dir) = mailbox_with_uploads();
        let mine = uploads::save(&dir, "ann", "a.txt", b"mine").expect("saved");
        let theirs = uploads::save(&dir, "bob", "b.txt", b"theirs").expect("saved");
        let send = |ids: Vec<&str>| {
            send_mail(
                &mb,
                &Args(&json!({"to": "bob@example.org", "subject": "s", "body": "b", "attachment_ids": ids})),
            )
        };
        // Not a list of ids: refused, nothing goes out without its file.
        for bad in [json!(5), json!([mine.id, 3]), json!({"id": mine.id})] {
            let e = send_mail(
                &mb,
                &Args(&json!({"to": "bob@example.org", "subject": "s", "body": "b", "attachment_ids": bad})),
            )
            .expect_err("refused");
            assert!(e.contains("attachment_ids"), "{e}");
        }
        // Another person's id, an unknown one, a made-up one, one listed twice: refused, and mine stays available.
        for ids in [
            vec![mine.id.as_str(), theirs.id.as_str()],
            vec![mine.id.as_str(), "0123456789abcdef0123456789abcdef0123456789abcdef"],
            vec![mine.id.as_str(), "../../etc/passwd"],
            vec![mine.id.as_str(), mine.id.as_str()],
        ] {
            let e = send(ids).expect_err("refused");
            assert!(e.contains("attachment_id"), "{e}");
        }
        // The mail fails to go out (no SMTP server here): the file is still there to try again.
        assert!(send(vec![mine.id.as_str()]).is_err());
        assert!(uploads::claim(&dir, "ann", &mine.id).is_ok());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn an_upload_link_points_at_this_server_and_ids_may_come_as_json_text() {
        let (mb, dir) = mailbox_with_uploads();
        let v = attachment_upload_link(&mb, &Args(&json!({}))).expect("link");
        let url = v["upload_url"].as_str().expect("url");
        assert!(url.starts_with("https://mail.example.org/attachments?ticket="), "{url}");
        assert!(v["curl"].as_str().expect("curl").contains(url));
        let st = uploads::save(&dir, "ann", "a.txt", b"x").expect("saved");
        let args = json!({"attachment_ids": format!("[\"{}\"]", st.id)});
        let (atts, _claims) = all_attachments(&mb, &Args(&args)).expect("json text");
        assert_eq!(atts.len(), 1);
        let mut nourl = mb;
        nourl.public_url = String::new();
        assert!(attachment_upload_link(&nourl, &Args(&json!({}))).is_err());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn the_tools_that_attach_files_offer_attachment_ids() {
        for t in tools() {
            let has = t.params.iter().any(|p| p.0 == "attachment_ids");
            let expected = ["send_mail", "reply_mail", "forward_mail", "create_draft"].contains(&t.name);
            assert_eq!(has, expected, "{}", t.name);
            if expected {
                assert!(t.schema(false)["properties"]["attachment_ids"]["type"] == "array");
            }
        }
        assert!(ATTACHMENT_IDS.contains("curl") && ATTACHMENT_IDS.contains("/attachments"));
    }

    #[test]
    fn a_cursor_round_trips_and_a_bad_one_is_refused() {
        let v = json!({"cursor": cursor_before(42)});
        assert_eq!(cursor_of(&Args(&v)).expect("valid"), Some(42));
        assert_eq!(cursor_of(&Args(&json!({}))).expect("none"), None);
        let e = cursor_of(&Args(&json!({"cursor": "not-a-cursor"}))).expect_err("refused");
        assert!(e.contains("start again"), "{e}");
    }

    #[test]
    fn a_list_stops_at_the_size_cap() {
        let items: Vec<Value> = (0..100).map(|i| json!({"id": i, "preview": "x".repeat(500)})).collect();
        let n = fit(&items, MAX_REPLY);
        assert!(n > 10 && n < 100, "{n}");
        assert!(items[..n].iter().map(|i| i.to_string().len()).sum::<usize>() <= MAX_REPLY);
        // One item is always kept, however big.
        assert_eq!(fit(&[json!({"p": "y".repeat(30_000)})], MAX_REPLY), 1);
    }

    #[test]
    fn a_batch_needs_ids_and_is_bounded() {
        assert_eq!(batch_ids(&Args(&json!({"uid": "1"}))).expect("ok"), None);
        let ids = batch_ids(&Args(&json!({"uids": [1, "2"], "uid": "9"})))
            .expect("ok")
            .expect("some");
        assert_eq!(ids, vec![json!("9"), json!(1), json!("2")]);
        assert!(batch_ids(&Args(&json!({"uids": []}))).is_err());
        let many: Vec<u32> = (0..101).collect();
        assert!(batch_ids(&Args(&json!({"uids": many}))).is_err());
    }

    #[test]
    fn a_batch_gives_one_result_per_id_and_keeps_going_after_a_failure() {
        fn one(_: &Mailbox, a: &Args) -> Res<Value> {
            let id = a.uid("uid")?;
            if id == 2 {
                Err(format!("mail {id} not found").into())
            } else {
                Ok(json!(format!("mail {id} done")))
            }
        }
        let g = crate::testutil::graph_on("http://127.0.0.1:1", "http://127.0.0.1:1/token");
        let mb = Mailbox::for_graph_test(g);
        let args = json!({"uids": ["1", "2", "x", "3"]});
        let r = batch(&mb, &Args(&args), one).expect("batch");
        let list = r["results"].as_array().expect("results");
        assert_eq!(list.len(), 4);
        assert_eq!(list[0]["ok"], json!(true));
        assert!(list[1]["error"].as_str().expect("error").contains("not found"));
        assert_eq!(list[2]["ok"], json!(false));
        assert_eq!(list[3]["ok"], json!(true));
        assert_eq!(r["failed"], json!(2));
        // No id at all: a sentence telling what to give.
        let e = batch(&mb, &Args(&json!({})), one).expect_err("refused");
        assert!(e.contains("`uids`"), "{e}");
    }

    #[test]
    fn strips_the_bcc_header_only() {
        let raw = b"From: a@x.org\r\nBcc: hidden@x.org,\r\n other@x.org\r\nTo: b@x.org\r\nSubject: hi\r\n\r\nBcc: not a header\r\n";
        let out = String::from_utf8(without_bcc(raw)).expect("utf8");
        assert!(!out.contains("hidden@x.org") && !out.contains("other@x.org"));
        assert!(out.contains("To: b@x.org") && out.contains("Bcc: not a header"));
    }

    #[test]
    fn subjects_get_one_prefix() {
        assert_eq!(prefixed("Hello", &["re:"], "Re:"), "Re: Hello");
        assert_eq!(prefixed("RE: Hello", &["re:"], "Re:"), "RE: Hello");
    }

    #[test]
    fn dates_for_search() {
        assert_eq!(imap_date("2026-11-05").expect("date"), "05-Nov-2026");
        assert!(imap_date("tomorrow").is_err());
    }

    #[test]
    fn a_failure_after_the_send_is_a_warning_and_never_an_error() {
        let mut s = Sent::new(vec!["a@b.fr".into()]);
        assert_eq!(s.note(), "");
        s.after("it could not be copied to Sent", || Ok(()));
        assert_eq!(s.note(), "");
        s.after("it could not be copied to Sent", || Err("connection lost".into()));
        s.after("the draft could not be deleted", || Err("no such folder".into()));
        let n = s.note();
        assert!(
            n.contains("WAS sent") && n.contains("connection lost") && n.contains("no such folder"),
            "{n}"
        );
        assert!(n.contains("Do not send it again"));
        assert_eq!(s.to(), "a@b.fr");
    }

    #[test]
    fn dates_and_days_never_panic() {
        assert_eq!(imap_date("2026-11-26").expect("ok"), "26-Nov-2026");
        assert_eq!(imap_date("2026-11-26T10:00:00Z").expect("ok"), "26-Nov-2026");
        // 9 ASCII bytes then a 2-byte character: a byte cut at 10 falls inside it.
        assert!(imap_date("2026-11-2\u{e9}").is_err());
        assert!(imap_date("\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}").is_err());
        assert!(since_days(1).is_ok() && since_days(3650).is_ok());
        for bad in [0, -1, 3651, i64::MAX, i64::MIN] {
            assert!(
                since_days(bad).expect_err("refused").contains("between 1 and 3650"),
                "{bad}"
            );
        }
    }

    #[test]
    fn a_draft_with_an_invalid_recipient_fails_naming_it() {
        let raw = b"From: a@x.org\r\nTo: ok@x.org, bad address@@x.org\r\nCc: fine@x.org\r\nSubject: s\r\n\r\nhi\r\n";
        let m = parse(raw).expect("parsed");
        let e = draft_recipients(&m).expect_err("refused");
        assert!(e.contains("invalid recipient") && e.contains("bad"), "{e}");
        let good = b"From: a@x.org\r\nTo: ok@x.org\r\nCc: fine@x.org\r\nSubject: s\r\n\r\nhi\r\n";
        assert_eq!(draft_recipients(&parse(good).expect("parsed")).expect("ok").len(), 2);
    }

    #[test]
    fn tool_descriptions_are_one_short_sentence() {
        for t in crate::tools::all() {
            assert!(
                t.description.len() <= 130,
                "{}: {} characters",
                t.name,
                t.description.len()
            );
            assert!(!t.description.is_empty() && t.description.ends_with('.'), "{}", t.name);
        }
        let all = crate::tools::all();
        let d = all
            .iter()
            .find(|t| t.name == "send_draft")
            .expect("send_draft")
            .description;
        assert!(d.contains("do not resend"), "the warning about a failed removal stays");
    }

    #[test]
    fn a_draft_recipient_without_an_address_fails_naming_it() {
        for to in ["ok@x.org, Bob <>", "Bob <>, ok@x.org", "Bob <>"] {
            let raw = format!("From: a@x.org\r\nTo: {to}\r\nSubject: s\r\n\r\nhi\r\n");
            let e = draft_recipients(&parse(raw.as_bytes()).expect("parsed")).expect_err(to);
            assert!(e.contains("Bob") && e.contains("nothing was sent"), "{to}: {e}");
        }
        let raw = b"From: a@x.org\r\nTo: ok@x.org\r\nCc: Bob\r\nSubject: s\r\n\r\nhi\r\n";
        let e = draft_recipients(&parse(raw).expect("parsed")).expect_err("bare name");
        assert!(e.contains("Bob") && e.contains("nothing was sent"), "{e}");
    }
}
