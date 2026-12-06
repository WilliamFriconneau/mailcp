//! Contact tools (CardDAV): address books, contacts, groups (the CATEGORIES of a card), birthdays.

use super::{Args, CONTACT_WARNING, Kind, Mailbox, Tool, opt, req};
use crate::dav::{self, card_query};
use crate::graph;
use crate::util::{self, Res, clean_text, escape_text, fields, fold_all, prop_name, unfold, xml_escape};
use chrono::{Datelike, Duration, Utc};
use chrono_tz::Tz;
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashMap};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration as Wait, Instant};

pub fn tools() -> Vec<Tool> {
    use Kind::*;
    macro_rules! tool {
        ($name:literal, $kind:expr, $desc:literal, [$($p:expr),*], $f:expr) => {
            Tool { name: $name, area: "contacts", kind: $kind, description: $desc, params: vec![$($p),*], run: $f }
        };
    }
    vec![
        tool!(
            "address_books",
            Read,
            "List the address books with their number of contacts.",
            [],
            address_books
        ),
        tool!(
            "create_address_book",
            Write,
            "Create an address book.",
            [req("name", "string", "Name")],
            create_address_book
        ),
        tool!(
            "search_contacts",
            Read,
            "Search the contacts of every address book; returns the `ref` the other contact tools take.",
            [req("text", "string", "Text to find")],
            search_contacts
        ),
        tool!(
            "list_contacts",
            Read,
            "List the contacts of an address book or of one group (300 at most).",
            [
                opt("book", "string", "Address book name, Contacts by default"),
                opt("group", "string", "Only this group"),
                opt("limit", "integer", "100 by default, 300 at most")
            ],
            list_contacts
        ),
        tool!(
            "birthdays",
            Read,
            "Birthdays of the contacts in the next days, nearest first.",
            [opt("days", "integer", "14 by default")],
            birthdays
        ),
        tool!(
            "create_contact",
            Write,
            "Create a contact (search first to avoid a duplicate).",
            [
                req(
                    "last_name",
                    "string",
                    "Family name (or the whole name for an organisation)"
                ),
                opt("first_name", "string", "Given name"),
                opt("phone", "string", "Phone number"),
                opt("email", "string", "Email address"),
                opt("birthday", "string", "YYYY-MM-DD or --MM-DD"),
                opt("organization", "string", "Organisation"),
                opt("note", "string", "A note, dated automatically"),
                opt("book", "string", "Address book, Contacts by default"),
                opt("groups", "strings", "Groups to put it in"),
                opt(
                    "relations",
                    "related",
                    "Relatives: {type: spouse|child|parent|sibling|friend|colleague..., name or uid}"
                )
            ],
            create_contact
        ),
        tool!(
            "get_contact",
            Read,
            "One contact in full, relations included (ref from search_contacts).",
            [req("ref", "string", "The ref of the contact")],
            get_contact
        ),
        tool!(
            "update_contact",
            Write,
            "Change a contact (ref from search_contacts); a field left out does not change, an empty string clears it.",
            [
                req("ref", "string", "The ref of the contact"),
                opt("last_name", "string", "New family name"),
                opt("first_name", "string", "New given name"),
                opt("phones", "strings", "The complete list: it REPLACES the phone numbers"),
                opt("emails", "strings", "The complete list: it REPLACES the addresses"),
                opt("address", "string", "Postal address, empty to clear"),
                opt("organization", "string", "Organisation, empty to clear"),
                opt("note", "string", "The note, replaced; empty to clear"),
                opt("add_note", "string", "One line added to the note, dated automatically"),
                opt("add_phone", "string", "A phone number added"),
                opt("add_email", "string", "An email address added"),
                opt("birthday", "string", "YYYY-MM-DD or --MM-DD"),
                opt(
                    "relations",
                    "related",
                    "The complete list of relatives: it REPLACES them; empty list clears"
                ),
                opt("add_relations", "related", "Relatives added, the others kept")
            ],
            update_contact
        ),
        tool!(
            "delete_contact",
            Write,
            "Delete a contact (ref from search_contacts); the card is kept on the server.",
            [req("ref", "string", "The ref of the contact")],
            delete_contact
        ),
        tool!(
            "move_contact",
            Write,
            "Move a contact to another address book; the card is unchanged.",
            [
                req("ref", "string", "The ref of the contact"),
                req("to_book", "string", "Destination address book")
            ],
            move_contact
        ),
        tool!(
            "list_groups",
            Read,
            "List the contact groups with their number of members. `book` empty: every address book.",
            [opt("book", "string", "Address book")],
            list_groups
        ),
        tool!(
            "add_to_group",
            Write,
            "Add a contact to a group (the group is created if it does not exist).",
            [
                req("ref", "string", "The ref of the contact"),
                req("group", "string", "Group name")
            ],
            add_to_group
        ),
        tool!(
            "remove_from_group",
            Write,
            "Remove a contact from a group. The contact stays in its address book.",
            [
                req("ref", "string", "The ref of the contact"),
                req("group", "string", "Group name")
            ],
            remove_from_group
        ),
        tool!(
            "rename_group",
            Write,
            "Rename a group for all its members in an address book.",
            [
                req("from", "string", "Current name"),
                req("to", "string", "New name"),
                opt("book", "string", "Address book, Contacts by default")
            ],
            rename_group
        ),
    ]
}

// ---- cards ----

struct Card {
    href: String,
    book: String,
    etag: Option<String>,
    text: String,
}

/// (ref, name) of the address books: the CardDAV ones, or the contact folders of Microsoft Graph (ref: the folder id,
/// empty for the default folder).
fn books(mb: &Mailbox) -> Res<Vec<(String, String)>> {
    let Some(g) = &mb.graph else {
        return mb.card_dav.address_books();
    };
    let mut v = g.contact_folders()?;
    if !v.iter().any(|(_, n)| n.eq_ignore_ascii_case("Contacts")) {
        v.insert(0, (String::new(), "Contacts".to_string()));
    }
    Ok(v)
}

/// A contact of Microsoft Graph is referred to as `graph:<id>`; a contact still to create as `new:<folder id>`.
fn graph_id(r: &str) -> Res<&str> {
    r.trim()
        .strip_prefix("graph:")
        .filter(|id| !id.is_empty() && id.chars().all(|c| c.is_ascii_alphanumeric() || "-_=+.".contains(c)))
        .ok_or_else(|| {
            "`ref` must be the reference given by search_contacts"
                .to_string()
                .into()
        })
}

fn card_of(c: &serde_json::Value, book: &str) -> Card {
    Card {
        href: format!("graph:{}", c["id"].as_str().unwrap_or("")),
        book: book.to_string(),
        etag: None,
        text: graph::vcard_from_contact(c),
    }
}

/// The reference a new card of this book will have.
fn new_ref(mb: &Mailbox, book_href: &str, uid: &str) -> String {
    if mb.graph.is_some() {
        format!("new:{book_href}")
    } else {
        format!("{}/{uid}.vcf", book_href.trim_end_matches('/'))
    }
}

fn delete_card(mb: &Mailbox, card: &Card) -> Res<()> {
    if let Some(g) = &mb.graph {
        return g.delete_contact(graph_id(&card.href)?);
    }
    mb.card_dav.delete(&card.href, card.etag.as_deref()).map(|_| ())
}

fn book(mb: &Mailbox, name: &str) -> Res<(String, String)> {
    let books = books(mb)?;
    let names: Vec<String> = books.iter().map(|(_, n)| n.clone()).collect();
    books
        .into_iter()
        .find(|(_, n)| n.trim().eq_ignore_ascii_case(name.trim()))
        .ok_or_else(|| format!("unknown address book: {name}. Existing: {}", names.join(", ")).into())
}

fn cards(mb: &Mailbox, href: &str, name: &str, text: &str) -> Res<Vec<Card>> {
    if let Some(g) = &mb.graph {
        // Graph has no such search: the contacts of the folder are read and filtered here, on the same fields as CardDAV.
        let needle = text.to_lowercase();
        return Ok(g
            .contacts(href)?
            .iter()
            .map(|c| card_of(c, name))
            .filter(|c| {
                needle.is_empty()
                    || ["FN", "EMAIL", "TEL", "NICKNAME", "ORG"]
                        .iter()
                        .any(|n| fields(&c.text, n).iter().any(|v| v.to_lowercase().contains(&needle)))
            })
            .collect());
    }
    Ok(mb
        .dav
        .objects(href, &card_query(text))?
        .into_iter()
        .filter_map(|i| {
            i.data.map(|d| Card {
                href: i.href,
                book: name.to_string(),
                etag: i.etag,
                text: unfold(&d),
            })
        })
        .collect())
}

/// Only paths of the address-book home are accepted as a contact reference.
fn check_ref(mb: &Mailbox, r: &str) -> Res<String> {
    if mb.graph.is_some() {
        return graph_id(r).map(|id| format!("graph:{id}"));
    }
    let home = mb.card_dav.addressbook_home();
    let path = r.trim();
    if !path.starts_with('/') || path.contains("..") || !path.starts_with(home.trim_end_matches('/')) {
        return Err("`ref` must be the reference given by search_contacts".into());
    }
    Ok(path.to_string())
}

fn load(mb: &Mailbox, r: &str) -> Res<Card> {
    let href = check_ref(mb, r)?;
    if let Some(g) = &mb.graph {
        let c = g.contact(graph_id(&href)?)?;
        let folder = c["parentFolderId"].as_str().unwrap_or("").to_string();
        return Ok(card_of(&c, &folder));
    }
    let resp = mb.card_dav.get(&href)?;
    Ok(Card {
        book: String::new(),
        etag: resp.etag,
        text: unfold(&resp.body),
        href,
    })
}

fn bday_text(v: &str) -> String {
    let v = v.trim();
    // Some servers store a birthday without a year in the year 1604.

    v.strip_prefix("1604-")
        .map(|r| format!("--{r}"))
        .unwrap_or_else(|| v.to_string())
}

fn summary(c: &Card) -> Value {
    let first = |n: &str| fields(&c.text, n).into_iter().next().unwrap_or_default();
    json!({"ref": c.href, "book": c.book, "name": first("FN").trim(),
           "organization": first("ORG").replace(';', " ").trim(),
           "title": first("TITLE"),
           "emails": fields(&c.text, "EMAIL"), "phones": fields(&c.text, "TEL"),
           "birthday": bday_text(&first("BDAY")),
           "relations": relations_json(&c.text),
           "note": clean_text(&first("NOTE"), 2000),
           "groups": groups_of(&c.text)})
}

pub fn groups_of(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    for l in text.split('\n').filter(|l| prop_name(l) == "CATEGORIES") {
        let v = l.split_once(':').map(|(_, v)| v).unwrap_or("");
        let mut cur = String::new();
        let mut esc = false;
        for ch in v.chars() {
            if esc {
                cur.push(ch);
                esc = false;
            } else if ch == '\\' {
                esc = true;
            } else if ch == ',' {
                if !cur.trim().is_empty() {
                    out.push(cur.trim().to_string());
                }
                cur.clear();
            } else {
                cur.push(ch);
            }
        }
        if !cur.trim().is_empty() {
            out.push(cur.trim().to_string());
        }
    }
    out
}

/// Writes a card and returns its reference.
fn put_card(mb: &Mailbox, href: &str, lines: &[String], etag: Option<&str>, create_only: bool) -> Res<String> {
    if let Some(g) = &mb.graph {
        let text = lines.join("\n");
        return match href.strip_prefix("new:") {
            Some(folder) => {
                let made = g.create_contact(folder, &graph::new_contact_from_vcard(&text))?;
                Ok(format!("graph:{}", made["id"].as_str().unwrap_or("")))
            }
            None => {
                g.patch_contact(graph_id(href)?, &graph::contact_from_vcard(&text))?;
                Ok(href.to_string())
            }
        };
    }
    mb.card_dav
        .put(href, &fold_all(lines), "text/vcard; charset=utf-8", etag, create_only)
        .map(|_| href.to_string())
}

fn lines_of(text: &str) -> Vec<String> {
    text.split('\n')
        .filter(|l| !l.trim().is_empty())
        .map(|l| l.trim_end_matches('\r').to_string())
        .collect()
}

fn without(lines: Vec<String>, names: &[&str]) -> Vec<String> {
    lines
        .into_iter()
        .filter(|l| !names.contains(&prop_name(l).as_str()))
        .collect()
}

fn before_end(mut lines: Vec<String>, add: Vec<String>) -> Res<Vec<String>> {
    let end = lines
        .iter()
        .rposition(|l| l.to_uppercase().starts_with("END:VCARD"))
        .ok_or("the card is damaged")?;
    lines.splice(end..end, add);
    Ok(lines)
}

fn valid_birthday(b: &str) -> Res<String> {
    let ok = {
        let p: Vec<&str> = b.split('-').collect();
        (p.len() == 3
            && p[0].len() == 4
            && p[1].len() == 2
            && p[2].len() == 2
            && p.iter().all(|x| x.chars().all(|c| c.is_ascii_digit())))
            || (p.len() == 4
                && p[0].is_empty()
                && p[1].is_empty()
                && p[2].len() == 2
                && p[3].len() == 2
                && p[2..].iter().all(|x| x.chars().all(|c| c.is_ascii_digit())))
    };
    if !ok {
        return Err("birthday: YYYY-MM-DD, or --MM-DD without the year".into());
    }
    Ok(if b.starts_with("--") {
        b.to_string()
    } else {
        b.replace('-', "")
    })
}

fn today(tz: Tz) -> String {
    Utc::now().with_timezone(&tz).format("%d/%m/%Y").to_string()
}

// ---- address books ----

fn address_books(mb: &Mailbox, _a: &Args) -> Res<Value> {
    let mut out = Vec::new();
    for (href, name) in books(mb)? {
        // A book that cannot be counted says why, instead of a count that looks like zero.
        match cards(mb, &href, &name, "") {
            Ok(c) => out.push(json!({"book": name, "ref": href, "contacts": c.len()})),
            Err(e) => out.push(json!({"book": name, "ref": href, "contacts": null, "error": e.to_string()})),
        }
    }
    Ok(Value::Array(out))
}

fn create_address_book(mb: &Mailbox, a: &Args) -> Res<Value> {
    let name = a.need("name")?;
    if books(mb)?.iter().any(|(_, n)| n.eq_ignore_ascii_case(name)) {
        return Ok(json!(format!("the address book \"{name}\" already exists")));
    }
    if let Some(g) = &mb.graph {
        g.create_contact_folder(name)?;
        return Ok(json!(format!("address book created: {name}")));
    }
    let slug: String = name
        .to_lowercase()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect();
    let path = format!(
        "{}/{}-book/",
        mb.card_dav.addressbook_home().trim_end_matches('/'),
        slug.trim_matches('-')
    );
    let body = format!(
        r#"<d:mkcol xmlns:d="DAV:" xmlns:c="{}"><d:set><d:prop><d:resourcetype><d:collection/><c:addressbook/></d:resourcetype><d:displayname>{}</d:displayname></d:prop></d:set></d:mkcol>"#,
        dav::NS_CARD,
        xml_escape(name)
    );
    mb.card_dav
        .xml_request("MKCOL", &path, &body, "0")?
        .check("create the address book")?;
    Ok(json!(format!("address book created: {name}")))
}

fn search_contacts(mb: &Mailbox, a: &Args) -> Res<Value> {
    let text = a.need("text")?;
    let mut out = vec![json!({"warning": CONTACT_WARNING})];
    for (href, name) in books(mb)? {
        for c in cards(mb, &href, &name, text)? {
            out.push(summary(&c));
        }
    }
    out.truncate(21);
    if out.len() == 1 {
        out.clear();
    }
    Ok(Value::Array(out))
}

fn list_contacts(mb: &Mailbox, a: &Args) -> Res<Value> {
    let (href, name) = book(mb, a.or("book", "Contacts"))?;
    let group = a.str("group").map(str::to_lowercase);
    let mut v: Vec<Value> = cards(mb, &href, &name, "")?
        .iter()
        .filter(|c| {
            group
                .as_ref()
                .is_none_or(|g| groups_of(&c.text).iter().any(|x| x.to_lowercase() == *g))
        })
        .map(summary)
        .collect();
    v.sort_by_key(|c| c["name"].as_str().unwrap_or("").to_lowercase());
    v.truncate(a.int("limit").unwrap_or(100).clamp(1, 300) as usize);
    Ok(Value::Array(v))
}

/// Every email address of the mailbox's contacts, lower case: who counts as a known correspondent.
pub fn known_addresses(mb: &Mailbox) -> Res<std::collections::HashSet<String>> {
    let mut out = std::collections::HashSet::new();
    for (href, name) in books(mb)? {
        for c in cards(mb, &href, &name, "")? {
            out.extend(fields(&c.text, "EMAIL").into_iter().map(|e| e.trim().to_lowercase()));
        }
    }
    Ok(out)
}

// ---- birthdays ----

/// (name, month, day, year if known)
type Birthday = (String, u32, u32, Option<i32>);

fn parse_birthday(v: &str) -> Option<(u32, u32, Option<i32>)> {
    let d: String = v.trim().chars().filter(char::is_ascii_digit).collect();
    let (y, m, day) = match (v.trim().starts_with("--"), d.len()) {
        (true, 4) => (None, d[0..2].parse().ok()?, d[2..4].parse().ok()?),
        (false, 8) => {
            let y: i32 = d[0..4].parse().ok()?;
            (
                if y == 1604 || y == 1 { None } else { Some(y) },
                d[4..6].parse().ok()?,
                d[6..8].parse().ok()?,
            )
        }
        _ => return None,
    };
    ((1..=12).contains(&m) && (1..=31).contains(&day)).then_some((m, day, y))
}

type BirthdayCache = HashMap<String, (Instant, Vec<Birthday>)>;

fn all_birthdays(mb: &Mailbox) -> Res<Vec<Birthday>> {
    static CACHE: OnceLock<Mutex<BirthdayCache>> = OnceLock::new();
    let cache = CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    let key = format!("{}\n{}", mb.user, mb.id);
    if let Some((at, v)) = cache.lock().unwrap_or_else(|e| e.into_inner()).get(&key)
        && at.elapsed() < Wait::from_secs(6 * 3600)
    {
        return Ok(v.clone());
    }
    let mut out = Vec::new();
    for (href, name) in books(mb)? {
        for c in cards(mb, &href, &name, "")? {
            let first = |n: &str| fields(&c.text, n).into_iter().next().unwrap_or_default();
            if let Some((m, d, y)) = parse_birthday(&first("BDAY")) {
                out.push((first("FN").trim().to_string(), m, d, y));
            }
        }
    }
    cache
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(key, (Instant::now(), out.clone()));
    Ok(out)
}

fn birthdays(mb: &Mailbox, a: &Args) -> Res<Value> {
    let days = a.int("days").unwrap_or(14).clamp(1, 30);
    let today = Utc::now().with_timezone(&mb.tz).date_naive();
    let mut out = Vec::new();
    for (name, m, d, y) in all_birthdays(mb)? {
        for k in 0..=days {
            let day = today + Duration::days(k);
            if (day.month(), day.day()) == (m, d) {
                out.push(
                    json!({"name": name, "date": day.format("%d/%m").to_string(), "in_days": k,
                                "age": y.map(|y| day.year() - y)}),
                );
            }
        }
    }
    out.sort_by_key(|v| v["in_days"].as_i64().unwrap_or(0));
    Ok(Value::Array(out))
}

// ---- relations (vCard RELATED) ----

/// The types of RFC 6350 section 6.6.6, and the few a family or an office needs besides.
const RELATION_TYPES: [&str; 25] = [
    "contact",
    "acquaintance",
    "friend",
    "met",
    "co-worker",
    "colleague",
    "co-resident",
    "neighbor",
    "child",
    "parent",
    "sibling",
    "spouse",
    "kin",
    "muse",
    "crush",
    "date",
    "sweetheart",
    "me",
    "agent",
    "emergency",
    "partner",
    "manager",
    "assistant",
    "other",
    "grandparent",
];

/// The `relations` of a call as X-RELATED lines. Each item: `type` and either `name` (text) or `uid` (a uid or a URI).
/// X-RELATED, not RELATED: mailbox.org (Open-Xchange) drops the standard RELATED property when it stores a card,
/// but keeps X- properties; the reader takes both, so a card from another server still shows its relations.
fn relation_lines(items: &Value) -> Res<Vec<String>> {
    let list = items
        .as_array()
        .ok_or("`relations` must be a list of {type, name or uid}")?;
    let mut out = Vec::new();
    for it in list {
        let kind = it["type"]
            .as_str()
            .map(|t| t.trim().to_lowercase())
            .filter(|t| !t.is_empty())
            .ok_or("a relation needs a `type` (spouse, child, parent, sibling, friend, colleague...)")?;
        if !RELATION_TYPES.contains(&kind.as_str()) {
            return Err(format!(
                "relation type `{kind}` is not known. Use one of: {}",
                RELATION_TYPES.join(", ")
            )
            .into());
        }
        let name = it["name"]
            .as_str()
            .or(it["value"].as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let uid = it["uid"].as_str().map(str::trim).filter(|s| !s.is_empty());
        match (name, uid) {
            (Some(n), None) => out.push(format!("X-RELATED;TYPE={kind};VALUE=text:{}", escape_text(n))),
            (None, Some(u)) if u.contains(':') => out.push(format!("X-RELATED;TYPE={kind}:{u}")),
            (None, Some(u)) => out.push(format!("X-RELATED;TYPE={kind}:urn:uuid:{u}")),
            _ => return Err(format!("the {kind} relation needs exactly one of `name` or `uid`").into()),
        }
    }
    Ok(out)
}

fn relations_json(text: &str) -> Vec<Value> {
    util::related_of(text)
        .into_iter()
        .map(|(kind, how, v)| json!({"type": kind, how: v}))
        .collect()
}

/// What Microsoft Graph can hold of the relations, or why it cannot hold them: it has a spouse, children, a manager
/// and an assistant, by name.
fn check_graph_relations(lines: &[String]) -> Res<()> {
    let text = lines.join("\n");
    let rel = util::related_of(&text);
    for (kind, how, _) in &rel {
        if !["spouse", "child", "manager", "assistant"].contains(&kind.as_str()) {
            return Err(format!(
                "a Microsoft contact keeps only a spouse, children, a manager and an assistant: the `{kind}` relation cannot be stored. Put it in the note instead"
            ).into());
        }
        if *how != "name" {
            return Err("a Microsoft contact keeps the name of a relative, not a reference: give `name`".into());
        }
    }
    for single in ["spouse", "manager", "assistant"] {
        if rel.iter().filter(|(k, _, _)| k == single).count() > 1 {
            return Err(format!("a Microsoft contact has one {single}").into());
        }
    }
    Ok(())
}

fn get_contact(mb: &Mailbox, a: &Args) -> Res<Value> {
    let card = load(mb, a.need("ref")?)?;
    Ok(json!([{"warning": CONTACT_WARNING}, summary(&card)]))
}

// ---- writing ----

fn create_contact(mb: &Mailbox, a: &Args) -> Res<Value> {
    let last = a.need("last_name")?;
    let first = a.or("first_name", "");
    let (book_href, _) = book(mb, a.or("book", "Contacts"))?;
    let uid = util::uuid4();
    let full = format!("{first} {last}").trim().to_string();
    let mut l = vec![
        "BEGIN:VCARD".to_string(),
        "VERSION:3.0".into(),
        format!("UID:{uid}"),
        format!("FN:{}", escape_text(&full)),
        format!("N:{};{};;;", escape_text(last), escape_text(first)),
    ];
    if let Some(p) = a.str("phone") {
        l.push(format!("TEL;TYPE=CELL:{p}"));
    }
    if let Some(e) = a.str("email") {
        l.push(format!("EMAIL;TYPE=INTERNET:{e}"));
    }
    if let Some(b) = a.str("birthday") {
        l.push(format!("BDAY:{}", valid_birthday(b)?));
    }
    if let Some(o) = a.str("organization") {
        l.push(format!("ORG:{}", escape_text(o)));
    }
    if let Some(g) = a.strings("groups").filter(|g| !g.is_empty()) {
        l.push(format!(
            "CATEGORIES:{}",
            g.iter().map(|x| x.replace(',', "\\,")).collect::<Vec<_>>().join(",")
        ));
    }
    if let Some(n) = a.str("note") {
        l.push(format!("NOTE:{}", escape_text(&format!("{} : {}", today(mb.tz), n))));
    }
    if let Some(r) = a.value("relations") {
        l.extend(relation_lines(r)?);
    }
    l.push("END:VCARD".into());
    if mb.graph.is_some() {
        check_graph_relations(&l)?;
    }
    let href = put_card(mb, &new_ref(mb, &book_href, &uid), &l, None, true)?;
    cache_clear(mb);
    Ok(json!(format!("contact created: {full} (ref {href})")))
}

fn slug_of(href: &str) -> String {
    href.chars().filter(|c| c.is_ascii_alphanumeric()).take(40).collect()
}

fn cache_clear(_mb: &Mailbox) {}

fn update_contact(mb: &Mailbox, a: &Args) -> Res<Value> {
    let card = load(mb, a.need("ref")?)?;
    mb.backup(
        &format!("contact-{}", card.href.rsplit('/').next().unwrap_or("card")),
        &card.text,
    )?;
    let mut lines = lines_of(&card.text);
    let mut add: Vec<String> = Vec::new();
    let mut changed: Vec<&str> = Vec::new();
    let first_of = |n: &str| fields(&card.text, n).into_iter().next().unwrap_or_default();
    if a.str("last_name").is_some() || a.str("first_name").is_some() {
        let n0 = card
            .text
            .split('\n')
            .find(|l| prop_name(l) == "N")
            .and_then(|l| l.split_once(':'))
            .map(|(_, v)| v.to_string())
            .unwrap_or_default();
        let mut parts = n0.split(';');
        let (cur_last, cur_first) = (
            parts.next().unwrap_or("").to_string(),
            parts.next().unwrap_or("").to_string(),
        );
        let last = a.str("last_name").map(escape_text).unwrap_or(cur_last);
        let first = a.str("first_name").map(escape_text).unwrap_or(cur_first);
        let full = format!("{first} {last}").trim().to_string();
        lines = without(lines, &["FN", "N"]);
        add.push(format!("FN:{}", if full.is_empty() { first_of("FN") } else { full }));
        add.push(format!("N:{last};{first};;;"));
        changed.push("name");
    }
    if let Some(p) = a.strings("phones") {
        lines = without(lines, &["TEL"]);
        add.extend(p.iter().map(|t| format!("TEL;TYPE=CELL:{t}")));
        changed.push("phones");
    }
    if let Some(e) = a.strings("emails") {
        lines = without(lines, &["EMAIL"]);
        add.extend(e.iter().map(|t| format!("EMAIL;TYPE=INTERNET:{t}")));
        changed.push("emails");
    }
    if let Some(p) = a.str("add_phone") {
        add.push(format!("TEL;TYPE=CELL:{p}"));
        changed.push("phone");
    }
    if let Some(e) = a.str("add_email") {
        add.push(format!("EMAIL;TYPE=INTERNET:{e}"));
        changed.push("email");
    }
    {
        let (key, prop, label) = ("organization", "ORG", "organization");
        if let Some(v) = a.str_raw(key) {
            lines = without(lines, &[prop]);
            if !v.is_empty() {
                add.push(format!("{prop}:{}", escape_text(v)));
            }
            changed.push(label);
        }
    }
    if let Some(v) = a.str_raw("address") {
        lines = without(lines, &["ADR"]);
        if !v.is_empty() {
            add.push(format!("ADR;TYPE=HOME:;;{};;;;", escape_text(v)));
        }
        changed.push("address");
    }
    if let Some(n) = a.str_raw("note") {
        lines = without(lines, &["NOTE"]);
        if !n.is_empty() {
            add.push(format!("NOTE:{}", escape_text(n)));
        }
        changed.push("note");
    } else if let Some(n) = a.str("add_note") {
        let old = first_of("NOTE");
        let text = format!(
            "{}{} : {}",
            if old.is_empty() {
                String::new()
            } else {
                format!("{old}\n")
            },
            today(mb.tz),
            n
        );
        lines = without(lines, &["NOTE"]);
        add.push(format!("NOTE:{}", escape_text(&text)));
        changed.push("note");
    }
    if let Some(b) = a.str("birthday") {
        lines = without(lines, &["BDAY"]);
        add.push(format!("BDAY:{}", valid_birthday(b)?));
        changed.push("birthday");
    }
    if let Some(r) = a.value("relations") {
        lines = without(lines, &["RELATED", "X-RELATED"]);
        add.extend(relation_lines(r)?);
        changed.push("relations");
    }
    if let Some(r) = a.value("add_relations") {
        add.extend(relation_lines(r)?);
        changed.push("relations");
    }
    if mb.graph.is_some() && changed.contains(&"relations") {
        let mut all = lines.clone();
        all.extend(add.iter().cloned());
        check_graph_relations(&all)?;
    }
    if changed.is_empty() {
        return Ok(json!("nothing to change"));
    }
    let lines = before_end(lines, add)?;
    put_card(mb, &card.href, &lines, card.etag.as_deref(), false)?;
    Ok(json!(format!(
        "contact updated ({}). The previous card was kept.",
        changed.join(", ")
    )))
}

fn delete_contact(mb: &Mailbox, a: &Args) -> Res<Value> {
    let card = load(mb, a.need("ref")?)?;
    mb.backup(
        &format!("contact-{}", card.href.rsplit('/').next().unwrap_or("card")),
        &card.text,
    )?;
    delete_card(mb, &card)?;
    Ok(json!("contact deleted. The card was kept."))
}

fn move_contact(mb: &Mailbox, a: &Args) -> Res<Value> {
    let card = load(mb, a.need("ref")?)?;
    let (target, name) = book(mb, a.need("to_book")?)?;
    if mb.graph.is_some() {
        if card.book == target {
            return Ok(json!(format!("the contact is already in \"{name}\"")));
        }
        mb.backup(&format!("contact-{}.vcf", slug_of(&card.href)), &card.text)?;
        put_card(mb, &new_ref(mb, &target, ""), &lines_of(&card.text), None, true)?;
        delete_card(mb, &card)?;
        return Ok(json!(format!("contact moved to \"{name}\"")));
    }
    let file = card.href.rsplit('/').next().unwrap_or("card.vcf").to_string();
    let parent = card
        .href
        .trim_end_matches('/')
        .rsplit_once('/')
        .map(|(p, _)| p)
        .unwrap_or("");
    if parent.trim_end_matches('/') == target.trim_end_matches('/') {
        return Ok(json!(format!("the contact is already in \"{name}\"")));
    }
    mb.backup(&format!("contact-{file}"), &card.text)?;
    let lines = lines_of(&card.text);
    put_card(
        mb,
        &format!("{}/{file}", target.trim_end_matches('/')),
        &lines,
        None,
        true,
    )?;
    delete_card(mb, &card)?;
    Ok(json!(format!("contact moved to \"{name}\"")))
}

fn list_groups(mb: &Mailbox, a: &Args) -> Res<Value> {
    let only = a.str("book");
    let mut count: BTreeMap<(String, String), u32> = BTreeMap::new();
    for (href, name) in books(mb)? {
        if only.is_some_and(|o| !name.eq_ignore_ascii_case(o)) {
            continue;
        }
        for c in cards(mb, &href, &name, "")? {
            for g in groups_of(&c.text) {
                *count.entry((name.clone(), g)).or_default() += 1;
            }
        }
    }
    Ok(Value::Array(
        count
            .into_iter()
            .map(|((b, g), n)| json!({"book": b, "group": g, "members": n}))
            .collect(),
    ))
}

/// Applies `f` to the groups of a card; None when nothing changed.
fn change_groups(mb: &Mailbox, r: &str, f: impl FnOnce(Vec<String>) -> Vec<String>) -> Res<Option<Vec<String>>> {
    let card = load(mb, r)?;
    mb.backup(
        &format!("contact-{}", card.href.rsplit('/').next().unwrap_or("card")),
        &card.text,
    )?;
    let now = groups_of(&card.text);
    let next = f(now.clone());
    if next == now {
        return Ok(None);
    }
    let mut lines = without(lines_of(&card.text), &["CATEGORIES"]);
    if !next.is_empty() {
        lines = before_end(
            lines,
            vec![format!(
                "CATEGORIES:{}",
                next.iter().map(|g| g.replace(',', "\\,")).collect::<Vec<_>>().join(",")
            )],
        )?;
    }
    put_card(mb, &card.href, &lines, card.etag.as_deref(), false)?;
    Ok(Some(next))
}

fn add_to_group(mb: &Mailbox, a: &Args) -> Res<Value> {
    let g = a.need("group")?.to_string();
    let r = change_groups(mb, a.need("ref")?, |mut v| {
        if !v.contains(&g) {
            v.push(g.clone());
        }
        v
    })?;
    Ok(json!(match r {
        None => "the contact was already in it".to_string(),
        Some(v) => format!("contact added to group \"{g}\" (groups: {})", v.join(", ")),
    }))
}

fn remove_from_group(mb: &Mailbox, a: &Args) -> Res<Value> {
    let g = a.need("group")?.to_lowercase();
    let r = change_groups(mb, a.need("ref")?, |v| {
        v.into_iter().filter(|x| x.to_lowercase() != g).collect()
    })?;
    Ok(json!(if r.is_none() {
        "the contact was not in that group"
    } else {
        "contact removed from the group"
    }))
}

fn rename_group(mb: &Mailbox, a: &Args) -> Res<Value> {
    let (from, to) = (a.need("from")?.to_lowercase(), a.need("to")?.to_string());
    let (href, name) = book(mb, a.or("book", "Contacts"))?;
    let mut n = 0;
    for c in cards(mb, &href, &name, "")? {
        if groups_of(&c.text).iter().any(|g| g.to_lowercase() == from) {
            change_groups(mb, &c.href, |v| {
                v.into_iter()
                    .map(|g| if g.to_lowercase() == from { to.clone() } else { g })
                    .collect()
            })?;
            n += 1;
            std::thread::sleep(Wait::from_millis(500));
        }
    }
    Ok(json!(format!("group renamed for {n} contact(s) of \"{name}\"")))
}

#[cfg(test)]
mod tests {
    #[test]
    fn relations_are_written_and_read_back_as_related_lines() {
        let lines = relation_lines(&json!([
            {"type": "Spouse", "name": "Bob Doe"},
            {"type": "child", "name": "Eve; the first"},
            {"type": "sibling", "uid": "1234-abcd"},
            {"type": "friend", "uid": "https://example.com/c/9"}
        ]))
        .expect("valid");
        assert_eq!(lines[0], "X-RELATED;TYPE=spouse;VALUE=text:Bob Doe");
        assert!(lines[1].ends_with("Eve\\; the first"), "{}", lines[1]);
        assert_eq!(lines[2], "X-RELATED;TYPE=sibling:urn:uuid:1234-abcd");
        let card = format!("BEGIN:VCARD\n{}\nEND:VCARD", lines.join("\n"));
        let back = relations_json(&card);
        assert_eq!(back[0], json!({"type": "spouse", "name": "Bob Doe"}));
        assert_eq!(back[1], json!({"type": "child", "name": "Eve; the first"}));
        assert_eq!(back[2], json!({"type": "sibling", "uid": "1234-abcd"}));
        assert_eq!(back[3], json!({"type": "friend", "uri": "https://example.com/c/9"}));
        // A line from another client: the type is read from a list, a bare text value is a name.
        let other = "BEGIN:VCARD\nRELATED;TYPE=\"parent,kin\":Cora\nEND:VCARD";
        assert_eq!(relations_json(other), vec![json!({"type": "parent", "name": "Cora"})]);
        // A server like mailbox.org (Open-Xchange) drops the standard RELATED lines when it stores a card but
        // keeps the X- properties: every relation must survive that.
        let stripped = card
            .lines()
            .filter(|l| !l.starts_with("RELATED"))
            .collect::<Vec<_>>()
            .join("\n");
        assert_eq!(
            relations_json(&stripped),
            back,
            "relations must survive a server that drops RELATED"
        );
    }

    #[test]
    fn a_bad_relation_is_refused_with_what_to_give() {
        let e = relation_lines(&json!([{"type": "cousin", "name": "x"}])).expect_err("unknown");
        assert!(e.contains("cousin") && e.contains("spouse"), "{e}");
        let e = relation_lines(&json!([{"type": "child"}])).expect_err("no value");
        assert!(e.contains("`name` or `uid`"), "{e}");
        assert!(relation_lines(&json!("spouse")).is_err());
    }

    #[test]
    fn microsoft_keeps_a_spouse_children_a_manager_and_an_assistant_and_says_so() {
        let ok =
            relation_lines(&json!([{"type": "spouse", "name": "Bob"}, {"type": "child", "name": "Eve"}])).expect("ok");
        assert!(check_graph_relations(&ok).is_ok());
        let sib = relation_lines(&json!([{"type": "sibling", "name": "Al"}])).expect("ok");
        let e = check_graph_relations(&sib).expect_err("sibling");
        assert!(e.contains("sibling") && e.contains("note"), "{e}");
        let by_uid = relation_lines(&json!([{"type": "spouse", "uid": "abc"}])).expect("ok");
        assert!(check_graph_relations(&by_uid).expect_err("uid").contains("`name`"));
        let two =
            relation_lines(&json!([{"type": "spouse", "name": "A"}, {"type": "spouse", "name": "B"}])).expect("ok");
        assert!(check_graph_relations(&two).expect_err("two").contains("one spouse"));
    }
    use super::*;

    #[test]
    fn birthdays_in_every_form() {
        assert_eq!(parse_birthday("19800229"), Some((2, 29, Some(1980))));
        assert_eq!(parse_birthday("1980-02-29"), Some((2, 29, Some(1980))));
        assert_eq!(parse_birthday("--0314"), Some((3, 14, None)));
        assert_eq!(parse_birthday("--03-14"), Some((3, 14, None)));
        assert_eq!(parse_birthday("1604-03-14"), Some((3, 14, None)));
        assert_eq!(parse_birthday("soon"), None);
        assert_eq!(bday_text("1604-03-14"), "--03-14");
    }

    #[test]
    fn birthday_input_is_checked() {
        assert_eq!(valid_birthday("1980-02-29").expect("full"), "19800229");
        assert_eq!(valid_birthday("--02-29").expect("no year"), "--02-29");
        assert!(valid_birthday("29/02/1980").is_err());
    }

    #[test]
    fn groups_are_split_on_unescaped_commas() {
        assert_eq!(
            groups_of("CATEGORIES:Family,Friends\\, close\nCATEGORIES:Work"),
            vec!["Family", "Friends, close", "Work"]
        );
    }

    #[test]
    fn replacing_a_property_keeps_the_others() {
        let l = lines_of("BEGIN:VCARD\nFN:A\nTEL;TYPE=CELL:1\nitem1.EMAIL:x@y\nEND:VCARD");
        let l = without(l, &["TEL", "EMAIL"]);
        assert_eq!(l, vec!["BEGIN:VCARD", "FN:A", "END:VCARD"]);
        let l = before_end(l, vec!["TEL:2".into()]).expect("end");
        assert_eq!(l[2], "TEL:2");
    }
}
