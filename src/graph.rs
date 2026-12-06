//! Microsoft Graph, the second backend behind the calendar, task and contact tools of a signed-in Microsoft mailbox
//! (Outlook.com and Microsoft 365 offer no CalDAV or CardDAV). The tools keep their inputs and outputs: this file
//! holds the HTTP client and the mappings between Graph's JSON and the models the tools use (an event, a task, a
//! contact written as a vCard).

use crate::auth::{Resource, Session};
use crate::httpc;
use crate::tools::calendar::Event;
use crate::util::{self, Res, escape_text, fields, percent_encode, prop_name, unescape_text};
use chrono::{DateTime, Duration, NaiveDate, NaiveDateTime, NaiveTime, TimeZone, Utc};
use chrono_tz::Tz;
use serde_json::{Value, json};
use std::sync::Arc;

pub const BASE: &str = "https://graph.microsoft.com/v1.0";

/// Pages followed for one list (100 items each).
const MAX_PAGES: usize = 50;

/// Events come back in UTC whatever the calendar's own zone is.
const PREFER_UTC: &str = "outlook.timezone=\"UTC\"";

pub struct Graph {
    session: Arc<Session>,
    base: String,
}

fn origin_of(url: &str) -> String {
    url.splitn(4, '/').take(3).collect::<Vec<_>>().join("/")
}

/// Graph's error answer as a short text for the assistant.
fn graph_error(status: u16, v: &Value) -> String {
    let code = v["error"]["code"].as_str().unwrap_or("");
    let msg = v["error"]["message"].as_str().unwrap_or("");
    let what = match status {
        401 => "Microsoft refused the access token; reconnect the mailbox on the page".to_string(),
        403 => "Microsoft refused the request (permission not granted?)".to_string(),
        404 => "not found".to_string(),
        s => format!("Microsoft Graph answered {s}"),
    };
    if code.is_empty() {
        what
    } else {
        util::truncate(&format!("{what} ({code}: {msg})"), 300)
    }
}

/// The JSON of a success, `Null` for an empty answer, an error text otherwise.
pub fn interpret(status: u16, body: &[u8]) -> Res<Value> {
    let v: Value = serde_json::from_slice(body).unwrap_or(Value::Null);
    if (200..300).contains(&status) {
        Ok(v)
    } else {
        Err(graph_error(status, &v).into())
    }
}

impl Graph {
    pub fn new(session: Arc<Session>) -> Graph {
        Graph::with_base(session, BASE)
    }

    pub fn with_base(session: Arc<Session>, base: &str) -> Graph {
        Graph {
            session,
            base: base.trim_end_matches('/').to_string(),
        }
    }

    /// A path of Graph, or an absolute address on that same server (a `@odata.nextLink`): the token never goes elsewhere.
    fn url(&self, path: &str) -> Res<String> {
        if path.starts_with("https://") || path.starts_with("http://") {
            let origin = origin_of(&self.base);
            if path.starts_with(&format!("{origin}/")) {
                Ok(path.to_string())
            } else {
                Err(format!("refused: {path} is not on Microsoft Graph").into())
            }
        } else if path.starts_with('/') {
            Ok(format!("{}{}", self.base, path))
        } else {
            Err(format!("refused: `{path}` is not a path of Microsoft Graph").into())
        }
    }

    fn send(&self, method: &str, path: &str, body: Option<&Value>, prefer: Option<&str>) -> Res<Value> {
        let url = self.url(path)?;
        let headers = || -> Res<Vec<(String, String)>> {
            let mut hs = vec![
                (
                    "Authorization".to_string(),
                    format!("Bearer {}", self.session.token(Resource::Graph)?),
                ),
                ("Accept".to_string(), "application/json".to_string()),
                ("Content-Type".to_string(), "application/json".to_string()),
            ];
            if let Some(p) = prefer {
                hs.push(("Prefer".to_string(), p.to_string()));
            }
            Ok(hs)
        };
        let mut hs = headers()?;
        let payload = body.map(Value::to_string).unwrap_or_default();
        let mut last = Err(crate::util::Error::from("no attempt"));
        let mut renewed = false;
        for attempt in 0..4u64 {
            let a = httpc::request_oauth(
                method,
                &url,
                &hs,
                payload.as_bytes(),
                std::time::Duration::from_secs(60),
            )?;
            // A token that was cached and is refused (revoked early, say) is dropped and a new one asked for, once.
            if a.status == 401 && !renewed {
                self.session.invalidate(Resource::Graph);
                hs = headers()?;
                renewed = true;
                continue;
            }
            if (a.status == 429 || a.status == 503) && attempt < 3 {
                let wait = a
                    .header("retry-after")
                    .and_then(|v| v.parse::<u64>().ok())
                    .unwrap_or(2 * (attempt + 1));
                std::thread::sleep(std::time::Duration::from_secs(wait.min(20)));
                last = interpret(a.status, &a.body);
                continue;
            }
            return interpret(a.status, &a.body);
        }
        last
    }

    /// Every item of a collection, following the pages. A list that does not end within `MAX_PAGES` is an error: a
    /// result silently cut short would pass for the whole.
    fn all(&self, path: &str, prefer: Option<&str>) -> Res<Vec<Value>> {
        let mut out = Vec::new();
        let mut next = path.to_string();
        for _ in 0..MAX_PAGES {
            let v = self.send("GET", &next, None, prefer)?;
            if let Some(a) = v["value"].as_array() {
                out.extend(a.iter().cloned());
            }
            match v["@odata.nextLink"].as_str() {
                Some(n) => next = n.to_string(),
                None => return Ok(out),
            }
        }
        Err(format!(
            "too many results (more than {MAX_PAGES} pages): refused rather than cut short; narrow the request"
        )
        .into())
    }

    // ---- calendars ----

    /// (id, name, is the default calendar)
    pub fn calendars(&self) -> Res<Vec<(String, String, bool)>> {
        Ok(self
            .all("/me/calendars?$top=100", None)?
            .iter()
            .filter_map(|c| {
                Some((
                    c["id"].as_str()?.to_string(),
                    c["name"].as_str().unwrap_or("").to_string(),
                    c["isDefaultCalendar"].as_bool().unwrap_or(false),
                ))
            })
            .collect())
    }

    /// The occurrences overlapping [from, to] of a calendar, recurring events expanded.
    pub fn calendar_view(&self, cal: &str, from: DateTime<Utc>, to: DateTime<Utc>) -> Res<Vec<Value>> {
        let f = |d: DateTime<Utc>| percent_encode(&d.format("%Y-%m-%dT%H:%M:%SZ").to_string());
        self.all(
            &format!(
                "/me/calendars/{}/calendarView?startDateTime={}&endDateTime={}&$top=100",
                percent_encode(cal),
                f(from),
                f(to)
            ),
            Some(PREFER_UTC),
        )
    }

    pub fn event(&self, id: &str) -> Res<Value> {
        self.send(
            "GET",
            &format!("/me/events/{}", percent_encode(id)),
            None,
            Some(PREFER_UTC),
        )
    }

    pub fn event_calendar_name(&self, id: &str) -> String {
        self.send(
            "GET",
            &format!("/me/events/{}/calendar", percent_encode(id)),
            None,
            None,
        )
        .ok()
        .and_then(|c| c["name"].as_str().map(str::to_string))
        .unwrap_or_else(|| "its calendar".to_string())
    }

    pub fn create_event(&self, cal: &str, body: &Value) -> Res<Value> {
        self.send(
            "POST",
            &format!("/me/calendars/{}/events", percent_encode(cal)),
            Some(body),
            None,
        )
    }

    pub fn patch_event(&self, id: &str, patch: &Value) -> Res<Value> {
        self.send(
            "PATCH",
            &format!("/me/events/{}", percent_encode(id)),
            Some(patch),
            None,
        )
    }

    pub fn delete_event(&self, id: &str) -> Res<()> {
        self.send("DELETE", &format!("/me/events/{}", percent_encode(id)), None, None)
            .map(|_| ())
    }

    // ---- tasks (Microsoft To Do) ----

    /// (id, name, is the default list)
    pub fn task_lists(&self) -> Res<Vec<(String, String, bool)>> {
        Ok(self
            .all("/me/todo/lists?$top=100", None)?
            .iter()
            .filter_map(|c| {
                Some((
                    c["id"].as_str()?.to_string(),
                    c["displayName"].as_str().unwrap_or("").to_string(),
                    c["wellknownListName"].as_str() == Some("defaultList"),
                ))
            })
            .collect())
    }

    pub fn tasks(&self, list: &str) -> Res<Vec<Value>> {
        self.all(
            &format!("/me/todo/lists/{}/tasks?$top=100", percent_encode(list)),
            Some(PREFER_UTC),
        )
    }

    pub fn create_task(&self, list: &str, body: &Value) -> Res<Value> {
        self.send(
            "POST",
            &format!("/me/todo/lists/{}/tasks", percent_encode(list)),
            Some(body),
            Some(PREFER_UTC),
        )
    }

    pub fn patch_task(&self, list: &str, id: &str, patch: &Value) -> Res<Value> {
        self.send(
            "PATCH",
            &format!("/me/todo/lists/{}/tasks/{}", percent_encode(list), percent_encode(id)),
            Some(patch),
            Some(PREFER_UTC),
        )
    }

    pub fn delete_task(&self, list: &str, id: &str) -> Res<()> {
        self.send(
            "DELETE",
            &format!("/me/todo/lists/{}/tasks/{}", percent_encode(list), percent_encode(id)),
            None,
            None,
        )
        .map(|_| ())
    }

    // ---- contacts ----

    /// (id, name) of the contact folders: the address books.
    pub fn contact_folders(&self) -> Res<Vec<(String, String)>> {
        Ok(self
            .all("/me/contactFolders?$top=100", None)?
            .iter()
            .filter_map(|c| {
                Some((
                    c["id"].as_str()?.to_string(),
                    c["displayName"].as_str().unwrap_or("").to_string(),
                ))
            })
            .collect())
    }

    pub fn create_contact_folder(&self, name: &str) -> Res<Value> {
        self.send("POST", "/me/contactFolders", Some(&json!({"displayName": name})), None)
    }

    /// The contacts of a folder (`""`: the default one, `/me/contacts`).
    pub fn contacts(&self, folder: &str) -> Res<Vec<Value>> {
        let path = if folder.is_empty() {
            "/me/contacts?$top=100".to_string()
        } else {
            format!("/me/contactFolders/{}/contacts?$top=100", percent_encode(folder))
        };
        self.all(&path, None)
    }

    pub fn contact(&self, id: &str) -> Res<Value> {
        self.send("GET", &format!("/me/contacts/{}", percent_encode(id)), None, None)
    }

    pub fn create_contact(&self, folder: &str, body: &Value) -> Res<Value> {
        let path = if folder.is_empty() {
            "/me/contacts".to_string()
        } else {
            format!("/me/contactFolders/{}/contacts", percent_encode(folder))
        };
        self.send("POST", &path, Some(body), None)
    }

    pub fn patch_contact(&self, id: &str, patch: &Value) -> Res<Value> {
        self.send(
            "PATCH",
            &format!("/me/contacts/{}", percent_encode(id)),
            Some(patch),
            None,
        )
    }

    pub fn delete_contact(&self, id: &str) -> Res<()> {
        self.send("DELETE", &format!("/me/contacts/{}", percent_encode(id)), None, None)
            .map(|_| ())
    }
}

// ---- dates ----

/// The zone of a Graph `timeZone`: UTC, an IANA name, or a Windows name (Graph's own). An unknown name is an error: a
/// date read in the wrong zone would be wrong without any sign of it.
pub fn zone_of(name: &str) -> Res<Tz> {
    let n = name.trim();
    if n.is_empty() || n.eq_ignore_ascii_case("utc") {
        return Ok(chrono_tz::UTC);
    }
    if let Ok(z) = n.parse::<Tz>() {
        return Ok(z);
    }
    let iana = crate::winzones::WINDOWS_ZONES
        .iter()
        .find(|(w, _)| w.eq_ignore_ascii_case(n))
        .map(|(_, i)| *i)
        .ok_or_else(|| format!("the time zone `{n}` of this item is not known to this server"))?;
    iana.parse::<Tz>()
        .map_err(|_| format!("the time zone `{n}` is not known to this server").into())
}

/// A Graph `dateTimeTimeZone`: the local date-time, and the name of the zone it is written in.
fn naive_and_zone(v: &Value) -> Res<(NaiveDateTime, String)> {
    let s = v["dateTime"]
        .as_str()
        .ok_or("a date is missing in an item from Microsoft")?;
    let n = s
        .get(..19)
        .and_then(|t| NaiveDateTime::parse_from_str(t, "%Y-%m-%dT%H:%M:%S").ok())
        .ok_or_else(|| format!("unreadable date from Microsoft: {s}"))?;
    Ok((n, v["timeZone"].as_str().unwrap_or("UTC").to_string()))
}

/// A local time in a zone. In the hour a clock change skips, the time moves on by that hour (and in the hour it
/// repeats, the first one counts): the item never disappears for want of a valid time.
fn local(z: Tz, n: &NaiveDateTime) -> Res<DateTime<Tz>> {
    z.from_local_datetime(n)
        .earliest()
        .or_else(|| z.from_local_datetime(n).latest())
        .or_else(|| z.from_local_datetime(&(*n + Duration::hours(1))).earliest())
        .ok_or_else(|| format!("{n} cannot be placed in {z}").into())
}

/// The moment of a `dateTimeTimeZone`, in `tz`.
fn moment(v: &Value, tz: Tz) -> Res<DateTime<Tz>> {
    let (n, zone) = naive_and_zone(v)?;
    Ok(local(zone_of(&zone)?, &n)?.with_timezone(&tz))
}

/// A whole-day value: its calendar date, at midnight of `tz` (the day after a skipped midnight starts at 01:00).
fn day(v: &Value, tz: Tz) -> Res<DateTime<Tz>> {
    let (n, _) = naive_and_zone(v)?;
    local(tz, &n.date().and_time(NaiveTime::MIN))
}

fn stamp(s: Option<&str>, tz: Tz) -> String {
    s.and_then(|s| DateTime::parse_from_rfc3339(s).ok())
        .map(|d| d.with_timezone(&tz).format("%Y-%m-%dT%H:%M%:z").to_string())
        .unwrap_or_default()
}

fn utc_text(d: &DateTime<Tz>) -> String {
    d.with_timezone(&Utc).format("%Y-%m-%dT%H:%M:%S").to_string()
}

// ---- events ----

/// A Graph event as the event model of the tools. A whole-day event ends the day before its exclusive end,
/// as it does when read from CalDAV.
pub fn event_from_graph(v: &Value, calendar: &str, tz: Tz) -> Res<Event> {
    let all_day = v["isAllDay"].as_bool().unwrap_or(false);
    let (start, mut end) = if all_day {
        (day(&v["start"], tz)?, day(&v["end"], tz)?)
    } else {
        (moment(&v["start"], tz)?, moment(&v["end"], tz)?)
    };
    if all_day && end > start {
        end -= Duration::days(1);
    }
    Ok(Event {
        calendar: calendar.to_string(),
        title: v["subject"].as_str().unwrap_or("").trim().to_string(),
        start,
        end,
        all_day,
        location: v["location"]["displayName"].as_str().unwrap_or("").to_string(),
        uid: v["id"].as_str().unwrap_or("").to_string(),
        description: v["body"]["content"].as_str().unwrap_or("").to_string(),
        created: stamp(v["createdDateTime"].as_str(), tz),
        modified: stamp(v["lastModifiedDateTime"].as_str(), tz),
    })
}

/// The start or end of a body to send: a moment in UTC, or a whole day (midnight of that date, written in UTC).
fn graph_time(d: &DateTime<Tz>, all_day: bool) -> Value {
    if all_day {
        json!({"dateTime": format!("{}T00:00:00", d.format("%Y-%m-%d")), "timeZone": "UTC"})
    } else {
        json!({"dateTime": utc_text(d), "timeZone": "UTC"})
    }
}

/// The body that creates an event. `end` is exclusive for a whole day. Attendees are not sent: Graph would mail the
/// invitation at once, whereas the tool only lists them; `invite` mails them.
pub fn event_body(
    title: &str,
    start: &DateTime<Tz>,
    end: &DateTime<Tz>,
    all_day: bool,
    location: &str,
    description: &str,
    reminder: Option<i64>,
) -> Value {
    let mut b = json!({
        "subject": title,
        "isAllDay": all_day,
        "start": graph_time(start, all_day),
        "end": graph_time(end, all_day),
    });
    if !location.is_empty() {
        b["location"] = json!({"displayName": location});
    }
    if !description.is_empty() {
        b["body"] = json!({"contentType": "text", "content": description});
    }
    match reminder.filter(|m| *m >= 0) {
        Some(m) => {
            b["isReminderOn"] = json!(true);
            b["reminderMinutesBeforeStart"] = json!(m);
        }
        None => b["isReminderOn"] = json!(false),
    }
    b
}

/// The patch for `update_event`: only what was given changes. `existing` is the event as Graph has it.
#[allow(clippy::too_many_arguments)]
pub fn event_patch(
    existing: &Value,
    tz: Tz,
    title: Option<&str>,
    start: Option<DateTime<Tz>>,
    end: Option<DateTime<Tz>>,
    all_day: Option<bool>,
    location: Option<&str>,
    description: Option<&str>,
) -> Res<Value> {
    let mut p = json!({});
    if let Some(t) = title {
        p["subject"] = json!(t);
    }
    let was_all_day = existing["isAllDay"].as_bool().unwrap_or(false);
    let all = all_day.unwrap_or(was_all_day);
    if start.is_some() || end.is_some() || all != was_all_day {
        // What is not given stays as it is (read the way the stored kind of event reads it).
        let read = |v: &Value| if was_all_day { day(v, tz) } else { moment(v, tz) };
        let s = match start {
            Some(s) => s,
            None => read(&existing["start"])?,
        };
        let e = match end {
            Some(e) => e,
            None => read(&existing["end"])?,
        };
        p["start"] = graph_time(&s, all);
        p["end"] = graph_time(&e, all);
        p["isAllDay"] = json!(all);
    }
    if let Some(l) = location {
        p["location"] = json!({"displayName": l});
    }
    if let Some(d) = description {
        p["body"] = json!({"contentType": "text", "content": d});
    }
    Ok(p)
}

// ---- tasks ----

/// `NEEDS-ACTION`, `IN-PROCESS` or `COMPLETED`, the statuses the CalDAV tools show.
pub fn task_status(v: &Value) -> &'static str {
    match v["status"].as_str() {
        Some("completed") => "COMPLETED",
        Some("inProgress") => "IN-PROCESS",
        _ => "NEEDS-ACTION",
    }
}

/// The due date of a task. Microsoft To Do keeps a date alone as midnight written in UTC and has no flag that says so:
/// that, and only that, reads as a date (`YYYY-MM-DD`); any other value is a moment, shown as `YYYY-MM-DDTHH:MM` in `tz`.
pub fn task_due(v: &Value, tz: Tz) -> Res<String> {
    if v["dueDateTime"].is_null() {
        return Ok(String::new());
    }
    let (n, zone) = naive_and_zone(&v["dueDateTime"])?;
    if n.time() == NaiveTime::MIN && zone.eq_ignore_ascii_case("utc") {
        return Ok(n.format("%Y-%m-%d").to_string());
    }
    Ok(local(zone_of(&zone)?, &n)?
        .with_timezone(&tz)
        .format("%Y-%m-%dT%H:%M")
        .to_string())
}

/// A task as the tools show it. `list` makes the uid, so that the task can be found again: `list~task`.
pub fn task_from_graph(v: &Value, list: &str, tz: Tz) -> Res<Value> {
    Ok(json!({"uid": format!("{list}~{}", v["id"].as_str().unwrap_or("")),
           "title": v["title"].as_str().unwrap_or(""),
           "due": task_due(v, tz)?,
           "status": task_status(v),
           "description": util::truncate(v["body"]["content"].as_str().unwrap_or(""), 500)}))
}

pub fn split_task_uid(uid: &str) -> Option<(&str, &str)> {
    uid.split_once('~').filter(|(l, t)| !l.is_empty() && !t.is_empty())
}

/// The body that creates a task. `due`: the date or moment, and whether it is a date alone. A moment is written in UTC;
/// one that falls exactly on midnight UTC would read back as a date, so it is refused (pick another minute, or a date).
pub fn task_body(
    title: &str,
    due: Option<(&DateTime<Tz>, bool)>,
    description: &str,
    reminder_minutes: Option<i64>,
) -> Res<Value> {
    let mut b = json!({"title": title});
    if !description.is_empty() {
        b["body"] = json!({"contentType": "text", "content": description});
    }
    if let Some((d, date_only)) = due {
        b["dueDateTime"] = if date_only {
            json!({"dateTime": format!("{}T00:00:00", d.format("%Y-%m-%d")), "timeZone": "UTC"})
        } else {
            if d.with_timezone(&Utc).time() == NaiveTime::MIN {
                return Err("a due time exactly at midnight UTC cannot be told from a date: choose another minute, or give a date".into());
            }
            json!({"dateTime": utc_text(d), "timeZone": "UTC"})
        };
        if let Some(m) = reminder_minutes {
            let at = *d - Duration::minutes(m);
            b["isReminderOn"] = json!(true);
            b["reminderDateTime"] = json!({"dateTime": utc_text(&at), "timeZone": "UTC"});
        }
    }
    Ok(b)
}

// ---- contacts, written as vCards ----

fn vcard_line(out: &mut Vec<String>, name: &str, value: &str) {
    if !value.trim().is_empty() {
        out.push(format!("{name}:{}", escape_text(value.trim())));
    }
}

fn address_line(kind: &str, a: &Value) -> Option<String> {
    let part = |k: &str| escape_text(a[k].as_str().unwrap_or(""));
    let parts = [
        part("street"),
        part("city"),
        part("state"),
        part("postalCode"),
        part("countryOrRegion"),
    ];
    if parts.iter().all(String::is_empty) {
        return None;
    }
    Some(format!("ADR;TYPE={kind}:;;{}", parts.join(";")))
}

/// The date of a Graph birthday as a vCard value: `1980-02-29`; a birthday without a year is stored by Outlook with
/// a placeholder year (1604) which the tools already read as "no year".
fn birthday_text(v: &Value) -> Option<String> {
    let s = v["birthday"].as_str()?;
    NaiveDate::parse_from_str(s.get(..10)?, "%Y-%m-%d")
        .ok()
        .map(|d| d.format("%Y-%m-%d").to_string())
}

/// A Graph contact as an unfolded vCard 3.0, the form the contact tools work on.
pub fn vcard_from_contact(c: &Value) -> String {
    let mut l = vec!["BEGIN:VCARD".to_string(), "VERSION:3.0".into()];
    vcard_line(&mut l, "UID", c["id"].as_str().unwrap_or(""));
    let (given, surname) = (
        c["givenName"].as_str().unwrap_or(""),
        c["surname"].as_str().unwrap_or(""),
    );
    let first_email = c["emailAddresses"][0]["address"].as_str().unwrap_or("");
    let full = [
        c["displayName"].as_str().unwrap_or(""),
        &format!("{given} {surname}"),
        first_email,
    ]
    .iter()
    .map(|s| s.trim())
    .find(|s| !s.is_empty())
    .unwrap_or("")
    .to_string();
    l.push(format!("FN:{}", escape_text(&full)));
    l.push(format!("N:{};{};;;", escape_text(surname), escape_text(given)));
    vcard_line(&mut l, "ORG", c["companyName"].as_str().unwrap_or(""));
    vcard_line(&mut l, "TITLE", c["jobTitle"].as_str().unwrap_or(""));
    for e in c["emailAddresses"].as_array().into_iter().flatten() {
        if let Some(a) = e["address"].as_str().filter(|a| !a.is_empty()) {
            l.push(format!("EMAIL;TYPE=INTERNET:{a}"));
        }
    }
    if let Some(m) = c["mobilePhone"].as_str().filter(|m| !m.is_empty()) {
        l.push(format!("TEL;TYPE=CELL:{m}"));
    }
    for (key, kind) in [("businessPhones", "WORK"), ("homePhones", "HOME")] {
        for t in c[key].as_array().into_iter().flatten().filter_map(Value::as_str) {
            if !t.is_empty() {
                l.push(format!("TEL;TYPE={kind}:{t}"));
            }
        }
    }
    if let Some(b) = birthday_text(c) {
        l.push(format!("BDAY:{b}"));
    }
    for (key, kind) in [
        ("spouseName", "spouse"),
        ("manager", "manager"),
        ("assistantName", "assistant"),
    ] {
        if let Some(n) = c[key].as_str().map(str::trim).filter(|n| !n.is_empty()) {
            l.push(format!("RELATED;TYPE={kind};VALUE=text:{}", escape_text(n)));
        }
    }
    for n in c["children"].as_array().into_iter().flatten().filter_map(Value::as_str) {
        if !n.trim().is_empty() {
            l.push(format!("RELATED;TYPE=child;VALUE=text:{}", escape_text(n.trim())));
        }
    }
    vcard_line(&mut l, "NOTE", c["personalNotes"].as_str().unwrap_or(""));
    for (key, kind) in [
        ("homeAddress", "HOME"),
        ("businessAddress", "WORK"),
        ("otherAddress", "OTHER"),
    ] {
        if let Some(a) = address_line(kind, &c[key]) {
            l.push(a);
        }
    }
    let cats: Vec<String> = c["categories"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .map(|g| g.replace(',', "\\,"))
        .collect();
    if !cats.is_empty() {
        l.push(format!("CATEGORIES:{}", cats.join(",")));
    }
    l.push("END:VCARD".into());
    l.join("\n")
}

/// Splits on `;` that are not escaped, and unescapes each part.
fn split_fields(v: &str) -> Vec<String> {
    let mut parts = vec![String::new()];
    let mut esc = false;
    for ch in v.chars() {
        if esc {
            if let Some(last) = parts.last_mut() {
                last.push('\\');
                last.push(ch);
            }
            esc = false;
        } else if ch == '\\' {
            esc = true;
        } else if ch == ';' {
            parts.push(String::new());
        } else if let Some(last) = parts.last_mut() {
            last.push(ch);
        }
    }
    parts.iter().map(|p| unescape_text(p)).collect()
}

/// The vCard birthday (`19800229`, `1980-02-29`, `--0229`, `--02-29`) as Graph writes it; none for anything else.
fn graph_birthday(v: &str) -> Option<String> {
    let v = v.trim();
    let digits: String = v.chars().filter(char::is_ascii_digit).collect();
    let (y, m, d) = match (v.starts_with("--"), digits.len()) {
        (true, 4) => ("1604".to_string(), digits[0..2].to_string(), digits[2..4].to_string()),
        (false, 8) => (
            digits[0..4].to_string(),
            digits[4..6].to_string(),
            digits[6..8].to_string(),
        ),
        _ => return None,
    };
    NaiveDate::from_ymd_opt(y.parse().ok()?, m.parse().ok()?, d.parse().ok()?)?;
    Some(format!("{y}-{m}-{d}T00:00:00Z"))
}

/// A vCard as the Graph contact it stands for: every property of the contact is given, so that what the card no longer
/// holds is cleared (the tools replace lists as a whole).
pub fn contact_from_vcard(text: &str) -> Value {
    let first = |n: &str| fields(text, n).into_iter().next().unwrap_or_default();
    let n_line = text
        .split('\n')
        .find(|l| prop_name(l) == "N")
        .and_then(|l| l.split_once(':'))
        .map(|(_, v)| split_fields(v))
        .unwrap_or_default();
    let mut c = json!({
        "displayName": first("FN").trim(),
        "surname": n_line.first().cloned().unwrap_or_default(),
        "givenName": n_line.get(1).cloned().unwrap_or_default(),
        "companyName": first("ORG").trim(),
        "jobTitle": first("TITLE").trim(),
        "personalNotes": first("NOTE"),
        "birthday": graph_birthday(&first("BDAY")),
    });
    let emails: Vec<Value> = fields(text, "EMAIL")
        .into_iter()
        .map(|e| e.trim().to_string())
        .filter(|e| !e.is_empty())
        .map(|e| json!({"address": e, "name": e}))
        .collect();
    c["emailAddresses"] = Value::Array(emails);
    let (mut mobile, mut other_cell, mut work, mut home) = (None, Vec::new(), Vec::new(), Vec::new());
    for l in text.split('\n').filter(|l| prop_name(l) == "TEL") {
        let Some((head, v)) = l.split_once(':') else { continue };
        let v = v.trim().to_string();
        let kinds = head.to_ascii_uppercase();
        if v.is_empty() {
            continue;
        }
        if kinds.contains("WORK") {
            work.push(v);
        } else if kinds.contains("HOME") {
            home.push(v);
        } else if mobile.is_none() {
            mobile = Some(v);
        } else {
            other_cell.push(v);
        }
    }
    // Graph has one mobile number: the other mobiles are kept with the home numbers.
    home.extend(other_cell);
    c["mobilePhone"] = json!(mobile);
    c["businessPhones"] = json!(work);
    c["homePhones"] = json!(home);
    let (mut h, mut b, mut o) = (json!({}), json!({}), json!({}));
    for l in text.split('\n').filter(|l| prop_name(l) == "ADR") {
        let Some((head, v)) = l.split_once(':') else { continue };
        let p = split_fields(v);
        let get = |i: usize| p.get(i).cloned().unwrap_or_default();
        let a =
            json!({"street": get(2), "city": get(3), "state": get(4), "postalCode": get(5), "countryOrRegion": get(6)});
        let kinds = head.to_ascii_uppercase();
        if kinds.contains("WORK") {
            b = a;
        } else if kinds.contains("HOME") {
            h = a;
        } else {
            o = a;
        }
    }
    c["homeAddress"] = h;
    c["businessAddress"] = b;
    c["otherAddress"] = o;
    c["categories"] = json!(crate::tools::contacts::groups_of(text));
    let related = crate::util::related_of(text);
    let named = |kind: &str| {
        related
            .iter()
            .filter(|(k, how, _)| k == kind && *how == "name")
            .map(|(_, _, v)| v.clone())
            .collect::<Vec<_>>()
    };
    c["spouseName"] = json!(named("spouse").into_iter().next().unwrap_or_default());
    c["manager"] = json!(named("manager").into_iter().next().unwrap_or_default());
    c["assistantName"] = json!(named("assistant").into_iter().next().unwrap_or_default());
    c["children"] = json!(named("child"));
    c
}

/// The same, for a contact that does not exist yet: nothing empty is sent.
pub fn new_contact_from_vcard(text: &str) -> Value {
    let mut c = contact_from_vcard(text);
    if let Some(m) = c.as_object_mut() {
        m.retain(|_, v| {
            !(v.is_null()
                || v.as_str().is_some_and(str::is_empty)
                || v.as_array().is_some_and(Vec::is_empty)
                || v.as_object().is_some_and(serde_json::Map::is_empty))
        });
    }
    c
}

#[cfg(test)]
mod tests {
    #[test]
    fn relations_go_to_and_come_from_the_graph_fields() {
        let card = "BEGIN:VCARD\nFN:Ann\nN:Doe;Ann;;;\nRELATED;TYPE=spouse;VALUE=text:Bob Doe\nRELATED;TYPE=child;VALUE=text:Eve\nRELATED;TYPE=child;VALUE=text:Max\nEND:VCARD";
        let c = contact_from_vcard(card);
        assert_eq!(c["spouseName"], "Bob Doe");
        assert_eq!(c["children"], serde_json::json!(["Eve", "Max"]));
        assert_eq!(c["manager"], "");
        let back = vcard_from_contact(&c);
        assert!(back.contains("RELATED;TYPE=spouse;VALUE=text:Bob Doe"), "{back}");
        assert!(back.contains("RELATED;TYPE=child;VALUE=text:Max"), "{back}");
        // A card without relations clears them on an update.
        let none = contact_from_vcard("BEGIN:VCARD\nFN:Ann\nEND:VCARD");
        assert_eq!(none["spouseName"], "");
        assert_eq!(none["children"], serde_json::json!([]));
    }

    use super::*;
    use chrono::Datelike;

    const EVENTS: &str = include_str!("../tests/fixtures/graph_event.json");
    const TASKS: &str = include_str!("../tests/fixtures/graph_task.json");
    const CONTACT: &str = include_str!("../tests/fixtures/graph_contact.json");
    const PARIS: Tz = chrono_tz::Europe::Paris;

    fn j(s: &str) -> Value {
        serde_json::from_str(s).expect("fixture")
    }

    #[test]
    fn a_timed_event_is_read_in_the_zone_of_the_mailbox() {
        let v = j(EVENTS);
        let e = event_from_graph(&v["value"][0], "Calendar", PARIS).expect("event");
        assert_eq!(e.title, "Weekly sync");
        assert_eq!(
            e.start.format("%Y-%m-%dT%H:%M%:z").to_string(),
            "2026-12-03T10:00+01:00"
        );
        assert_eq!(e.end.format("%H:%M").to_string(), "11:30");
        assert!(!e.all_day);
        assert_eq!((e.location.as_str(), e.calendar.as_str()), ("Room 4", "Calendar"));
        assert_eq!(e.uid, "AAMkAEXAMPLEevent1=");
        assert_eq!(e.created, "2026-11-20T09:15+01:00");
        assert!(crate::util::clean_text(&e.description, 100).contains("Agenda & notes"));
    }

    #[test]
    fn a_whole_day_event_keeps_its_date_and_ends_on_its_last_day() {
        let v = j(EVENTS);
        let e = event_from_graph(&v["value"][1], "Calendar", PARIS).expect("event");
        assert!(e.all_day);
        assert_eq!(e.start.format("%Y-%m-%d").to_string(), "2026-12-25");
        // Graph's end is the 26th, exclusive: the model's end is the 25th, as from CalDAV.
        assert_eq!(e.end.format("%Y-%m-%d").to_string(), "2026-12-25");
        assert_eq!(e.start.day(), 25);
    }

    #[test]
    fn an_event_is_written_to_graph_in_utc_or_as_a_date() {
        let tz = PARIS;
        let s = tz.with_ymd_and_hms_helper(2026, 12, 3, 10, 0);
        let e = tz.with_ymd_and_hms_helper(2026, 12, 3, 11, 0);
        let b = event_body("Lunch", &s, &e, false, "Cafe", "Bring slides", Some(15));
        assert_eq!(
            b["start"],
            json!({"dateTime": "2026-12-03T09:00:00", "timeZone": "UTC"})
        );
        assert_eq!(b["end"]["dateTime"], "2026-12-03T10:00:00");
        assert_eq!(b["location"]["displayName"], "Cafe");
        assert_eq!(b["body"]["content"], "Bring slides");
        assert_eq!(
            (b["isReminderOn"].clone(), b["reminderMinutesBeforeStart"].clone()),
            (json!(true), json!(15))
        );
        assert!(
            b.get("attendees").is_none(),
            "attendees are never sent: Graph would mail them"
        );
        let d1 = tz.with_ymd_and_hms_helper(2026, 12, 25, 0, 0);
        let d2 = tz.with_ymd_and_hms_helper(2026, 12, 26, 0, 0);
        let b = event_body("Holiday", &d1, &d2, true, "", "", None);
        assert_eq!(b["start"]["dateTime"], "2026-12-25T00:00:00");
        assert_eq!(b["end"]["dateTime"], "2026-12-26T00:00:00");
        assert_eq!(
            (b["isAllDay"].clone(), b["isReminderOn"].clone()),
            (json!(true), json!(false))
        );
        assert!(b.get("location").is_none() && b.get("body").is_none());
    }

    #[test]
    fn a_patch_holds_only_what_changed() {
        let v = j(EVENTS);
        let ev = &v["value"][0];
        let p = event_patch(ev, PARIS, Some("Renamed"), None, None, None, Some(""), None).expect("patch");
        assert_eq!(p, json!({"subject": "Renamed", "location": {"displayName": ""}}));
        // A new start alone keeps the end as it was.
        let s = PARIS.with_ymd_and_hms_helper(2026, 12, 3, 14, 0);
        let p = event_patch(ev, PARIS, None, Some(s), None, None, None, Some("New text")).expect("patch");
        assert_eq!(p["start"]["dateTime"], "2026-12-03T13:00:00");
        assert_eq!(p["end"]["dateTime"], "2026-12-03T10:30:00");
        assert_eq!(p["isAllDay"], false);
        assert_eq!(p["body"]["content"], "New text");
        assert!(p.get("subject").is_none());
        assert_eq!(
            event_patch(ev, PARIS, None, None, None, None, None, None).expect("patch"),
            json!({})
        );
    }

    #[test]
    fn tasks_map_to_the_status_due_and_uid_of_the_tools() {
        let v = j(TASKS);
        let t = &v["value"];
        let a = task_from_graph(&t[0], "LIST1=", PARIS).expect("task");
        assert_eq!(a["uid"], "LIST1=~AAMkADEXAMPLEtask1=");
        assert_eq!(
            (a["title"].clone(), a["due"].clone(), a["status"].clone()),
            (json!("Send the report"), json!("2026-12-05"), json!("NEEDS-ACTION"))
        );
        assert_eq!(a["description"], "Final version, PDF");
        let b = task_from_graph(&t[1], "LIST1=", PARIS).expect("task");
        assert_eq!(
            b["due"], "2026-12-04T14:30",
            "a due time keeps its zone, shown in the mailbox's"
        );
        assert_eq!(task_from_graph(&t[2], "L", PARIS).expect("task")["status"], "COMPLETED");
        assert_eq!(task_from_graph(&t[2], "L", PARIS).expect("task")["due"], "");
        assert_eq!(
            task_from_graph(&t[3], "L", PARIS).expect("task")["status"],
            "IN-PROCESS"
        );
        assert_eq!(split_task_uid("LIST1=~AAMk=="), Some(("LIST1=", "AAMk==")));
        assert_eq!(split_task_uid("nolist"), None);
    }

    #[test]
    fn a_task_is_written_with_a_date_or_a_zoned_moment() {
        let d = PARIS.with_ymd_and_hms_helper(2026, 12, 5, 0, 0);
        let b = task_body("Pay", Some((&d, true)), "Invoice 12", None).expect("body");
        assert_eq!(
            b["dueDateTime"],
            json!({"dateTime": "2026-12-05T00:00:00", "timeZone": "UTC"})
        );
        assert_eq!(b["body"]["content"], "Invoice 12");
        let m = PARIS.with_ymd_and_hms_helper(2026, 12, 5, 16, 0);
        let b = task_body("Call", Some((&m, false)), "", Some(30)).expect("body");
        assert_eq!(
            b["dueDateTime"],
            json!({"dateTime": "2026-12-05T15:00:00", "timeZone": "UTC"}),
            "a moment is written in UTC"
        );
        assert_eq!(b["reminderDateTime"]["dateTime"], "2026-12-05T14:30:00");
        assert_eq!(b["isReminderOn"], true);
        let b = task_body("Plain", None, "", Some(30)).expect("body");
        assert!(
            b.get("dueDateTime").is_none() && b.get("isReminderOn").is_none(),
            "no reminder without a due date"
        );
        // And it reads back as it was written.
        let back = task_due(&task_body("Call", Some((&m, false)), "", None).expect("body"), PARIS).expect("due");
        assert_eq!(back, "2026-12-05T16:00");
        // Midnight UTC would read back as a date: refused.
        let midnight = PARIS.with_ymd_and_hms_helper(2026, 12, 6, 1, 0);
        let e = task_body("Edge", Some((&midnight, false)), "", None).expect_err("ambiguous");
        assert!(e.contains("midnight UTC"), "{e}");
    }

    #[test]
    fn a_date_only_due_is_midnight_utc_and_nothing_else() {
        let due = |dt: &str, z: &str| json!({"dueDateTime": {"dateTime": dt, "timeZone": z}});
        assert_eq!(
            task_due(&due("2026-12-05T00:00:00.0000000", "UTC"), PARIS).expect("d"),
            "2026-12-05"
        );
        // Midnight in another zone is a moment: 00:00 in Paris, shown as such.
        assert_eq!(
            task_due(&due("2026-12-05T00:00:00.0000000", "Romance Standard Time"), PARIS).expect("d"),
            "2026-12-05T00:00"
        );
        assert_eq!(
            task_due(&due("2026-12-05T00:00:00.0000000", "Pacific Standard Time"), PARIS).expect("d"),
            "2026-12-05T09:00"
        );
        assert_eq!(task_due(&json!({}), PARIS).expect("none"), "");
        let e = task_due(&due("2026-12-05T10:00:00.0000000", "Mars Standard Time"), PARIS).expect_err("unknown");
        assert!(e.contains("Mars Standard Time"), "{e}");
    }

    #[test]
    fn every_zone_of_the_cldr_table_resolves_to_a_known_iana_zone() {
        assert!(crate::winzones::WINDOWS_ZONES.len() > 100);
        for (w, i) in crate::winzones::WINDOWS_ZONES {
            assert!(i.parse::<Tz>().is_ok(), "{w} -> {i}");
            assert!(zone_of(w).is_ok(), "{w}");
        }
        assert_eq!(zone_of("Singapore Standard Time").expect("z").name(), "Asia/Singapore");
        assert_eq!(
            zone_of("Cape Verde Standard Time").expect("z").name(),
            "Atlantic/Cape_Verde"
        );
        assert_eq!(
            zone_of("Line Islands Standard Time").expect("z").name(),
            "Pacific/Kiritimati"
        );
    }

    #[test]
    fn windows_zone_names_are_mapped_and_an_unknown_one_is_an_error_never_utc() {
        for (name, want) in [
            ("Romance Standard Time", "Europe/Paris"),
            ("W. Europe Standard Time", "Europe/Berlin"),
            ("GMT Standard Time", "Europe/London"),
            ("Central European Standard Time", "Europe/Warsaw"),
            ("Eastern Standard Time", "America/New_York"),
            ("Pacific Standard Time", "America/Los_Angeles"),
            ("Central Standard Time", "America/Chicago"),
            ("Europe/Madrid", "Europe/Madrid"),
            ("UTC", "UTC"),
        ] {
            assert_eq!(zone_of(name).expect(name).name(), want, "{name}");
        }
        for bad in ["Mars Standard Time", "Customized Time Zone", "not a zone"] {
            assert!(zone_of(bad).expect_err(bad).contains(bad), "{bad}");
        }
        // An event in a Windows zone is placed correctly; in an unknown one, the listing says so.
        let ev = |z: &str| {
            json!({"id": "e", "subject": "S", "isAllDay": false,
                   "start": {"dateTime": "2026-12-03T09:00:00.0000000", "timeZone": z},
                   "end": {"dateTime": "2026-12-03T10:00:00.0000000", "timeZone": z}})
        };
        let e = event_from_graph(&ev("Pacific Standard Time"), "C", PARIS).expect("event");
        assert_eq!(e.start.format("%Y-%m-%dT%H:%M").to_string(), "2026-12-03T18:00");
        assert!(event_from_graph(&ev("Mars Standard Time"), "C", PARIS).is_err());
    }

    #[test]
    fn a_time_the_clock_change_skips_moves_on_and_the_event_does_not_vanish() {
        // 2027-03-28 02:30 does not exist in Paris (the clocks go from 02:00 to 03:00).
        let ev = json!({"id": "e", "subject": "Night", "isAllDay": false,
            "start": {"dateTime": "2027-03-28T02:30:00.0000000", "timeZone": "Romance Standard Time"},
            "end": {"dateTime": "2027-03-28T03:30:00.0000000", "timeZone": "Romance Standard Time"}});
        let e = event_from_graph(&ev, "C", PARIS).expect("kept");
        assert_eq!(
            e.start.format("%Y-%m-%dT%H:%M%:z").to_string(),
            "2027-03-28T03:30+02:00"
        );
        // A whole day starting in a skipped midnight (a zone whose clock change is at midnight) is kept too.
        let sao = chrono_tz::America::Havana;
        let d = json!({"id": "d", "subject": "Day", "isAllDay": true,
            "start": {"dateTime": "2027-03-14T00:00:00.0000000", "timeZone": "UTC"},
            "end": {"dateTime": "2027-03-15T00:00:00.0000000", "timeZone": "UTC"}});
        assert!(event_from_graph(&d, "C", sao).is_ok());
        // The repeated hour of autumn: the first one counts.
        let ev = json!({"id": "e", "subject": "Twice", "isAllDay": false,
            "start": {"dateTime": "2026-10-25T02:30:00.0000000", "timeZone": "Europe/Paris"},
            "end": {"dateTime": "2026-10-25T03:30:00.0000000", "timeZone": "Europe/Paris"}});
        let e = event_from_graph(&ev, "C", PARIS).expect("kept");
        assert_eq!(e.start.format("%:z").to_string(), "+02:00");
    }

    #[test]
    fn a_contact_becomes_a_vcard_the_tools_can_read() {
        let c = j(CONTACT);
        let card = vcard_from_contact(&c);
        let first = |n: &str| fields(&card, n).into_iter().next().unwrap_or_default();
        assert_eq!(first("FN"), "Ada Lovelace");
        assert_eq!(first("ORG"), "Analytical; Engines");
        assert_eq!(first("TITLE"), "Mathematician");
        assert_eq!(
            fields(&card, "EMAIL"),
            vec!["ada@example.org", "ada.lovelace@example.net"]
        );
        assert_eq!(
            fields(&card, "TEL"),
            vec!["+33 6 00 00 00 01", "+33 1 00 00 00 02", "+33 1 00 00 00 03"]
        );
        assert_eq!(first("BDAY"), "1815-12-10");
        assert_eq!(first("NOTE"), "Met at the fair, loves tea");
        assert_eq!(
            crate::tools::contacts::groups_of(&card),
            vec!["Family", "Friends, close"]
        );
        assert!(
            card.contains("ADR;TYPE=HOME:;;1 Example Street;Paris;;75000;France"),
            "{card}"
        );
        assert!(card.starts_with("BEGIN:VCARD\nVERSION:3.0") && card.ends_with("END:VCARD"));
    }

    #[test]
    fn a_vcard_becomes_a_graph_contact_and_back_without_loss() {
        let c = j(CONTACT);
        let card = vcard_from_contact(&c);
        let g = contact_from_vcard(&card);
        assert_eq!(
            (g["givenName"].clone(), g["surname"].clone()),
            (json!("Ada"), json!("Lovelace"))
        );
        assert_eq!(g["displayName"], "Ada Lovelace");
        assert_eq!(g["companyName"], "Analytical; Engines");
        assert_eq!(g["mobilePhone"], "+33 6 00 00 00 01");
        assert_eq!(g["businessPhones"], json!(["+33 1 00 00 00 02"]));
        assert_eq!(g["homePhones"], json!(["+33 1 00 00 00 03"]));
        assert_eq!(g["birthday"], "1815-12-10T00:00:00Z");
        assert_eq!(g["emailAddresses"][1]["address"], "ada.lovelace@example.net");
        assert_eq!(g["homeAddress"]["street"], "1 Example Street");
        assert_eq!(g["homeAddress"]["postalCode"], "75000");
        assert_eq!(g["categories"], json!(["Family", "Friends, close"]));
        assert_eq!(g["personalNotes"], "Met at the fair, loves tea");
        // The card read from the contact written back is the same card.
        assert_eq!(vcard_from_contact(&g), card.replace("UID:AAMkAGEXAMPLEcontact1=\n", ""));
    }

    #[test]
    fn what_the_card_no_longer_holds_is_cleared_and_a_new_contact_sends_no_empty_field() {
        let card = "BEGIN:VCARD\nVERSION:3.0\nFN:Bob Example\nN:Example;Bob;;;\nTEL;TYPE=CELL:+1 555 0100\nTEL;TYPE=CELL:+1 555 0101\nBDAY:--03-14\nEND:VCARD";
        let g = contact_from_vcard(card);
        assert_eq!(g["mobilePhone"], "+1 555 0100");
        assert_eq!(
            g["homePhones"],
            json!(["+1 555 0101"]),
            "a second mobile is kept, not lost"
        );
        assert_eq!(
            g["birthday"], "1604-03-14T00:00:00Z",
            "no year: the placeholder year the tools know"
        );
        assert_eq!(g["emailAddresses"], json!([]));
        assert_eq!(g["homeAddress"], json!({}));
        assert!(g["personalNotes"].as_str().is_some_and(str::is_empty));
        let n = new_contact_from_vcard(card);
        assert!(n.get("emailAddresses").is_none() && n.get("homeAddress").is_none() && n.get("jobTitle").is_none());
        assert_eq!(n["surname"], "Example");
        assert_eq!(graph_birthday("19800229").as_deref(), Some("1980-02-29T00:00:00Z"));
        assert_eq!(graph_birthday("1981-02-29"), None, "no such day");
        assert_eq!(graph_birthday("soon"), None);
    }

    #[test]
    fn errors_are_short_and_graph_pages_stay_on_graph() {
        let e = interpret(
            404,
            br#"{"error":{"code":"ErrorItemNotFound","message":"The specified object was not found"}}"#,
        )
        .expect_err("404");
        assert!(e.starts_with("not found") && e.contains("ErrorItemNotFound"));
        assert!(interpret(401, b"{}").expect_err("401").contains("reconnect"));
        assert_eq!(interpret(204, b"").expect("empty"), Value::Null);
        let s = crate::auth::Session::new(
            crate::auth::Provider::Microsoft,
            crate::auth::Provider::Microsoft.endpoints(),
            crate::auth::Client {
                id: "x".into(),
                secret: String::new(),
            },
            ("ann", "w"),
            &crate::state::OAuthLink {
                provider: "microsoft".into(),
                refresh_token: "r".into(),
                needs_reconnect: false,
                drive_notes: false,
            },
            None,
        );
        let g = Graph::new(s);
        assert!(
            g.url("/me/events")
                .expect("path")
                .starts_with("https://graph.microsoft.com/v1.0/me/events")
        );
        assert!(g.url("https://graph.microsoft.com/v1.0/me/events?$skip=10").is_ok());
        assert!(g.url("https://evil.example.org/v1.0/me").is_err());
        assert!(g.url("me/events").is_err());
    }

    #[test]
    fn a_list_that_never_ends_is_an_error_and_not_a_silent_cut() {
        let (tokens, _) =
            crate::testutil::fake_server(vec![(200, r#"{"access_token":"at-1","expires_in":3600}"#.into())]);
        // Fifty full pages, each pointing to a next one; then a last short one.
        let (base, seen) = crate::testutil::fake_server_with(|port| {
            (0..MAX_PAGES)
                .map(|i| {
                    (
                        200,
                        format!(
                            r#"{{"value":[{{"id":"{i}"}}],"@odata.nextLink":"http://127.0.0.1:{port}/v1.0/me/calendars?page={}"}}"#,
                            i + 1
                        ),
                    )
                })
                .collect()
        });
        let g = crate::testutil::graph_on(&base, &format!("{tokens}/token"));
        let e = g.calendars().expect_err("too long");
        assert!(e.contains("too many results") && e.contains("cut short"), "{e}");
        assert_eq!(seen.lock().expect("seen").len(), MAX_PAGES);
        // A list that ends is returned whole, pages joined.
        let (tokens, _) =
            crate::testutil::fake_server(vec![(200, r#"{"access_token":"at-1","expires_in":3600}"#.into())]);
        let (base, _) = crate::testutil::fake_server_with(|port| {
            vec![
                (
                    200,
                    format!(
                        r#"{{"value":[{{"id":"a","name":"One"}}],"@odata.nextLink":"http://127.0.0.1:{port}/v1.0/me/calendars?page=2"}}"#
                    ),
                ),
                (
                    200,
                    r#"{"value":[{"id":"b","name":"Two","isDefaultCalendar":true}]}"#.into(),
                ),
            ]
        });
        let cals = crate::testutil::graph_on(&base, &format!("{tokens}/token"))
            .calendars()
            .expect("two pages");
        assert_eq!(cals.len(), 2);
        assert!(cals[1].2);
    }

    #[test]
    fn a_refused_cached_token_is_dropped_and_asked_for_once() {
        let (tokens, token_seen) = crate::testutil::fake_server(vec![
            (200, r#"{"access_token":"at-old","expires_in":3600}"#.into()),
            (200, r#"{"access_token":"at-new","expires_in":3600}"#.into()),
        ]);
        let (base, seen) = crate::testutil::fake_server(vec![
            (
                401,
                r#"{"error":{"code":"InvalidAuthenticationToken","message":"expired"}}"#.into(),
            ),
            (200, r#"{"value":[{"id":"a","name":"One"}]}"#.into()),
        ]);
        let g = crate::testutil::graph_on(&base, &format!("{tokens}/token"));
        assert_eq!(g.calendars().expect("retried").len(), 1);
        let seen = seen.lock().expect("seen");
        assert!(seen[0].contains("Bearer at-old") && seen[1].contains("Bearer at-new"));
        assert_eq!(token_seen.lock().expect("t").len(), 2);
        drop(seen);
        // A second 401 is an error: no loop.
        let (tokens, _) = crate::testutil::fake_server(vec![
            (200, r#"{"access_token":"a1","expires_in":3600}"#.into()),
            (200, r#"{"access_token":"a2","expires_in":3600}"#.into()),
        ]);
        let (base, seen) = crate::testutil::fake_server(vec![(401, "{}".into()), (401, "{}".into())]);
        let e = crate::testutil::graph_on(&base, &format!("{tokens}/token"))
            .calendars()
            .expect_err("refused twice");
        assert!(e.contains("reconnect"), "{e}");
        assert_eq!(seen.lock().expect("seen").len(), 2);
    }

    /// Small helper for the tests: a local date-time in a zone.
    trait At {
        fn with_ymd_and_hms_helper(&self, y: i32, m: u32, d: u32, h: u32, mi: u32) -> DateTime<Tz>;
    }
    impl At for Tz {
        fn with_ymd_and_hms_helper(&self, y: i32, m: u32, d: u32, h: u32, mi: u32) -> DateTime<Tz> {
            let n = NaiveDate::from_ymd_opt(y, m, d)
                .and_then(|d| d.and_hms_opt(h, mi, 0))
                .expect("date");
            self.from_local_datetime(&n).earliest().expect("local time")
        }
    }
}
