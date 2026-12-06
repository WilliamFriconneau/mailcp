//! Calendar tools (CalDAV): list, create, change and delete events, free slots, invitations.

use super::{Args, CALENDAR_WARNING, Kind, Mailbox, Tool, opt, req};
use crate::dav::{calendar_query, event_by_uid};
use crate::graph;
use crate::util::{self, Res, clean_text, escape_text, fields, fold_all, unescape_text, unfold};
use chrono::{DateTime, Datelike, Duration, NaiveDate, NaiveDateTime, NaiveTime, TimeZone, Utc};
use chrono_tz::Tz;
use serde_json::{Value, json};
use std::collections::HashSet;
use std::str::FromStr;

pub fn tools() -> Vec<Tool> {
    use Kind::*;
    macro_rules! tool {
        ($name:literal, $kind:expr, $desc:literal, [$($p:expr),*], $f:expr) => {
            Tool { name: $name, area: "calendar", kind: $kind, description: $desc, params: vec![$($p),*], run: $f }
        };
    }
    vec![
        tool!("calendars", Read, "List the calendars of the mailbox.", [], calendars),
        tool!(
            "list_events",
            Read,
            "Events of the calendars, oldest first, recurring ones expanded.",
            [
                opt(
                    "days",
                    "integer",
                    "The next N days, 14 by default, 0 to 60; 0 means today only"
                ),
                opt("past_days", "integer", "Also the events of the last N days, 0 to 30"),
                opt(
                    "calendar",
                    "string",
                    "Only this calendar, by name (case does not matter)"
                ),
                opt(
                    "details",
                    "boolean",
                    "Add description (4000 characters at most), uid, created and modified"
                )
            ],
            list_events
        ),
        tool!(
            "create_event",
            Write,
            "Create an event; to add participants, use invite.",
            [
                req("title", "string", "Title"),
                req(
                    "start",
                    "string",
                    "YYYY-MM-DDTHH:MM in the mailbox time zone, or YYYY-MM-DD with all_day"
                ),
                opt(
                    "end",
                    "string",
                    "Same format; one hour (or one day) after the start by default"
                ),
                opt(
                    "calendar",
                    "string",
                    "Calendar name (see calendars); the first by default"
                ),
                opt("all_day", "boolean", "A whole-day event"),
                opt("location", "string", "Place"),
                opt("description", "string", "Description"),
                opt(
                    "reminder_minutes",
                    "integer",
                    "Reminder before the start, 30 by default, -1 for none"
                )
            ],
            create_event
        ),
        tool!(
            "update_event",
            Write,
            "Change an event; only the given fields change, an empty location or description clears it.",
            [
                req("uid", "string", "The uid of the event"),
                opt("title", "string", "New title"),
                opt("start", "string", "New start"),
                opt("end", "string", "New end"),
                opt("all_day", "boolean", "Whole-day or not"),
                opt("location", "string", "New place, empty to clear"),
                opt("description", "string", "New description, empty to clear")
            ],
            update_event
        ),
        tool!(
            "delete_event",
            Write,
            "Delete an event (uid from list_events with details=true).",
            [req("uid", "string", "The uid of the event")],
            delete_event
        ),
        tool!(
            "free_slots",
            Read,
            "Free slots in the next days across all calendars, within working hours.",
            [
                opt("days", "integer", "Look at the next N days, 7 by default, 30 at most"),
                opt("duration_minutes", "integer", "Minimum length, 60 by default"),
                opt("day_start", "string", "Start of the day, HH:MM, 09:00 by default"),
                opt("day_end", "string", "End of the day, HH:MM, 18:00 by default"),
                opt("weekends", "boolean", "Include Saturdays and Sundays")
            ],
            free_slots
        ),
        tool!(
            "invite",
            Send,
            "Mail an invitation for an existing event to the given addresses.",
            [
                req("uid", "string", "The uid of the event"),
                req("attendees", "strings", "Addresses to invite"),
                opt("message", "string", "A line of text for the mail"),
                super::idempotency()
            ],
            invite
        ),
    ]
}

// ---- dates ----

const UTC_FMT: &str = "%Y%m%dT%H%M%SZ";

/// A date written by the assistant: `YYYY-MM-DDTHH:MM[:SS]` in the mailbox's time zone, or with an offset.
pub fn parse_when(s: &str, tz: Tz) -> Res<DateTime<Tz>> {
    let s = s.trim();
    if let Ok(d) = DateTime::parse_from_rfc3339(s) {
        return Ok(d.with_timezone(&tz));
    }
    for f in [
        "%Y-%m-%dT%H:%M:%S",
        "%Y-%m-%dT%H:%M",
        "%Y-%m-%d %H:%M",
        "%Y-%m-%d %H:%M:%S",
    ] {
        if let Ok(n) = NaiveDateTime::parse_from_str(s, f) {
            return tz
                .from_local_datetime(&n)
                .earliest()
                .ok_or_else(|| format!("`{s}` does not exist in {tz} (clock change)").into());
        }
    }
    if let Ok(d) = NaiveDate::parse_from_str(s, "%Y-%m-%d") {
        return tz
            .from_local_datetime(&d.and_time(NaiveTime::MIN))
            .earliest()
            .ok_or_else(|| format!("bad date {s}").into());
    }
    Err(format!("`{s}` is not a date (use YYYY-MM-DDTHH:MM, or YYYY-MM-DD for a whole day)").into())
}

/// The value of DTSTART, DTEND, DUE… as a date-time in `tz`, and whether it is a whole day.
pub fn ical_date(params: &str, value: &str, tz: Tz) -> Option<(DateTime<Tz>, bool)> {
    let v = value.trim();
    if params.to_ascii_uppercase().contains("VALUE=DATE") && !params.to_ascii_uppercase().contains("DATE-TIME")
        || v.len() == 8
    {
        let d = NaiveDate::parse_from_str(v.get(..8)?, "%Y%m%d").ok()?;
        return Some((tz.from_local_datetime(&d.and_time(NaiveTime::MIN)).earliest()?, true));
    }
    let utc = v.ends_with('Z');
    let n = NaiveDateTime::parse_from_str(v.trim_end_matches('Z'), "%Y%m%dT%H%M%S").ok()?;
    if utc {
        return Some((Utc.from_utc_datetime(&n).with_timezone(&tz), false));
    }
    let zone = params
        .split(';')
        .find_map(|p| p.strip_prefix("TZID="))
        .and_then(|z| zone_of(z.trim_matches('"')))
        .unwrap_or(tz);
    Some((zone.from_local_datetime(&n).earliest()?.with_timezone(&tz), false))
}

/// A zone by its IANA name, or by the Windows name some calendar programs write in TZID.
pub fn zone_of(name: &str) -> Option<Tz> {
    let name = name.trim();
    name.parse::<Tz>().ok().or_else(|| {
        crate::winzones::WINDOWS_ZONES
            .iter()
            .find(|(w, _)| w.eq_ignore_ascii_case(name))
            .and_then(|(_, iana)| iana.parse::<Tz>().ok())
    })
}

fn weekday(d: &DateTime<Tz>) -> &'static str {
    ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"][d.weekday().num_days_from_monday() as usize]
}

fn iso(d: &DateTime<Tz>, all_day: bool) -> String {
    if all_day {
        d.format("%Y-%m-%d").to_string()
    } else {
        d.format("%Y-%m-%dT%H:%M%:z").to_string()
    }
}

fn when(start: &DateTime<Tz>, end: &DateTime<Tz>, all_day: bool) -> String {
    let one = |d: &DateTime<Tz>| {
        if all_day {
            format!("{} {}", weekday(d), d.format("%d/%m"))
        } else {
            format!("{} {}", weekday(d), d.format("%d/%m %H:%M"))
        }
    };
    let (a, b) = (one(start), one(end));
    if a == b { a } else { format!("from {a} to {b}") }
}

// ---- events ----

pub struct Event {
    pub calendar: String,
    pub title: String,
    pub start: DateTime<Tz>,
    pub end: DateTime<Tz>,
    pub all_day: bool,
    pub location: String,
    pub uid: String,
    pub description: String,
    pub created: String,
    pub modified: String,
}

fn stamp(params: &str, v: &str, tz: Tz) -> String {
    ical_date(params, v, tz)
        .map(|(d, _)| d.format("%Y-%m-%dT%H:%M%:z").to_string())
        .unwrap_or_default()
}

/// The VEVENT blocks of an iCalendar text.
pub(crate) fn blocks<'a>(ics: &'a str, kind: &str) -> Vec<&'a str> {
    let (open, close) = (format!("BEGIN:{kind}"), format!("END:{kind}"));
    let mut out = Vec::new();
    let mut rest = ics;
    while let Some(i) = rest.find(&open) {
        let after = &rest[i + open.len()..];
        let Some(j) = after.find(&close) else { break };
        out.push(&after[..j]);
        rest = &after[j + close.len()..];
    }
    out
}

/// A block without its alarms: their lines must not be read as the event's own.
pub(crate) fn without_alarms(block: &str) -> String {
    let mut out = Vec::new();
    let mut depth = 0;
    for l in block.split('\n') {
        if l.starts_with("BEGIN:VALARM") {
            depth += 1;
        } else if l.starts_with("END:VALARM") {
            depth -= 1;
        } else if depth == 0 {
            out.push(l);
        }
    }
    out.join("\n")
}

fn parse_events(ics: &str, calendar: &str, tz: Tz) -> Vec<Event> {
    let ics = unfold(ics);
    blocks(&ics, "VEVENT")
        .into_iter()
        .filter_map(|b| {
            let b = without_alarms(b);
            let (p0, v0) = util::field_raw(&b, "DTSTART")?;
            let (start, all_day) = ical_date(&p0, &v0, tz)?;
            let mut end = util::field_raw(&b, "DTEND")
                .and_then(|(p, v)| ical_date(&p, &v, tz))
                .map(|(d, _)| d)
                .unwrap_or(start);
            if all_day && end > start {
                end -= Duration::days(1);
            }
            let first = |n: &str| fields(&b, n).into_iter().next().unwrap_or_default();
            let created = util::field_raw(&b, "CREATED")
                .map(|(p, v)| stamp(&p, &v, tz))
                .unwrap_or_default();
            let modified = util::field_raw(&b, "LAST-MODIFIED")
                .map(|(p, v)| stamp(&p, &v, tz))
                .unwrap_or_default();
            Some(Event {
                calendar: calendar.to_string(),
                title: first("SUMMARY").trim().to_string(),
                start,
                end,
                all_day,
                location: first("LOCATION"),
                uid: util::field_raw(&b, "UID")
                    .map(|(_, v)| v.trim().to_string())
                    .unwrap_or_default(),
                description: first("DESCRIPTION"),
                created,
                modified,
            })
        })
        .collect()
}

/// Events overlapping [from, to], recurring ones expanded by the server.
/// The events found, and the items that could not be read (`{"id", "reason"}`), left out rather than failing the list.
pub type Fetched = (Vec<Event>, Vec<Value>);

pub fn fetch_events(mb: &Mailbox, from: DateTime<Utc>, to: DateTime<Utc>, only: Option<&str>) -> Res<Fetched> {
    let (mut events, mut skipped) = fetch_own_events(mb, from, to, only)?;
    // The calendar subscriptions: read only, and one that cannot be read does not hide the others.
    for src in &mb.ics {
        if only.is_some_and(|o| !src.name.trim().eq_ignore_ascii_case(o.trim())) {
            continue;
        }
        match crate::ics::events(src, from, to, mb.tz) {
            Ok(e) => events.extend(e),
            Err(reason) => skipped.push(json!({"id": src.name, "reason": reason.to_string()})),
        }
    }
    Ok((events, skipped))
}

fn fetch_own_events(mb: &Mailbox, from: DateTime<Utc>, to: DateTime<Utc>, only: Option<&str>) -> Res<Fetched> {
    if mb.ics_only {
        return Ok((Vec::new(), Vec::new()));
    }
    if let Some(g) = &mb.graph {
        let mut out = Vec::new();
        let mut skipped = Vec::new();
        for (id, name, _) in g.calendars()? {
            if only.is_some_and(|o| !name.trim().eq_ignore_ascii_case(o.trim())) {
                continue;
            }
            // A calendar that fails must not hide the others.
            let Ok(items) = g.calendar_view(&id, from, to) else {
                continue;
            };
            for v in &items {
                match graph::event_from_graph(v, &name, mb.tz) {
                    Ok(e) => out.push(e),
                    Err(reason) => {
                        skipped.push(json!({"id": v["id"].as_str().unwrap_or(""), "reason": reason.to_string()}))
                    }
                }
            }
        }
        return Ok((out, skipped));
    }
    let q = calendar_query(
        "VEVENT",
        Some((&from.format(UTC_FMT).to_string(), &to.format(UTC_FMT).to_string())),
        true,
        false,
    );
    let mut out = Vec::new();
    for (href, name) in mb.dav.calendars()? {
        if only.is_some_and(|o| !name.trim().eq_ignore_ascii_case(o.trim())) {
            continue;
        }
        // A calendar that fails (a tasks list, say) must not hide the others.
        let Ok(items) = mb.dav.objects(&href, &q) else { continue };
        for i in items {
            if let Some(d) = i.data {
                out.extend(parse_events(&d, &name, mb.tz));
            }
        }
    }
    Ok((out, Vec::new()))
}

fn calendars(mb: &Mailbox, _a: &Args) -> Res<Value> {
    let mut out: Vec<Value> = if mb.ics_only {
        Vec::new()
    } else if let Some(g) = &mb.graph {
        g.calendars()?
            .into_iter()
            .map(|(id, name, _)| json!({"name": name, "ref": id}))
            .collect()
    } else {
        mb.dav
            .calendars()?
            .into_iter()
            .map(|(href, name)| json!({"name": name, "ref": href}))
            .collect()
    };
    out.extend(
        mb.ics
            .iter()
            .map(|s| json!({"name": s.name, "ref": "subscription", "read_only": true})),
    );
    Ok(Value::Array(out))
}

fn list_events(mb: &Mailbox, a: &Args) -> Res<Value> {
    let past = a.int("past_days").unwrap_or(0);
    if !(0..=30).contains(&past) {
        return Err(format!("past_days must be a whole number between 0 and 30 (got {past})").into());
    }
    let days = a.int("days").unwrap_or(14).clamp(0, 60);
    let details = a.bool("details").unwrap_or(false);
    let now = Utc::now();
    let today = now.with_timezone(&mb.tz).date_naive();
    let threshold = today - Duration::days(past);
    let midnight = |d: NaiveDate| {
        mb.tz
            .from_local_datetime(&d.and_time(NaiveTime::MIN))
            .earliest()
            .map(|x| x.with_timezone(&Utc))
            .unwrap_or(now)
    };
    let from = if past > 0 { midnight(threshold) } else { now };
    let to = if days > 0 {
        now + Duration::days(days)
    } else {
        midnight(today + Duration::days(1))
    };
    let (mut events, skipped) = fetch_events(mb, from, to, a.str("calendar"))?;
    events.retain(|e| e.end.date_naive() >= threshold && e.start.with_timezone(&Utc) <= to);
    events.sort_by(|x, y| (x.start, &x.title).cmp(&(y.start, &y.title)));
    let mut seen = HashSet::new();
    let mut out = vec![json!({"warning": CALENDAR_WARNING})];
    for e in events {
        if !seen.insert((
            e.calendar.clone(),
            e.title.clone(),
            e.start,
            e.end,
            if details { e.uid.clone() } else { String::new() },
        )) {
            continue;
        }
        let mut r = json!({"calendar": e.calendar, "title": e.title, "start": iso(&e.start, e.all_day),
                           "end": iso(&e.end, e.all_day), "all_day": e.all_day, "location": e.location,
                           "when": when(&e.start, &e.end, e.all_day)});
        if details {
            r["description"] = json!(clean_text(&e.description, 4000));
            r["uid"] = json!(e.uid);
            r["created"] = json!(e.created);
            r["modified"] = json!(e.modified);
        }
        out.push(r);
    }
    if out.len() == 1 {
        out.clear();
    }
    if !skipped.is_empty() {
        out.push(json!({"skipped": skipped}));
    }
    Ok(Value::Array(out))
}

/// Today's events of the mailbox (and its subscriptions), in its time zone, earliest first, one short line each.
/// The second value lists what could not be read.
pub fn today_events(mb: &Mailbox) -> Res<(Vec<Value>, Vec<Value>)> {
    let now = Utc::now();
    let day = now.with_timezone(&mb.tz).date_naive();
    let midnight = |d: NaiveDate| {
        mb.tz
            .from_local_datetime(&d.and_time(NaiveTime::MIN))
            .earliest()
            .map(|x| x.with_timezone(&Utc))
            .unwrap_or(now)
    };
    let (from, to) = (midnight(day), midnight(day + Duration::days(1)));
    let (mut events, skipped) = fetch_events(mb, from, to, None)?;
    events.retain(|e| e.end.with_timezone(&Utc) > from && e.start.with_timezone(&Utc) < to);
    events.sort_by(|x, y| (x.start, &x.title).cmp(&(y.start, &y.title)));
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for e in events {
        if !seen.insert((e.calendar.clone(), e.title.clone(), e.start, e.end)) {
            continue;
        }
        let time = if e.all_day {
            "all day".to_string()
        } else {
            format!("{}-{}", e.start.format("%H:%M"), e.end.format("%H:%M"))
        };
        let mut r = json!({"time": time, "title": util::truncate(&e.title, 100), "calendar": e.calendar});
        if !e.location.is_empty() {
            r["location"] = json!(util::truncate(&e.location, 80));
        }
        out.push(r);
    }
    Ok((out, skipped))
}

// ---- writing ----

fn now_stamp() -> String {
    Utc::now().format(UTC_FMT).to_string()
}

/// `(";VALUE=DATE", "20261120")` or `("", "20261120T133000Z")`.
fn ical_value(d: &DateTime<Tz>, all_day: bool) -> (&'static str, String) {
    if all_day {
        (";VALUE=DATE", d.format("%Y%m%d").to_string())
    } else {
        ("", d.with_timezone(&Utc).format(UTC_FMT).to_string())
    }
}

#[allow(clippy::too_many_arguments)]
pub fn vevent(
    uid: &str,
    title: &str,
    start: &DateTime<Tz>,
    end: &DateTime<Tz>,
    all_day: bool,
    location: &str,
    description: &str,
    reminder: Option<i64>,
) -> String {
    let (ps, s) = ical_value(start, all_day);
    let (pe, e) = ical_value(end, all_day);
    let now = now_stamp();
    let mut l = vec![
        "BEGIN:VCALENDAR".to_string(),
        "VERSION:2.0".into(),
        "PRODID:-//mailcp//EN".into(),
        "BEGIN:VEVENT".into(),
        format!("UID:{uid}"),
        format!("DTSTAMP:{now}"),
        format!("CREATED:{now}"),
        format!("LAST-MODIFIED:{now}"),
        "SEQUENCE:0".into(),
        format!("DTSTART{ps}:{s}"),
        format!("DTEND{pe}:{e}"),
        format!("SUMMARY:{}", escape_text(title)),
    ];
    if !location.is_empty() {
        l.push(format!("LOCATION:{}", escape_text(location)));
    }
    if !description.is_empty() {
        l.push(format!("DESCRIPTION:{}", escape_text(description)));
    }
    if let Some(m) = reminder.filter(|m| *m >= 0) {
        l.extend([
            "BEGIN:VALARM".into(),
            "ACTION:DISPLAY".into(),
            "DESCRIPTION:Reminder".into(),
            format!("TRIGGER:-PT{m}M"),
            "END:VALARM".into(),
        ]);
    }
    l.extend(["END:VEVENT".to_string(), "END:VCALENDAR".into()]);
    fold_all(&l)
}

/// A Graph calendar by name, the default one without a name.
fn pick_graph_calendar(g: &graph::Graph, name: Option<&str>) -> Res<(String, String)> {
    let cals = g.calendars()?;
    match name {
        None => cals
            .iter()
            .find(|c| c.2)
            .or(cals.first())
            .map(|c| (c.0.clone(), c.1.clone()))
            .ok_or_else(|| "no calendar".to_string().into()),
        Some(w) => {
            let names: Vec<String> = cals.iter().map(|c| c.1.clone()).collect();
            cals.into_iter()
                .find(|c| c.1.trim().eq_ignore_ascii_case(w.trim()))
                .map(|c| (c.0, c.1))
                .ok_or_else(|| format!("unknown calendar: {w}. Existing: {}", names.join(", ")).into())
        }
    }
}

fn pick_calendar(mb: &Mailbox, name: Option<&str>) -> Res<(String, String)> {
    let cals = mb.dav.calendars()?;
    let tasks = |n: &str| ["tasks", "tâches", "taches"].contains(&n.trim().to_lowercase().as_str());
    match name {
        None => cals
            .into_iter()
            .find(|(_, n)| !tasks(n))
            .ok_or_else(|| "no calendar".to_string().into()),
        Some(w) => {
            let names: Vec<String> = cals.iter().map(|(_, n)| n.clone()).collect();
            cals.into_iter()
                .find(|(_, n)| n.trim().eq_ignore_ascii_case(w.trim()))
                .ok_or_else(|| format!("unknown calendar: {w}. Existing: {}", names.join(", ")).into())
        }
    }
}

fn create_event(mb: &Mailbox, a: &Args) -> Res<Value> {
    let title = a.need("title")?;
    let all_day = a.bool("all_day").unwrap_or(false);
    let start = parse_when(a.need("start")?, mb.tz)?;
    let end = match a.str("end") {
        Some(e) => {
            let e = parse_when(e, mb.tz)?;
            // A whole-day event ends the next day, exclusive.
            if all_day && e.date_naive() == start.date_naive() {
                e + Duration::days(1)
            } else {
                e
            }
        }
        None if all_day => start + Duration::days(1),
        None => start + Duration::hours(1),
    };
    if end < start {
        return Err("the event ends before it starts".into());
    }
    let reminder = match a.int("reminder_minutes") {
        Some(m) => Some(m),
        None if a.value("reminder_minutes").is_some_and(Value::is_null) => None,
        None => Some(30),
    };
    if let Some(g) = &mb.graph {
        let (cal, name) = pick_graph_calendar(g, a.str("calendar"))?;
        let body = graph::event_body(
            title,
            &start,
            &end,
            all_day,
            a.or("location", ""),
            a.or("description", ""),
            reminder,
        );
        let made = g.create_event(&cal, &body)?;
        let uid = made["id"].as_str().unwrap_or("");
        return Ok(json!(format!(
            "event created in \"{name}\": {title} (uid {uid}).{}",
            attendees_note(a)
        )));
    }
    let (href, name) = pick_calendar(mb, a.str("calendar"))?;
    let uid = util::uuid4();
    let body = vevent(
        &uid,
        title,
        &start,
        &end,
        all_day,
        a.or("location", ""),
        a.or("description", ""),
        reminder,
    );
    mb.dav.put(
        &format!("{}/{uid}.ics", href.trim_end_matches('/')),
        &body,
        "text/calendar; charset=utf-8",
        None,
        true,
    )?;
    Ok(json!(format!(
        "event created in \"{name}\": {title} (uid {uid}).{}",
        attendees_note(a)
    )))
}

/// `create_event` has no attendees (it is not in its schema) and never writes any: only `invite` sends invitations. A
/// model that passes the field anyway is told where it went.
fn attendees_note(a: &Args) -> &'static str {
    if a.strings("attendees").is_some_and(|v| !v.is_empty()) {
        " The attendees were not added: create_event does not handle them, use invite."
    } else {
        ""
    }
}

/// An event by its exact UID: (href, etag, ics, calendar name). The server may ignore the filter, so the UID line of
/// each answer is checked and no other event is ever returned.
pub fn find_event(mb: &Mailbox, uid: &str) -> Res<(String, Option<String>, String, String)> {
    let q = event_by_uid(uid);
    for (href, name) in mb.dav.calendars()? {
        let Ok(items) = mb.dav.objects(&href, &q) else { continue };
        for i in items {
            let Some(data) = i.data else { continue };
            if unfold(&data).split('\n').any(|l| l.trim() == format!("UID:{uid}")) {
                return Ok((i.href, i.etag, data, name));
            }
        }
    }
    Err(format!("event not found: {uid}").into())
}

/// Removes the lines of the event whose property is in `drop` and adds `add` before END:VEVENT.
fn rewrite(ics: &str, add: &[String], drop: &[&str]) -> String {
    let mut out: Vec<String> = Vec::new();
    let (mut inside, mut alarm) = (false, 0);
    for l in unfold(ics).split('\n').filter(|l| !l.is_empty()) {
        if l.starts_with("BEGIN:VEVENT") {
            inside = true;
        }
        if l.starts_with("BEGIN:VALARM") {
            alarm += 1;
        }
        let name = l.split([';', ':']).next().unwrap_or("").to_ascii_uppercase();
        if inside && alarm == 0 && drop.contains(&name.as_str()) {
            continue;
        }
        if l.starts_with("END:VALARM") {
            alarm -= 1;
        }
        if l.starts_with("END:VEVENT") {
            out.extend(add.iter().cloned());
            inside = false;
        }
        out.push(l.to_string());
    }
    fold_all(&out)
}

fn update_event_graph(mb: &Mailbox, g: &graph::Graph, a: &Args) -> Res<Value> {
    let uid = a.need("uid")?;
    let ev = g.event(uid)?;
    mb.backup(&format!("event-{uid}.json"), &ev.to_string())?;
    let when = |key: &str| a.str(key).map(|v| parse_when(v, mb.tz)).transpose();
    let patch = graph::event_patch(
        &ev,
        mb.tz,
        a.str("title"),
        when("start")?,
        when("end")?,
        a.bool("all_day"),
        a.str_raw("location"),
        a.str_raw("description"),
    )?;
    if patch.as_object().is_some_and(serde_json::Map::is_empty) {
        return Ok(json!("nothing to change"));
    }
    g.patch_event(uid, &patch)?;
    let name = g.event_calendar_name(uid);
    Ok(json!(format!(
        "event changed in \"{name}\" (uid {uid}). The previous version was kept."
    )))
}

fn update_event(mb: &Mailbox, a: &Args) -> Res<Value> {
    if let Some(g) = &mb.graph {
        return update_event_graph(mb, g, a);
    }
    let uid = a.need("uid")?;
    let (href, etag, ics, name) = find_event(mb, uid)?;
    mb.backup(&format!("event-{uid}.ics"), &ics)?;
    let plain = unfold(&ics);
    let all_day = a.bool("all_day").unwrap_or_else(|| {
        util::field_raw(&plain, "DTSTART").is_some_and(|(p, _)| p.to_ascii_uppercase().contains("VALUE=DATE"))
    });
    let seq = fields(&plain, "SEQUENCE")
        .first()
        .and_then(|s| s.trim().parse::<u32>().ok())
        .map_or(1, |n| n + 1);
    let mut add = vec![format!("LAST-MODIFIED:{}", now_stamp()), format!("SEQUENCE:{seq}")];
    let mut drop = vec!["LAST-MODIFIED", "SEQUENCE"];
    if let Some(t) = a.str("title") {
        drop.push("SUMMARY");
        add.push(format!("SUMMARY:{}", escape_text(t)));
    }
    if let Some(s) = a.str("start") {
        let (p, v) = ical_value(&parse_when(s, mb.tz)?, all_day);
        drop.push("DTSTART");
        add.push(format!("DTSTART{p}:{v}"));
    }
    if let Some(e) = a.str("end") {
        let (p, v) = ical_value(&parse_when(e, mb.tz)?, all_day);
        drop.push("DTEND");
        add.push(format!("DTEND{p}:{v}"));
    }
    for (key, prop) in [("location", "LOCATION"), ("description", "DESCRIPTION")] {
        if let Some(v) = a.str_raw(key) {
            drop.push(prop);
            if !v.is_empty() {
                add.push(format!("{prop}:{}", escape_text(v)));
            }
        }
    }
    let body = rewrite(&ics, &add, &drop);
    mb.dav
        .put(&href, &body, "text/calendar; charset=utf-8", etag.as_deref(), false)?;
    Ok(json!(format!(
        "event changed in \"{name}\" (uid {uid}). The previous version was kept."
    )))
}

fn delete_event(mb: &Mailbox, a: &Args) -> Res<Value> {
    let uid = a.need("uid")?;
    if let Some(g) = &mb.graph {
        let ev = g.event(uid)?;
        mb.backup(&format!("event-{uid}.json"), &ev.to_string())?;
        let name = g.event_calendar_name(uid);
        g.delete_event(uid)?;
        return Ok(json!(format!("event deleted from \"{name}\". A copy was kept.")));
    }
    let (href, etag, ics, name) = find_event(mb, uid)?;
    mb.backup(&format!("event-{uid}.ics"), &ics)?;
    mb.dav.delete(&href, etag.as_deref())?;
    Ok(json!(format!("event deleted from \"{name}\". A copy was kept.")))
}

fn hhmm(s: &str, default: (u32, u32)) -> Res<(u32, u32)> {
    if s.is_empty() {
        return Ok(default);
    }
    let (h, m) = s
        .split_once(':')
        .ok_or_else(|| format!("`{s}` is not a time (HH:MM)"))?;
    match (h.trim().parse::<u32>(), m.trim().parse::<u32>()) {
        (Ok(h), Ok(m)) if h < 24 && m < 60 => Ok((h, m)),
        _ => Err(format!("`{s}` is not a time (HH:MM)").into()),
    }
}

fn free_slots(mb: &Mailbox, a: &Args) -> Res<Value> {
    let days = a.int("days").unwrap_or(7).clamp(1, 30);
    let need = Duration::minutes(a.int("duration_minutes").unwrap_or(60).max(1));
    let (h1, m1) = hhmm(a.or("day_start", ""), (9, 0))?;
    let (h2, m2) = hhmm(a.or("day_end", ""), (18, 0))?;
    let weekends = a.bool("weekends").unwrap_or(false);
    let now = Utc::now();
    let (events, skipped) = fetch_events(mb, now, now + Duration::days(days + 1), None)?;
    let busy: Vec<(DateTime<Tz>, DateTime<Tz>)> = events
        .iter()
        .map(|e| {
            let end = if e.all_day { e.end + Duration::days(1) } else { e.end };
            (e.start, end)
        })
        .collect();
    let at = |d: NaiveDate, h: u32, m: u32| {
        mb.tz
            .from_local_datetime(&d.and_hms_opt(h, m, 0).unwrap_or_default())
            .earliest()
    };
    let today = now.with_timezone(&mb.tz).date_naive();
    let soonest = now.with_timezone(&mb.tz) + Duration::minutes(15);
    let mut out = Vec::new();
    'days: for k in 0..=days {
        let day = today + Duration::days(k);
        if !weekends && day.weekday().num_days_from_monday() >= 5 {
            continue;
        }
        let (Some(open), Some(close)) = (at(day, h1, m1), at(day, h2, m2)) else {
            continue;
        };
        let mut cur = open.max(soonest);
        let mut day_busy: Vec<_> = busy.iter().filter(|(s, e)| *e > cur && *s < close).collect();
        day_busy.sort();
        for (s, e) in day_busy {
            if *s - cur >= need {
                out.push(json!({"start": iso(&cur, false), "end": iso(s, false)}));
            }
            cur = cur.max(*e);
        }
        if close - cur >= need {
            out.push(json!({"start": iso(&cur, false), "end": iso(&close, false)}));
        }
        if out.len() >= 20 {
            break 'days;
        }
    }
    out.truncate(20);
    // An event that could not be read may hide a busy time: say so, the slots are then not certain.
    if !skipped.is_empty() {
        out.push(json!({"skipped": skipped}));
    }
    Ok(Value::Array(out))
}

/// The iCalendar text of a Graph event, from which the invitation is made (the mail goes through SMTP, as for CalDAV).
fn graph_ics(mb: &Mailbox, g: &graph::Graph, id: &str) -> Res<String> {
    let v = g.event(id)?;
    let e = graph::event_from_graph(&v, "", mb.tz)?;
    let uid = v["iCalUId"].as_str().filter(|u| !u.is_empty()).unwrap_or(id);
    // The model's end of a whole-day event is its last day; iCalendar wants the day after.
    let end = if e.all_day { e.end + Duration::days(1) } else { e.end };
    Ok(vevent(
        uid,
        &e.title,
        &e.start,
        &end,
        e.all_day,
        &e.location,
        &clean_text(&e.description, 4000),
        None,
    ))
}

/// Each attendee must be one plain address: it goes after `mailto:` in the iCalendar file, where a line break would
/// start a new property. Returns the addresses as parsed (trimmed).
fn valid_attendees(list: &[String]) -> Res<Vec<String>> {
    list.iter()
        .map(|p| {
            let t = p.trim();
            let bad = |why: &str| {
                crate::util::Error::from(format!(
                    "`{}` is not a valid address ({why}): nothing was sent",
                    p.escape_debug()
                ))
            };
            // A quoted local part such as "a,b"@x.fr is a valid address for lettre, but the comma, the semicolon, the
            // quote and spaces would split or alter the property and the mail recipients: refused.
            if t.chars().any(|c| c.is_whitespace() || matches!(c, ',' | ';' | '"')) {
                return Err(bad("no comma, semicolon, quote or space"));
            }
            lettre::Address::from_str(t)
                .map(|a| a.to_string())
                .map_err(|e| bad(&e.to_string()))
        })
        .collect()
}

fn invite(mb: &Mailbox, a: &Args) -> Res<Value> {
    let uid = a.need("uid")?;
    let attendees = a
        .strings("attendees")
        .filter(|v| !v.is_empty())
        .ok_or("`attendees` is required")?;
    let attendees = valid_attendees(&attendees)?;
    let ics = match &mb.graph {
        Some(g) => graph_ics(mb, g, uid)?,
        None => find_event(mb, uid)?.2,
    };
    let plain = unfold(&ics);
    let mut lines: Vec<String> = plain
        .split('\n')
        .filter(|l| !l.is_empty())
        .filter(|l| {
            let n = l.split([';', ':']).next().unwrap_or("").to_ascii_uppercase();
            !["METHOD", "ORGANIZER", "ATTENDEE"].contains(&n.as_str())
        })
        .map(str::to_string)
        .collect();
    let v = lines.iter().position(|l| l == "VERSION:2.0").map_or(1, |i| i + 1);
    lines.insert(v, "METHOD:REQUEST".into());
    let end = lines
        .iter()
        .rposition(|l| l.to_uppercase().starts_with("END:VEVENT"))
        .ok_or("the event is damaged")?;
    let cn = if mb.display_name.is_empty() {
        String::new()
    } else {
        format!(
            ";CN={}",
            mb.display_name
                .replace(|c: char| c.is_control() || [';', ':', ',', '"'].contains(&c), " ")
        )
    };
    let mut add = vec![format!("ORGANIZER{cn}:mailto:{}", mb.user)];
    add.extend(
        attendees
            .iter()
            .map(|p| format!("ATTENDEE;ROLE=REQ-PARTICIPANT;RSVP=TRUE:mailto:{p}")),
    );
    lines.splice(end..end, add);
    let title = fields(&plain, "SUMMARY").into_iter().next().unwrap_or_default();
    let message = a
        .str("message")
        .map(str::to_string)
        .unwrap_or_else(|| format!("Invitation: {title}"));
    let sent = super::mail::send_with_file(
        mb,
        &attendees.join(", "),
        &format!("Invitation: {title}"),
        &message,
        "invitation.ics",
        fold_all(&lines).into_bytes(),
        "text/calendar; method=REQUEST; charset=utf-8",
    )?;
    Ok(json!(format!(
        "invitation sent to {} for \"{title}\".{}",
        sent.to(),
        sent.note()
    )))
}

#[allow(dead_code)]
fn _keep(_: &str) -> String {
    unescape_text("")
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Timelike;

    const PARIS: Tz = chrono_tz::Europe::Paris;

    #[test]
    fn an_event_in_an_unknown_zone_is_skipped_and_reported_and_the_others_are_listed() {
        let now = Utc::now() + Duration::hours(2);
        let at = |h: i64| {
            (now + Duration::hours(h))
                .format("%Y-%m-%dT%H:%M:%S.0000000")
                .to_string()
        };
        let ev = |id: &str, z: &str| {
            json!({"id": id, "subject": id, "isAllDay": false,
                   "start": {"dateTime": at(0), "timeZone": z},
                   "end": {"dateTime": at(1), "timeZone": z}})
        };
        let calendars = r#"{"value":[{"id":"C1","name":"Work","isDefaultCalendar":true}]}"#.to_string();
        let view = json!({"value": [ev("good", "UTC"), ev("bad", "Mars Standard Time")]}).to_string();
        for tool in ["list", "slots"] {
            let (tokens, _) =
                crate::testutil::fake_server(vec![(200, r#"{"access_token":"at","expires_in":3600}"#.into())]);
            let (base, _) = crate::testutil::fake_server(vec![(200, calendars.clone()), (200, view.clone())]);
            let mb = Mailbox::for_graph_test(crate::testutil::graph_on(&base, &format!("{tokens}/token")));
            let out = if tool == "list" {
                list_events(&mb, &Args(&json!({"days": 2}))).expect("listed")
            } else {
                free_slots(&mb, &Args(&json!({"days": 2, "weekends": true}))).expect("slots")
            };
            let all = out.as_array().expect("array");
            let last = all.last().expect("last");
            assert_eq!(last["skipped"][0]["id"], "bad", "{tool}");
            assert!(
                last["skipped"][0]["reason"]
                    .as_str()
                    .unwrap_or("")
                    .contains("Mars Standard Time"),
                "{tool}"
            );
            if tool == "list" {
                assert!(all.iter().any(|e| e["title"] == "good"));
                assert!(!all.iter().any(|e| e["title"] == "bad"));
            }
        }
    }

    #[test]
    fn reads_dates() {
        let (d, all) = ical_date("", "20261126T130000Z", PARIS).expect("utc");
        assert!(!all);
        assert_eq!(d.hour(), 14);
        let (d, all) = ical_date(";VALUE=DATE", "20261126", PARIS).expect("day");
        assert!(all);
        assert_eq!(d.format("%Y-%m-%d").to_string(), "2026-11-26");
        let (d, _) = ical_date(";TZID=America/New_York", "20261126T090000", PARIS).expect("tzid");
        assert_eq!(d.hour(), 15);
    }

    #[test]
    fn reads_what_the_assistant_writes() {
        assert_eq!(parse_when("2026-11-26T14:30", PARIS).expect("local").hour(), 14);
        assert_eq!(parse_when("2026-11-26T14:30:00Z", PARIS).expect("utc").hour(), 15);
        assert!(parse_when("next friday", PARIS).is_err());
    }

    #[test]
    fn expanded_events_and_alarms() {
        let ics = "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nUID:abc\r\nDTSTART:20261126T130000Z\r\nDTEND:20261126T140000Z\r\nSUMMARY:Team\\, weekly\r\nBEGIN:VALARM\r\nTRIGGER:-PT30M\r\nDESCRIPTION:ring\r\nEND:VALARM\r\nDESCRIPTION:Agenda\\nitems\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
        let e = parse_events(ics, "Work", PARIS).remove(0);
        assert_eq!(e.title, "Team, weekly");
        assert_eq!(e.description, "Agenda\nitems");
        assert_eq!(e.uid, "abc");
    }

    #[test]
    fn an_all_day_event_ends_the_day_before_its_exclusive_end() {
        let ics =
            "BEGIN:VEVENT\nUID:x\nDTSTART;VALUE=DATE:20261126\nDTEND;VALUE=DATE:20261128\nSUMMARY:Trip\nEND:VEVENT";
        let e = parse_events(ics, "C", PARIS).remove(0);
        assert_eq!(iso(&e.end, true), "2026-11-27");
    }

    #[test]
    fn rewriting_keeps_alarms_and_replaces_fields() {
        let ics = "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nUID:x\r\nSUMMARY:Old\r\nBEGIN:VALARM\r\nSUMMARY:keep\r\nEND:VALARM\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
        let out = rewrite(ics, &["SUMMARY:New".into()], &["SUMMARY"]);
        assert!(out.contains("SUMMARY:New") && out.contains("SUMMARY:keep") && !out.contains("SUMMARY:Old"));
    }

    #[test]
    fn a_created_event_reads_back() {
        let s = parse_when("2026-11-26T14:00", PARIS).expect("s");
        let body = vevent(
            "u1",
            "Dentist; 2nd",
            &s,
            &(s + Duration::hours(1)),
            false,
            "",
            "",
            Some(30),
        );
        let e = parse_events(&body, "C", PARIS).remove(0);
        assert_eq!(
            (e.title.as_str(), e.start.hour(), e.end.hour()),
            ("Dentist; 2nd", 14, 15)
        );
    }

    #[test]
    fn create_event_does_not_write_attendees_and_points_to_invite() {
        let a = Args(&json!({"attendees": ["x@y.fr"]}));
        assert!(attendees_note(&a).contains("use invite"));
        assert_eq!(attendees_note(&Args(&json!({}))), "");
        let s = parse_when("2026-11-26T14:00", PARIS).expect("s");
        let body = vevent("u1", "T", &s, &(s + Duration::hours(1)), false, "", "", None);
        assert!(!body.contains("ATTENDEE"));
    }

    #[test]
    fn attendees_with_a_line_break_are_refused() {
        let bad = "a@b.fr\r\nATTENDEE:mailto:evil@x.fr".to_string();
        let e = valid_attendees(&["ok@b.fr".into(), bad]).expect_err("refused");
        assert!(e.contains("not a valid address") && !e.contains('\r'), "{e}");
        assert_eq!(valid_attendees(&[" ok@b.fr ".into()]).expect("ok"), vec!["ok@b.fr"]);
    }

    #[test]
    fn attendees_with_separators_or_quotes_are_refused() {
        for bad in [
            "\"a,b\"@x.fr",
            "\"a;b\"@x.fr",
            "\"a b\"@x.fr",
            "\"q\"@x.fr",
            "a b@x.fr",
            "a@x.fr, b@x.fr",
        ] {
            let e = valid_attendees(&[bad.to_string()]).expect_err(bad);
            assert!(e.contains("not a valid address"), "{bad}: {e}");
        }
        assert!(valid_attendees(&["first.last+tag@x.fr".to_string()]).is_ok());
    }

    #[test]
    fn create_event_has_no_attendees_in_its_schema_or_its_note() {
        let t = tools();
        let ce = t.iter().find(|t| t.name == "create_event").expect("create_event");
        assert!(
            !ce.schema(false)["properties"]
                .as_object()
                .expect("props")
                .contains_key("attendees")
        );
        assert!(ce.description.contains("use invite"));
        let note = attendees_note(&Args(&json!({"attendees": ["x@y.fr"]})));
        for brand in ["Google", "iCloud", "Nextcloud"] {
            assert!(!note.contains(brand) && !ce.description.contains(brand));
        }
    }
    #[test]
    fn a_deleted_event_leaves_a_sealed_copy_and_a_copy_that_cannot_be_written_keeps_the_event() {
        let ev = json!({"id": "e1", "subject": "Dentist with Bob Example"}).to_string();
        let ok_answers = |ev: &str| {
            vec![
                (200, ev.to_string()),
                (200, r#"{"name":"Work"}"#.to_string()),
                (204, String::new()),
            ]
        };
        let tokens_answer = || (200, r#"{"access_token":"at","expires_in":3600}"#.to_string());
        let dir = std::env::temp_dir().join(format!("mailcp-calbk-{}", crate::util::token()));
        std::fs::create_dir_all(&dir).expect("dir");

        // A folder that works: the event is deleted and the copy is sealed.
        let mut answers = vec![tokens_answer()];
        answers.extend(ok_answers(&ev));
        let (base, seen) = crate::testutil::fake_server(answers);
        let mut mb = Mailbox::for_graph_test(crate::testutil::graph_on(&base, &format!("{base}/token")));
        mb.backups = dir.join("ann").join("t");
        let out = delete_event(&mb, &Args(&json!({"uid": "e1"}))).expect("deleted");
        assert!(out.to_string().contains("A copy was kept"));
        assert!(seen.lock().expect("seen").iter().any(|r| r.starts_with("DELETE ")));
        let files: Vec<_> = std::fs::read_dir(&mb.backups).expect("dir").flatten().collect();
        assert_eq!(files.len(), 1);
        let raw = std::fs::read_to_string(files[0].path()).expect("copy");
        assert!(raw.starts_with("enc:v2:") && !raw.contains("Dentist") && !raw.contains("Bob"));
        let key = mb.backup_key.expect("key");
        assert!(
            crate::backups::show(&files[0].path(), &key)
                .expect("shown")
                .contains("Dentist with Bob Example")
        );

        // A folder that cannot be written: no copy, so no deletion (the DELETE is never sent).
        let blocked = dir.join("file");
        std::fs::write(&blocked, "x").expect("file");
        let mut answers = vec![tokens_answer()];
        answers.extend(ok_answers(&ev));
        let (base, seen) = crate::testutil::fake_server(answers);
        let mut mb = Mailbox::for_graph_test(crate::testutil::graph_on(&base, &format!("{base}/token")));
        mb.backups = blocked.join("ann").join("t");
        let e = delete_event(&mb, &Args(&json!({"uid": "e1"}))).expect_err("refused");
        assert!(e.contains("safety copy") && e.contains("nothing was changed"), "{e}");
        assert!(!seen.lock().expect("seen").iter().any(|r| r.starts_with("DELETE ")));
        let _ = std::fs::remove_dir_all(dir);
    }
}
