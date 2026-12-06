//! Calendar subscriptions: a calendar published at an https address (an iCalendar feed), read only. The feed is fetched
//! with the client of the program, with a time limit and a size limit, kept for a few minutes, and read for the events
//! that matter: DTSTART, DTEND, SUMMARY, LOCATION, whole days, TZID (IANA or Windows names), and the repeats that are
//! simple (daily or weekly, with COUNT or UNTIL, EXDATE and changed occurrences). A repeat of another kind gives its
//! first event only.

use crate::tools::calendar::{Event, blocks, ical_date, without_alarms, zone_of};
use crate::util::{self, Res, fields, unfold};
use chrono::{DateTime, Datelike, Duration, NaiveDateTime, NaiveTime, TimeZone, Utc};
use chrono_tz::Tz;
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration as Wait, Instant};

/// The biggest feed read: more is an error, not a cut.
pub const MAX_BYTES: usize = 5 * 1024 * 1024;
const TIMEOUT: Wait = Wait::from_secs(20);
/// How long a fetched feed is reused.
const CACHE_FOR: Wait = Wait::from_secs(300);
const CACHE_MAX: usize = 32;
const REDIRECTS: usize = 3;
/// Repeats looked at for one event, so that a feed cannot keep the program busy.
const MAX_STEPS: usize = 20_000;

/// A subscription: its name (what the calendar is called in the tools) and its address.
#[derive(Clone, Debug)]
pub struct Source {
    pub name: String,
    pub url: String,
}

/// The address to keep for what a person typed: `webcal://` is read as `https://`; anything else but https is refused,
/// and so is an address that leads to this machine or a private network (the program would read it for anyone who can
/// use the page).
pub fn normalize_url(input: &str) -> Res<String> {
    let t = input.trim();
    let t = match t.get(..9) {
        Some(p) if p.eq_ignore_ascii_case("webcal://") => format!("https://{}", &t[9..]),
        _ => t.to_string(),
    };
    let t = match t.get(..8) {
        Some(p) if p.eq_ignore_ascii_case("https://") => format!("https://{}", &t[8..]),
        _ => t,
    };
    if t.len() > 2000 || t.contains(|c: char| c.is_control() || c == ' ') {
        return Err("the address is not usable".into());
    }
    let Some(rest) = t.strip_prefix("https://") else {
        return Err("the address must start with https:// or webcal://".into());
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return Err("the address must be like https://host/path".into());
    }
    let host = match authority.rsplit_once(':') {
        Some((h, p)) if p.chars().all(|c| c.is_ascii_digit()) => h,
        _ => authority,
    };
    let host = host.trim_start_matches('[').trim_end_matches(']').to_ascii_lowercase();
    if internal_host(&host) {
        return Err("the address leads to a private network or to this machine".into());
    }
    Ok(t)
}

fn internal_host(host: &str) -> bool {
    if host == "localhost" || host.ends_with(".localhost") {
        return true;
    }
    for suffix in [".local", ".internal", ".localdomain", ".lan", ".home", ".ts.net"] {
        if host.ends_with(suffix) {
            return true;
        }
    }
    if !host.contains('.') && !host.contains(':') {
        // A name without a dot is a machine of a local network.
        return true;
    }
    match host.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(a)) => {
            let o = a.octets();
            a.is_loopback()
                || a.is_private()
                || a.is_link_local()
                || a.is_unspecified()
                || a.is_broadcast()
                || o[0] == 0
                || (o[0] == 100 && (64..128).contains(&o[1]))
        }
        Ok(std::net::IpAddr::V6(a)) => {
            let s = a.segments();
            a.is_loopback()
                || a.is_unspecified()
                || (s[0] & 0xfe00) == 0xfc00
                || (s[0] & 0xffc0) == 0xfe80
                || a.to_ipv4_mapped().is_some()
        }
        Err(_) => false,
    }
}

type Cache = Mutex<HashMap<String, (Instant, Arc<String>)>>;

fn cache() -> &'static Cache {
    static C: OnceLock<Cache> = OnceLock::new();
    C.get_or_init(|| Mutex::new(HashMap::new()))
}

/// The text of a feed: from the cache when it is younger than five minutes.
pub fn fetch(url: &str) -> Res<Arc<String>> {
    {
        let c = cache().lock().unwrap_or_else(|e| e.into_inner());
        if let Some((at, text)) = c.get(url)
            && at.elapsed() < CACHE_FOR
        {
            return Ok(text.clone());
        }
    }
    let text = Arc::new(download(url)?);
    let mut c = cache().lock().unwrap_or_else(|e| e.into_inner());
    if c.len() >= CACHE_MAX {
        c.retain(|_, (at, _)| at.elapsed() < CACHE_FOR);
    }
    if c.len() >= CACHE_MAX
        && let Some(oldest) = c.iter().min_by_key(|(_, (at, _))| *at).map(|(k, _)| k.clone())
    {
        c.remove(&oldest);
    }
    c.insert(url.to_string(), (Instant::now(), text.clone()));
    Ok(text)
}

/// Forgets what was kept for an address (it was just added or changed).
pub fn forget(url: &str) {
    cache().lock().unwrap_or_else(|e| e.into_inner()).remove(url);
}

fn download(first: &str) -> Res<String> {
    let mut url = first.to_string();
    for _ in 0..=REDIRECTS {
        let headers = [("Accept".to_string(), "text/calendar, text/plain;q=0.5".to_string())];
        let a = crate::httpc::request_capped(&url, &headers, TIMEOUT, MAX_BYTES)
            .map_err(|e| format!("the calendar cannot be read: {}", short(&e)))?;
        match a.status {
            200 => {
                let text = String::from_utf8_lossy(&a.body).into_owned();
                if !text.contains("BEGIN:VCALENDAR") {
                    return Err("the address does not give an iCalendar file".into());
                }
                return Ok(text);
            }
            301 | 302 | 303 | 307 | 308 => {
                let loc = a.header("location").ok_or("the calendar moved without saying where")?;
                // A relative address stays on the same host; an absolute one must be one we would accept.
                url = if loc.starts_with('/') {
                    let origin: String = url.splitn(4, '/').take(3).collect::<Vec<_>>().join("/");
                    format!("{origin}{loc}")
                } else if cfg!(test) && loc.starts_with("http://127.0.0.1") {
                    loc.to_string()
                } else {
                    normalize_url(loc)?
                };
            }
            s => return Err(format!("the calendar server answered {s}").into()),
        }
    }
    Err("too many redirections".into())
}

/// An error of the network client, without the address (it may hold a secret).
fn short(e: &str) -> String {
    util::truncate(e.split("http").next().unwrap_or(e).trim(), 120)
}

// ---- events ----

/// The events of a subscription that overlap [from, to], repeats expanded as far as they are simple.
pub fn events(src: &Source, from: DateTime<Utc>, to: DateTime<Utc>, tz: Tz) -> Res<Vec<Event>> {
    let text = fetch(&src.url)?;
    Ok(parse(&text, &src.name, from, to, tz))
}

/// A date of the feed as a local time in its own zone (UTC for a `Z` time, `tz` for a floating one).
struct Moment {
    zone: Tz,
    local: NaiveDateTime,
    all_day: bool,
}

fn moment(params: &str, value: &str, tz: Tz) -> Option<Moment> {
    let (at, all_day) = ical_date(params, value, tz)?;
    let v = value.trim();
    let zone = if all_day {
        tz
    } else if v.ends_with('Z') {
        Tz::UTC
    } else {
        params
            .split(';')
            .find_map(|p| p.strip_prefix("TZID="))
            .and_then(|z| zone_of(z.trim_matches('"')))
            .unwrap_or(tz)
    };
    let local = if all_day {
        at.date_naive().and_time(NaiveTime::MIN)
    } else {
        at.with_timezone(&zone).naive_local()
    };
    Some(Moment { zone, local, all_day })
}

fn at(zone: Tz, local: NaiveDateTime, tz: Tz) -> Option<DateTime<Tz>> {
    zone.from_local_datetime(&local)
        .earliest()
        .map(|d| d.with_timezone(&tz))
}

struct Rule {
    freq: String,
    interval: i64,
    count: Option<usize>,
    until: Option<String>,
    byday: Vec<u32>,
    /// A part this reader does not apply (BYMONTH, BYSETPOS…): the repeat is then not expanded.
    unsupported: bool,
}

fn rule(v: &str) -> Rule {
    let mut r = Rule {
        freq: String::new(),
        interval: 1,
        count: None,
        until: None,
        byday: vec![],
        unsupported: false,
    };
    for part in v.split(';') {
        let (k, val) = part.split_once('=').unwrap_or((part, ""));
        match k.to_ascii_uppercase().as_str() {
            "FREQ" => r.freq = val.to_ascii_uppercase(),
            "INTERVAL" => r.interval = val.parse().ok().filter(|n| *n >= 1).unwrap_or(1),
            "COUNT" => r.count = val.parse().ok(),
            "UNTIL" => r.until = Some(val.to_string()),
            "BYDAY" => {
                for d in val.split(',') {
                    // "2MO" (the second Monday) is not a plain weekday.
                    match d.trim().to_ascii_uppercase().as_str() {
                        "MO" => r.byday.push(0),
                        "TU" => r.byday.push(1),
                        "WE" => r.byday.push(2),
                        "TH" => r.byday.push(3),
                        "FR" => r.byday.push(4),
                        "SA" => r.byday.push(5),
                        "SU" => r.byday.push(6),
                        _ => r.unsupported = true,
                    }
                }
            }
            "WKST" => {}
            _ => r.unsupported = true,
        }
    }
    if !(r.freq == "DAILY" || r.freq == "WEEKLY") || (r.freq == "DAILY" && !r.byday.is_empty()) {
        r.unsupported = true;
    }
    r.byday.sort_unstable();
    r.byday.dedup();
    r
}

/// The properties of a block that may appear several times (EXDATE): each value with the parameters of its line.
fn many(block: &str, name: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for l in block.split('\n') {
        if util::prop_name(l) != name {
            continue;
        }
        if let Some((k, v)) = l.split_once(':') {
            let params = k.split_once(';').map(|(_, p)| p).unwrap_or("").to_string();
            for one in v.trim_end_matches('\r').split(',') {
                out.push((params.clone(), one.trim().to_string()));
            }
        }
    }
    out
}

/// A length like `PT1H30M`, `P1D`, `P1W`.
fn duration_of(v: &str) -> Option<Duration> {
    let v = v.trim().trim_start_matches('+');
    let rest = v.strip_prefix('P')?;
    let (date, time) = rest.split_once('T').unwrap_or((rest, ""));
    let mut total = Duration::zero();
    let mut num = String::new();
    for c in date.chars() {
        match c {
            '0'..='9' => num.push(c),
            'W' => total += Duration::weeks(num.parse().ok()?),
            'D' => total += Duration::days(num.parse().ok()?),
            _ => return None,
        }
        if !c.is_ascii_digit() {
            num.clear();
        }
    }
    for c in time.chars() {
        match c {
            '0'..='9' => num.push(c),
            'H' => total += Duration::hours(num.parse().ok()?),
            'M' => total += Duration::minutes(num.parse().ok()?),
            'S' => total += Duration::seconds(num.parse().ok()?),
            _ => return None,
        }
        if !c.is_ascii_digit() {
            num.clear();
        }
    }
    Some(total)
}

struct Base {
    uid: String,
    title: String,
    location: String,
    description: String,
    start: Moment,
    /// The length of one occurrence, whole days included (for them the end is exclusive here).
    length: Duration,
    rule: Option<Rule>,
    exdates: Vec<Moment>,
    recurrence_id: Option<Moment>,
}

fn read_base(block: &str, tz: Tz) -> Option<Base> {
    let b = without_alarms(block);
    let (p0, v0) = util::field_raw(&b, "DTSTART")?;
    let start = moment(&p0, &v0, tz)?;
    let length = if let Some((p, v)) = util::field_raw(&b, "DTEND") {
        let end = moment(&p, &v, tz)?;
        let (s, e) = (at(start.zone, start.local, Tz::UTC)?, at(end.zone, end.local, Tz::UTC)?);
        (e - s).max(Duration::zero())
    } else if let Some((_, v)) = util::field_raw(&b, "DURATION") {
        duration_of(&v).unwrap_or_else(Duration::zero)
    } else if start.all_day {
        Duration::days(1)
    } else {
        Duration::zero()
    };
    let first = |n: &str| fields(&b, n).into_iter().next().unwrap_or_default();
    Some(Base {
        uid: util::field_raw(&b, "UID")
            .map(|(_, v)| v.trim().to_string())
            .unwrap_or_default(),
        title: first("SUMMARY").trim().to_string(),
        location: first("LOCATION"),
        description: first("DESCRIPTION"),
        rule: util::field_raw(&b, "RRULE").map(|(_, v)| rule(&v)),
        exdates: many(&b, "EXDATE")
            .iter()
            .filter_map(|(p, v)| moment(p, v, tz))
            .collect(),
        recurrence_id: util::field_raw(&b, "RECURRENCE-ID").and_then(|(p, v)| moment(&p, &v, tz)),
        start,
        length,
    })
}

/// The local start of each occurrence of a repeat, in order, as far as `stop` says to go.
fn occurrences(base: &Base, r: &Rule, tz: Tz, until: Option<DateTime<Tz>>, stop: DateTime<Tz>) -> Vec<NaiveDateTime> {
    let mut out = Vec::new();
    let s = &base.start;
    let time = s.local.time();
    let push = |local: NaiveDateTime, out: &mut Vec<NaiveDateTime>| -> bool {
        // False: the series is over (count, until or past what is asked for).
        if r.count.is_some_and(|c| out.len() >= c) {
            return false;
        }
        // A time that does not exist (a clock change) is skipped by the caller, and counts.
        if let Some(when) = at(s.zone, local, tz)
            && (until.is_some_and(|u| when > u) || when >= stop)
        {
            return false;
        }
        out.push(local);
        true
    };
    let day0 = s.local.date();
    if r.freq == "DAILY" {
        for k in 0..MAX_STEPS as i64 {
            let Some(d) = day0.checked_add_signed(Duration::days(k * r.interval)) else {
                break;
            };
            if !push(d.and_time(time), &mut out) {
                break;
            }
        }
    } else {
        let days: Vec<u32> = if r.byday.is_empty() {
            vec![day0.weekday().num_days_from_monday()]
        } else {
            r.byday.clone()
        };
        let monday = day0 - Duration::days(day0.weekday().num_days_from_monday() as i64);
        'weeks: for w in 0..MAX_STEPS as i64 {
            for d in &days {
                let Some(day) = monday.checked_add_signed(Duration::days(w * 7 * r.interval + *d as i64)) else {
                    break 'weeks;
                };
                if day < day0 {
                    continue;
                }
                if !push(day.and_time(time), &mut out) {
                    break 'weeks;
                }
            }
        }
    }
    out
}

fn parse(text: &str, calendar: &str, from: DateTime<Utc>, to: DateTime<Utc>, tz: Tz) -> Vec<Event> {
    let ics = unfold(text);
    let bases: Vec<Base> = blocks(&ics, "VEVENT")
        .into_iter()
        .filter_map(|b| read_base(b, tz))
        .collect();
    // Changed occurrences of a repeat: the generated one at the same time is replaced by them.
    let replaced: HashSet<(String, NaiveDateTime)> = bases
        .iter()
        .filter_map(|b| b.recurrence_id.as_ref().map(|r| (b.uid.clone(), r.local)))
        .collect();
    let mut out = Vec::new();
    let to_tz = to.with_timezone(&tz);
    for b in &bases {
        let starts: Vec<NaiveDateTime> = match &b.rule {
            Some(r) if !r.unsupported && b.recurrence_id.is_none() => {
                let until = r.until.as_deref().and_then(|u| {
                    let (d, whole_day) = ical_date("", u, tz)?;
                    // A date without a time ends at the end of that day.
                    Some(if whole_day {
                        d + Duration::days(1) - Duration::seconds(1)
                    } else {
                        d
                    })
                });
                occurrences(b, r, tz, until, to_tz)
            }
            _ => vec![b.start.local],
        };
        for local in starts {
            if b.exdates
                .iter()
                .any(|x| x.local == local || (x.all_day && x.local.date() == local.date()))
                || (b.recurrence_id.is_none() && replaced.contains(&(b.uid.clone(), local)))
            {
                continue;
            }
            let Some(start) = at(b.start.zone, local, tz) else {
                continue;
            };
            let end_inst = start + b.length;
            if end_inst.with_timezone(&Utc) <= from && start.with_timezone(&Utc) < from {
                continue;
            }
            if start.with_timezone(&Utc) >= to {
                continue;
            }
            // The tools show the last day of a whole-day event, not the day after it.
            let end = if b.start.all_day && b.length >= Duration::days(1) {
                end_inst - Duration::days(1)
            } else {
                end_inst
            };
            out.push(Event {
                calendar: calendar.to_string(),
                title: b.title.clone(),
                start,
                end,
                all_day: b.start.all_day,
                location: b.location.clone(),
                uid: b.uid.clone(),
                description: b.description.clone(),
                created: String::new(),
                modified: String::new(),
            });
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::NaiveDate;

    fn ics(body: &str) -> String {
        format!("BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Example//EN\r\n{body}END:VCALENDAR\r\n")
    }

    fn day(s: &str) -> DateTime<Utc> {
        Utc.from_utc_datetime(
            &NaiveDate::parse_from_str(s, "%Y-%m-%d")
                .expect("date")
                .and_time(NaiveTime::MIN),
        )
    }

    fn read(text: &str, from: &str, to: &str) -> Vec<Event> {
        let mut v = parse(text, "Team", day(from), day(to), chrono_tz::Europe::Paris);
        v.sort_by_key(|e| e.start);
        v
    }

    fn titles(v: &[Event]) -> Vec<String> {
        v.iter()
            .map(|e| format!("{} {}", e.title, e.start.format("%m-%d %H:%M")))
            .collect()
    }

    #[test]
    fn addresses_are_https_webcal_is_read_as_https_and_private_networks_are_refused() {
        assert_eq!(
            normalize_url("webcal://calendar.example.com/ann/feed.ics?k=1").expect("webcal"),
            "https://calendar.example.com/ann/feed.ics?k=1"
        );
        assert_eq!(
            normalize_url(" HTTPS://calendar.example.com/a.ics ").expect("trim"),
            "https://calendar.example.com/a.ics"
        );
        for bad in [
            "http://calendar.example.com/a.ics",
            "ftp://calendar.example.com/a.ics",
            "https://user@calendar.example.com/a.ics",
            "https://localhost/a.ics",
            "https://127.0.0.1/a.ics",
            "https://10.1.2.3/a.ics",
            "https://192.168.0.5/a.ics",
            "https://169.254.169.254/latest",
            "https://100.100.1.1/a.ics",
            "https://[::1]/a.ics",
            "https://printer/a.ics",
            "https://nas.local/a.ics",
            "https://box.example.ts.net/a.ics",
            "https://calendar.example.com/a b.ics",
            "https:///a.ics",
            "",
        ] {
            assert!(normalize_url(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn simple_events_whole_days_and_zones() {
        let text = ics(
            "BEGIN:VEVENT\r\nUID:a1\r\nDTSTART:20261207T090000Z\r\nDTEND:20261207T100000Z\r\nSUMMARY:Standup\r\nLOCATION:Room 1\r\nEND:VEVENT\r\n\
             BEGIN:VEVENT\r\nUID:a2\r\nDTSTART;VALUE=DATE:20261208\r\nDTEND;VALUE=DATE:20261210\r\nSUMMARY:Offsite\r\nEND:VEVENT\r\n\
             BEGIN:VEVENT\r\nUID:a3\r\nDTSTART;TZID=America/New_York:20261209T090000\r\nDTEND;TZID=America/New_York:20261209T093000\r\nSUMMARY:Call\r\nEND:VEVENT\r\n\
             BEGIN:VEVENT\r\nUID:a4\r\nDTSTART;TZID=W. Europe Standard Time:20261210T140000\r\nDTEND;TZID=W. Europe Standard Time:20261210T150000\r\nSUMMARY:Windows zone\r\nEND:VEVENT\r\n\
             BEGIN:VEVENT\r\nUID:a5\r\nDTSTART:20270601T090000Z\r\nSUMMARY:Far away\r\nEND:VEVENT\r\n",
        );
        let v = read(&text, "2026-12-01", "2026-12-31");
        assert_eq!(
            titles(&v),
            [
                "Standup 12-07 10:00",
                "Offsite 12-08 00:00",
                "Call 12-09 15:00",
                "Windows zone 12-10 14:00"
            ]
        );
        assert_eq!(v[0].location, "Room 1");
        // Whole days: the end shown is the last day, as for the other calendars.
        assert!(v[1].all_day && v[1].end.format("%m-%d").to_string() == "12-09");
    }

    #[test]
    fn daily_and_weekly_repeats_with_count_until_exdate_and_a_moved_occurrence() {
        let text = ics(
            "BEGIN:VEVENT\r\nUID:d\r\nDTSTART;TZID=Europe/Paris:20261201T080000\r\nDTEND;TZID=Europe/Paris:20261201T083000\r\nRRULE:FREQ=DAILY;COUNT=3\r\nSUMMARY:Daily\r\nEND:VEVENT\r\n\
             BEGIN:VEVENT\r\nUID:w\r\nDTSTART;TZID=Europe/Paris:20261201T100000\r\nDTEND;TZID=Europe/Paris:20261201T110000\r\nRRULE:FREQ=WEEKLY;BYDAY=TU,TH;UNTIL=20261217T000000Z\r\nEXDATE;TZID=Europe/Paris:20261208T100000\r\nSUMMARY:Weekly\r\nEND:VEVENT\r\n\
             BEGIN:VEVENT\r\nUID:w\r\nRECURRENCE-ID;TZID=Europe/Paris:20261210T100000\r\nDTSTART;TZID=Europe/Paris:20261210T150000\r\nDTEND;TZID=Europe/Paris:20261210T160000\r\nSUMMARY:Weekly moved\r\nEND:VEVENT\r\n\
             BEGIN:VEVENT\r\nUID:m\r\nDTSTART:20261203T090000Z\r\nDTEND:20261203T100000Z\r\nRRULE:FREQ=MONTHLY;BYDAY=1TH\r\nSUMMARY:Monthly\r\nEND:VEVENT\r\n",
        );
        let v = read(&text, "2026-12-01", "2027-01-31");
        assert_eq!(
            titles(&v),
            [
                "Daily 12-01 08:00",
                "Weekly 12-01 10:00",
                "Daily 12-02 08:00",
                "Daily 12-03 08:00",
                "Weekly 12-03 10:00",
                // The month rule is not applied: the first event only.
                "Monthly 12-03 10:00",
                // 12-08 is an EXDATE; 12-10 moved to the afternoon.
                "Weekly moved 12-10 15:00",
                // UNTIL is 12-17 00:00 UTC: the 12-17 occurrence is after it.
                "Weekly 12-15 10:00",
            ]
        );
    }

    #[test]
    fn a_repeat_keeps_the_local_time_across_a_clock_change_and_stops_at_the_window() {
        // Paris leaves summer time on 2026-10-25: 09:00 local stays 09:00 local.
        let text = ics(
            "BEGIN:VEVENT\r\nUID:x\r\nDTSTART;TZID=Europe/Paris:20261019T090000\r\nDTEND;TZID=Europe/Paris:20261019T100000\r\nRRULE:FREQ=WEEKLY\r\nSUMMARY:Weekly\r\nEND:VEVENT\r\n",
        );
        let v = read(&text, "2026-10-20", "2026-11-04");
        assert_eq!(titles(&v), ["Weekly 10-26 09:00", "Weekly 11-02 09:00"]);
        let utc_hours: Vec<_> = v
            .iter()
            .map(|e| e.start.with_timezone(&Utc).format("%H").to_string())
            .collect();
        assert_eq!(utc_hours, ["08", "08"]);
        // An endless repeat does not run away: a far window is still answered.
        let v = read(&text, "2036-01-01", "2036-01-15");
        assert_eq!(v.len(), 2);
    }

    #[test]
    fn a_broken_event_is_left_out_and_the_rest_is_read() {
        let text = ics("BEGIN:VEVENT\r\nUID:bad\r\nSUMMARY:No start\r\nEND:VEVENT\r\n\
             BEGIN:VEVENT\r\nUID:ok\r\nDTSTART:20261207T090000Z\r\nSUMMARY:Fine\r\nEND:VEVENT\r\n");
        assert_eq!(titles(&read(&text, "2026-12-01", "2026-12-31")), ["Fine 12-07 10:00"]);
    }

    #[test]
    fn a_feed_is_fetched_once_within_the_cache_time_and_big_or_foreign_answers_are_refused() {
        let feed = ics("BEGIN:VEVENT\r\nUID:a\r\nDTSTART:20261207T090000Z\r\nSUMMARY:Standup\r\nEND:VEVENT\r\n");
        let big = format!("BEGIN:VCALENDAR\r\n{}", "X".repeat(MAX_BYTES + 10));
        let (base, seen) = crate::testutil::fake_server_with(|_| {
            vec![
                (200, feed.clone()),
                (200, "<html>not a calendar</html>".to_string()),
                (200, big.clone()),
                (404, String::new()),
            ]
        });
        let url = format!("{base}/ann/feed.ics");
        let src = Source {
            name: "Team".into(),
            url: url.clone(),
        };
        let (from, to) = (day("2026-12-01"), day("2026-12-31"));
        let tz = chrono_tz::Europe::Paris;
        assert_eq!(events(&src, from, to, tz).expect("first").len(), 1);
        // The second call is served from the cache: no new request.
        assert_eq!(events(&src, from, to, tz).expect("cached").len(), 1);
        assert_eq!(seen.lock().expect("seen").len(), 1);
        assert!(seen.lock().expect("seen")[0].contains("Accept: text/calendar"));
        for (path, want) in [("html", "iCalendar"), ("big", "too large"), ("gone", "404")] {
            let e = fetch(&format!("{base}/{path}.ics")).expect_err(path);
            assert!(e.contains(want), "{path}: {e}");
            assert!(
                !e.contains("127.0.0.1"),
                "the address is not repeated in the error: {e}"
            );
        }
        forget(&url);
    }
}
