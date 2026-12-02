//! Task tools (CalDAV VTODO): list, create, complete and delete tasks.

use super::calendar::parse_when;
use super::{Args, Kind, Mailbox, Tool, opt, req};
use crate::auth::Provider;
use crate::dav::{self, calendar_query};
use crate::graph;
use crate::util::{self, Res, escape_text, fields, fold_all, unfold};
use chrono::Utc;
use serde_json::{Value, json};

pub fn tools() -> Vec<Tool> {
    use Kind::*;
    macro_rules! tool {
        ($name:literal, $kind:expr, $desc:literal, [$($p:expr),*], $f:expr) => {
            Tool { name: $name, area: "calendar", kind: $kind, description: $desc, params: vec![$($p),*], run: $f }
        };
    }
    vec![
        tool!(
            "list_tasks",
            Read,
            "List the tasks (calendar named Tasks): title, due date, status, uid.",
            [opt("completed", "boolean", "Include completed tasks")],
            list_tasks
        ),
        tool!(
            "create_task",
            Write,
            "Create a task. due is YYYY-MM-DD or YYYY-MM-DDTHH:MM in the mailbox's time zone, optional.",
            [
                req("title", "string", "Title"),
                opt("due", "string", "Due date"),
                opt("description", "string", "Description"),
                opt("reminder_minutes", "integer", "Reminder before the due time")
            ],
            create_task
        ),
        tool!(
            "complete_task",
            Write,
            "Mark a task completed, or reopen it with completed=false.",
            [
                req("uid", "string", "The uid from list_tasks"),
                opt("completed", "boolean", "false to reopen")
            ],
            complete_task
        ),
        tool!(
            "delete_task",
            Write,
            "Delete a task. A copy is kept on the server running this program.",
            [req("uid", "string", "The uid from list_tasks")],
            delete_task
        ),
    ]
}

/// Where the tasks of this mailbox are: not on Google over CalDAV.
fn guard(mb: &Mailbox) -> Res<()> {
    if mb.provider == Some(Provider::Google) {
        return Err("tasks are not available for a Google mailbox: Google Calendar does not offer tasks (VTODO) over CalDAV, and Google Tasks has no CalDAV access".into());
    }
    Ok(())
}

/// (list id, task) of every task of every Microsoft To Do list.
fn graph_tasks(g: &graph::Graph) -> Res<Vec<(String, serde_json::Value)>> {
    let mut out = Vec::new();
    for (id, _, _) in g.task_lists()? {
        out.extend(g.tasks(&id)?.into_iter().map(|t| (id.clone(), t)));
    }
    Ok(out)
}

fn graph_default_list(g: &graph::Graph) -> Res<String> {
    let lists = g.task_lists()?;
    lists
        .iter()
        .find(|l| l.2)
        .or(lists.first())
        .map(|l| l.0.clone())
        .ok_or_else(|| "no task list was found".to_string())
}

fn task_list(mb: &Mailbox) -> Res<(String, String)> {
    mb.dav
        .calendars()?
        .into_iter()
        .find(|(_, n)| ["tasks", "tâches", "taches"].contains(&n.trim().to_lowercase().as_str()))
        .ok_or_else(|| "no calendar named Tasks was found".to_string())
}

/// (href, unfolded ics, etag) of every task.
fn all_tasks(mb: &Mailbox) -> Res<Vec<(String, String, Option<String>)>> {
    let (href, _) = task_list(mb)?;
    Ok(mb
        .dav
        .objects(&href, &calendar_query("VTODO", None, false, true))?
        .into_iter()
        .filter_map(|i| i.data.map(|d| (i.href, unfold(&d), i.etag)))
        .collect())
}

fn find(mb: &Mailbox, uid: &str) -> Res<(String, String, Option<String>)> {
    all_tasks(mb)?
        .into_iter()
        .find(|(_, ics, _)| fields(ics, "UID").first().is_some_and(|u| u.trim() == uid))
        .ok_or_else(|| format!("task not found: {uid}"))
}

fn due_text(ics: &str, mb: &Mailbox) -> String {
    util::field_raw(ics, "DUE")
        .and_then(|(p, v)| super::calendar::ical_date(&p, &v, mb.tz))
        .map(|(d, all)| {
            if all {
                d.format("%Y-%m-%d").to_string()
            } else {
                d.format("%Y-%m-%dT%H:%M").to_string()
            }
        })
        .unwrap_or_default()
}

fn sort_tasks(out: &mut [Value]) {
    out.sort_by(|x, y| {
        let key = |v: &Value| {
            (
                v["due"]
                    .as_str()
                    .filter(|s| !s.is_empty())
                    .unwrap_or("9999")
                    .to_string(),
                v["title"].as_str().unwrap_or("").to_string(),
            )
        };
        key(x).cmp(&key(y))
    });
}

fn list_tasks(mb: &Mailbox, a: &Args) -> Res<Value> {
    guard(mb)?;
    let completed = a.bool("completed").unwrap_or(false);
    if let Some(g) = &mb.graph {
        let mut out = Vec::new();
        let mut skipped = Vec::new();
        for (l, t) in graph_tasks(g)?
            .iter()
            .filter(|(_, t)| completed || graph::task_status(t) != "COMPLETED")
        {
            match graph::task_from_graph(t, l, mb.tz) {
                Ok(v) => out.push(v),
                Err(reason) => {
                    skipped.push(json!({"id": format!("{l}~{}", t["id"].as_str().unwrap_or("")), "reason": reason}))
                }
            }
        }
        sort_tasks(&mut out);
        if !skipped.is_empty() {
            out.push(json!({"skipped": skipped}));
        }
        return Ok(Value::Array(out));
    }
    let mut out = Vec::new();
    for (_, ics, _) in all_tasks(mb)? {
        let status = fields(&ics, "STATUS")
            .into_iter()
            .next()
            .unwrap_or_else(|| "NEEDS-ACTION".into());
        if status == "COMPLETED" && !completed {
            continue;
        }
        out.push(json!({"uid": fields(&ics, "UID").into_iter().next().unwrap_or_default(),
                        "title": fields(&ics, "SUMMARY").into_iter().next().unwrap_or_default(),
                        "due": due_text(&ics, mb), "status": status,
                        "description": util::truncate(&fields(&ics, "DESCRIPTION").into_iter().next().unwrap_or_default(), 500)}));
    }
    sort_tasks(&mut out);
    Ok(Value::Array(out))
}

fn create_task(mb: &Mailbox, a: &Args) -> Res<Value> {
    guard(mb)?;
    let title = a.need("title")?;
    if let Some(g) = &mb.graph {
        let due = a
            .str("due")
            .map(|d| parse_when(d, mb.tz).map(|x| (x, d.len() <= 10)))
            .transpose()?;
        let body = graph::task_body(
            title,
            due.as_ref().map(|(d, date_only)| (d, *date_only)),
            a.or("description", ""),
            a.int("reminder_minutes"),
        )?;
        let list = graph_default_list(g)?;
        let made = g.create_task(&list, &body)?;
        let uid = format!("{list}~{}", made["id"].as_str().unwrap_or(""));
        return Ok(json!(format!("task created: {title} (uid {uid})")));
    }
    let (href, _) = task_list(mb)?;
    let uid = util::uuid4();
    let now = Utc::now().format("%Y%m%dT%H%M%SZ").to_string();
    let mut l = vec![
        "BEGIN:VCALENDAR".to_string(),
        "VERSION:2.0".into(),
        "PRODID:-//mailcp//EN".into(),
        "BEGIN:VTODO".into(),
        format!("UID:{uid}"),
        format!("DTSTAMP:{now}"),
        format!("CREATED:{now}"),
        format!("SUMMARY:{}", escape_text(title)),
        "STATUS:NEEDS-ACTION".into(),
    ];
    let due = a.str("due");
    if let Some(d) = due {
        if d.len() <= 10 {
            let day = parse_when(d, mb.tz)?;
            l.push(format!("DUE;VALUE=DATE:{}", day.format("%Y%m%d")));
        } else {
            l.push(format!(
                "DUE:{}",
                parse_when(d, mb.tz)?.with_timezone(&Utc).format("%Y%m%dT%H%M%SZ")
            ));
        }
    }
    if let Some(d) = a.str("description") {
        l.push(format!("DESCRIPTION:{}", escape_text(d)));
    }
    if let (Some(m), Some(_)) = (a.int("reminder_minutes"), due) {
        l.extend([
            "BEGIN:VALARM".into(),
            "ACTION:DISPLAY".into(),
            "DESCRIPTION:Reminder".into(),
            format!("TRIGGER;RELATED=END:-PT{m}M"),
            "END:VALARM".into(),
        ]);
    }
    l.extend(["END:VTODO".to_string(), "END:VCALENDAR".into()]);
    mb.dav.put(
        &format!("{}/{uid}.ics", href.trim_end_matches('/')),
        &fold_all(&l),
        "text/calendar; charset=utf-8",
        None,
        true,
    )?;
    Ok(json!(format!("task created: {title} (uid {uid})")))
}

fn complete_task(mb: &Mailbox, a: &Args) -> Res<Value> {
    guard(mb)?;
    let uid = a.need("uid")?;
    let done = a.bool("completed").unwrap_or(true);
    if let Some(g) = &mb.graph {
        let (list, id) = graph::split_task_uid(uid).ok_or("`uid` must be the uid given by list_tasks")?;
        mb.backup(&format!("task-{id}.json"), &json!({"list": list, "id": id}).to_string());
        let status = if done { "completed" } else { "notStarted" };
        g.patch_task(list, id, &json!({"status": status}))?;
        return Ok(json!(if done { "task completed" } else { "task reopened" }));
    }
    let (href, ics, etag) = find(mb, uid)?;
    mb.backup(&format!("task-{uid}.ics"), &ics);
    let now = Utc::now().format("%Y%m%dT%H%M%SZ").to_string();
    let mut lines: Vec<String> = ics
        .split('\n')
        .filter(|l| !l.is_empty())
        .filter(|l| {
            let n = l.split([';', ':']).next().unwrap_or("").to_ascii_uppercase();
            !["STATUS", "COMPLETED", "PERCENT-COMPLETE", "LAST-MODIFIED"].contains(&n.as_str())
        })
        .map(str::to_string)
        .collect();
    let mut add = if done {
        vec![
            "STATUS:COMPLETED".to_string(),
            format!("COMPLETED:{now}"),
            "PERCENT-COMPLETE:100".into(),
        ]
    } else {
        vec!["STATUS:NEEDS-ACTION".to_string()]
    };
    add.push(format!("LAST-MODIFIED:{now}"));
    let end = lines
        .iter()
        .rposition(|l| l.to_uppercase().starts_with("END:VTODO"))
        .ok_or("the task is damaged")?;
    lines.splice(end..end, add);
    mb.dav.put(
        &href,
        &fold_all(&lines),
        "text/calendar; charset=utf-8",
        etag.as_deref(),
        false,
    )?;
    Ok(json!(if done { "task completed" } else { "task reopened" }))
}

fn delete_task(mb: &Mailbox, a: &Args) -> Res<Value> {
    guard(mb)?;
    let uid = a.need("uid")?;
    if let Some(g) = &mb.graph {
        let (list, id) = graph::split_task_uid(uid).ok_or("`uid` must be the uid given by list_tasks")?;
        // The task is read first: a copy is kept, and a wrong uid is an error and not a silent success.
        let task = g
            .tasks(list)?
            .into_iter()
            .find(|t| t["id"].as_str() == Some(id))
            .ok_or_else(|| format!("task not found: {uid}"))?;
        mb.backup(&format!("task-{id}.json"), &task.to_string());
        g.delete_task(list, id)?;
        return Ok(json!("task deleted. A copy was kept."));
    }
    let (href, ics, etag) = find(mb, uid)?;
    mb.backup(&format!("task-{uid}.ics"), &ics);
    mb.dav.delete(&href, etag.as_deref())?;
    Ok(json!("task deleted. A copy was kept."))
}

#[allow(dead_code)]
fn _ns() -> &'static str {
    dav::NS_CAL
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_task_in_an_unknown_zone_is_skipped_and_reported_and_the_others_are_listed() {
        let (tokens, _) =
            crate::testutil::fake_server(vec![(200, r#"{"access_token":"at","expires_in":3600}"#.into())]);
        let lists = r#"{"value":[{"id":"L1","displayName":"Tasks","wellknownListName":"defaultList"}]}"#.to_string();
        let tasks = json!({"value": [
            {"id": "ok", "title": "Fine", "status": "notStarted"},
            {"id": "bad", "title": "Odd", "status": "notStarted",
             "dueDateTime": {"dateTime": "2026-12-05T10:00:00.0000000", "timeZone": "Mars Standard Time"}}
        ]})
        .to_string();
        let (base, _) = crate::testutil::fake_server(vec![(200, lists), (200, tasks)]);
        let mb = Mailbox::for_graph_test(crate::testutil::graph_on(&base, &format!("{tokens}/token")));
        let out = list_tasks(&mb, &Args(&json!({}))).expect("listed");
        let all = out.as_array().expect("array");
        assert_eq!(all[0]["title"], "Fine");
        let last = all.last().expect("last");
        assert_eq!(last["skipped"][0]["id"], "L1~bad");
        assert!(last["skipped"][0]["reason"].as_str().unwrap_or("").contains("Mars"));
        assert_eq!(all.len(), 2);
    }
}
