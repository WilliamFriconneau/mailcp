#!/usr/bin/env python3
"""End-to-end test against real mail and calendar servers, in containers of this test only.

It starts GreenMail (IMAP/SMTP over TLS) and Radicale (CalDAV/CardDAV over TLS) as containers named
`mailcp-e2e-<kind>-<random suffix>` (a new suffix at every run, so that two runs can go on at the same time), labelled
`mailcp-e2e=1`, limited to 2 CPUs, with a throw-away certificate authority. It starts mailCP
on loopback with a password account on them (MAILCP_EXTRA_CA trusts that authority), then calls EVERY MCP tool once
over JSON-RPC and checks the outcome on the servers themselves. The ports of the containers are chosen by docker. Containers
are stopped and removed by their own name only: never a filter, never the name of another run.
Nothing leaves the machine; the addresses are example.com.

    cargo build && python3 tests/e2e/servers.py [--bin target/debug/mailcp] [--dump-schemas]

Needs docker, openssl and Python 3 (standard library only).
"""

import argparse
import base64
import datetime
import email
import imaplib
import json
import os
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
# Names unique to this run: a second run on the same machine must not stop or remove the containers of this one.
RUN = uuid.uuid4().hex[:8]
MAIL = f"mailcp-e2e-mail-{RUN}"
DAV = f"mailcp-e2e-dav-{RUN}"
LABEL = "mailcp-e2e=1"
PW = "secret"
failures = []


_handed_out = set()


def free_port():
    """A port the system found free, never the same twice in this run (for what mailCP itself listens on)."""
    while True:
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
        if port not in _handed_out:
            _handed_out.add(port)
            return port


def published(name, port):
    """The host port docker chose for `port` of the container `name` (published with `-p 127.0.0.1::<port>`)."""
    out = sh(["docker", "port", name, f"{port}/tcp"]).split()[0]
    return int(out.rsplit(":", 1)[1])


def sh(cmd, **kw):
    return subprocess.run(cmd, check=True, capture_output=True, text=True, **kw).stdout


def check(cond, what, detail=None):
    print(("  ok    " if cond else "  FAIL  ") + what)
    if not cond:
        failures.append(what)
        if detail:
            print("        " + str(detail)[:600])


def make_certs(d):
    run = lambda *a: subprocess.run(a, check=True, capture_output=True, cwd=d)
    run("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "ca.key", "-out", "ca.pem", "-days", "2",
        "-subj", "/CN=mailcp e2e CA", "-addext", "basicConstraints=critical,CA:TRUE",
        "-addext", "keyUsage=critical,keyCertSign", "-addext", "subjectKeyIdentifier=hash")
    run("openssl", "req", "-newkey", "rsa:2048", "-nodes", "-keyout", "key.pem", "-out", "srv.csr", "-subj", "/CN=127.0.0.1")
    with open(os.path.join(d, "ext.cnf"), "w") as f:
        f.write("subjectAltName=IP:127.0.0.1,DNS:localhost\nbasicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\n"
                "authorityKeyIdentifier=keyid\nsubjectKeyIdentifier=hash\n")
    run("openssl", "x509", "-req", "-in", "srv.csr", "-CA", "ca.pem", "-CAkey", "ca.key", "-CAcreateserial", "-out",
        "cert.pem", "-days", "2", "-extfile", "ext.cnf")
    run("openssl", "pkcs12", "-export", "-out", "keystore.p12", "-inkey", "key.pem", "-in", "cert.pem", "-name",
        "greenmail", "-passout", "pass:changeit")
    for n in os.listdir(d):
        os.chmod(os.path.join(d, n), 0o644)


def remove_containers():
    # By name only, and only the names of this run: never a filter that could match someone else's container.
    for name in (MAIL, DAV):
        subprocess.run(["docker", "rm", "-f", name], capture_output=True)


class Dav:
    def __init__(self, port, ctx, user):
        self.base = f"https://127.0.0.1:{port}"
        self.ctx = ctx
        self.auth = "Basic " + base64.b64encode(f"{user}:{PW}".encode()).decode()
        self.user = user

    def req(self, method, path, body=None, headers=None):
        h = {"Authorization": self.auth, **(headers or {})}
        r = urllib.request.Request(self.base + path, data=body.encode() if isinstance(body, str) else body, method=method, headers=h)
        try:
            with urllib.request.urlopen(r, context=self.ctx, timeout=20) as resp:
                return resp.status, resp.read().decode()
        except urllib.error.HTTPError as e:
            return e.code, e.read().decode()


class Mcp:
    def __init__(self, url, key):
        self.url, self.key, self.n = url, key, 0

    def rpc(self, method, params=None):
        self.n += 1
        body = json.dumps({"jsonrpc": "2.0", "id": self.n, "method": method, "params": params or {}})
        r = urllib.request.Request(self.url, data=body.encode(), headers={"Authorization": f"Bearer {self.key}", "Content-Type": "application/json"})
        with urllib.request.urlopen(r, timeout=120) as resp:
            return json.loads(resp.read())

    def call(self, _tool, **args):
        out = self.rpc("tools/call", {"name": _tool, "arguments": args})["result"]
        text = out["content"][0]["text"]
        return out["isError"], text


def imap_box(port, ctx, user):
    m = imaplib.IMAP4_SSL("127.0.0.1", port, ssl_context=ctx)
    m.login(user, PW)
    return m


def count(m, folder="INBOX", search="ALL"):
    typ, _ = m.select(f'"{folder}"', readonly=True)
    if typ != "OK":
        return 0
    typ, data = m.search(None, search)
    n = len(data[0].split()) if data and data[0] else 0
    m.close()
    return n


def wait_for(fn, what, tries=60, delay=1.0):
    for _ in range(tries):
        try:
            if fn():
                return
        except Exception:
            pass
        time.sleep(delay)
    raise RuntimeError(f"timeout: {what}")


def jload(text):
    try:
        return json.loads(text)
    except ValueError:
        return None


def deliver_to_ann(smtps, ctx, subject, body, attach=None):
    """Mail from bob to ann, through the SMTP server of the test (the way a correspondent would)."""
    import smtplib
    from email.message import EmailMessage
    m = EmailMessage()
    m["From"], m["To"], m["Subject"] = "bob@example.com", "ann@example.com", subject
    m.set_content(body)
    if attach:
        m.add_attachment(attach[1], maintype="application", subtype="octet-stream", filename=attach[0])
    with smtplib.SMTP_SSL("127.0.0.1", smtps, context=ctx) as s:
        s.login("bob@example.com", PW)
        s.send_message(m)


def scenario(call, check, ann, bob, dav, imaps, smtps, ctx):
    verbose = os.environ.get("E2E_VERBOSE")

    def run(_tool, _expect_ok=True, **a):
        err, text = call(_tool, **a)
        if verbose:
            print(f"    {_tool} -> {'ERR ' if err else ''}{text[:300]!r}")
        if _expect_ok:
            check(not err, f"{_tool} answers without an error", text)
        return err, text

    def wait_count(box, folder, n, search="ALL", tries=15):
        for _ in range(tries):
            if count(box, folder, search) >= n:
                return True
            time.sleep(0.5)
        return count(box, folder, search) >= n

    def uid_of(subject, folder="INBOX"):
        err, text = call("search_mails", subject=subject, folder=folder, account="home")
        data = (jload(text) or {}).get("mails", [])
        rows = [r for r in data if isinstance(r, dict) and subject in r.get("subject", "")]
        return str(rows[0]["id"]) if rows else None

    print("account and folders")
    err, text = run("list_accounts")
    check("Home" in text, "list_accounts names the mailbox")
    err, text = run("list_folders")
    check("INBOX" in text, "list_folders shows INBOX")
    run("mailbox_quota", _expect_ok=False)

    print("mail: send, once per key")
    key = str(uuid.uuid4())
    sendargs = dict(to="bob@example.com", subject="e2e hello", body="Hello Bob.", idempotency_key=key)
    err, text = run("send_mail", **sendargs)
    check(wait_count(bob, "INBOX", 1), "send_mail: bob received the mail", count(bob))
    err, text = call("send_mail", **sendargs)
    check(not err and "nothing was sent again" in text, "the same key again sends nothing", text)
    time.sleep(1)
    check(count(bob, "INBOX") == 1, "bob has exactly one mail after the repeated call", count(bob))
    check(count(ann, "Sent") == 1, "one copy in Sent", count(ann, "Sent"))
    err, text = call("send_mail", to="bob@example.com", subject="e2e hello", body="Hello Bob.", idempotency_key=str(uuid.uuid4()))
    check(wait_count(bob, "INBOX", 2), "another key is another mail")

    print("mail: read, sort")
    deliver_to_ann(smtps, ctx, "e2e from bob", "Can we meet tomorrow?", ("note.bin", b"attachment-data"))
    deliver_to_ann(smtps, ctx, "e2e second", "Second.")
    deliver_to_ann(smtps, ctx, "e2e third", "Third.")
    check(wait_count(ann, "INBOX", 3), "ann received the three mails")
    run("list_mails", days=7)
    run("search_mails", text="meet")
    uid = uid_of("e2e from bob")
    check(uid is not None, "search_mails finds the mail", None)
    err, text = run("read_mail", uid=uid)
    check("Can we meet tomorrow" in text, "read_mail gives the text")
    err, text = run("get_attachments", uid=uid)
    check("note.bin" in text, "get_attachments lists the file")
    run("mark_mail", uid=uid, read=True, flagged=True)
    check(count(ann, "INBOX", "FLAGGED") == 1 and count(ann, "INBOX", "SEEN") >= 1, "mark_mail: flagged and seen on the server")
    run("tag_mail", uid=uid, label="project")
    run("create_folder", name="E2E")
    run("rename_folder", **{"from": "E2E", "to": "E2E2"})
    check(any(b'"E2E2"' in f or b"E2E2" in f for f in ann.list()[1]), "the folder was renamed on the server")
    uid2, uid3 = uid_of("e2e second"), uid_of("e2e third")
    run("move_mail", uid=uid2, to="E2E2")
    check(count(ann, "E2E2") == 1, "move_mail: the mail is in the new folder")
    run("archive_mail", uid=uid3)
    check(any(count(ann, f) == 1 for f in ("Archive",)), "archive_mail: the mail is in Archive")
    run("mark_folder_read", folder="E2E2")
    moved = uid_of("e2e second", "E2E2")
    check(moved is not None, "the moved mail is found in the new folder")
    run("trash_mail", uid=moved, folder="E2E2")
    check(count(ann, "E2E2") == 0, "trash_mail: the folder is empty again")
    run("delete_folder", name="E2E2")
    run("list_folders")

    print("mail: draft, send_draft once")
    run("create_draft", to="bob@example.com", subject="e2e draft", body="A draft.")
    check(wait_count(ann, "Drafts", 1), "create_draft: the draft is in Drafts")
    check(count(bob, "INBOX") == 2, "a draft sends nothing")
    duid = uid_of("e2e draft", "Drafts")
    err, text = run("send_draft", uid=duid)
    check(wait_count(bob, "INBOX", 3), "send_draft: bob received it")
    check(count(ann, "Drafts") == 0, "send_draft: the draft is gone from Drafts")
    err, text = call("send_draft", uid=duid)
    check("nothing was sent again" in text, "the same draft is not sent twice", text)
    time.sleep(1)
    check(count(bob, "INBOX") == 3, "bob still has three mails")

    print("mail: reply, forward")
    run("reply_mail", uid=uid, body="Yes, tomorrow works.", idempotency_key=str(uuid.uuid4()))
    check(wait_count(bob, "INBOX", 4, 'SUBJECT "Re: e2e from bob"') or count(bob, "INBOX", 'SUBJECT "e2e from bob"') >= 1, "reply_mail: bob received the reply")
    run("forward_mail", uid=uid, to="bob@example.com", comment="FYI", idempotency_key=str(uuid.uuid4()))
    check(wait_count(bob, "INBOX", 1, 'SUBJECT "Fwd"'), "forward_mail: bob received it")
    check(count(bob, "INBOX") == 5, "bob has five mails in all", count(bob))

    print("calendar")
    run("calendars")
    day = (time.strftime("%Y-%m-%d", time.localtime(time.time() + 86400)))
    err, text = run("create_event", title="e2e meeting", start=f"{day}T10:00", end=f"{day}T11:00", location="Room 1")
    before = count(bob, "INBOX")
    err, text = call("create_event", title="e2e with guests", start=f"{day}T14:00", end=f"{day}T15:00", attendees=["bob@example.com"])
    time.sleep(1.5)
    check(not err and count(bob, "INBOX") == before, "an event with guests sends no invitation", text)
    err, text = run("list_events", days=5, details=True)
    events = jload(text) or []
    ev = next((e for e in events if isinstance(e, dict) and e.get("title") == "e2e meeting"), None)
    check(ev is not None, "list_events shows the new event")
    guests = next((e for e in events if isinstance(e, dict) and e.get("title") == "e2e with guests"), None)
    s, body = dav.req("GET", "/ann@example.com/calendar/" + (guests["uid"] if guests else "x") + ".ics")
    check(s == 200 and "ATTENDEE" not in body, "the stored event has no attendee", body[:200])
    run("update_event", uid=ev["uid"], title="e2e meeting (moved)", location="Room 2")
    run("free_slots", days=3)
    run("invite", uid=ev["uid"], attendees=["bob@example.com"], idempotency_key=str(uuid.uuid4()))
    check(wait_count(bob, "INBOX", before + 1), "invite: one invitation reached bob, because it was asked for")
    run("delete_event", uid=ev["uid"])
    check(dav.req("GET", "/ann@example.com/calendar/" + ev["uid"] + ".ics")[0] == 404, "delete_event: the event is gone from the server")
    if guests:
        run("delete_event", uid=guests["uid"])

    print("tasks")
    run("create_task", title="e2e task", due=f"{day}")
    err, text = run("list_tasks")
    task = next((t for t in (jload(text) or []) if isinstance(t, dict) and "e2e task" in t.get("title", "")), None)
    check(task is not None, "list_tasks shows the task")
    run("complete_task", uid=task["uid"])
    run("delete_task", uid=task["uid"])

    print("contacts")
    soon = datetime.date.today() + datetime.timedelta(days=3)
    run("address_books")
    run("create_address_book", name="Second")
    run("create_contact", last_name="Martin", first_name="Alice", email="alice@example.com", phone="+33100000000",
        organization="Example", birthday=soon.strftime("1990-%m-%d"), groups=["Friends"])
    err, text = run("search_contacts", text="Martin")
    contact = next((c for c in (jload(text) or []) if isinstance(c, dict) and "ref" in c), None)
    check(contact is not None, "search_contacts finds the contact")
    ref = contact.get("ref") if contact else None
    s, card = dav.req("GET", ref)
    check(s == 200 and "Martin" in card and "alice@example.com" in card, "the card is stored on the CardDAV server", card[:200])
    run("list_contacts")
    err, text = run("birthdays", days=30)
    check("Alice" in text, "birthdays lists the contact", text)
    run("update_contact", ref=ref, add_note="met at the fair")
    run("list_groups")
    run("add_to_group", ref=ref, group="Team")
    run("remove_from_group", ref=ref, group="Team")
    run("rename_group", **{"from": "Friends", "to": "Buddies"})
    run("move_contact", ref=ref, to_book="Second")
    err, text = call("search_contacts", text="Martin")
    contact = next((c for c in (jload(text) or []) if isinstance(c, dict) and "ref" in c), None)
    check(contact is not None and contact.get("book") == "Second", "move_contact: the contact is in the other book")
    ref2 = contact.get("ref") if contact else ref
    run("delete_contact", ref=ref2)
    check(dav.req("GET", ref2)[0] == 404, "delete_contact: the card is gone from the server")


def extra(call, check, ann, bob, dav, imaps, smtps, ctx, dead_port):
    """Round 3: compact lists and cursors, batches, today, search across mailboxes, relations, a server that never answers."""
    import imaplib
    from email.utils import format_datetime

    def run(_tool, _expect_ok=True, **a):
        err, text = call(_tool, **a)
        if _expect_ok:
            check(not err, f"{_tool} answers without an error", text)
        return err, text

    def wait_count(box, folder, n, search="ALL", tries=20):
        for _ in range(tries):
            if count(box, folder, search) >= n:
                return True
            time.sleep(0.5)
        return count(box, folder, search) >= n

    def put(who, folder, sender, to, subject, body, age_hours=0, flags="", headers=None):
        from email.message import EmailMessage
        m = EmailMessage()
        m["From"], m["To"], m["Subject"] = sender, to, subject
        m["Date"] = format_datetime(datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(hours=age_hours))
        m["Message-ID"] = f"<{uuid.uuid4()}@example.com>"
        for k, v in (headers or {}).items():
            m[k] = v
        m.set_content(body)
        box = imap_box(imaps, ctx, f"{who}@example.com")  # a fresh connection: the server closes idle ones
        try:
            box.append(f'"{folder}"', flags, None, m.as_bytes())
        finally:
            box.logout()
        return m["Message-ID"]

    print("compact lists, cursor, read without quoted history")
    for i in range(5):
        put("ann", "INBOX", "bob@example.com", "ann@example.com", f"e2e page {i}", f"Body {i}\n\n> an old quoted line {i}\n")
    err, text = run("list_mails", days=7, limit=2, folder="INBOX")
    page = jload(text) or {}
    row = (page.get("mails") or [{}])[0]
    check(set(row) >= {"id", "date", "from", "subject", "preview"}, "a list row has id, date, from, subject, preview", row)
    check("to" not in row and "quoted" not in row.get("preview", ""), "a row stays short: no recipients, no quoted text", row)
    check(len(page.get("mails", [])) == 2 and page.get("next") and "cursor=" in page.get("note", ""), "the page stops at the limit and gives a cursor", text[:200])
    seen, cursor, pages = [], None, 0
    while pages < 30:
        args = dict(days=7, limit=3, folder="INBOX")
        if cursor:
            args["cursor"] = cursor
        err, text = call("list_mails", **args)
        data = jload(text) or {}
        seen += [m["id"] for m in data.get("mails", [])]
        cursor = data.get("next")
        pages += 1
        if not cursor:
            break
    total = count(imap_box(imaps, ctx, "ann@example.com"), "INBOX")
    check(len(seen) == len(set(seen)) == total, "paging with the cursor reads every mail once", (len(seen), total))
    err, text = call("list_mails", cursor="not-a-cursor")
    check(err and "start again" in text, "a bad cursor is refused with what to do", text)
    uid = next(m["id"] for m in (jload(call("search_mails", subject="e2e page 0", account="home")[1]) or {}).get("mails", []))
    err, text = run("read_mail", uid=str(uid))
    check("Body 0" in text and "an old quoted line" not in text, "read_mail drops the quoted history", text)
    err, text = run("read_mail", uid=str(uid), full=True)
    check("an old quoted line 0" in text, "read_mail full=true keeps it", text)

    print("trash_mail on an id that does not exist")
    err, text = call("trash_mail", uid="999999")
    check(err and "not found" in text, "trash_mail: a clear error, not 'moved'", text)
    err, text = call("mark_mail", uid="999999", read=True)
    check(err and "not found" in text, "mark_mail on a missing id is an error too", text)

    print("batches")
    ids = []
    for i in range(4):
        put("ann", "INBOX", "bob@example.com", "ann@example.com", f"e2e batch {i}", "x")
    for i in range(4):
        ids.append(str(jload(call("search_mails", subject=f"e2e batch {i}", account="home")[1])["mails"][0]["id"]))
    err, text = run("mark_mail", uids=ids, read=True, flagged=True)
    res = jload(text) or {}
    check(len(res.get("results", [])) == 4 and res.get("failed") == 0, "mark_mail: one result per id", text[:300])
    flagged = count(imap_box(imaps, ctx, "ann@example.com"), "INBOX", 'FLAGGED SUBJECT "e2e batch"')
    check(flagged == 4, "all four mails are flagged on the server", flagged)
    run("create_folder", name="E2EB")
    err, text = run("move_mail", uids=ids[:2] + ["999998"], to="E2EB")
    res = jload(text) or {}
    oks = [r["ok"] for r in res.get("results", [])]
    check(oks == [True, True, False] and res.get("failed") == 1, "move_mail: two moved, the missing id reported on its own", text[:400])
    check("not found" in res["results"][2]["error"], "the failed id says why", res)
    check(count(imap_box(imaps, ctx, "ann@example.com"), "E2EB") == 2, "two mails are in the new folder on the server")
    trash_before = count(imap_box(imaps, ctx, "ann@example.com"), "Trash")
    err, text = run("trash_mail", uids=ids[2:])
    check(count(imap_box(imaps, ctx, "ann@example.com"), "Trash") == trash_before + 2, "trash_mail: both mails reached the Trash")
    err, text = run("tag_mail", uids=[str(jload(call("search_mails", subject="e2e page 1", account="home")[1])["mails"][0]["id"])], label="batch")
    check(jload(text)["results"][0]["ok"], "tag_mail takes a list too", text)
    run("archive_mail", uids=[str(i) for i in [jload(call("list_mails", folder="E2EB", account="home")[1])["mails"][0]["id"]]], folder="E2EB")

    print("search across the mailboxes")
    for who in ("ann", "bob"):
        put(who, "INBOX", "carol@example.com", f"{who}@example.com", "e2e needle", f"for {who}")
        time.sleep(1.1)
    err, text = run("search_mails", subject="e2e needle")
    data = jload(text) or {}
    boxes = [m.get("mailbox") for m in data.get("mails", [])]
    check(sorted(boxes) == ["home", "work"], "search_mails without account: both mailboxes, each marked", text[:300])
    dates = [m["date"] for m in data.get("mails", [])]
    check(dates == sorted(dates, reverse=True), "the merged list is sorted by date, newest first", dates)
    err, text = run("search_mails", subject="e2e needle", account="work")
    check([m.get("mailbox") for m in (jload(text) or {}).get("mails", [])] in (["work"], [None]), "with account: one mailbox only", text[:200])
    got, cursor = [], None
    for _ in range(6):
        args = dict(subject="e2e needle", limit=1)
        if cursor:
            args["cursor"] = cursor
        data = jload(call("search_mails", **args)[1]) or {}
        got += [(m["mailbox"], m["id"]) for m in data.get("mails", [])]
        cursor = data.get("next")
        if not cursor:
            break
    check(len(got) == 2 and len(set(got)) == 2, "a merged search pages through with its cursor", got)

    print("today")
    put("ann", "INBOX", "bob@example.com", "ann@example.com", "e2e urgent direct", "Can you answer?")
    put("ann", "INBOX", "news@example.org", "ann@example.com", "e2e newsletter", "Promo", headers={"List-Id": "<news.example.org>"})
    put("ann", "INBOX", "bob@example.com", "ann@example.com", "e2e starred only", "fyi", flags="\\Flagged")
    put("ann", "INBOX", "bob@example.com", "ann@example.com", "e2e waiting", "Please confirm", age_hours=72, flags="\\Seen")
    mid = put("ann", "INBOX", "bob@example.com", "ann@example.com", "e2e answered", "Please confirm too", age_hours=72, flags="\\Seen")
    put("ann", "Sent", "ann@example.com", "bob@example.com", "Re: e2e answered", "Confirmed", age_hours=48, flags="\\Seen")
    put("ann", "INBOX", "bob@example.com", "ann@example.com", "e2e recent", "Just now", age_hours=2, flags="\\Seen")
    day = time.strftime("%Y-%m-%d")
    hour = (datetime.datetime.now() + datetime.timedelta(minutes=1)).strftime("%H:%M")
    run("create_event", title="e2e today event", start=f"{day}T00:30", end=f"{day}T23:30", account="home")
    err, text = run("today")
    data = jload(text) or {}
    mailboxes = {m.get("mailbox"): m for m in data.get("mailboxes", [])}
    home = mailboxes.get("home", {})
    unread = " | ".join(m.get("subject", "") for m in home.get("important_unread", []))
    check("e2e urgent direct" in unread and "e2e starred only" in unread, "today: direct and starred unread mails are important", unread)
    check("e2e newsletter" not in unread, "today: a mailing-list mail is not", unread)
    awaiting = " | ".join(m.get("subject", "") for m in home.get("awaiting_reply", []))
    check("e2e waiting" in awaiting, "today: an unanswered mail older than a day is awaiting a reply", awaiting)
    check("e2e answered" not in awaiting and "e2e recent" not in awaiting, "today: an answered thread and a recent mail are not", awaiting)
    check(any("e2e today event" in e.get("title", "") for e in home.get("events", [])), "today: today's event is listed", home.get("events"))
    check("work" in mailboxes, "today: the second mailbox is in the answer", list(mailboxes))
    check(len(text) < 12000, "today stays compact", len(text))
    err, text = run("today", account="home")
    check((jload(text) or {}).get("mailbox") == "home", "today with account: that mailbox only", text[:200])

    print("contact relations")
    run("create_contact", last_name="Durand", first_name="Claire", email="claire@example.com",
        relations=[{"type": "spouse", "name": "Paul Durand"}, {"type": "child", "name": "Lea"}], account="home")
    contact = next(c for c in (jload(call("search_contacts", text="Durand", account="home")[1]) or []) if isinstance(c, dict) and "ref" in c)
    check({"type": "spouse", "name": "Paul Durand"} in contact.get("relations", []), "search_contacts returns the spouse", contact.get("relations"))
    s, card = dav.req("GET", contact["ref"])
    check("X-RELATED;TYPE=spouse;VALUE=text:Paul Durand" in card and "TYPE=child" in card, "the card on the CardDAV server holds X-RELATED lines (mailbox.org drops the standard RELATED)", card[:400])
    run("update_contact", ref=contact["ref"], add_relations=[{"type": "sibling", "uid": "11111111-2222-3333-4444-555555555555"}], account="home")
    err, text = run("get_contact", ref=contact["ref"], account="home")
    rel = (jload(text) or [{}, {}])[1].get("relations", [])
    check(len(rel) == 3 and {"type": "sibling", "uid": "11111111-2222-3333-4444-555555555555"} in rel, "get_contact: relations added, others kept", rel)
    run("update_contact", ref=contact["ref"], relations=[{"type": "parent", "name": "Jean Durand"}], account="home")
    rel = (jload(call("get_contact", ref=contact["ref"], account="home")[1]) or [{}, {}])[1].get("relations", [])
    check(rel == [{"type": "parent", "name": "Jean Durand"}], "relations replaces the whole list", rel)
    err, text = call("update_contact", ref=contact["ref"], relations=[{"type": "cousin", "name": "x"}], account="home")
    check(err and "not known" in text, "an unknown relation type is refused", text)
    run("delete_contact", ref=contact["ref"], account="home")

    print("a server that never answers")
    t0 = time.time()
    err, text = call("list_mails", account="dead")
    took = time.time() - t0
    check(err and "Réessayez dans une minute" in text, "list_mails on a dead server: an error with what to do", text[:300])
    check("after 3 attempts" in text, "the connection was tried three times", text[:300])
    check(took < 60, "and it gave up in a bounded time", took)
    t0 = time.time()
    err, text = call("search_mails", subject="e2e needle")
    data = jload(text) or {}
    check(not err and len(data.get("mails", [])) == 2 and any(e.get("mailbox") == "dead" for e in data.get("errors", [])),
          "a search across mailboxes returns the others and names the one that failed", text[:400])
    check(time.time() - t0 < 60, "the dead mailbox does not hold the answer for long", time.time() - t0)
    before = count(imap_box(imaps, ctx, "bob@example.com"), "INBOX")
    err, text = call("send_mail", account="dead", to="bob@example.com", subject="e2e never", body="x", idempotency_key=str(uuid.uuid4()))
    check(err and ("may not have left" in text or "Nothing was sent" in text or "timed out" in text), "send on a dead server: an error that says what to check", text[:300])
    time.sleep(1)
    check(count(imap_box(imaps, ctx, "bob@example.com"), "INBOX") == before, "nothing reached bob")
    err, text = call("send_mail", account="dead", to="bob@example.com", subject="e2e never", body="x", idempotency_key="again-" + str(uuid.uuid4()))
    check(err, "a failed send is an error, not a success", text[:200])



def multipart_body(filename, data):
    boundary = "e2e" + uuid.uuid4().hex
    head = f'--{boundary}\r\nContent-Disposition: form-data; name="file"; filename="{filename}"\r\nContent-Type: application/octet-stream\r\n\r\n'
    return f"multipart/form-data; boundary={boundary}", head.encode() + data + f"\r\n--{boundary}--\r\n".encode()


def upload(url, key, filename, data, extra=None):
    ctype, body = multipart_body(filename, data)
    headers = {"Content-Type": ctype, **(extra or {})}
    if key:
        headers["Authorization"] = f"Bearer {key}"
    r = urllib.request.Request(url, data=body, method="POST", headers=headers)
    try:
        with urllib.request.urlopen(r, timeout=120) as resp:
            return resp.status, json.loads(resp.read())
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()
    except (ConnectionError, urllib.error.URLError) as e:
        return 0, str(e)


def attachment_of(box, folder, subject):
    """The attachments (name, bytes) of the last mail with this subject in a folder."""
    box.select(f'"{folder}"', readonly=True)
    typ, data = box.search(None, "SUBJECT", f'"{subject}"')
    ids = data[0].split() if data and data[0] else []
    if not ids:
        box.close()
        return []
    typ, msg = box.fetch(ids[-1], "(RFC822)")
    box.close()
    m = email.message_from_bytes(msg[0][1])
    return [(part.get_filename(), part.get_payload(decode=True)) for part in m.walk() if part.get_filename()]


def uploads_scenario(call, check, public, key, imaps, ctx):
    import hashlib
    # Fresh connections: the ones opened at the start may have been closed by the server meanwhile.
    ann, bob = imap_box(imaps, ctx, "ann@example.com"), imap_box(imaps, ctx, "bob@example.com")
    print("mail: big file uploaded over HTTP, then sent by attachment_ids")
    base = f"http://127.0.0.1:{public}"
    data = os.urandom(2 * 1024 * 1024)
    st, v = upload(f"{base}/mcp/ann/attachments", key, "../e2e report.pdf", data)
    check(st == 200 and isinstance(v, dict) and v.get("attachment_id"), "upload of 2 MB answers an id", (st, v))
    aid = v["attachment_id"] if isinstance(v, dict) else ""
    check(isinstance(v, dict) and v.get("filename") == "e2e report.pdf" and v.get("content_type") == "application/pdf", "the name is cleaned, the type detected", v)
    st, _ = upload(f"{base}/mcp/ann/attachments", None, "a.txt", b"x")
    check(st == 401, "an upload without a token is refused", st)
    st, _ = upload(f"{base}/mcp/ann/attachments", "wrong-token", "a.txt", b"x")
    check(st == 401, "an upload with a wrong token is refused", st)
    st, _ = upload(f"{base}/mcp/ann/attachments", key, "a.txt", b"x", {"Tailscale-Funnel-Request": "?1"})
    check(st == 403, "an upload through the public Funnel address is refused", st)
    st, _ = upload(f"{base}/mcp/ann/attachments", key, "big.bin", b"\0" * (25 * 1024 * 1024 + 1))
    check(st in (0, 413), "an upload over 25 MB is refused", st)
    err, text = call("attachment_upload_link")
    link = (jload(text) or {}).get("upload_url", "") if not err else ""
    check(not err and "/attachments?ticket=" in link, "attachment_upload_link gives a link", text)
    local = f"{base}/attachments?" + link.split("?", 1)[-1]
    st, v2 = upload(local, None, "linked.txt", b"by link")
    check(st == 200 and isinstance(v2, dict) and v2.get("attachment_id"), "an upload by link needs no token", (st, v2))
    st, _ = upload(local, None, "again.txt", b"x")
    check(st == 401, "a link works once", st)
    lid = v2.get("attachment_id", "") if isinstance(v2, dict) else ""
    err, text = call("send_mail", to="bob@example.com", subject="e2e upload", body="With a big file.", attachment_ids=[aid, lid], idempotency_key=str(uuid.uuid4()))
    check(not err, "send_mail with attachment_ids", text)
    got = []
    for _ in range(30):
        got = attachment_of(bob, "INBOX", "e2e upload")
        if got:
            break
        time.sleep(1)
    check(len(got) == 2 and got[1] == ("linked.txt", b"by link"), "the file uploaded by link is attached too", [(n, len(b or b"")) for n, b in got])
    got = got[:1]
    check(len(got) == 1 and got[0][0] == "e2e report.pdf" and hashlib.sha256(got[0][1] or b"").digest() == hashlib.sha256(data).digest(),
          "bob received the file, byte for byte", [(n, len(b or b"")) for n, b in got])
    err, text = call("send_mail", to="bob@example.com", subject="e2e upload again", body="x", attachment_ids=[aid], idempotency_key=str(uuid.uuid4()))
    check(err and "already used" in text, "an id works once", text)
    st, v = upload(f"{base}/attachments", key, "draft.txt", b"draft file")
    did = v.get("attachment_id", "") if isinstance(v, dict) else ""
    err, text = call("create_draft", to="bob@example.com", subject="e2e upload draft", body="x", attachment_ids=[did])
    check(not err and attachment_of(ann, "Drafts", "e2e upload draft") == [("draft.txt", b"draft file")], "create_draft with attachment_ids", text)


# ---- meeting notes: a fake Google (token server and Drive) and fake Gemini and Claude mails ----

# Fictional document ids: letters, digits, - and _, as Google's are.
DOC_OK = "1FakeDocNominal-00000000000000000000001"
DOC_SECOND = "1FakeDocNeverRead-0000000000000000000002"
DOC_PLAIN = "1FakeDocPlainOnly-0000000000000000000003"
DOC_BIG = "1FakeDocBigOne-000000000000000000000004"
DOC_DENIED = "1FakeDocDenied-00000000000000000000005"
DOC_NOSCOPE = "1FakeDocNoScope-0000000000000000000006"
DOC_OLD = "1FakeDocTooOld-00000000000000000000007"
DOC_APIOFF = "1FakeDocApiOff-000000000000000000000008"
DOC_TEXT = ("# Weekly sync\n\n## Notes\n- The fictional budget was discussed.\n- Next step: write the plan.\n\n"
            "## Transcript\nAda: Hello everyone.\nBob: Hello Ada.\n")
BIG_TEXT = "word " * 5000


class FakeGoogle:
    """Two HTTPS servers on loopback with the test certificate: the token endpoint and the Drive API (export only)."""

    def __init__(self, certs):
        import http.server
        import threading
        self.tokens, self.drive = [], []
        outer = self

        def make(kind):
            class H(http.server.BaseHTTPRequestHandler):
                def log_message(self, *a):
                    pass

                def reply(self, status, body, ctype="application/json"):
                    data = body.encode()
                    self.send_response(status)
                    self.send_header("Content-Type", ctype)
                    self.send_header("Content-Length", str(len(data)))
                    self.end_headers()
                    self.wfile.write(data)

                def do_POST(self):
                    n = int(self.headers.get("Content-Length", "0"))
                    body = self.rfile.read(n).decode()
                    if kind == "token":
                        outer.tokens.append(("POST", self.path, body))
                        self.reply(200, json.dumps({"access_token": PW, "expires_in": 3600, "token_type": "Bearer"}))
                    else:
                        outer.drive.append(("POST", self.path, ""))
                        self.reply(405, "{}")

                def do_GET(self):
                    self.do_other("GET")

                def do_PUT(self):
                    self.do_other("PUT")

                def do_DELETE(self):
                    self.do_other("DELETE")

                def do_PATCH(self):
                    self.do_other("PATCH")

                def do_other(self, method):
                    if kind == "token":
                        return self.reply(405, "{}")
                    outer.drive.append((method, self.path, self.headers.get("Authorization", "")))
                    if method != "GET":
                        return self.reply(405, "{}")
                    url = urllib.parse.urlparse(self.path)
                    parts = url.path.split("/")
                    mime = urllib.parse.parse_qs(url.query).get("mimeType", [""])[0]
                    if self.headers.get("Authorization") != f"Bearer {PW}":
                        return self.reply(401, '{"error":{"code":401,"message":"Invalid Credentials"}}')
                    if len(parts) != 6 or parts[:4] != ["", "drive", "v3", "files"] or parts[5] != "export":
                        return self.reply(404, '{"error":{"code":404,"message":"Not Found"}}')
                    doc = parts[4]
                    if doc == DOC_NOSCOPE:
                        return self.reply(403, '{"error":{"code":403,"message":"Insufficient Permission","errors":[{"reason":"insufficientPermissions"}]}}')
                    if doc == DOC_APIOFF:
                        return self.reply(403, '{"error":{"code":403,"message":"Google Drive API has not been used in project 1 before or it is disabled.","errors":[{"reason":"accessNotConfigured"}]}}')
                    if doc == DOC_DENIED:
                        return self.reply(404, '{"error":{"code":404,"message":"File not found"}}')
                    if doc == DOC_PLAIN and mime == "text/markdown":
                        return self.reply(400, '{"error":{"code":400,"message":"The requested conversion is not supported"}}')
                    text = {DOC_OK: DOC_TEXT, DOC_PLAIN: "Plain words of a fictional workshop.\n", DOC_BIG: BIG_TEXT}.get(doc)
                    if text is None:
                        return self.reply(404, '{"error":{"code":404,"message":"File not found"}}')
                    self.reply(200, text, "text/markdown" if mime == "text/markdown" else "text/plain")
            return H

        self.servers = []
        for kind in ("token", "drive"):
            srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), make(kind))
            c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            c.load_cert_chain(os.path.join(certs, "cert.pem"), os.path.join(certs, "key.pem"))
            srv.socket = c.wrap_socket(srv.socket, server_side=True)
            threading.Thread(target=srv.serve_forever, daemon=True).start()
            self.servers.append(srv)
        self.token_url = f"https://127.0.0.1:{self.servers[0].server_address[1]}/token"
        self.drive_url = f"https://127.0.0.1:{self.servers[1].server_address[1]}/drive/v3"

    def stop(self):
        for srv in self.servers:
            srv.shutdown()
            srv.server_close()


def append_mail(imaps, ctx, who, sender, subject, text, html=None, age_hours=0.0, folder="INBOX", headers=()):
    """A mail put straight into a mailbox of the test server, dated `age_hours` ago."""
    from email.message import EmailMessage
    from email.utils import format_datetime
    m = EmailMessage()
    m["From"], m["To"], m["Subject"] = sender, f"{who}@example.com", subject
    when = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(hours=age_hours)
    m["Date"] = format_datetime(when)
    m["Message-ID"] = f"<{uuid.uuid4()}@example.com>"
    for k, v in headers:
        m[k] = v  # in order: the first one added is the first one in the mail
    m.set_content(text)
    if html:
        m.add_alternative(html, subtype="html")
    box = imap_box(imaps, ctx, f"{who}@example.com")
    try:
        # The internal date too: IMAP SINCE looks at it, not at the Date header.
        box.append(f'"{folder}"', "", imaplib.Time2Internaldate(when), m.as_bytes())
    finally:
        box.logout()


def gemini_html(doc, other=None):
    link = f"https://docs.google.com/document/d/{doc}/edit?usp=meet_notes&ts=1"
    second = f'<a href="https://docs.google.com/document/d/{other}/edit">another</a>' if other else ""
    return f'<html><body><p>Meeting notes by Gemini (fictional).</p><a href="https://example.org/x">x</a><a href="{link}">Open notes</a>{second}</body></html>'


def make_key(ing, **form):
    r = urllib.request.Request(
        f"{ing}/keys/create", method="POST",
        headers={"X-Remote-User-Name": "ann", "Origin": ing, "Sec-Fetch-Site": "same-origin", "Content-Type": "application/x-www-form-urlencoded"},
        data=urllib.parse.urlencode(form).encode())
    html = urllib.request.urlopen(r, timeout=20).read().decode()
    return html.split("<span class=code>")[1].split("<")[0].strip()


def non_google_notes_scenario(call, check, imaps, ctx):
    """meeting_notes on a mailbox that is not Google's (a password mailbox of the test server)."""
    print("meeting notes: a mailbox that is not a Google one")
    append_mail(imaps, ctx, "ann", "Claude <no-reply-claude@mail.anthropic.com>", "Meeting notes: Fictional planning",
                "Your notes: https://claude.ai/notes/fake-planning-1", age_hours=1)
    err, text = call("meeting_notes", account="home", source="gemini")
    check(err and "only Google accounts" in text, "Gemini notes on a non-Google mailbox: a clear error", text)
    err, text = call("meeting_notes", account="home")
    data = jload(text) or {}
    items = data.get("meetings", [])
    check(not err and "Only Google accounts" in data.get("note", ""), "all sources on a non-Google mailbox: a note says only Google is supported", text[:300])
    check([i.get("source") for i in items] == ["claude"] and items[0].get("title") == "Fictional planning",
          "the Claude mails of a non-Google mailbox are still listed", text[:300])


def keys_scenario(ing, mcp, key):
    """The key made above expires (180 days by default), the page shows when, and Renew keeps the same key working."""
    import re
    hdr = {"X-Remote-User-Name": "ann", "Origin": ing, "Sec-Fetch-Site": "same-origin"}
    page = urllib.request.urlopen(urllib.request.Request(f"{ing}/", headers=hdr), timeout=20).read().decode()
    check("Expire le" in page and "dans 180 jours" in page, "the page shows the expiry date of the key (180 days by default)")
    check('<option value=180 selected>' in page, "the key form offers 180 days by default")
    m = re.search(r'name=id value="(key-ann-e2e[^"]*)"', page)
    check(m is not None, "the key is listed on the page")
    if not m:
        return
    r = urllib.request.Request(f"{ing}/connections/renew", method="POST",
                               headers={**hdr, "Content-Type": "application/x-www-form-urlencoded"},
                               data=urllib.parse.urlencode({"id": m.group(1), "days": "365"}).encode())
    after = urllib.request.urlopen(r, timeout=20).read().decode()
    check("Clé renouvelée jusqu&#39;au" in after or "Clé renouvelée jusqu'au" in after, "Renew answers with the new date")
    check("dans 365 jours" in after, "the page shows 365 days after the renewal")
    check(len(mcp.rpc("tools/list")["result"]["tools"]) > 0, "the same key still works after the renewal")


def backups_scenario(args, work):
    """The safety copies kept before the changes and deletions above are sealed, and `backup-show` reads them."""
    root = os.path.join(work, "data", "backups")
    files = [os.path.join(d, f) for d, _, fs in os.walk(root) for f in fs]
    check(len(files) >= 2, "safety copies were kept before the changes and deletions", files)
    raw = [open(f).read() for f in files]
    check(all(t.startswith("enc:v2:") for t in raw), "every safety copy is sealed (enc:v2:)")
    check(not any("BEGIN:" in t or "example.com" in t for t in raw), "no safety copy holds clear text")
    for f in files[:3]:
        out = subprocess.run([args.bin, "backup-show", f, "--options", os.path.join(work, "options.json")],
                             capture_output=True, text=True)
        check(out.returncode == 0 and ("BEGIN:" in out.stdout or "{" in out.stdout),
              "backup-show prints the clear text of " + os.path.basename(f), (out.returncode, out.stderr[:200]))


def notes_scenario(args, work, certs, ctx, imaps, smtps):
    """meeting_notes on Google mailboxes: a second mailCP, with a fake Google (token and Drive) and fake mails."""
    print("meeting notes: Google mailboxes, a fake Gemini mail and a fake Doc")
    google = FakeGoogle(certs)
    public, consent, ingress = free_port(), free_port(), free_port()
    data_dir = os.path.join(work, "data-notes")
    os.makedirs(data_dir)
    link = lambda drive: {"provider": "google", "refresh_token": "fake-refresh-token", "needs_reconnect": False, "drive_notes": drive}
    state = {"accounts": [
        {"id": "gina", "person": "ann", "label": "Gina", "user": "gina@example.com", "password": "", "oauth": link(True)},
        {"id": "gus", "person": "ann", "label": "Gus", "user": "gus@example.com", "password": "", "oauth": link(False)},
    ], "clients": {}, "codes": {}, "connections": {}, "access": {}, "refresh": {}, "invites": {}}
    with open(os.path.join(data_dir, "state.json"), "w") as f:
        json.dump(state, f)
    opts = {"listen": f"127.0.0.1:{public}", "public_url": f"http://127.0.0.1:{public}", "consent_listen": f"127.0.0.1:{consent}",
            "ingress_listen": f"127.0.0.1:{ingress}", "ingress_trust": "127.0.0.1", "data_dir": data_dir, "timezone": "Europe/Paris",
            "google_client_id": "fake-client.apps.example.org", "google_client_secret": "fake-client-secret"}
    with open(os.path.join(work, "options-notes.json"), "w") as f:
        json.dump(opts, f)
    env = {**os.environ, "MAILCP_EXTRA_CA": os.path.join(certs, "ca.pem"), "MAILCP_NET_TIMEOUT": "10",
           "MAILCP_TEST_GOOGLE_TOKEN_URL": google.token_url, "MAILCP_TEST_GOOGLE_DRIVE_URL": google.drive_url,
           "MAILCP_TEST_GOOGLE_IMAP": f"127.0.0.1:{imaps}"}
    logf = open(os.path.join(work, "mailcp-notes.log"), "w")
    server = subprocess.Popen([args.bin, "--options", os.path.join(work, "options-notes.json")], env=env, stdout=logf, stderr=subprocess.STDOUT)
    try:
        # The mailboxes of the test server for the two Google accounts, and their mails (all invented).
        for u in ("gina", "gus"):
            r = urllib.request.Request(
                f"http://127.0.0.1:{args.api}/api/user", method="POST", headers={"Content-Type": "application/json"},
                data=json.dumps({"email": f"{u}@example.com", "login": f"{u}@example.com", "password": PW}).encode())
            urllib.request.urlopen(r, timeout=10).read()
        gem = "Gemini <gemini-notes@google.com>"
        mails = [
            ("Notes: “Weekly sync”", gemini_html(DOC_OK, DOC_SECOND), 1),
            ("Notes: “Budget review”", gemini_html(DOC_DENIED), 2),
            ("Notes: “Planning”", gemini_html(DOC_NOSCOPE), 3),
            ("Notes: “Long call”", gemini_html(DOC_BIG), 4),
            ("Notes : « Workshop »", gemini_html(DOC_PLAIN), 5),
            ("Notes: “No link”", "<p>No link in this fictional mail.</p>", 6),
            ("Notes: “Old one”", gemini_html(DOC_OLD), 24 * 30),
            ("Notes: \u201cApi off\u201d", gemini_html(DOC_APIOFF), 5.5),
        ]
        results_ok = "Authentication-Results", "mx.example.org; dkim=pass header.i=@google.com header.s=fake; spf=pass"
        for subject, html, age in mails:
            # The first mail carries a passing DKIM verdict for google.com, as Gmail writes it; the others have none.
            hdr = (results_ok,) if "Weekly sync" in subject else ()
            append_mail(imaps, ctx, "gina", gem, subject, "Fictional notes mail.", html=html, age_hours=age, headers=hdr)
        append_mail(imaps, ctx, "gina", "Claude <no-reply-claude@mail.anthropic.com>", "Meeting notes: Team sync",
                    "Your notes: https://claude.ai/notes/fake-team-sync", age_hours=7)
        # Mails that look alike and are not notes mails.
        # Spoofs: the display name says Google, the address does not; the From says google.com but DKIM failed (the
        # receiving server's verdict, on top); and a forged passing verdict below the true failing one.
        append_mail(imaps, ctx, "gina", "Meet via Google.com <x@example.org>", "Notes: display name only", "x", html=gemini_html(DOC_SECOND), age_hours=0.2)
        append_mail(imaps, ctx, "gina", gem, "Notes: failed DKIM", "x", html=gemini_html(DOC_SECOND), age_hours=0.3,
                    headers=[("Authentication-Results", "mx.example.org; dkim=fail header.i=@google.com; spf=fail")])
        append_mail(imaps, ctx, "gina", gem, "Notes: forged verdict", "x", html=gemini_html(DOC_SECOND), age_hours=0.4,
                    headers=[("Authentication-Results", "mx.example.org; dkim=none; spf=fail"), ("Authentication-Results", "forged.example.net; dkim=pass header.i=@google.com")])
        append_mail(imaps, ctx, "gina", "Bob <bob@example.com>", "Notes: not from Google", "x", html=gemini_html(DOC_OK), age_hours=0.5)
        append_mail(imaps, ctx, "gina", "News <news@google.com>", "Release notes: version 2", "x", html=gemini_html(DOC_OK), age_hours=0.6)
        append_mail(imaps, ctx, "gina", "Claude <no-reply-claude@mail.anthropic.com.example.org>", "Meeting notes: impostor", "x", age_hours=0.7)
        append_mail(imaps, ctx, "gina", "Claude <no-reply-claude@mail.anthropic.com>", "Weekly digest", "x", age_hours=0.8)
        append_mail(imaps, ctx, "gus", gem, "Notes: “Other account”", "x", html=gemini_html(DOC_OK), age_hours=1)

        ing = f"http://127.0.0.1:{ingress}"
        wait_for(lambda: urllib.request.urlopen(f"http://127.0.0.1:{public}/health", timeout=3).status == 200, "mailCP (notes)")
        key = make_key(ing, name="e2e-notes", level="readonly", area_mail="1", all="1")
        mcp = Mcp(f"http://127.0.0.1:{public}/mcp", key)
        names = [t["name"] for t in mcp.rpc("tools/list")["result"]["tools"]]
        check("meeting_notes" in names, "a read-only key with the mail area has meeting_notes")
        no_mail = make_key(ing, name="e2e-nomail", level="drafts", area_calendar="1", all="1")
        names2 = [t["name"] for t in Mcp(f"http://127.0.0.1:{public}/mcp", no_mail).rpc("tools/list")["result"]["tools"]]
        check("meeting_notes" not in names2, "a key without the mail area does not have meeting_notes")
        tool = [t for t in mcp.rpc("tools/list")["result"]["tools"] if t["name"] == "meeting_notes"][0]
        check(tool.get("annotations", {}).get("readOnlyHint") is True, "meeting_notes is marked read only", tool.get("annotations"))

        err, text = mcp.call("meeting_notes", account="gina")
        data = jload(text) or {}
        items = data.get("meetings", [])
        by = {i.get("title"): i for i in items}
        check(not err and len(items) == 8, "the 8 recent notes mails are listed, the old, look-alike and spoofed ones are not", [i.get("title") for i in items] or text[:300])
        check("External content" in data.get("warning", ""), "the answer carries the third-party warning")
        check(set(items[0]) >= {"source", "title", "received_at", "mail_id", "doc_url", "text", "truncated", "note"} if items else False, "an item has every field", items[:1])
        dates = [i["received_at"] for i in items]
        check(dates == sorted(dates, reverse=True), "newest first", dates)
        w = by.get("Weekly sync", {})
        check(w.get("source") == "gemini" and "Ada: Hello everyone." in (w.get("text") or "") and "Transcript" in (w.get("text") or ""),
              "nominal: the full text of the Doc, transcript included", w)
        check(w.get("doc_url") == f"https://docs.google.com/document/d/{DOC_OK}/edit" and w.get("truncated") is False and "error" not in w,
              "nominal: the Doc link is the first one of the mail", w)
        check(isinstance(w.get("mail_id"), int) and w.get("received_at", "").endswith("Z"), "mail_id and received_at are given", w)
        c = by.get("Team sync", {})
        check(c.get("source") == "claude" and c.get("text") is None and c.get("doc_url") == "https://claude.ai/notes/fake-team-sync"
              and "no public API" in c.get("note", ""), "a Claude mail: title, date and link only, text null, with a mention", c)
        d = by.get("Budget review", {})
        check(d.get("error") == "doc_not_accessible" and d.get("text") is None, "a Doc that cannot be opened is an error of its item only", d)
        check(by.get("Weekly sync", {}).get("text") and by.get("Long call", {}).get("text"), "the other items are still read")
        n = by.get("Planning", {})
        check(n.get("error") == "drive_access_not_granted" and "Reconnect" in n.get("note", "") and n.get("text") is None,
              "a refused scope: drive_access_not_granted with the way to reconnect", n)
        p = by.get("Workshop", {})
        check("Plain words" in (p.get("text") or "") and "error" not in p, "text/plain is used when Drive refuses Markdown", p)
        nl = by.get("No link", {})
        check(nl.get("error") == "no_doc_link" and nl.get("text") is None, "a Gemini mail without a Doc link is an item error", nl)
        check(not any("Old one" == i.get("title") for i in items), "days limits the search")
        check(not any(t in by for t in ("display name only", "failed DKIM", "forged verdict", "not from Google")),
              "a Google display name, a failed DKIM verdict and a forged one are refused as senders", list(by))
        ao = by.get("Api off", {})
        check(ao.get("error") == "drive_api_not_enabled" and "not enabled in the Google project" in ao.get("note", ""), "a disabled Drive API has its own error", ao)
        seen = list(google.drive)
        docs = [u[1].split("/")[4] for u in seen]
        check(all(u[0] == "GET" and u[2] == f"Bearer {PW}" and "/export?" in u[1] for u in seen), "every Drive request is an authenticated GET export", seen)
        check(docs.count(DOC_NOSCOPE) == 1 and docs.count(DOC_DENIED) == 1 and docs.count(DOC_APIOFF) == 1 and docs.count(DOC_PLAIN) == 2,
              "plain text is asked for only after a refused type, never after a refused file or scope", docs)
        check(DOC_SECOND not in docs and DOC_OLD not in docs, "only the first link of a mail is read, and only for mails listed", docs)
        mimes = [(u[1].split("/")[4], u[1].split("mimeType=")[1]) for u in seen]
        check((DOC_PLAIN, "text%2Fmarkdown") in mimes and (DOC_PLAIN, "text%2Fplain") in mimes and mimes.index((DOC_PLAIN, "text%2Fmarkdown")) < mimes.index((DOC_PLAIN, "text%2Fplain")),
              "Markdown first, then plain text", mimes)
        check(all(t[0] == "POST" for t in google.tokens) and len(google.tokens) >= 1 and "grant_type=refresh_token" in google.tokens[0][2], "the token comes from a refresh", google.tokens[:1])

        before = len(google.drive)
        err, text = mcp.call("meeting_notes", account="gina", max_chars=200)
        by2 = {i.get("title"): i for i in (jload(text) or {}).get("meetings", [])}
        big = by2.get("Long call", {})
        check(big.get("truncated") is True and len(big.get("text", "")) == 200, "truncation: 200 characters and truncated true", (big.get("truncated"), len(big.get("text", ""))))
        check(by2.get("Weekly sync", {}).get("truncated") is False, "a short Doc is not flagged", by2.get("Weekly sync"))
        err, text = mcp.call("meeting_notes", account="gina")
        big = {i.get("title"): i for i in (jload(text) or {}).get("meetings", [])}.get("Long call", {})
        check(big.get("truncated") is False and len(big.get("text", "")) == len(BIG_TEXT.strip()), "by default (60000 characters) the same Doc is whole", len(big.get("text", "")))

        # The total budget: shared between the Docs, and Docs it cannot serve are left unread and counted.
        err, text = mcp.call("meeting_notes", account="gina", total_chars=5000)
        data = jload(text) or {}
        items = data.get("meetings", [])
        used = sum(len(i.get("text") or "") for i in items)
        big = {i.get("title"): i for i in items}.get("Long call", {})
        check(not err and used <= 5000 and big.get("truncated") is True and "total_chars" in big.get("note", "") and "cut" in data.get("note", ""),
              "total_chars: the texts together stay within the budget, the cut one says so", (used, data.get("note")))
        check({i.get("title"): i for i in items}.get("Weekly sync", {}).get("truncated") is False, "a short Doc keeps its whole text under the budget")
        before = len(google.drive)
        err, text = mcp.call("meeting_notes", account="gina", total_chars=1000)
        data = jload(text) or {}
        items = data.get("meetings", [])
        left = [i for i in items if i.get("source") == "gemini" and i.get("text") is None and not i.get("error")]
        check(len([i for i in items if i.get("text")]) == 1 and len(left) == 5 and all(i.get("truncated") is True for i in left)
              and "5 Doc(s) were not read because of the total budget" in data.get("note", "") and len(google.drive) - before == 1,
              "a small total: one Doc read, the others marked truncated and counted, and not even asked for", (len(left), data.get("note")))

        before = len(google.drive)
        err, text = mcp.call("meeting_notes", account="gina", source="claude")
        items = (jload(text) or {}).get("meetings", [])
        check(not err and [i.get("source") for i in items] == ["claude"] and len(google.drive) == before, "source=claude lists the Claude mail and reads no Doc", text[:300])
        err, text = mcp.call("meeting_notes", account="gina", source="gemini", limit=2)
        items = (jload(text) or {}).get("meetings", [])
        check(len(items) == 2 and all(i.get("source") == "gemini" for i in items) and items[0].get("title") == "Weekly sync", "source=gemini and limit=2: the two newest", [i.get("title") for i in items])
        err, text = mcp.call("meeting_notes", account="gina", source="other")
        check(err and "source" in text, "an unknown source is refused", text)
        err, text = mcp.call("meeting_notes", account="gina", days=1000, limit=1000)
        check(not err and len((jload(text) or {}).get("meetings", [])) <= 30, "days and limit are bounded", text[:200])

        before = len(google.drive)
        err, text = mcp.call("meeting_notes", account="gus")
        items = (jload(text) or {}).get("meetings", [])
        check(not err and len(items) == 1 and items[0].get("error") == "drive_access_not_granted" and len(google.drive) == before,
              "a sign-in without the option: drive_access_not_granted and Drive is not called", text[:300])

        # The sign-in page: the scope is asked for only when the option is ticked.
        class NoRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, *a, **k):
                return None
        opener = urllib.request.build_opener(NoRedirect)

        def start(**form):
            r = urllib.request.Request(
                f"{ing}/connect/start", method="POST",
                headers={"X-Remote-User-Name": "ann", "Origin": ing, "Sec-Fetch-Site": "same-origin", "Content-Type": "application/x-www-form-urlencoded"},
                data=urllib.parse.urlencode({"provider": "google", **form}).encode())
            try:
                opener.open(r, timeout=20)
            except urllib.error.HTTPError as e:
                return e.headers.get("Location", "")
            return ""
        off, on = start(), start(drive_notes="1", reconnect="gus")
        check(off.startswith("https://accounts.google.com/") and "drive.meet" not in off and "include_granted_scopes" not in off,
              "sign-in without the option does not ask for the Drive scope", off)
        check("auth%2Fdrive.meet.readonly" in on and "include_granted_scopes=true" in on and "drive.readonly" not in on,
              "sign-in with the option asks for drive.meet.readonly only, incrementally", on)
        page = urllib.request.urlopen(urllib.request.Request(f"{ing}/", headers={"X-Remote-User-Name": "ann"}), timeout=20).read().decode()
        check("name=drive_notes value=1" in page and "Activer les notes de réunion (Drive)" in page and "Activées (Drive, lecture seule)" in page,
              "the page offers the option to a mailbox without it and shows it on the one that has it", None)
    finally:
        server.terminate()
        try:
            server.wait(10)
        except subprocess.TimeoutExpired:
            server.kill()
        google.stop()
        logf.close()
        try:
            log = open(os.path.join(work, "mailcp-notes.log")).read()
        except Exception:
            log = ""
        if "Bearer" in log or "fake-refresh-token" in log or "fake-client-secret" in log:
            check(False, "the notes server log holds no token or secret")
        else:
            check(True, "the notes server log holds no token or secret")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--bin", default=os.path.join(ROOT, "target", "debug", "mailcp"))
    ap.add_argument("--dump-schemas", action="store_true")
    args = ap.parse_args()
    work = tempfile.mkdtemp(prefix="mailcp-e2e-servers-")
    certs = os.path.join(work, "certs")
    os.makedirs(certs)
    make_certs(certs)
    ctx = ssl.create_default_context(cafile=os.path.join(certs, "ca.pem"))
    imaps = smtps = api = davp = None  # published by docker, read below
    public, consent, ingress = free_port(), free_port(), free_port()
    # A server that accepts the connection and never says a word.
    import socket
    hole = socket.socket()
    hole.bind(("127.0.0.1", 0))
    hole.listen(50)
    dead_port = hole.getsockname()[1]
    server = None
    try:
        os.makedirs(os.path.join(work, "radicale"))
        with open(os.path.join(work, "radicale", "config"), "w") as f:
            f.write("[server]\nhosts = 0.0.0.0:5232\nssl = True\ncertificate = /certs/cert.pem\nkey = /certs/key.pem\n"
                    "[auth]\ntype = htpasswd\nhtpasswd_filename = /config/users\nhtpasswd_encryption = plain\n"
                    "[storage]\nfilesystem_folder = /data/collections\n[rights]\ntype = owner_only\n")
        with open(os.path.join(work, "radicale", "users"), "w") as f:
            f.write(f"ann@example.com:{PW}\nbob@example.com:{PW}\n")
        for p in ("config", "users"):
            os.chmod(os.path.join(work, "radicale", p), 0o644)
        os.chmod(os.path.join(work, "radicale"), 0o755)
        common = ["docker", "run", "-d", "--label", LABEL, "--cpus=2"]
        sh(common + ["--name", MAIL, "-p", "127.0.0.1::3993", "-p", "127.0.0.1::3465", "-p", "127.0.0.1::8080",
                     "-v", f"{certs}:/certs:ro", "-e",
                     "GREENMAIL_OPTS=-Dgreenmail.setup.test.imaps -Dgreenmail.setup.test.smtps -Dgreenmail.hostname=0.0.0.0 "
                     "-Dgreenmail.tls.keystore.file=/certs/keystore.p12 -Dgreenmail.tls.keystore.password=changeit",
                     "greenmail/standalone:latest"])
        sh(common + ["--name", DAV, "-p", "127.0.0.1::5232", "-v", f"{certs}:/certs:ro", "-v",
                     f"{os.path.join(work, 'radicale')}:/config:ro", "--tmpfs", "/data:rw,mode=1777", "tomsquest/docker-radicale:latest"])

        imaps, smtps, api = published(MAIL, 3993), published(MAIL, 3465), published(MAIL, 8080)
        davp = published(DAV, 5232)
        args.api = api

        def api_ready():
            r = urllib.request.Request(f"http://127.0.0.1:{api}/api/service/readiness")
            return urllib.request.urlopen(r, timeout=3).status == 200

        wait_for(api_ready, "GreenMail")
        for u in ("ann", "bob"):
            r = urllib.request.Request(
                f"http://127.0.0.1:{api}/api/user", method="POST", headers={"Content-Type": "application/json"},
                data=json.dumps({"email": f"{u}@example.com", "login": f"{u}@example.com", "password": PW}).encode())
            urllib.request.urlopen(r, timeout=10).read()
        ann_dav = Dav(davp, ctx, "ann@example.com")

        def dav_ready():
            return ann_dav.req("PROPFIND", "/", "", {"Depth": "0"})[0] in (207, 200, 301, 302)

        wait_for(dav_ready, "Radicale")
        # The calendar and the address book of ann (a server that makes none by itself).
        mk = '<?xml version="1.0"?><C:mkcalendar xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav"><D:set><D:prop><D:displayname>Calendar</D:displayname><C:supported-calendar-component-set><C:comp name="VEVENT"/><C:comp name="VTODO"/></C:supported-calendar-component-set></D:prop></D:set></C:mkcalendar>'
        s, t = ann_dav.req("MKCALENDAR", "/ann@example.com/calendar/", mk, {"Content-Type": "application/xml"})
        check(s in (200, 201), "the calendar is made on the test server", (s, t))
        tasks = mk.replace("<D:displayname>Calendar</D:displayname>", "<D:displayname>Tasks</D:displayname>")
        s, t = ann_dav.req("MKCALENDAR", "/ann@example.com/tasks/", tasks, {"Content-Type": "application/xml"})
        check(s in (200, 201), "the task list is made on the test server", (s, t))
        mkb = '<?xml version="1.0"?><D:mkcol xmlns:D="DAV:" xmlns:CR="urn:ietf:params:xml:ns:carddav"><D:set><D:prop><D:resourcetype><D:collection/><CR:addressbook/></D:resourcetype><D:displayname>Contacts</D:displayname></D:prop></D:set></D:mkcol>'
        s, t = ann_dav.req("MKCOL", "/ann@example.com/contacts/", mkb, {"Content-Type": "application/xml"})
        check(s in (200, 201), "the address book is made on the test server", (s, t))

        opts = {
            "listen": f"127.0.0.1:{public}", "public_url": f"http://127.0.0.1:{public}", "consent_listen": f"127.0.0.1:{consent}", "ingress_listen": f"127.0.0.1:{ingress}",
            "ingress_trust": "127.0.0.1", "data_dir": os.path.join(work, "data"), "timezone": "Europe/Paris",
            "accounts": [{"person": "ann", "name": "Home", "user": "ann@example.com", "password": PW,
                          "imap_host": "127.0.0.1", "imap_port": imaps, "smtp_host": "127.0.0.1", "smtp_port": smtps,
                          "dav_url": f"https://127.0.0.1:{davp}"},
                         {"person": "ann", "name": "Work", "user": "bob@example.com", "password": PW,
                          "imap_host": "127.0.0.1", "imap_port": imaps, "smtp_host": "127.0.0.1", "smtp_port": smtps,
                          "dav_url": f"https://127.0.0.1:{davp}"},
                         {"person": "ann", "name": "Dead", "user": "dead@example.com", "password": PW,
                          "imap_host": "127.0.0.1", "imap_port": dead_port, "smtp_host": "127.0.0.1", "smtp_port": dead_port,
                          "dav_url": f"https://127.0.0.1:{dead_port}"}],
        }
        with open(os.path.join(work, "options.json"), "w") as f:
            json.dump(opts, f)
        env = {**os.environ, "MAILCP_EXTRA_CA": os.path.join(certs, "ca.pem"), "MAILCP_NET_TIMEOUT": "5"}
        logf = open(os.path.join(work, "mailcp.log"), "w")
        server = subprocess.Popen([args.bin, "--options", os.path.join(work, "options.json")], env=env, stdout=logf, stderr=subprocess.STDOUT)
        ing = f"http://127.0.0.1:{ingress}"
        wait_for(lambda: urllib.request.urlopen(f"http://127.0.0.1:{public}/health", timeout=3).status == 200, "mailCP")
        r = urllib.request.Request(
            f"{ing}/keys/create", method="POST",
            headers={"X-Remote-User-Name": "ann", "Origin": ing, "Sec-Fetch-Site": "same-origin", "Content-Type": "application/x-www-form-urlencoded"},
            data=urllib.parse.urlencode({"name": "e2e", "level": "full", "area_mail": "1", "area_calendar": "1", "area_contacts": "1", "all": "1"}).encode())
        html = urllib.request.urlopen(r, timeout=20).read().decode()
        key = html.split("<span class=code>")[1].split("<")[0].strip()
        mcp = Mcp(f"http://127.0.0.1:{public}/mcp", key)
        tools = mcp.rpc("tools/list")["result"]["tools"]
        names = [t["name"] for t in tools]
        print(f"{len(names)} tools offered to a full-access key")
        if args.dump_schemas:
            for t in tools:
                print(t["name"], json.dumps(t["inputSchema"]["properties"] and {k: v.get("type") for k, v in t["inputSchema"]["properties"].items()}), t["inputSchema"].get("required"))
            return
        keys_scenario(ing, mcp, key)
        ann = imap_box(imaps, ctx, "ann@example.com")
        bob = imap_box(imaps, ctx, "bob@example.com")
        called = set()

        several = ("search_mails", "today", "list_accounts")

        def call(_tool, **a):
            called.add(_tool)
            # Three mailboxes: the tools that do not search them all say which one they mean.
            if _tool not in several and "account" not in a:
                a["account"] = "home"
            return mcp.call(_tool, **a)

        for folder in ("Sent", "Drafts", "Trash"):
            ann.create(folder)
        scenario(call, check, ann, bob, ann_dav, imaps, smtps, ctx)
        extra(call, check, ann, bob, ann_dav, imaps, smtps, ctx, dead_port)
        backups_scenario(args, work)
        uploads_scenario(call, check, public, key, imaps, ctx)
        non_google_notes_scenario(call, check, imaps, ctx)
        notes_scenario(args, work, certs, ctx, imaps, smtps)
        missing = [n for n in names if n not in called]
        check(not missing, "every tool offered was called once", missing)
    finally:
        if server:
            server.terminate()
            try:
                server.wait(10)
            except subprocess.TimeoutExpired:
                server.kill()
        remove_containers()
        try:
            hole.close()
        except Exception:
            pass
        log = ""
        try:
            log = open(os.path.join(work, "mailcp.log")).read()
        except Exception:
            pass
        if PW + "\n" in log or "BEGIN" in log:
            check(False, "the server log holds no secret")
        shutil.rmtree(work, ignore_errors=True)
    print("\nALL CHECKS PASSED" if not failures else f"\n{len(failures)} CHECK(S) FAILED: {failures}")
    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    main()
