#!/usr/bin/env python3
"""End-to-end test against real mail and calendar servers, in containers of this test only.

It starts GreenMail (IMAP/SMTP over TLS) and Radicale (CalDAV/CardDAV over TLS) as containers named
`mailcp-e2e-*`, labelled `mailcp-e2e=1`, limited to 2 CPUs, with a throw-away certificate authority. It starts mailCP
on loopback with a password account on them (MAILCP_EXTRA_CA trusts that authority), then calls EVERY MCP tool once
over JSON-RPC and checks the outcome on the servers themselves. Containers are stopped and removed by name only.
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
MAIL = "mailcp-e2e-mail"
DAV = "mailcp-e2e-dav"
LABEL = "mailcp-e2e=1"
PW = "secret"
failures = []


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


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
    # By name only: never a filter that could match someone else's container.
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
        err, text = call("search_mails", subject=subject, folder=folder)
        data = jload(text) or []
        rows = [r for r in data if isinstance(r, dict) and subject in r.get("subject", "")]
        return str(rows[0]["uid"]) if rows else None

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
    imaps, smtps, api, davp = free_port(), free_port(), free_port(), free_port()
    public, consent, ingress = free_port(), free_port(), free_port()
    server = None
    try:
        remove_containers()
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
        sh(common + ["--name", MAIL, "-p", f"127.0.0.1:{imaps}:3993", "-p", f"127.0.0.1:{smtps}:3465", "-p", f"127.0.0.1:{api}:8080",
                     "-v", f"{certs}:/certs:ro", "-e",
                     "GREENMAIL_OPTS=-Dgreenmail.setup.test.imaps -Dgreenmail.setup.test.smtps -Dgreenmail.hostname=0.0.0.0 "
                     "-Dgreenmail.tls.keystore.file=/certs/keystore.p12 -Dgreenmail.tls.keystore.password=changeit",
                     "greenmail/standalone:latest"])
        sh(common + ["--name", DAV, "-p", f"127.0.0.1:{davp}:5232", "-v", f"{certs}:/certs:ro", "-v",
                     f"{os.path.join(work, 'radicale')}:/config:ro", "--tmpfs", "/data:rw,mode=1777", "tomsquest/docker-radicale:latest"])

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
            "listen": f"127.0.0.1:{public}", "consent_listen": f"127.0.0.1:{consent}", "ingress_listen": f"127.0.0.1:{ingress}",
            "ingress_trust": "127.0.0.1", "data_dir": os.path.join(work, "data"), "timezone": "Europe/Paris",
            "accounts": [{"person": "ann", "name": "Home", "user": "ann@example.com", "password": PW,
                          "imap_host": "127.0.0.1", "imap_port": imaps, "smtp_host": "127.0.0.1", "smtp_port": smtps,
                          "dav_url": f"https://127.0.0.1:{davp}"}],
        }
        with open(os.path.join(work, "options.json"), "w") as f:
            json.dump(opts, f)
        env = {**os.environ, "MAILCP_EXTRA_CA": os.path.join(certs, "ca.pem")}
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
        ann = imap_box(imaps, ctx, "ann@example.com")
        bob = imap_box(imaps, ctx, "bob@example.com")
        called = set()

        def call(_tool, **a):
            called.add(_tool)
            return mcp.call(_tool, **a)

        for folder in ("Sent", "Drafts", "Trash"):
            ann.create(folder)
        scenario(call, check, ann, bob, ann_dav, imaps, smtps, ctx)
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
