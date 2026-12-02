#!/usr/bin/env python3
"""End-to-end test of the OAuth consent page in a real browser (headless Chromium, which applies the CSP).

It starts the binary on free loopback ports with a temporary state, registers an OAuth client whose redirect is
http://127.0.0.1:<port>/cb, opens the consent page in the browser, clicks "Autoriser" and checks that the browser
reaches the loopback address with a code. It also checks the defaults, the refusal when no mailbox is ticked, that
"Lecture seule" greys the areas (and that a real click on them does nothing), and that the rights reach the tools.

Needs Python 3 with the `websockets` package and a Chromium binary (CHROMIUM, `chromium` by default). Nothing leaves
the machine and no mailbox is contacted.

    cargo build && python3 tests/e2e/consent.py [--bin target/debug/mailcp] [--shots DIR]
"""

import argparse
import asyncio
import base64
import hashlib
import http.server
import json
import os
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
import urllib.request

try:
    import websockets
except ImportError:
    sys.exit("this test needs the `websockets` Python package")

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def http_call(method, url, headers=None, body=None):
    data = body.encode() if isinstance(body, str) else body
    req = urllib.request.Request(url, data=data, method=method, headers=headers or {})

    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *a, **k):
            return None

    opener = urllib.request.build_opener(NoRedirect)
    try:
        with opener.open(req, timeout=20) as r:
            return r.status, r.read().decode(), dict(r.headers)
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode(), dict(e.headers)


class Callback(http.server.BaseHTTPRequestHandler):
    """The return address of the client: it records what the browser asked for."""

    hits = []
    seen = threading.Event()

    def do_GET(self):
        Callback.hits.append(self.path)
        Callback.seen.set()
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.end_headers()
        self.wfile.write(b"client callback reached")

    def log_message(self, *a):
        pass


class Browser:
    def __init__(self, chromium, profile):
        self.proc = subprocess.Popen(
            [
                chromium,
                "--headless=new",
                "--no-sandbox",
                "--disable-gpu",
                "--no-first-run",
                "--remote-debugging-port=0",
                f"--user-data-dir={profile}",
                "--window-size=1100,1500",
                "about:blank",
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        port_file = os.path.join(profile, "DevToolsActivePort")
        for _ in range(100):
            if os.path.exists(port_file) and len(open(port_file).read().split()) >= 2:
                break
            time.sleep(0.1)
        else:
            raise RuntimeError("the browser did not start")
        self.port = int(open(port_file).read().split()[0])
        self.n = 0
        self.events = []
        self.waiters = {}

    async def open(self):
        req = urllib.request.Request(f"http://127.0.0.1:{self.port}/json/new?about:blank", method="PUT")
        target = json.load(urllib.request.urlopen(req, timeout=10))
        self.ws = await websockets.connect(target["webSocketDebuggerUrl"], max_size=64 * 1024 * 1024)
        self.reader = asyncio.create_task(self._read())
        for m in ("Page.enable", "Runtime.enable", "Log.enable", "Network.enable"):
            await self.send(m)

    async def _read(self):
        async for raw in self.ws:
            msg = json.loads(raw)
            if "id" in msg:
                fut = self.waiters.pop(msg["id"], None)
                if fut and not fut.done():
                    fut.set_result(msg)
            else:
                self.events.append(msg)

    async def send(self, method, **params):
        self.n += 1
        fut = asyncio.get_running_loop().create_future()
        self.waiters[self.n] = fut
        await self.ws.send(json.dumps({"id": self.n, "method": method, "params": params}))
        msg = await asyncio.wait_for(fut, 30)
        if "error" in msg:
            raise RuntimeError(f"{method}: {msg['error']}")
        return msg.get("result", {})

    async def js(self, expr):
        r = await self.send("Runtime.evaluate", expression=expr, returnByValue=True, awaitPromise=True)
        if "exceptionDetails" in r:
            raise RuntimeError(f"js error in {expr!r}: {r['exceptionDetails']}")
        return r["result"].get("value")

    async def goto(self, url):
        self.events.clear()
        await self.send("Page.navigate", url=url)
        await self.settled()

    async def settled(self, timeout=15):
        """Waits for the page load that follows an action."""
        end = time.time() + timeout
        await asyncio.sleep(0.2)
        while time.time() < end:
            if await self.js("document.readyState") == "complete":
                return
            await asyncio.sleep(0.1)
        raise RuntimeError("the page did not finish loading")

    async def rect(self, selector):
        r = await self.js(
            "(()=>{const e=document.querySelector(%s);if(!e)return null;e.scrollIntoView({block:'center'});"
            "const b=e.getBoundingClientRect();return [b.x+b.width/2,b.y+b.height/2]})()" % json.dumps(selector)
        )
        if r is None:
            raise RuntimeError(f"no element for {selector}")
        return r

    async def click(self, selector):
        """A real mouse click at the centre of the element: what is under the pointer receives it."""
        x, y = await self.rect(selector)
        for kind in ("mouseMoved", "mousePressed", "mouseReleased"):
            await self.send(
                "Input.dispatchMouseEvent", type=kind, x=x, y=y, button="left", buttons=1, clickCount=1
            )

    async def shot(self, path):
        data = await self.send("Page.captureScreenshot", format="png", captureBeyondViewport=True)
        with open(path, "wb") as f:
            f.write(base64.b64decode(data["data"]))

    def csp_violations(self):
        """What the browser reported as blocked by the CSP: console messages and blocked requests."""
        out = []
        for e in self.events:
            m, p = e.get("method", ""), e.get("params", {})
            if m == "Log.entryAdded" and "Content Security Policy" in json.dumps(p):
                out.append(json.dumps(p)[:300])
            elif m == "Network.loadingFailed" and p.get("blockedReason") == "csp":
                out.append(json.dumps(p)[:300])
            elif m == "Runtime.consoleAPICalled" and "Content Security Policy" in json.dumps(p):
                out.append(json.dumps(p)[:300])
        return out

    async def close(self):
        try:
            await self.ws.close()
        except Exception:
            pass
        self.proc.terminate()
        try:
            self.proc.wait(10)
        except subprocess.TimeoutExpired:
            self.proc.kill()


class Failure(Exception):
    pass


def check(cond, what, detail=None):
    print(("  ok    " if cond else "  FAIL  ") + what)
    if not cond and detail:
        print("        " + str(detail))
    if not cond:
        raise Failure(what)


def pkce():
    verifier = secrets.token_urlsafe(48)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    return verifier, challenge


async def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--bin", default=os.path.join(ROOT, "target", "debug", "mailcp"))
    ap.add_argument("--shots", default="")
    args = ap.parse_args()
    chromium = os.environ.get("CHROMIUM") or shutil.which("chromium") or shutil.which("chromium-browser")
    if not chromium:
        sys.exit("no Chromium found (set CHROMIUM)")
    if args.shots:
        os.makedirs(args.shots, exist_ok=True)

    work = tempfile.mkdtemp(prefix="mailcp-e2e-")
    public, consent, ingress, cb = free_port(), free_port(), free_port(), free_port()
    pub = f"http://127.0.0.1:{public}"
    ing = f"http://127.0.0.1:{ingress}"
    options = {
        "listen": f"127.0.0.1:{public}",
        "consent_listen": f"127.0.0.1:{consent}",
        "ingress_listen": f"127.0.0.1:{ingress}",
        "ingress_trust": "127.0.0.1",
        "data_dir": os.path.join(work, "data"),
        "public_url": pub,
        "accounts": [
            {"person": "ann", "name": "Home", "user": "ann@example.com", "password": "not-a-real-password"},
            {"person": "ann", "name": "Work", "user": "ann@example.org", "password": "not-a-real-password"},
        ],
    }
    opts = os.path.join(work, "options.json")
    json.dump(options, open(opts, "w"))
    server = subprocess.Popen([args.bin, "--options", opts], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    callback = http.server.ThreadingHTTPServer(("127.0.0.1", cb), Callback)
    threading.Thread(target=callback.serve_forever, daemon=True).start()
    browser = None
    try:
        for _ in range(100):
            try:
                if http_call("GET", f"{pub}/health")[0] == 200:
                    break
            except Exception:
                time.sleep(0.1)
        else:
            raise RuntimeError("the server did not start")
        print(f"server on {pub}, return address http://127.0.0.1:{cb}/cb")

        status, text, _ = http_call("GET", f"{pub}/health")
        health = json.loads(text)
        check(health["ok"] and health["accounts"] == 2 and "ann" not in text, "health answers with counts and no personal data")

        redirect = f"http://127.0.0.1:{cb}/cb"
        status, text, _ = http_call(
            "POST",
            f"{pub}/oauth/register",
            {"Content-Type": "application/json"},
            json.dumps({"client_name": "Client E2E", "redirect_uris": [redirect]}),
        )
        check(status in (200, 201), "the client registers with a loopback return address")
        client_id = json.loads(text)["client_id"]

        def invite():
            status, text, _ = http_call(
                "POST",
                f"{ing}/invite",
                {"X-Remote-User-Name": "ann", "Origin": ing, "Sec-Fetch-Site": "same-origin"},
                "",
            )
            code = text.split("<span class=code>")[1].split("<")[0].strip()
            return code

        def authorize_url(state):
            verifier, challenge = pkce()
            q = urllib.parse.urlencode(
                {
                    "response_type": "code",
                    "client_id": client_id,
                    "redirect_uri": redirect,
                    "state": state,
                    "code_challenge": challenge,
                    "code_challenge_method": "S256",
                }
            )
            return f"{pub}/oauth/authorize?{q}", verifier

        browser = Browser(chromium, os.path.join(work, "profile"))
        await browser.open()
        await browser.send("Emulation.setUserAgentOverride", userAgent="Mozilla/5.0 e2e", acceptLanguage="fr-FR,fr;q=0.9")

        async def open_consent(state):
            url, verifier = authorize_url(state)
            await browser.goto(url)
            await browser.js(f"document.querySelector('#invite').value={json.dumps(invite())}")
            await browser.click("button")
            await browser.settled()
            return verifier

        def exchange(code, verifier):
            body = urllib.parse.urlencode(
                {
                    "grant_type": "authorization_code",
                    "code": code,
                    "client_id": client_id,
                    "redirect_uri": redirect,
                    "code_verifier": verifier,
                }
            )
            status, text, _ = http_call("POST", f"{pub}/oauth/token", {"Content-Type": "application/x-www-form-urlencoded"}, body)
            check(status == 200, "the code is exchanged for a token")
            return json.loads(text)["access_token"]

        def tools(token):
            status, text, _ = http_call(
                "POST",
                f"{pub}/mcp",
                {"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
                json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}),
            )
            return {t["name"] for t in json.loads(text)["result"]["tools"]}

        # ---- 1. defaults, then Allow ----
        print("consent page, defaults")
        verifier = await open_consent("state-one")
        check(await browser.js("document.documentElement.lang") == "fr", "the page is in French")
        check("Client E2E" in await browser.js("document.querySelector('.cname').textContent"), "the client name is shown prominently")
        check(await browser.js("document.querySelector('input[name=level][value=full]').checked"), "level: everything is selected")
        for z in ("mail", "calendar", "contacts"):
            check(await browser.js(f"document.querySelector('input[name=area_{z}]').checked"), f"area {z} is ticked")
        check(not await browser.js("document.querySelector('input[name=all]').checked"), "all mailboxes is not ticked by default")
        check(await browser.js("[...document.querySelectorAll('input[name^=acct_]')].every(e=>!e.checked)"), "no mailbox is ticked by default")
        check(await browser.js("getComputedStyle(document.querySelector('.s-full')).display") != "none", "the summary of the level is shown")
        text = await browser.js("document.body.textContent")
        check("L\u2019assistant" in text or "L'assistant" in text, "the page says \"l'assistant\"")
        check(not any(w in text for w in ("Il lit", "Il peut", "Elle veut", "Elle demande")), "no gendered pronoun for the assistant or the application")
        if args.shots:
            await browser.shot(os.path.join(args.shots, "consentement-defaut.png"))

        print("Allow with no mailbox: refused with a clear message")
        await browser.click("button[name=decision][value=allow]")
        await browser.settled()
        check("Cochez au moins une boîte" in await browser.js("document.body.innerText"), "a clear message asks for a mailbox")
        check(not Callback.seen.is_set(), "nothing was sent to the client")

        print("Allow with a mailbox ticked")
        await browser.click("input[name=acct_home]")
        Callback.seen.clear()
        await browser.click("button[name=decision][value=allow]")
        for _ in range(100):
            if Callback.seen.is_set():
                break
            await asyncio.sleep(0.1)
        check(Callback.seen.is_set(), "the browser reached the return address on the loopback")
        location = await browser.js("location.href")
        qs = urllib.parse.parse_qs(urllib.parse.urlparse(location).query)
        check(location.startswith(f"http://127.0.0.1:{cb}/cb?") and "code" in qs, "the address holds a code")
        check(qs.get("state") == ["state-one"], "the state is given back")
        check(not browser.csp_violations(), "the browser reported no CSP violation", browser.csp_violations())
        names = tools(exchange(qs["code"][0], verifier))
        check("send_mail" in names and "create_draft" in names and "read_mail" in names, "everything is available to the client")

        # ---- 2. read only greys the others ----
        print("consent page, read only")
        Callback.seen.clear()
        verifier = await open_consent("state-two")
        style = "getComputedStyle(document.querySelector(%s)).%s"
        check(await browser.js(style % ("'.zones'", "pointerEvents")) == "auto", "areas are active at first")
        await browser.click("input[name=level][value=readonly]")
        check(await browser.js("document.querySelector('input[name=level][value=readonly]').checked"), "read only is selected (radio)")
        check(not await browser.js("document.querySelector('input[name=level][value=full]').checked"), "the other levels are cleared (exclusive)")
        await asyncio.sleep(0.5)  # the greying is a short transition
        check(await browser.js(style % ("'.zones'", "pointerEvents")) == "none", "the areas are inactive")
        check(float(await browser.js(style % ("'.zones'", "opacity"))) < 0.6, "the areas are greyed")
        before = await browser.js("document.querySelector('input[name=area_mail]').checked")
        await browser.click("input[name=area_mail]")
        check(await browser.js("document.querySelector('input[name=area_mail]').checked") == before, "a click on a greyed area changes nothing")
        check(await browser.js("getComputedStyle(document.querySelector('.s-readonly')).display") != "none", "the read only summary is shown")
        check(await browser.js("getComputedStyle(document.querySelector('.s-full')).display") == "none", "the other summaries are hidden")
        await browser.click("input[name=all]")
        await asyncio.sleep(0.5)
        check(await browser.js(style % ("'.boxlist'", "pointerEvents")) == "none", "ticking all mailboxes greys the list")
        if args.shots:
            await browser.shot(os.path.join(args.shots, "consentement-lecture-seule.png"))
        Callback.seen.clear()
        await browser.click("button[name=decision][value=allow]")
        for _ in range(100):
            if Callback.seen.is_set():
                break
            await asyncio.sleep(0.1)
        check(Callback.seen.is_set(), "allowing read only reaches the return address too")
        qs = urllib.parse.parse_qs(urllib.parse.urlparse(await browser.js("location.href")).query)
        ro_token = exchange(qs["code"][0], verifier)
        names = tools(ro_token)
        check("read_mail" in names and "list_events" in names, "read only: the tools that read exist")
        check(not names & {"send_mail", "create_draft", "trash_mail", "create_event", "send_draft", "invite"}, "read only: no tool writes or sends")
        check(not browser.csp_violations(), "still no CSP violation")

        # ---- 3. the connections of the owner ----
        print("page of the owner")
        owner = {"X-Remote-User-Name": "ann"}
        status, text, _ = http_call("GET", f"{ing}/", owner)
        conn_ids = sorted(set(p.split('"')[0] for p in text.split('name=id value="')[1:] if p.startswith("ann-")))
        check(status == 200 and len(conn_ids) == 1, "one connection is listed (the same client, approved twice)", (status, conn_ids, text[:300]))
        check(f"<code>{client_id[:6]}</code>" in text and "UTC" in text, "its short client id and approval time are shown")
        status, text, _ = http_call(
            "POST",
            f"{ing}/connections/update",
            {**owner, "Origin": ing, "Sec-Fetch-Site": "same-origin", "Content-Type": "application/x-www-form-urlencoded"},
            urllib.parse.urlencode({"id": conn_ids[0], "label": "Pro assistant", "level": "drafts", "area_mail": "1", "area_calendar": "1", "acct_home": "1"}),
        )
        check(status == 302, "a connection is renamed and its level changed without a new sign-in")
        await browser.send("Network.setExtraHTTPHeaders", headers=owner)
        await browser.goto(f"{ing}/")
        check("Pro assistant" in await browser.js("document.body.innerText"), "the new name is shown")
        check("Brouillons sans envoi" in await browser.js("document.body.innerText"), "the new level is shown")
        check("send_mail" not in tools(ro_token) and "create_draft" in tools(ro_token), "the connection now sees drafts but no send tool")

        async def choose(level, expect_send, expect_draft):
            """Opens the connection's form, clicks a level and Save with the mouse, then asks the server for the tools."""
            await browser.goto(f"{ing}/")
            await browser.js("[...document.querySelectorAll('details')].filter(d=>/Renommer/.test(d.querySelector('summary').textContent)).forEach(d=>d.open=true)")
            form = "form[action$='connections/update']"
            await browser.click(f"{form} input[name=level][value={level}]")
            check(await browser.js(f"document.querySelector(\"{form} input[name=level][value={level}]\").checked"), f"level {level} is selected on the page")
            await browser.click(f"{form} button")
            await browser.settled()
            check("k=ok" in await browser.js("location.href"), f"saving level {level} is accepted")
            names = tools(ro_token)
            check(("send_mail" in names) == expect_send and ("send_draft" in names) == expect_send, f"after {level}: send tools {'offered' if expect_send else 'absent'}")
            check(("create_draft" in names) == expect_draft, f"after {level}: draft tools {'offered' if expect_draft else 'absent'}")
            await browser.goto(f"{ing}/")
            check(await browser.js(f"document.querySelector(\"form[action$='connections/update'] input[name=level][value={level}]\").checked"), f"the page shows level {level} as stored")

        # Everything, then twice more (down and up again): each change is stored and effective without a new sign-in.
        await choose("full", True, True)
        await choose("readonly", False, False)
        await choose("drafts", False, True)
        await choose("full", True, True)
        if args.shots:
            await browser.js("[...document.querySelectorAll('details')].filter(d=>/Journal|Renommer/.test(d.querySelector('summary').textContent)).forEach(d=>d.open=true)")
            await browser.shot(os.path.join(args.shots, "connexions.png"))
        check(not browser.csp_violations(), "the page of the owner has no CSP violation")
        print("\nALL CHECKS PASSED")
    finally:
        if browser:
            await browser.close()
        callback.shutdown()
        server.terminate()
        try:
            server.wait(10)
        except subprocess.TimeoutExpired:
            server.kill()
        log = server.stdout.read() if server.stdout else ""
        secrets_seen = [w for w in ("not-a-real-password",) if w in log]
        shutil.rmtree(work, ignore_errors=True)
        if secrets_seen:
            print("FAIL: the server log holds a password")
            sys.exit(1)


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except Failure:
        sys.exit(1)
