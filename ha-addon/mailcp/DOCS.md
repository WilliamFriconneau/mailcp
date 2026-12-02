# Mail MCP

Mail, calendars, tasks and contacts for AI assistants over MCP, with sign-in for Claude on the web.

## Quick start

1. Start the add-on. Open **Mail** in the sidebar and add your mailbox (an application password if your provider has
   two-step verification). The add-on checks the login before it saves.
2. Open the add-on log, approve the Tailscale node once (see below); the public address is then shown there.
3. In Claude, add a custom connector with `<public address>/mcp/<your name>`. When Claude asks you to sign in, make an invitation
   code on the page (**Connect Claude on the web**) and type it on the page that opens, then choose what Claude may do.

## Exposing it with Tailscale

By default the add-on joins your tailnet as its own node and publishes itself:

- **Funnel** (public, port 443): `https://<node>.<tailnet>.ts.net/mcp/<person>` and the OAuth endpoints;
- **Serve** (your tailnet only, port 8796): the page.

The first start, open the add-on **Log**: it shows an address to approve the node once (or set **Tailscale auth key**
to skip it). You may then disable the key expiry of the node in the Tailscale admin console. Funnel must be allowed for
your tailnet. The public address is filled in by the add-on; you never type it.

To use your own proxy instead, turn **Own Tailscale node** off, enable the ports 8795 and 8796 in the Network tab, set
**Public address** and (for Tailscale identities on the page) **Trusted proxy addresses**, and list the logins in
**Tailscale users** (`you@example.com=ha_user_name` to use the page of an existing Home Assistant user).

## Options

| Option | Meaning |
|---|---|
| Time zone | for events and tasks, e.g. `Europe/Paris` |
| Own Tailscale node / Node name | the add-on publishes itself (default on, node `mailcp`) |
| Public address | only with your own proxy: where Claude reaches the server, no path |
| Private address of the page | optional, shown on the page |
| Trusted proxy addresses | addresses whose Tailscale identity headers are believed |
| Tailscale users | logins allowed on the page, `login` or `login=person` |
| Administrators | people who also see and revoke every connection |
| More redirect addresses | other assistants allowed to register |
| Google client ID / secret | the OAuth client made in Google Cloud, to add Google accounts (see below) |
| Microsoft application (client) ID | the application registered in Microsoft Entra (public client, no secret), to add Microsoft accounts |
| Redirect address | optional: replaces the default `<private address of the page>/connect/callback` |
| Default servers | IMAP, SMTP, CalDAV/CardDAV used by a mailbox that names none (mailbox.org by default). The CalDAV/CardDAV address (`dav_url`, here or on a mailbox) **must start with `https://`**: a plain `http://` address, even `localhost`, now stops the add-on from starting |
| Mailboxes | mailboxes set here; `person` is the Home Assistant user name that owns it |

People add their own mailboxes on the page: each Home Assistant user sees only their own mailboxes and connections.

## Google and Microsoft accounts (Gmail, Outlook.com, Microsoft 365)

A mailbox can be signed in with a password (as before) or with a **Google** or **Microsoft** account, through OAuth 2.0.
Why: Google answers `401` to a password on CalDAV and CardDAV
([Google Calendar API, CalDAV guide](https://developers.google.com/calendar/caldav/v2/guide), read 2026-12-02), and
Microsoft is retiring passwords on Outlook.com and has no CalDAV or CardDAV, so its calendars, tasks and contacts are
read through Microsoft Graph. Passwords and application passwords keep working unchanged for every other provider.

What each provider gives:

| | Google | Microsoft |
|---|---|---|
| Mail | `imap.gmail.com:993`, `smtp.gmail.com:587` (STARTTLS), SASL XOAUTH2 | `outlook.office365.com:993`, `smtp-mail.outlook.com:587`, XOAUTH2 |
| Calendars | CalDAV `apidata.googleusercontent.com/caldav/v2/` | Microsoft Graph `/me/calendars`, `/me/events` |
| Tasks | **not available**: Google's CalDAV does not support `VTODO` (same guide); the task tools answer with a clear error | Microsoft To Do through Graph (`/me/todo/lists`) |
| Contacts | CardDAV `www.googleapis.com/carddav/v1/` | Graph `/me/contacts`, `/me/contactFolders` |

The tools, their inputs and outputs are the same as for a password mailbox. Rights per connection, read-only and the
ban on sending by default apply exactly the same. Tokens are never shown on the page, never written to the log and never
returned by an MCP tool.

### Step by step: Google Cloud

1. Open <https://console.cloud.google.com/> and create a **project** (for example `mailcp`).
2. **APIs & Services → Library**: enable **Gmail API**, **CalDAV API** (the CalDAV guide asks for it) and the **People API**
   (the contacts, which CardDAV serves; see <https://developers.google.com/people/carddav>).
3. **OAuth consent screen** (now called *Google Auth Platform*): user type **External**, give an app name and your
   address as contact, and add the scopes `https://mail.google.com/`, `https://www.googleapis.com/auth/calendar`,
   `https://www.googleapis.com/auth/carddav` (and `openid`, `email`).
4. **Publish the app: set its publishing status to "In production".** This matters: *"A Google Cloud Platform project with
   an OAuth consent screen configured for an external user type and a publishing status of "Testing" is issued a refresh
   token expiring in 7 days"* unless only name, email and profile scopes are asked
   ([Using OAuth 2.0 to Access Google APIs](https://developers.google.com/identity/protocols/oauth2), official documentation,
   read 2026-12-02). In test mode the mailbox would ask to be reconnected every week. Google then shows an
   "unverified app" warning at sign-in, because `https://mail.google.com/` is a restricted scope; for an app used by you
   alone, continue past it. Google's rules for unverified apps (user limit, warning) were **not** checked while writing
   this: read them in the console before relying on them.
5. **Clients → Create client → Web application.** Under **Authorized redirect URIs** add the address shown on the page
   under *Add a Google or Microsoft account → Address to declare* (see below). Google compares it exactly, scheme, case
   and trailing slash included ([Google, OAuth 2.0 for web server applications](https://developers.google.com/identity/protocols/oauth2/web-server), read 2026-12-02).
6. Copy the **Client ID** and **Client secret** into the add-on options *Google client ID* and *Google client secret*,
   save and restart the add-on.

### Step by step: Microsoft Entra

1. Open <https://entra.microsoft.com/> → **Entra ID → App registrations → New registration**.
2. Name it (`mailcp`). Supported account types: **Accounts in any organizational directory and personal Microsoft
   accounts** (this is what allows Outlook.com and Microsoft 365 alike).
3. Platform and URI: under **Authentication → Add a platform → Mobile and desktop applications**, add as a custom
   redirect URI the address shown on the page (below). Set **Allow public client flows** to **Yes**. The add-on is a
   *public client*: it uses PKCE and has no secret, so do not create one and do not use the *Web* platform (it would require
   a secret to redeem the code). This choice follows the Microsoft guidance that public clients must not send a secret
   when redeeming a code ([OAuth 2.0 authorization code flow](https://learn.microsoft.com/en-us/entra/identity-platform/v2-oauth2-auth-code-flow), updated 2026-01-09, read 2026-12-02).
4. **API permissions → Add a permission**, delegated permissions:
   - *Microsoft Graph*: `Calendars.ReadWrite`, `Tasks.ReadWrite`, `Contacts.ReadWrite`, `User.Read`, `offline_access`;
   - *APIs my organization uses → Office 365 Exchange Online*: `IMAP.AccessAsUser.All` and `SMTP.Send`.
   IMAP and SMTP need their own `outlook.office.com` scopes: a token is valid for one resource only, so the add-on keeps
   two access tokens (one for Outlook, one for Graph) and gets both from the same refresh token (documented in the page above:
   scopes of several resources can be requested at the first step, and each token request names the scopes of one resource).
   On a work or school account an administrator may have to grant consent, and IMAP and authenticated SMTP must be enabled
   for the mailbox in Exchange Online.
5. Copy the **Application (client) ID** (on the Overview page) into the option *Microsoft application (client) ID*,
   save and restart the add-on.

### The redirect address to declare

It is the private address of the page, which Tailscale Serve publishes on port 8796, followed by `/connect/callback`:

`https://<node name>.<your tailnet>.ts.net:8796/connect/callback`

With the default node name: `https://mailcp.<your tailnet>.ts.net:8796/connect/callback`. The page prints the exact
address it uses (open **Add a Google or Microsoft account → Address to declare**); copy it from there. To use another
address, fill the option *Redirect address*. Declare the same address at Google and at Microsoft.

### Adding the account

1. Open **Mail** in the sidebar. Under *Add a Google or Microsoft account*, press **Add a Google account** (or Microsoft).
   The sign-in opens in a **new tab** (the providers refuse to be shown inside Home Assistant).
2. Sign in and accept. If the tab then shows the page of the add-on, the mailbox is added: nothing more to do.
3. If the tab shows an error or an empty page (for example because the browser is not on your tailnet), that does not
   matter: **copy the address of the tab and paste it in the field under the buttons** (*After signing in, copy the address of
   the tab and paste it here*), then press **Finish adding the account**. The address carries the one-time code; the
   sign-in lasts ten minutes and works once.

The address of the account is read from the provider (Google userinfo, Microsoft Graph `/me`) and the mailbox is created
with it. If the provider later refuses the saved sign-in (`invalid_grant`: password changed, access revoked, token
expired), the mailbox is marked **To reconnect** on the page and its tools answer so; press **Reconnect** and sign in with
the same account.

### Good to know

- **Gmail labels are folders.** `list_folders` shows `[Gmail]/All Mail` (role All), Important, Starred (Flagged), Sent Mail,
  Drafts, Spam (Junk) and Trash. A mail has a different `uid` in each folder. `archive_mail` moves a mail out of the Inbox
  (it stays in All Mail); `tag_mail` with a label adds the label (the mail is copied into the label's folder and stays in
  the Inbox) or, with `remove`, removes it. `create_folder` creates a label; the system folders cannot be renamed or deleted.
- **Sent mail:** Gmail and Outlook file what they send in Sent themselves, so the add-on does not add a copy.
- **Microsoft:** tasks are those of Microsoft To Do (the uid is `list~task`); a due date without a time is a date. Contacts
  keep one mobile number: further mobile numbers are stored as home numbers.
- **Attendees:** `create_event` has no attendees parameter and never adds any, on any account; if one is passed anyway,
  its answer says so. Use `invite`, which mails the invitation as for any mailbox.
  `invite` checks every address first and refuses the whole call, naming the bad one, if an address is not valid (for
  example one containing a line break).
- **After a send:** once the SMTP server has accepted a mail, a later failure (copy in Sent, Answered or Forwarded flag,
  removal of the sent draft) never turns the answer into an error: the answer says the mail was sent and adds a warning, so
  that the assistant does not send it twice.
- **Deleting and moving mail:** a server with `MOVE` moves the mail directly. Otherwise the add-on copies, flags `\Deleted`
  and removes that one message with `UID EXPUNGE` (capability `UIDPLUS`). A server with neither is refused (*this server does
  not support UIDPLUS: deletion refused so as not to purge other messages*): the add-on never issues a global `EXPUNGE`, which
  would also purge mail you flagged `\Deleted` yourself.
  If `UID EXPUNGE` fails after the flag was set, the flag is taken off again and the error says where the mail is (when it
  was a move, in both folders).
- Google offers no tasks over CalDAV: `list_tasks`, `create_task`, `complete_task` and `delete_task` answer with an error.
- **Not yet checked against real accounts** (written from the providers' documentation, tested with fake servers only):
  the XOAUTH2 login on Gmail and Outlook, Google's CalDAV discovery and `expand` of recurring events, Google CardDAV paths,
  Microsoft time-zone names in task due times, the exact consent wording of both consoles, and the Gmail label commands.
  If one of them fails on your account, the error text of the tool says which call was refused.

## Proxy in front of the add-on

The limits per client address (sign-in attempts, registrations) count the address in the `X-Forwarded-For` header, and only
when the request comes from a private address (a proxy on the same machine or network). Several lines of that header are
read as one list, and **the rightmost entry is the one used**: the proxy in front of the add-on must **append** the address
of its client to the header, and not pass on a header written by the
client as if it were its own. An entry that is not an IP address is ignored and the address of the proxy is used instead.

## Rights

When a connection is approved the person ticks what it may do. Nothing about sending is ticked by default. A connection
can be revoked on the page at any time; its tokens stop working immediately.

## Backups

The add-on is backed up cold. The backup includes the mailbox logins and the refresh tokens of Google and Microsoft accounts, which are **encrypted** in `state.json` (XChaCha20-Poly1305) with a key in `state.key`, **in the same `/data` directory and so in the backup**: a restore brings the key back with the file, and anyone who holds the backup can decrypt the secrets, so protect your backups. If `state.key` is missing or does not match, the add-on refuses to start (it never starts empty); restore both files from the same backup. A `state.json` from an earlier version, with passwords in clear, is encrypted automatically at the first start.
