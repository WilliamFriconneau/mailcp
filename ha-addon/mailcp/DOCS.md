# mailCP

Mail, calendars, tasks and contacts for AI assistants over MCP, with sign-in for Claude on the web.

## Quick start

1. Start the add-on. Open **Mail** in the sidebar, type the address of your mailbox and press **Continue** (see
   [The page](#the-page)). The add-on checks the login before it saves.
2. Open the add-on log, approve the Tailscale node once (see below); the public address is then shown there.
3. In Claude, add a custom connector with `<public address>/mcp/<your name>`. When Claude asks you to sign in, make an invitation
   code on the page (**Connect Claude on the web**) and type it on the page that opens, then choose what Claude may do.

## Signing in with an account (instead of an invitation code)

When an OpenID Connect provider is set, adding the connector opens the provider's sign-in, then the approval page of this
server: no code to copy. Only the accounts you list get in; an account at the provider is not enough.

1. At the provider, register an application for this server: authorization code with **PKCE** (public client, no
   secret), with the redirect address `<public address>/oauth/signin/callback` for each public address.
2. In the add-on options:

| Option | Value |
|---|---|
| `oidc_issuer` | the issuer of the provider, exactly as its `/.well-known/openid-configuration` writes it |
| `oidc_client_id` | the client identifier of the application |
| `oidc_client_secret` | only if the provider does not accept a public client |
| `oidc_people` | one line per account, `account=person`: the account is its identifier (`sub`), or a verified e-mail address |

An account that is not listed sees a page with its identifier, ready to copy into `oidc_people`. Invitation codes still
work (link on that page, or `idp=invite` added to the approval address), and connections already made are not touched.
The return to the server happens in the browser that started the sign-in, within ten minutes.

The same four settings and `src/signin.rs` fit any other MCP server: one application per server at the same provider.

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
| Reset stored secrets (emergency) | `reset_secrets`, **false** by default. Only for a restore on another machine where the encryption key is missing or cannot open the stored secrets (see *Backups*); it does not resolve a state with two different key files. It is set back to false after the start that used it |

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

The tools, their inputs and outputs are the same as for a password mailbox. Rights per connection (level, areas,
mailboxes) apply exactly the same. Tokens are never shown on the page, never written to the log and never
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
   under *Help for Google and Microsoft* (see below). Google compares it exactly, scheme, case
   and trailing slash included ([Google, OAuth 2.0 for web server applications](https://developers.google.com/identity/protocols/oauth2/web-server), read 2026-12-02).
6. Copy the **Client ID** and **Client secret** into the add-on options *Google client ID* and *Google client secret*,
   save and restart the add-on.

### Optional: meeting notes (Gemini) from Google Drive

The tool `meeting_notes` reads the Google Doc that a Gemini "Notes: ..." mail links to. This needs one more scope,
`https://www.googleapis.com/auth/drive.meet.readonly` (*View Drive files created or edited by Google Meet*), listed by Google
as a **restricted** scope ([Drive API, choose scopes](https://developers.google.com/workspace/drive/api/guides/api-specific-auth), read 2026-12-03)
and accepted by `files.export` ([reference](https://developers.google.com/workspace/drive/api/reference/rest/v3/files/export), read 2026-12-03).
It is narrower than `drive.readonly`: Google introduced it for the files Meet creates (transcripts, notes, recordings;
[Google Workspace Updates, 2024-07-11](https://workspaceupdates.googleblog.com/2024/07/access-google-meet-artificats-with-new-drive-api-oauth-scope.html)).

1. In the same Google Cloud project, enable the **Google Drive API** (APIs & Services → Library).
2. Add the scope to the **consent screen** (Data access / scopes). Without it, Google refuses the sign-in that asks for it.
3. On the page, tick **Meeting notes (Drive, read only)** when adding a Google mailbox, or press **Turn on meeting notes
   (Drive)** on a mailbox already connected. Google asks for the extra permission; the mailbox, its name and its
   settings are kept. The option is off by default and a mailbox signed in without it behaves exactly as before.

mailCP only calls `GET /drive/v3/files/{id}/export` (Markdown, then plain text if Drive refuses that type); it never writes,
shares or deletes a file. If the permission is missing or was withdrawn, a Gemini item answers `drive_access_not_granted`; if the
Drive API is not enabled in the project, `drive_api_not_enabled`. Only the Inbox folder is searched for notes mails.
Not checked against a real account: whether the exported text includes the transcript tab of a Gemini Doc, and Google's rules
for an unverified app that asks a restricted scope.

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
address it uses (open **Help for Google and Microsoft** under the *Add a mailbox* card); copy it from there. To use another
address, fill the option *Redirect address*. Declare the same address at Google and at Microsoft.

### Adding the account

1. Open **Mail** in the sidebar, type the address in *Add a mailbox* and press **Continue**. For a Google or Microsoft
   address, press **Sign in with Google** (or Microsoft): the provider's page opens on that address (`login_hint`), in a
   **new tab** (the providers refuse to be shown inside Home Assistant).
2. Sign in and accept. If the tab then shows the page of the add-on, the mailbox is added: nothing more to do.
3. If the tab shows an error or an empty page (for example because the browser is not on your tailnet), that does not
   matter: **copy the address of the tab and paste it in the field folded under the button** (*Finish the sign-in by hand*),
   then press **Finish adding**. The address carries the one-time code; the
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

**Three levels.** The page that asks you to approve a connection, each connection of the owner page and the key form
have the same choice: *Everything (read, drafts, send)*, *Drafts, no sending* (reads, sorts and writes drafts; send, reply,
forward, send a draft and invite do not exist for it) and *Read only* (never changes anything, never sends). **Everything
is the default**, with every area ticked (mail, calendars and tasks, contacts). *Read only* greys out the other tool
options, and the server enforces it even if the browser did not. It is the assistant that allows or refuses each tool on
its side.

**Mailboxes.** *All mailboxes, future ones included* is not ticked by default and each mailbox is unticked: tick at least
one, or the page says so. A mailbox added later is reached by the connections that cover *All mailboxes*; a connection
limited to named mailboxes does not reach it.

**Rename and change afterwards.** On the owner page each connection shows its client, a short client id, when it was
approved, its rights and its mailboxes. You can give it a name of your own (for example "mailCP pro") and change level,
areas and mailboxes without signing in again; it applies at once.

**Activity log.** Under each connection, folded: the last 200 tool calls (time, tool, mailbox, outcome, and the
idempotency key of a send) and the token exchanges, failures included, **for 30 days at most**: an older line is removed
(when a line is written, at the start and once a day) and is no longer shown. No mail content, recipient, code or token is kept.

**Access keys expire.** The *Keys for local tools* form asks for a lifetime: 30, 90, **180 (default)** or 365 days. Each key
on the page shows its expiry date, with a warning in the last 14 days. **Renew** (with the lifetime of your choice) pushes
the expiry back, counting from today, **for the same key**: its value does not change, so the tool that uses it has nothing
to reconfigure. An expired key is refused like any expired token, and its connection stays on the page to be renewed or
revoked. The OAuth tokens of assistants that sign in are not affected.
**Keys made before this version never expired:** at the first start of this version each of them receives an expiry of 180 days
from that start. Renew it once on the page before then (the key itself does not change), or it will be refused.

**A mail is sent once.** Tools that send take an optional `idempotency_key`. The same key again, or a draft already sent,
sends nothing and answers with the first answer. A send that failed frees its key.

**Calendar subscriptions (ICS).** On the page, *Add a calendar published by address*: a name and an `https://` or
`webcal://` address. It is read only: `list_events`, `free_slots` and `calendars` include it; every other tool refuses it.
The feed is fetched with a 20 s limit and a 5 MiB cap and kept five minutes. The address (often a secret) is kept
encrypted and never shown. Addresses of private networks are refused.

**Health and watchdog.** `GET /health` (on the public address, the private one and the add-on page port) answers with
counts only: `ok`, `version`, `accounts`, `oauth_errors_24h`, `last_ok_provider_call`. The add-on declares it as its
`watchdog`; the program also exits with an error if a listener stops.

**Pending approvals survive a restart.** A consent page left open while the server restarts still works (for ten minutes
at most); an older one shows "the request has expired".

**Existing connections do not change.** A connection or key made before this version keeps exactly the rights stored with
it (for example mail, calendars and contacts without sending, which was the old default): opening the page, restarting or
updating the add-on does not widen it. To give it more, open its form on the page, choose the level and save; or revoke it
and connect again, which now starts at Everything. The rights apply at once, without a new
sign-in.

The fixes to sending (a mail is not sent twice) and to `create_event` (no invitation is sent by creating an event; use
`invite`) are bug fixes, not restrictions: they are the same for every connection.

A connection can be revoked on the page at any time, after a confirmation; its tokens stop working immediately.

## The page

The page (the **Mail** entry of Home Assistant, or the private address of the add-on) is in French, and in English when
the browser's `Accept-Language` prefers it. It uses no script and no external resource, and keeps the same content
security policy as before.

**Adding a mailbox** takes two steps. 1) Type the address and press **Continue**. 2) The server recognises the provider
from the address:

| The address | What is offered |
|---|---|
| `gmail.com`, `googlemail.com`; or a domain whose mail exchangers (MX) are `aspmx.l.google.com` or `*.google.com` (Google Workspace) | **Sign in with Google**: the sign-in described below, opened with the address as `login_hint` |
| `outlook`, `hotmail`, `live`, `msn` with `.com` or a country ending (`outlook.fr`, `hotmail.co.uk`); or MX `*.mail.protection.outlook.com` (Microsoft 365) | **Sign in with Microsoft**, same way |
| anything else | a password field (an application password if two-step verification is on). The servers are filled in; **Advanced settings** stay folded |

The name of the mailbox is optional and defaults to the address. The MX lookup asks the DNS resolvers of the add-on's
machine (`/etc/resolv.conf`) and sends the domain only, never the address nor a password.

For another provider the servers come from, in this order: a short list of providers (mailbox.org, Yahoo, Fastmail,
free.fr, orange.fr, laposte.net); the Mozilla *autoconfig* file the domain publishes itself
(`https://autoconfig.<domain>/mail/config-v1.1.xml` or `https://<domain>/.well-known/autoconfig/mail/config-v1.1.xml`,
see [Mozilla, Thunderbird autoconfiguration](https://wiki.mozilla.org/Thunderbird:Autoconfiguration), read 2026-12-02: the
wiki lists `http://` addresses too, the add-on asks `https://` only). Only IMAP with TLS from the first byte and SMTP on
the same terms (port 465) are used, as that is all the server speaks: a provider that only offers STARTTLS for
sending (for example iCloud) is not filled in. Mozilla's central database and Microsoft's Autodiscover are **not** used.
When nothing is found, the settings are shown open with a warning, filled with the add-on's default servers: check them.
The login is tried before the mailbox is saved; a failure shows the form again, filled in, without the password.

**Each mailbox** shows its name, address, kind of sign-in (Google, Microsoft, password) and its state: *OK*, or *To
reconnect* with its button. *Test* shows one line per check (mail login, calendars). *Delete* leads to a page that asks
again (*Confirm deletion* / *Cancel*); the page is rendered by the server because a `<dialog>` needs a script, which the
security policy of the page forbids. Revoking a connection asks the same way. A mailbox defined in the add-on options
shows *Defined in the add-on configuration: edit it there* and has no Delete button.

The detection rules and the choice of provider follow the documentation of the providers
([Google, OAuth 2.0 for web server applications](https://developers.google.com/identity/protocols/oauth2/web-server),
updated 2026-11-19, and [Microsoft identity platform, authorization code flow](https://learn.microsoft.com/en-us/entra/identity-platform/v2-oauth2-auth-code-flow),
both document `login_hint`; read 2026-12-02). The MX record format is that of
[RFC 1035](https://datatracker.ietf.org/doc/html/rfc1035). That Google Workspace and Microsoft 365 are recognised by
those MX names is a rule given by the maintainers of this add-on, not a statement of either provider's documentation;
a domain behind a mail filter (other MX names) is shown as "other provider" and asks for a password.

## Backups

The add-on is backed up cold: Home Assistant copies `/data` while the add-on is stopped.

**What an add-on backup contains.** `state.json` (mailbox logins, hashes of tokens and codes, the journal) in which the
passwords and the refresh tokens of Google and Microsoft accounts are **encrypted** (XChaCha20-Poly1305), and the safety
copies kept before an event, task or contact is changed or deleted, also **encrypted** with the same key. **The key is not in
the backup**: it is the file `/share/mailcp/state.key` in the Share folder (the add-on maps `share:rw`), created with mode 0600
in a folder of mode 0700. Someone who holds an add-on backup alone cannot read the secrets nor the copies. **A full backup of
Home Assistant that includes the Share folder also contains the key**: exclude Share from full backups, or protect them like
passwords. Back up `/share/mailcp/state.key` separately, apart from the add-on backups, if you want to restore on another machine
without reconnecting the mailboxes.

**Safety copies.** Files under `backups/` in `/data`, kept for **30 days** then removed (at the start, after each new copy and
once a day). To read one, for example to restore an event by hand, run in the add-on (Terminal add-on, `docker exec`):
`mailcp backup-show /data/backups/<person>/<mailbox>/<file>`; it prints the clear text. The command finds the key by itself at `/share/mailcp/state.key`,
even in a shell opened with `docker exec` where `MAILCP_KEY_FILE` is not set (only the start script of the add-on sets it for the
server). If it answers "cannot read the key file", give the key explicitly:
`MAILCP_KEY_FILE=/share/mailcp/state.key mailcp backup-show /data/backups/<person>/<mailbox>/<file>`.

**Update from an earlier version.** Nothing to do. At the first start the key that was in `/data/state.key` is copied to
`/share/mailcp/state.key`, read back and compared, and only then removed from `/data`; the safety copies still in clear are
encrypted in place and the ones older than 30 days are removed; journal lines older than 30 days are removed; each access key
without expiry receives 180 days (see *Access keys expire*). If both key files exist and differ, the add-on refuses to start and
touches nothing: its message says what each of the two opens (the secrets of `state.json`, a safety copy), which to keep and which to delete. **`reset_secrets` does not resolve this state**: one of the two files has to be deleted first. If
the file at `/share/mailcp/state.key` is not 32 bytes (what a crash leaves) while `/data/state.key` holds a valid key, the add-on keeps
it as `state.key.old-<date>-<time>` (mode 0600) in the same folder and goes on with the move.

**Going back** to an earlier version of the add-on is possible only by also putting the key back at `/data/state.key` (copy
`/share/mailcp/state.key` there): an earlier version looks only there, and would otherwise refuse to start (or, with nothing stored, make its own key: first point below). Its safety copies stay encrypted and unreadable by it, which does not stop it from working, and the access keys keep
the expiry date they were given. Three things to know:

- *If you went back with no mailbox password or token stored* (so there was nothing to protect and you did not copy the key),
  the earlier version made its own key in `/data/state.key`, and any mailbox you added then was encrypted with it. On the update
  the add-on stops with "two different encryption keys" and says what each key opens; the one that opens `state.json` is that
  `/data/state.key`. **First read the third point below about the safety copies**, then keep it and delete the other: remove
  `/share/mailcp/state.key` (from the Share folder, the Terminal add-on or Samba), then start the add-on again; it moves
  `/data/state.key` to `/share/mailcp/state.key` by itself. If the message says that neither key opens everything, delete one of
  the two files anyway (`reset_secrets` cannot be used while both exist); if the one you kept cannot open the secrets, the add-on
  then stops with the usual message for a wrong key and `reset_secrets` becomes the way out (see *Restore on another machine*).
- *An access key that expires while the earlier version runs is lost.* The earlier version knows nothing of renewing: whenever
  it issues a token it deletes the tokens whose date has passed, and that includes an expired access key. After the update that
  key can no longer be renewed (nothing is left to renew): create it again on the page and give the new key to your tools. Renew
  the keys that are close to their date before going back.
- *The safety copies depend on the key of the Share folder.* The copies made by the current version before you went back are
  encrypted with `/share/mailcp/state.key`; the earlier version cannot read them and, in the case of the first point, its own
  key cannot either. **Before deleting `/share/mailcp/state.key`, copy it somewhere apart**: the copies stay useful for 30 days,
  and you read them with `MAILCP_KEY_FILE=<that copy> mailcp backup-show /data/backups/<person>/<mailbox>/<file>`. Without
  that copy they are lost once the other key is kept. Likewise, a key file that is lost or cut while only safety copies are
  encrypted (no password or token stored) also stops the start, with a message that names the safety copies; the add-on does
  not make a new key over them by itself, only `reset_secrets` does, and the old file is then kept as `state.key.old-...`.

**Restore on another machine.** Restore the add-on backup, then put the key back at `/share/mailcp/state.key` (from your
separate backup of the key) before starting the add-on. If the key is missing while `state.json` holds encrypted secrets, or while encrypted safety copies exist, the add-on
**refuses to start** (it never starts empty, and never makes a new key over secrets or copies it cannot read) and says what to do, and names the `state.key.old-...` files next to the key if there are any. If the key
is really lost: turn on **Reset stored secrets** (`reset_secrets: true`) and start. The add-on makes a new key, **empties every
encrypted secret** (mailbox passwords and refresh tokens), marks the Google and Microsoft mailboxes as *To reconnect* and the
password mailboxes as to add again (the mailboxes set in the add-on options come back by themselves), and logs the operation
without any secret. The key file that could not open the secrets (unreadable, cut, or another key) is **not overwritten without a trace**: it is renamed `state.key.old-<date>-<time>` (mode 0600, in the same folder as the key) before the new key is written. Delete it when you no longer need it; if it was only damaged or restored too late, put it back under its name to read the old secrets and copies again. Safety copies made with the lost key cannot be read any more. **Then set the option back to false** (it
does nothing harmful if you forget, since it only acts when the key file is missing or unreadable or cannot open the secrets, but it should not stay on).

A `state.json` from a still older version, with passwords in clear, is encrypted automatically at the first start.
