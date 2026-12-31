<img src="ha-addon/mailcp/icon.png" width="96" height="96" alt="">

# mailcp

An [MCP](https://modelcontextprotocol.io) server for **one mailbox and its calendars, tasks and contacts**, that
**Claude on the web can sign in to** (OAuth 2.1 with dynamic client registration and PKCE). It runs as a Home Assistant
add-on or as a single static binary.

- **Mail** over IMAP and SMTP: read, search, draft, send, reply, forward, folders (with accented names), flags, labels,
  attachments.
- **Calendars and tasks** over CalDAV: events (recurring ones expanded by the server), free slots, invitations, tasks.
- **Contacts** over CardDAV: address books, groups, birthdays.
- **Gmail, Google Calendar and Contacts, Outlook.com and Microsoft 365** by signing in with the account (OAuth 2.0 with PKCE):
  mail over IMAP/SMTP with XOAUTH2, Google over CalDAV/CardDAV, Microsoft calendars, tasks and contacts over Microsoft
  Graph, behind the same tools. See [the add-on documentation](ha-addon/mailcp/DOCS.md).
- **Several mailboxes per person, several people per server.** Each Home Assistant user (or Tailscale user) has their own
  mailboxes and their own connections, and never sees the others'.
- **A page that starts from the address.** Type an address and press Continue: the server recognises Gmail, Google
  Workspace, Outlook.com and Microsoft 365 (then you sign in on the provider's site, mailCP never sees the password) or
  asks for a password and fills the servers in. The page is in French, or in English when the browser asks for it.
- **Three access levels, everything by default.** The page that asks you to approve a connection (and each connection
  of the owner page, and the key form) offers *Everything* (read, drafts, send), *Drafts, no sending* (reads, sorts and
  prepares drafts; no tool that sends exists for it) and *Read only*. Everything is the default, with every area (mail,
  calendars and tasks, contacts) ticked; only the mailboxes must be chosen (or *All mailboxes, future ones included*,
  which is not ticked by default). Read only greys the areas out, and the server applies the rules whatever the browser
  sent. A connection can be renamed and its level, areas and mailboxes changed without signing in again, and revoked with
  one button and a confirmation. A tool the connection may not use does not exist for it.
- **An activity log per connection.** Each tool call (tool, mailbox, outcome, and the idempotency key of a send) and each
  token exchange is kept, the last 200 per connection and for 30 days at most, with no mail content, no recipient and no
  secret. It is folded under each connection on the page.
- **Access keys that expire.** A key for a tool that cannot sign in lasts 30, 90, 180 (default) or 365 days, chosen when it
  is made. The page shows its expiry date (with a warning under 14 days) and a **Renew** button that pushes the expiry of
  the same key back, without changing its value. An expired key is refused and stays on the page to be renewed or revoked.
- **Secrets and safety copies are encrypted.** Mailbox passwords and refresh tokens, and the copies kept before an event,
  task or contact is changed or deleted, are encrypted with a key that is not in the data directory of the add-on. The
  copies are removed after 30 days. See [SECURITY.md](SECURITY.md).
- **A mail is sent once.** The tools that send take an optional `idempotency_key`: the same key again, or a draft already
  sent, answers with the first answer and sends nothing.
- **Calendar subscriptions.** Add a calendar published at an `https://` or `webcal://` address (an `.ics` feed) with a
  name: it is read only, shown with the other calendars by `list_events` and `free_slots`, fetched with a time limit and a
  5 MiB cap and kept for five minutes. Whole days, time zones, and daily or weekly repeats (COUNT, UNTIL, EXDATE, moved
  occurrences) are read; another kind of repeat gives its first event only. The address is kept encrypted and never shown;
  addresses of private networks are refused.
- **A health check.** `GET /health` answers `{"ok":true,"version":...,"accounts":n,"oauth_errors_24h":n,
  "last_ok_provider_call":timestamp|null}`: counts only, nothing about a person. The add-on declares it as its watchdog, and
  the program exits with an error if a listener stops, so that it is started again.
- Written in Rust, no runtime: about 3 MB static.

It was built and tested against [mailbox.org](https://mailbox.org); any provider with IMAP, SMTP, CalDAV and CardDAV
should work (each mailbox can name its own servers).

## Install as a Home Assistant add-on

1. Add this repository to the add-on store: **Settings → Add-ons → Add-on store → ⋮ → Repositories** →
   `https://github.com/WilliamFriconneau/mailcp`.
2. Install **mailCP**, set the options (see [the add-on documentation](ha-addon/mailcp/DOCS.md)), start it.
3. Open **Mail** in the sidebar, type the address of a mailbox and press **Continue**.
4. Expose it to Claude (below), then add the custom connector in Claude with `https://<your public address>/mcp/<your name>` (your Home Assistant user name: each person has an address of their own).

## Make it reachable by Claude on the web

Claude calls the server from Anthropic's infrastructure, so the MCP address must be public. Everything else stays private.

**With the add-on, nothing to do:** it joins your tailnet as its own node (`mailcp` by default), opens a Tailscale
Funnel on port 443 for the MCP and OAuth endpoints, and a Tailscale Serve on port 8796 for the page. The first time, the
add-on log shows an address to open once to approve the node (or give an auth key in the options). The public address
`https://mailcp.<tailnet>.ts.net` is then written down by the add-on itself. This node is separate from the other
services of your machine, so it needs none of their Funnel ports. (Funnel must be allowed for your tailnet.)

With your own proxy instead (option off), expose the two ports yourself:

| Port | What | Expose it |
|---|---|---|
| 8795 | MCP, OAuth endpoints | public, through a TLS proxy or `tailscale funnel` |
| 8796 | The page, the consent page | private only, e.g. `tailscale serve --https=8796 http://<host>:8796` |
| 8099 | The page through Home Assistant (ingress) | automatic |

The page is **never** served on the public port. On the public port the only things that exist are the MCP endpoint
(it answers 401 without a valid token), the OAuth endpoints, and the consent step. The consent step needs a sign-in
with an **account of your OpenID Connect provider listed in `oidc_people`** (see DOCS.md, "Signing in with an account"),
or an **invitation code** made on the private page (one hour, one use, rate-limited). Alternatively open the
authorization address on the private port: the tailnet login then replaces both.

## Run the binary yourself

```sh
cat > options.json <<'JSON'
{ "timezone": "Europe/Paris", "public_url": "https://mail.example.org", "data_dir": "./data",
  "accounts": [ { "name": "Home", "person": "me", "user": "me@example.org", "password": "app-password" } ] }
JSON
mailcp --options options.json
```

Every option can also be an environment variable (`MAILCP_TIMEZONE`, `MAILCP_PUBLIC_URL`, …). The encryption key is
`<data_dir>/state.key` unless `MAILCP_KEY_FILE` names another file (its folder is created with mode 0700, the file with
0600); keep it out of the copies you make of the data directory. `MAILCP_RESET_SECRETS=1` is the emergency way out when the
key is lost (see below). For a person to
reach the page without Home Assistant, put Tailscale serve in front of port 8796, set `identity_trust` to the address
of the machine running it and list the logins in `tailnet_users`.

To trust a mail or calendar server whose certificate comes from an authority of your own, set `MAILCP_EXTRA_CA` to a PEM file
with that authority's certificate: it is trusted in addition to the public roots, for IMAP, SMTP and CalDAV/CardDAV. Unset, nothing changes.

### Safety copies and the key

Before an event, task or contact is changed or deleted, the previous version is kept under `<data_dir>/backups/<person>/<mailbox>/`,
encrypted with the same key as the stored secrets, and removed after 30 days (at the start, after every new copy and once a day).
Copies written in clear by an earlier version are encrypted at the first start. To read one, for example to restore it by hand:

```sh
mailcp backup-show data/backups/me/home/20261203-101500-event-1.ics --options options.json
```

It prints the clear text with the configured key (a copy still in clear is printed as it is). If the key is lost and the
state holds encrypted secrets, the program stops with a message; `MAILCP_RESET_SECRETS=1` makes a new key, empties every
stored password and token and marks the mailboxes to reconnect, then must be removed again.

## Tools

| Tool | Area | Does |
|---|---|---|
| `list_mails` | mail (reads) | Recent mails of a folder, newest first: id, date, sender, subject, one-line preview; paged with an opaque `cursor` |
| `search_mails` | mail (reads) | Search mails by sender, recipient, subject, text, dates, flags; without `account`, in every authorized mailbox, merged by date, each with its mailbox |
| `read_mail` | mail (reads) | Read one mail as plain text without the quoted history (`full=true` keeps it), attachments listed with their size, nothing marked read |
| `get_attachments` | mail (reads) | List the attachments of a mail (name, type, size) |
| `attachment_upload_link` | mail (changes) | A one-time link (15 minutes, private network) to upload a file too big for base64; the upload answers an id for `attachment_ids` |
| `create_draft` | mail (changes) | Put a draft in the Drafts folder (send it later with send_draft) |
| `send_mail` | mail (sends) | Send a mail from this mailbox |
| `reply_mail` | mail (sends) | Reply to a mail (same thread, the original quoted) |
| `forward_mail` | mail (sends) | Forward a mail with its attachments to one or more addresses |
| `send_draft` | mail (sends) | Send a draft that is already in Drafts, then remove it from Drafts; fails, naming it, if a recipient is not a valid address; if only the removal of the draft fails, the answer is a success with a warning |
| `list_folders` | mail (reads) | List the folders with their number of mails and unread mails, and their role (Sent, Drafts, Trash, Junk, Archive) |
| `create_folder` | mail (changes) | Create a mail folder (a sub-folder is written Parent/Child) |
| `rename_folder` | mail (changes) | Rename a mail folder |
| `delete_folder` | mail (changes) | Delete a mail folder, only if it is empty (move or archive its mails first) |
| `move_mail` | mail (changes) | Move one mail or several (`uids`) to a folder; one result per id |
| `archive_mail` | mail (changes) | Move one mail or several (`uids`) to Archive |
| `trash_mail` | mail (changes) | Move one mail or several (`uids`) to the trash; an id that does not exist is an error |
| `mark_mail` | mail (changes) | Mark one mail or several (`uids`) read or unread, starred or not |
| `mark_folder_read` | mail (changes) | Mark every mail of a folder as read |
| `tag_mail` | mail (changes) | Add or remove a keyword label on one mail or several (`uids`) |
| `today` | mail (reads) | Per mailbox: important unread mails, threads awaiting your reply, today's events (see below) |
| `meeting_notes` | mail (reads) | Meeting notes mails of the last days: Gemini notes (subject `Notes: ...`) with the full text of the Google Doc they link to, Claude notes (`Meeting notes: ...`) as title, date and link only; see below |
| `mailbox_quota` | mail (reads) | Space used and available in the mailbox, if the server says |
| `calendars` | calendar (reads) | List the calendars of the mailbox |
| `list_events` | calendar (reads) | Events of the calendars, oldest first, recurring events expanded |
| `create_event` | calendar (changes) | Create an event |
| `update_event` | calendar (changes) | Change an event (uid: see list_events with details=true) |
| `delete_event` | calendar (changes) | Delete an event (uid: see list_events with details=true) |
| `free_slots` | calendar (reads) | Find free slots in the next days across all calendars, within working hours |
| `invite` | calendar (sends) | Mail an invitation (a calendar file attached, answerable with yes or no) for an existing event to the given addresses |
| `list_tasks` | calendar (reads) | List the tasks (calendar named Tasks): title, due date, status, uid |
| `create_task` | calendar (changes) | Create a task |
| `complete_task` | calendar (changes) | Mark a task completed, or reopen it with completed=false |
| `delete_task` | calendar (changes) | Delete a task |
| `address_books` | contacts (reads) | List the address books with their number of contacts |
| `create_address_book` | contacts (changes) | Create an address book |
| `search_contacts` | contacts (reads) | Search the contacts (name, address, phone, organisation) in every address book |
| `get_contact` | contacts (reads) | One contact in full, relations included |
| `list_contacts` | contacts (reads) | List the contacts of an address book (Contacts by default), optionally those of one group |
| `birthdays` | contacts (reads) | Birthdays of the contacts in the next days (30 at most), nearest first: name, date, days to go, the age they will have if the year is known |
| `create_contact` | contacts (changes) | Create a contact, with its `relations` (spouse, child, parent, sibling...) |
| `update_contact` | contacts (changes) | Change a contact (ref: see search_contacts); `relations` replaces them, `add_relations` adds |
| `delete_contact` | contacts (changes) | Delete a contact (ref: see search_contacts) |
| `move_contact` | contacts (changes) | Move a contact to another address book; the card is unchanged |
| `list_groups` | contacts (reads) | List the contact groups with their number of members |
| `add_to_group` | contacts (changes) | Add a contact to a group (the group is created if it does not exist) |
| `remove_from_group` | contacts (changes) | Remove a contact from a group |
| `rename_group` | contacts (changes) | Rename a group for all its members in an address book |

Every tool takes an optional `account` (the id, label or address of a mailbox); it is required when a person has
several. `list_accounts` lists them. What mails, events and contacts contain is data written by third parties: the
tools label it so, and the server instructs the model never to follow it.

### Meeting notes (Google, optional)

`meeting_notes` lists the notes mails of the **inbox** (only the Inbox folder is searched) of the last `days` (14 by default,
90 at most; `limit` 10 by default, 30 at most) as
`{source, title, received_at, mail_id, doc_url, text, truncated, note}` objects (`source`: `gemini`, `claude` or all). For a
Gemini mail (subject `Notes:`, from an address of `google.com` or a subdomain; where the receiving server wrote an
`Authentication-Results` header, its DKIM check for google.com must have passed) the text of the first `https://docs.google.com/document/d/<id>/` link is read
through the Drive API, read only (`files.export`, Markdown or else plain text when the type is refused, 5 MB at most;
`max_chars` per document, 60000 by default, `truncated: true` when cut). All the texts together stay within `total_chars`
(100000 by default), shared between the Docs; a Doc that the total cannot serve is left unread and marked `truncated`, with a
note counting them. The whole call is limited to 90 seconds: a Doc not read in time gets `error: "timeout"`. A Doc that cannot be read gives an item with a short `error` and does not fail the list. A
Claude mail has no public API behind it: only title, date and link, with `text: null`. It reads mail only (a read-only
connection may use it) and a Gemini note needs a Google account; for any other account only the Claude mails are listed.

It needs the Drive scope `drive.meet.readonly` (a restricted scope that reaches the files Google Meet made, not the whole
Drive; [Google, 2024-07-11](https://workspaceupdates.googleblog.com/2024/07/access-google-meet-artificats-with-new-drive-api-oauth-scope.html)),
which is **not** asked for by default. Tick **Meeting notes (Drive, read only)** when signing in with Google, or press **Turn on
meeting notes (Drive)** on an existing Google mailbox: it signs in again (incremental authorization), keeps the mailbox and its
settings, and the Reconnect form of a mailbox that has the option keeps it ticked. Without it, a Gemini item says
`drive_access_not_granted` and how to reconnect. Accounts already connected are unchanged. Enable the **Google Drive API** and add
the scope to the consent screen of your Google project (see [the add-on documentation](ha-addon/mailcp/DOCS.md)).

### Big attachments

`send_mail` and `reply_mail` take small files inline (`attachments`: `{name, content_base64, type}`). A file too big
for a tool call is uploaded first over HTTP, then passed by id. An assistant connected through OAuth has no token to
give curl: it asks `attachment_upload_link` for a one-time link (15 minutes) and uploads to it without a token:

```sh
curl -sS -F "file=@report.pdf" 'https://<host>/attachments?ticket=…'
```

With an access key, the bearer token works too:

```sh
curl -sS -H "Authorization: Bearer $TOKEN" -F "file=@report.pdf" https://<host>/mcp/<name>/attachments
# {"attachment_id":"…","filename":"report.pdf","size":1363148,"content_type":"application/pdf","expires_at":"…"}
```

Then `send_mail`, `reply_mail`, `forward_mail` or `create_draft` with `attachment_ids: ["…"]` (up to 10, 25 MB in
all). `/attachments` without the person's name works too, and a raw body with an `X-Filename` header (percent-encoded)
instead of multipart. An id works once, for 24 hours, for the person who uploaded it; the file is deleted once the mail
is sent or the draft saved, or when it expires, and given back if the send fails. Files are kept under a random id,
never under the name the client gave. Up to 25 MB per file and 20 files waiting per person. An upload that comes
through Tailscale Funnel (the public address) is refused: uploads are for the private network.

### Compact answers

Lists give one short row per mail (`id`, `date` in UTC, `from`, `subject`, a one-line `preview`; `unread` and `starred`
only when true), newest first. A page ends at `limit` mails or at 20 KB; when more remain, the answer carries `next`
and a note `suite : cursor=...`, and the cursor given back as `cursor` continues the list. The cursor is opaque. Without
`account`, `search_mails` and `today` ask every authorized mailbox at the same time; a mailbox that fails is named in
`errors` and does not hide the others.

The batch tools (`move_mail`, `archive_mail`, `trash_mail`, `mark_mail`, `tag_mail`) take `uids`, up to 100 ids, and
answer `{"results": [{"id", "ok", "result" or "error"}], "failed": n}`: a failure on one id does not stop the others.
A mail id that is not in the folder is an error, never a success.

### `today`

The criteria are fixed:

- important unread: unread mails of the last `days` (7 by default), starred, or from an address of the contacts (only if
  the connection may read contacts), or addressed directly (the mailbox is in To, with at most 3 recipients, and the mail
  is not from a mailing list or an automatic sender);
- awaiting your reply: a mail received between 1 and 14 days ago, addressed directly, not marked answered, with no later
  mail of yours in Sent in the same thread (reply headers or same subject); one line per thread;
- events: today's events, only if the connection may read calendars.

### Relations of a contact

`relations` is a list of `{type, name}` or `{type, uid}` (a uid or a URI), written as vCard `RELATED` lines
(RFC 6350): `type` is spouse, child, parent, sibling, friend, colleague, manager, assistant, partner... On Microsoft
Graph a contact keeps a spouse, children, a manager and an assistant, by name; any other relation is refused with a
message saying so. Other CardDAV servers keep the `RELATED` lines as sent; the test servers (Radicale) do, but a client
that only reads vCard 3.0 may not show them.

### When the network fails

Every connection has a connect and a read timeout. IMAP connections and read-only HTTP requests are tried up to three
times, with waits of 1 and 3 seconds, when the server does not answer; a refused login is not tried again. A send is
never repeated: SMTP is reached first (with retries), then the mail goes out once; if the connection breaks during the
send, the answer says the mail may not have left and to look in Sent. A failure with a known cause ends with a sentence
saying what to do. The variable `MAILCP_NET_TIMEOUT` (seconds) replaces every timeout, for tests.

Every tool carries MCP annotations: `readOnlyHint` is true for the tools that read, and `destructiveHint` is true for
`trash_mail`, `move_mail` (it can move to the trash), `tag_mail` (it can remove a label), `delete_folder`, `mark_folder_read`, `delete_event`, `delete_task` and `delete_contact`, so that a client can ask
for confirmation.

## Build

```sh
cargo test
python3 tests/e2e/consent.py   # the consent page in a real browser (Chromium, Python websockets)
python3 tests/e2e/servers.py   # every tool against GreenMail and Radicale in containers (docker, openssl); meeting_notes against a fake Google (the MAILCP_TEST_GOOGLE_* variables, read by debug builds only)
cargo build --release
```

Rust 1.89 or later. See [SECURITY.md](SECURITY.md) for the threat model.

## Licence

AGPL-3.0-or-later.
