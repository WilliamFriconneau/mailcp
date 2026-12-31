# Security

## What is exposed

Only the **public listener** (default port 8795) is meant to be reachable from the internet:

| Path | Needs |
|---|---|
| `/mcp` | a valid access token (OAuth) or a key made on the page |
| `/.well-known/*`, `/oauth/register`, `/oauth/token` | nothing (standard OAuth); registration is limited to known redirect addresses and 5 per minute |
| `/oauth/authorize`, `/oauth/loculus/callback` | a sign-in with an account listed in `oidc_people` (OpenID Connect with PKCE, bound to the browser by a cookie), or an **invitation code** (one use, one hour) made on the private page |
| everything else | answers 404 |

The page (mailboxes, connections, invitation codes, keys) answers only on the private listener behind Tailscale serve
and on the Home Assistant ingress listener. Who is visiting is believed only from the configured proxy addresses
(`identity_trust`, the Home Assistant proxy). Forms are checked against cross-site requests (`Sec-Fetch-Site`/`Origin`).

## What a connection can do

A connection carries rights: areas (mail, send, calendar, contacts), read-only or not, and which mailboxes. A new
connection or key has every right unless its owner restricts it in the advanced settings; a stored connection keeps the
rights it was given. A tool outside the rights is not listed and is refused if called. A read-only connection can never change
anything or send. Tokens last an hour and are refreshed with rotating refresh tokens; a refresh keeps the rights.
Revoking a connection invalidates its tokens at once.

## Stored data

The state file (`state.json` under the data directory, mode 0600) holds the mailbox logins and only hashes of tokens,
codes and invitations. The **passwords and the refresh tokens of Google and Microsoft accounts are encrypted** in it
with XChaCha20-Poly1305 (each value is written `enc:v2:<base64>`, bound to its account and field; the older `enc:v1:` is still read and rewritten), under a random 32-byte key kept in
a key file: `MAILCP_KEY_FILE`, by default `<data_dir>/state.key`. The key file is created at the first start with mode 0600,
in a folder created with mode 0700.

- **Where the key is.** In the Home Assistant add-on the key is `/share/mailcp/state.key`, in the Share folder (the add-on
  maps `share:rw`), **outside `/data`**. A backup of the add-on is a copy of `/data`: it holds `state.json`, the encrypted
  safety copies and the journal, but **not the key**, so someone who holds that backup alone cannot decrypt the secrets
  nor the copies. Outside Home Assistant the default is the data directory itself, as before: set `MAILCP_KEY_FILE` to keep
  the key elsewhere.
- **The limit.** A **full backup of Home Assistant that includes the Share folder also contains the key**, and then holds
  both. Exclude the Share folder from full backups (or protect those backups like passwords). The encryption does not
  protect against a compromise of the running add-on or of the machine, because the program itself must decrypt the secrets
  to present them to the mail server. The key must be backed up separately (and kept apart from the add-on backup) if you
  want to restore on another machine without reconnecting.
- **A missing or wrong key stops the start.** If the key file is lost, damaged or does not match `state.json`, or is lost
  while sealed safety copies exist (even with no secret in `state.json`), the program
  refuses to start with an explicit message: it never starts empty over secrets it cannot read, and never makes a new key
  over them or over the copies. Restore the key file that goes with the state.
- **The way out, on purpose.** `reset_secrets` (add-on option, or `MAILCP_RESET_SECRETS=1`) makes a new key, **empties every
  encrypted secret** (mailbox passwords and refresh tokens) and marks the Google and Microsoft mailboxes as to reconnect; a
  mailbox with a password has to be added again. It is logged without any secret. It does nothing when the key does open
  the secrets, so leaving it on cannot empty them again; set it back to false after the start. The key file it replaces is not overwritten without a trace: it is renamed `state.key.old-<date>-<time>` (mode 0600) next to the new one.
- **Migration is automatic.** A `state.json` from an earlier version, with passwords in clear, is read at the first start and
  rewritten encrypted, and the key is made then. A key left in `<data_dir>/state.key` by an earlier version is moved to the
  configured place when that is elsewhere: copied, synced, read back and compared, and only then removed. If both files exist
  and differ, the start fails, nothing is overwritten, and the message says what each of the two opens (the secrets of `state.json`, a safety copy) and which to keep; `reset_secrets` does not resolve that state, one of the two files has to be deleted. Two names for the same file (a `..` alias, a symbolic link, a hard link) are recognised and nothing is removed. A file at the configured place that is not 32 bytes (a leftover of a crash) while a valid old key exists is kept as `.old-<date>-<time>` and the move goes on.

The refresh token is never shown, logged or returned by a tool. Access tokens live in memory only. A Google or Microsoft
access can be withdrawn at any time in the account's security page. Sign-ins in progress (state and PKCE verifier) are kept
in memory for ten minutes. Prefer application passwords for mailboxes that have them.

**Safety copies.** Before an event, task or contact is changed or deleted, a copy of the previous version is kept under
`backups/` in the data directory, **encrypted** with the same key and format (`enc:v2:`), bound to its place
`backup/<person>/<mailbox>/<file name>`, and removed after **30 days** (by the time stamp of its name, or the date of the file):
at the start, after each new copy and once a day. If the copy cannot be written the change is not made. Copies written in clear
by an earlier version are encrypted at the first start. `mailcp backup-show <file>` prints the clear text. Mails are never
erased by the tools: "delete" moves to the trash.

**Journal.** The activity log of each connection and the exchanges of tokens keep at most 200 lines **and for 30 days**:
older lines are removed when a line is written, at the start and once a day, and are not shown. They hold no mail content,
recipient or secret.

**Access keys expire.** A key made on the page lasts 30, 90, 180 (default) or 365 days. An expired key is refused like any
expired token; the page keeps its connection to renew or revoke it. Renewing pushes the expiry of the same key back (its value
does not change). A key made before keys expired gets 180 days from the first start of this version and has to be renewed
once on the page before then. OAuth access and refresh tokens are unchanged (an hour, and 90 days rotating).


The optional **meeting notes** sign-in adds the Google scope `drive.meet.readonly` (read only, Drive files made by Google
Meet), only for a sign-in whose owner ticked it; the only Drive call is a file export. Documents and notes mails are third-party
content like any other mail. A Gemini notes mail is recognised by the exact domain of its sender (`google.com` or a subdomain) and,
when the receiving server wrote an `Authentication-Results` header, by its DKIM verdict for google.com; without that header (a
server that does not write one) only the sender's address is checked, which a forged From can imitate. Claude notes mails are
recognised by their sender address alone (no DKIM check), and give only a title and a link.

## Content from third parties

Mail, calendar and contact content is written by others. The tools mark it as data and the server's instructions tell the
model not to act on it. This reduces, but cannot remove, the risk of prompt injection: restrict a connection
(advanced settings: read-only, or without *Send mail*) when an assistant does not need to act. New connections are not
restricted by default.

## Reporting

Please open a private security advisory on the repository.
