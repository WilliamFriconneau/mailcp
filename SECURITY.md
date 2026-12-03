# Security

## What is exposed

Only the **public listener** (default port 8795) is meant to be reachable from the internet:

| Path | Needs |
|---|---|
| `/mcp` | a valid access token (OAuth) or a key made on the page |
| `/.well-known/*`, `/oauth/register`, `/oauth/token` | nothing (standard OAuth); registration is limited to known redirect addresses and 5 per minute |
| `/oauth/authorize` | an **invitation code** (one use, one hour) made on the private page |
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
`/data/state.key`, created at the first start with mode 0600.

- **The key is in `/data`, so it is in the Home Assistant add-on backups.** A restore brings it back together with
  `state.json`, which is what makes a restore work; but anyone who holds a backup holds both files and can decrypt the
  secrets. The encryption keeps a copy of `state.json` alone (or a file shown by mistake) from giving the secrets away; it
  does not protect a full copy of the data directory, nor a compromise of the running add-on, because the program itself
  must decrypt the secrets to present them to the mail server. Protect backups like passwords.
- **A missing or wrong key stops the start.** If `state.key` is lost, damaged or does not match `state.json`, the program
  refuses to start with an explicit message: it never starts empty over secrets it cannot read, and never makes a new key
  over them. Restore both files from the same backup.
- **Migration is automatic.** A `state.json` from an earlier version, with passwords in clear, is read at the first start and
  rewritten encrypted, and the key is made then.

The refresh token is never shown, logged or returned by a tool. Access tokens live in memory only. A Google or Microsoft
access can be withdrawn at any time in the account's security page. Sign-ins in progress (state and PKCE verifier) are kept
in memory for ten minutes. Prefer application passwords for mailboxes that have them.

Before an event, task or contact is changed or deleted, a copy of the previous version is kept under `backups/` in the
data directory. Mails are never erased by the tools: "delete" moves to the trash.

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
