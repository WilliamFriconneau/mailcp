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

A connection carries the rights its owner ticked: areas (mail, send, calendar, contacts), read-only or not, and which
mailboxes. A tool outside the rights is not listed and is refused if called. A read-only connection can never change
anything or send. Tokens last an hour and are refreshed with rotating refresh tokens; a refresh keeps the rights.
Revoking a connection invalidates its tokens at once.

## Stored data

The state file (`state.json` under the data directory, mode 0600) holds the mailbox logins **in clear** (the program must
present them to the mail server), and only hashes of tokens, codes and invitations. The refresh token of a Google or Microsoft mailbox is kept the same way (clear, mode 0600): it is the equivalent of a
password, and is never shown, logged or returned by a tool. Access tokens live in memory only. Treat the data directory
like the passwords it holds, and prefer application passwords; a Google or Microsoft access can be withdrawn at any time in
the account's security page. Sign-ins in progress (state and PKCE verifier) are kept in memory for ten minutes. Home Assistant add-on backups include it.

Before an event, task or contact is changed or deleted, a copy of the previous version is kept under `backups/` in the
data directory. Mails are never erased by the tools: "delete" moves to the trash.

## Content from third parties

Mail, calendar and contact content is written by others. The tools mark it as data and the server's instructions tell the
model not to act on it. This reduces, but cannot remove, the risk of prompt injection: grant **read-only** connections
when an assistant does not need to act, and do not tick *Send mail* unless it does.

## Reporting

Please open a private security advisory on the repository.
