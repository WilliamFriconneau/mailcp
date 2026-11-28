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
| Default servers | IMAP, SMTP, CalDAV/CardDAV used by a mailbox that names none (mailbox.org by default) |
| Mailboxes | mailboxes set here; `person` is the Home Assistant user name that owns it |

People add their own mailboxes on the page: each Home Assistant user sees only their own mailboxes and connections.

## Rights

When a connection is approved the person ticks what it may do. Nothing about sending is ticked by default. A connection
can be revoked on the page at any time; its tokens stop working immediately.

## Backups

The add-on is backed up cold. The backup includes the mailbox logins (in clear, in `state.json`): protect your backups.
