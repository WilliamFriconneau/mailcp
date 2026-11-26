# Mail MCP

Mail, calendars, tasks and contacts for AI assistants over MCP, with sign-in for Claude on the web.

## Quick start

1. Start the add-on. Open **Mail** in the sidebar and add your mailbox (an application password if your provider has
   two-step verification). The add-on checks the login before it saves.
2. Make the MCP address public and the page private (see below), set **Public address** in the options, restart.
3. In Claude, add a custom connector with `<public address>/mcp`. When Claude asks you to sign in, make an invitation
   code on the page (**Connect Claude on the web**) and type it on the page that opens, then choose what Claude may do.

## Exposing it with Tailscale

On the machine that runs Tailscale (for example the Home Assistant host):

```sh
tailscale funnel --bg --https=8443 http://<home-assistant-ip>:8795   # public: MCP and OAuth
tailscale serve  --bg --https=8796 http://<home-assistant-ip>:8796   # private: the page, from your tailnet
```

Funnel only allows the ports 443, 8443 and 10000. Set **Public address** to the funnel address
(`https://<machine>.<tailnet>.ts.net:8443`), **Trusted proxy addresses** to the address of that machine as the add-on
sees it, and list your Tailscale login in **Tailscale users** (`you@example.com=ha_user_name` to use the page of an
existing Home Assistant user).

## Options

| Option | Meaning |
|---|---|
| Time zone | for events and tasks, e.g. `Europe/Paris` |
| Public address | where Claude reaches the server, no path |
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
