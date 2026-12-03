#!/usr/bin/with-contenv bashio
# The options of the add-on are written by Home Assistant to /data/options.json; the program reads them itself.
# State (mailboxes added on the page, connections, safety copies of what was deleted) lives under /data, which is part
# of the add-on backups. The key that encrypts the secrets of the state and the safety copies lives in /share/mailcp,
# which the backup of the add-on does not contain. An earlier key in /data is moved there at the start.
export MAILCP_DATA_DIR=/data
export MAILCP_KEY_FILE=/share/mailcp/state.key

# The add-on's own Tailscale node, so that it has a public address of its own (Funnel) and a private one for the page
# (Serve) without touching any other service of the machine. Userspace networking: no extra privileges.
if bashio::config.true 'tailscale'; then
  SOCK=/var/run/tailscale/tailscaled.sock
  TS="tailscale --socket=$SOCK"
  mkdir -p /data/tailscale /var/run/tailscale
  tailscaled --tun=userspace-networking --state=/data/tailscale/tailscaled.state --socket="$SOCK" >/dev/null 2>&1 &
  (
    for _ in $(seq 1 30); do [ -S "$SOCK" ] && break; sleep 1; done
    HOST=$(bashio::config 'tailscale_hostname')
    ARGS=(--hostname="${HOST:-mailcp}" --accept-dns=false --accept-routes=false)
    if bashio::config.has_value 'tailscale_authkey'; then ARGS+=(--authkey="$(bashio::config 'tailscale_authkey')"); fi
    # Without a key, `tailscale up` prints an address to open once, then waits for the approval.
    bashio::log.info "tailscale: signing in (if an address is shown below, open it once to approve this node)"
    $TS up "${ARGS[@]}" 2>&1 | while IFS= read -r line; do bashio::log.info "tailscale: $line"; done
    DNS=$($TS status --json 2>/dev/null | jq -r '.Self.DNSName // empty' | sed 's/\.$//')
    if [ -z "$DNS" ]; then
      bashio::log.error "tailscale: this node is not signed in; the public address is not set up"
      exit 0
    fi
    # Funnel: the MCP and OAuth endpoints, public. Serve: the page, for the private network only.
    $TS funnel --bg 8795 2>&1 | while IFS= read -r line; do bashio::log.info "tailscale funnel: $line"; done
    $TS serve --bg --https=8796 http://127.0.0.1:8796 2>&1 | while IFS= read -r line; do bashio::log.info "tailscale serve: $line"; done
    printf 'https://%s' "$DNS" > /data/public_url
    printf 'https://%s:8796' "$DNS" > /data/consent_url
    bashio::log.info "tailscale: public address https://$DNS ; the page from your tailnet at https://$DNS:8796"
  ) &
  # Only the local Tailscale proxy reaches the program in this mode.
  export MAILCP_LISTEN=127.0.0.1:8795 MAILCP_CONSENT_LISTEN=127.0.0.1:8796 MAILCP_IDENTITY_TRUST=127.0.0.1
fi

bashio::log.info "mailcp starting"
exec /usr/bin/mailcp --options /data/options.json
