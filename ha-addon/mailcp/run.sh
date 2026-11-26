#!/usr/bin/with-contenv bashio
# The options of the add-on are written by Home Assistant to /data/options.json; the program reads them itself.
# State (mailboxes added on the page, connections, backups of what was deleted) lives under /data, which is part
# of the add-on backups.
bashio::log.info "mailcp starting"
export MAILCP_DATA_DIR=/data
exec /usr/bin/mailcp --options /data/options.json
