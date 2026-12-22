#!/bin/sh
set -eu
command="$1"
for last; do :; done
case "$command" in
    deploy-keys) echo "{\"removed\": [], \"lost\": $LOST_SERVERS}" ;;
    export) echo '{"changed": []}' ;;
    render-peers) echo "all peers but $LOST_SERVERS" >"$last" ;;
    watcher-key) echo "probe-public-key" ;;
esac
