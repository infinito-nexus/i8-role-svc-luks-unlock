#!/bin/sh
set -eu
command="$1"
for last; do :; done
test "$command" != "$BROKEN_COMMAND"
case "$command" in
    check-initramfs)
        test -f "$5"
        echo "image ${5##*/}" >>"$SYSTEMCTL_LOG"
        ;;
    deploy-keys) echo "{\"removed\": [], \"lost\": $LOST_SERVERS}" ;;
    export)
        echo "{\"changed\": $CHANGED_SERVERS, \"removed\": []}"
        if [ -n "$EXPORT_COMPLAINT" ]; then
            echo "$EXPORT_COMPLAINT" >&2
            exit 1
        fi
        ;;
    register-watcher)
        if [ "$last" = "$REVOKED_KEY" ]; then
            echo "revoked" >&2
            exit 1
        fi
        echo "register $last" >>"$SYSTEMCTL_LOG"
        ;;
    render-peers) echo "all peers but $LOST_SERVERS" >"$last" ;;
    rotate-watcher-key) echo "fresh-public-key" ;;
    watcher-auth)
        test ! -e "$last" || echo unchanged
        echo "client key" >"$last"
        ;;
    watcher-key) echo "PROBE00000000000000000000000000000000000000=" ;;
    watcher-onion) echo "$last.onion" ;;
esac
