#!/bin/sh
set -eu
case "$1 ${2:-}" in
    "show --property=InvocationID")
        test ! -e "$STARTS/$4" || wc --lines <"$STARTS/$4"
        ;;
    show*)
        echo "LoadState=loaded"
        echo "ActiveState=active"
        ;;
    daemon-reload*) ;;
    is-enabled*) echo "enabled" ;;
    restart*)
        echo "$*" >>"$SYSTEMCTL_LOG"
        echo "$1" >>"$STARTS/$2"
        for unit in $(sed -n 's/^Requires=//p' "$SYSTEMD_DIR/$2"); do
            test -e "$SYSTEMD_DIR/$unit"
        done
        test "$2" != "$SYSTEMCTL_FAILS"
        ;;
    *) echo "$*" >>"$SYSTEMCTL_LOG" ;;
esac
