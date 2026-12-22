#!/bin/sh
set -eu
case "$1" in
    show)
        echo "LoadState=loaded"
        echo "ActiveState=active"
        ;;
    daemon-reload) ;;
    is-enabled) echo "enabled" ;;
    restart)
        echo "$*" >>"$SYSTEMCTL_LOG"
        for unit in $(sed -n 's/^Requires=//p' "$SYSTEMD_DIR/$2"); do
            test -e "$SYSTEMD_DIR/$unit"
        done
        test "$2" != "$SYSTEMCTL_FAILS"
        ;;
    *) echo "$*" >>"$SYSTEMCTL_LOG" ;;
esac
