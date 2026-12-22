#!/bin/sh
set -eu
case "$1" in
    show)
        echo "LoadState=loaded"
        echo "ActiveState=active"
        ;;
    daemon-reload) ;;
    is-enabled) echo "enabled" ;;
    *)
        echo "$*" >>"$SYSTEMCTL_LOG"
        test "$2" != "$SYSTEMCTL_FAILS"
        ;;
esac
