#!/bin/sh
set -eu
case "$1" in
    show)
        echo "LoadState=loaded"
        echo "ActiveState=active"
        ;;
    is-enabled) echo "enabled" ;;
    *) echo "$*" >>"$SYSTEMCTL_LOG" ;;
esac
