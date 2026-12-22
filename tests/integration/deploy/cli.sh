#!/bin/sh
set -eu
case "$1" in
    export) echo '{"changed": []}' ;;
    watcher-key) echo "probe-public-key" ;;
esac
