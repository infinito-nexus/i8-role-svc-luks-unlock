#!/bin/sh
set -eu
PYTHONPATH=/usr/lib/luks-unlock
export PYTHONPATH
exec python3 -s -m luks_unlock.cli send "$1" --target /etc/luks-unlock/watcher-target.json
