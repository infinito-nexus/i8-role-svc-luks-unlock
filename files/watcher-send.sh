#!/bin/sh
set -eu
PYTHONPATH="$(readlink --canonicalize-existing /usr/lib/luks-unlock/current)"
export PYTHONPATH
exec python3 -P -s -m luks_unlock.cli send "$1" --target /etc/luks-unlock/watcher-target.json
