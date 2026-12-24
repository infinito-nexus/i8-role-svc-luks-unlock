#!/bin/sh
set -eu
PYTHONPATH="$(readlink --canonicalize-existing /usr/lib/luks-unlock/current)"
export PYTHONPATH
exec python3 -P -s -m luks_unlock.cli "$@"
