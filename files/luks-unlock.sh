#!/bin/sh
set -eu
PYTHONPATH=/usr/lib/luks-unlock
export PYTHONPATH
exec python3 -P -s -m luks_unlock.cli "$@"
