#!/bin/sh
set -eu
PYTHONPATH=/usr/lib/luks-unlock
export PYTHONPATH
exec python3 -s -m luks_unlock.cli "$@"
