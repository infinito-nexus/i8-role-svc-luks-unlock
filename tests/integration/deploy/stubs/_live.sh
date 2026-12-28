#!/bin/sh
set -eu
exec "$LIVE_PYTHON" "${0%.sh}.py" "$@"
