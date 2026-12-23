#!/bin/sh
set -eu
systemctl show --property=InvocationID --value "$1"
shift
sha256sum -- "$@"
