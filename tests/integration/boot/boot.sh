#!/bin/bash
set -eu
lab="$1"
mkdir "$lab/root"
mount --bind / "$lab/root"
keep=()
if [ ! -d /run/systemd/system ]; then
    keep=(--keep-unit)
fi
library=()
if [ -d "$lab/lib" ]; then
    library=(--bind-ro="$lab/lib:/usr/lib/luks-unlock")
fi
exec timeout --foreground --kill-after=5 90 systemd-nspawn --quiet \
    --directory="$lab/root" --volatile=overlay --machine=luks-unlock-lab \
    --register=no "${keep[@]}" --private-network --capability=all \
    --console=pipe --bind="$lab:/lab" "${library[@]}" \
    --setenv=SYSTEMD_UNIT_PATH=/lab/units:/usr/lib/systemd/system \
    --boot systemd.unit=multi-user.target </dev/null
