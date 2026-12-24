#!/bin/bash
set -u
for _ in $(seq 60); do
    state="$(systemctl is-active luks-unlock-wg.service)"
    if [ "$state" = active ]; then
        break
    fi
    sleep 1
done
echo "$state"
nft list tables
