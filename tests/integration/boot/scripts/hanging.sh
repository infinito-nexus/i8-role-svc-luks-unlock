#!/bin/bash
set -u
state=/lab/state/state.json
systemctl disable --now --quiet luks-unlock-tick.timer
systemctl stop luks-unlock-tick.service
systemctl start --no-block luks-unlock-tick.service
for _ in $(seq 50); do
    if ! flock --nonblock "$state" true; then
        echo held
        break
    fi
    sleep 0.1
done
for _ in $(seq 20); do
    if systemctl is-failed --quiet luks-unlock-tick.service; then
        break
    fi
    sleep 1
done
systemctl show --property=Result --value luks-unlock-tick.service
flock --timeout 5 "$state" true && echo free
