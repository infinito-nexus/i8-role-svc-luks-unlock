#!/bin/bash
set -u
for _ in $(seq 30); do
    if systemctl is-failed --quiet luks-unlock-watcher.socket; then
        break
    fi
    sleep 1
done
sleep 1
journalctl --boot --identifier=echo --output=cat | sort
