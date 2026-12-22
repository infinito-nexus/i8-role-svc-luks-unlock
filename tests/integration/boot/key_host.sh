#!/bin/bash
set -u
sleep 3
systemctl is-active luks-unlock-tang-{alpha,beta}.socket sockets.target \
    luks-unlock-watcher.service luks-unlock-tick.timer
for port in 7400 7501 7502; do
    ss --listening --tcp --numeric --no-header | grep -q "10.77.0.1:$port " && echo listening
done
nft flush ruleset
systemctl start luks-unlock-tick.service
nft list tables
