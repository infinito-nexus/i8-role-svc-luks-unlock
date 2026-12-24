#!/bin/bash
set -u
sleep 3
systemctl is-active luks-unlock-tang-{alpha,beta}.socket sockets.target \
    luks-unlock-watcher.{socket,service} luks-unlock-tick.timer
start="$(systemctl show --property=InvocationID luks-unlock-watcher.socket)"
systemctl reload luks-unlock-firewall.service
systemctl show --property=InvocationID luks-unlock-watcher.socket | grep -q "$start" && echo held
nft list set inet luks_unlock open_paths | grep --only-matching "10.77.1.10 . 7501"
systemctl stop luks-unlock-watcher.service
channel=/run/luks-unlock-watcher/beta
for address in 10.77.0.1:{7400,7501,7502} "$channel"; do
    ss --listening --numeric --no-header | grep -q "$address " && echo listening
done
nft flush ruleset
for account in nobody 12345; do
    setpriv --reuid="$account" --clear-groups test -w "$channel" && echo "$account"
done
systemctl start luks-unlock-tick.service
nft list tables
