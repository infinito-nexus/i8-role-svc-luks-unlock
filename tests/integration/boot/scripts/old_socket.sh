#!/bin/bash
set -u
address_of() {
    systemctl show --property=Listen --value "luks-unlock-$1.socket" | sed -n '1s/ .*//p'
}
start_while_held() {
    local unit="luks-unlock-$1.socket"
    systemctl start "holder@$1.service"
    systemctl stop "$unit"
    systemctl start --no-block "$unit"
    until [ "$(systemctl is-active "$unit")" != inactive ]; do
        sleep 0.1
    done
    if [ "$(systemctl is-active "$unit")" = activating ]; then
        systemctl stop "holder@$1.service"
    fi
    systemctl start "$unit"
    systemctl is-active "$unit"
}
ip address add 192.168.1.2/32 dev lo
systemctl disable --now --quiet luks-unlock-tick.timer
systemctl stop luks-unlock-tick.service
nft flush table inet luks_unlock
for name in tang-alpha relay-alpha watcher; do
    address="$(address_of "$name")"
    state="$(start_while_held "$name")"
    for _ in $(seq 20); do
        timeout 10 /lab/ask.sh "$address" &
    done >/lab/answers 2>/dev/null
    sleep 1
    systemctl stop "holder@$name.service"
    wait
    echo "$name $state, answers: $(grep --count answered /lab/answers)"
done
systemctl stop luks-unlock-watcher.socket
/lab/port-free.sh "$address" 0
setpriv --reuid=nobody --clear-groups \
    timeout 5 systemd-socket-activate --listen="$address" /usr/bin/true &
foreign=$!
until [ -n "$(ss --listening --tcp --no-header src "$address")" ]; do
    sleep 0.1
done
systemctl start luks-unlock-watcher.socket
systemctl is-active luks-unlock-watcher.socket
kill "$foreign" && echo "foreign listener left alone"
