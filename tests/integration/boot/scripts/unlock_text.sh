#!/bin/bash
set -u
unlock() {
    timeout 20 clevis decrypt </lab/disk.jwe
    local code=$?
    echo "$1 $code"
}
alarms() {
    journalctl --boot --unit=luks-unlock-watcher.service --output=cat |
        grep --count "luks-unlock-alarm:"
}
systemctl start luks-unlock-wg.service
ip address add 10.77.1.10/32 dev lo
ip route change local 10.77.0.1 dev lo table local src 10.77.1.10
read -r tang _ < <(systemctl show --property=Listen --value luks-unlock-tang-alpha.socket)
echo opened | clevis encrypt tang "{\"url\": \"http://$tang\"}" -y >/lab/disk.jwe
for answer in /lab/answers/*; do
    cp "$answer" /lab/answer
    unlock "$(basename "$answer")"
done
touch /lab/stays-open
unlock stays-open
rm /lab/answer
unlock tang
for _ in $(seq 20); do
    if [ "$(alarms)" -ge 1 ]; then
        break
    fi
    sleep 1
done
alarms
systemctl is-active luks-unlock-watcher.service luks-unlock-tang-alpha.socket
systemctl list-units --failed --plain --no-legend "luks-unlock-*"
