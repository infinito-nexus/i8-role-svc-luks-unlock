#!/bin/bash
set -u
serve() {
    systemd-run --quiet --unit="luks-unlock-tang-beta@$1.service" \
        --property=SyslogIdentifier=tangd echo "10.77.3.1 POST /rec/$1 => 200 (x)"
}
alarms() {
    journalctl --boot --unit=luks-unlock-watcher.service --output=cat |
        grep --count "server=beta .* reason=served"
}
wait_for() {
    for _ in $(seq 20); do
        if [ "$(alarms)" -ge "$1" ]; then
            break
        fi
        sleep 1
    done
    sleep 2
    alarms
}
serve 1
wait_for 1
systemctl stop luks-unlock-watcher.service
serve 2
sleep 1
systemctl start luks-unlock-watcher.service
wait_for 2
