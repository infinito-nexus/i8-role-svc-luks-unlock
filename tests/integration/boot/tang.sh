#!/bin/bash
set -u
key=/lab/ECMR.jwk
ask() {
    curl --silent --interface 10.77.1.10 --output /dev/null "$@" \
        "http://10.77.0.1:7501/rec/$(jose jwk thp -i "$key")"
}
serve() {
    jose jwk pub -i "$key" |
        ask --fail --data @- --connect-timeout 1 --retry 9 --retry-delay 1 --retry-all-errors
}
alarms() {
    journalctl --boot --unit=luks-unlock-watcher.service --output=cat |
        grep --count "server=alpha .* reason=served"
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
ip address add 10.77.1.10/32 dev lo
serve
wait_for 1
systemctl stop luks-unlock-watcher.service
serve
sleep 1
systemctl start luks-unlock-watcher.service
wait_for 2
ask --max-time 20 --header "Content-Length: 9" --data 1
echo "curl $?"
sleep 1
systemctl list-units --failed --plain --no-legend "luks-unlock-tang-*"
