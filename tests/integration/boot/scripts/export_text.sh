#!/bin/bash
set -u
state=/lab/state/state.json
exports=/var/lib/luks-unlock-lab/export
paths=(--settings /lab/etc/settings.json --state "$state" --exports "$exports"
    --keys /var/lib/luks-unlock-lab/keys --public /var/lib/luks-unlock-lab/public)
cli() {
    timeout 40 /usr/lib/luks-unlock/current/luks-unlock.sh "$@" "${paths[@]}"
}
export_files() {
    cli export --onions /lab/tor --tangd /lab/tangd 2>/lab/said >/dev/null
    local code=$?
    echo "$1 $code"
}
asked() {
    systemctl list-units --state=running --plain --no-legend "run-*" | grep --count tangd
}
cli deploy-keys --tpm-device /lab/no-tpm >/dev/null
for answer in /lab/answers/*; do
    cp "$answer" /lab/answer
    export_files "$(basename "$answer")"
    cat /lab/said
done
touch /lab/stays-open
export_files stays-open &
for _ in $(seq 50); do
    if [ "$(asked)" -gt 0 ]; then
        break
    fi
    sleep 0.1
done
flock --timeout 1 "$state" true && echo "free while Tang runs $(asked)"
wait
grep --only-matching "Tang of alpha did not finish" /lab/said
flock --timeout 5 "$state" echo free
systemctl list-units --failed --plain --no-legend "run-*"
rm /lab/answer
export_files tang
ls "$exports"
