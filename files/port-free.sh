#!/bin/sh
set -eu
address="$1"
wanted="$2"
tries=500
listeners_of_root() {
    ss --listening --tcp --extended --no-header src "$address" | grep --count --invert-match ' uid:'
}
while [ "$tries" -gt 0 ] && [ "$(listeners_of_root)" -gt "$wanted" ]; do
    tries=$((tries - 1))
    sleep 0.02
done
