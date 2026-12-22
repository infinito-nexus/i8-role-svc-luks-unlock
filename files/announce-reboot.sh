#!/bin/sh
set -eu
jobs="$(systemctl list-jobs --no-legend reboot.target kexec.target)"
if [ -n "$jobs" ]; then
    printf '{}' | /usr/lib/lim/watcher-send reboot
fi
