#!/bin/bash
set -u
unit=luks-unlock-relay-alpha
connect() {
    timeout 2 bash -c 'exec 3<>/dev/tcp/192.168.1.2/7501'
}
sleep 2
ip address add 192.168.1.2/32 dev lo
connect
sleep 1
systemctl is-active "$unit.service"
systemctl restart "$unit.socket"
systemctl is-active "$unit.socket"
connect && echo reachable
