#!/bin/bash
set -u
unit=luks-unlock-relay-alpha
ip address add 192.168.1.2/32 dev lo
systemctl start holder.service
systemctl restart "$unit.socket"
systemctl is-active holder.service "$unit.socket"
systemctl stop holder.service
read -r address _ < <(systemctl show --property=Listen --value "$unit.socket")
timeout 2 bash -c "exec 3<>/dev/tcp/${address/:/\/}" && echo reachable
