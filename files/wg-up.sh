#!/bin/sh
set -eu
iface="$1"
address="$2"
port="$3"
key="$4"
peers="$5"
if ip link show "$iface" >/dev/null 2>&1; then
    ip link delete "$iface"
fi
ip link add "$iface" type wireguard
wg setconf "$iface" "$peers"
wg set "$iface" private-key "$key"
if [ "$port" != "0" ]; then
    wg set "$iface" listen-port "$port"
fi
ip address add "$address/32" dev "$iface"
ip link set "$iface" up
for net in $(wg show "$iface" allowed-ips | cut -f2-); do
    if [ "$net" != "(none)" ]; then
        ip route replace "$net" dev "$iface"
    fi
done
