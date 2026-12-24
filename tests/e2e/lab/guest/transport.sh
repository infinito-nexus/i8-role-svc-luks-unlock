#!/bin/sh
set -eu
file="$(mktemp)"
trap 'rm -f "$file"' EXIT
sed '/^Address/d' >"$file"
if [ -e /run/netns/initramfs ]; then
    ip netns delete initramfs
fi
ip netns add initramfs
ip link add wg-initramfs type wireguard
wg setconf wg-initramfs "$file"
ip link set wg-initramfs netns initramfs
ip -n initramfs address add "$1/32" dev wg-initramfs
ip -n initramfs link set wg-initramfs up
ip -n initramfs route add "$2/32" dev wg-initramfs
