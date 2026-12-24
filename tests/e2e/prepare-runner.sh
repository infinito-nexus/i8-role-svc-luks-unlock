#!/bin/sh
set -eu
if [ "${1-}" != "--throwaway" ]; then
    echo "This opens /dev/kvm to every account for good, so it is only for a runner" >&2
    echo "that is thrown away. For such a one: $0 --throwaway" >&2
    exit 1
fi
apt-get update
apt-get install --yes --no-install-recommends \
    openssh-client qemu-system-x86 qemu-utils
echo 'KERNEL=="kvm", GROUP="kvm", MODE="0666", OPTIONS+="static_node=kvm"' \
    >/etc/udev/rules.d/99-kvm.rules
udevadm control --reload-rules
udevadm trigger --name-match=kvm --settle
