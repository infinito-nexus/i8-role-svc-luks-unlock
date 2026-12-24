#!/bin/sh
set -eu
export DEBIAN_FRONTEND=noninteractive
apt-get install --yes --quiet clevis-initramfs clevis-luks cryptsetup \
    cryptsetup-initramfs dropbear-initramfs
disk=/dev/disk/by-id/virtio-vault
root=/mnt/vault
staging="$root/etc/lim/tang"
scripts="$root/etc/initramfs-tools/scripts"
lan="$1"
wan="$2"
relay="$3"
direct="$4"

inside() {
    chroot "$root" "$@"
}

place() {
    install -D -m "$1" "$2" "$3"
}

cryptsetup luksFormat --batch-mode --type luks2 --pbkdf pbkdf2 \
    --pbkdf-force-iterations 1000 "$disk" /root/passphrase
cryptsetup open --key-file /root/passphrase "$disk" vault
mkfs.ext4 -q /dev/mapper/vault
mkdir -p "$root"
mount /dev/mapper/vault "$root"
trap 'umount --recursive "$root"; cryptsetup close vault' EXIT
tar --create --file - --directory / --one-file-system --exclude ./mnt/vault \
    --exclude ./var/cache/apt/archives . | tar --extract --file - --directory "$root"
for folder in dev proc sys; do
    mount --bind "/$folder" "$root/$folder"
done
uuid="$(cryptsetup luksUUID "$disk")"
rm -f "$root/etc/lab-locked" "$root/root/passphrase"
echo "vault UUID=$uuid none luks,initramfs" >"$root/etc/crypttab"
echo "/dev/mapper/vault / ext4 defaults 0 1" >"$root/etc/fstab"
sed -i 's/^MODULES=.*/MODULES=most/' "$root/etc/initramfs-tools/initramfs.conf"

place 0600 /etc/lab-dropbear "$root/etc/dropbear/initramfs/dropbear_ed25519_host_key"
place 0600 /root/.ssh/authorized_keys "$root/etc/dropbear/initramfs/authorized_keys"
rm -f "$root"/etc/dropbear/initramfs/dropbear_rsa_host_key \
    "$root"/etc/dropbear/initramfs/dropbear_ecdsa_host_key
cat >"$scripts/init-premount/lab-network" <<END
#!/bin/sh
[ "\$1" = prereqs ] && exit 0
up() {
    for card in /sys/class/net/*; do
        if [ "\$(cat "\$card/address")" = "\$1" ]; then
            ip address add "\$2" dev "\${card##*/}"
            ip link set "\${card##*/}" up
        fi
    done
}
up $lan
up $wan
END
chmod 0755 "$scripts/init-premount/lab-network"

place 0600 /root/transport.json "$staging/transport-config"
python3 -c 'import json, sys; print(json.load(sys.stdin)["wireguard"]["config"])' \
    </root/transport.json >"$staging/wg0.conf"
chmod 0600 "$staging/wg0.conf"
place 0644 /root/lim/transport.sh "$staging/transport.sh"
place 0644 /root/lim/unlock.sh "$staging/unlock.sh"
hooks=/root/lim/initramfs-tools
place 0755 "$hooks/hook" "$root/etc/initramfs-tools/hooks/lim-tang-transport"
place 0755 "$hooks/premount" "$scripts/init-premount/lim-tang-transport"
place 0755 "$hooks/bottom" "$scripts/init-bottom/lim-tang-transport"
place 0755 "$hooks/unlock" "$scripts/init-premount/lim-tang-unlock"

pins="$(python3 - "$relay" "$direct" <<'END'
import json
import sys
from pathlib import Path

adv = json.loads(Path("/root/adv.jws").read_text())
tang = [{"url": url, "adv": adv} for url in sys.argv[1:]]
print(json.dumps({"t": 1, "pins": {"tang": tang}}))
END
)"
clevis luks bind -d "$disk" -k /root/passphrase sss "$pins"
slot="$(clevis luks list -d "$disk" | cut -d : -f 1)"
echo "$uuid $slot vault" >"$staging/unlock-target"
inside update-initramfs -c -k all
cp "$root"/boot/vmlinuz-* /root/vmlinuz
cp "$root"/boot/initrd.img-* /root/initrd
