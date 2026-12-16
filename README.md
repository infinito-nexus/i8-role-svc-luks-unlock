# i8-role-svc-luks-unlock

Infinito.Nexus `svc-*` role that runs a Tang server reachable only over
WireGuard or Tor and opens it per server only inside a release window, so
that lim-encrypted servers unlock themselves after a power cut or an
announced reboot while a single stolen or tampered device stays locked.

The requirement lives in linux-image-manager:
[004 - Tang release window as an Infinito role](https://github.com/kevinveenbirkenbach/linux-image-manager/blob/master/docs/requirements/004-tang-release-window-role.md),
with the image side in
[003](https://github.com/kevinveenbirkenbach/linux-image-manager/blob/master/docs/requirements/003-tang-unlock-initramfs.md).

## License

[Infinito.Nexus Community License (Non-Commercial)](LICENSE.md).
