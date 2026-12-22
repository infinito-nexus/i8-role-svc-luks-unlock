# i8-role-svc-luks-unlock

Infinito.Nexus `svc-*` role that runs a Tang server reachable only over
WireGuard or Tor and opens it per server only inside a release window, so
that lim-encrypted servers unlock themselves after a power cut or an
announced reboot while a single stolen or tampered device stays locked.

The requirement lives in linux-image-manager:
[004 - Tang release window as an Infinito role](https://github.com/kevinveenbirkenbach/linux-image-manager/blob/master/docs/requirements/004-tang-release-window-role.md),
with the image side in
[003](https://github.com/kevinveenbirkenbach/linux-image-manager/blob/master/docs/requirements/003-tang-unlock-initramfs.md).

## Inventory

Every setting lives under `applications.svc-luks-unlock.services.luks-unlock`
and has no default: a missing key fails the deploy and names the key.

| Key | Meaning |
|---|---|
| `tang.host`, `tang.tpm2`, `tang.address`, `tang.watcher_port`, `tang.watcher_max_pending`, `tang.wireguard_port`, `tang.endpoint` | Tang host, whether it has a TPM2, its WireGuard address, the watcher channel port, how many connections the watcher holds open while they send (it stops accepting above that until one ends), the `wg-luks` listen port and the public `host:port` peers dial |
| `alarm_target` | Template unit prefix ending in `@` (e.g. `sys-ctl-alm-compose@`); every alarm is also a journal line |
| `servers.<name>` | `lost`, `transport` (`wireguard` or `tor`), `site`, `lan_address`, `mac`, `dropbear_host_key`, `tang_port`, `window_minutes`, `grace_minutes`, `retry_seconds`, `daily_limit`, and `wireguard.{transport_address,watcher_address}` or `tor.watcher_port` |
| `probes.<name>` | `endpoint` (public IP or pinned DDNS name), `tunnel_address`, `relay_address`, `watcher_public_key`, `boot_grace_minutes` (probe uptime before a running server counts as seen) |

The deploy refuses a server whose `retry_seconds` is not shorter than both
its window minutes and its grace period.

## Key custody

Tang keys and the Tang host's WireGuard private key exist on disk only as
`systemd-creds` files. On a host with `tang.tpm2: true` they are bound with
`--with-key=host+tpm2`, and the deploy fails naming the host when the TPM is
unavailable. On a host with `tang.tpm2: false` they use `--with-key=host`:
the host key then lies on the same disk, so **theft of the whole Tang host
exposes the keys**.

## Lost servers

A server is lost while its inventory `lost` flag is set or the watcher wrote
a lost mark after a tamper report. The next deploy removes its peers and
client keys and deletes its Tang keys, so its old binding cannot be
recovered. To clear a mark after unsetting the flag:

```sh
luks-unlock clear-lost --settings /etc/luks-unlock/settings.json \
  --state /var/lib/luks-unlock/state.json --server <name>
```

The command refuses while the inventory flag is still set.

## Watcher sender

Servers get `/usr/lib/lim/watcher-send <kind>`, reading a JSON object on
stdin, for lim's tamper, failed-update and confirm reports, plus a unit that
announces a planned reboot.

## Development

```sh
python3 -m pytest tests -q
ruff check files filter_plugins tests
ansible-lint tasks vars meta
```

The tests in `tests/integration` run the real programs, such as `nft`, `tor` and
`systemd-analyze`, in network namespaces of their own and leave the host alone. They need root
and are skipped without it; `--no-skips`, given together with that folder, turns a skipped test
into a failure:

```sh
sudo python3 -m pytest tests/integration -q --no-skips
```

## License

[Infinito.Nexus Community License (Non-Commercial)](LICENSE.md).
