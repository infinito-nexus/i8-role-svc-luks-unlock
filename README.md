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
| `tang.host`, `tang.tpm2`, `tang.address`, `tang.watcher_port`, `tang.watcher_max_pending`, `tang.wireguard_port`, `tang.endpoint` | Tang host, whether it has a TPM2, its WireGuard address, the watcher channel port, how many connections the watcher holds open while they send (at least 2; when all are taken, it closes the oldest one of the sender that holds the most, or waits when everyone holds one), the `wg-luks` listen port and the public `host:port` peers dial |
| `alarm_target` | Template unit prefix ending in `@` (e.g. `sys-ctl-alm-compose@`); every alarm is also a journal line |
| `servers.<name>` | `lost`, `transport` (`wireguard` or `tor`), `site`, `lan_address`, `mac`, `dropbear_host_key`, `tang_port`, `window_minutes`, `grace_minutes`, `retry_seconds`, `daily_limit`, and with WireGuard also `wireguard.{transport_address,watcher_address}` |
| `probes.<name>` | `endpoint` (public IP or pinned DDNS name), `tunnel_address`, `relay_address`, `watcher_public_key`, `boot_grace_minutes` (probe uptime before a running server counts as seen) |

The deploy refuses a server whose `retry_seconds` is not shorter than both
its window minutes and its grace period, two ports of the same number among
`tang.watcher_port` and every `tang_port`, and a host that is listed as more
than one of Tang host, server and probe: each kind brings its own tunnel and
firewall rules.

A new probe makes its key during its own first deploy. Put any text into its
`watcher_public_key`, deploy the probe, and copy the key that the error names.
The Tang host refuses a text that is no WireGuard key and keeps its tunnel up.

## Key custody

Tang keys and the Tang host's WireGuard private key exist on disk only as
`systemd-creds` files. On a host with `tang.tpm2: true` they are bound with
`--with-key=host+tpm2`, and the deploy fails naming the host when the TPM is
unavailable. On a host with `tang.tpm2: false` they use `--with-key=host`:
the host key then lies on the same disk, so **theft of the whole Tang host
exposes the keys**.

The first deploy notes how the keys are sealed. When `tang.tpm2` changes
later, the deploy stops, because keys that were once sealed with the host key
alone can still be in backups or unused blocks of that disk. Set it back, or
delete `/var/lib/luks-unlock/keys`: the next deploy then makes new keys, and
every disk has to be bound again.

## Who the watcher believes

The watcher knows a sender by the tunnel address or the onion through which
its message arrives. So on every host only one account gets onto that path:

- On a probe or a server with WireGuard only root opens a connection to the
  watcher, and nothing is forwarded into `wg-luks`, containers included.
  `luks-unlock-wg.service` loads these rules first and stays down without them.
- On a server with Tor the client listens on a socket file in a folder that
  only root and the Tor user can enter.
- On the Tang host the watcher onion of every server leads to a socket file of
  its own in `/run/luks-unlock-watcher`. Only root and the Tor user can open it,
  whatever the firewall says. The watcher port answers the tunnel alone, not the
  host itself.

`luks-unlock-watcher.socket` holds the port and these files from the boot on,
also while the watcher restarts, so no other account can listen on the port in
its place. Only a deploy that changes that unit (the port, `tang.address`,
`alarm_target` or the servers with Tor), and the first deploy after a reboot,
let go of it for a moment. If another account takes it then, the deploy stops
and an alarm follows.

A server that has not answered any deploy yet has no watcher key. Until it
answers, a key that nobody holds takes its place, so its path stays shut. The
deploy registers exactly one key per server and refuses one that is already in
use for something else. A server that sends none keeps its registered key; the
deploy goes on for all others and fails at the end with the name of that server.

All rules live in the table `inet luks_unlock`. The Tang host loads them again
within 30 seconds after something flushed them. A probe or a server with
WireGuard does not: restart `luks-unlock-wg.service` there after such a flush.

## Alarms

Every alarm is a journal line and starts the unit of `alarm_target`. A refused
recovery request raises at most one alarm an hour per server and way in, and the
alarm names the address it came from. The ways in are the Tang port as seen from
the tunnel and, for a server with Tor, the same port as seen from its onion and
from any other account of the Tang host.

`nft list table inet luks_unlock` counts the refused requests since the rules
were last loaded; the hour of an alarm starts anew with them too. It leaves out
a server or probe that tries a port its tunnel address has no use for: such a
packet is dropped without a trace.

After a restart the watcher reads the journal from where it stopped, so a key
that Tang handed out in between still raises its alarm.

A watcher that ends ten times within two minutes raises an alarm and stays down.
Until it runs again no window opens, no refused request or handed out key raises
an alarm, and its port is free. Look first who listens there
(`ss --listening --tcp --processes`), then start it again:

```sh
systemctl reset-failed luks-unlock-watcher.service
systemctl restart luks-unlock-watcher.service
```

## Lost servers

A server is lost while its inventory `lost` flag is set or the watcher wrote
a lost mark after a tamper report. The next deploy starts with its Tang keys: it
deletes them, so the old binding cannot be recovered, and takes the server out
of the running tunnel. Its peers and client keys go later in the same deploy. To
clear a mark after unsetting the flag:

```sh
luks-unlock clear-lost --settings /etc/luks-unlock/settings.json \
  --state /var/lib/luks-unlock/state.json \
  --keys /var/lib/luks-unlock/keys --public /var/lib/luks-unlock/public \
  --server <name>
```

The command refuses while the inventory flag is still set, and until a deploy
has taken the old keys away: otherwise the next one would keep them.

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
`systemd-analyze`, in network namespaces of their own and leave the host alone.
They need root and are skipped without it; `--no-skips`, given together with
that folder, turns a skipped test into a failure:

```sh
sudo python3 -m pytest tests/integration -q --no-skips
```

## License

[Infinito.Nexus Community License (Non-Commercial)](LICENSE.md).
