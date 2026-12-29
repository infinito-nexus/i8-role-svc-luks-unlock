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
| `tang.host`, `tang.tpm2`, `tang.address`, `tang.watcher_port`, `tang.watcher_max_pending`, `tang.wireguard_port`, `tang.endpoint` | Tang host, whether it has a TPM2, its WireGuard address, the watcher channel port, how many connections the watcher holds open while they send (at least 2; when all are taken, it closes the oldest one of the sender that holds the most, or waits when everyone holds one), the `wg-luks` listen port and the public `host:port` peers dial (with a server that uses `wireguard` a literal IP address, because its initramfs asks no name server) |
| `alarm_target` | Template unit prefix ending in `@` (e.g. `sys-ctl-alm-compose@`); every alarm is also a journal line |
| `servers.<name>` | `lost`, `transport` (`wireguard` or `tor`), `site`, `lan_address`, `mac`, `dropbear_host_key`, `tang_port`, `window_minutes`, `grace_minutes`, `retry_seconds`, `daily_limit`, and with WireGuard also `wireguard.{transport_address,watcher_address}` |
| `probes.<name>` | `endpoint` (public IP or pinned DDNS name), `tunnel_address`, `relay_address`, `watcher_public_key`, `boot_grace_minutes` (probe uptime before a running server counts as seen) |

The deploy refuses a server whose `retry_seconds` is not shorter than both
its window minutes and its grace period, two ports of the same number among
`tang.watcher_port` and every `tang_port`, and a host that is listed as more
than one of Tang host, server and probe: each kind brings its own tunnel and
firewall rules.

A server that announces another start more than a minute after the last one gets
a window of its own, which counts towards `daily_limit`.

Tor is installed only on a server that uses it and, for such a server, on the
Tang host. Debian's package then starts a Tor client of its own on
`127.0.0.1:9050`. The role neither uses nor stops it, and it does not remove the
Tor that its earlier versions installed on every host: another service can need it.

A new probe makes its key during its own first deploy. Put any text into its
`watcher_public_key`, deploy the probe, and copy the key that the error names.
The Tang host refuses a text that is no WireGuard key and keeps its tunnel up.

Every version of the program has a folder of its own below `/usr/lib/luks-unlock`,
and the link `current` there names the one in use. A deploy copies a new version
beside it and switches the link. When it comes to its end without an error, it
removes the old folder.

A deploy that exports a new transport config names its server until one deploy has
shown the hint, and leaves out a server that has confirmed its latest config. The first
deploy after an upgrade, or after a return from an older version, therefore reminds you
once of every server that has not confirmed yet.

`ansible-playbook --check` shows which files a deploy would write and which units it
would stop, and changes nothing. It does not say which units would start again, and
not which keys, peers or exports would be new. A host needs one deploy before its
first `--check`, and one more after it starts to use Tor or is no longer lost. When the
key host still runs a program that is too old to name an onion, `--check` says so for
each server that uses Tor and goes on. The list of what would stop also counts a tamper report that the
watcher could not write into the state file yet. The key host answers with the program
of its last deploy, so an older one may still leave out such a report, and it may write
its state file back in another form with the same content.

## Key custody

Tang keys and the Tang host's WireGuard private key exist on disk only as
`systemd-creds` files. On a host with `tang.tpm2: true` they are bound with
`--with-key=host+tpm2`, and the deploy fails naming the host when the TPM is
unavailable. On a host with `tang.tpm2: false` they use `--with-key=host`:
the host key then lies on the same disk, so **theft of the whole Tang host
exposes the keys**.

The deploy notes beside the keys how they are sealed, so a backup of
`/var/lib/luks-unlock/keys` carries that note. When `tang.tpm2` changes later,
the deploy stops, because keys that were once sealed with the host key alone can
still be in backups or unused blocks of that disk. Set it back, and the keys
stay good. For new keys move that folder away and deploy again: every disk loses
its binding then, opens with its passphrase only and has to be bound again. To go
back to the old folder, put it in place and set `tang.tpm2` back before the next
deploy. A folder from an older backup can lack the note: write the file
`sealed-with` into it first, one line with `host` or `host+tpm2`, as its keys are
sealed. The next deploy reads the public halves from the keys that are there.

In any other case the deploy makes Tang keys for a server only once. When they
are missing later and no kill switch took them, it stops before it makes any
key and names the servers. Restore their own folders below
`/var/lib/luks-unlock/keys/tang` then, and no others. When there is no backup, or
to get new keys on purpose, set `lost` for these servers and deploy, then unset it
and deploy again: every disk of them has to be bound again. The deploy knows the
first time from `/var/lib/luks-unlock/public`, so a Tang host that lost this folder
too makes new keys without a word.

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

An alarm with the words `transport key used at the watcher port` is no refused
recovery request. With WireGuard the initramfs of a server has a key for the Tang
port alone, and somebody tried the watcher port with it, which it never does. The
firewall dropped the try and no window opened; the alarm comes at most once an hour
per server. When it was no test of yours, take the key for copied: set `lost` for
the server and deploy, which cuts the key off and leaves the disk its passphrase
only. Find out who had the server or its disk in hand or was root on it, and install
it anew when you cannot tell. Then unset `lost`, deploy, copy the files it names to
the server and bind every disk again.

`nft list table inet luks_unlock` counts the refused requests and these tries since
the rules were last loaded; the hour of an alarm starts anew with them too. It
leaves out a server or probe that tries any other port its tunnel address has no use
for: such a packet is dropped without a trace.

A state file that is damaged or cannot be written closes every window, and none
opens until the file is in order. When it only cannot be read for a moment, the
windows go on afterwards. The damage raises one alarm, which comes again every
hour while it lasts, and at once when it changes. Meanwhile
`luks-unlock-tick.service` fails, and the watcher rejects what a server reports
with an alarm that names the server. A tamper report marks its server lost as
soon as the file can be written. While the whole disk takes no writes, a restart of
the Tang host forgets that report. Set `lost` for the server in the inventory and
deploy, then nothing depends on that file any more.

`luks-unlock-tick.timer` closes the windows at their end. The watcher raises an
alarm when that has not run for five minutes, and every hour until it runs again.

After a restart the watcher reads the journal from where it stopped, so a key
that Tang handed out in between still raises its alarm.

A watcher that ends ten times within two minutes raises an alarm and stays down.
Until it runs again no window opens, no refused request, misused transport key or
handed out key raises an alarm, and its port is free. Look first who listens there
(`ss --listening --tcp --processes`), then start it again:

```sh
systemctl reset-failed luks-unlock-watcher.service
systemctl restart luks-unlock-watcher.service
```

## Lost servers

A server is lost while its inventory `lost` flag is set or the watcher wrote
a lost mark after a tamper report. The next deploy starts with its Tang keys: it
deletes them, so the old binding cannot be recovered, and takes the server out of
the running tunnel. Its peers, its client keys and the keys of its onions go later
in the same deploy, so the server gets new onion addresses when it comes back. The
keys of its onions also go when you take a server out of the inventory. A server that
only the watcher marked can still be deployed; with Tor its sender then keeps the old
address, which leads nowhere, until the mark is cleared. The
files exported for this server go last. When one of them cannot be deleted, the
other servers still get theirs and the deploy ends with an error: repair the
storage and deploy again. To clear a mark after unsetting the flag:

```sh
luks-unlock clear-lost --settings /etc/luks-unlock/settings.json \
  --state /var/lib/luks-unlock/state.json \
  --keys /var/lib/luks-unlock/keys --public /var/lib/luks-unlock/public \
  --exports /var/lib/luks-unlock/export --server <name>
```

The command refuses while the inventory flag is still set, and until a deploy
has taken the old keys and exported files away: otherwise the next one would keep
them. A server that only the inventory flag marked needs no command, but its keys
are new only if a deploy ran while the flag was set. The next deploy replaces
its old files before it asks you to copy anything, and ends with an error when it
cannot.

The lost marks stand in `/var/lib/luks-unlock/state.json`. When that file is gone,
the deploy stops instead of starting without them. Put it back from a backup, and
set `lost` for every server that was reported since that backup. When there is none,
set `lost` for every server that was ever reported and deploy: that takes their keys
and stops once more. Only then create a new file and deploy again:

```sh
luks-unlock new-state --state /var/lib/luks-unlock/state.json
```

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

The tests in `tests/e2e` deploy the role to three virtual machines with systemd: a
Tang host, a probe and a server, with a wide network and a site LAN between them.
They cut the power, announce restarts, mark the server as lost and give it an
encrypted disk that has to unlock itself. They need QEMU, OpenSSH, git, Ansible,
the Python package `bcrypt` and 4 GB of memory, but no root:

```sh
python3 -m pytest tests/e2e -v --machines kvm --images ~/images --logs ~/machine-logs
```

`--machines tcg` does the same without `/dev/kvm`, but it takes hours and 6 GB. The
image, core and linux-image-manager come from the pins in `tests/e2e/lab/pins.py`.
`--logs` keeps what the machines logged and takes out whatever looks like a key.

## License

[Infinito.Nexus Community License (Non-Commercial)](LICENSE.md).
