import json
from collections.abc import Iterator

from tests.e2e.lab.site import Site

OPEN = (
    "for file in $(find /var/lib/luks-unlock/keys -name '*.cred'); do"
    ' systemd-creds decrypt --name="$(basename "$file" .cred)" "$file" - && echo; done'
)
OF_THE_DISK = "if [ -e /root/passphrase ]; then cat /root/passphrase; fi"


def of_key_host(site: Site) -> list[str]:
    opened = site.keyhost.run(OPEN).split()
    return [json.loads(key)["d"] if key.startswith("{") else key for key in opened]


def _of_the_run(site: Site) -> Iterator[str]:
    yield from of_key_host(site)
    for machine in (site.probe, site.server):
        yield machine.run("cat /etc/luks-unlock/watcher/wireguard.key").strip()
    folders = [machine.folder for machine in site.machines.values()]
    for path in (site.probe.key, *(folder / "host_key" for folder in folders)):
        yield from path.read_text().splitlines()[1:-1]
    yield from site.server.run(OF_THE_DISK).split()


def of_the_run(site: Site) -> list[str]:
    return list(_of_the_run(site))
