import json
import re
import shlex
import socket
from pathlib import Path

from tests.e2e.lab import inventory, pins, seed
from tests.e2e.lab.machine import LOGIN, LabError, Machine, free_port
from tests.e2e.lab.play import Deploy
from tests.e2e.lab.site import EXPORT, GUEST, PLAIN, URLS, Site

PROBE_KEY = re.compile(r"but this probe's key is ([A-Za-z0-9+/]{43}=)")
PACKAGES = "clevis dropbear-bin"
INSTALL = "DEBIAN_FRONTEND=noninteractive apt-get install --yes --quiet"


def build(folder: Path, cache: Path, accel: str) -> Site:
    image = pins.image(cache)
    seed.login(folder / "key")
    segments = {name: free_port(socket.SOCK_DGRAM) for name in inventory.SEGMENTS}
    names = (inventory.KEYHOST, inventory.PROBE, inventory.SERVER)
    machines = {
        name: Machine(name, folder / name, image, accel, inventory.nics(name), segments)
        for name in names
    }
    deploy = Deploy(folder / "ansible", pins.core(folder / "core"), machines, {})
    deploy.prepare()
    return Site(machines, deploy, accel)


def _boot(site: Site) -> None:
    for machine in site.machines.values():
        machine.build()
        machine.start()
    for machine in site.machines.values():
        machine.wait()


def _prepare_server(site: Site) -> None:
    site.server.run(f"{INSTALL} --no-install-recommends {PACKAGES}")
    key = site.server.run("dropbearkey -t ed25519 -f /etc/lab-dropbear")
    (line,) = [row for row in key.splitlines() if row.startswith("ssh-")]
    unit = (GUEST / "waiting.service").read_text()
    place = "/etc/systemd/system/lab-waiting.service"
    site.server.run(f"cat >{place} && systemctl enable lab-waiting", unit)
    site.deploy.raw = inventory.raw(line, site.accel)


def _first_deploy(site: Site) -> None:
    told = site.deploy.run("--limit", inventory.PROBE)
    key = PROBE_KEY.search(told.text)
    if key is None:
        raise LabError(f"The probe named no key of its own:\n{told.errors()}")
    site.deploy.raw["probes"][inventory.PROBE]["watcher_public_key"] = key[1]
    done = site.deploy.run()
    if done.code != 0:
        raise LabError(f"The first deploy failed:\n{done.errors()}")


def bind(site: Site) -> None:
    advertisement = site.keyhost.run(f"cat {EXPORT}.adv.jws")
    site.server.run("cat >/root/adv.jws", advertisement)
    for way, url in URLS.items():
        pin = shlex.quote(json.dumps({"url": url, "adv": "/root/adv.jws"}))
        site.server.run(f"clevis encrypt tang {pin} >/root/{way}.jwe", PLAIN)


def bring_up(site: Site) -> None:
    _boot(site)
    _prepare_server(site)
    _first_deploy(site)
    bind(site)


def encrypt(site: Site, lim: Path, passphrase: str) -> None:
    server = site.server
    for name in ("adv.jws", "transport.json"):
        text = site.keyhost.run(f"cat {EXPORT}.{name}")
        server.run(f"umask 077 && cat >/root/{name}", text)
    server.run("umask 077 && cat >/root/passphrase", passphrase)
    server.copy(str(lim), f"{LOGIN}:/root/lim")
    cards = inventory.nics(inventory.SERVER)
    known = [f"{cards[name].mac} {cards[name].address}" for name in ("lan0", "wan0")]
    words = ["sh", "-c", (GUEST / "encrypt.sh").read_text(), "encrypt"]
    server.run(shlex.join([*words, *known, *URLS.values()]))
    for name in ("vmlinuz", "initrd"):
        server.copy(f"{LOGIN}:/root/{name}", str(server.folder / name))
    server.run("sync")
    server.cut()
    server.encrypted = True
