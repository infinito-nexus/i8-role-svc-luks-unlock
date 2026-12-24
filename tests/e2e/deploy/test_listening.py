from contextlib import contextmanager
from ipaddress import ip_address

import pytest

from tests.e2e.lab import inventory
from tests.e2e.lab.inventory import KEYHOST, LAN, PROBE, SERVER, TANG, WAN

ASK = "ss --listening --numeric --tcp --udp --processes --no-header"
SYSTEM = ("sshd", "systemd-network", "systemd-resolve", "systemd-timesyn")
GET = (
    "curl --silent --max-time 5 --output /dev/null --write-out '%{{time_connect}}'"
    " http://{}:{}/adv"
)
NO_CONNECTION = (7, 28)
TUNNEL = f"udp *:{inventory.WIREGUARD_PORT}"


def everywhere(address):
    return address == "*" or ip_address(address.strip("[]")).is_unspecified


def listening(machine):
    found = set()
    for line in machine.run(ASK).splitlines():
        if any(f'"{name}"' in line for name in SYSTEM):
            continue
        kind, _, _, _, local, *_ = line.split()
        address, port = local.rsplit(":", 1)
        found.add(f"{kind} {'*' if everywhere(address) else address}:{port}")
    return found


def dialled(machine):
    port = machine.run("wg show wg-luks listen-port").strip()
    return f"udp *:{port}"


def test_key_host_listens_only_on_the_wireguard_address(lab):
    tang = f"tcp {TANG}:{inventory.TANG_PORT}"
    watcher = f"tcp {TANG}:{inventory.WATCHER_PORT}"
    assert listening(lab.keyhost) == {tang, watcher, TUNNEL}


def test_probe_listens_only_with_the_relay_on_the_site_lan(lab):
    relay = f"tcp {LAN[PROBE]}:{inventory.TANG_PORT}"
    assert listening(lab.probe) == {relay, dialled(lab.probe)}


def test_server_listens_with_nothing_but_its_tunnel(lab):
    assert listening(lab.server) == {dialled(lab.server)}


def unreachable(machine, address, port, *options):
    done = machine.attempt(" ".join([GET.format(address, port), *options]))
    return done.returncode in NO_CONNECTION and float(done.stdout) == 0


def test_no_port_of_the_key_host_answers_outside_the_tunnel(lab):
    for port in (inventory.TANG_PORT, inventory.WATCHER_PORT):
        assert unreachable(lab.probe, WAN[KEYHOST], port)
        assert unreachable(lab.server, WAN[KEYHOST], port)
        assert unreachable(lab.keyhost, "127.0.0.1", port)


@contextmanager
def past_the_tunnel(machine):
    way = f"{TANG} via {WAN[KEYHOST]} dev wan0 metric 4096"
    machine.run(f"ip route add {way}")
    try:
        yield
    finally:
        machine.run(f"ip route del {way}")


@pytest.mark.parametrize("name", [PROBE, SERVER])
def test_wireguard_address_offers_no_port_on_the_wide_network(lab, name):
    machine = lab.machines[name]
    with past_the_tunnel(machine):
        machine.run(f"ping -c 1 -W 10 -I wan0 {TANG}")
        for port in (inventory.TANG_PORT, inventory.WATCHER_PORT):
            assert unreachable(machine, TANG, port, "--interface wan0")


def test_relay_does_not_listen_on_the_wide_network(lab):
    assert unreachable(lab.server, WAN[PROBE], inventory.TANG_PORT)
