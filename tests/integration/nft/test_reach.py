from pathlib import Path

import pytest

from tests.integration.nft.conftest import RULESET
from tests.integration.nft.lab import (
    INSIDE,
    INSIDE_HOST,
    INSIDE_PORT,
    KEY_HOST,
    KEY_HOST_INSIDE,
    TANG,
)

TRANSPORT, WATCHER, PROBE = "10.77.1.10", "10.77.2.10", "10.77.3.1"
ALPHA, BETA, CHANNEL, SSH = 7501, 7502, 7400, 22


def ports_of(lab, source):
    return {
        port for port in (ALPHA, BETA, CHANNEL, SSH) if lab.reaches(source, TANG, port)
    }


def open_path(lab, source, port):
    element = f"{{ {source} . {port} }}"
    lab.run(
        ["nft", "add", "element", "inet", "luks_unlock", "open_paths", element], b""
    )


def test_without_a_window_nobody_reaches_a_tang_port(lab):
    assert ports_of(lab, TRANSPORT) == set()
    assert ports_of(lab, WATCHER) == {CHANNEL}
    assert ports_of(lab, PROBE) == {CHANNEL}
    assert not lab.reaches(INSIDE_HOST, TANG, ALPHA, INSIDE)
    assert not lab.reaches(TANG, TANG, BETA, KEY_HOST)


@pytest.mark.parametrize(("source", "other"), [(PROBE, TRANSPORT), (TRANSPORT, PROBE)])
def test_a_window_opens_one_path_of_one_server(lab, source, other):
    open_path(lab, source, ALPHA)
    assert lab.reaches(source, TANG, ALPHA)
    assert not lab.reaches(other, TANG, ALPHA)
    assert not lab.reaches(source, TANG, BETA)
    assert not lab.reaches(WATCHER, TANG, ALPHA)


def test_only_the_tunnel_and_the_host_itself_reach_the_watcher(lab):
    assert lab.reaches(INSIDE_HOST, KEY_HOST_INSIDE, SSH, INSIDE)
    assert not lab.reaches(INSIDE_HOST, TANG, CHANNEL, INSIDE)
    assert lab.reaches(PROBE, TANG, CHANNEL)
    assert lab.reaches(TANG, TANG, CHANNEL, KEY_HOST)


def test_peers_and_ports_of_an_older_inventory_are_shut(lab, raw, role, rules):
    del raw["servers"]["alpha"]
    raw["servers"]["beta"]["tang_port"] = 7503
    rules.write_text(
        role.render("tang/nftables.conf.j2", ruleset=role.evaluate(RULESET))
    )
    lab.run(["nft", "--file", str(rules)], b"")
    assert ports_of(lab, TRANSPORT) <= {CHANNEL}
    assert ports_of(lab, WATCHER) <= {CHANNEL}
    assert not lab.reaches(TRANSPORT, KEY_HOST_INSIDE, SSH)
    assert not lab.reaches(TANG, TANG, BETA, KEY_HOST)
    assert not lab.reaches(INSIDE_HOST, TANG, BETA, INSIDE)
    assert lab.reaches(PROBE, TANG, CHANNEL)
    assert lab.reaches(TANG, TANG, CHANNEL, KEY_HOST)
    assert lab.reaches(INSIDE_HOST, KEY_HOST_INSIDE, SSH, INSIDE)


def test_a_path_to_another_servers_port_stays_shut_even_when_listed(lab):
    open_path(lab, TRANSPORT, BETA)
    assert not lab.reaches(TRANSPORT, TANG, BETA)


def test_onion_window_opens_only_the_local_forward(lab):
    open_path(lab, TANG, BETA)
    assert lab.reaches(TANG, TANG, BETA, KEY_HOST)
    assert not lab.reaches(PROBE, TANG, BETA)


@pytest.mark.skipif(not Path("/proc/net/if_inet6").exists(), reason="no IPv6")
def test_tang_ports_are_shut_over_ipv6_too(lab):
    open_path(lab, TANG, BETA)
    assert lab.reaches("::1", "::1", SSH, KEY_HOST)
    assert not lab.reaches("::1", "::1", BETA, KEY_HOST)


@pytest.mark.parametrize("source", [TRANSPORT, WATCHER, PROBE])
def test_no_peer_gets_through_the_key_host_to_other_machines(lab, source):
    assert lab.reaches(INSIDE_HOST, KEY_HOST_INSIDE, SSH, INSIDE)
    assert not lab.reaches(source, INSIDE_HOST, INSIDE_PORT)
