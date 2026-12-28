import json
import sys
from collections import ChainMap
from pathlib import Path

import pytest

from tests.integration.nft.conftest import RULESET
from tests.integration.nft.lab import (
    INSIDE,
    INSIDE_HOST,
    INSIDE_PORT,
    KEY_HOST,
    KEY_HOST_INSIDE,
    PEERS,
    TANG,
    TOR_USER,
)

TRANSPORT, WATCHER, PROBE = "10.77.1.10", "10.77.2.10", "10.77.3.1"
ALPHA, BETA, CHANNEL, SSH = 7501, 7502, 7400, 22
LOCAL = "127.0.0.1"
MOVED = 7503
ASK_FROM_THE_PORT_OF_BETA = f"""
import socket, sys

source, target, port = sys.argv[1:]
asking = socket.socket()
asking.bind((source, {MOVED}))
asking.setblocking(False)
asking.connect_ex((target, int(port)))
"""


def ports_of(lab, source):
    return {
        port for port in (ALPHA, BETA, CHANNEL, SSH) if lab.reaches(source, TANG, port)
    }


def open_path(lab, source, port):
    element = f"{{ {source} . {port} }}"
    lab.run(
        ["nft", "add", "element", "inet", "luks_unlock", "open_paths", element], b""
    )


def packets(lab, statement):
    listing = lab.run(["nft", "--json", "list", "table", "inet", "luks_unlock"], b"")
    rules = [
        ChainMap(*item["rule"]["expr"])
        for item in json.loads(listing)["nftables"]
        if "rule" in item
    ]
    counted = [rule for rule in rules if statement in rule and "counter" in rule]
    return sum(rule["counter"]["packets"] for rule in counted)


def move_beta(lab, raw, role, rules):
    raw["servers"]["beta"]["tang_port"] = MOVED
    rules.write_text(
        role.render("tang/nftables.conf.j2", ruleset=role.evaluate(RULESET))
    )
    lab.run(["nft", "--file", str(rules)], b"")


def test_without_a_window_nobody_reaches_a_tang_port(lab):
    assert ports_of(lab, TRANSPORT) == set()
    assert ports_of(lab, WATCHER) == {CHANNEL}
    assert ports_of(lab, PROBE) == {CHANNEL}
    assert not lab.reaches(INSIDE_HOST, TANG, ALPHA, INSIDE)
    assert not lab.connects(KEY_HOST, TOR_USER, TANG, TANG, BETA)


@pytest.mark.parametrize(("source", "other"), [(PROBE, TRANSPORT), (TRANSPORT, PROBE)])
def test_a_window_opens_one_path_of_one_server(lab, source, other):
    open_path(lab, source, ALPHA)
    assert lab.reaches(source, TANG, ALPHA)
    assert packets(lab, "log") == 0
    assert not lab.reaches(other, TANG, ALPHA)
    assert packets(lab, "log") == 1
    assert not lab.reaches(source, TANG, BETA)
    assert not lab.reaches(WATCHER, TANG, ALPHA)


def test_only_the_tunnel_reaches_the_watcher(lab):
    assert lab.reaches(INSIDE_HOST, KEY_HOST_INSIDE, SSH, INSIDE)
    assert not lab.reaches(INSIDE_HOST, TANG, CHANNEL, INSIDE)
    assert lab.reaches(PROBE, TANG, CHANNEL)
    assert lab.reaches(LOCAL, LOCAL, SSH, KEY_HOST)
    assert not lab.reaches(LOCAL, TANG, CHANNEL, KEY_HOST)


def test_peers_and_ports_of_an_older_inventory_are_shut(lab, raw, role, rules):
    del raw["servers"]["alpha"]
    move_beta(lab, raw, role, rules)
    assert ports_of(lab, TRANSPORT) <= {CHANNEL}
    assert ports_of(lab, WATCHER) <= {CHANNEL}
    assert not lab.reaches(TRANSPORT, KEY_HOST_INSIDE, SSH)
    assert not lab.reaches(TANG, TANG, BETA, KEY_HOST)
    assert not lab.reaches(INSIDE_HOST, TANG, BETA, INSIDE)
    assert lab.reaches(PROBE, TANG, CHANNEL)
    assert lab.reaches(INSIDE_HOST, KEY_HOST_INSIDE, SSH, INSIDE)


def test_a_path_to_another_servers_port_stays_shut_even_when_listed(lab):
    open_path(lab, TRANSPORT, BETA)
    assert not lab.reaches(TRANSPORT, TANG, BETA)


def test_onion_window_opens_only_the_local_forward_of_tor(lab):
    open_path(lab, TANG, BETA)
    assert lab.connects(KEY_HOST, TOR_USER, TANG, TANG, BETA)
    assert not lab.reaches(TANG, TANG, BETA, KEY_HOST)
    assert not lab.reaches(PROBE, TANG, BETA)


@pytest.mark.parametrize(
    "way", [(TRANSPORT, TANG, ALPHA, PEERS), (TANG, TANG, BETA, KEY_HOST)]
)
def test_every_refused_try_is_counted_but_only_the_first_is_logged(lab, way):
    tries = 3
    for _ in range(tries):
        assert not lab.reaches(*way)
    assert packets(lab, "log") == 1
    assert packets(lab, "drop") == tries


@pytest.mark.parametrize(
    "way", [(INSIDE_HOST, TANG, ALPHA, INSIDE), (TANG, TANG, ALPHA, KEY_HOST)]
)
def test_a_try_without_a_key_leaves_the_alarm_to_one_with_a_key(lab, way):
    assert not lab.reaches(*way)
    assert packets(lab, "log") == 0
    assert not lab.reaches(TRANSPORT, TANG, ALPHA)
    assert packets(lab, "log") == 1


def test_a_refused_relay_leaves_the_alarm_to_the_onion(lab):
    assert not lab.reaches(PROBE, TANG, BETA)
    assert not lab.connects(KEY_HOST, TOR_USER, TANG, TANG, BETA)
    assert packets(lab, "log") == 2


@pytest.mark.parametrize("way", [(LOCAL, LOCAL, SSH), (TANG, PROBE, ALPHA)])
def test_an_answer_to_a_local_account_uses_up_no_alarm(lab, raw, role, rules, way):
    move_beta(lab, raw, role, rules)
    script = [sys.executable, "-c", ASK_FROM_THE_PORT_OF_BETA]
    lab.run([*script, *map(str, way)], b"")
    assert packets(lab, "drop")
    assert packets(lab, "log") == 0


@pytest.mark.skipif(not Path("/proc/net/if_inet6").exists(), reason="no IPv6")
def test_tang_ports_are_shut_over_ipv6_too(lab):
    open_path(lab, TANG, BETA)
    assert lab.connects(KEY_HOST, TOR_USER, "::1", "::1", SSH)
    assert not lab.connects(KEY_HOST, TOR_USER, "::1", "::1", BETA)


@pytest.mark.parametrize("source", [TRANSPORT, WATCHER, PROBE])
def test_no_peer_gets_through_the_key_host_to_other_machines(lab, source):
    assert lab.reaches(INSIDE_HOST, KEY_HOST_INSIDE, SSH, INSIDE)
    assert not lab.reaches(source, INSIDE_HOST, INSIDE_PORT)
