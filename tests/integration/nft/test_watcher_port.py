import json
from collections import ChainMap
from pathlib import Path

import pytest
from luks_unlock.watcher import journal

from tests.integration.nft.lab import (
    INSIDE,
    INSIDE_HOST,
    KEY_HOST_INSIDE,
    TANG,
)

ALPHA, GAMMA, WATCHER, PROBE = "10.77.1.10", "10.77.1.11", "10.77.2.10", "10.77.3.1"
CHANNEL, SSH, ALPHA_PORT, GAMMA_PORT = 7400, 22, 7501, 7503
PROOF = Path(__file__).with_name("proof.nft")


@pytest.fixture
def raw(raw):
    peers = {"transport_address": GAMMA, "watcher_address": "10.77.2.11"}
    raw["servers"]["gamma"] = raw["servers"]["alpha"] | {
        "tang_port": GAMMA_PORT,
        "lan_address": "192.168.1.12",
        "wireguard": peers,
    }
    return raw


@pytest.fixture
def channel(lab):
    lab.run(["nft", "--file", str(PROOF)], b"")
    return lab


def statements(lab, table):
    listing = lab.run(["nft", "--json", "list", "table", "inet", table], b"")
    return [
        {"chain": item["rule"]["chain"], **ChainMap(*item["rule"]["expr"])}
        for item in json.loads(listing)["nftables"]
        if "rule" in item
    ]


def packets(lab, name):
    (rule,) = [r for r in statements(lab, "proof") if r["chain"] == name]
    return rule["counter"]["packets"]


def counted(lab):
    rules = statements(lab, "luks_unlock")
    return sum(r["counter"]["packets"] for r in rules if {"counter", "drop"} <= set(r))


def alarms(lab):
    found = {}
    for rule in statements(lab, "luks_unlock"):
        if "log" in rule and rule["counter"]["packets"]:
            line = f"{rule['log']['prefix']}IN=wg-luks OUT= SRC=192.0.2.9 DST={TANG}"
            entry = {"_TRANSPORT": "kernel", "__REALTIME_TIMESTAMP": "0"}
            event = journal.classify({**entry, "MESSAGE": line})
            found[event.kind, event.server] = rule["counter"]["packets"]
    return found


def test_transport_key_at_the_watcher_port_raises_one_alarm_and_gets_nothing(channel):
    tries = 2
    for _ in range(tries):
        assert not channel.reaches(ALPHA, TANG, CHANNEL)
    assert packets(channel, "arrived") == counted(channel) == tries
    assert packets(channel, "passed") == 0
    assert alarms(channel) == {("misused", "alpha"): 1}


def test_alarm_of_one_server_holds_back_none_of_another(channel):
    for source in (ALPHA, ALPHA, GAMMA):
        assert not channel.reaches(source, TANG, CHANNEL)
    assert alarms(channel) == {("misused", "alpha"): 1, ("misused", "gamma"): 1}


@pytest.mark.parametrize("ports", [(CHANNEL, ALPHA_PORT), (ALPHA_PORT, CHANNEL)])
def test_watcher_port_and_tang_port_have_an_alarm_each(channel, ports):
    for port in ports:
        assert not channel.reaches(ALPHA, TANG, port)
    assert alarms(channel) == {("misused", "alpha"): 1, ("refused", "alpha"): 1}


@pytest.mark.parametrize("source", [WATCHER, PROBE])
def test_who_belongs_to_the_watcher_port_gets_there_without_an_alarm(channel, source):
    assert channel.reaches(source, TANG, CHANNEL)
    assert packets(channel, "passed") > 0
    assert alarms(channel) == {}


@pytest.mark.parametrize("source", [ALPHA, WATCHER, PROBE])
def test_other_ports_stay_shut_without_a_count(channel, source):
    assert not channel.reaches(source, TANG, SSH)
    assert counted(channel) == 0
    assert alarms(channel) == {}


@pytest.mark.parametrize("target", [TANG, KEY_HOST_INSIDE])
def test_the_address_alone_uses_up_no_alarm(channel, target):
    forged = ["ip", "-n", INSIDE, "address", "add", f"{ALPHA}/32", "dev", "inside"]
    channel.run(forged, b"")
    assert not channel.connects(INSIDE, "root", ALPHA, target, CHANNEL)
    assert packets(channel, "arrived") > 0
    assert packets(channel, "passed") == 0
    assert alarms(channel) == {}
    assert channel.reaches(INSIDE_HOST, KEY_HOST_INSIDE, SSH, INSIDE)
