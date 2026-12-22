import json
import socket
import subprocess
from functools import partial

import pytest
from luks_unlock.watcher import channel, connections, daemon, protocol

WATCHER = channel.Route("wireguard", "10.77.2.10")
PROBE = channel.Route("wireguard", "10.77.3.1")
STRANGER = channel.Route("wireguard", "192.168.50.77")
DEEP = b"[" * 60000 + b"\n"


def report(seen):
    servers = {"192.168.1.10": seen, "192.168.1.11": None}
    payload = {"boot_id": "boot-1", "uptime_seconds": 3600, "servers": servers}
    return protocol.encode("presence", payload)


def failed(paths):
    return protocol.encode("failed-update", {"paths": paths})


def answer(ctx, runner, route, line):
    def strict(argv, stdin):
        subprocess.run(["true", *argv], check=True)
        return runner(argv, stdin)

    ours, theirs = socket.socketpair()
    with theirs:
        step = partial(connections.answer, ctx, ours, route, line, strict)
        daemon.guarded(ctx, strict, step)
        return json.loads(theirs.recv(protocol.MAX_LINE))


@pytest.mark.parametrize(
    ("route", "line"),
    [
        (STRANGER, DEEP),
        (WATCHER, failed(5)),
        (WATCHER, failed("/etc")),
        (PROBE, report({})),
        (PROBE, report("ssh-ed25519 AAAAalpha")),
        (PROBE, report({"host_key": 5, "mac": None})),
        (WATCHER, protocol.encode("confirm", {"transport_config_sha256": "\0"})),
        (WATCHER, protocol.encode("confirm", {"transport_config_sha256": "\ud800"})),
        (WATCHER, failed(["/boot/\0", "/boot/\ud800", "/boot/\nluks-unlock-alarm: x"])),
    ],
)
def test_a_strange_message_ends_in_one_alarm(ctx, runner, capsys, route, line):
    answer(ctx, runner, route, line)
    assert len(runner.commands("systemctl", "start")) == 1
    assert len(capsys.readouterr().err.splitlines()) == 1


def test_a_site_name_no_resolver_accepts_resolves_to_nothing():
    assert daemon.resolve("home..example.org") == set()
