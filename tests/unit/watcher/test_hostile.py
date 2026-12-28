import json
import selectors
import socket
import subprocess
import time
from contextlib import ExitStack
from dataclasses import replace
from functools import partial

import pytest
from luks_unlock.watcher import channel, connections, daemon, effects, protocol

WATCHER = channel.Route("wireguard", "10.77.2.10")
PROBE = channel.Route("wireguard", "10.77.3.1")
STRANGER = channel.Route("wireguard", "192.168.50.77")
DEEP = b"[" * 60000 + b"\n"
REBOOT = protocol.encode("reboot", {})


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
        ctx = replace(ctx, tell=partial(effects.tell, ctx.settings, runner=strict))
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


PLACES = 3


class Doors:
    def __init__(self, stack, ctx, runner):
        self.stack = stack
        self.selector = stack.enter_context(selectors.DefaultSelector())
        self.servers = [self._door(f"door-{sender}") for sender in range(PLACES + 1)]
        intake = daemon.Intake(
            selector=self.selector,
            listeners=[daemon.Listener(server, "tor") for server in self.servers],
            limit=PLACES,
            open=False,
            exhausted=False,
            retry_at=0.0,
        )
        daemon.resume(intake, time.time())
        self.cycle = partial(daemon.cycle, ctx, intake, runner)

    def _door(self, name):
        door = self.stack.enter_context(socket.socket(socket.AF_UNIX))
        door.bind(name)
        door.listen()
        return door

    def knock(self, sender):
        client = self.stack.enter_context(socket.socket(socket.AF_UNIX))
        client.settimeout(5)
        client.connect(self.servers[sender].getsockname())
        return client

    def turn(self, times):
        for _ in range(times):
            self.cycle()

    def crowd(self):
        for _ in range(3 * PLACES):
            self.knock(0)
            self.turn(1)


@pytest.fixture
def doors(ctx, runner, monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(daemon, "TICK_SECONDS", 0.02)
    with ExitStack() as stack:
        yield Doors(stack, ctx, runner)


def answered(client):
    return "ok" in json.loads(client.makefile("rb").readline())


def test_idle_connections_of_one_sender_leave_room_for_another(doors):
    doors.crowd()
    late = doors.knock(1)
    late.sendall(REBOOT)
    doors.turn(2)
    assert answered(late)


def test_crowd_of_one_sender_takes_no_place_from_one_that_came_first(doors):
    early = doors.knock(1)
    doors.turn(1)
    doors.crowd()
    early.sendall(REBOOT)
    doors.turn(1)
    assert answered(early)


def test_the_oldest_connection_of_the_crowd_makes_room(doors):
    oldest, *younger = [doors.knock(0) for _ in range(PLACES)]
    doors.turn(PLACES)
    assert oldest.recv(1) == b""
    for client in younger:
        client.sendall(REBOOT)
    doors.turn(len(younger))
    assert all(answered(client) for client in younger)


def test_message_that_has_arrived_is_not_dropped_for_a_newcomer(doors):
    first, *_ = [doors.knock(0) for _ in range(PLACES)]
    doors.turn(PLACES - 1)
    first.sendall(REBOOT)
    doors.turn(1)
    assert answered(first)


def test_sender_that_never_reads_its_answer_keeps_nobody_waiting(doors):
    silent, other = doors.knock(0), doors.knock(1)
    silent.sendall(b'{"kind": "' + b"\x7f" * 65000 + b'", "payload": {}}\n')
    other.sendall(REBOOT)
    began = time.monotonic()
    doors.turn(4)
    assert time.monotonic() - began < connections.READ_TIMEOUT
    assert answered(other)


def test_senders_with_one_place_each_wait_until_one_is_free(doors):
    clients = [doors.knock(sender) for sender in range(PLACES + 1)]
    doors.turn(PLACES)
    assert len(connections.held(doors.selector)) == PLACES
    for client in clients:
        client.sendall(REBOOT)
        doors.turn(PLACES)
    assert all(answered(client) for client in clients)
