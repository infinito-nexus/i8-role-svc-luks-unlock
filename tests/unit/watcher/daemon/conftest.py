import errno
import json
import os
import socket
import time
from functools import partial

import pytest
from luks_unlock.policy import window
from luks_unlock.watcher import (
    channel,
    connections,
    daemon,
    protocol,
    state,
)

ROUTE = channel.Route("wireguard", "10.77.2.10")
HOME = channel.Route("wireguard", "10.77.3.1")
TOR = channel.Route("tor", "beta")


def event_failures(runner):
    return [a for a in runner.commands("systemctl", "start") if "event-failed" in a[-1]]


def open_window():
    opened = window.Window("alpha", "direct", time.time(), 600, 300, None)
    return window.to_dict(opened)


def sent(ctx, runner, route, kind, payload=None):
    ours, theirs = socket.socketpair()
    line = protocol.encode(kind, payload or {})
    with theirs:
        daemon.guarded(
            ctx, runner, partial(connections.answer, ctx, ours, route, line, runner)
        )
        return json.loads(theirs.recv(protocol.MAX_LINE))


def alarm_lines(runner):
    return [argv[-1] for argv in runner.commands("systemctl", "start")]


TOLD = {
    "tamper": "lost-mark-pending",
    "failed-update": "failed-update-rejected",
    "reboot": "reboot-rejected",
    "confirm": "confirm-rejected",
}


@pytest.fixture
def full(ctx, runner, monkeypatch):
    def refuse(_path, _text):
        raise OSError(errno.ENOSPC, os.strerror(errno.ENOSPC))

    with state.locked(ctx.state_path) as data:
        data["windows"]["alpha"] = open_window()
        data["clear"]["beta"] = ["home", "the boot before"]
    daemon.reconcile(ctx, runner)
    assert runner.elements == {"{ 10.77.1.10 . 7501 }"}
    with monkeypatch.context() as patched:
        patched.setattr(state, "_write", refuse)
        yield patched


class PowerCutError(BaseException):
    pass
