import errno
import json
import selectors
import socket
import time
from functools import partial

from luks_unlock.watcher import (
    connections,
    daemon,
    protocol,
)

from tests.unit.watcher.daemon.conftest import (
    ROUTE,
    event_failures,
)


class ExhaustedSocket:
    def __init__(self, sock):
        self.sock = sock
        self.accepts = 0

    def fileno(self):
        return self.sock.fileno()

    def accept(self):
        self.accepts += 1
        raise OSError(errno.EMFILE, "Too many open files")


def _intake(selector, listeners, limit):
    return daemon.Intake(
        selector=selector,
        listeners=listeners,
        limit=limit,
        open=False,
        exhausted=False,
        retry_at=0.0,
    )


def _peer(selector, at):
    ours, theirs = socket.socketpair()
    connections.register(selector, ours, ROUTE, at)
    theirs.settimeout(5)
    return theirs


def _drive(ctx, selector, runner):
    intake = _intake(selector, [], ctx.settings.tang.watcher_max_pending)
    for key, _ in selector.select(0):
        daemon.on_ready(ctx, intake, key, runner)


def test_connection_gets_an_answer_and_opens_the_firewall(ctx, runner):
    with selectors.DefaultSelector() as selector, _peer(selector, time.time()) as peer:
        peer.sendall(protocol.encode("reboot", {}))
        _drive(ctx, selector, runner)
        assert json.loads(peer.makefile("rb").readline()) == {"ok": True}
    assert runner.commands("nft", "add")


def test_silent_peer_does_not_hold_back_another(ctx, runner):
    with selectors.DefaultSelector() as selector:
        silent, talker = _peer(selector, time.time()), _peer(selector, time.time())
        with silent, talker:
            talker.sendall(protocol.encode("reboot", {}))
            _drive(ctx, selector, runner)
            assert json.loads(talker.makefile("rb").readline()) == {"ok": True}
            assert len(selector.get_map()) == 1


def test_peer_past_its_read_timeout_gets_a_refusal(ctx, runner):
    with selectors.DefaultSelector() as selector:
        late = time.time() - connections.READ_TIMEOUT - 1
        with _peer(selector, late) as peer:
            daemon.expire(ctx, selector, runner)
            assert json.loads(peer.makefile("rb").readline())["ok"] is False
        assert not selector.get_map()


def test_line_waiting_when_the_deadline_passes_gets_its_real_answer(ctx, runner):
    with selectors.DefaultSelector() as selector:
        late = time.time() - connections.READ_TIMEOUT - 1
        with _peer(selector, late) as peer:
            peer.sendall(protocol.encode("reboot", {}))
            daemon.expire(ctx, selector, runner)
            assert json.loads(peer.makefile("rb").readline()) == {"ok": True}
    starts = runner.commands("systemctl", "start")
    assert not [argv for argv in starts if "malformed" in argv[-1]]


def test_peer_gone_before_the_reply_raises_no_alarm(ctx, runner):
    ours, theirs = socket.socketpair()
    theirs.close()
    line = protocol.encode("reboot", {})
    daemon.guarded(
        ctx, runner, partial(connections.answer, ctx, ours, ROUTE, line, runner)
    )
    assert runner.commands("nft", "add")
    assert event_failures(runner) == []


def test_descriptor_exhaustion_alarms_once_and_does_not_spin(ctx, runner, monkeypatch):
    monkeypatch.setattr(daemon, "TICK_SECONDS", 0.02)
    passes = 20
    ours, theirs = socket.socketpair()
    with selectors.DefaultSelector() as selector, ours, theirs:
        theirs.sendall(b"x")
        exhausted = ExhaustedSocket(ours)
        intake = _intake(selector, [daemon.Listener(exhausted, "wireguard")], 2)
        daemon.resume(intake, time.time())
        for _ in range(passes):
            daemon.cycle(ctx, intake, runner)
    assert len(runner.commands("systemctl", "start")) == 1
    assert 1 < exhausted.accepts < passes
