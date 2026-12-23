import errno
import json
import os
import selectors
import socket
import time
from contextlib import ExitStack
from functools import partial

import pytest
from luks_unlock.errors import LuksUnlockError
from luks_unlock.policy import window
from luks_unlock.watcher import channel, connections, daemon, protocol, state

ROUTE = channel.Route("wireguard", "10.77.2.10")
HANDED_OVER = 200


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


def _event_failures(runner):
    return [a for a in runner.commands("systemctl", "start") if "event-failed" in a[-1]]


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


def _open_window():
    opened = window.Window("alpha", "direct", time.time(), 600, 300, None)
    return window.to_dict(opened)


def test_failed_event_alarms_and_restores_open_paths(ctx, runner):
    with state.locked(ctx.state_path) as data:
        data["windows"]["alpha"] = _open_window()

    def failing():
        raise LuksUnlockError("nft add failed")

    daemon.guarded(ctx, runner, failing)
    assert runner.elements == {"{ 10.77.1.10 . 7501 }"}
    (start,) = runner.commands("systemctl", "start")
    assert "event-failed" in start[-1]


def test_failed_reconcile_after_a_failed_event_alarms_and_keeps_running(
    ctx, runner, capsys
):
    ctx.state_path.write_text("not json", encoding="utf-8")

    def failing():
        raise LuksUnlockError("nft add failed")

    daemon.guarded(ctx, runner, failing)
    assert len(_event_failures(runner)) == 1
    assert "not reconciled" in capsys.readouterr().err


def test_peer_gone_before_the_reply_raises_no_alarm(ctx, runner):
    ours, theirs = socket.socketpair()
    theirs.close()
    line = protocol.encode("reboot", {})
    daemon.guarded(
        ctx, runner, partial(connections.answer, ctx, ours, ROUTE, line, runner)
    )
    assert runner.commands("nft", "add")
    assert _event_failures(runner) == []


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


def test_watcher_start_removes_elements_left_without_a_window(ctx, runner):
    kept, stale = "{ 10.77.1.10 . 7501 }", "{ 10.77.3.1 . 7502 }"
    runner.elements = {kept, stale}
    with state.locked(ctx.state_path) as data:
        data["windows"]["alpha"] = _open_window()
    daemon.reconcile(ctx, runner)
    assert runner.elements == {kept}


def test_watcher_takes_over_the_sockets_that_systemd_holds(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "channel").mkdir()
    monkeypatch.setattr(daemon, "FIRST_SOCKET", HANDED_OVER)
    monkeypatch.setenv("LISTEN_FDS", "2")
    with ExitStack() as stack:
        port = stack.enter_context(socket.create_server(("127.0.0.1", 0)))
        file = stack.enter_context(socket.socket(socket.AF_UNIX))
        file.bind("channel/beta")
        for number, held in enumerate((port, file), HANDED_OVER):
            os.dup2(held.fileno(), number)
        tunnel, onion = daemon.listeners()
        stack.enter_context(tunnel.sock)
        stack.enter_context(onion.sock)
        by_address = daemon.route_of(tunnel, ("10.77.2.10", 40000))
        assert by_address == channel.Route("wireguard", "10.77.2.10")
        assert daemon.route_of(onion, "") == channel.Route("tor", "beta")


def test_watcher_without_its_sockets_names_the_unit_that_holds_them(monkeypatch):
    monkeypatch.delenv("LISTEN_FDS", raising=False)
    with pytest.raises(LuksUnlockError, match=r"luks-unlock-watcher\.socket"):
        daemon.listeners()
