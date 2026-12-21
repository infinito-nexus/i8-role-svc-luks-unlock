import json
import selectors
import socket
import time

from luks_unlock.errors import LuksUnlockError
from luks_unlock.watcher import channel, connections, daemon, dispatch, protocol, state

NOW_LINE = "10.77.3.1 POST /rec/abc => 200 (src/tangd.c:168)"


def _peer(selector, at):
    ours, theirs = socket.socketpair()
    route = channel.Route("wireguard", "10.77.2.10")
    connections.register(selector, ours, route, at)
    theirs.settimeout(5)
    return theirs


def _drive(ctx, selector, runner):
    for key, _ in selector.select(0):
        daemon.on_ready(ctx, selector, key, runner)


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


def test_failed_event_alarms_and_restores_open_paths(ctx, runner):
    with state.locked(ctx.state_path) as data:
        data["windows"]["alpha"] = {"path": "direct"}

    def failing():
        raise LuksUnlockError("nft add failed")

    daemon.guarded(ctx, runner, failing)
    assert runner.elements == {"{ 10.77.1.10 . 7501 }"}
    (start,) = runner.commands("systemctl", "start")
    assert "event-failed" in start[-1]


def test_watcher_start_removes_elements_left_without_a_window(ctx, runner):
    kept, stale = "{ 10.77.1.10 . 7501 }", "{ 10.77.3.1 . 7502 }"
    runner.elements = {kept, stale}
    with state.locked(ctx.state_path) as data:
        data["windows"]["alpha"] = {"path": "direct"}
    daemon.reconcile(ctx, runner)
    assert runner.elements == {kept}


def test_served_journal_line_starts_the_grace(ctx, runner):
    route = channel.Route("wireguard", "10.77.2.10")
    dispatch.handle(ctx, route, protocol.encode("reboot", {}), time.time())
    entry = {"_SYSTEMD_UNIT": "luks-unlock-tang-alpha@1.service", "MESSAGE": NOW_LINE}
    daemon.journal_event(ctx, json.dumps(entry).encode(), runner)
    with state.locked(ctx.state_path) as data:
        assert data["windows"]["alpha"]["first_served_at"] is not None


def test_unrelated_journal_lines_are_ignored(ctx, runner):
    daemon.journal_event(ctx, b'{"MESSAGE": "hello"}', runner)
    daemon.journal_event(ctx, b"not json", runner)
    assert runner.calls == []


def test_refusal_in_the_kernel_log_raises_an_alarm(ctx, runner):
    line = {"MESSAGE": "luks-unlock-refused-beta: IN=wg-luks SRC=10.77.1.11"}
    daemon.journal_event(ctx, json.dumps(line).encode(), runner)
    assert runner.commands("systemctl", "start")


def test_onion_listener_route_names_its_port(settings):
    assert daemon.tor_ports(settings) == [7402]
    with socket.create_server(("127.0.0.1", 0)) as sock:
        route = daemon.route_of(daemon.Listener(sock, "tor"), ("127.0.0.1", 5))
        assert route == channel.Route("tor", str(sock.getsockname()[1]))


def test_wireguard_route_is_the_peer_source_address():
    with socket.create_server(("127.0.0.1", 0)) as sock:
        listener = daemon.Listener(sock, "wireguard")
        route = daemon.route_of(listener, ("10.77.2.10", 40000))
    assert route == channel.Route("wireguard", "10.77.2.10")
