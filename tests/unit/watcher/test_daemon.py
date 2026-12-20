import json
import socket
import time

import pytest
from luks_unlock.watcher import channel, daemon, dispatch, protocol, state

NOW_LINE = "10.77.3.1 POST /rec/abc => 200 (src/tangd.c:168)"


@pytest.fixture
def ctx(settings, tmp_path):
    path = tmp_path / "state.json"
    state.init(path)
    return dispatch.Context(
        settings=settings,
        table=channel.senders(settings),
        state_path=path,
        resolve=lambda name: set(),
        endpoint_of=lambda probe: "203.0.113.5",
    )


def test_connection_gets_an_answer_and_opens_the_firewall(ctx, runner):
    ours, theirs = socket.socketpair()
    with theirs:
        theirs.sendall(protocol.encode("reboot", {}))
        daemon.serve_connection(
            ctx, ours, channel.Route("wireguard", "10.77.2.10"), runner
        )
        assert json.loads(theirs.makefile("rb").readline()) == {"ok": True}
    assert runner.commands("nft", "add")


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
