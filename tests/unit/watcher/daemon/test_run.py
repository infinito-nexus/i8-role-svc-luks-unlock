import os
import socket
import subprocess
from contextlib import ExitStack

import pytest
from luks_unlock.errors import LuksUnlockError
from luks_unlock.watcher import (
    channel,
    daemon,
    journal,
    notes,
    state,
)

from tests.unit.watcher.daemon.conftest import alarm_lines, open_window

HANDED_OVER = 200


def test_watcher_starts_with_a_damaged_state(ctx, runner, monkeypatch):
    def reached():
        raise LuksUnlockError("the sockets are asked for")

    monkeypatch.setattr(daemon, "listeners", reached)
    ctx.state_path.write_bytes(b"")
    with pytest.raises(LuksUnlockError, match="sockets"):
        daemon.run(ctx, runner)
    assert len(alarm_lines(runner)) == 1


def test_watcher_start_removes_elements_left_without_a_window(ctx, runner):
    kept, stale = "{ 10.77.1.10 . 7501 }", "{ 10.77.3.1 . 7502 }"
    runner.elements = {kept, stale}
    with state.locked(ctx.state_path) as data:
        data["windows"]["alpha"] = open_window()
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


def test_running_watcher_looks_after_the_tick(ctx, runner, monkeypatch):
    process = subprocess.Popen(["sleep", "3"], stdout=subprocess.PIPE)

    def ends_at_an_alarm(argv, stdin):
        if argv[0] == "systemctl":
            process.kill()
            process.wait()
        return runner(argv, stdin)

    monkeypatch.setattr(daemon, "TICK_SECONDS", 0.01)
    monkeypatch.setattr(daemon, "listeners", list)
    monkeypatch.setattr(journal, "follow", lambda: journal.Follower(process, b""))
    monkeypatch.setattr(notes, "LATE_SECONDS", 0.05)
    with pytest.raises(LuksUnlockError, match="follower ended"):
        daemon.run(ctx, ends_at_an_alarm)
    (told,) = alarm_lines(runner)
    assert "no-tick-for" in told
