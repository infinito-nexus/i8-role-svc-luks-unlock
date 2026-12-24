import errno
import os
import shutil
from dataclasses import replace
from functools import partial

import pytest
from luks_unlock import storage
from luks_unlock.watcher import (
    daemon,
    notes,
    state,
)

from tests.unit.watcher.daemon.conftest import (
    HOME,
    ROUTE,
    TOLD,
    TOR,
    PowerCutError,
    alarm_lines,
    sent,
)


@pytest.mark.usefixtures("full")
@pytest.mark.parametrize(("route", "kind"), [(ROUTE, "tamper"), (TOR, "reboot")])
def test_message_that_cannot_be_saved_closes_every_window(
    ctx, runner, route, kind, capsys
):
    reply = sent(ctx, runner, route, kind)
    assert runner.elements == set()
    assert reply["ok"] is False
    rejected, closed = alarm_lines(runner)
    server = {ROUTE: "alpha", TOR: "beta"}[route]
    assert f"server={server}" in rejected
    assert TOLD[kind] in rejected
    assert "every-window-closed" in closed
    assert "cannot be written" in capsys.readouterr().err.splitlines()[-1]


def test_power_cut_that_cannot_be_saved_is_not_told_as_a_window(ctx, runner, full):
    waiting = {"host_key": "ssh-ed25519 AAAAbeta", "mac": "aa:bb:cc:dd:ee:02"}
    seen = {"192.168.1.10": None, "192.168.1.11": waiting}
    payload = {"boot_id": "now", "uptime_seconds": 1, "servers": seen}
    for _ in range(2):
        assert sent(ctx, runner, HOME, "presence", payload)["ok"] is False
    (closed,) = alarm_lines(runner)
    assert "every-window-closed" in closed
    full.undo()
    assert sent(ctx, runner, HOME, "presence", payload)["ok"] is True
    assert "power-cut" in alarm_lines(runner)[-1]


def test_window_from_before_the_damage_stays_closed_for_the_watcher(ctx, runner, full):
    sent(ctx, runner, ROUTE, "tamper")
    for _ in range(2):
        daemon.guarded(ctx, runner, partial(daemon.reconcile, ctx, runner))
        assert runner.elements == set()
        full.undo()


def test_tamper_report_that_cannot_be_saved_marks_the_server_later(ctx, runner, full):
    sent(ctx, runner, ROUTE, "tamper")
    full.undo()
    for _ in range(2):
        assert sent(ctx, runner, ROUTE, "reboot")["ok"] is True
        assert "server-is-marked-lost" in alarm_lines(runner)[-1]
        assert runner.elements == set()
    with state.locked(ctx.state_path) as data:
        assert set(data["lost"]) == {"alpha"}
        data["lost"].clear()
    sent(ctx, runner, ROUTE, "reboot")
    assert runner.elements == {"{ 10.77.1.10 . 7501 }"}


def restart_the_host():
    notes.DAMAGED.unlink(missing_ok=True)
    shutil.rmtree(notes.LOST, ignore_errors=True)


def test_tamper_report_that_cannot_be_saved_outlives_a_restart_of_the_host(
    ctx, runner, full
):
    sent(ctx, runner, ROUTE, "tamper")
    restart_the_host()
    full.undo()
    raised = len(alarm_lines(runner))
    daemon.reconciled(ctx, runner)
    with state.locked(ctx.state_path) as data:
        assert list(data["lost"]) == ["alpha"]
        assert data["windows"] == {}
    assert runner.elements == set()
    assert len(alarm_lines(runner)) == raised + 1
    daemon.reconciled(ctx, runner)
    assert len(alarm_lines(runner)) == raised + 1


def test_mark_that_not_even_the_disk_takes_is_noted_until_the_restart(
    ctx, runner, full
):
    save = storage.save

    def refuse(target, content, mode):
        if ctx.state_path.parent / "lost" in target.parents:
            raise OSError(errno.EROFS, os.strerror(errno.EROFS))
        save(target, content, mode)

    full.setattr(storage, "save", refuse)
    sent(ctx, runner, ROUTE, "tamper")
    full.undo()
    for left in (["alpha"], []):
        daemon.reconciled(ctx, runner)
        with state.locked(ctx.state_path) as data:
            assert list(data["lost"]) == left
            data["lost"].clear()


def test_mark_that_is_taken_over_keeps_its_note_until_the_alarm_went_out(
    ctx, runner, full
):
    def ends(_alarms):
        raise PowerCutError

    sent(ctx, runner, ROUTE, "tamper")
    full.undo()
    raised = len(alarm_lines(runner))
    with pytest.raises(PowerCutError):
        daemon.reconcile(replace(ctx, tell=ends), runner)
    daemon.reconcile(ctx, runner)
    assert "server-marked-lost" in alarm_lines(runner)[raised]


@pytest.mark.usefixtures("full")
def test_watcher_that_starts_with_a_full_disk_opens_nothing(ctx, runner):
    daemon.guarded(ctx, runner, partial(daemon.reconcile, ctx, runner))
    assert runner.elements == set()
    (closed,) = alarm_lines(runner)
    assert "every-window-closed" in closed
