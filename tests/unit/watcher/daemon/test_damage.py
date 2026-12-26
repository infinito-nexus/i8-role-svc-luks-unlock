import json

import pytest
from luks_unlock.errors import LuksUnlockError
from luks_unlock.watcher import (
    daemon,
    notes,
    state,
)

from tests.unit.watcher.daemon.conftest import (
    HOME,
    ROUTE,
    TOLD,
    alarm_lines,
    event_failures,
    open_window,
    sent,
)


def test_failed_event_alarms_and_restores_open_paths(ctx, runner):
    with state.locked(ctx.state_path) as data:
        data["windows"]["alpha"] = open_window()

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

    runner.elements = {"{ 10.77.1.10 . 7501 }"}
    daemon.guarded(ctx, runner, failing)
    assert len(event_failures(runner)) == 1
    assert "event failed, every window closed" in capsys.readouterr().err
    assert runner.elements == set()


def test_damaged_state_raises_one_alarm_however_often_a_probe_reports(ctx, runner):
    ctx.state_path.write_bytes(b"")
    for _ in range(3):
        sent(ctx, runner, HOME, "presence")
    assert len(alarm_lines(runner)) == 1
    ctx.state_path.write_text(json.dumps(state.empty()), encoding="utf-8")
    daemon.reconcile(ctx, runner)
    ctx.state_path.write_bytes(b"")
    sent(ctx, runner, HOME, "presence")
    assert len(alarm_lines(runner)) == 2


def test_alarm_of_a_damage_that_lasts_comes_again_every_hour(ctx, runner, monkeypatch):
    now = {"at": 5.0}
    monkeypatch.setattr(notes.time, "monotonic", lambda: now["at"])
    ctx.state_path.write_bytes(b"")
    for _ in range(241):
        sent(ctx, runner, HOME, "presence")
        now["at"] += 30
    assert len(alarm_lines(runner)) == 3


def test_note_that_vanishes_while_it_is_read_ends_nothing(ctx, runner, monkeypatch):
    real = type(notes.DAMAGED).read_text

    def vanishing(path, **how):
        path.unlink()
        return real(path, **how)

    ctx.state_path.write_bytes(b"")
    sent(ctx, runner, HOME, "presence")
    monkeypatch.setattr(type(notes.DAMAGED), "read_text", vanishing)
    sent(ctx, runner, HOME, "presence")
    assert len(alarm_lines(runner)) == 2


def test_watcher_goes_on_when_it_cannot_note_its_alarm(ctx, runner, monkeypatch):
    monkeypatch.setattr(notes, "DAMAGED", ctx.state_path / "damaged")
    ctx.state_path.write_bytes(b"")
    for _ in range(2):
        sent(ctx, runner, HOME, "presence")
    assert len(alarm_lines(runner)) == 2


@pytest.mark.parametrize("kind", TOLD)
def test_damaged_state_does_not_hide_the_message_of_a_server(ctx, runner, kind):
    ctx.state_path.write_bytes(b"")
    sent(ctx, runner, HOME, "presence")
    for _ in range(2):
        sent(ctx, runner, ROUTE, kind)
    _, *told = alarm_lines(runner)
    assert len(told) == 2
    assert all("server=alpha" in line and TOLD[kind] in line for line in told)


def test_answer_beside_a_damaged_state_tells_the_sender_no_detail(ctx, runner, capsys):
    ctx.state_path.write_text('{"opened": {"beta": ["today"]}}')
    reply = sent(ctx, runner, ROUTE, "reboot")
    assert reply["ok"] is False
    assert str(ctx.state_path) in capsys.readouterr().err
    assert str(ctx.state_path) not in reply["error"]
    assert "today" not in reply["error"]
