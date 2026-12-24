from functools import partial

import pytest
from luks_unlock import runner as runner_module
from luks_unlock import settings
from luks_unlock.commands import tang
from luks_unlock.errors import LuksUnlockError
from luks_unlock.watcher import notes

from tests.unit.watcher.tick.conftest import alarms, tick_damaged


@pytest.fixture
def without_systemd(args, runner, monkeypatch):
    def deaf(argv, stdin):
        runner(argv, stdin)
        if argv[:2] == ["systemctl", "start"]:
            raise LuksUnlockError("no systemd")
        return b""

    monkeypatch.setattr(runner_module, "run", deaf)
    return args


def test_alarm_that_did_not_get_out_is_raised_again(
    without_systemd, runner, monkeypatch
):
    monkeypatch.setattr(tang.effects, "prune", lambda *_args: set())
    tick_damaged(without_systemd, b"")
    tick_damaged(without_systemd, b"")
    assert alarms(runner) == 2


@pytest.fixture
def pass_time(args, runner, monkeypatch):
    now = {"at": 5.0}
    monkeypatch.setattr(notes.time, "monotonic", lambda: now["at"])
    pulse = notes.Pulse()

    def pass_time(seconds, tick):
        before = alarms(runner)
        for _ in range(0, seconds, 30):
            now["at"] += 30
            tick()
            pulse.check(settings.load(args.settings), runner_module.run)
        return alarms(runner) - before

    return pass_time


def test_tick_that_no_longer_runs_raises_an_alarm_every_hour(args, pass_time):
    def fails():
        pass

    def runs():
        tang.tick(args)

    assert pass_time(3600, runs) == 0
    assert pass_time(240, fails) == 0
    assert pass_time(60, fails) == 1
    assert pass_time(7200, fails) == 2
    assert pass_time(600, runs) == 0
    assert pass_time(360, fails) == 1


@pytest.mark.usefixtures("without_systemd")
def test_alarm_of_the_tick_that_did_not_get_out_is_raised_again(pass_time):
    assert pass_time(900, list) == 3


def test_tick_that_found_a_damaged_state_has_run(args, pass_time):
    assert pass_time(1800, partial(tick_damaged, args, b"")) == 1
