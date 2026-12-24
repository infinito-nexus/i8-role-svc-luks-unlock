import json
from dataclasses import replace

import pytest
from luks_unlock import storage
from luks_unlock.watcher import (
    daemon,
    effects,
    state,
)

from tests.unit.watcher.daemon.conftest import (
    ROUTE,
    TOR,
    PowerCutError,
    alarm_lines,
    open_window,
    sent,
)


def test_watcher_that_ends_while_it_closes_leaves_the_windows_closed(ctx, runner, full):
    def ends(*_given):
        raise PowerCutError

    full.setattr(effects, "prune", ends)
    with pytest.raises(PowerCutError):
        sent(ctx, runner, TOR, "reboot")
    full.undo()
    daemon.reconcile(ctx, runner)
    assert runner.elements == set()


def test_watcher_that_ends_when_a_window_counts_has_raised_its_alarm(
    ctx, runner, monkeypatch
):
    publish = storage.publish

    def ends(path):
        publish(path)
        if path == ctx.state_path:
            raise PowerCutError

    monkeypatch.setattr(storage, "publish", ends)
    with pytest.raises(PowerCutError):
        sent(ctx, runner, ROUTE, "reboot")
    (told,) = alarm_lines(runner)
    assert "server=alpha" in told


def test_watcher_that_ends_at_the_alarm_of_a_tamper_report_keeps_the_mark(ctx, runner):
    def ends(_alarms):
        assert set(json.loads(ctx.state_path.read_text())["lost"]) == {"alpha"}
        raise PowerCutError

    with state.locked(ctx.state_path) as data:
        data["windows"]["alpha"] = open_window()
    daemon.reconcile(ctx, runner)
    with pytest.raises(PowerCutError):
        sent(replace(ctx, tell=ends), runner, ROUTE, "tamper")
    assert runner.elements == set()
    daemon.reconcile(ctx, runner)
    assert runner.elements == set()
    (told,) = alarm_lines(runner)
    assert "server-marked-lost" in told
    with state.locked(ctx.state_path) as data:
        assert set(data["lost"]) == {"alpha"}


def test_tamper_report_raises_one_alarm(ctx, runner):
    sent(ctx, runner, ROUTE, "tamper")
    daemon.reconcile(ctx, runner)
    assert len(alarm_lines(runner)) == 1
