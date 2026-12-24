import errno
import json
import time

import pytest
from luks_unlock import settings
from luks_unlock.commands import tang
from luks_unlock.watcher import events, notes, state

from tests.unit.watcher.tick.conftest import DIRECT, RELAY, alarms, tick_damaged


def refuse(_path, _text):
    raise OSError(errno.ENOSPC, "No space left on device")


def test_damaged_state_raises_one_alarm_until_it_was_read_again(args, runner):
    good = args.state.read_bytes()
    for _ in range(3):
        tick_damaged(args, b"")
        assert runner.elements == set()
    assert alarms(runner) == 1
    tick_damaged(args, b"{}")
    assert alarms(runner) == 2
    args.state.write_bytes(good)
    tang.tick(args)
    tick_damaged(args, b"{}")
    assert alarms(runner) == 3


def test_windows_stay_closed_when_the_state_can_be_written_again(
    args, raw, runner, monkeypatch
):
    loaded = settings.parse(raw)
    with state.locked(args.state) as data:
        events.on_reboot(loaded, data, "alpha", time.time())
    damage = state.DamageError("cannot be written")
    for began in (0, time.time(), 0):
        notes.shut(loaded, damage, began, runner)
    with monkeypatch.context() as full:
        full.setattr(state, "_write", refuse)
        for _ in range(2):
            with pytest.raises(state.DamageError, match="cannot be written"):
                tang.tick(args)
            assert runner.elements == set()
    tang.tick(args)
    assert runner.elements == set()
    assert not notes.DAMAGED.exists()


def open_after_a_damage(args, loaded):
    tick_damaged(args, b"")
    args.state.write_text(json.dumps(state.empty()), encoding="utf-8")
    with state.locked(args.state) as data:
        events.on_reboot(loaded, data, "alpha", time.time())


def test_window_that_opened_after_the_damage_stays_open(args, raw, runner):
    open_after_a_damage(args, settings.parse(raw))
    for _ in range(2):
        tang.tick(args)
        assert runner.elements == {DIRECT}


def test_clock_that_is_set_back_after_a_damage_closes_no_later_window(
    args, raw, runner, monkeypatch
):
    ahead = time.time() + 7200
    with monkeypatch.context() as clock:
        clock.setattr(time, "time", lambda: ahead)
        tick_damaged(args, b"")
    args.state.write_text(json.dumps(state.empty()), encoding="utf-8")
    tang.tick(args)
    with state.locked(args.state) as data:
        events.on_reboot(settings.parse(raw), data, "alpha", time.time())
    tang.tick(args)
    assert runner.elements == {DIRECT}


def test_window_that_the_same_damage_closes_later_raises_the_alarm_again(args, runner):
    for told in (1, 2):
        runner.elements = {RELAY}
        tick_damaged(args, b"")
        assert alarms(runner) == told
        tick_damaged(args, b"")
        assert alarms(runner) == told


def test_damage_that_shows_during_a_tick_is_not_taken_for_mended(
    args, raw, runner, monkeypatch
):
    loaded = settings.parse(raw)
    open_after_a_damage(args, loaded)
    write = state._write

    def meets_a_damage(*given):
        monkeypatch.setattr(state, "_write", write)
        write(*given)
        notes.shut(loaded, state.DamageError("full"), time.time(), runner)

    monkeypatch.setattr(state, "_write", meets_a_damage)
    tang.tick(args)
    assert notes.DAMAGED.exists()
    tang.tick(args)
    assert runner.elements == set()


def test_tick_that_opened_a_path_beside_a_damage_closes_it_again(
    args, raw, runner, monkeypatch
):
    loaded = settings.parse(raw)
    with state.locked(args.state) as data:
        events.on_reboot(loaded, data, "alpha", time.time())
    prune = tang.effects.prune

    def late(*given):
        monkeypatch.setattr(tang.effects, "prune", prune)
        notes.shut(loaded, state.DamageError("full"), time.time(), runner)
        prune(*given)
        assert runner.elements == {DIRECT}

    monkeypatch.setattr(tang.effects, "prune", late)
    tang.tick(args)
    assert runner.elements == set()
