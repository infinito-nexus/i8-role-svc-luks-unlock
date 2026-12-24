import errno
import io
import json
import time
from pathlib import Path

import pytest
from luks_unlock import settings
from luks_unlock.commands import tang
from luks_unlock.errors import LuksUnlockError
from luks_unlock.policy import window
from luks_unlock.watcher import notes, state

from tests.unit.watcher.tick.conftest import DIRECT, RELAY, alarms

DEEP = b"[" * 100_000
BOTH = window.to_dict(window.Window("beta", "both", 0, 9, 9, None))
BROKEN = [
    {"windows": {"beta": {"path": "relay"}}},
    {"windows": {"beta": []}},
    {"windows": {"beta": BOTH}},
    {"lost": []},
    {"opened": {"beta": ["today"]}},
    {"opened": {"beta": [1e17]}},
    {"opened": {"beta": [1e300]}},
    {"history": {"beta": {"entries": [], "live": True}}},
    {"clear": {"beta": 7}},
    {"sites": []},
    {"sites": {"beta": ["home"]}},
    {"clear": {"beta": {"probe": "home", "boot": "a"}}},
]


@pytest.mark.parametrize("damaged", [b"", b'{"lost": {', b"[]", b"{}", b"\xff", DEEP])
def test_tick_closes_every_path_when_the_state_is_damaged(args, runner, damaged):
    args.state.write_bytes(damaged)
    with pytest.raises(LuksUnlockError, match=r"state\.json"):
        tang.tick(args)
    assert runner.elements == set()
    assert len(runner.commands("systemctl", "start")) == 1


@pytest.mark.parametrize("broken", BROKEN)
def test_tick_closes_every_path_when_an_entry_is_damaged(args, runner, broken):
    args.state.write_text(json.dumps(state.empty() | broken), encoding="utf-8")
    with pytest.raises(LuksUnlockError, match=r"broken entry|lacks section"):
        tang.tick(args)
    assert runner.elements == set()
    assert alarms(runner) == 1


def test_tick_closes_every_path_when_the_state_cannot_be_read(args, runner):
    args.state = Path("/proc/self/mem")
    for _ in range(2):
        runner.elements = {RELAY}
        with pytest.raises(LuksUnlockError, match="cannot be read"):
            tang.tick(args)
        assert runner.elements == set()
    assert alarms(runner) == 2


def open_direct(args):
    opened = window.Window("alpha", "direct", time.time(), 600, 300, None)
    with state.locked(args.state) as data:
        data["windows"]["alpha"] = window.to_dict(opened)


class BrokenFile(io.FileIO):
    def read(self, *_given):
        raise OSError(errno.EIO, "Input/output error")


@pytest.mark.parametrize("step", ["open", "read"])
def test_read_error_that_passes_closes_the_paths_but_keeps_the_windows(
    args, runner, monkeypatch, step
):
    open_direct(args)
    tang.tick(args)
    assert runner.elements == {DIRECT}
    real = Path.open

    def breaks(path, *given, **named):
        if path != args.state:
            return real(path, *given, **named)
        if step == "open":
            raise OSError(errno.ENFILE, "Too many open files in system")
        return BrokenFile(path)

    with monkeypatch.context() as full:
        full.setattr(Path, "open", breaks)
        with pytest.raises(state.UnreadError):
            tang.tick(args)
    assert runner.elements == set()
    assert alarms(runner) == 1
    tang.tick(args)
    assert runner.elements == {DIRECT}


def test_state_that_vanished_and_came_back_keeps_the_older_windows_closed(args, runner):
    open_direct(args)
    kept = args.state.read_bytes()
    args.state.unlink()
    with pytest.raises(state.DamageError, match="run the deploy"):
        tang.tick(args)
    args.state.write_bytes(kept)
    tang.tick(args)
    assert runner.elements == set()


def test_read_error_after_a_damage_does_not_open_the_older_windows(args, raw, runner):
    open_direct(args)
    loaded = settings.parse(raw)
    for damage in (state.DamageError("full"), state.UnreadError("busy")):
        notes.shut(loaded, damage, time.time(), runner)
    tang.tick(args)
    assert runner.elements == set()
