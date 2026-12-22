import argparse
import json

import pytest
from luks_unlock import runner as runner_module
from luks_unlock import settings
from luks_unlock.commands import tang
from luks_unlock.errors import LuksUnlockError
from luks_unlock.watcher import events, state

RELAY = "{ 10.77.3.1 . 7502 }"


@pytest.fixture
def args(raw, runner, tmp_path, monkeypatch):
    settings_path = tmp_path / "settings.json"
    settings_path.write_text(json.dumps(raw), encoding="utf-8")
    state_path = tmp_path / "state.json"
    state.init(state_path)
    runner.elements = {RELAY}
    monkeypatch.setattr(runner_module, "run", runner)
    return argparse.Namespace(settings=settings_path, state=state_path)


def test_tick_closes_windows_after_a_server_left_the_inventory(args, raw, runner):
    loaded = settings.load(args.settings)
    with state.locked(args.state) as data:
        for server in ("alpha", "beta"):
            events.on_reboot(loaded, data, server, 0)
    del raw["servers"]["alpha"]
    args.settings.write_text(json.dumps(raw), encoding="utf-8")
    tang.tick(args)
    assert runner.elements == set()
    with state.locked(args.state) as data:
        assert data["windows"] == {}


def test_tick_removes_an_element_no_window_accounts_for(args, runner):
    tang.tick(args)
    assert runner.elements == set()


@pytest.mark.parametrize("damaged", [b"", b'{"lost": {', b"[]", b"{}", b"\xff"])
def test_tick_closes_every_path_when_the_state_is_damaged(args, runner, damaged):
    args.state.write_bytes(damaged)
    with pytest.raises(LuksUnlockError, match=r"state\.json"):
        tang.tick(args)
    assert runner.elements == set()
    assert len(runner.commands("systemctl", "start")) == 1
