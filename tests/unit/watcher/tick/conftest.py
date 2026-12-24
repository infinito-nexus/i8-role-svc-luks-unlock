import argparse
import json

import pytest
from luks_unlock import runner as runner_module
from luks_unlock.commands import tang
from luks_unlock.errors import LuksUnlockError
from luks_unlock.watcher import state

RELAY = "{ 10.77.3.1 . 7502 }"
DIRECT = "{ 10.77.1.10 . 7501 }"


@pytest.fixture
def args(raw, runner, tmp_path, monkeypatch):
    settings_path = tmp_path / "settings.json"
    settings_path.write_text(json.dumps(raw), encoding="utf-8")
    state_path = tmp_path / "state.json"
    state.init(state_path)
    runner.elements = {RELAY}
    monkeypatch.setattr(runner_module, "run", runner)
    return argparse.Namespace(settings=settings_path, state=state_path)


def tick_damaged(args, content):
    args.state.write_bytes(content)
    with pytest.raises(LuksUnlockError):
        tang.tick(args)


def alarms(runner):
    return len(runner.commands("systemctl", "start"))
