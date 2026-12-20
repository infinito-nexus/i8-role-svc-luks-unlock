import argparse
import json

from luks_unlock import runner as runner_module
from luks_unlock.commands import tang
from luks_unlock.watcher import state


def test_tick_removes_an_element_no_window_accounts_for(
    raw, runner, tmp_path, monkeypatch
):
    settings_path = tmp_path / "settings.json"
    settings_path.write_text(json.dumps(raw), encoding="utf-8")
    state_path = tmp_path / "state.json"
    state.init(state_path)
    runner.elements = {"{ 10.77.3.1 . 7502 }"}
    monkeypatch.setattr(runner_module, "run", runner)
    tang.tick(argparse.Namespace(settings=settings_path, state=state_path))
    assert runner.elements == set()
