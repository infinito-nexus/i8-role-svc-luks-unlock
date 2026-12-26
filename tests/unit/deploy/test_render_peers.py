import json

import pytest
from luks_unlock import cli
from luks_unlock.deploy import keys
from luks_unlock.watcher import events, state


@pytest.fixture
def argv(raw, settings, tmp_path, runner):
    layout = keys.Layout(tmp_path / "keys", tmp_path / "public", tmp_path / "exports")
    keys.deploy(layout, settings, set(), tmp_path, runner)
    (tmp_path / "settings").write_text(json.dumps(raw))
    state.init(tmp_path / "state")
    options = {name: tmp_path / name for name in ("settings", "state", "public", "out")}
    pairs = [word for name, path in options.items() for word in (f"--{name}", path)]
    return ["render-peers", *map(str, pairs)]


def test_only_other_peers_count_as_a_change(argv, tmp_path, capsys):
    def told():
        assert cli.main(argv) == 0
        return capsys.readouterr().out.strip()

    assert [told(), told()] == ["changed", "unchanged"]
    with state.locked(tmp_path / "state") as data:
        events.on_tamper(data, "alpha", 1.0)
    assert [told(), told()] == ["changed", "unchanged"]
