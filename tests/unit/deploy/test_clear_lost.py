import json

import pytest
from luks_unlock import cli
from luks_unlock.commands.tang import KEYS
from luks_unlock.deploy import keys
from luks_unlock.watcher import events, state


@pytest.fixture
def argv(raw, tmp_path):
    (tmp_path / "settings").write_text(json.dumps(raw))
    state.init(tmp_path / "state")
    with state.locked(tmp_path / "state") as data:
        events.on_tamper(data, "alpha", 1.0)
    options = [f"--{name}" for name in KEYS]
    paths = [str(tmp_path / option.removeprefix("--")) for option in options]
    pairs = [word for pair in zip(options, paths, strict=True) for word in pair]
    return ["clear-lost", *pairs, "--server", "alpha"]


def marked(tmp_path):
    with state.locked(tmp_path / "state") as data:
        return set(data["lost"])


def test_lost_mark_stays_until_a_deploy_took_the_old_keys(
    argv, settings, tmp_path, runner, capsys
):
    layout = keys.Layout(tmp_path / "keys", tmp_path / "public", tmp_path / "exports")
    keys.deploy(layout, settings, set(), tmp_path, runner)
    assert cli.main(argv) == 1
    assert "deploy" in capsys.readouterr().err
    assert marked(tmp_path) == {"alpha"}
    keys.deploy(layout, settings, {"alpha"}, tmp_path, runner)
    assert cli.main(argv) == 0
    assert marked(tmp_path) == set()
