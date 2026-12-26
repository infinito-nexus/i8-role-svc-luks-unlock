import json
from functools import partial

import pytest
from luks_unlock import cli
from luks_unlock import runner as runner_module
from luks_unlock.commands.tang import KEYS
from luks_unlock.deploy import export, keys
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


@pytest.fixture
def layout(settings, tmp_path, runner, monkeypatch):
    monkeypatch.setattr(runner_module, "run", runner)
    made = keys.Layout(tmp_path / "keys", tmp_path / "public", tmp_path / "exports")
    keys.deploy(made, settings, set(), tmp_path, runner)
    return made


@pytest.fixture
def take_keys(layout, settings, tmp_path, runner):
    return partial(keys.deploy, layout, settings, {"alpha"}, tmp_path, runner)


def test_lost_mark_stays_until_a_deploy_took_the_old_keys(
    argv, take_keys, tmp_path, capsys
):
    assert cli.main(argv) == 1
    assert "deploy" in capsys.readouterr().err
    assert marked(tmp_path) == {"alpha"}
    take_keys()
    assert cli.main(argv) == 0
    assert marked(tmp_path) == set()


def test_exported_files_keep_the_lost_mark_and_go_even_when_the_export_fails(
    argv, layout, take_keys, tmp_path, capsys
):
    exported = layout.exported("alpha", "config")
    export.write_private(exported, b"{}")
    take_keys()
    assert layout.held("alpha") == [exported]
    assert cli.main(argv) == 1
    assert marked(tmp_path) == {"alpha"}
    options = ["--onions", str(tmp_path / "onions"), "--tangd", "tangd"]
    assert cli.main(["export", *argv[1:-2], *options]) == 1
    assert "beta" in capsys.readouterr().err
    assert cli.main(argv) == 0
    assert marked(tmp_path) == set()
