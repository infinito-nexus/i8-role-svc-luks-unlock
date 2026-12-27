import errno
import json
import os
import shutil
from pathlib import Path

import pytest
from luks_unlock import cli
from luks_unlock import runner as runner_module
from luks_unlock import settings as settings_module
from luks_unlock.deploy import keys
from luks_unlock.watcher import notes, state


@pytest.fixture
def layout(tmp_path):
    return keys.Layout(tmp_path / "keys", tmp_path / "public", tmp_path / "exports")


@pytest.fixture
def argv(raw, layout, runner, tmp_path, monkeypatch):
    monkeypatch.setattr(runner_module, "run", runner)
    keys.deploy(layout, settings_module.parse(raw), set(), tmp_path, runner)
    raw["servers"]["alpha"]["lost"] = True
    (tmp_path / "settings").write_text(json.dumps(raw))
    options = ("settings", "state", "keys", "public", "exports", "tpm-device")
    return ["deploy-keys", *(f"--{name}={tmp_path / name}" for name in options)]


@pytest.mark.parametrize("damaged", ["", '{"opened": {"beta": ["today"]}}'])
def test_kill_switch_takes_a_flagged_server_whatever_the_state_holds(
    argv, layout, tmp_path, capsys, damaged
):
    (tmp_path / "state").write_text(damaged)
    assert cli.main(argv) == 1
    assert "State file" in capsys.readouterr().err
    assert layout.held("alpha") == []
    assert layout.held("beta")


def no_room(*_given, **_named):
    raise OSError(errno.ENOSPC, os.strerror(errno.ENOSPC))


@pytest.mark.parametrize("broken", [{"opened": {"beta": ["today"]}}, {}])
def test_kill_switch_takes_a_marked_server_although_the_state_is_damaged(
    argv, layout, tmp_path, monkeypatch, broken
):
    marks = dict.fromkeys(["beta", ""], 1.0)
    older = state.empty() | {"lost": marks} | broken
    del older["sites"]
    (tmp_path / "state").write_text(json.dumps(older))
    monkeypatch.setattr(state, "_write", no_room)
    assert cli.main(argv) == 1
    assert layout.held("beta") == []
    assert layout.tang("beta").parent.exists()


def test_kill_switch_takes_a_server_whose_mark_could_not_be_saved(
    argv, layout, tmp_path
):
    notes.tampered(tmp_path / "state", "beta")
    state.init(tmp_path / "state")
    assert cli.main(argv) == 0
    assert layout.held("beta") == []


@pytest.fixture
def deploy_starts(argv, capsys):
    def run(command):
        options = argv[1:-1] if command == "init-state" else [argv[2]]
        code = cli.main([command, *options])
        return code, *capsys.readouterr()

    return run


def test_state_that_vanished_is_not_replaced_without_a_word(
    deploy_starts, layout, tmp_path
):
    code, _, said = deploy_starts("init-state")
    assert code == 1
    assert "every lost mark" in said
    assert "luks-unlock new-state" in said
    assert not (tmp_path / "state").exists()
    assert layout.held("alpha") == []
    assert layout.held("beta")
    assert deploy_starts("new-state")[:2] == (0, "created\n")
    assert deploy_starts("init-state")[:2] == (0, "kept\n")


@pytest.mark.parametrize("left", ["tang", "transport", "revoked", "peers", "tor"])
def test_state_that_vanished_with_the_public_folder_is_not_replaced_either(
    deploy_starts, layout, left
):
    shutil.rmtree(layout.public)
    for name in {"tang", "transport"} - {left}:
        shutil.rmtree(layout.keys / name)
    if left not in {"tang", "transport"}:
        (layout.public / left / "alpha").mkdir(parents=True)
    assert deploy_starts("init-state")[0] == 1


@pytest.mark.parametrize(
    ("command", "content"),
    [
        ("init-state", None),
        ("deploy-keys", "damaged"),
        ("deploy-keys", '{"lost": [1, "beta"]}'),
    ],
)
def test_kill_switch_takes_a_noted_server_whatever_became_of_the_state(
    argv, layout, tmp_path, command, content
):
    if content is not None:
        (tmp_path / "state").write_text(content)
    notes.tampered(tmp_path / "state", "beta")
    layout.exports.mkdir()
    layout.exported("beta", "config").touch()
    options = argv[1:-1] if command == "init-state" else argv[1:]
    assert cli.main([command, *options]) == 1
    assert layout.held("beta") == []


@pytest.mark.parametrize(
    ("start", "code"),
    [
        (("init-state", None), 1),
        (("deploy-keys", "damaged"), 1),
        (("deploy-keys", json.dumps(state.empty())), 0),
    ],
)
def test_kill_switch_takes_the_keys_although_the_exports_cannot_be_read(
    argv, layout, monkeypatch, start, code
):
    command, content = start
    if content is not None:
        layout.keys.with_name("state").write_text(content)
    look = Path.iterdir

    def iterdir(folder):
        if folder == layout.exports:
            raise OSError(errno.EIO, os.strerror(errno.EIO))
        return look(folder)

    monkeypatch.setattr(Path, "iterdir", iterdir)
    options = argv[1:-1] if command == "init-state" else argv[1:]
    assert cli.main([command, *options]) == code
    assert layout.private("alpha") == layout.halves("alpha") == []
    assert layout.private("beta")


def test_first_deploy_creates_the_state(deploy_starts, layout, tmp_path):
    shutil.rmtree(layout.public)
    shutil.rmtree(layout.keys)
    assert deploy_starts("init-state")[:2] == (0, "created\n")
    assert (tmp_path / "lost").is_dir()


def test_deploy_goes_on_when_there_is_no_room_for_the_folder_of_the_notes(
    deploy_starts, tmp_path, monkeypatch
):
    state.init(tmp_path / "state")
    with monkeypatch.context() as full:
        full.setattr(Path, "mkdir", no_room)
        code, said, complaint = deploy_starts("init-state")
    assert (code, said) == (0, "kept\n")
    assert "is not made" in complaint


def test_deploy_stops_when_a_file_is_in_the_way_of_the_notes(deploy_starts, tmp_path):
    state.init(tmp_path / "state")
    (tmp_path / "lost").touch()
    code, _, complaint = deploy_starts("init-state")
    assert code == 1
    assert "is no folder" in complaint


def test_kill_switch_takes_a_flagged_server_with_a_good_state(
    argv, layout, tmp_path, capsys
):
    state.init(tmp_path / "state")
    assert cli.main(argv) == 0
    assert json.loads(capsys.readouterr().out)["lost"] == ["alpha"]
    assert layout.held("alpha") == []
