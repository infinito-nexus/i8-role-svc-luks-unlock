import errno
import json
import os
import threading
from pathlib import Path

import pytest
from luks_unlock import cli, storage
from luks_unlock import runner as runner_module
from luks_unlock import settings as settings_module
from luks_unlock.commands.tang import KEYS
from luks_unlock.deploy import keys
from luks_unlock.watcher import state

PATIENCE = 30


class Host:
    def __init__(self, folder, raw):
        self.folder, self.raw = folder, raw
        self.layout = keys.Layout(
            folder / "keys", folder / "public", folder / "exports"
        )
        self.options = [
            word for name in KEYS for word in (f"--{name}", self.path(name))
        ]

    def path(self, name):
        return str(self.folder / name)

    def flag(self, *, lost):
        self.raw["servers"]["alpha"]["lost"] = lost
        (self.folder / "settings").write_text(json.dumps(self.raw))

    def take_marked(self, runner):
        with state.locked(self.folder / "state") as data:
            data["lost"]["alpha"] = {"reason": "tamper report", "at": 1.0}
        settings = settings_module.parse(self.raw)
        keys.deploy(self.layout, settings, {"alpha"}, self.folder, runner)

    def export(self):
        more = ["--onions", self.path("onions"), "--tangd", "tangd"]
        return cli.main(["export", *self.options, *more])


@pytest.fixture
def host(raw, settings, tmp_path, runner, monkeypatch):
    monkeypatch.setattr(runner_module, "run", runner)
    made = Host(tmp_path, raw)
    keys.deploy(made.layout, settings, set(), tmp_path, runner)
    hostname = tmp_path / "onions" / "luks-unlock-beta-tang" / "hostname"
    hostname.parent.mkdir(parents=True)
    hostname.write_text("a" * 56 + ".onion\n")
    state.init(tmp_path / "state")
    made.flag(lost=False)
    assert made.export() == 0
    return made


@pytest.fixture
def closed(host, monkeypatch):
    look, folder = Path.iterdir, host.layout.exports

    def refuse(path):
        if path == folder:
            raise OSError(errno.EACCES, os.strerror(errno.EACCES))
        return look(path)

    monkeypatch.setattr(Path, "iterdir", refuse)
    return folder


@pytest.fixture
def stuck(host, monkeypatch):
    kept, unlink = host.layout.exported("alpha", "config"), Path.unlink

    def refuse(path, *args, **kwargs):
        if path == kept:
            raise OSError(errno.EPERM, os.strerror(errno.EPERM))
        unlink(path, *args, **kwargs)

    monkeypatch.setattr(Path, "unlink", refuse)
    return kept


def test_file_that_cannot_be_deleted_holds_up_no_active_server(host, stuck, capsys):
    capsys.readouterr()
    for kind in ("config", "advertisement"):
        host.layout.exported("beta", kind).unlink()
    (host.folder / "state").unlink()
    state.init(host.folder / "state")
    host.flag(lost=True)
    assert host.export() == 1
    printed = capsys.readouterr()
    assert json.loads(printed.out)["changed"] == ["beta"]
    assert str(stuck) in printed.err
    assert len(host.layout.exports_of("beta")) == 2
    assert host.layout.exports_of("alpha") == [stuck]


def test_lost_mark_stays_while_a_file_cannot_be_deleted(host, stuck, runner, capsys):
    host.take_marked(runner)
    assert host.export() == 1
    capsys.readouterr()
    assert cli.main(["clear-lost", *host.options, "--server", "alpha"]) == 1
    assert str(stuck) in capsys.readouterr().err
    with state.locked(host.folder / "state") as data:
        assert set(data["lost"]) == {"alpha"}


def test_export_that_waited_keeps_the_files_of_a_server_that_came_back(
    host, monkeypatch
):
    waiting, flock, answers = threading.Event(), state.fcntl.flock, []

    def told(handle, operation):
        waiting.set()
        flock(handle, operation)

    host.flag(lost=True)
    late = threading.Thread(target=lambda: answers.append(host.export()))
    with state.locked(host.folder / "state"):
        monkeypatch.setattr(state.fcntl, "flock", told)
        late.start()
        assert waiting.wait(PATIENCE)
        host.flag(lost=False)
    late.join(PATIENCE)
    assert answers == [0]
    assert len(host.layout.exports_of("alpha")) == 2


@pytest.mark.usefixtures("closed")
def test_watcher_key_is_registered_while_the_exports_cannot_be_read(host, capsys):
    key = "C" * 42 + "A="
    capsys.readouterr()
    argv = ["register-watcher", *host.options, "--server", "alpha", "--key", key]
    assert cli.main(argv) == 0
    assert capsys.readouterr().out == "changed\n"
    assert host.layout.watcher("alpha", "wireguard").read_text().strip() == key


@pytest.mark.parametrize("blocked", [["alpha"], ["alpha", "beta"]])
def test_server_whose_files_cannot_be_written_holds_up_no_other(host, blocked, capsys):
    (host.folder / "state").unlink()
    state.init(host.folder / "state")
    for name in blocked:
        host.layout.exported(name, "config").unlink()
        host.layout.exported(name, "config").mkdir()
    capsys.readouterr()
    assert host.export() == 1
    printed = capsys.readouterr()
    written = {"alpha", "beta"} - set(blocked)
    assert set(json.loads(printed.out)["changed"]) == written
    assert {name for name in ("alpha", "beta") if name in printed.err} == set(blocked)


@pytest.mark.parametrize("command", ["init-state", "deploy-keys"])
def test_one_run_names_the_file_that_stays_and_the_damaged_state(
    host, stuck, capsys, command
):
    path = host.folder / "state"
    path.unlink()
    more = []
    if command == "deploy-keys":
        path.write_text("damaged")
        more = ["--tpm-device", host.path("tpm")]
    host.flag(lost=True)
    capsys.readouterr()
    assert cli.main([command, *host.options, *more]) == 1
    said = capsys.readouterr().err
    assert f"State file {path}" in said
    assert f"{stuck} cannot be deleted" in said
    assert keys.ADVICE in said


def no_room(*_given):
    raise OSError(errno.ENOSPC, os.strerror(errno.ENOSPC))


def test_state_that_cannot_be_saved_hides_no_server(host, capsys, monkeypatch):
    (host.folder / "state").unlink()
    state.init(host.folder / "state")
    host.layout.exported("alpha", "config").unlink()
    host.layout.exported("alpha", "config").mkdir()
    monkeypatch.setattr(state, "_write", no_room)
    capsys.readouterr()
    assert host.export() == 1
    printed = capsys.readouterr()
    assert json.loads(printed.out)["changed"] == ["beta"]
    assert "State file" in printed.err
    assert "Files of alpha" in printed.err


@pytest.mark.parametrize(
    ("spoil", "cause"),
    [(Path.exists, "Onion hostname"), (Path.mkdir, "Files of beta cannot be built")],
)
def test_server_that_cannot_be_built_hides_no_file_that_stays(
    host, stuck, capsys, spoil, cause
):
    host.flag(lost=True)
    hostname = host.folder / "onions" / "luks-unlock-beta-tang" / "hostname"
    hostname.unlink()
    spoil(hostname)
    capsys.readouterr()
    assert host.export() == 1
    said = capsys.readouterr().err
    assert cause in said
    assert str(stuck) in said


def test_half_written_file_of_a_lost_server_goes_too(host):
    half = storage.scratch(host.layout.exported("alpha", "config"))
    half.touch()
    assert half in host.layout.held("alpha")
    host.flag(lost=True)
    assert host.export() == 0
    assert not half.exists()


def test_old_file_is_replaced_when_the_flag_goes_before_it_could_be_deleted(
    host, stuck
):
    stuck.write_text("old")
    host.flag(lost=True)
    assert host.export() == 1
    assert stuck.read_text() == "old"
    host.flag(lost=False)
    assert host.export() == 0
    assert json.loads(stuck.read_text())["transport"] == "wireguard"


def test_files_go_from_a_folder_that_cannot_be_searched(host, closed, runner, capsys):
    host.take_marked(runner)
    assert host.export() == 0
    assert not [path for path in host.layout.export_paths("alpha") if path.exists()]
    capsys.readouterr()
    assert cli.main(["clear-lost", *host.options, "--server", "alpha"]) == 1
    assert f"{closed} cannot be searched" in capsys.readouterr().err
