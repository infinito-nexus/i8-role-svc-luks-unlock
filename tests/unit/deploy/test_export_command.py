import errno
import json
import os
import threading
from pathlib import Path

import pytest
from luks_unlock import cli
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
    assert "beta" in printed.err
    assert len(host.layout.exports_of("beta")) == 2
    assert host.layout.exports_of("alpha") == [stuck]


def test_lost_mark_stays_while_a_file_cannot_be_deleted(host, stuck, runner, capsys):
    with state.locked(host.folder / "state") as data:
        data["lost"]["alpha"] = {"reason": "tamper report", "at": 1.0}
    settings = settings_module.parse(host.raw)
    keys.deploy(host.layout, settings, {"alpha"}, host.folder, runner)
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


def test_watcher_key_is_registered_while_the_exports_cannot_be_read(
    host, monkeypatch, capsys
):
    exists = Path.exists

    def unreadable(path, **options):
        if host.layout.exports in path.parents:
            raise OSError(errno.EIO, os.strerror(errno.EIO))
        return exists(path, **options)

    monkeypatch.setattr(Path, "exists", unreadable)
    key = "C" * 42 + "A="
    capsys.readouterr()
    argv = ["register-watcher", *host.options, "--server", "alpha", "--key", key]
    assert cli.main(argv) == 0
    assert capsys.readouterr().out == "changed\n"
    assert host.layout.watcher("alpha", "wireguard").read_text().strip() == key
