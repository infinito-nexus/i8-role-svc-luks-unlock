import json
import os
import sys

import pytest
from luks_unlock import settings as settings_module
from luks_unlock.deploy import keys
from luks_unlock.watcher import state

from tests.integration.render import REPO
from tests.unit.conftest import FakeRunner

LIVE = str(REPO / "tests/integration/deploy/stubs/_live.sh")
HINT = "Transport config changed for"


@pytest.fixture
def keyhost(deploy, monkeypatch, capsys):
    stored = deploy.root / "state"
    deploy.write("etc/settings.json", json.dumps(deploy.raw))
    deploy.write("tor/luks-unlock-beta-tang/hostname", "a" * 56 + ".onion\n")
    deploy.write("systemd/luks-unlock-wg.service")
    deploy.run("tang", "tang/firewall.yml")
    deploy.run("tang", "tang/channel.yml")
    state.init(stored / "state.json")
    layout = keys.Layout(stored / "keys", stored / "public", stored / "export")
    settings = settings_module.parse(deploy.raw)
    keys.deploy(layout, settings, set(), deploy.root, FakeRunner())
    monkeypatch.setenv("LIVE_PYTHON", sys.executable)
    monkeypatch.setenv("TEST_PID", str(os.getpid()))
    monkeypatch.setenv("PYTHONPATH", f"{REPO / 'files'}:{REPO}")

    def run(cut_after, fails):
        monkeypatch.setenv("CUT_AFTER", cut_after)
        capsys.readouterr()
        deploy.run("tang", "tang/services.yml", fails, LUKS_UNLOCK_CLI=LIVE)
        return capsys.readouterr().out

    return run


def interrupt(deploy, keyhost):
    exports = deploy.root / "state" / "export"
    for path in exports.glob("*"):
        path.unlink()
    said = keyhost(cut_after="export", fails=True)
    assert "Export what each active server needs" in said
    assert "PLAY RECAP" not in said
    assert HINT not in said
    assert (exports / "alpha.transport.json").stat().st_size
    assert (exports / "beta.transport.json").stat().st_size


def test_next_deploy_names_what_two_interrupted_ones_never_showed(deploy, keyhost):
    interrupt(deploy, keyhost)
    interrupt(deploy, keyhost)
    assert f"{HINT} alpha, beta." in keyhost(cut_after="", fails="")
    assert HINT not in keyhost(cut_after="", fails="")


def test_deploy_that_fails_for_a_file_names_that_server_only_afterwards(
    deploy, keyhost
):
    interrupt(deploy, keyhost)
    blocked = deploy.root / "state" / "export" / "alpha.adv.jws"
    blocked.unlink()
    blocked.mkdir()
    assert f"{HINT} beta." in keyhost(cut_after="", fails=True)
    blocked.rmdir()
    assert f"{HINT} alpha." in keyhost(cut_after="", fails="")
    assert HINT not in keyhost(cut_after="", fails="")


def test_deploy_names_open_hints_before_it_fails_for_a_server_that_cannot_be_built(
    deploy, keyhost
):
    interrupt(deploy, keyhost)
    hostname = deploy.root / "tor" / "luks-unlock-beta-tang" / "hostname"
    address = hostname.read_text()
    hostname.unlink()
    named, _, stopped = keyhost(cut_after="", fails=True).partition("Onion hostname")
    assert f"{HINT} alpha." in named
    assert "failed=1" in stopped
    hostname.write_text(address)
    assert f"{HINT} beta." in keyhost(cut_after="", fails="")


def test_hint_is_shown_before_the_deploy_notes_that_it_was(deploy, keyhost):
    interrupt(deploy, keyhost)
    said = keyhost(cut_after="mark-announced", fails=True)
    assert f"{HINT} alpha, beta." in said
    assert "PLAY RECAP" not in said
    assert HINT not in keyhost(cut_after="", fails="")


def test_check_mode_writes_nothing_and_ends_no_hint(deploy, keyhost):
    def written():
        found = (deploy.root / "state").rglob("*")
        return {path: path.read_bytes() for path in found if path.is_file()}

    interrupt(deploy, keyhost)
    before = written()
    deploy.check = True
    assert HINT not in keyhost(cut_after="", fails="")
    assert written() == before
    deploy.check = False
    assert f"{HINT} alpha, beta." in keyhost(cut_after="", fails="")
