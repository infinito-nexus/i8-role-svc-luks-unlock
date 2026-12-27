import pytest
from luks_unlock.deploy import keys
from luks_unlock.errors import LuksUnlockError

from tests.unit.conftest import FIXED, FakeRunner
from tests.unit.deploy.keys.conftest import NEW, OLD, TOR, tpm_settings


@pytest.fixture
def stopped_deploy(raw, settings, layout, tmp_path):
    keys.deploy(layout, settings, set(), tmp_path, FakeRunner())
    keys.register_watcher(layout, settings, "alpha", OLD)
    no_tpm = tpm_settings(raw), {"alpha"}, tmp_path / "missing"

    def run(runner):
        with pytest.raises(LuksUnlockError, match="keyhost"):
            keys.deploy(layout, *no_tpm, runner)
        return {tuple(argv) for argv in runner.commands("wg", "set")}

    return run


def test_kill_switch_takes_a_server_out_of_the_running_tunnel_first(
    stopped_deploy, runner, monkeypatch
):
    monkeypatch.setitem(FIXED, ("wg", "show"), b"wg0\nwg-luks\n")
    cut = {("wg", "set", "wg-luks", "peer", key) for key in (OLD, "PUBLICKEY=")}
    assert stopped_deploy(runner) == {(*argv, "remove") for argv in cut}


def test_kill_switch_that_cannot_revoke_has_taken_the_private_keys_already(
    settings, layout, tmp_path, monkeypatch
):
    monkeypatch.setitem(FIXED, ("wg", "show"), b"wg-luks\n")
    keys.deploy(layout, settings, set(), tmp_path, FakeRunner())
    for name, key in (("alpha", OLD), ("beta", TOR)):
        keys.register_watcher(layout, settings, name, key)
    in_the_way = layout.revoked("alpha").parent
    in_the_way.write_text("no folder")
    broken = FakeRunner()
    with pytest.raises(FileExistsError):
        keys.kill_switch(layout, {"alpha", "beta"}, broken)
    for name in ("alpha", "beta"):
        assert not layout.tang(name).exists()
        assert not layout.transport(name).exists()
    cut = {argv[-2] for argv in broken.commands("wg", "set")}
    assert cut == {OLD, "PUBLICKEY="}
    in_the_way.unlink()
    keys.kill_switch(layout, {"alpha", "beta"}, FakeRunner())
    assert layout.held("alpha") == layout.held("beta") == []
    with pytest.raises(LuksUnlockError, match="revoked"):
        keys.register_watcher(layout, settings, "alpha", OLD)


@pytest.mark.parametrize("name", ["", ".", ".."])
def test_kill_switch_leaves_the_others_when_a_mark_names_no_server(
    settings, layout, tmp_path, runner, name
):
    keys.deploy(layout, settings, set(), tmp_path, FakeRunner())
    layout.exports.mkdir()
    layout.exported(name, "config").touch()
    assert keys.kill_switch(layout, {name}, runner) == []
    assert keys.take_exports(layout, {name}) == ([], [])
    assert layout.private("beta")


def test_kill_switch_works_without_a_running_tunnel(stopped_deploy, runner):
    assert stopped_deploy(runner) == set()


def test_kill_switch_revokes_the_watcher_key(settings, layout, tmp_path, runner):
    assert keys.register_watcher(layout, settings, "alpha", OLD)
    keys.deploy(layout, settings, {"alpha"}, tmp_path / "missing", runner)
    with pytest.raises(LuksUnlockError, match="revoked"):
        keys.register_watcher(layout, settings, "alpha", OLD)
    assert keys.register_watcher(layout, settings, "alpha", NEW)
