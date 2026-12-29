import json
import shutil
import stat

import pytest
from luks_unlock import cli
from luks_unlock import settings as settings_module
from luks_unlock.deploy import export, keys
from luks_unlock.errors import LuksUnlockError

from tests.unit.conftest import ADV, CLIENT_AUTH, FakeRunner

ONION = "a" * 56 + ".onion"


@pytest.fixture
def paths(settings, tmp_path, runner):
    layout = keys.Layout(tmp_path / "keys", tmp_path / "public", tmp_path / "exports")
    keys.deploy(layout, settings, set(), tmp_path / "missing", runner)
    hostname = tmp_path / "tor" / "luks-unlock-beta-tang" / "hostname"
    hostname.parent.mkdir(parents=True)
    hostname.write_text(ONION + "\n")
    return export.Paths(layout, tmp_path / "tor", "/usr/libexec/tangd")


def run(settings, data, lost, paths, runner):
    answers = export.ask(paths, sorted(set(settings.servers) - lost), runner)
    built = export.build(settings, lost, paths, answers, runner)
    return export.write(settings, data, paths, built)


def test_export_writes_private_configs_and_advertisements(settings, data, paths):
    done = run(settings, data, set(), paths, FakeRunner())
    assert done == (["alpha", "beta"], {})
    config = paths.layout.exports / "alpha.transport.json"
    assert stat.S_IMODE(config.stat().st_mode) == 0o600
    assert json.loads(config.read_text())["transport"] == "wireguard"
    tor = json.loads((paths.layout.exports / "beta.transport.json").read_text())
    assert tor["tor"] == {"onion": ONION, "client_auth_key": CLIENT_AUTH.decode()}
    assert (paths.layout.exports / "alpha.adv.jws").read_bytes() == ADV


def test_unchanged_export_is_not_listed_again(settings, data, paths):
    run(settings, data, set(), paths, FakeRunner())
    assert run(settings, data, set(), paths, FakeRunner()) == ([], {})


def test_lost_server_gets_no_export(settings, data, paths):
    done = run(settings, data, {"alpha"}, paths, FakeRunner())
    assert done == (["beta"], {})
    assert not (paths.layout.exports / "alpha.transport.json").exists()


def test_exported_files_of_the_lost_server_go_and_no_others(settings, data, paths):
    run(settings, data, set(), paths, FakeRunner())
    keys.take_exports(paths.layout, {"alpha"})
    left = {path.name for path in paths.layout.exports.iterdir()}
    assert left == {"beta.transport.json", "beta.adv.jws"}


@pytest.mark.parametrize("left", ["config", "advertisement"])
def test_exported_file_that_is_left_alone_goes_too(paths, left):
    shutil.rmtree(paths.layout.public)
    shutil.rmtree(paths.layout.keys)
    alone = paths.layout.exported("alpha", left)
    export.write_private(alone, b"{}")
    assert keys.take_exports(paths.layout, {"alpha", ""}) == ([alone], [])
    assert paths.layout.held("alpha") == []


def test_endpoint_with_a_name_stops_no_kill_switch(raw, data, paths, tmp_path):
    raw["tang"]["endpoint"] = "tang.example.org:51871"
    settings = settings_module.parse(raw)
    keys.deploy(paths.layout, settings, {"alpha"}, tmp_path, FakeRunner())
    assert paths.layout.held("alpha") == []
    done = run(settings, data, {"alpha"}, paths, FakeRunner())
    assert done == (["beta"], {})


def test_missing_onion_hostname_names_the_server_and_nothing_is_exported(
    settings, data, paths
):
    (paths.onions / "luks-unlock-beta-tang" / "hostname").unlink()
    with pytest.raises(LuksUnlockError, match="beta"):
        run(settings, data, set(), paths, FakeRunner())
    assert not paths.layout.exports.exists()


@pytest.fixture
def planted(tmp_path):
    folder = tmp_path / "onions" / "luks-unlock-beta-watcher"
    folder.mkdir(parents=True)
    foreign = tmp_path / "foreign"
    (folder / "hostname").symlink_to(foreign)
    argv = ["watcher-onion", "--onions", str(folder.parent), "--server", "beta"]
    return foreign, argv


def test_watcher_onion_is_printed_for_the_server(planted, capsys):
    foreign, argv = planted
    foreign.write_text(f"{ONION}\n")
    assert cli.main(argv) == 0
    assert capsys.readouterr().out == f"{ONION}\n"


@pytest.mark.parametrize("text", ["root:secret", f"{ONION}\nsecret", "\xffsecret"])
def test_file_behind_a_link_of_the_tor_user_is_not_given_away(planted, capsys, text):
    foreign, argv = planted
    foreign.write_text(text, encoding="latin-1")
    assert cli.main(argv) == 1
    printed = capsys.readouterr()
    assert "secret" not in printed.out + printed.err


def test_tang_without_advertisement_fails(settings, data, paths):
    fake = FakeRunner()

    def call(argv, stdin):
        if argv[0] == "systemd-run":
            return b"HTTP/1.1 404 Not Found\r\n\r\n"
        return fake(argv, stdin)

    with pytest.raises(LuksUnlockError, match="advertisement"):
        run(settings, data, set(), paths, call)
