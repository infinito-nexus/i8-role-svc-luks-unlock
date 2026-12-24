import json
import stat

import pytest
from luks_unlock import cli
from luks_unlock.deploy import export, keys
from luks_unlock.errors import LuksUnlockError

from tests.unit.conftest import ADV, CLIENT_AUTH, FakeRunner

ONION = "a" * 56 + ".onion"


@pytest.fixture
def paths(settings, tmp_path, runner):
    layout = keys.Layout(keys=tmp_path / "keys", public=tmp_path / "public")
    keys.deploy(layout, settings, set(), tmp_path / "missing", runner)
    hostname = tmp_path / "tor" / "luks-unlock-beta-tang" / "hostname"
    hostname.parent.mkdir(parents=True)
    hostname.write_text(ONION + "\n")
    return export.Paths(
        layout, tmp_path / "out", tmp_path / "tor", "/usr/libexec/tangd"
    )


def test_export_writes_private_configs_and_advertisements(settings, data, paths):
    changed = export.run(settings, data, set(), paths, FakeRunner())
    assert changed == ["alpha", "beta"]
    config = paths.out / "alpha.transport.json"
    assert stat.S_IMODE(config.stat().st_mode) == 0o600
    assert json.loads(config.read_text())["transport"] == "wireguard"
    tor = json.loads((paths.out / "beta.transport.json").read_text())
    assert tor["tor"] == {"onion": ONION, "client_auth_key": CLIENT_AUTH.decode()}
    assert (paths.out / "alpha.adv.jws").read_bytes() == ADV


def test_unchanged_export_is_not_listed_again(settings, data, paths):
    export.run(settings, data, set(), paths, FakeRunner())
    assert export.run(settings, data, set(), paths, FakeRunner()) == []


def test_lost_server_gets_no_export(settings, data, paths):
    assert export.run(settings, data, {"alpha"}, paths, FakeRunner()) == ["beta"]
    assert not (paths.out / "alpha.transport.json").exists()


def test_missing_onion_hostname_names_the_server(settings, data, paths):
    (paths.onions / "luks-unlock-beta-tang" / "hostname").unlink()
    with pytest.raises(LuksUnlockError, match="beta"):
        export.run(settings, data, set(), paths, FakeRunner())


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
        export.run(settings, data, set(), paths, call)
