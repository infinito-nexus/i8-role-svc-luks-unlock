import json
import stat

import pytest
from luks_unlock.deploy import export, keys
from luks_unlock.errors import LuksUnlockError

from tests.unit.conftest import ADV, FakeRunner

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
    assert tor["tor"] == {"onion": ONION, "client_auth_key": "decrypted-secret"}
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


def test_tang_without_advertisement_fails(settings, data, paths):
    fake = FakeRunner()

    def call(argv, stdin):
        if argv[0] == "systemd-run":
            return b"HTTP/1.1 404 Not Found\r\n\r\n"
        return fake(argv, stdin)

    with pytest.raises(LuksUnlockError, match="advertisement"):
        export.run(settings, data, set(), paths, call)
