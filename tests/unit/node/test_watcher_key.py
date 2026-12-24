import stat

import pytest
from luks_unlock import cli
from luks_unlock.errors import LuksUnlockError
from luks_unlock.node import watcher_key

from tests.unit import disk
from tests.unit.conftest import FakeRunner


def test_key_is_generated_once_and_private_to_root(tmp_path, runner):
    public = watcher_key.ensure(tmp_path / "w", "wireguard", runner)
    again = FakeRunner()
    assert watcher_key.ensure(tmp_path / "w", "wireguard", again) == public
    assert again.calls == []
    key = tmp_path / "w" / "wireguard.key"
    assert stat.S_IMODE(key.stat().st_mode) == 0o600


@pytest.mark.parametrize("transport", ["wireguard", "tor"])
def test_key_is_made_again_after_a_full_disk(tmp_path, runner, transport):
    with disk.full_at(0), pytest.raises(OSError, match="too large"):
        watcher_key.ensure(tmp_path / "w", transport, runner)
    assert watcher_key.ensure(tmp_path / "w", transport, runner)
    assert (tmp_path / "w" / f"{transport}.key").read_text()


def test_rotation_generates_a_new_key(tmp_path, runner):
    watcher_key.ensure(tmp_path / "w", "tor", runner)
    rotated = FakeRunner()
    watcher_key.rotate(tmp_path / "w", "tor", rotated)
    assert rotated.commands("openssl", "genpkey")


def test_tor_auth_file_binds_the_key_to_the_watcher_onion(tmp_path, runner):
    watcher_key.ensure(tmp_path / "w", "tor", runner)
    target = tmp_path / "auth" / "watcher.auth_private"
    watcher_key.tor_auth(tmp_path / "w", "ABC234.onion", target)
    label, _, secret = target.read_text().strip().partition(":")
    assert label == "abc234"
    assert secret.startswith("descriptor:x25519:")
    assert stat.S_IMODE(target.stat().st_mode) == 0o600


def test_tor_auth_file_is_written_again_only_when_it_differs(tmp_path, runner, capsys):
    watcher_key.ensure(tmp_path / "w", "tor", runner)
    target = tmp_path / "auth" / "watcher.auth_private"

    def authorize(onion):
        paths = [f"--dir={tmp_path / 'w'}", f"--out={target}"]
        assert cli.main(["watcher-auth", *paths, f"--onion={onion}"]) == 0
        return capsys.readouterr().out.strip(), target.stat().st_ino

    first, made = authorize("abc.onion")
    assert authorize("abc.onion") == ("unchanged", made)
    other, _ = authorize("def.onion")
    assert (first, other) == ("changed", "changed")
    assert target.read_text().startswith("def:")


@pytest.mark.parametrize(
    "planted", ["watcher.auth_private", ".watcher.auth_private.new"]
)
def test_tor_auth_leaves_the_file_behind_a_planted_link_alone(
    tmp_path, runner, planted
):
    watcher_key.ensure(tmp_path / "w", "tor", runner)
    foreign, target = tmp_path / "foreign", tmp_path / "auth" / "watcher.auth_private"
    foreign.write_text("untouched")
    target.parent.mkdir()
    target.with_name(planted).symlink_to(foreign)
    watcher_key.tor_auth(tmp_path / "w", "abc.onion", target)
    assert foreign.read_text() == "untouched"
    assert not target.is_symlink()


def test_tor_auth_replaces_a_planted_link_to_the_same_text(tmp_path, runner):
    watcher_key.ensure(tmp_path / "w", "tor", runner)
    foreign, target = tmp_path / "foreign", tmp_path / "watcher.auth_private"
    watcher_key.tor_auth(tmp_path / "w", "abc.onion", foreign)
    target.symlink_to(foreign)
    assert watcher_key.tor_auth(tmp_path / "w", "abc.onion", target)
    assert not target.is_symlink()


def test_tor_auth_without_key_fails(tmp_path):
    with pytest.raises(LuksUnlockError, match=r"tor\.key"):
        watcher_key.tor_auth(tmp_path, "abc.onion", tmp_path / "x")
