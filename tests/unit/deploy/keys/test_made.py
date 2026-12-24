import shutil

import pytest
from luks_unlock import storage
from luks_unlock.deploy import keys
from luks_unlock.errors import LuksUnlockError

from tests.unit.conftest import FakeRunner
from tests.unit.deploy.keys.conftest import COMPLETE, breaks_at, tpm_settings, with_keys


def test_tpm_host_creates_credentials_bound_to_the_tpm(raw, layout, tmp_path, runner):
    device = tmp_path / "tpmrm0"
    device.touch()
    keys.deploy(layout, tpm_settings(raw), set(), device, runner)
    assert with_keys(runner) == {"--with-key=host+tpm2"}
    assert sorted(p.name for p in layout.tang("alpha").iterdir()) == COMPLETE


def test_unavailable_tpm_fails_naming_the_host_after_the_kill_switch(
    raw, layout, tmp_path, runner
):
    stale = layout.tang("alpha")
    stale.mkdir(parents=True)
    (stale / "old.jwk.cred").touch()
    with pytest.raises(LuksUnlockError, match="keyhost"):
        keys.deploy(layout, tpm_settings(raw), {"alpha"}, tmp_path / "missing", runner)
    assert not stale.exists()
    assert runner.calls == []


def test_leftover_that_cannot_be_cleared_stops_the_new_keys(
    settings, layout, tmp_path, runner
):
    (tmp_path / "foreign").mkdir()
    leftover = storage.scratch(layout.tang("alpha"))
    leftover.parent.mkdir(parents=True)
    leftover.symlink_to(tmp_path / "foreign")
    with pytest.raises(OSError, match=r"symbolic link|\.alpha\.new"):
        keys.deploy(layout, settings, set(), tmp_path, runner)
    assert not any((tmp_path / "foreign").iterdir())
    assert not layout.tang("alpha").exists()


def test_host_without_tpm_uses_the_host_key(settings, layout, tmp_path, runner):
    keys.deploy(layout, settings, set(), tmp_path / "missing", runner)
    assert with_keys(runner) == {"--with-key=host"}


def test_transport_keys_exist_only_as_credentials(settings, layout, tmp_path, runner):
    keys.deploy(layout, settings, set(), tmp_path / "missing", runner)
    stored = {p.relative_to(layout.keys) for p in layout.keys.rglob("*") if p.is_file()}
    stored.remove(layout.seal().relative_to(layout.keys))
    assert all(path.suffix == ".cred" for path in stored)
    assert (layout.transport("alpha") / "wireguard.key.cred") in {
        layout.keys / p for p in stored
    }
    assert (layout.public / "tor" / "beta" / "transport.auth").exists()


def test_lost_server_gets_no_new_keys(settings, layout, tmp_path, runner):
    peers = layout.public / "peers" / "alpha"
    peers.mkdir(parents=True)
    removed = keys.deploy(layout, settings, {"alpha"}, tmp_path / "missing", runner)
    assert peers in removed
    assert not layout.tang("alpha").exists()
    assert not layout.transport("alpha").exists()
    assert any(layout.tang("beta").glob("*.jwk.cred"))


def test_existing_keys_are_kept(settings, layout, tmp_path):
    keys.deploy(layout, settings, set(), tmp_path / "missing", FakeRunner())
    again = FakeRunner()
    keys.deploy(layout, settings, set(), tmp_path / "missing", again)
    assert {tuple(argv[:2]) for argv in again.calls} == {
        ("systemd-creds", "decrypt"),
        ("wg", "pubkey"),
        ("openssl", "pkey"),
    }


@pytest.mark.parametrize("made", range(1, 6))
def test_deploy_after_a_broken_one_completes_every_key(
    settings, layout, tmp_path, runner, made
):
    with pytest.raises(LuksUnlockError):
        keys.deploy(layout, settings, set(), tmp_path, breaks_at(runner, made))
    keys.deploy(layout, settings, set(), tmp_path, FakeRunner())
    for name in ("alpha", "beta"):
        assert sorted(p.name for p in layout.tang(name).iterdir()) == COMPLETE


@pytest.mark.parametrize(
    "half",
    ["wireguard/public.key", "peers/alpha/transport.pub", "tor/beta/transport.auth"],
)
def test_deploy_after_a_failed_write_completes_both_key_halves(
    settings, layout, tmp_path, half
):
    in_the_way = storage.scratch(layout.public / half)
    in_the_way.mkdir(parents=True)
    with pytest.raises(OSError, match="directory"):
        keys.deploy(layout, settings, set(), tmp_path, FakeRunner())
    in_the_way.rmdir()
    keys.deploy(layout, settings, set(), tmp_path, FakeRunner())
    assert (layout.public / half).read_text().strip()


def test_incomplete_tang_keys_are_refused_instead_of_replaced(
    settings, layout, tmp_path, runner
):
    keys.deploy(layout, settings, set(), tmp_path, runner)
    (layout.tang("alpha") / COMPLETE[0]).unlink()
    with pytest.raises(LuksUnlockError, match="alpha"):
        keys.deploy(layout, settings, set(), tmp_path, runner)
    assert [p.name for p in layout.tang("alpha").iterdir()] == [COMPLETE[1]]


def test_vanished_tang_keys_stop_the_deploy_before_it_makes_any_key(
    settings, layout, tmp_path
):
    keys.deploy(layout, settings, set(), tmp_path, FakeRunner())
    before = layout.host_public().read_bytes()
    for name in ("alpha", "beta"):
        shutil.rmtree(layout.tang(name))
    layout.host_key().unlink()
    again = FakeRunner()
    with pytest.raises(LuksUnlockError, match="alpha, beta") as caught:
        keys.deploy(layout, settings, set(), tmp_path, again)
    assert "Restore" in str(caught.value)
    assert again.calls == []
    assert layout.host_public().read_bytes() == before


def test_vanished_folder_of_all_keys_stops_the_deploy(settings, layout, tmp_path):
    keys.deploy(layout, settings, set(), tmp_path, FakeRunner())
    shutil.rmtree(layout.keys)
    with pytest.raises(LuksUnlockError, match="alpha, beta"):
        keys.deploy(layout, settings, set(), tmp_path, FakeRunner())


def test_keys_that_went_with_the_kill_switch_are_made_anew(settings, layout, tmp_path):
    keys.deploy(layout, settings, set(), tmp_path, FakeRunner())
    shutil.rmtree(layout.tang("alpha"))
    keys.deploy(layout, settings, {"alpha"}, tmp_path, FakeRunner())
    keys.deploy(layout, settings, set(), tmp_path, FakeRunner())
    assert sorted(p.name for p in layout.tang("alpha").iterdir()) == COMPLETE
