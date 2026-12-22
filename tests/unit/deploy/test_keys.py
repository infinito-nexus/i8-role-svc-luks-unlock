import pytest
from luks_unlock import settings as settings_module
from luks_unlock.deploy import keys
from luks_unlock.errors import LuksUnlockError

from tests.unit.conftest import THUMBPRINT, FakeRunner


@pytest.fixture
def layout(tmp_path):
    return keys.Layout(keys=tmp_path / "keys", public=tmp_path / "public")


def with_keys(runner):
    return {
        arg for argv in runner.calls for arg in argv if arg.startswith("--with-key")
    }


def tpm_settings(raw):
    raw["tang"]["tpm2"] = True
    raw["tang"]["host"] = "keyhost"
    return settings_module.parse(raw)


def test_tpm_host_creates_credentials_bound_to_the_tpm(raw, layout, tmp_path, runner):
    device = tmp_path / "tpmrm0"
    device.touch()
    keys.deploy(layout, tpm_settings(raw), set(), device, runner)
    assert with_keys(runner) == {"--with-key=host+tpm2"}
    assert sorted(p.name for p in layout.tang("alpha").iterdir()) == [
        f"{THUMBPRINT.decode()}.jwk.cred"
    ]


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


def test_host_without_tpm_uses_the_host_key(settings, layout, tmp_path, runner):
    keys.deploy(layout, settings, set(), tmp_path / "missing", runner)
    assert with_keys(runner) == {"--with-key=host"}


def test_transport_keys_exist_only_as_credentials(settings, layout, tmp_path, runner):
    keys.deploy(layout, settings, set(), tmp_path / "missing", runner)
    stored = {p.relative_to(layout.keys) for p in layout.keys.rglob("*") if p.is_file()}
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
    assert again.calls == []


def test_kill_switch_revokes_the_watcher_key(settings, layout, tmp_path, runner):
    assert keys.register_watcher(layout, settings, "alpha", "OLDKEY=")
    keys.deploy(layout, settings, {"alpha"}, tmp_path / "missing", runner)
    with pytest.raises(LuksUnlockError, match="revoked"):
        keys.register_watcher(layout, settings, "alpha", "OLDKEY=")
    assert keys.register_watcher(layout, settings, "alpha", "NEWKEY=")


def test_unchanged_watcher_key_is_reported_unchanged(settings, layout):
    keys.register_watcher(layout, settings, "beta", "descriptor:x25519:AAAA")
    assert not keys.register_watcher(layout, settings, "beta", "descriptor:x25519:AAAA")
