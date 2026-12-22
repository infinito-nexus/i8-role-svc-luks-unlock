import hashlib
import json

import pytest
from luks_unlock import settings as settings_module
from luks_unlock.deploy import keys
from luks_unlock.errors import LuksUnlockError

from tests.unit import disk
from tests.unit.conftest import FakeRunner

COMPLETE = sorted(
    f"{hashlib.sha256(json.dumps({'alg': name}).encode()).hexdigest()}.jwk.cred"
    for name in ("ES512", "ECMR")
)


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


def breaks_at(runner, count):
    def broken(argv, stdin):
        if len(runner.commands("systemd-creds", "encrypt")) == count:
            raise LuksUnlockError("no TPM")
        return runner(argv, stdin)

    return broken


@pytest.mark.parametrize("made", range(1, 6))
def test_deploy_after_a_broken_one_completes_every_key(
    settings, layout, tmp_path, runner, made
):
    with pytest.raises(LuksUnlockError):
        keys.deploy(layout, settings, set(), tmp_path, breaks_at(runner, made))
    keys.deploy(layout, settings, set(), tmp_path, FakeRunner())
    for name in ("alpha", "beta"):
        assert sorted(p.name for p in layout.tang(name).iterdir()) == COMPLETE


def test_deploy_after_a_full_disk_completes_both_key_halves(settings, layout, tmp_path):
    with disk.full_at(0), pytest.raises(OSError, match="too large"):
        keys.deploy(layout, settings, set(), tmp_path, FakeRunner())
    keys.deploy(layout, settings, set(), tmp_path, FakeRunner())
    assert layout.host_public().read_text() == "PUBLICKEY=\n"


def test_incomplete_tang_keys_are_refused_instead_of_replaced(
    settings, layout, tmp_path, runner
):
    keys.deploy(layout, settings, set(), tmp_path, runner)
    (layout.tang("alpha") / COMPLETE[0]).unlink()
    with pytest.raises(LuksUnlockError, match="alpha"):
        keys.deploy(layout, settings, set(), tmp_path, runner)
    assert [p.name for p in layout.tang("alpha").iterdir()] == [COMPLETE[1]]


def test_kill_switch_revokes_the_watcher_key(settings, layout, tmp_path, runner):
    assert keys.register_watcher(layout, settings, "alpha", "OLDKEY=")
    keys.deploy(layout, settings, {"alpha"}, tmp_path / "missing", runner)
    with pytest.raises(LuksUnlockError, match="revoked"):
        keys.register_watcher(layout, settings, "alpha", "OLDKEY=")
    assert keys.register_watcher(layout, settings, "alpha", "NEWKEY=")


def test_unchanged_watcher_key_is_reported_unchanged(settings, layout):
    keys.register_watcher(layout, settings, "beta", "descriptor:x25519:AAAA")
    assert not keys.register_watcher(layout, settings, "beta", "descriptor:x25519:AAAA")
