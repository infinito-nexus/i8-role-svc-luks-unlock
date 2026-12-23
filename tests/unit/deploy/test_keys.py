import hashlib
import json
import shutil

import pytest
from luks_unlock import settings as settings_module
from luks_unlock import storage
from luks_unlock.deploy import keygen, keys, wireguard
from luks_unlock.errors import LuksUnlockError

from tests.unit.conftest import FIXED, FakeRunner

COMPLETE = sorted(
    f"{hashlib.sha256(json.dumps({'alg': name}).encode()).hexdigest()}.jwk.cred"
    for name in ("ES512", "ECMR")
)
OLD, NEW = "C" * 42 + "A=", "B" * 42 + "A="
TOR = "descriptor:x25519:" + "B" * 51 + "A"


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


@pytest.mark.parametrize("noted", [True, False])
def test_tpm_switched_on_later_refuses_the_keys_sealed_without_it(
    raw, settings, layout, tmp_path, noted
):
    keys.deploy(layout, settings, set(), tmp_path, FakeRunner())
    if not noted:
        (layout.public / "sealed-with").unlink()
    with pytest.raises(LuksUnlockError, match="sealed with host"):
        keys.deploy(layout, tpm_settings(raw), set(), tmp_path, FakeRunner())
    shutil.rmtree(layout.keys)
    fresh = FakeRunner()
    keys.deploy(layout, tpm_settings(raw), set(), tmp_path, fresh)
    assert with_keys(fresh) == {"--with-key=host+tpm2"}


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


def test_kill_switch_works_without_a_running_tunnel(stopped_deploy, runner):
    assert stopped_deploy(runner) == set()


def test_kill_switch_revokes_the_watcher_key(settings, layout, tmp_path, runner):
    assert keys.register_watcher(layout, settings, "alpha", OLD)
    keys.deploy(layout, settings, {"alpha"}, tmp_path / "missing", runner)
    with pytest.raises(LuksUnlockError, match="revoked"):
        keys.register_watcher(layout, settings, "alpha", OLD)
    assert keys.register_watcher(layout, settings, "alpha", NEW)


def test_registered_watcher_key_survives_the_next_deploy(
    settings, layout, tmp_path, runner
):
    keys.register_watcher(layout, settings, "beta", TOR)
    keys.deploy(layout, settings, set(), tmp_path, runner)
    assert not keys.register_watcher(layout, settings, "beta", TOR)


@pytest.mark.parametrize(
    ("server", "sent"),
    [
        ("alpha", ""),
        ("alpha", TOR),
        ("alpha", f"{OLD}\nAllowedIPs = 0.0.0.0/0"),
        ("beta", OLD),
        ("beta", f"{TOR}\n{TOR}"),
        ("beta", TOR[:-1] + "B"),
        ("alpha", "A" * 43 + "="),
        ("beta", "descriptor:x25519:" + "A" * 52),
    ],
)
def test_server_that_sends_more_or_less_than_a_key_registers_nothing(
    settings, layout, server, sent
):
    with pytest.raises(LuksUnlockError, match=server):
        keys.register_watcher(layout, settings, server, sent)
    assert not layout.public.exists()


@pytest.mark.parametrize(
    ("server", "key", "holder"),
    [
        ("alpha", OLD, "peers/alpha/transport.pub"),
        ("alpha", OLD, "peers/beta/watcher.pub"),
        ("alpha", OLD, "wireguard/public.key"),
        ("beta", TOR, "tor/beta/transport.auth"),
    ],
)
def test_key_that_is_in_use_elsewhere_registers_nothing(
    settings, layout, server, key, holder
):
    keygen.write_public(layout.public / holder, key)
    with pytest.raises(LuksUnlockError, match=f"{server} sent"):
        keys.register_watcher(layout, settings, server, key)
    transport = settings.servers[server].transport
    assert not layout.watcher(server, transport).exists()


def test_key_of_a_probe_registers_nothing_for_a_server(raw, layout):
    raw["probes"]["home"]["watcher_public_key"] = OLD
    with pytest.raises(LuksUnlockError, match="alpha"):
        keys.register_watcher(layout, settings_module.parse(raw), "alpha", OLD)


def test_server_that_never_answered_stops_no_deploy_and_speaks_to_nobody(
    settings, layout, tmp_path, runner
):
    keys.deploy(layout, settings, set(), tmp_path, runner)
    assert "10.77.2.10/32" in wireguard.host_peers(settings, layout.public, set())
    assert (layout.public / "tor" / "beta" / "watcher.auth").read_text().strip()
    assert not list(layout.keys.rglob("*watcher*"))
    assert keys.register_watcher(layout, settings, "alpha", OLD)
