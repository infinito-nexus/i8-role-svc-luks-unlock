import pytest
from luks_unlock import settings as settings_module
from luks_unlock.deploy import keygen, keys, wireguard
from luks_unlock.errors import LuksUnlockError

from tests.unit.deploy.keys.conftest import OLD, TOR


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
