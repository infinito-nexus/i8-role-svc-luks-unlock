import pytest

WG = "restart luks-unlock-wg.service"
TOR = "restart luks-unlock-tor.service"
AUTH = "tor/luks-unlock-beta-watcher/authorized_clients/client.auth"
KEY_HOST_WG = {
    "wg_credential": "{{ LUKS_UNLOCK_ETC_DIR }}/private.key.cred",
    "wg_key": "%d/private.key",
    "wg_address": "10.77.0.1",
    "wg_listen_port": 51871,
}


def firewall(deploy):
    return deploy.run("tang", "tang/firewall.yml")


def services(deploy):
    held = deploy.run("tang", "tang/channel.yml")
    return held | deploy.run("tang", "tang/services.yml")


@pytest.fixture
def watcher(deploy):
    deploy.write("systemd/luks-unlock-wg.service")
    deploy.write("etc/settings.json", "old")
    deploy.write("lib/current/luks_unlock/cli.py", "old")
    return deploy


def stopped_by_a_file_that_stays(watcher, capsys):
    watcher.exported = ["beta"]
    watcher.complaint = "alpha.transport.json stays"
    firewall(watcher)
    watcher.run("tang", "tang/channel.yml")
    capsys.readouterr()
    watcher.run("tang", "tang/services.yml", fails=True)
    named, _, stopped = capsys.readouterr().out.partition(watcher.complaint)
    return named, stopped


def test_new_files_are_named_before_the_deploy_ends_for_a_file_that_stays(
    watcher, capsys
):
    named, stopped = stopped_by_a_file_that_stays(watcher, capsys)
    assert "Transport config changed for beta" in named
    assert "failed=1" in stopped


def test_file_that_stays_is_named_although_the_note_of_the_hint_fails(watcher, capsys):
    watcher.broken = "mark-announced"
    named, stopped = stopped_by_a_file_that_stays(watcher, capsys)
    assert "Transport config changed for beta" in named
    assert "failed=2" in stopped


@pytest.fixture
def tunnel(deploy):
    deploy.write("lib/wg-up.sh")
    deploy.write("etc/private.key.cred")
    deploy.write("etc/wg-peers.conf", "alpha and beta")
    return deploy


def test_second_deploy_leaves_firewall_and_watcher_alone(watcher):
    watching = {"watcher.socket", "watcher.service", "tick.timer"}
    assert firewall(watcher) == {"reload luks-unlock-firewall.service"}
    assert services(watcher) == {f"restart luks-unlock-{unit}" for unit in watching}
    watcher.write("lib/current/luks_unlock/__pycache__/cli.cpython-313.pyc")
    assert firewall(watcher) | services(watcher) == set()
    watcher.write("lib/current/luks_unlock/cli.py", "new")
    assert services(watcher) == {"restart luks-unlock-watcher.service"}
    watcher.raw["servers"]["beta"]["tang_port"] = 7503
    assert firewall(watcher) == {"reload luks-unlock-firewall.service"}


def test_second_deploy_keeps_the_tunnels_up(tunnel):
    assert tunnel.run("tang", "wireguard.yml", **KEY_HOST_WG) == {WG}
    assert tunnel.run("tang", "wireguard.yml", **KEY_HOST_WG) == set()


def test_removed_peer_goes_even_when_the_first_deploy_broke_off(tunnel):
    tunnel.run("tang", "wireguard.yml", **KEY_HOST_WG)
    tunnel.write("etc/wg-peers.conf", "alpha, beta and gamma")
    name = "luks-unlock-wg.service"
    tunnel.run("tang", "wireguard.yml", fails=name, **KEY_HOST_WG)
    tunnel.write("etc/wg-peers.conf", "alpha and beta")
    assert tunnel.run("tang", "wireguard.yml", **KEY_HOST_WG) == {WG}


def test_unit_that_started_outside_a_deploy_starts_again_once(tunnel):
    tunnel.run("tang", "wireguard.yml", **KEY_HOST_WG)
    tunnel.write("starts/luks-unlock-wg.service", "restart\nboot\n")
    assert tunnel.run("tang", "wireguard.yml", **KEY_HOST_WG) == {WG}
    assert tunnel.run("tang", "wireguard.yml", **KEY_HOST_WG) == set()


def test_second_deploy_keeps_the_tang_sockets_open(deploy):
    deploy.write("systemd/luks-unlock-firewall.service")
    one = {"luks_unlock_server": "alpha"}
    expected = {"restart luks-unlock-tang-alpha.socket"}
    assert deploy.run("tang", "tang/instance.yml", **one) == expected
    assert deploy.run("tang", "tang/instance.yml", **one) == set()


def test_onion_services_restart_only_for_another_client_key(deploy):
    for kind in ("tang", "watcher"):
        deploy.write(f"tor/luks-unlock-beta-{kind}/hostname")
    deploy.write("state/public/tor/beta/transport.auth", "one")
    deploy.write("state/public/tor/beta/watcher.auth", "two")
    assert deploy.run("tang", "tang/tor.yml") == {TOR}
    assert deploy.run("tang", "tang/tor.yml") == set()
    deploy.write("state/public/tor/beta/watcher.auth", "three")
    assert deploy.run("tang", "tang/tor.yml") == {TOR}
    assert (deploy.root / AUTH).read_text() == "three"


def test_second_deploy_of_a_probe_only_dials_again(deploy):
    deploy.write("lib/wg-up.sh")
    deploy.write("state/public/wireguard/public.key", "PUBLIC=")
    first = deploy.run("home", "probe.yml")
    assert {call.split()[0] for call in first} == {"restart"}
    assert len(first) == 4
    assert deploy.run("home", "probe.yml") == {WG}
