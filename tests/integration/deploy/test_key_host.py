import pytest


@pytest.fixture
def key_host(deploy):
    for name in ("lib/wg-up.sh", "state/keys/wireguard/private.key.cred"):
        deploy.write(name)
    for kind in ("tang", "watcher"):
        deploy.write(f"tor/luks-unlock-beta-{kind}/hostname")
    for kind in ("transport", "watcher"):
        deploy.write(f"state/public/tor/beta/{kind}.auth", kind)
    return deploy


def restarted(calls):
    return {call.split()[1] for call in calls if call.startswith("restart")}


def test_first_deploy_starts_no_unit_before_the_ones_it_requires(key_host):
    names = {"firewall.service", "wg.service", "tor.service", "watcher.service"}
    names |= {"tang-alpha.socket", "tang-beta.socket", "tick.timer"}
    calls = key_host.run("tang", "tang/host.yml")
    assert restarted(calls) == {f"luks-unlock-{name}" for name in names}


def test_lost_server_is_cut_off_while_another_one_is_away(key_host):
    key_host.run("tang", "tang/host.yml")
    key_host.lost, key_host.offline = ["alpha"], ["beta"]
    calls = key_host.run("tang", "tang/host.yml", fails=True)
    assert "stop luks-unlock-tang-alpha.socket" in calls
    assert restarted(calls) == {"luks-unlock-wg.service"}
