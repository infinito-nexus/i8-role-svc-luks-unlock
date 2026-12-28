import json
import stat
from pathlib import Path


def target(deploy):
    return json.loads((deploy.root / "etc" / "watcher-target.json").read_text())


def test_tor_server_sends_to_the_onion_that_the_key_host_names(deploy):
    calls = deploy.run("beta", "server_tor.yml")
    assert calls == {"restart luks-unlock-tor.service"}
    assert target(deploy)["host"] == "beta.onion"


def test_second_deploy_of_a_tor_server_changes_nothing(deploy):
    changes = []
    for _ in range(2):
        deploy.run("beta", "server_tor.yml", LUKS_UNLOCK_TOR_USER="daemon")
        changes.append(deploy.changes)
    assert changes[0]
    assert changes[1] == 0


def test_folder_around_the_socket_of_the_tor_client_is_closed_to_others(deploy):
    deploy.run("beta", "server_tor.yml")
    folder = Path(target(deploy)["socks"]).parent
    assert stat.S_IMODE(folder.stat().st_mode) == 0o700


def test_probe_has_its_rules_before_the_tunnel_starts(deploy):
    deploy.write("lib/wg-up.sh")
    deploy.write("state/public/wireguard/public.key", "PUBLIC=")
    deploy.run("home", "probe.yml", fails="luks-unlock-wg.service")
    assert (deploy.root / "etc" / "nftables.conf").exists()


def test_check_mode_of_a_probe_reaches_the_end(deploy):
    deploy.write("lib/wg-up.sh")
    deploy.write("state/public/wireguard/public.key", "PUBLIC=")
    deploy.check = True
    assert deploy.run("home", "probe.yml") == set()
    assert not list((deploy.root / "etc").iterdir())
