import json
import stat
import sys
from pathlib import Path

import pytest
from luks_unlock.watcher import state

from tests.integration.render import REPO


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


@pytest.fixture
def checked(deploy, monkeypatch, capsys):
    monkeypatch.setenv("LIVE_PYTHON", sys.executable)
    monkeypatch.setenv("PYTHONPATH", f"{REPO / 'files'}:{REPO}")
    monkeypatch.setenv("CUT_AFTER", "")
    deploy.run("beta", "server_tor.yml", LUKS_UNLOCK_TOR_USER="daemon")
    state.init(deploy.root / "state" / "state.json")

    def run(program, fails, check):
        deploy.check = check
        capsys.readouterr()
        given = {
            "LUKS_UNLOCK_CLI": str(REPO / "tests/integration/deploy/stubs" / program),
            "LUKS_UNLOCK_TOR_USER": "daemon",
        }
        assert deploy.run("beta", "server_tor.yml", fails, **given) == set()
        return " ".join(capsys.readouterr().out.split())

    return run


def test_check_mode_names_the_deploy_that_the_first_program_version_needs(
    deploy, checked
):
    before = target(deploy)
    assert "Deploy tang once" in checked("_older.sh", fails="", check=True)
    assert deploy.changes == 0
    assert target(deploy) == before


def test_check_mode_still_stops_when_the_key_host_knows_no_onion(checked):
    assert "Deploy tang once" not in checked("_live.sh", fails=True, check=True)


@pytest.mark.parametrize(
    ("program", "check"),
    [("_live.sh", True), ("_live.sh", False), ("_older.sh", False)],
    ids=["check mode", "deploy", "deploy with an older program"],
)
def test_server_with_a_lost_mark_keeps_its_sender(deploy, checked, program, check):
    before = target(deploy)
    with state.locked(deploy.root / "state" / "state.json") as data:
        data["lost"]["beta"] = {"at": 1.0, "reason": "tamper report"}
    assert "beta is marked lost" in checked(program, fails="", check=check)
    assert deploy.changes == 0
    assert target(deploy) == before


def test_deploy_stops_when_the_key_host_lost_the_onion_of_a_healthy_server(checked):
    said = checked("_live.sh", fails=True, check=False)
    assert "luks-unlock-beta-watcher/hostname of beta is missing" in said
