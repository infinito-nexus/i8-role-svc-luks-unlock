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
    names = {"wg.service", "tor.service", "watcher.service", "tick.timer"}
    names |= {"tang-alpha.socket", "tang-beta.socket", "watcher.socket"}
    calls = key_host.run("tang", "tang/host.yml")
    assert restarted(calls) == {f"luks-unlock-{name}" for name in names}
    assert "reload luks-unlock-firewall.service" in calls


@pytest.mark.parametrize(
    ("offline", "broken"),
    [(["beta"], ""), ([], "watcher-key"), ([], "register-watcher")],
)
def test_lost_server_is_cut_off_while_another_one_sends_no_key(
    key_host, offline, broken
):
    key_host.run("tang", "tang/host.yml")
    key_host.lost, key_host.offline, key_host.broken = ["alpha"], offline, broken
    key_host.write("lib/current/luks_unlock/cli.py", "new")
    calls = key_host.run("tang", "tang/host.yml", fails=True)
    assert "stop luks-unlock-tang-alpha.socket" in calls
    assert restarted(calls) == {
        "luks-unlock-wg.service",
        "luks-unlock-watcher.service",
    }


def test_server_cannot_change_the_facts_of_the_key_host(key_host):
    key_host.hostile = ["beta"]
    key_host.variables["LUKS_UNLOCK_TANGD"] = "/{{ 'os_family' in ansible_facts }}"
    key_host.run("tang", "tang/host.yml")
    unit = key_host.root / "systemd" / "luks-unlock-tang-beta@.service"
    assert "ExecStart=/False %d" in unit.read_text().splitlines()


def test_server_with_a_revoked_key_makes_a_new_one(key_host):
    key_host.revoked = key_host.raw["probes"]["home"]["watcher_public_key"]
    assert "register fresh-public-key" in key_host.run("tang", "tang/host.yml")


def test_check_mode_reaches_the_end_and_changes_nothing(key_host, capsys):
    def written():
        folders = ("etc", "lib", "state", "started", "systemd", "tor")
        found = [path for name in folders for path in (key_host.root / name).rglob("*")]
        return {path: path.read_bytes() for path in found if path.is_file()}

    key_host.run("tang", "tang/host.yml")
    before = written()
    servers = key_host.raw["servers"]
    new = {"lan_address": "192.168.1.12", "mac": "aa:bb:cc:dd:ee:03", "tang_port": 7503}
    servers["gamma"] = servers["beta"] | new
    key_host.lost, key_host.check = ["alpha"], True
    capsys.readouterr()
    assert key_host.run("tang", "tang/host.yml") == set()
    assert written() == before
    said = capsys.readouterr().out
    assert "changed: [tang] => (item=luks-unlock-tang-alpha.socket)" in said
    assert "changed: [tang] => (item=luks-unlock-tang-beta.socket)" not in said
    assert "luks-unlock-tang-gamma.socket" in said
