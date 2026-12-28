import pytest

ALPHA, BETA = "luks-unlock-tang-alpha.socket", "luks-unlock-tang-beta.socket"
TOR = "luks-unlock-tor.service"
PACKAGED = "tangd.socket"
KINDS = ("tang", "watcher")


def stopped(deploy, lost):
    calls = deploy.run("tang", "tang/retired.yml", luks_unlock_lost=lost)
    halted = {call.split()[1] for call in calls if call.startswith("stop")}
    disabled = {call.split()[1] for call in calls if call.startswith("disable")}
    assert halted == disabled
    return halted


def left_behind(deploy, *names):
    for name in names:
        deploy.write(f"systemd/{name}")


@pytest.mark.parametrize(
    ("lost", "expected"),
    [([], set()), (["alpha"], {ALPHA}), (["beta"], {BETA, TOR})],
)
def test_lost_server_leaves_nothing_running(deploy, lost, expected):
    left_behind(deploy, ALPHA, BETA, TOR, "luks-unlock-tang-alpha@.service", "x.socket")
    assert stopped(deploy, lost) - {PACKAGED} == expected


def test_server_that_left_the_inventory_leaves_nothing_running(deploy):
    left_behind(deploy, ALPHA, BETA, TOR)
    del deploy.raw["servers"]["beta"]
    assert stopped(deploy, []) - {PACKAGED} == {BETA, TOR}


def onion_folders(deploy, *names):
    folders = {f"luks-unlock-{name}-{kind}" for name in names for kind in KINDS}
    for folder in folders:
        deploy.write(f"tor/{folder}/hs_ed25519_secret_key", "key")
        deploy.write(f"tor/{folder}/authorized_clients/client.auth", "client")
    return folders


def onions_after(deploy, lost):
    deploy.run("tang", "tang/onions.yml", luks_unlock_lost=lost)
    return {path.name for path in (deploy.root / "tor").iterdir()}


@pytest.mark.parametrize("lost", [["beta"], []], ids=["lost", "gone"])
def test_the_onion_keys_and_clients_of_such_a_server_are_deleted(deploy, lost):
    servers = deploy.raw["servers"]
    new = {"lan_address": "192.168.1.12", "mac": "aa:bb:cc:dd:ee:03", "tang_port": 7503}
    servers["beta-tang"] = servers["beta"] | new
    onion_folders(deploy, "beta")
    kept = onion_folders(deploy, "beta-tang")
    deploy.write("tor/data/lock")
    if not lost:
        del servers["beta"]
    assert onions_after(deploy, lost) == {"data", *kept}


def test_a_healthy_server_that_uses_wireguard_now_keeps_its_onion_keys(deploy):
    assert deploy.raw["servers"]["alpha"]["transport"] == "wireguard"
    kept = onion_folders(deploy, "alpha")
    assert onions_after(deploy, []) == kept


def test_a_folder_name_with_a_slash_at_its_end_costs_no_active_server_its_keys(deploy):
    kept = onion_folders(deploy, "alpha")
    onion_folders(deploy, "beta")
    deploy.variables["LUKS_UNLOCK_TOR_DIR"] += "/"
    assert onions_after(deploy, ["beta"]) == kept


def test_the_socket_of_the_tang_package_does_not_listen(deploy):
    assert stopped(deploy, []) == {PACKAGED}


def test_relay_of_a_server_that_left_the_site_gives_its_port_back(deploy):
    deploy.write("lib/wg-up.sh")
    deploy.write("state/public/wireguard/public.key", "PUBLIC=")
    left_behind(deploy, "luks-unlock-relay-old.socket", "luks-unlock-relay-old.service")
    calls = deploy.run("home", "probe.yml")
    stops = {call for call in calls if call.startswith(("stop", "disable"))}
    old = "luks-unlock-relay-old.socket"
    assert stops == {f"stop {old}", f"disable {old}"}
