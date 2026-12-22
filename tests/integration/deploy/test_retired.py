import pytest

ALPHA, BETA = "luks-unlock-tang-alpha.socket", "luks-unlock-tang-beta.socket"
TOR = "luks-unlock-tor.service"
PACKAGED = "tangd.socket"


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
