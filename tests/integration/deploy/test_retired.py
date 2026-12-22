import pytest

ALPHA, BETA = "luks-unlock-tang-alpha.socket", "luks-unlock-tang-beta.socket"
TOR = "luks-unlock-tor.service"
PACKAGED = "tangd.socket"


def stopped(deploy, lost):
    calls = deploy.run("tang/retired.yml", luks_unlock_lost=lost)
    halted = {call.split()[1] for call in calls if call.startswith("stop")}
    disabled = {call.split()[1] for call in calls if call.startswith("disable")}
    assert halted == disabled
    return halted


@pytest.mark.parametrize(
    ("lost", "expected"),
    [([], set()), (["alpha"], {ALPHA}), (["beta"], {BETA, TOR})],
)
def test_lost_server_leaves_nothing_running(deploy, lost, expected):
    deploy.units(ALPHA, BETA, TOR, "luks-unlock-tang-alpha@.service", "ssh.socket")
    assert stopped(deploy, lost) - {PACKAGED} == expected


def test_server_that_left_the_inventory_leaves_nothing_running(deploy):
    deploy.units(ALPHA, BETA, TOR)
    del deploy.raw["servers"]["beta"]
    assert stopped(deploy, []) - {PACKAGED} == {BETA, TOR}


def test_the_socket_of_the_tang_package_does_not_listen(deploy):
    assert stopped(deploy, []) == {PACKAGED}
