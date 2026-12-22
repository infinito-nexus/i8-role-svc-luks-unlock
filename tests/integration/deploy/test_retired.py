import pytest

ALPHA, BETA = "luks-unlock-tang-alpha.socket", "luks-unlock-tang-beta.socket"
TOR = "luks-unlock-tor.service"


def retired(deploy, lost):
    calls = deploy.run("tang/retired.yml", luks_unlock_lost=lost)
    stopped = {call.split()[1].strip("'") for call in calls if call.startswith("stop")}
    disabled = {call.split()[1] for call in calls if call.startswith("disable")}
    assert stopped == disabled
    return stopped


@pytest.mark.parametrize(
    ("lost", "expected"),
    [([], set()), (["alpha"], {ALPHA}), (["beta"], {BETA, TOR})],
)
def test_lost_server_leaves_nothing_running(deploy, lost, expected):
    deploy.units(ALPHA, BETA, TOR, "luks-unlock-tang-alpha@.service", "ssh.socket")
    assert retired(deploy, lost) == expected


def test_server_that_left_the_inventory_leaves_nothing_running(deploy):
    deploy.units(ALPHA, BETA, TOR)
    del deploy.raw["servers"]["beta"]
    assert retired(deploy, []) == {BETA, TOR}
