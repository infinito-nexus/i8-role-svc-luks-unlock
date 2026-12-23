import stat

import pytest


@pytest.mark.parametrize(
    ("host", "tasks", "planted"),
    [
        ("tang", "tang/tor.yml", "tor/data"),
        ("tang", "tang/tor.yml", "tor/luks-unlock-beta-tang"),
        ("beta", "server_tor.yml", "tor_client/onion_auth"),
    ],
)
def test_folder_behind_a_link_of_the_tor_user_stays_as_it_is(
    deploy, host, tasks, planted
):
    foreign = deploy.root / "foreign"
    foreign.mkdir(mode=0o755)
    (deploy.root / planted).symlink_to(foreign)
    deploy.run(host, tasks, fails=True)
    assert stat.S_IMODE(foreign.stat().st_mode) == 0o755
    assert list(foreign.iterdir()) == []
