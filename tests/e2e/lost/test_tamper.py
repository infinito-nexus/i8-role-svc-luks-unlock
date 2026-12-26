import pytest

from tests.e2e.lab import setup
from tests.e2e.lab.inventory import DIRECT_PATH, SERVER, TANG_PORT

FOLDER = "/var/lib/luks-unlock"
CLEAR = (
    "luks-unlock clear-lost --settings /etc/luks-unlock/settings.json"
    f" --state {FOLDER}/state.json --keys {FOLDER}/keys --public {FOLDER}/public"
    f" --exports {FOLDER}/export --server {SERVER}"
)
TIMER = "luks-unlock-tick.timer"


@pytest.fixture
def without_tick(closed):
    closed.keyhost.run(f"systemctl stop {TIMER}")
    yield closed
    closed.keyhost.run(f"systemctl start {TIMER}")


def announce_and_open(lab):
    mark = lab.mark()
    lab.send("reboot")
    lab.alarm(mark, "announced planned reboot")
    assert lab.open_paths() == {DIRECT_PATH}


def test_lost_mark_ends_everything_at_once(without_tick):
    lab = without_tick
    lab.bring_transport_up()
    announce_and_open(lab)
    assert lab.recovers("direct")

    mark = lab.mark()
    lab.send("tamper")
    lab.alarm(mark, "tamper report: server marked lost")
    assert lab.open_paths() == set()
    assert lab.refuses("direct")
    lab.send("reboot")
    lab.alarm(mark, "server is marked lost")
    assert lab.open_paths() == set()


def test_lost_mark_stays_until_a_deploy_took_the_keys(lab):
    assert SERVER in lab.state()["lost"]
    assert lab.keyhost.attempt(CLEAR).returncode != 0
    assert SERVER in lab.state()["lost"]


def test_deploy_takes_keys_and_peers_of_the_lost_server(lab):
    done = lab.deploy.run()
    assert done.code == 0, done.errors()
    assert lab.keyhost.run(f"find {FOLDER}/keys -path '*{SERVER}*' -type f") == ""
    assert lab.keyhost.run(f"find {FOLDER}/export -name '{SERVER}.*'") == ""
    peers = lab.keyhost.run("wg show wg-luks peers").split()
    assert peers == [lab.deploy.raw["probes"]["probe"]["watcher_public_key"]]
    assert f":{TANG_PORT}" not in lab.keyhost.run("ss --listening --numeric --tcp")


def test_cleared_mark_and_a_deploy_give_new_keys(lab):
    lab.keyhost.run(CLEAR)
    done = lab.deploy.run()
    assert done.code == 0, done.errors()
    lab.bring_transport_up()
    announce_and_open(lab)
    assert not lab.recovers("direct")
    setup.bind(lab)
    assert lab.recovers("direct")
