from tests.e2e.lab.inventory import AWAY, PROBE, RELAY_PATH, WAN

HOME = WAN[PROBE]
MOVE = "sed -i s/{}/{}/ /etc/netplan/*.yaml && netplan apply"
SINGLE = "single outage: the server went down while its site stayed up"
FOREIGN = f"probe {PROBE} reports from {AWAY}, site entry resolves to {HOME}"
REPORTS = "systemctl start luks-unlock-probe-report.service"


def test_probe_alone_down_opens_nothing(closed):
    closed.seen_running()
    mark = closed.mark()
    closed.probe.cut()
    closed.probe.start()
    closed.probe.wait()
    closed.probe.run(REPORTS)
    assert closed.open_paths() == set()
    assert closed.alarms(mark) == []


def test_server_alone_down_opens_nothing(closed):
    closed.seen_running()
    mark = closed.mark()
    with closed.locked():
        closed.server.cut()
        closed.server.start()
        closed.server.wait()
        closed.probe.run(REPORTS)
        closed.alarm(mark, SINGLE)
        assert closed.open_paths() == set()
        assert closed.refuses("relay")


def test_power_cut_opens_the_relay_only_with_the_probe_at_home(closed):
    closed.seen_running()
    mark = closed.mark()
    closed.probe.run(MOVE.format(HOME, AWAY))
    with closed.locked():
        closed.probe.run("sync")
        closed.probe.cut()
        closed.server.cut()
        closed.server.start()
        closed.server.wait()
        closed.probe.start()
        closed.probe.wait()
        closed.alarm(mark, FOREIGN)
        assert closed.open_paths() == set()
        assert closed.refuses("relay")

        closed.probe.run(MOVE.format(AWAY, HOME))
        closed.alarm(mark, "power cut with the server present")
        assert closed.open_paths() == {RELAY_PATH}
        closed.bring_transport_up()
        assert closed.refuses("direct")
        assert closed.recovers("relay")
        closed.alarm(mark, "served recovery request")
