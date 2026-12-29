import pytest

from tests.e2e.lab.inventory import TANG, TRANSPORT, TUNNEL, WATCHER_PORT

SOURCES = {"relay": TUNNEL, "direct": TRANSPORT}
KNOCK = f"ip netns exec initramfs curl --max-time 3 http://{TANG}:{WATCHER_PORT}"
CURL_TIMED_OUT = 28


@pytest.mark.parametrize("way", ["relay", "direct"])
def test_request_outside_a_window_is_refused_with_one_alarm(closed, way):
    closed.bring_transport_up()
    mark = closed.mark()
    assert closed.open_paths() == set()
    for _ in range(2):
        assert closed.refuses(way)
    closed.alarm(mark, f"recovery request from {SOURCES[way]} on a closed path refused")
    assert len(closed.alarms(mark)) == 1


def test_transport_key_at_the_watcher_port_is_dropped_with_one_alarm(closed):
    closed.bring_transport_up()
    mark, before = closed.mark(), closed.refused()
    for _ in range(2):
        assert closed.server.attempt(KNOCK).returncode == CURL_TIMED_OUT
    assert closed.refused() > before
    closed.alarm(mark, f"transport key used at the watcher port from {TRANSPORT}")
    closed.send("confirm")
    assert len(closed.alarms(mark)) == 1
