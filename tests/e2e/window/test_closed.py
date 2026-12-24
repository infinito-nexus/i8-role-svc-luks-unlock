import pytest

from tests.e2e.lab.inventory import TRANSPORT, TUNNEL

SOURCES = {"relay": TUNNEL, "direct": TRANSPORT}


@pytest.mark.parametrize("way", ["relay", "direct"])
def test_request_outside_a_window_is_refused_with_one_alarm(closed, way):
    closed.bring_transport_up()
    mark = closed.mark()
    assert closed.open_paths() == set()
    for _ in range(2):
        assert closed.refuses(way)
    closed.alarm(mark, f"recovery request from {SOURCES[way]} on a closed path refused")
    assert len(closed.alarms(mark)) == 1
