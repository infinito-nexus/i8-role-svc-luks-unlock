import dataclasses

import pytest
from luks_unlock.policy import decision

POWER_CUT = decision.Facts(
    trigger=decision.PRESENCE,
    route_ok=True,
    lost=False,
    windows_today=0,
    daily_limit=2,
    server_waiting=True,
    present=True,
    probe_was_down=True,
    endpoint_match=True,
)
ANNOUNCED = dataclasses.replace(
    POWER_CUT,
    trigger=decision.ANNOUNCE,
    server_waiting=False,
    present=False,
    probe_was_down=False,
    endpoint_match=False,
)


@pytest.mark.parametrize(
    ("facts", "path"),
    [
        pytest.param(POWER_CUT, decision.RELAY, id="power-cut-present-relay-only"),
        pytest.param(ANNOUNCED, decision.DIRECT, id="announced-reboot-direct-only"),
        pytest.param(
            dataclasses.replace(POWER_CUT, present=False),
            None,
            id="power-cut-not-present",
        ),
        pytest.param(
            dataclasses.replace(POWER_CUT, probe_was_down=False),
            None,
            id="single-outage",
        ),
        pytest.param(dataclasses.replace(POWER_CUT, lost=True), None, id="lost-flag"),
        pytest.param(
            dataclasses.replace(ANNOUNCED, lost=True), None, id="lost-announce"
        ),
        pytest.param(
            dataclasses.replace(POWER_CUT, endpoint_match=False),
            None,
            id="endpoint-mismatch",
        ),
        pytest.param(
            dataclasses.replace(POWER_CUT, route_ok=False), None, id="probe-wrong-key"
        ),
        pytest.param(
            dataclasses.replace(POWER_CUT, windows_today=2),
            None,
            id="daily-limit-reached",
        ),
        pytest.param(
            dataclasses.replace(ANNOUNCED, windows_today=2),
            None,
            id="daily-limit-announce",
        ),
    ],
)
def test_decision_table(facts, path):
    verdict = decision.decide(facts)
    assert verdict.path == path
    assert verdict.alarm


def test_report_without_a_waiting_server_stays_closed_without_alarm():
    verdict = decision.decide(dataclasses.replace(POWER_CUT, server_waiting=False))
    assert verdict.path is None
    assert not verdict.alarm


def test_wrong_route_is_refused_even_without_a_waiting_server():
    facts = dataclasses.replace(POWER_CUT, route_ok=False, server_waiting=False)
    verdict = decision.decide(facts)
    assert verdict.path is None
    assert verdict.alarm
