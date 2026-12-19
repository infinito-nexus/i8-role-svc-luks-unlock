from luks_unlock.policy import window

DAY = 86400.0
OPENED = 10 * DAY + 1000.0


def fresh():
    return window.Window("alpha", "relay", OPENED, 600, 300, None)


def test_window_without_served_request_closes_after_its_minutes():
    current = fresh()
    assert window.is_open(current, OPENED + 599)
    assert not window.is_open(current, OPENED + 600)


def test_grace_after_first_served_request_runs_past_the_minutes():
    current = window.served(fresh(), OPENED + 550)
    assert window.is_open(current, OPENED + 849)
    assert not window.is_open(current, OPENED + 850)


def test_later_served_requests_do_not_extend_the_grace():
    current = window.served(window.served(fresh(), OPENED + 100), OPENED + 350)
    assert not window.is_open(current, OPENED + 400)


def test_request_after_close_does_not_reopen():
    current = window.served(fresh(), OPENED + 700)
    assert not window.is_open(current, OPENED + 700)


def test_rate_limit_counts_only_openings_of_the_same_day():
    opened = [OPENED - DAY, OPENED, OPENED + 60]
    assert window.windows_on_day(opened, OPENED + 120) == 2
