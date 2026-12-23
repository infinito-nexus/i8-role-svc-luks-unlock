import pytest
from luks_unlock import settings as settings_module
from luks_unlock.policy import history, presence
from luks_unlock.watcher import events

NOW = 100 * 86400.0
MATCH = presence.EndpointCheck(
    match=True, expected=("203.0.113.5",), observed="203.0.113.5"
)
SEEN = {
    "192.168.1.10": {"host_key": "ssh-ed25519 AAAAalpha", "mac": "aa:bb:cc:dd:ee:01"},
    "192.168.1.11": None,
}


def power_cut(settings, data, endpoint, seen):
    report = {
        "probe": "home",
        "servers": seen,
        "probe_was_down": {"alpha": True, "beta": True},
    }
    return events.on_presence(settings, data, report, endpoint, NOW)


def test_power_cut_opens_relay_for_present_server_only(settings, data):
    result = power_cut(settings, data, MATCH, SEEN)
    assert result.opened == [("alpha", "relay")]
    assert [alarm.server for alarm in result.alarms] == ["alpha"]


def test_repeated_trigger_while_open_neither_alarms_nor_counts(settings, data):
    events.on_reboot(settings, data, "alpha", NOW)
    again = events.on_reboot(settings, data, "alpha", NOW + 1)
    assert again.alarms == []
    assert data["opened"]["alpha"] == [NOW]


@pytest.mark.parametrize("served_at", [NOW + 60, None])
def test_reboot_after_a_used_or_expired_window_opens_a_new_one(
    settings, data, served_at
):
    power_cut(settings, data, MATCH, SEEN)
    if served_at is not None:
        events.on_served(data, "alpha", served_at)
    later = NOW + (120 if served_at else 600)
    result = events.on_reboot(settings, data, "alpha", later)
    assert result.closed == [("alpha", "relay")]
    assert result.opened == [("alpha", "direct")]
    assert data["opened"]["alpha"] == [NOW, later]
    assert events.open_windows(settings, data, later + 599) == {"alpha"}


def test_server_still_waiting_after_its_answer_gets_no_second_window(settings, data):
    power_cut(settings, data, MATCH, SEEN)
    events.on_served(data, "alpha", NOW)
    assert power_cut(settings, data, MATCH, SEEN) == events.outcome([])


def test_report_missing_a_site_server_alarms_and_handles_the_others(settings, data):
    result = power_cut(settings, data, MATCH, {"192.168.1.10": SEEN["192.168.1.10"]})
    assert result.opened == [("alpha", "relay")]
    (missing,) = [alarm for alarm in result.alarms if alarm.server == "beta"]
    assert "192.168.1.11" in missing.reason


def test_report_of_a_probe_that_no_longer_watches_a_lost_server_is_fine(raw, data):
    raw["servers"]["beta"]["lost"] = True
    seen = {"192.168.1.10": None}
    result = power_cut(settings_module.parse(raw), data, MATCH, seen)
    assert result == events.outcome([])


def test_endpoint_mismatch_alarm_names_probe_and_both_values(settings, data):
    other = presence.EndpointCheck(
        match=False, expected=("203.0.113.5",), observed="198.51.100.1"
    )
    result = power_cut(settings, data, other, SEEN)
    assert result.opened == []
    reason = result.alarms[0].reason
    assert "home" in reason
    assert "198.51.100.1" in reason
    assert "203.0.113.5" in reason


def test_daily_limit_stops_further_windows(settings, data):
    events.on_reboot(settings, data, "alpha", NOW)
    events.tick(settings, data, NOW + 10_000)
    events.on_reboot(settings, data, "alpha", NOW + 10_001)
    events.tick(settings, data, NOW + 20_000)
    assert events.on_reboot(settings, data, "alpha", NOW + 20_001).opened == []


def test_tamper_report_closes_open_window_at_once_and_marks_lost(settings, data):
    events.on_reboot(settings, data, "alpha", NOW)
    result = events.on_tamper(data, "alpha", NOW + 1)
    assert result.closed == [("alpha", "direct")]
    assert events.on_reboot(settings, data, "alpha", NOW + 2).opened == []


def test_lost_flag_closes_open_window_on_next_tick(raw, data):
    events.on_reboot(settings_module.parse(raw), data, "alpha", NOW)
    raw["servers"]["alpha"]["lost"] = True
    result = events.tick(settings_module.parse(raw), data, NOW + 1)
    assert result.closed == [("alpha", "direct")]


def test_failed_update_neither_closes_window_nor_marks_lost(settings, data):
    events.on_reboot(settings, data, "alpha", NOW)
    result = events.on_failed_update("alpha", {"paths": ["/boot/vmlinuz"]}, NOW + 1)
    assert len(result.alarms) == 1
    assert "alpha" in data["windows"]
    assert data["lost"] == {}


def test_window_uses_raised_timing_until_latest_export_is_confirmed(settings, data):
    events.on_export(data, "alpha", history.Entry("a" * 64, 900))
    events.on_export(data, "alpha", history.Entry("b" * 64, 60))
    events.on_reboot(settings, data, "alpha", NOW)
    assert data["windows"]["alpha"]["window_seconds"] == 1800
    events.tick(settings, data, NOW + 5000)
    events.on_confirm(data, "alpha", "b" * 64, NOW + 5001)
    events.on_reboot(settings, data, "alpha", NOW + 5002)
    assert data["windows"]["alpha"]["window_seconds"] == 600


def test_unknown_confirmation_alarms_and_changes_nothing(data):
    events.on_export(data, "alpha", history.Entry("a" * 64, 60))
    before = dict(data["history"])
    result = events.on_confirm(data, "alpha", "f" * 64, NOW)
    assert len(result.alarms) == 1
    assert data["history"] == before


def test_refusal_says_where_the_request_came_from():
    (alarm,) = events.on_refused("alpha", "10.77.1.10", NOW).alarms
    assert "10.77.1.10" in alarm.reason


def test_served_request_moves_close_to_grace_after_it(settings, data):
    power_cut(settings, data, MATCH, SEEN)
    events.on_served(data, "alpha", NOW + 590)
    assert events.tick(settings, data, NOW + 600 + 289).closed == []
    assert events.tick(settings, data, NOW + 890).closed == [("alpha", "relay")]
