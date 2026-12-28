from dataclasses import replace
from datetime import UTC, datetime

import pytest
from luks_unlock import settings as settings_module
from luks_unlock.errors import LuksUnlockError
from luks_unlock.policy import window
from luks_unlock.watcher import effects, events

NOW = 100 * 86400.0


def test_opened_window_adds_its_firewall_element(settings, runner):
    outcome = events.Outcome(alarms=[], opened=[("alpha", "relay")], closed=[])
    effects.apply(settings, outcome, runner)
    assert runner.commands("nft", "add")[0][-1] == "{ 10.77.3.1 . 7501 }"


ALPHA = "{ 10.77.1.10 . 7501 }"
BETA = "{ 10.77.3.1 . 7502 }"


def test_closed_window_deletes_only_a_present_element(settings, runner):
    runner.elements = {BETA}
    outcome = events.Outcome(
        alarms=[], opened=[], closed=[("alpha", "direct"), ("beta", "relay")]
    )
    effects.apply(settings, outcome, runner)
    assert [argv[-1] for argv in runner.commands("nft", "delete")] == [BETA]
    assert not runner.commands("systemctl", "start")


def test_failed_delete_alarms_and_the_next_prune_removes_it(settings, runner):
    runner.elements = {BETA}
    real = runner.__call__

    def stuck(argv, stdin):
        if argv[:2] == ["nft", "delete"]:
            raise LuksUnlockError("netlink busy")
        return real(argv, stdin)

    effects.apply(settings, events.Outcome([], [], [("beta", "relay")]), stuck)
    (start,) = runner.commands("systemctl", "start")
    assert "kept" in start[-1]
    effects.prune(settings, set(), runner)
    assert runner.elements == set()


def test_alarm_with_an_endless_reason_stays_a_short_line(settings, runner, capsys):
    alarm = events.Alarm("alpha", "x" * 60000, NOW)
    assert effects.deliver(settings, alarm, runner)
    assert len(capsys.readouterr().err) < 3000


def _fails(error):
    raise error


@pytest.mark.parametrize(
    "listing",
    [lambda: _fails(LuksUnlockError("no such table")), lambda: b'{"nftables": 1}'],
)
def test_listing_error_alarms_instead_of_passing_as_absent(settings, runner, listing):
    runner.elements = {BETA}
    real = runner.__call__

    def broken(argv, stdin):
        if argv[:2] == ["nft", "--json"]:
            return listing()
        return real(argv, stdin)

    effects.apply(settings, events.Outcome([], [], [("beta", "relay")]), broken)
    assert "not-listed" in runner.commands("systemctl", "start")[0][-1]
    assert runner.elements == {BETA}


def _window(server, path, opened_at):
    return window.to_dict(window.Window(server, path, opened_at, 600, 300, None))


def test_prune_removes_elements_no_open_window_accounts_for(settings, runner, data):
    runner.elements = {ALPHA, BETA}
    data["windows"]["alpha"] = _window("alpha", "direct", NOW)
    effects.prune(settings, effects.wanted(settings, data, NOW), runner)
    assert runner.elements == {ALPHA}


def test_prune_adds_back_an_open_window_element_the_set_lost(settings, runner, data):
    data["windows"]["alpha"] = _window("alpha", "direct", NOW)
    effects.prune(settings, effects.wanted(settings, data, NOW), runner)
    assert runner.elements == {ALPHA}


def test_expired_window_the_tick_has_not_closed_is_not_added_back(
    settings, runner, data
):
    data["windows"]["alpha"] = _window("alpha", "direct", NOW - 600)
    data["windows"]["beta"] = _window("beta", "relay", NOW)
    effects.prune(settings, effects.wanted(settings, data, NOW), runner)
    assert runner.elements == {BETA}


def test_window_of_a_lost_server_is_not_added_back(settings, runner, data):
    data["windows"]["alpha"] = _window("alpha", "direct", NOW)
    data["lost"]["alpha"] = {"reason": "tamper report", "at": NOW}
    effects.prune(settings, effects.wanted(settings, data, NOW), runner)
    assert runner.elements == set()


def test_failed_add_alarms_and_the_next_prune_adds_it(settings, runner):
    real = runner.__call__

    def stuck(argv, stdin):
        if argv[:2] == ["nft", "add"]:
            raise LuksUnlockError("netlink busy")
        return real(argv, stdin)

    effects.apply(settings, events.Outcome([], [("alpha", "direct")], []), stuck)
    (start,) = runner.commands("systemctl", "start")
    assert "missing" in start[-1]
    effects.prune(settings, {ALPHA}, runner)
    assert runner.elements == {ALPHA}


def test_long_alarm_still_fits_the_unit_name_limit(settings, runner):
    real = runner.__call__

    def escape(argv, stdin):
        if argv[0] == "systemd-escape":
            return "".join(f"\\x{ord(c):02x}" for c in argv[1]).encode()
        return real(argv, stdin)

    alarm = events.Alarm("alpha", "x" * 300, NOW)
    effects.apply(settings, events.outcome([alarm]), escape)
    (start,) = runner.commands("systemctl", "start")
    assert len(start[-1].encode()) <= effects.UNIT_NAME_BYTES


def test_longest_allowed_alarm_target_still_delivers_the_alarm(settings, runner):
    room = settings_module.UNIT_NAME_BYTES - settings_module.ALARM_INSTANCE_MIN_BYTES
    target = "a" * (room - len("@.service")) + "@"
    real = runner.__call__

    def escape(argv, stdin):
        if argv[0] == "systemd-escape":
            return "".join(f"\\x{ord(c):02x}" for c in argv[1]).encode()
        return real(argv, stdin)

    long_target = replace(settings, alarm_target=target)
    alarm = events.Alarm("alpha", "x" * 300, NOW)
    effects.apply(long_target, events.outcome([alarm]), escape)
    (start,) = runner.commands("systemctl", "start")
    assert start[-1].startswith(target)
    assert len(start[-1].encode()) <= effects.UNIT_NAME_BYTES


def test_alarm_goes_to_the_journal_and_the_alarm_unit(settings, runner, capsys):
    alarm = events.Alarm("alpha", "tamper report", NOW)
    effects.apply(settings, events.outcome([alarm]), runner)
    line = capsys.readouterr().err
    assert "server=alpha" in line
    assert f"at={datetime.fromtimestamp(NOW, UTC).isoformat()}" in line
    assert "reason=tamper report" in line
    (start,) = runner.commands("systemctl", "start")
    assert start[-1].startswith("sys-ctl-alm-compose@")
    assert start[-1].endswith(".service")


def test_failed_escape_still_delivers_the_next_alarm(settings, runner, capsys):
    escape = runner.__call__

    def flaky(argv, stdin):
        if argv[0] == "systemd-escape" and "server=alpha" in argv[1]:
            raise LuksUnlockError("systemd-escape failed")
        return escape(argv, stdin)

    alarms = [events.Alarm(name, "tamper report", NOW) for name in ("alpha", "beta")]
    effects.apply(settings, events.outcome(alarms), flaky)
    (start,) = runner.commands("systemctl", "start")
    assert "server=beta" in start[-1]
    assert "luks-unlock-alarm-undelivered" in capsys.readouterr().err
