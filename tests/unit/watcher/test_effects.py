from luks_unlock.watcher import effects, events

NOW = 100 * 86400.0


def test_opened_window_adds_its_firewall_element(settings, runner):
    outcome = events.Outcome(alarms=[], opened=[("alpha", "relay")], closed=[])
    effects.apply(settings, outcome, runner)
    assert runner.commands("nft", "add")[0][-1] == "{ 10.77.3.1 . 7501 }"


def test_closed_window_deletes_only_a_present_element(settings, runner):
    runner.missing = {"{ 10.77.1.10 . 7501 }"}
    outcome = events.Outcome(
        alarms=[], opened=[], closed=[("alpha", "direct"), ("beta", "relay")]
    )
    effects.apply(settings, outcome, runner)
    assert [argv[-1] for argv in runner.commands("nft", "delete")] == [
        "{ 10.77.3.1 . 7502 }"
    ]


def test_alarm_goes_to_the_journal_and_the_alarm_unit(settings, runner, capsys):
    alarm = events.Alarm("alpha", "tamper report", NOW)
    effects.apply(settings, events.outcome([alarm]), runner)
    assert "server=alpha" in capsys.readouterr().err
    (start,) = runner.commands("systemctl", "start")
    assert start[-1].startswith("sys-ctl-alm-compose@")
    assert start[-1].endswith(".service")
