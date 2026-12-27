import json

from luks_unlock import cli


def exported(host, capsys):
    capsys.readouterr()
    assert host.export() == 0
    return json.loads(capsys.readouterr().out)["unannounced"]


def announce(host, shown):
    argv = ["mark-announced", "--state", host.path("state")]
    assert cli.main([*argv, "--shown", json.dumps(shown)]) == 0


def change_alpha(host):
    host.raw["servers"]["alpha"]["window_minutes"] += 1
    host.flag(lost=False)


def test_server_stays_named_until_a_deploy_has_shown_it(host, capsys):
    first, second = exported(host, capsys), exported(host, capsys)
    assert set(first) == {"alpha", "beta"}
    assert second == first
    announce(host, second)
    assert exported(host, capsys) == {}


def test_of_two_servers_only_the_one_not_shown_stays_named(host, capsys):
    announce(host, {"alpha": exported(host, capsys)["alpha"]})
    assert set(exported(host, capsys)) == {"beta"}


def test_new_config_is_named_although_the_one_before_was_shown(host, capsys):
    announce(host, exported(host, capsys))
    change_alpha(host)
    assert set(exported(host, capsys)) == {"alpha"}


def test_config_gone_back_to_the_shown_one_is_named_again(host, capsys):
    announce(host, exported(host, capsys))
    change_alpha(host)
    exported(host, capsys)
    host.raw["servers"]["alpha"]["window_minutes"] -= 1
    host.flag(lost=False)
    assert set(exported(host, capsys)) == {"alpha"}


def test_server_whose_files_cannot_be_written_is_named_once_they_are(host, capsys):
    blocked = host.layout.exported("alpha", "advertisement")
    blocked.unlink()
    blocked.mkdir()
    capsys.readouterr()
    assert host.export() == 1
    shown = json.loads(capsys.readouterr().out)["unannounced"]
    assert set(shown) == {"beta"}
    announce(host, shown)
    blocked.rmdir()
    assert set(exported(host, capsys)) == {"alpha"}


def test_showing_an_older_config_does_not_end_the_hint_for_a_newer_one(host, capsys):
    older = exported(host, capsys)
    change_alpha(host)
    exported(host, capsys)
    announce(host, older)
    assert set(exported(host, capsys)) == {"alpha"}


def test_late_note_of_an_older_config_brings_no_hint_back(host, capsys):
    older = exported(host, capsys)
    change_alpha(host)
    announce(host, exported(host, capsys))
    announce(host, older)
    assert exported(host, capsys) == {}


def test_state_of_the_version_before_names_every_server_once(host, capsys):
    path = host.folder / "state"
    kept = json.loads(path.read_text())
    older = {name: part for name, part in kept.items() if name != "announced"}
    path.write_text(json.dumps(older))
    first = exported(host, capsys)
    assert set(first) == {"alpha", "beta"}
    announce(host, first)
    assert exported(host, capsys) == {}


def test_lost_server_is_not_named(host, capsys):
    host.flag(lost=True)
    assert set(exported(host, capsys)) == {"beta"}
