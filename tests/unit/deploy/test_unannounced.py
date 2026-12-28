import json

import pytest
from luks_unlock import cli
from luks_unlock.deploy import keys
from luks_unlock.watcher import events, state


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


def old_version(host, added):
    path = host.folder / "state"
    kept = json.loads(path.read_text())
    for name, entry in kept["history"].items():
        kept["history"][name] = {part: entry[part] for part in ("entries", "active")}
    path.write_text(json.dumps(kept | added))


def test_state_of_the_version_before_names_every_unconfirmed_server_once(host, capsys):
    announce(host, exported(host, capsys))
    old_version(host, {})
    first = exported(host, capsys)
    assert set(first) == {"alpha", "beta"}
    announce(host, first)
    assert exported(host, capsys) == {}


def confirm(host, server):
    with state.locked(host.folder / "state") as data:
        latest = data["history"][server]["entries"][-1]["sha256"]
        events.on_confirm(data, server, latest, 1000.0)


def test_first_deploy_after_the_upgrade_leaves_out_a_confirmed_server(host, capsys):
    confirm(host, "alpha")
    old_version(host, {})
    assert set(exported(host, capsys)) == {"beta"}


def test_note_of_the_version_before_ends_no_hint_after_a_return_to_it(host, capsys):
    first = exported(host, capsys)
    announce(host, first)
    history = json.loads((host.folder / "state").read_text())["history"]
    noted = {name: entry["entries"][-1]["sha256"] for name, entry in history.items()}
    old_version(host, {"announced": noted})
    assert set(exported(host, capsys)) == {"alpha", "beta"}
    assert "announced" not in json.loads((host.folder / "state").read_text())


def test_late_note_does_not_end_the_hint_for_the_same_config_exported_again(
    host, capsys
):
    first = exported(host, capsys)
    change_alpha(host)
    exported(host, capsys)
    host.raw["servers"]["alpha"]["window_minutes"] -= 1
    host.flag(lost=False)
    exported(host, capsys)
    announce(host, first)
    assert set(exported(host, capsys)) == {"alpha"}


@pytest.mark.parametrize(
    "wrong", ["[]", '["alpha"]', "null", '"alpha"', "no\njson", '{"alpha": null}']
)
def test_note_that_names_no_export_is_named_in_one_line(host, capsys, wrong):
    capsys.readouterr()
    argv = ["mark-announced", "--state", host.path("state"), "--shown", wrong]
    assert cli.main(argv) == 1
    said = capsys.readouterr().err
    assert said.count("\n") == 1
    assert repr(wrong) in said


def test_note_for_a_server_that_is_gone_changes_nothing(host, capsys):
    open_hints = exported(host, capsys)
    announce(host, {"gamma": "sha"})
    assert exported(host, capsys) == open_hints


def test_server_that_cannot_be_built_holds_back_no_open_hint(host, capsys):
    hostname = host.folder / "onions" / "luks-unlock-beta-tang" / "hostname"
    address = hostname.read_text()
    hostname.unlink()
    capsys.readouterr()
    assert host.export() == 1
    printed = capsys.readouterr()
    assert set(json.loads(printed.out)["unannounced"]) == {"alpha"}
    assert "Onion hostname" in printed.err
    assert keys.ADVICE not in printed.err
    hostname.write_text(address)
    assert set(exported(host, capsys)) == {"alpha", "beta"}


def test_lost_server_is_not_named(host, capsys):
    host.flag(lost=True)
    assert set(exported(host, capsys)) == {"beta"}
