import argparse
import json
import time
from pathlib import Path

import pytest
from luks_unlock import runner
from luks_unlock.commands import tang
from luks_unlock.deploy import firewall
from luks_unlock.policy import window
from luks_unlock.watcher import daemon, dispatch, effects, events, state

ALPHA_RELAY = "{ 10.77.3.1 . 7501 }"
ALPHA_DIRECT = "{ 10.77.1.10 . 7501 }"
BETA_RELAY = "{ 10.77.3.1 . 7502 }"


def listed(lab):
    return firewall.listed(lab.run(firewall.list_argv(), b""))


def opened(*items):
    return events.Outcome(alarms=[], opened=list(items), closed=[])


def save_window(path):
    state.init(path)
    entry = window.Window("alpha", "direct", time.time(), 600, 300, None)
    with state.locked(path) as data:
        data["windows"]["alpha"] = window.to_dict(entry)


def test_empty_set_is_listed_as_empty(lab):
    assert listed(lab) == set()


def test_opened_paths_come_back_from_the_real_listing(lab, settings):
    effects.apply(settings, opened(("alpha", "relay"), ("beta", "relay")), lab.run)
    assert listed(lab) == {ALPHA_RELAY, BETA_RELAY}


def test_closed_path_leaves_the_set(lab, settings):
    effects.apply(settings, opened(("alpha", "relay"), ("beta", "relay")), lab.run)
    closed = events.Outcome(alarms=[], opened=[], closed=[("alpha", "relay")])
    effects.apply(settings, closed, lab.run)
    assert listed(lab) == {BETA_RELAY}


def test_prune_makes_the_set_match_the_open_windows(lab, settings):
    effects.apply(settings, opened(("alpha", "relay"), ("beta", "relay")), lab.run)
    effects.prune(settings, {BETA_RELAY, ALPHA_DIRECT}, lab.run)
    assert listed(lab) == {BETA_RELAY, ALPHA_DIRECT}


def test_opening_an_open_path_again_is_no_error(lab, settings, capsys):
    effects.apply(settings, opened(("alpha", "relay")), lab.run)
    effects.apply(settings, opened(("alpha", "relay")), lab.run)
    assert listed(lab) == {ALPHA_RELAY}
    assert "missing" not in capsys.readouterr().err


def test_reloaded_rules_close_everything_until_the_reconcile(
    lab, settings, rules, tmp_path
):
    path = tmp_path / "state.json"
    save_window(path)
    ctx = dispatch.Context(settings, {}, path, lambda _: set(), str, list, list)
    daemon.reconcile(ctx, lab.run)
    assert listed(lab) == {ALPHA_DIRECT}
    lab.run(["nft", "--file", str(rules)], b"")
    assert listed(lab) == set()
    daemon.reconcile(ctx, lab.run)
    assert listed(lab) == {ALPHA_DIRECT}


@pytest.fixture
def tick(lab, raw, role, monkeypatch):
    settings_path = Path(role.evaluate("{{ LUKS_UNLOCK_SETTINGS_FILE }}"))
    settings_path.write_text(json.dumps(raw))
    monkeypatch.setattr(runner, "run", lab.run)
    return lambda path: tang.tick(
        argparse.Namespace(settings=settings_path, state=path)
    )


def test_tick_brings_flushed_rules_and_open_windows_back(lab, tick, tmp_path, capsys):
    path = tmp_path / "state.json"
    save_window(path)
    lab.run(["nft", "flush", "ruleset"], b"")
    assert lab.reaches("10.77.3.1", "10.77.0.1", 7502)
    tick(path)
    assert not lab.reaches("10.77.3.1", "10.77.0.1", 7502)
    assert listed(lab) == {ALPHA_DIRECT}
    assert capsys.readouterr().err.count("reason=") == 1
