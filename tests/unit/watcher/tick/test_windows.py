import json
import time

import pytest
from luks_unlock import settings
from luks_unlock.commands import tang
from luks_unlock.policy import window
from luks_unlock.watcher import events, state

from tests.unit.watcher.tick.conftest import DIRECT

AWAY = {
    "tunnel_address": "10.77.3.2",
    "watcher_public_key": "AWAY000000000000000000000000000000000000000=",
}


def test_tick_closes_windows_after_a_server_left_the_inventory(args, raw, runner):
    loaded = settings.load(args.settings)
    with state.locked(args.state) as data:
        for server in ("alpha", "beta"):
            events.on_reboot(loaded, data, server, 0)
    del raw["servers"]["alpha"]
    args.settings.write_text(json.dumps(raw), encoding="utf-8")
    tang.tick(args)
    assert runner.elements == set()
    with state.locked(args.state) as data:
        assert data["windows"] == {}


@pytest.mark.parametrize(("path", "left"), [("relay", set()), ("direct", {DIRECT})])
def test_tick_closes_the_relay_window_of_a_server_that_moved_to_another_site(
    args, raw, runner, path, left
):
    now = time.time()
    opened = window.Window("alpha", path, now, 600, 300, None)
    with state.locked(args.state) as data:
        data["windows"]["alpha"] = window.to_dict(opened)
        data["sites"]["alpha"] = [now, "home"]
    raw["probes"]["away"] = {**raw["probes"]["home"], **AWAY}
    raw["servers"]["alpha"]["site"] = "away"
    args.settings.write_text(json.dumps(raw), encoding="utf-8")
    tang.tick(args)
    assert runner.elements == left


def test_tick_keeps_the_relay_window_that_an_older_version_opened(args, runner):
    opened = window.to_dict(
        window.Window("alpha", "relay", time.time(), 600, 300, None)
    )
    older = state.empty() | {"windows": {"alpha": opened}}
    del older["sites"]
    args.state.write_text(json.dumps(older), encoding="utf-8")
    tang.tick(args)
    assert runner.elements == {"{ 10.77.3.1 . 7501 }"}


def test_tick_removes_an_element_no_window_accounts_for(args, runner):
    tang.tick(args)
    assert runner.elements == set()
