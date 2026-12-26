import json
from dataclasses import replace

import pytest
from luks_unlock.policy import history
from luks_unlock.watcher import channel, dispatch, events, notes, protocol, state

NOW = 100 * 86400.0
SEEN = {
    "192.168.1.10": {"host_key": "ssh-ed25519 AAAAalpha", "mac": "aa:bb:cc:dd:ee:01"},
    "192.168.1.11": None,
}
IDLE = {"192.168.1.10": None, "192.168.1.11": None}
PROBE = channel.Route("wireguard", "10.77.3.1")
WATCHER = channel.Route("wireguard", "10.77.2.10")


def stored(ctx):
    with state.locked(ctx.state_path) as data:
        return json.loads(json.dumps(data))


def presence(ctx, boot_id, seen):
    payload = {"boot_id": boot_id, "uptime_seconds": 3600, "servers": seen}
    return dispatch.handle(ctx, PROBE, protocol.encode("presence", payload), NOW)


def test_reboot_through_watcher_key_opens_direct_window(ctx):
    reply, result = dispatch.handle(ctx, WATCHER, protocol.encode("reboot", {}), NOW)
    assert reply == {"ok": True}
    assert result.opened == [("alpha", "direct")]


def test_message_of_a_server_that_changes_nothing_still_leaves_a_line(ctx, capsys):
    dispatch.handle(ctx, WATCHER, protocol.encode("reboot", {}), NOW)
    assert "accepted" not in capsys.readouterr().err
    for kind in ("reboot", "confirm"):
        dispatch.handle(ctx, WATCHER, protocol.encode(kind, {}), NOW)
        assert capsys.readouterr().err == f"luks-unlock-accepted: {kind} from alpha\n"
    presence(ctx, "boot-1", IDLE)
    assert capsys.readouterr().err == ""


def test_reboot_through_transport_key_is_refused_with_alarm(ctx):
    route = channel.Route("wireguard", "10.77.1.10")
    reply, result = dispatch.handle(ctx, route, protocol.encode("reboot", {}), NOW)
    assert reply["ok"] is False
    assert len(result.alarms) == 1
    assert stored(ctx)["windows"] == {}


def test_power_cut_seen_through_a_new_probe_boot_opens_relay(ctx):
    presence(ctx, "boot-1", IDLE)
    _, result = presence(ctx, "boot-2", SEEN)
    assert result.opened == [("alpha", "relay")]


def test_path_of_the_window_before_is_closed_when_the_new_one_is_told(ctx):
    presence(ctx, "boot-1", IDLE)
    presence(ctx, "boot-2", SEEN)
    order = []
    noted = replace(ctx, close=order.append, tell=lambda _alarms: order.append("told"))
    dispatch.handle(noted, WATCHER, protocol.encode("reboot", {}), NOW)
    assert order == [[("alpha", "relay")], "told"]


def test_waiting_server_under_the_same_probe_boot_is_a_single_outage(ctx):
    presence(ctx, "boot-1", IDLE)
    _, result = presence(ctx, "boot-1", SEEN)
    assert result.opened == []
    assert "single outage" in result.alarms[0].reason


def confirm(ctx, payload):
    with state.locked(ctx.state_path) as data:
        for letter in "ab":
            events.on_export(data, "beta", history.Entry(letter * 64, 60))
    line = protocol.encode("confirm", {"source": "boot", **payload})
    return dispatch.handle(ctx, channel.Route("tor", "beta"), line, NOW)


def exported(ctx):
    entries = stored(ctx)["history"]["beta"]["entries"]
    return [entry["sha256"][0] for entry in entries]


def test_confirm_with_a_digest_settles_that_transport_config(ctx):
    reply, result = confirm(ctx, {"transport_config_sha256": "b" * 64})
    assert (reply, result.alarms) == ({"ok": True}, [])
    assert exported(ctx) == ["b"]


def test_confirm_of_a_server_without_transport_is_taken_and_changes_nothing(ctx):
    reply, result = confirm(ctx, {})
    assert (reply, result) == ({"ok": True}, events.outcome([]))
    assert exported(ctx) == ["a", "b"]


def test_confirm_with_a_null_digest_is_refused_with_an_alarm(ctx):
    reply, result = confirm(ctx, {"transport_config_sha256": None})
    assert reply["ok"] is False
    assert len(result.alarms) == 1
    assert exported(ctx) == ["a", "b"]


def test_confirm_without_digest_is_refused_and_names_the_key(ctx):
    route = channel.Route("tor", "beta")
    payload = {"source": "boot", "transport_config_sha256": None}
    reply, result = dispatch.handle(
        ctx, route, protocol.encode("confirm", payload), NOW
    )
    assert reply["ok"] is False
    assert "transport_config_sha256" in result.alarms[0].reason


def test_tamper_without_digest_still_marks_lost_and_alarms_the_anomaly(ctx):
    payload = {"source": "boot", "transport_config_sha256": None, "paths": ["/x"]}
    reply, result = dispatch.handle(
        ctx, WATCHER, protocol.encode("tamper", payload), NOW
    )
    assert reply == {"ok": True}
    assert "alpha" in stored(ctx)["lost"]
    assert len(result.alarms) == 2


def test_pre_transaction_report_without_digest_key_raises_no_anomaly(ctx):
    payload = {"source": "pre-transaction", "paths": ["/x"]}
    line = protocol.encode("failed-update", payload)
    _, result = dispatch.handle(ctx, WATCHER, line, NOW)
    assert len(result.alarms) == 1


def test_malformed_message_raises_an_alarm(ctx):
    reply, result = dispatch.handle(ctx, WATCHER, b"not json\n", NOW)
    assert reply["ok"] is False
    assert len(result.alarms) == 1


def test_tamper_report_beside_a_damage_that_is_known_is_noted(ctx, runner):
    ctx.state_path.write_bytes(b"")
    notes.shut(ctx.settings, state.DamageError("known"), NOW, runner)
    with pytest.raises(state.DamageError, match="valid JSON"):
        dispatch.handle(ctx, WATCHER, protocol.encode("tamper", {}), NOW)
    assert notes.pending(ctx.state_path) == {"alpha"}
