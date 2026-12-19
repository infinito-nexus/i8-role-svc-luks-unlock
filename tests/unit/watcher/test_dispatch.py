import json

import pytest
from luks_unlock.watcher import channel, dispatch, protocol, state

NOW = 100 * 86400.0
SEEN = {
    "192.168.1.10": {"host_key": "ssh-ed25519 AAAAalpha", "mac": "aa:bb:cc:dd:ee:01"},
    "192.168.1.11": None,
}
IDLE = {"192.168.1.10": None, "192.168.1.11": None}
PROBE = channel.Route("wireguard", "10.77.3.1")
WATCHER = channel.Route("wireguard", "10.77.2.10")


@pytest.fixture
def ctx(settings, tmp_path):
    path = tmp_path / "state.json"
    state.init(path)
    return dispatch.Context(
        settings=settings,
        table=channel.senders(settings),
        state_path=path,
        resolve=lambda name: set(),
        endpoint_of=lambda probe: "203.0.113.5",
    )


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


def test_waiting_server_under_the_same_probe_boot_is_a_single_outage(ctx):
    presence(ctx, "boot-1", IDLE)
    _, result = presence(ctx, "boot-1", SEEN)
    assert result.opened == []
    assert "single outage" in result.alarms[0].reason


def test_confirm_without_digest_is_refused_and_names_the_key(ctx):
    route = channel.Route("tor", "7402")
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
