import json

import pytest
from luks_unlock import settings as settings_module
from luks_unlock.deploy import transport
from luks_unlock.errors import LuksUnlockError

WG = {"config": "[Interface]\nPrivateKey = x\n"}


def test_config_carries_relay_and_timing_of_the_server(settings):
    document = json.loads(transport.build(settings, "alpha", WG))
    assert document["relay_address"] == "192.168.1.2"
    assert document["window_minutes"] == 10
    assert document["grace_minutes"] == 5
    assert document["retry_seconds"] == 60
    assert document["wireguard"] == WG


def test_section_must_match_the_transport(settings):
    with pytest.raises(LuksUnlockError, match="beta"):
        transport.build(settings, "beta", WG)


def test_changed_retry_changes_the_recorded_sha256(raw, settings):
    first = transport.record(settings, "alpha", transport.build(settings, "alpha", WG))
    raw["servers"]["alpha"]["retry_seconds"] = 30
    changed = settings_module.parse(raw)
    second = transport.record(changed, "alpha", transport.build(changed, "alpha", WG))
    assert first.sha256 != second.sha256
    assert second.retry_seconds == 30
