import pytest
from luks_unlock import settings as settings_module
from luks_unlock.errors import LuksUnlockError
from luks_unlock.watcher import channel

WATCHER_ALPHA = channel.Route("wireguard", "10.77.2.10")
TRANSPORT_ALPHA = channel.Route("wireguard", "10.77.1.10")
ONION_BETA = channel.Route("tor", "beta")
PROBE_HOME = channel.Route("wireguard", "10.77.3.1")


@pytest.mark.parametrize("kind", channel.SERVER_KINDS)
def test_server_message_through_own_watcher_key_is_accepted(settings, kind):
    verdict = channel.authenticate(channel.senders(settings), WATCHER_ALPHA, kind)
    assert verdict.accepted
    assert verdict.sender == "alpha"


def test_onion_message_counts_for_that_onion_server_only(settings):
    verdict = channel.authenticate(channel.senders(settings), ONION_BETA, "confirm")
    assert verdict.sender == "beta"


@pytest.mark.parametrize(
    ("route", "kind"),
    [
        pytest.param(TRANSPORT_ALPHA, "reboot", id="reboot-via-transport-key"),
        pytest.param(TRANSPORT_ALPHA, "confirm", id="confirm-via-transport-key"),
        pytest.param(PROBE_HOME, "tamper", id="tamper-via-probe-key"),
        pytest.param(WATCHER_ALPHA, "presence", id="presence-via-server-watcher-key"),
        pytest.param(TRANSPORT_ALPHA, "presence", id="presence-via-transport-key"),
        pytest.param(channel.Route("wireguard", "10.77.9.9"), "reboot", id="unknown"),
        pytest.param(channel.Route("tor", "alpha"), "confirm", id="unknown-onion"),
        pytest.param(WATCHER_ALPHA, "open-sesame", id="unknown-kind"),
    ],
)
def test_message_through_any_other_route_is_refused(settings, route, kind):
    verdict = channel.authenticate(channel.senders(settings), route, kind)
    assert not verdict.accepted
    assert verdict.sender is None


def test_presence_through_probe_key_is_accepted(settings):
    verdict = channel.authenticate(channel.senders(settings), PROBE_HOME, "presence")
    assert verdict.accepted
    assert verdict.sender == "home"


def test_two_senders_on_one_route_are_refused(raw):
    raw["probes"]["home"]["tunnel_address"] = "10.77.2.10"
    with pytest.raises(LuksUnlockError, match=r"alpha.*10\.77\.2\.10"):
        channel.senders(settings_module.parse(raw))
