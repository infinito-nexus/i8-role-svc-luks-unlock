import pytest
from luks_unlock import settings as settings_module
from luks_unlock.deploy import wireguard
from luks_unlock.errors import LuksUnlockError


def peers_of(text):
    found = {}
    for block in text.split("[Peer]")[1:]:
        lines = dict(line.split(" = ", 1) for line in block.strip().splitlines())
        found[lines["PublicKey"]] = lines["AllowedIPs"]
    return found


def published(tmp_path):
    peers = tmp_path / "peers" / "alpha"
    peers.mkdir(parents=True)
    (peers / "transport.pub").write_text("TRANSPORT=\n")
    (peers / "watcher.pub").write_text("WATCHER=\n")
    return tmp_path


def test_each_peer_is_pinned_to_its_own_address(settings, tmp_path):
    text = wireguard.host_peers(settings, published(tmp_path), set())
    assert peers_of(text) == {
        "TRANSPORT=": "10.77.1.10/32",
        "WATCHER=": "10.77.2.10/32",
        settings.probes["home"].watcher_public_key: "10.77.3.1/32",
    }


def test_lost_server_loses_its_peers(settings, tmp_path):
    text = wireguard.host_peers(settings, published(tmp_path), {"alpha"})
    assert set(peers_of(text).values()) == {"10.77.3.1/32"}


@pytest.mark.parametrize("key", ["not known yet", "A" * 43 + "=", "C" * 41 + "A="])
def test_a_probe_without_a_real_key_leaves_the_tunnel_alone(raw, tmp_path, key):
    raw["probes"]["home"]["watcher_public_key"] = key
    with pytest.raises(LuksUnlockError, match=r"probes\.home\.watcher_public_key"):
        wireguard.host_peers(settings_module.parse(raw), published(tmp_path), set())


def test_missing_public_key_names_the_server(settings, tmp_path):
    with pytest.raises(LuksUnlockError, match="alpha"):
        wireguard.host_peers(settings, tmp_path, set())


def test_transport_config_reaches_only_the_tang_address(settings):
    text = wireguard.transport_config(settings, "alpha", "PRIV=", "TANG=")
    assert peers_of(text) == {"TANG=": "10.77.0.1/32"}
    assert "Address = 10.77.1.10/32" in text.splitlines()


@pytest.mark.parametrize(
    "endpoint",
    ["tang.example.org:51871", "198.51.100.7", "2001:db8::7:51871", "[198.51.100.7]:1"],
)
def test_endpoint_an_initramfs_cannot_dial_is_not_exported(raw, endpoint):
    raw["tang"]["endpoint"] = endpoint
    settings = settings_module.parse(raw)
    with pytest.raises(LuksUnlockError, match=r"tang\.endpoint .* of alpha dials"):
        wireguard.transport_config(settings, "alpha", "PRIV=", "TANG=")


def test_ipv6_endpoint_in_brackets_is_exported(raw):
    raw["tang"]["endpoint"] = "[2001:db8::7]:51871"
    settings = settings_module.parse(raw)
    text = wireguard.transport_config(settings, "alpha", "PRIV=", "TANG=")
    assert "Endpoint = [2001:db8::7]:51871" in text.splitlines()


def test_endpoints_map_public_keys_to_addresses():
    text = "AAA=\t203.0.113.5:51820\nBBB=\t(none)\nCCC=\t[2001:db8::1]:51820\n"
    assert wireguard.endpoints(text) == {"AAA=": "203.0.113.5", "CCC=": "2001:db8::1"}
