from luks_unlock.deploy import firewall


def test_each_server_peer_reaches_only_its_own_tang_port(settings):
    ruleset = firewall.rules(settings)
    alpha = next(entry for entry in ruleset["servers"] if entry["name"] == "alpha")
    ports = {peer["address"]: peer["port"] for peer in alpha["peers"]}
    assert ports == {"10.77.1.10": 7501, "10.77.2.10": 7400}


def test_probe_reaches_only_its_site_ports_and_the_watcher(settings):
    (probe,) = firewall.rules(settings)["probes"]
    assert probe == {"address": "10.77.3.1", "ports": [7400, 7501, 7502]}


def test_only_the_tang_port_behind_an_onion_is_kept_for_tor(settings):
    servers = firewall.rules(settings)["servers"]
    kept = {entry["tang_port"]: entry["onion"] for entry in servers}
    assert kept == {7501: False, 7502: True}


def test_relay_window_opens_only_the_probe_tunnel_path(settings):
    assert firewall.element(settings, "alpha", "relay") == "{ 10.77.3.1 . 7501 }"


def test_direct_window_opens_only_the_server_peer_path(settings):
    assert firewall.element(settings, "alpha", "direct") == "{ 10.77.1.10 . 7501 }"


def test_direct_tor_window_opens_the_local_onion_forward(settings):
    assert firewall.element(settings, "beta", "direct") == "{ 10.77.0.1 . 7502 }"
