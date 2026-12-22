import copy

import luks_unlock_filters
import pytest
from ansible.errors import AnsibleFilterError


def test_missing_setting_fails_the_deploy_naming_the_key(raw):
    del raw["probes"]["home"]["endpoint"]
    with pytest.raises(AnsibleFilterError, match=r"probes\.home\.endpoint"):
        luks_unlock_filters.luks_unlock_settings(raw)


@pytest.mark.parametrize(
    ("section", "key", "value", "named"),
    [
        (("servers", "alpha", "wireguard"), "watcher_address", "10.77.1.10", "alpha"),
        (("probes", "home"), "tunnel_address", "10.77.2.10", "home"),
        (("servers", "beta"), "tang_port", 7400, "beta"),
        (("servers", "beta"), "tang_port", 70000, "beta.tang_port"),
        (("servers", "beta", "tor"), "watcher_port", 70000, "tor.watcher_port"),
        (("tang",), "watcher_port", 65536, "tang.watcher_port"),
        (("tang",), "wireguard_port", 65536, "tang.wireguard_port"),
    ],
)
def test_value_the_watcher_could_not_start_with_fails_the_deploy(
    raw, section, key, value, named
):
    parent = raw
    for part in section:
        parent = parent[part]
    parent[key] = value
    with pytest.raises(AnsibleFilterError, match=named):
        luks_unlock_filters.luks_unlock_settings(raw)


def test_two_onion_servers_on_one_local_port_fail_the_deploy(raw):
    second = copy.deepcopy(raw["servers"]["beta"]) | {"tang_port": 7503}
    raw["servers"]["gamma"] = second
    with pytest.raises(AnsibleFilterError, match=r"gamma.*beta.*7402"):
        luks_unlock_filters.luks_unlock_settings(raw)


def test_validated_settings_reach_the_templates(raw):
    parsed = luks_unlock_filters.luks_unlock_settings(raw)
    assert parsed["servers"]["alpha"]["mac"] == "aa:bb:cc:dd:ee:01"
