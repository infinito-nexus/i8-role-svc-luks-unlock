import json

import pytest
from luks_unlock.errors import LuksUnlockError
from luks_unlock.node import probe

SERVERS = [
    {"lan_address": "192.168.1.10", "key_type": "ssh-ed25519"},
    {"lan_address": "192.168.1.11", "key_type": "ssh-ed25519"},
]
ANSWERS = {
    ("ssh-keyscan", "192.168.1.10"): "# 192.168.1.10:22 SSH-2.0-dropbear\n"
    "192.168.1.10 ssh-ed25519 AAAAalpha\n",
    (
        "ip",
        "192.168.1.10",
    ): "192.168.1.10 dev eth0 lladdr AA:BB:CC:DD:EE:01 REACHABLE\n",
}


def look(argv):
    key = (argv[0], argv[-1])
    return {key: "", **ANSWERS}[key]


def test_report_lists_every_site_server_with_what_answered(tmp_path):
    (tmp_path / "boot_id").write_text("abc-123\n")
    (tmp_path / "uptime").write_text("4711.25 9000.00\n")
    payload = probe.report(look, SERVERS, tmp_path / "boot_id", tmp_path / "uptime")
    assert payload == {
        "boot_id": "abc-123",
        "uptime_seconds": 4711,
        "servers": {
            "192.168.1.10": {
                "host_key": "ssh-ed25519 AAAAalpha",
                "mac": "aa:bb:cc:dd:ee:01",
            },
            "192.168.1.11": None,
        },
    }


def test_answer_without_neighbour_entry_reports_no_mac():
    answers = {("ssh-keyscan", "192.168.1.10"): "192.168.1.10 ssh-ed25519 AAAAx\n"}

    def keyscan_only(argv):
        key = (argv[0], argv[-1])
        return {key: "", **answers}[key]

    assert probe.observe(keyscan_only, SERVERS[0]) == {
        "host_key": "ssh-ed25519 AAAAx",
        "mac": "",
    }


def test_config_missing_key_type_names_it(tmp_path):
    path = tmp_path / "probe.json"
    path.write_text(json.dumps({"servers": [{"lan_address": "192.168.1.10"}]}))
    with pytest.raises(LuksUnlockError, match="key_type"):
        probe.load_config(path)
