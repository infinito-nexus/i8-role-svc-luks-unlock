import os
import re
import subprocess
from pathlib import Path

import pytest
from luks_unlock.node import probe
from luks_unlock.watcher import protocol

from tests.integration.render import TEMPLATES, Role
from tests.integration.units import examples, unitfiles

HOSTS = {"tang": examples.key_host, "probe": examples.probe, "server": examples.server}


def verify(units, directory):
    done = subprocess.run(
        ["systemd-analyze", "verify", "--man=no", *map(str, units)],
        env=os.environ | {"SYSTEMD_UNIT_PATH": f"{directory}:/usr/lib/systemd/system"},
        capture_output=True,
        text=True,
        check=False,
    )
    return done.returncode, [ln for ln in done.stderr.splitlines() if "luks" in ln]


@pytest.mark.parametrize("host", HOSTS)
def test_systemd_accepts_every_unit(raw, tmp_path, needs, host):
    needs("systemd-analyze")
    files = HOSTS[host](raw, **examples.programs(tmp_path))
    units = unitfiles.write(files, tmp_path / host)
    assert verify(units, tmp_path / host) == (0, [])


@pytest.mark.parametrize("host", HOSTS)
def test_a_boot_starts_every_enabled_unit(raw, tmp_path, needs, host):
    needs("systemd-analyze")
    files = HOSTS[host](raw, **examples.programs(tmp_path))
    unitfiles.enable(unitfiles.write(files, tmp_path / host), tmp_path / host)
    assert verify(["multi-user.target"], tmp_path / host) == (0, [])


def test_every_template_has_an_example(raw, monkeypatch):
    seen = set()
    real = Role.render

    def recording(self, template, **task_vars):
        seen.add(template)
        return real(self, template, **task_vars)

    monkeypatch.setattr(Role, "render", recording)
    for build in HOSTS.values():
        build(raw)
    assert seen == {str(p.relative_to(TEMPLATES)) for p in TEMPLATES.rglob("*.j2")}


@pytest.mark.parametrize("host", ["tang", "probe"])
def test_nft_accepts_the_firewall(raw, tmp_path, needs, host):
    needs("nft", "unshare")
    path = tmp_path / "nftables.conf"
    path.write_text(HOSTS[host](raw, LUKS_UNLOCK_TOR_USER="nobody")["nftables.conf"])
    argv = ["unshare", "--net", "nft", "--check", "--file", str(path)]
    subprocess.run(argv, check=True)


@pytest.mark.parametrize("host", ["tang", "server"])
def test_tor_accepts_the_torrc(raw, tmp_path, needs, host):
    needs("tor")
    tmp_path.chmod(0o700)
    (tmp_path / "onion_auth").mkdir(mode=0o700)
    folders = {
        "LUKS_UNLOCK_TOR_DIR": str(tmp_path),
        "LUKS_UNLOCK_TOR_CLIENT_DIR": str(tmp_path),
    }
    path = tmp_path / "torrc"
    path.write_text(HOSTS[host](raw, **folders)["torrc"])
    subprocess.run(["tor", "--verify-config", "-f", str(path)], check=True)


def test_every_watcher_onion_leads_to_the_socket_of_its_own_server(raw):
    other = {"tang_port": 7503, "lan_address": "192.168.1.12"}
    raw["servers"]["gamma"] = raw["servers"]["beta"] | other
    files = examples.key_host(raw)
    onions = re.findall(
        r"-(\w+)-watcher\nHiddenServicePort \d+ unix:(\S+)", files["torrc"]
    )
    assert [(name, Path(file).name) for name, file in onions] == [
        ("beta", "beta"),
        ("gamma", "gamma"),
    ]
    held = re.findall(r"ListenStream=(/\S+)", files["luks-unlock-watcher.socket"])
    assert held == [file for _, file in onions]


def test_every_tang_onion_leads_to_the_instance_of_its_own_server(raw):
    other = {"tang_port": 7503, "lan_address": "192.168.1.12"}
    raw["servers"]["gamma"] = raw["servers"]["beta"] | other
    files = examples.key_host(raw)
    onions = re.findall(r"-(\w+)-tang\nHiddenServicePort (\d+) (\S+)\n", files["torrc"])
    assert onions == [
        ("beta", "7502", "10.77.0.1:7502"),
        ("gamma", "7503", "10.77.0.1:7503"),
    ]
    for name, _, target in onions:
        listens = files[f"luks-unlock-tang-{name}.socket"].splitlines()
        assert [line for line in listens if line.startswith("Listen")] == [
            f"ListenStream={target}"
        ]


def test_the_role_reads_its_own_json_files(raw, tmp_path):
    target, config = tmp_path / "target.json", tmp_path / "probe.json"
    server = examples.server(raw)
    target.write_text(server["watcher-target.json"])
    config.write_text(examples.probe(raw)["probe.json"])
    socket = protocol.load_target(target).socks
    assert f"SocksPort unix:{socket}" in server["torrc"].splitlines()
    addresses = [entry["lan_address"] for entry in probe.load_config(config)]
    assert addresses == ["192.168.1.10", "192.168.1.11"]
