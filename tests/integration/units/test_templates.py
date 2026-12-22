import os
import subprocess

import pytest
from luks_unlock.node import probe
from luks_unlock.watcher import protocol

from tests.integration.render import TEMPLATES, Role
from tests.integration.units import examples

HOSTS = {"tang": examples.key_host, "probe": examples.probe, "server": examples.server}
UNIT_SUFFIXES = (".service", ".socket", ".timer")

WANTED_BY = {
    ".socket": "sockets.target",
    ".timer": "timers.target",
    ".service": "multi-user.target",
}


def write(files, directory):
    directory.mkdir()
    for name, text in files.items():
        (directory / name).write_text(text)
    return [directory / name for name in files if name.endswith(UNIT_SUFFIXES)]


def enable(units):
    for unit in units:
        if "[Install]" in unit.read_text():
            wants = unit.parent / f"{WANTED_BY[unit.suffix]}.wants"
            wants.mkdir(exist_ok=True)
            (wants / unit.name).symlink_to(unit)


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
    units = write(files, tmp_path / host)
    assert verify(units, tmp_path / host) == (0, [])


@pytest.mark.parametrize("host", HOSTS)
def test_a_boot_starts_every_enabled_unit(raw, tmp_path, needs, host):
    needs("systemd-analyze")
    files = HOSTS[host](raw, **examples.programs(tmp_path))
    enable(write(files, tmp_path / host))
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


def test_nft_accepts_the_firewall(raw, tmp_path, needs):
    needs("nft", "unshare")
    path = tmp_path / "nftables.conf"
    path.write_text(examples.key_host(raw)["nftables.conf"])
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


def test_the_role_reads_its_own_json_files(raw, tmp_path):
    target, config = tmp_path / "target.json", tmp_path / "probe.json"
    target.write_text(examples.server(raw)["watcher-target.json"])
    config.write_text(examples.probe(raw)["probe.json"])
    assert protocol.load_target(target).socks_port == 9063
    addresses = [entry["lan_address"] for entry in probe.load_config(config)]
    assert addresses == ["192.168.1.10", "192.168.1.11"]
