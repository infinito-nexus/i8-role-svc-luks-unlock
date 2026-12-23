import subprocess
import sys
import time
from pathlib import Path

import pytest
from luks_unlock import runner
from luks_unlock.node import probe

HOST = "luks-lan-host"
SERVER = {"lan_address": "127.0.0.1", "key_type": "ssh-ed25519"}
INSIDE = ["ip", "netns", "exec", HOST]
KEYGEN = {
    "dropbear": ["dropbearkey", "-t", "ed25519", "-f"],
    "sshd": ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f"],
    "garbled": ["touch"],
}
SERVE = {
    "dropbear": ["dropbear", "-F", "-E", "-p", "22", "-r"],
    "sshd": ["/usr/sbin/sshd", "-D", "-e", "-f", "/dev/null", "-p", "22", "-h"],
    "garbled": [sys.executable, str(Path(__file__).with_name("garbled.py"))],
}


def look(argv):
    return runner.look([*INSIDE, *argv])


@pytest.fixture
def lan_host(needs):
    needs("ip", "dropbear", "dropbearkey", "/usr/sbin/sshd", "ssh-keyscan")
    subprocess.run(["ip", "netns", "add", HOST], check=True)
    subprocess.run([*INSIDE, "ip", "link", "set", "lo", "up"], check=True)
    yield HOST
    subprocess.run(["ip", "netns", "delete", HOST], check=True)


@pytest.fixture
def answering(request, lan_host, tmp_path):
    Path("/run/sshd").mkdir(exist_ok=True)
    key = str(tmp_path / "host_key")
    subprocess.run([*KEYGEN[request.param], key], check=True, capture_output=True)
    probing = [*INSIDE, "ssh-keyscan", "127.0.0.1"]
    deadline = time.monotonic() + 10
    with subprocess.Popen([*INSIDE, *SERVE[request.param], key]) as server:
        try:
            while not subprocess.run(probing, capture_output=True, check=False).stderr:
                assert time.monotonic() < deadline
            yield request.param
        finally:
            server.terminate()


@pytest.mark.parametrize("answering", ["dropbear"], indirect=True)
def test_a_waiting_initramfs_is_seen(answering):
    assert probe.observe(look, SERVER)["host_key"].startswith("ssh-ed25519 AAAA")


@pytest.mark.parametrize("answering", ["sshd"], indirect=True)
def test_a_running_server_is_not_waiting(answering):
    assert probe.observe(look, SERVER) is None


@pytest.mark.parametrize("answering", ["garbled"], indirect=True)
def test_a_garbled_banner_does_not_stop_the_probe(answering):
    assert probe.observe(look, SERVER) is None


def test_a_server_without_power_is_not_waiting(lan_host):
    assert probe.observe(look, SERVER) is None
