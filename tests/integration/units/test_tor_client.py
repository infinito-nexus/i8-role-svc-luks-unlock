import socket
import stat
import subprocess
import sys
import time
from pathlib import Path

import pytest

from tests.integration.units import examples

SECONDS = 20
LATE_SOCKET = Path(__file__).with_name("_late_socket.py")
NO_PASSWORD_ASKED, NO_PASSWORD_NEEDED = b"\x05\x01\x00", b"\x05\x00"


def answers(path):
    with socket.socket(socket.AF_UNIX) as sock:
        return sock.connect_ex(str(path)) == 0


def wait_for(path):
    end = time.monotonic() + SECONDS
    while not answers(path) and time.monotonic() < end:
        time.sleep(0.2)


@pytest.fixture
def socks(raw, tmp_path, needs):
    needs("tor", "unshare")
    tmp_path.chmod(0o700)
    (tmp_path / "onion_auth").mkdir(mode=0o700)
    files = examples.server(raw, LUKS_UNLOCK_TOR_CLIENT_DIR=str(tmp_path))
    (tmp_path / "torrc").write_text(files["torrc"])
    argv = ["unshare", "--net", "tor", "-f", str(tmp_path / "torrc")]
    path = tmp_path / "socks"
    with subprocess.Popen(argv) as tor:
        wait_for(path)
        yield path
        tor.terminate()


def test_tor_client_of_a_server_answers_on_a_socket_closed_to_others(socks):
    assert stat.S_IMODE(socks.stat().st_mode) == 0o600
    with socket.socket(socket.AF_UNIX) as sock:
        sock.connect(str(socks))
        sock.sendall(NO_PASSWORD_ASKED)
        assert sock.recv(len(NO_PASSWORD_NEEDED)) == NO_PASSWORD_NEEDED


def test_socket_file_is_looked_at_only_once_its_owner_has_closed_it(tmp_path):
    path = tmp_path / "socks"
    with subprocess.Popen([sys.executable, str(LATE_SOCKET), str(path)]) as owner:
        wait_for(path)
        mode = stat.S_IMODE(path.stat().st_mode)
        owner.terminate()
    assert mode == 0o600
