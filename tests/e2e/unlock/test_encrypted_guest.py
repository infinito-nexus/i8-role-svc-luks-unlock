import secrets
import time
from functools import partial

import pytest

from tests.e2e.lab import pins, setup
from tests.e2e.lab.inventory import DIRECT_PATH, LAN, RELAY_PATH, SERVER, TUNNEL

ROOT = "findmnt --noheadings --output SOURCE /"
VAULT = "/dev/mapper/vault\n"
OPENED = "cryptsetup: vault: set up successfully"
REPORTS = "systemctl start luks-unlock-probe-report.service"
TANG_SOCKET = f"luks-unlock-tang-{SERVER}.socket"
CLOSED_PATH = (
    f"recovery request from {TUNNEL} on a closed path refused; "
    "further ones to that port raise no alarm for an hour"
)
EXPECTED = {"announced planned reboot", CLOSED_PATH, "served recovery request"}


def waits(lab):
    ask = f"ssh-keyscan -T 5 -t ed25519 {LAN[SERVER]} 2>&1 | grep --quiet dropbear"
    return lab.probe.attempt(ask).returncode == 0


@pytest.fixture(scope="module")
def guest(lab, tmp_path_factory):
    lab.close()
    lab.seen_running()
    lim = pins.lim(tmp_path_factory.mktemp("lim") / "checkout")
    setup.encrypt(lab, lim, secrets.token_hex(32))
    yield lab
    lab.server.cut()
    lab.server.encrypted = False
    lab.server.start()
    lab.server.wait()


def test_guest_stays_locked_after_an_outage_of_its_own(guest):
    mark, before = guest.mark(), len(guest.server.serial())
    guest.server.start()
    guest.alarm(mark, "single outage")
    guest.alarm(mark, "on a closed path refused")
    time.sleep(2 * guest.deploy.raw["servers"][SERVER]["retry_seconds"])
    assert guest.open_paths() == set()
    assert OPENED not in guest.server.serial()[before:]


def test_guest_unlocks_itself_through_the_probe_after_a_power_cut(guest):
    mark, before = guest.mark(), len(guest.server.serial())
    guest.probe.cut()
    guest.server.cut()
    guest.server.start()
    guest.probe.start()
    guest.probe.wait()
    guest.alarm(mark, "power cut with the server present")
    assert guest.open_paths() == {RELAY_PATH}
    guest.server.wait()
    guest.alarm(mark, "served recovery request")
    assert OPENED in guest.server.serial()[before:]
    assert guest.server.run(ROOT) == VAULT
    assert not [row for row in guest.alarms(mark) if "single outage" in row]


def test_guest_unlocks_itself_after_an_announced_restart(guest):
    guest.close()
    guest.keyhost.run(f"systemctl stop {TANG_SOCKET}")
    boot, mark = guest.server.boot_id(), guest.mark()
    guest.server.attempt("systemctl reboot")
    guest.alarm(mark, "announced planned reboot")
    assert guest.open_paths() == {DIRECT_PATH}
    guest.probe.until(partial(waits, guest), 120, "the server asked for its key")
    guest.probe.run(REPORTS)
    guest.keyhost.run(f"systemctl start {TANG_SOCKET}")
    guest.server.wait()
    guest.alarm(mark, "served recovery request")
    assert guest.server.boot_id() != boot
    assert guest.server.run(ROOT) == VAULT
    assert guest.reasons(mark) == EXPECTED
