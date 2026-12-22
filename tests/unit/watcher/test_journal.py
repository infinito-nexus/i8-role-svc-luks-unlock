import selectors
import sys

from luks_unlock.watcher import journal

TWO_LINES = (
    "import sys, time; print('a'); print('b'); sys.stdout.flush(); time.sleep(30)"
)


def test_follower_lines_stay_visible_to_the_selector(monkeypatch):
    monkeypatch.setattr(journal, "FOLLOW_ARGV", [sys.executable, "-c", TWO_LINES])
    follower = journal.follow()
    try:
        with selectors.DefaultSelector() as selector:
            selector.register(follower.stdout, selectors.EVENT_READ)
            assert selector.select(10)
            assert follower.stdout.readline() == b"a\n"
            assert selector.select(2)
            assert follower.stdout.readline() == b"b\n"
    finally:
        follower.kill()
        follower.wait()


UNIT = "luks-unlock-tang-alpha@3-10.77.0.1:7501-10.77.3.1:40312.service"


def test_served_recovery_request_names_its_server():
    event = journal.classify(
        UNIT, "10.77.3.1 POST /rec/abc123 => 200 (src/tangd.c:168)"
    )
    assert event == journal.Event(journal.SERVED_EVENT, "alpha")


def test_failed_recovery_is_no_served_request():
    assert journal.classify(UNIT, "10.77.3.1 POST /rec/abc123 => 404 (x)") is None


def test_advertisement_is_no_served_request():
    assert journal.classify(UNIT, "10.77.3.1 GET /adv => 200 (x)") is None


def test_other_units_are_ignored():
    line = "10.77.3.1 POST /rec/abc123 => 200 (x)"
    assert journal.classify("sshd.service", line) is None


def test_firewall_refusal_names_its_server():
    line = f"{journal.log_prefix('beta')}IN=wg-luks SRC=10.77.1.11 DPT=7502"
    assert journal.classify("kernel", line) == journal.Event(
        journal.REFUSED_EVENT, "beta"
    )
