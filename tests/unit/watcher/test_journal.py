import errno
import json
import re
import selectors
import subprocess
import sys
import time
from functools import partial

import pytest
from luks_unlock.policy import window
from luks_unlock.watcher import daemon, journal, state

AT = 1790000000.5
UNIT = "luks-unlock-tang-alpha@3-10.77.0.1:7501-10.77.3.1:40312.service"
SERVED = "10.77.3.1 POST /rec/abc123 => 200 (src/tangd.c:168)"
ALPHA, BETA, UNKNOWN = (
    f"{journal.log_prefix(name)}IN=wg-luks SRC=10.77.1.11"
    for name in ("alpha", "beta", "gamma")
)
JOURNAL = """
import json, sys
from pathlib import Path

lines = [json.loads(line) for line in Path(sys.argv[1]).read_text().splitlines()]
options = sys.argv[2:]
if "--boot" in options:
    lines = [line for line in lines if line["_BOOT_ID"] == lines[-1]["_BOOT_ID"]]
for option in options:
    name, _, value = option.partition("=")
    if name in ("--cursor", "--after-cursor"):
        lines = [line for line in lines if line["__CURSOR"] >= value]
        lines = lines[name == "--after-cursor" :]
matches = " ".join(option for option in options if not option.startswith("--"))
groups = [
    {tuple(match.split("=")) for match in group.split()} for group in matches.split("+")
]
lines = [line for line in lines if any(group <= line.items() for group in groups)]
print(*map(json.dumps, lines), sep="\\n")
"""


def entry(message, transport, **fields):
    return {
        "__CURSOR": "000",
        "__REALTIME_TIMESTAMP": f"{AT * 1_000_000:.0f}",
        "_BOOT_ID": "boot-1",
        "_TRANSPORT": transport,
        "MESSAGE": message,
        **fields,
    }


def raw_line(*parts, **fields):
    return json.dumps(entry(*parts, **fields)).encode()


@pytest.fixture(autouse=True)
def place(monkeypatch, tmp_path):
    monkeypatch.setattr(journal, "PLACE", tmp_path / "place")


@pytest.fixture
def follower():
    pipe = subprocess.PIPE
    with subprocess.Popen(["cat"], stdin=pipe, stdout=pipe, bufsize=0) as cat:
        yield journal.Follower(cat, b"")


def test_a_line_that_has_not_ended_yet_keeps_nobody_waiting(follower):
    follower.process.stdin.write(b"a\nb\nhalf")
    assert follower.lines() == [b"a", b"b"]
    follower.process.stdin.write(b" a line\n")
    assert follower.lines() == [b"half a line"]


def test_a_line_that_fails_does_not_take_the_next_one_with_it(ctx, runner, follower):
    ctx.state_path.write_text("not json", encoding="utf-8")
    lines = [raw_line(SERVED, "stdout", _SYSTEMD_UNIT=UNIT), raw_line(BETA, "kernel")]
    follower.process.stdin.write(b"\n".join([*lines, b""]))
    key = selectors.SelectorKey(follower.process.stdout, 0, 0, follower)
    daemon.on_ready(ctx, None, key, runner)
    told = [argv[-1] for argv in runner.commands("systemctl", "start")]
    served, damaged, refused = told
    assert "served-recovery-request" in served
    assert "every-window-closed" in damaged
    assert "on-a-closed-path-refused" in refused


class Watcher:
    def __init__(self, path, ctx, runner):
        self.path, self.ctx, self.runner = path, ctx, runner
        self.lines = []

    def log(self, boot, *messages):
        for message in messages:
            place = f"{len(self.lines):03}"
            fields = {"__CURSOR": place, "_BOOT_ID": boot}
            self.lines.append(json.dumps(entry(message, "kernel", **fields)))
        self.path.write_text("\n".join(self.lines))

    def alarms_of_one_run(self):
        before = len(self.runner.commands("systemctl", "start"))
        with journal.follow().process as process:
            for raw in process.stdout:
                daemon.journal_event(self.ctx, raw, self.runner)
        return len(self.runner.commands("systemctl", "start")) - before


@pytest.fixture
def watcher(ctx, runner, monkeypatch, tmp_path):
    path = tmp_path / "journal"
    program = [sys.executable, "-c", JOURNAL, str(path), *journal.FOLLOW[1:]]
    monkeypatch.setattr(journal, "FOLLOW", program)
    return Watcher(path, ctx, runner)


def test_lines_written_while_the_watcher_restarts_are_handled_once(watcher):
    watcher.log("boot-1", "eth0: link up", ALPHA)
    assert watcher.alarms_of_one_run() == 1
    watcher.log("boot-1", "eth0: link down", ALPHA, BETA, "eth0: link up")
    assert watcher.alarms_of_one_run() == 2
    assert watcher.alarms_of_one_run() == 0


def test_no_line_is_lost_when_the_last_handled_one_left_the_journal(watcher):
    watcher.log("boot-1", ALPHA)
    assert watcher.alarms_of_one_run() == 1
    watcher.log("boot-1", BETA)
    watcher.path.write_text(watcher.lines[-1])
    assert watcher.alarms_of_one_run() == 1


def test_first_start_after_a_boot_handles_the_lines_of_this_boot(watcher):
    watcher.log("boot-1", ALPHA, ALPHA)
    watcher.log("boot-2", "eth0: link up", BETA)
    assert watcher.alarms_of_one_run() == 1


def test_an_entry_that_only_uses_the_name_of_tang_is_not_even_read(watcher):
    name = {"SYSLOG_IDENTIFIER": "tangd"}
    tang = entry(SERVED, "stdout", _SYSTEMD_UNIT=UNIT, **name)
    other = entry("many megabytes", "journal", **name)
    watcher.path.write_text("\n".join(map(json.dumps, [other, tang])))
    with journal.follow().process as process:
        assert [json.loads(line) for line in process.stdout] == [tang]


def test_grace_starts_when_tang_answered_not_when_the_watcher_reads_it(ctx, runner):
    opened = window.Window("alpha", "direct", AT - 60, 600, 300, None)
    with state.locked(ctx.state_path) as data:
        data["windows"]["alpha"] = window.to_dict(opened)
    daemon.journal_event(ctx, raw_line(SERVED, "stdout", _SYSTEMD_UNIT=UNIT), runner)
    with state.locked(ctx.state_path) as data:
        assert data["windows"]["alpha"]["first_served_at"] == AT


def test_key_handed_out_while_the_state_cannot_be_read_ends_the_window(
    ctx, runner, monkeypatch
):
    opened = window.Window("alpha", "direct", time.time() - 10, 600, 5, None)
    with state.locked(ctx.state_path) as data:
        data["windows"]["alpha"] = window.to_dict(opened)
    daemon.reconcile(ctx, runner)
    assert runner.elements

    def out_of_files(*_given, **_named):
        raise OSError(errno.ENFILE, "Too many open files in system")

    line = raw_line(SERVED, "stdout", _SYSTEMD_UNIT=UNIT)
    handed_out = partial(daemon.journal_event, ctx, line, runner)
    with monkeypatch.context() as full:
        full.setattr(type(ctx.state_path), "open", out_of_files)
        daemon.guarded(ctx, runner, handed_out)
    daemon.reconcile(ctx, runner)
    assert runner.elements == set()


@pytest.mark.parametrize(
    "line",
    [
        b"not json",
        b"5",
        raw_line("eth0: link up", "kernel"),
        raw_line(UNKNOWN, "kernel"),
        raw_line(BETA, "syslog", _SYSTEMD_UNIT="session-1.scope"),
        raw_line(SERVED, "syslog"),
        raw_line(None, "kernel"),
        raw_line(None, "journal", _SYSTEMD_UNIT="session-1.scope"),
        raw_line(SERVED, "stdout", _SYSTEMD_UNIT="sshd.service"),
        raw_line(SERVED.replace("200", "404"), "stdout", _SYSTEMD_UNIT=UNIT),
        raw_line("10.77.3.1 GET /adv => 200 (x)", "stdout", _SYSTEMD_UNIT=UNIT),
        raw_line("GET //adv/abc => 200 (x)", "stdout", _SYSTEMD_UNIT=UNIT),
        raw_line("10.77.3.1 GET /version => 200 (x)", "stdout", _SYSTEMD_UNIT=UNIT),
    ],
)
def test_other_lines_change_nothing(ctx, runner, line):
    daemon.journal_event(ctx, line, runner)
    assert runner.calls == []


@pytest.mark.parametrize(
    "way", ["POST /rec/", "POST //rec//", "POST /rec-kem/", "(null) /rec/"]
)
def test_every_way_to_ask_tang_for_a_key_counts_as_served(way):
    line = entry(SERVED.replace("POST /rec/", way), "stdout", _SYSTEMD_UNIT=UNIT)
    event = journal.Event(journal.SERVED_EVENT, "alpha", None, AT)
    assert journal.classify(line) == event


@pytest.mark.parametrize("message", [None, [80, 79, 83, 84, 255]])
def test_an_answer_of_tang_that_journalctl_does_not_print_counts_as_served(message):
    line = entry(message, "stdout", _SYSTEMD_UNIT=UNIT)
    assert journal.classify(line).kind == journal.SERVED_EVENT


def test_refused_request_names_its_server_its_source_and_its_time():
    event = journal.Event(journal.REFUSED_EVENT, "beta", "10.77.1.11", AT)
    assert journal.classify(entry(BETA, "kernel")) == event


def test_transport_key_at_the_watcher_port_raises_an_alarm_of_its_own(watcher):
    watcher.log("boot-1", f"{journal.misuse_prefix('alpha')}IN=wg-luks SRC=10.77.1.10")
    assert watcher.alarms_of_one_run() == 1
    (told,) = watcher.runner.commands("systemctl", "start")
    assert "server=alpha" in told[-1]
    assert "transport-key-used-at-the-watcher-port-from-10.77.1.10" in told[-1]
    assert not re.search("recovery|refused|closed-path", told[-1])
