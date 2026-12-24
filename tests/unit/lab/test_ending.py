import os
import signal
import subprocess
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[3]
RUN = """
import os
import signal
import sys

import pytest
from tests.e2e.lab import logs, setup, tools


class Site:
    def stop(self):
        os.write(2, b"machines stopped")


number = int(sys.argv[1])
signal.signal(number, signal.Handlers[sys.argv[2]])
tools.missing = lambda _accel: []
setup.build = lambda *_given: Site()
setup.bring_up = lambda _site: os.kill(os.getpid(), number)
logs.keep = lambda _site, _folder: os.write(2, b"logs kept, ")
options = ["--machines", "kvm", "--logs", "logs", "-s"]
sys.exit(pytest.main(["tests/e2e/lost", *options]))
"""


def run(ending, handler):
    number = str(int(signal.Signals[ending]))
    done = subprocess.run(
        [sys.executable, "-c", RUN, number, handler],
        cwd=REPO,
        env=os.environ | {"PYTHONPATH": "files"},
        capture_output=True,
        text=True,
        check=False,
    )
    assert done.stderr == "logs kept, machines stopped"
    return done.returncode


@pytest.mark.parametrize("ending", ["SIGHUP", "SIGTERM"])
def test_run_that_is_ended_keeps_the_logs_and_stops_the_machines(ending):
    assert run(ending, "SIG_DFL") == pytest.ExitCode.INTERRUPTED


def test_run_below_nohup_goes_on_when_the_terminal_closes():
    assert run("SIGHUP", "SIG_IGN") == pytest.ExitCode.TESTS_FAILED
