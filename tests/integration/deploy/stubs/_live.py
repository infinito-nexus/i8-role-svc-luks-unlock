import os
import signal
import sys
from pathlib import Path

from luks_unlock import cli, runner

from tests.unit.conftest import FakeRunner


def deploy_processes() -> list[int]:
    found, pid = [], os.getppid()
    while pid not in (1, int(os.environ["TEST_PID"])):
        if b"play.yml" in Path(f"/proc/{pid}/cmdline").read_bytes().split(b"\0"):
            found.append(pid)
        status = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8")
        pid = int(status.rpartition(")")[2].split()[1])
    return found


def main() -> int:
    runner.run = FakeRunner()
    code = cli.main(sys.argv[1:])
    if sys.argv[1] == os.environ["CUT_AFTER"]:
        for pid in reversed(deploy_processes()):
            os.kill(pid, signal.SIGKILL)
    return code


if __name__ == "__main__":
    sys.exit(main())
