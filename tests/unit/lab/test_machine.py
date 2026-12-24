import os
import subprocess
import time

import pytest

from tests.e2e.lab import machine

BLOCKS = "#!/bin/sh\nexec sleep 30\n"
HOSTS = {
    "a program of the seed that never ends": {"cloud-init": BLOCKS},
    "a boot that never settles": {"cloud-init": "#!/bin/sh\n", "systemctl": BLOCKS},
}


@pytest.fixture
def started(tmp_path, monkeypatch):
    monkeypatch.setitem(machine.PATIENCE, "kvm", 0.01)
    monkeypatch.setenv("PATH", f"{tmp_path}:{os.environ['PATH']}")
    found = machine.Machine("server", tmp_path, tmp_path, "kvm", {}, {})
    found.process = subprocess.Popen(["sleep", "30"])
    yield found
    found.cut()


@pytest.mark.parametrize("programs", HOSTS.values(), ids=HOSTS.keys())
def test_machine_that_answers_but_does_not_finish_its_boot_is_given_up(
    started, tmp_path, programs
):
    runs_here = '#!/bin/sh\nfor last; do :; done\nexec sh -c "$last"\n'
    for name, text in {"ssh": runs_here, **programs}.items():
        (tmp_path / name).write_text(text)
        (tmp_path / name).chmod(0o755)
    begun = time.monotonic()
    with pytest.raises(machine.LabError, match="waited too long until it had booted"):
        started.wait()
    assert time.monotonic() - begun < 10
