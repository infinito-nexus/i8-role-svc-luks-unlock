import subprocess
from pathlib import Path

import pytest

FILES = Path(__file__).resolve().parents[2] / "files"
PREPARE = FILES.parent / "tests" / "e2e" / "prepare-runner.sh"
CURRENT = "/usr/lib/luks-unlock/current"


@pytest.mark.parametrize("argv", [[], ["--throwaway"]])
def test_only_a_runner_that_is_thrown_away_is_prepared(tmp_path, argv):
    reached = tmp_path / "apt-get"
    reached.write_text(f"#!/bin/sh\n: >{tmp_path / 'reached'}\nexit 7\n")
    reached.chmod(0o755)
    done = subprocess.run(
        ["/bin/sh", str(PREPARE), *argv],
        env={"PATH": str(tmp_path)},
        capture_output=True,
        text=True,
        check=False,
    )
    assert (tmp_path / "reached").exists() == bool(argv)
    assert ("thrown away" in done.stderr) == (not argv)
    assert done.returncode == (7 if argv else 1)


@pytest.mark.parametrize("name", ["luks-unlock.sh", "watcher-send.sh"])
def test_command_runs_nothing_from_the_current_folder(tmp_path, name):
    (tmp_path / "current").symlink_to(FILES)
    text = (FILES / name).read_text()
    script = tmp_path / name
    script.write_text(text.replace(CURRENT, str(tmp_path / "current")))
    (tmp_path / "luks_unlock").mkdir()
    (tmp_path / "luks_unlock" / "cli.py").write_text("print('planted')\n")
    done = subprocess.run(
        ["sh", str(script), "no-such-command"],
        cwd=tmp_path,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        check=False,
    )
    assert done.returncode != 0
    assert "invalid choice: 'no-such-command'" in done.stderr
    assert "planted" not in done.stdout
