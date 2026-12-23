import subprocess
from pathlib import Path

import pytest

FILES = Path(__file__).resolve().parents[2] / "files"


@pytest.mark.parametrize("script", ["luks-unlock.sh", "watcher-send.sh"])
def test_command_runs_nothing_from_the_current_folder(tmp_path, script):
    (tmp_path / "luks_unlock").mkdir()
    (tmp_path / "luks_unlock" / "cli.py").write_text("print('planted')\n")
    done = subprocess.run(
        ["sh", str(FILES / script), "no-such-command"],
        cwd=tmp_path,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        check=False,
    )
    assert done.returncode != 0
    assert "planted" not in done.stdout
