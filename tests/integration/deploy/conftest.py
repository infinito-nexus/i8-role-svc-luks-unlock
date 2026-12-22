import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from tests.integration.render import REPO

STUB = Path(__file__).with_name("systemctl.sh")
PATHS = ("ETC", "LIB", "STATE", "SYSTEMD", "TOR", "TOR_CLIENT")


class Deploy:
    def __init__(self, root: Path, raw: dict):
        self.root, self.raw = root, raw
        self.log = root / "systemctl.log"
        self.variables = {"LUKS_UNLOCK_TOR_USER": "root"}
        for name in PATHS:
            path = root / name.lower()
            path.mkdir()
            self.variables[f"LUKS_UNLOCK_{name}_DIR"] = str(path)
        (root / "bin").mkdir()
        (root / "bin" / "systemctl").symlink_to(STUB)

    def path(self, name: str) -> Path:
        return Path(self.variables[f"LUKS_UNLOCK_{name}_DIR"])

    def units(self, *names: str) -> None:
        for name in names:
            (self.path("SYSTEMD") / name).touch()

    def run(self, tasks: str, **task_vars) -> list[str]:
        self.log.write_text("")
        settings = "{{ LUKS_UNLOCK_SETTINGS_RAW | luks_unlock_settings }}"
        play = {
            "hosts": "localhost",
            "connection": "local",
            "vars_files": [str(REPO / "vars" / "main.yml")],
            "vars": {"luks_unlock_settings": settings, "luks_unlock_lost": []},
            "tasks": [{"include_tasks": str(REPO / "tasks" / tasks)}],
        }
        playbook = self.root / "play.yml"
        playbook.write_text(json.dumps([play]))
        extra = self.variables | {"LUKS_UNLOCK_SETTINGS_RAW": self.raw} | task_vars
        self._play(["--extra-vars", json.dumps(extra), str(playbook)])
        return self.log.read_text().splitlines()

    def _play(self, argv: list[str]) -> None:
        command = [sys.executable, "-m", "ansible", "playbook", *argv]
        environment = os.environ | {
            "PATH": f"{self.root / 'bin'}:{os.environ['PATH']}",
            "SYSTEMCTL_LOG": str(self.log),
            "ANSIBLE_FILTER_PLUGINS": str(REPO / "filter_plugins"),
            "ANSIBLE_LOCALHOST_WARNING": "False",
        }
        subprocess.run(command, env=environment, check=True, cwd=self.root)


@pytest.fixture
def deploy(needs, raw, tmp_path):
    needs()
    return Deploy(tmp_path, raw)
