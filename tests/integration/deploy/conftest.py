import json
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

from tests.integration.render import REPO

STUBS = Path(__file__).parent / "stubs"
FOLDERS = ("ETC", "LIB", "STATE", "STARTED", "SYSTEMD", "TOR", "TOR_CLIENT")
UNREACHABLE = {
    "ansible_connection": "ssh",
    "ansible_host": "127.0.0.1",
    "ansible_port": 1,
}
PROGRAMS = ("systemctl", "usermod")


def _local(python: str) -> dict:
    return {"ansible_connection": "local", "ansible_python_interpreter": python}


class Deploy:
    def __init__(self, root: Path, raw: dict):
        self.root, self.raw, self.role = root, raw, REPO
        self.log = root / "systemctl.log"
        self.lost: list[str] = []
        self.exported: list[str] = []
        self.offline: list[str] = []
        self.hostile: list[str] = []
        self.broken = self.revoked = self.complaint = ""
        self.changes = 0
        self.check = False
        self.variables = {
            "LUKS_UNLOCK_TOR_USER": "root",
            "LUKS_UNLOCK_CLI": str(STUBS / "cli.sh"),
            "LUKS_UNLOCK_UNIT_STARTED": str(REPO / "files" / "unit-started.sh"),
            "LUKS_UNLOCK_TANGD": "/usr/libexec/tangd",
        }
        for name in FOLDERS:
            (root / name.lower()).mkdir()
            self.variables[f"LUKS_UNLOCK_{name}_DIR"] = str(root / name.lower())
        (root / "bin").mkdir()
        (root / "starts").mkdir()
        for name in PROGRAMS:
            (root / "bin" / name).symlink_to(STUBS / f"{name}.sh")

    def write(self, name: str, text: str = "") -> None:
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)

    def run(self, host: str, tasks: str, fails: str | bool = "", **task_vars) -> set:
        self.write("systemctl.log")
        settings = "{{ LUKS_UNLOCK_SETTINGS_RAW | luks_unlock_settings }}"
        role = {"name": str(self.role), "tasks_from": tasks}
        play = {
            "hosts": host,
            "gather_facts": False,
            "vars": {"luks_unlock_settings": settings, "luks_unlock_lost": []},
            "tasks": [{"include_role": role}],
        }
        self.write("play.yml", json.dumps([play]))
        extra = self.variables | {"LUKS_UNLOCK_SETTINGS_RAW": self.raw} | task_vars
        self.write("extra.json", json.dumps(extra))
        self._play(fails)
        return set(self.log.read_text().splitlines())

    def _play(self, fails: str | bool) -> None:
        names = ["tang", *self.raw["servers"], *self.raw["probes"]]
        hosts = {name: _local(sys.executable) for name in names}
        hosts |= {name: _local(str(STUBS / "hostile.sh")) for name in self.hostile}
        hosts |= dict.fromkeys(self.offline, UNREACHABLE)
        self.write("hosts.json", json.dumps({"all": {"hosts": hosts}}))
        argv = ["-i", "hosts.json", "-e", "@extra.json", "play.yml"]
        argv += ["--check"] if self.check else []
        environment = os.environ | {
            "PATH": f"{self.root / 'bin'}:{os.environ['PATH']}",
            "SYSTEMCTL_LOG": str(self.log),
            "SYSTEMCTL_FAILS": str(fails),
            "STARTS": str(self.root / "starts"),
            "SYSTEMD_DIR": self.variables["LUKS_UNLOCK_SYSTEMD_DIR"],
            "LOST_SERVERS": json.dumps(self.lost),
            "CHANGED_SERVERS": json.dumps(self.exported),
            "UNANNOUNCED_SERVERS": json.dumps(dict.fromkeys(self.exported, "sha")),
            "EXPORT_COMPLAINT": self.complaint,
            "BROKEN_COMMAND": self.broken,
            "REVOKED_KEY": self.revoked,
            "INSTALLED": str(self.root / "installed"),
            "ANSIBLE_LIBRARY": str(STUBS),
            "ANSIBLE_PIPELINING": "True",
            "ANSIBLE_FILTER_PLUGINS": str(self.role / "filter_plugins"),
        }
        done = subprocess.run(
            [sys.executable, "-m", "ansible", "playbook", *argv],
            env=environment,
            check=False,
            cwd=self.root,
            stdout=subprocess.PIPE,
            text=True,
        )
        print(done.stdout)
        assert bool(done.returncode) == bool(fails)
        self.changes = sum(map(int, re.findall(r"changed=(\d+)", done.stdout)))


@pytest.fixture
def deploy(needs, raw, tmp_path):
    needs("nft")
    return Deploy(tmp_path, raw)
