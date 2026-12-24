import json
import os
import re
import shlex
import shutil
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

from tests.e2e.lab.machine import Machine

ROLE = "svc-luks-unlock"
REPO = Path(__file__).resolve().parents[3]
FOLDERS = ("files", "filter_plugins", "meta", "tasks", "templates", "vars")
TASK = re.compile(r"^TASK \[(?:[^\]]* : )?(?P<name>.*)\] \**$")
CHANGED = re.compile(r"^changed: \[(?P<host>[a-z]+)")


@dataclass(frozen=True)
class Outcome:
    code: int
    text: str

    def changed(self) -> set[tuple[str, str]]:
        found, task = set(), ""
        for line in self.text.splitlines():
            heading, host = TASK.match(line), CHANGED.match(line)
            task = heading["name"] if heading else task
            if host:
                found.add((host["host"], task))
        return found

    def errors(self) -> str:
        words = ("fatal: ", "[ERROR]: ", "failed: ")
        lines = self.text.splitlines()
        return "\n".join(line for line in lines if line.startswith(words))


@dataclass
class Deploy:
    folder: Path
    core: Path
    machines: dict[str, Machine]
    raw: dict
    runs: int = 0

    def prepare(self) -> None:
        self.folder.mkdir()
        role = self.core / "roles" / ROLE
        for name in FOLDERS:
            shutil.copytree(REPO / name, role / name)
        play = {"hosts": "all", "roles": [ROLE]}
        (self.folder / "play.yml").write_text(json.dumps([play]))

    def _host(self, machine: Machine) -> dict:
        return {
            "ansible_host": "127.0.0.1",
            "ansible_port": machine.port,
            "ansible_user": "root",
            "ansible_ssh_common_args": shlex.join(machine.options()),
            "ansible_python_interpreter": "/usr/bin/python3",
        }

    def _inventory(self) -> None:
        hosts = {name: self._host(machine) for name, machine in self.machines.items()}
        services = {"services": {"luks-unlock": self.raw}}
        variables = {"applications": {ROLE: services}}
        inventory = {"all": {"hosts": hosts, "vars": variables}}
        (self.folder / "hosts.json").write_text(json.dumps(inventory))

    def _environment(self) -> dict:
        plugins = self.core / "plugins"
        return os.environ | {
            "PYTHONPATH": str(self.core),
            "ANSIBLE_ROLES_PATH": str(self.core / "roles"),
            "ANSIBLE_ACTION_PLUGINS": str(plugins / "action"),
            "ANSIBLE_LOOKUP_PLUGINS": str(plugins / "lookup"),
            "ANSIBLE_INJECT_FACT_VARS": "False",
            "ANSIBLE_PIPELINING": "True",
            "ANSIBLE_NOCOLOR": "True",
            "ANSIBLE_SSH_CONTROL_PATH_DIR": str(self.folder / "cp"),
        }

    def run(self, *options: str) -> Outcome:
        self._inventory()
        self.runs += 1
        log = self.folder / f"ansible-{self.runs}.log"
        argv = [sys.executable, "-m", "ansible", "playbook", "-i", "hosts.json"]
        with log.open("w") as sink:
            done = subprocess.run(
                [*argv, *options, "play.yml"],
                cwd=self.folder,
                env=self._environment(),
                stdout=sink,
                stderr=subprocess.STDOUT,
                check=False,
            )
        return Outcome(done.returncode, log.read_text())
