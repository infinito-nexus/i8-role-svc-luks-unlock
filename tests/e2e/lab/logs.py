import re
from collections.abc import Iterator
from pathlib import Path

from tests.e2e.lab.machine import LabError, Machine
from tests.e2e.lab.site import Site

GONE = "[removed]"
SECRETS = (
    re.compile(r"-----BEGIN [A-Z ]+-----.*?-----END [A-Z ]+-----", re.DOTALL),
    re.compile(r"[A-Za-z0-9+/_-]{64,}={0,2}"),
    re.compile(r"[A-Za-z0-9+/]{43}="),
    re.compile(r"descriptor:x25519:[A-Z2-7]+"),
    re.compile(r'(?<="d")(\s*:\s*)"[^"]+"'),
)
SHOW = (
    "journalctl --boot=all --no-pager --output=short-precise",
    "systemctl --no-pager --failed",
    "systemctl --no-pager list-timers",
    "ss --listening --tcp --udp --numeric --processes",
    "nft list ruleset",
    "wg show all endpoints",
    "ip -o address",
)


def clean(text: str) -> str:
    for secret in SECRETS:
        text = secret.sub(GONE, text)
    return text


def _asked(machine: Machine) -> str:
    script = "\n".join(f"echo '$ {command}'\n{command} 2>&1" for command in SHOW)
    try:
        if machine.process is None:
            machine.start()
            machine.wait()
        done = machine.attempt(script)
        return done.stdout + done.stderr
    except LabError as exc:
        return str(exc)


def _written(site: Site) -> Iterator[tuple[str, str]]:
    for name, machine in site.machines.items():
        for source in machine.folder.glob("*.log"):
            yield f"{name}-{source.name}", source.read_text(errors="replace")
    for source in site.deploy.folder.glob("*.log"):
        yield source.name, source.read_text()
    for name, machine in site.machines.items():
        yield f"{name}.log", _asked(machine)


def keep(site: Site, folder: Path) -> None:
    folder.mkdir(parents=True, exist_ok=True)
    for name, text in _written(site):
        (folder / name).write_text(clean(text))
