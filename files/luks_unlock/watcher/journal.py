import os
import re
import subprocess
from dataclasses import dataclass
from pathlib import Path

from luks_unlock import storage

FOLLOW = [
    "journalctl",
    "--boot",
    "--follow",
    "--no-tail",
    "--output=json",
    "--output-fields=MESSAGE,_SYSTEMD_UNIT,_TRANSPORT",
]
# Exception: any account can write an entry of many megabytes under the name tangd, but
# not over stdout, where one line ends after 48 KiB.
TANG = ["_TRANSPORT=stdout", "SYSLOG_IDENTIFIER=tangd"]
MATCH = ["_TRANSPORT=kernel", "+", *TANG]
PLACE = Path("/run/luks-unlock-journal.cursor")
TANG_UNIT = re.compile(r"luks-unlock-tang-(?P<server>[a-z0-9-]+)@[^ ]*\.service")
# Exception: Tang takes the method DESCRIBE for a POST and logs it as (null), and it
# answers /rec/, //rec// and /rec-kem/ with a key. Only these two answers hold none.
SERVED = re.compile(r"(?!(\S+ )?GET /+(adv|version)\b).* => 200\b")
SERVED_EVENT = "served"
REFUSED_EVENT = "refused"
MISUSED_EVENT = "misused"
LOGGED = re.compile(
    rf"\bluks-unlock-(?P<kind>{REFUSED_EVENT}|{MISUSED_EVENT})"
    r"-(?P<server>[a-z0-9-]+): .*?\bSRC=(?P<source>\S+)"
)
CHUNK_BYTES = 4096


@dataclass(frozen=True)
class Event:
    kind: str
    server: str
    source: str | None
    at: float


@dataclass
class Follower:
    process: subprocess.Popen
    rest: bytes

    def lines(self) -> list[bytes]:
        found = self.rest + os.read(self.process.stdout.fileno(), CHUNK_BYTES)
        *ended, self.rest = found.split(b"\n")
        return ended


def classify(entry: dict) -> Event | None:
    message = entry["MESSAGE"]
    at = int(entry["__REALTIME_TIMESTAMP"]) / 1_000_000
    if entry["_TRANSPORT"] == "kernel":
        found = LOGGED.search(str(message))
        return Event(*found.group("kind", "server", "source"), at) if found else None
    if "_SYSTEMD_UNIT" not in entry:
        return None
    found = TANG_UNIT.fullmatch(entry["_SYSTEMD_UNIT"])
    # Exception: journalctl prints no message over 4096 bytes, and Tang answers paths of
    # that length. --all would print it, but also a line of any size from any account.
    if not found or (isinstance(message, str) and not SERVED.match(message)):
        return None
    return Event(SERVED_EVENT, found.group("server"), None, at)


def log_prefix(server: str) -> str:
    return f"luks-unlock-{REFUSED_EVENT}-{server}: "


def misuse_prefix(server: str) -> str:
    return f"luks-unlock-{MISUSED_EVENT}-{server}: "


def follow() -> Follower:
    # Exception: once the journal has dropped the remembered line, --after-cursor skips
    # the next one too, so start at the remembered line and leave it out by its cursor.
    start = [f"--cursor={PLACE.read_text()}"] if PLACE.exists() else []
    argv = [*FOLLOW, *start, *MATCH]
    return Follower(subprocess.Popen(argv, stdout=subprocess.PIPE), b"")


def handled(entry: dict) -> bool:
    return PLACE.exists() and PLACE.read_text() == entry["__CURSOR"]


def remember(entry: dict) -> None:
    storage.save(PLACE, entry["__CURSOR"].encode(), storage.PRIVATE)
