import re
import subprocess
from dataclasses import dataclass

FOLLOW_ARGV = [
    "journalctl",
    "--follow",
    "--lines=0",
    "--output=json",
    "_TRANSPORT=kernel",
    "+",
    "SYSLOG_IDENTIFIER=tangd",
]
TANG_UNIT = re.compile(r"luks-unlock-tang-(?P<server>[a-z0-9-]+)@[^ ]*\.service")
SERVED = re.compile(r"\bPOST /rec/\S+ => 200\b")
REFUSED = re.compile(r"\bluks-unlock-refused-(?P<server>[a-z0-9-]+): ")
SERVED_EVENT = "served"
REFUSED_EVENT = "refused"


@dataclass(frozen=True)
class Event:
    kind: str
    server: str


def classify(unit: str, message: str) -> Event | None:
    refused = REFUSED.search(message)
    if refused is not None:
        return Event(REFUSED_EVENT, refused.group("server"))
    tang = TANG_UNIT.fullmatch(unit)
    if tang is not None and SERVED.search(message):
        return Event(SERVED_EVENT, tang.group("server"))
    return None


def log_prefix(server: str) -> str:
    return f"luks-unlock-refused-{server}: "


def follow() -> subprocess.Popen:
    return subprocess.Popen(FOLLOW_ARGV, stdout=subprocess.PIPE, bufsize=0)
