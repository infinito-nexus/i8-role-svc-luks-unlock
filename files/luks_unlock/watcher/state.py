import fcntl
import json
import os
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

from luks_unlock.errors import LuksUnlockError
from luks_unlock.settings import Settings

SECTIONS = ("lost", "windows", "opened", "history", "clear")


def empty() -> dict:
    return {section: {} for section in SECTIONS}


def _validate(path: Path, data: object) -> dict:
    if not isinstance(data, dict):
        raise LuksUnlockError(f"State file {path} must hold a JSON object.")
    missing = [section for section in SECTIONS if section not in data]
    if missing:
        raise LuksUnlockError(f"State file {path} lacks section(s) {missing}.")
    return data


def init(path: Path) -> bool:
    try:
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        return False
    with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
        json.dump(empty(), handle)
    return True


@contextmanager
def locked(path: Path) -> Iterator[dict]:
    try:
        handle = path.open("r+", encoding="utf-8")
    except OSError as exc:
        raise LuksUnlockError(
            f"State file {path} is unreadable; run the deploy."
        ) from exc
    with handle:
        fcntl.flock(handle, fcntl.LOCK_EX)
        try:
            data = _validate(path, json.load(handle))
        except ValueError as exc:
            raise LuksUnlockError(f"State file {path} holds no valid JSON.") from exc
        yield data
        handle.seek(0)
        handle.truncate()
        json.dump(data, handle, indent=2, sort_keys=True)
        handle.flush()
        os.fsync(handle.fileno())


def lost(settings: Settings, data: dict) -> set[str]:
    flagged = {name for name, server in settings.servers.items() if server.lost}
    return flagged | set(data["lost"])


def clear_lost(settings: Settings, data: dict, server: str) -> None:
    if server not in settings.servers:
        raise LuksUnlockError(f"Unknown server {server!r}.")
    if settings.servers[server].lost:
        raise LuksUnlockError(
            f"Server {server} still carries the inventory lost flag; unset it first, "
            "the lost mark stays."
        )
    if server not in data["lost"]:
        raise LuksUnlockError(f"Server {server} carries no lost mark.")
    del data["lost"][server]
