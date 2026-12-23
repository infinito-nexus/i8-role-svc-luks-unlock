import fcntl
import json
import os
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import TextIO

from luks_unlock import storage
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


def _text(data: dict) -> str:
    return json.dumps(data, indent=2, sort_keys=True)


def _save(path: Path, text: str) -> None:
    storage.save(path, text.encode(), storage.PRIVATE)


def init(path: Path) -> bool:
    if path.exists():
        return False
    _save(path, _text(empty()))
    return True


@contextmanager
def _held(path: Path) -> Iterator[TextIO]:
    while True:
        try:
            handle = path.open(encoding="utf-8")
        except OSError as exc:
            raise LuksUnlockError(
                f"State file {path} is unreadable; run the deploy."
            ) from exc
        with handle:
            fcntl.flock(handle, fcntl.LOCK_EX)
            if os.path.samestat(os.fstat(handle.fileno()), path.stat()):
                yield handle
                return


@contextmanager
def locked(path: Path) -> Iterator[dict]:
    with _held(path) as handle:
        try:
            before = handle.read()
            data = _validate(path, json.loads(before))
        except ValueError as exc:
            raise LuksUnlockError(f"State file {path} holds no valid JSON.") from exc
        yield data
        after = _text(data)
        if after != before:
            _save(path, after)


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
