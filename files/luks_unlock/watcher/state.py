import fcntl
import json
import os
from collections.abc import Callable, Iterator
from contextlib import AbstractContextManager, contextmanager
from pathlib import Path
from typing import TextIO

from luks_unlock import storage
from luks_unlock.errors import LuksUnlockError
from luks_unlock.policy import decision, history, window
from luks_unlock.settings import Settings

SECTIONS = ("lost", "windows", "opened", "history", "clear")
SITES = "sites"
ADDED = (SITES,)
RETIRED = "announced"
BROKEN = (
    ArithmeticError,
    AttributeError,
    LookupError,
    OSError,
    TypeError,
    ValueError,
)


class DamageError(LuksUnlockError):
    pass


class UnreadError(DamageError):
    pass


def empty() -> dict:
    return {section: {} for section in (*SECTIONS, *ADDED)}


def _parse_windows(data: dict) -> None:
    for entry in data["windows"].values():
        found = window.from_dict(entry)
        if found.path not in (decision.DIRECT, decision.RELAY):
            raise ValueError(found.path)
        for moment in (0, found.opened_at):
            window.is_open(found, moment)
    for entry in data[SITES].values():
        _opened_at, _site = entry


def _parse(data: dict) -> None:
    _parse_windows(data)
    for opened in data["opened"].values():
        window.windows_on_day(opened, 0)
    for entry in data["history"].values():
        history.timing(history.from_dict(entry), 0, 0)
    for entry in data["clear"].values():
        if isinstance(entry, str) and entry:
            continue
        if not isinstance(entry, list):
            raise TypeError(entry)
        _probe, _boot_id = entry


def _validate(path: Path, data: object) -> dict:
    if not isinstance(data, dict):
        raise DamageError(f"State file {path} must hold a JSON object.")
    data = {section: {} for section in ADDED} | data
    data.pop(RETIRED, None)
    missing = [name for name in empty() if not isinstance(data.get(name), dict)]
    if missing:
        raise DamageError(f"State file {path} lacks section(s) {missing}.")
    try:
        _parse(data)
    except BROKEN as exc:
        raise DamageError(f"State file {path} holds a broken entry: {exc!r}.") from exc
    return data


def _text(data: dict) -> str:
    return json.dumps(data, indent=2, sort_keys=True)


def _write(path: Path, text: str) -> None:
    storage.write(path, text.encode(), storage.PRIVATE)


@contextmanager
def _writable(path: Path) -> Iterator[None]:
    try:
        yield
    except OSError as exc:
        raise DamageError(
            f"State file {path} cannot be written: {exc.strerror}."
        ) from exc


def _store(path: Path, text: str, act: Callable[[], None]) -> None:
    with _writable(path):
        _write(path, text)
    act()
    with _writable(path):
        storage.publish(path)


def init(path: Path) -> bool:
    if path.exists():
        return False
    storage.save(path, _text(empty()).encode(), storage.PRIVATE)
    return True


def _in_place(path: Path, handle: TextIO) -> bool:
    try:
        return os.path.samestat(os.fstat(handle.fileno()), path.stat())
    except FileNotFoundError:
        return False


@contextmanager
def _held(path: Path) -> Iterator[TextIO]:
    while True:
        try:
            handle = path.open(encoding="utf-8")
        except FileNotFoundError as exc:
            raise DamageError(
                f"State file {path} is unreadable; run the deploy."
            ) from exc
        except OSError as exc:
            raise UnreadError(
                f"State file {path} is unreadable: {exc.strerror}."
            ) from exc
        with handle:
            fcntl.flock(handle, fcntl.LOCK_EX)
            if _in_place(path, handle):
                yield handle
                return


def _load(path: Path, handle: TextIO) -> tuple[str, dict]:
    try:
        text = handle.read()
        return text, _validate(path, json.loads(text))
    except OSError as exc:
        raise UnreadError(f"State file {path} cannot be read.") from exc
    except (RecursionError, ValueError) as exc:
        raise DamageError(f"State file {path} holds no valid JSON.") from exc


def _nothing() -> None:
    pass


def read(path: Path) -> dict:
    with _held(path) as handle:
        _, data = _load(path, handle)
    return data


@contextmanager
def locked_until(path: Path, act: Callable[[], None]) -> Iterator[dict]:
    with _held(path) as handle:
        before, data = _load(path, handle)
        yield data
        after = _text(data)
        if after == before:
            act()
        else:
            _store(path, after, act)


def locked(path: Path) -> AbstractContextManager[dict]:
    return locked_until(path, _nothing)


@contextmanager
def rewritten(path: Path) -> Iterator[dict]:
    with _held(path) as handle:
        _, data = _load(path, handle)
        yield data
        _store(path, _text(data), _nothing)


def flagged(settings: Settings) -> set[str]:
    return {name for name, server in settings.servers.items() if server.lost}


def marked(path: Path) -> set[str]:
    try:
        found = json.loads(path.read_text(encoding="utf-8"))["lost"]
        return {name for name in found if isinstance(name, str)}
    except (*BROKEN, RecursionError):
        return set()


def lost(settings: Settings, data: dict) -> set[str]:
    return flagged(settings) | set(data["lost"])


def close_until(data: dict, moment: float) -> None:
    data["windows"] = {
        server: entry
        for server, entry in data["windows"].items()
        if entry["opened_at"] > moment
    }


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
