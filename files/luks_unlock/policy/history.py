from dataclasses import dataclass, replace

HINT = {"export": None, "shown": False}


@dataclass(frozen=True)
class Entry:
    sha256: str
    retry_seconds: int


@dataclass(frozen=True)
class History:
    entries: tuple[Entry, ...]
    active: bool
    export: str | None
    shown: bool


EMPTY = History(entries=(), active=False, export=None, shown=False)


def export(history: History, entry: Entry, name: str) -> tuple[History, bool]:
    if history.entries and history.entries[-1].sha256 == entry.sha256:
        return replace(history, export=history.export or name), False
    entries = (*history.entries, entry)
    return replace(history, entries=entries, export=name, shown=False), True


def settled(history: History) -> bool:
    return history.active and len(history.entries) == 1


def show(history: History, name: str) -> History:
    return replace(history, shown=history.shown or name == history.export)


def confirm(history: History, sha256: str) -> History | None:
    matches = [
        index for index, entry in enumerate(history.entries) if entry.sha256 == sha256
    ]
    if not matches:
        return None
    return replace(history, entries=history.entries[matches[-1] :], active=True)


def timing(
    history: History, window_seconds: int, grace_seconds: int
) -> tuple[int, int]:
    if settled(history) or not history.entries:
        return window_seconds, grace_seconds
    floor = 2 * max(entry.retry_seconds for entry in history.entries)
    return max(window_seconds, floor), max(grace_seconds, floor)


def to_dict(history: History) -> dict:
    return {
        "entries": [
            {"sha256": entry.sha256, "retry_seconds": entry.retry_seconds}
            for entry in history.entries
        ],
        "active": history.active,
        "export": history.export,
        "shown": history.shown,
    }


def from_dict(data: dict) -> History:
    data = HINT | data
    return History(
        entries=tuple(Entry(**entry) for entry in data["entries"]),
        active=data["active"],
        export=data["export"],
        shown=data["shown"],
    )
