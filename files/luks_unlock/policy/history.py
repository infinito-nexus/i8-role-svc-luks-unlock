from dataclasses import dataclass


@dataclass(frozen=True)
class Entry:
    sha256: str
    retry_seconds: int


@dataclass(frozen=True)
class History:
    entries: tuple[Entry, ...]
    active: bool


def export(history: History, entry: Entry) -> tuple[History, bool]:
    if history.entries and history.entries[-1].sha256 == entry.sha256:
        return history, False
    return History(entries=(*history.entries, entry), active=history.active), True


def confirm(history: History, sha256: str) -> History | None:
    matches = [
        index for index, entry in enumerate(history.entries) if entry.sha256 == sha256
    ]
    if not matches:
        return None
    return History(entries=history.entries[matches[-1] :], active=True)


def timing(
    history: History, window_seconds: int, grace_seconds: int
) -> tuple[int, int]:
    settled = history.active and len(history.entries) == 1
    if settled or not history.entries:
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
    }


def from_dict(data: dict) -> History:
    return History(
        entries=tuple(Entry(**entry) for entry in data["entries"]),
        active=data["active"],
    )
