from dataclasses import asdict, dataclass, replace
from datetime import UTC, datetime


@dataclass(frozen=True)
class Window:
    server: str
    path: str
    opened_at: float
    window_seconds: int
    grace_seconds: int
    first_served_at: float | None


def closes_at(window: Window) -> float:
    if window.first_served_at is None:
        return window.opened_at + window.window_seconds
    return window.first_served_at + window.grace_seconds


def is_open(window: Window, now: float) -> bool:
    return window.opened_at <= now < closes_at(window)


def served(window: Window, at: float) -> Window:
    if window.first_served_at is not None or not is_open(window, at):
        return window
    return replace(window, first_served_at=at)


def windows_on_day(opened: list[float], now: float) -> int:
    today = datetime.fromtimestamp(now, UTC).date()
    return sum(1 for at in opened if datetime.fromtimestamp(at, UTC).date() == today)


def to_dict(window: Window) -> dict:
    return asdict(window)


def from_dict(data: dict) -> Window:
    return Window(**data)
