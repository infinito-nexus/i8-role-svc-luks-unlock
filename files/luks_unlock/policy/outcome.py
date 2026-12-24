from dataclasses import dataclass


@dataclass(frozen=True)
class Alarm:
    server: str
    reason: str
    at: float


@dataclass
class Outcome:
    alarms: list[Alarm]
    opened: list[tuple[str, str]]
    closed: list[tuple[str, str]]


def outcome(alarms: list[Alarm]) -> Outcome:
    return Outcome(alarms=alarms, opened=[], closed=[])


def merge(parts: list[Outcome]) -> Outcome:
    return Outcome(
        alarms=[alarm for part in parts for alarm in part.alarms],
        opened=[item for part in parts for item in part.opened],
        closed=[item for part in parts for item in part.closed],
    )
