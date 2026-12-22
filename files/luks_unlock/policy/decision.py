from collections.abc import Callable
from dataclasses import dataclass

ANNOUNCE = "announce"
PRESENCE = "presence"
RELAY = "relay"
DIRECT = "direct"
ENDPOINT_MISMATCH = "probe tunnel endpoint differs from the site entry"


@dataclass(frozen=True)
class Facts:
    trigger: str
    route_ok: bool
    lost: bool
    windows_today: int
    daily_limit: int
    server_waiting: bool
    present: bool
    probe_was_down: bool
    endpoint_match: bool


@dataclass(frozen=True)
class Decision:
    path: str | None
    reason: str
    alarm: bool


def _refuse(reason: str) -> Decision:
    return Decision(path=None, reason=reason, alarm=True)


def _route(facts: Facts) -> Decision | None:
    if not facts.route_ok:
        return _refuse("message through a key other than the sender's own")
    return None


def _idle(facts: Facts) -> Decision | None:
    if facts.trigger == PRESENCE and not facts.server_waiting:
        return Decision(
            path=None, reason="no waiting server on the site LAN", alarm=False
        )
    return None


def _lost(facts: Facts) -> Decision | None:
    return _refuse("server is marked lost") if facts.lost else None


def _limit(facts: Facts) -> Decision | None:
    if facts.windows_today >= facts.daily_limit:
        return _refuse(f"daily limit of {facts.daily_limit} windows reached")
    return None


def _power_cut(facts: Facts) -> Decision:
    if not facts.probe_was_down:
        return _refuse("single outage: the server went down while its site stayed up")
    if not facts.endpoint_match:
        return _refuse(ENDPOINT_MISMATCH)
    if not facts.present:
        return _refuse("waiting device fails the pinned host key or MAC")
    return Decision(path=RELAY, reason="power cut with the server present", alarm=True)


CHECKS: tuple[Callable[[Facts], Decision | None], ...] = (_route, _idle, _lost, _limit)


def decide(facts: Facts) -> Decision:
    for check in CHECKS:
        verdict = check(facts)
        if verdict is not None:
            return verdict
    if facts.trigger == ANNOUNCE:
        return Decision(path=DIRECT, reason="announced planned reboot", alarm=True)
    return _power_cut(facts)
