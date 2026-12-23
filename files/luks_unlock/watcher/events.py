from dataclasses import dataclass

from luks_unlock.policy import decision, history, presence, window
from luks_unlock.settings import Server, Settings
from luks_unlock.watcher import state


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


def _history(data: dict, server: str) -> history.History:
    if server not in data["history"]:
        return history.History(entries=(), active=False)
    return history.from_dict(data["history"][server])


def _opened(data: dict, server: str) -> list[float]:
    return {server: [], **data["opened"]}[server]


def _close(data: dict, server: str, result: Outcome) -> None:
    if server in data["windows"]:
        path = data["windows"].pop(server)["path"]
        result.closed.append((server, path))


def counters(settings: Settings, data: dict, server: Server, now: float) -> dict:
    return {
        "lost": server.name in state.lost(settings, data),
        "windows_today": window.windows_on_day(_opened(data, server.name), now),
        "daily_limit": server.daily_limit,
    }


def _covered(data: dict, server: str, path: str, now: float) -> bool:
    if server not in data["windows"]:
        return False
    current = window.from_dict(data["windows"][server])
    used = path == decision.DIRECT and current.first_served_at is not None
    return window.is_open(current, now) and not used


def open_window(
    data: dict, server: Server, verdict: decision.Decision, now: float
) -> Outcome:
    if verdict.path is not None and _covered(data, server.name, verdict.path, now):
        return outcome([])
    result = outcome([Alarm(server.name, verdict.reason, now)] if verdict.alarm else [])
    if verdict.path is None:
        return result
    _close(data, server.name, result)
    window_seconds, grace_seconds = history.timing(
        _history(data, server.name),
        server.window_minutes * 60,
        server.grace_minutes * 60,
    )
    opened = window.Window(
        server.name, verdict.path, now, window_seconds, grace_seconds, None
    )
    data["windows"][server.name] = window.to_dict(opened)
    data["opened"][server.name] = [*_opened(data, server.name), now]
    result.opened.append((server.name, verdict.path))
    return result


def on_reboot(settings: Settings, data: dict, server: str, now: float) -> Outcome:
    entry = settings.servers[server]
    verdict = decision.decide(
        decision.Facts(
            trigger=decision.ANNOUNCE,
            route_ok=True,
            server_waiting=False,
            present=False,
            probe_was_down=False,
            endpoint_match=False,
            **counters(settings, data, entry, now),
        )
    )
    return open_window(data, entry, verdict, now)


def _presence_verdict(
    probe: str, endpoint: presence.EndpointCheck, verdict: decision.Decision
) -> decision.Decision:
    if verdict.reason != decision.ENDPOINT_MISMATCH:
        return verdict
    reason = (
        f"{verdict.reason}: probe {probe} reports from {endpoint.observed}, "
        f"site entry resolves to {', '.join(endpoint.expected)}"
    )
    return decision.Decision(path=None, reason=reason, alarm=True)


def on_presence(
    settings: Settings,
    data: dict,
    report: dict,
    endpoint: presence.EndpointCheck,
    now: float,
) -> Outcome:
    parts = []
    observed = report["servers"]
    for server in settings.servers.values():
        if server.site != report["probe"]:
            continue
        if server.lan_address not in observed and server.lost:
            continue
        if server.lan_address not in observed:
            reason = (
                f"presence report of {report['probe']} lacks key "
                f"servers.{server.lan_address}"
            )
            parts.append(outcome([Alarm(server.name, reason, now)]))
            continue
        seen = observed[server.lan_address]
        found = presence.check(server.dropbear_host_key, server.mac, seen)
        verdict = decision.decide(
            decision.Facts(
                trigger=decision.PRESENCE,
                route_ok=True,
                server_waiting=found.waiting,
                present=found.present,
                probe_was_down=report["probe_was_down"][server.name],
                endpoint_match=endpoint.match,
                **counters(settings, data, server, now),
            )
        )
        verdict = _presence_verdict(report["probe"], endpoint, verdict)
        parts.append(open_window(data, server, verdict, now))
    return merge(parts)


def on_tamper(data: dict, server: str, now: float) -> Outcome:
    result = outcome([Alarm(server, "tamper report: server marked lost", now)])
    data["lost"][server] = {"reason": "tamper report", "at": now}
    _close(data, server, result)
    return result


def on_failed_update(server: str, payload: dict, now: float) -> Outcome:
    detail = ", ".join(str(path) for path in payload["paths"])
    return outcome([Alarm(server, f"failed-update report: {detail}", now)])


def on_confirm(data: dict, server: str, sha256: str, now: float) -> Outcome:
    confirmed = history.confirm(_history(data, server), sha256)
    if confirmed is None:
        reason = f"confirmation of unknown transport config sha256 {sha256}"
        return outcome([Alarm(server, reason, now)])
    data["history"][server] = history.to_dict(confirmed)
    return outcome([])


def on_export(data: dict, server: str, entry: history.Entry) -> bool:
    updated, changed = history.export(_history(data, server), entry)
    data["history"][server] = history.to_dict(updated)
    return changed


def on_served(data: dict, server: str, now: float) -> Outcome:
    result = outcome([Alarm(server, "served recovery request", now)])
    if server in data["windows"]:
        current = window.from_dict(data["windows"][server])
        data["windows"][server] = window.to_dict(window.served(current, now))
    return result


def on_refused(server: str, source: str | None, now: float) -> Outcome:
    reason = (
        f"recovery request from {source} on a closed path refused; "
        "further ones to that port raise no alarm for an hour"
    )
    return outcome([Alarm(server, reason, now)])


def open_windows(settings: Settings, data: dict, now: float) -> set[str]:
    lost = state.lost(settings, data)
    return {
        server
        for server, entry in data["windows"].items()
        if server not in lost and window.is_open(window.from_dict(entry), now)
    }


def tick(settings: Settings, data: dict, now: float) -> Outcome:
    result = outcome([])
    for server in sorted(set(data["windows"]) - open_windows(settings, data, now)):
        _close(data, server, result)
    return result
