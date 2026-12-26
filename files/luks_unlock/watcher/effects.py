import sys
import time
from datetime import UTC, datetime
from pathlib import Path

from luks_unlock.deploy import firewall
from luks_unlock.deploy.keygen import Runner
from luks_unlock.errors import LuksUnlockError
from luks_unlock.settings import UNIT_NAME_BYTES, Settings
from luks_unlock.watcher import events

UNIT_NAME_LIMIT = 200
REASON_LIMIT = 2000
LEFT_AS = {"delete": "kept", "add": "missing"}


def alarm_line(alarm: events.Alarm) -> str:
    at = datetime.fromtimestamp(alarm.at, UTC).isoformat(timespec="seconds")
    reason = alarm.reason[:REASON_LIMIT]
    line = f"luks-unlock-alarm: server={alarm.server} at={at} reason={reason}"
    return "".join(char if char.isprintable() else "?" for char in line)


def _escape(text: str, runner: Runner) -> str:
    return runner(["systemd-escape", text], b"").decode().strip()


def alarm_unit(settings: Settings, line: str, runner: Runner) -> str:
    room = UNIT_NAME_BYTES - len(f"{settings.alarm_target}.service".encode())
    keep = UNIT_NAME_LIMIT
    escaped = _escape(line[:keep], runner)
    while len(escaped.encode()) > room:
        keep = min(keep - 1, keep * room // len(escaped.encode()))
        escaped = _escape(line[:keep], runner)
    return f"{settings.alarm_target}{escaped}.service"


def deliver(settings: Settings, alarm: events.Alarm, runner: Runner) -> bool:
    line = alarm_line(alarm)
    print(line, file=sys.stderr, flush=True)
    try:
        unit = alarm_unit(settings, line, runner)
        runner(["systemctl", "start", "--no-block", unit], b"")
    except LuksUnlockError as exc:
        print(f"luks-unlock-alarm-undelivered: {exc}", file=sys.stderr, flush=True)
        return False
    return True


def tell(settings: Settings, alarms: list[events.Alarm], runner: Runner) -> None:
    for alarm in alarms:
        deliver(settings, alarm, runner)


def host_alarm(settings: Settings, reason: str, runner: Runner) -> bool:
    alarm = events.Alarm(settings.tang.host, reason, time.time())
    return deliver(settings, alarm, runner)


def restore_rules(settings: Settings, rules: Path, runner: Runner) -> None:
    try:
        runner(firewall.table_argv(), b"")
    except LuksUnlockError:
        reason = "the firewall table was gone and Tang open to every peer: "
        try:
            runner(["nft", "--file", str(rules)], b"")
            reason += "rules loaded again"
        except LuksUnlockError as exc:
            reason += f"the next tick retries: {exc}"
        host_alarm(settings, reason, runner)


def _listed(settings: Settings, runner: Runner) -> set[str]:
    try:
        return firewall.listed(runner(firewall.list_argv(), b""))
    except LuksUnlockError as exc:
        reason = f"open_paths not listed, the next tick retries: {exc}"
        host_alarm(settings, reason, runner)
        return set()


def _change(settings: Settings, action: str, element: str, runner: Runner) -> None:
    try:
        runner(firewall.element_argv(action, element), b"")
    except LuksUnlockError as exc:
        left = LEFT_AS[action]
        reason = f"open_paths element {element} {left}, the next tick retries: {exc}"
        host_alarm(settings, reason, runner)


def wanted(settings: Settings, data: dict, now: float) -> set[str]:
    return {
        firewall.element(settings, server, data["windows"][server]["path"])
        for server in events.open_windows(settings, data, now)
    }


def prune(settings: Settings, keep: set[str], runner: Runner) -> set[str]:
    listed = _listed(settings, runner)
    for element in sorted(listed - keep):
        _change(settings, "delete", element, runner)
    for element in sorted(keep - listed):
        _change(settings, "add", element, runner)
    return listed - keep


def close(settings: Settings, paths: list[tuple[str, str]], runner: Runner) -> None:
    if paths:
        closed = {
            firewall.element(settings, server, path)
            for server, path in paths
            if server in settings.servers
        }
        for element in sorted(closed & _listed(settings, runner)):
            _change(settings, "delete", element, runner)


def change(settings: Settings, outcome: events.Outcome, runner: Runner) -> None:
    close(settings, outcome.closed, runner)
    for item in outcome.opened:
        _change(settings, "add", firewall.element(settings, *item), runner)


def apply(settings: Settings, outcome: events.Outcome, runner: Runner) -> None:
    change(settings, outcome, runner)
    tell(settings, outcome.alarms, runner)
