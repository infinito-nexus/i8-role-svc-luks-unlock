import sys
import time
from datetime import UTC, datetime

from luks_unlock.deploy import firewall
from luks_unlock.deploy.keygen import Runner
from luks_unlock.errors import LuksUnlockError
from luks_unlock.settings import Settings
from luks_unlock.watcher import events

UNIT_NAME_LIMIT = 200


def alarm_line(alarm: events.Alarm) -> str:
    at = datetime.fromtimestamp(alarm.at, UTC).isoformat(timespec="seconds")
    return f"luks-unlock-alarm: server={alarm.server} at={at} reason={alarm.reason}"


def deliver(settings: Settings, alarm: events.Alarm, runner: Runner) -> None:
    line = alarm_line(alarm)
    print(line, file=sys.stderr, flush=True)
    try:
        escaped = (
            runner(["systemd-escape", line[:UNIT_NAME_LIMIT]], b"").decode().strip()
        )
        unit = f"{settings.alarm_target}{escaped}.service"
        runner(["systemctl", "start", "--no-block", unit], b"")
    except LuksUnlockError as exc:
        print(f"luks-unlock-alarm-undelivered: {exc}", file=sys.stderr, flush=True)


def _firewall_alarm(settings: Settings, reason: str, runner: Runner) -> None:
    alarm = events.Alarm(settings.tang.host, reason, time.time())
    deliver(settings, alarm, runner)


def _listed(settings: Settings, runner: Runner) -> set[str]:
    try:
        return firewall.listed(runner(firewall.list_argv(), b""))
    except LuksUnlockError as exc:
        reason = f"open_paths not listed, the next tick retries: {exc}"
        _firewall_alarm(settings, reason, runner)
        return set()


def _delete(settings: Settings, element: str, runner: Runner) -> None:
    try:
        runner(firewall.element_argv("delete", element), b"")
    except LuksUnlockError as exc:
        reason = f"open_paths element {element} kept, the next tick retries: {exc}"
        _firewall_alarm(settings, reason, runner)


def wanted(settings: Settings, data: dict) -> set[str]:
    return {
        firewall.element(settings, server, entry["path"])
        for server, entry in data["windows"].items()
        if server in settings.servers
    }


def prune(settings: Settings, keep: set[str], runner: Runner) -> None:
    for element in sorted(_listed(settings, runner) - keep):
        _delete(settings, element, runner)


def apply(settings: Settings, outcome: events.Outcome, runner: Runner) -> None:
    if outcome.closed:
        closed = {firewall.element(settings, *item) for item in outcome.closed}
        for element in sorted(closed & _listed(settings, runner)):
            _delete(settings, element, runner)
    for server, path in outcome.opened:
        runner(firewall.argv("add", settings, server, path), b"")
    for alarm in outcome.alarms:
        deliver(settings, alarm, runner)
