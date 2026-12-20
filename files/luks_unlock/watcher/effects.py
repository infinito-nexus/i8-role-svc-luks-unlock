import sys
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


def _remove(settings: Settings, server: str, path: str, runner: Runner) -> None:
    try:
        runner(firewall.argv("get", settings, server, path), b"")
    except LuksUnlockError:
        return
    runner(firewall.argv("delete", settings, server, path), b"")


def apply(settings: Settings, outcome: events.Outcome, runner: Runner) -> None:
    for server, path in outcome.closed:
        _remove(settings, server, path, runner)
    for server, path in outcome.opened:
        runner(firewall.argv("add", settings, server, path), b"")
    for alarm in outcome.alarms:
        deliver(settings, alarm, runner)
