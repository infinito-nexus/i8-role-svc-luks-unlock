import json
import sys
import time
from collections.abc import Callable
from dataclasses import asdict, dataclass, replace
from pathlib import Path

from luks_unlock import storage
from luks_unlock.deploy.keygen import Runner
from luks_unlock.errors import LuksUnlockError
from luks_unlock.settings import Settings
from luks_unlock.watcher import effects, events, state

DAMAGED = Path("/run/luks-unlock-state.damaged")
LOST = Path("/run/luks-unlock-lost")
TICKED = Path("/run/luks-unlock-tick.ran")
REPEAT_SECONDS = 3600
LATE_SECONDS = 300
NEVER = 0.0


def _save(path: Path, text: str) -> bool:
    try:
        path.parent.mkdir(mode=0o700, exist_ok=True)
        storage.save(path, text.encode(), storage.PRIVATE)
    except OSError as exc:
        print(f"{path} is not written: {exc}", file=sys.stderr, flush=True)
        return False
    return True


@dataclass(frozen=True)
class Damage:
    text: str
    last_at: float
    noted_at: float
    told_at: float


def _damage() -> Damage | None:
    try:
        return Damage(**json.loads(DAMAGED.read_text(encoding="utf-8")))
    except (OSError, TypeError, ValueError):
        return None


def _note(damage: Damage) -> None:
    _save(DAMAGED, json.dumps(asdict(damage)))


def _again(text: str, at: float) -> Damage:
    now, known = time.monotonic(), _damage()
    if known is None:
        return Damage(text, at, now, now - REPEAT_SECONDS)
    told_at = known.told_at if known.text == text else now - REPEAT_SECONDS
    return Damage(text, max(at, known.last_at), now, told_at)


def shut(
    settings: Settings, damage: LuksUnlockError, at: float, runner: Runner
) -> None:
    known = _again(str(damage), NEVER if isinstance(damage, state.UnreadError) else at)
    _note(known)
    closed = effects.prune(settings, set(), runner)
    if closed or known.noted_at - known.told_at >= REPEAT_SECONDS:
        reason = f"every window closed: {damage}"
        if effects.host_alarm(settings, reason, runner):
            _note(replace(known, told_at=known.noted_at))


def _kept(state_path: Path) -> Path:
    return state_path.with_name("lost")


def prepare(state_path: Path) -> None:
    folder = _kept(state_path)
    try:
        folder.mkdir(mode=0o700, exist_ok=True)
    except FileExistsError as exc:
        raise LuksUnlockError(
            f"{folder} is no folder. Move it away and deploy again."
        ) from exc
    except OSError as exc:
        print(f"{folder} is not made: {exc}", file=sys.stderr)


def tampered(state_path: Path, server: str) -> None:
    if not _save(_kept(state_path) / server, ""):
        _save(LOST / server, "")


def settled(state_path: Path, server: str) -> None:
    for folder in (_kept(state_path), LOST):
        (folder / server).unlink(missing_ok=True)


def pending(state_path: Path) -> set[str]:
    folders = (_kept(state_path), LOST)
    return {note.name for folder in folders for note in folder.glob("[!.]*")}


def renew(state_path: Path, tell: Callable[[list[events.Alarm]], None]) -> None:
    begun, known = time.monotonic(), _damage()
    lost = sorted(pending(state_path))
    taken: list[events.Alarm] = []
    with state.rewritten(state_path) as data:
        if known is not None:
            events.close_until(data, known.last_at)
        for server in lost:
            taken += events.on_tamper(data, server, time.time()).alarms
    tell(taken)
    for server in lost:
        settled(state_path, server)
    known = _damage()
    if known is not None and known.noted_at <= begun:
        DAMAGED.unlink(missing_ok=True)


def recover(state_path: Path, tell: Callable[[list[events.Alarm]], None]) -> None:
    if _damage() is not None or pending(state_path):
        renew(state_path, tell)


def hold(settings: Settings, runner: Runner) -> None:
    if _damage() is not None:
        effects.prune(settings, set(), runner)


def ticked() -> None:
    _save(TICKED, str(time.monotonic()))


def _last_tick() -> float | None:
    try:
        return float(TICKED.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


class Pulse:
    def __init__(self) -> None:
        self.due = self.quiet_until = time.monotonic() + LATE_SECONDS

    def check(self, settings: Settings, runner: Runner) -> None:
        now = time.monotonic()
        if now < self.due:
            return
        last = _last_tick()
        if last is not None and now - last < LATE_SECONDS:
            self.due = self.quiet_until = last + LATE_SECONDS
            return
        self.due = now + LATE_SECONDS
        reason = f"no tick for {LATE_SECONDS} seconds, so no window closes in time"
        if now >= self.quiet_until and effects.host_alarm(settings, reason, runner):
            self.quiet_until = now + REPEAT_SECONDS
