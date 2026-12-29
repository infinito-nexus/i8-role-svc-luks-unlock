import errno
import json
import os
import selectors
import socket
import time
from collections.abc import Callable
from dataclasses import dataclass
from functools import partial
from pathlib import Path

from luks_unlock.deploy import wireguard
from luks_unlock.deploy.keygen import Runner
from luks_unlock.errors import LuksUnlockError
from luks_unlock.settings import Settings
from luks_unlock.watcher import (
    channel,
    connections,
    dispatch,
    effects,
    events,
    journal,
    notes,
    state,
)

TICK_SECONDS = 1
FIRST_SOCKET = 3
DESCRIPTORS_EXHAUSTED = (errno.EMFILE, errno.ENFILE)
LOGGED = {
    journal.REFUSED_EVENT: events.on_refused,
    journal.MISUSED_EVENT: events.on_misused,
}


@dataclass(frozen=True)
class Listener:
    sock: socket.socket
    transport: str


@dataclass
class Intake:
    selector: selectors.BaseSelector
    listeners: list[Listener]
    limit: int
    open: bool
    exhausted: bool
    retry_at: float


def listeners() -> list[Listener]:
    # Exception: any account may listen on the tunnel port, so systemd holds it from the
    # boot on; a port the watcher opened itself would be free while it restarts.
    if "LISTEN_FDS" not in os.environ:
        raise LuksUnlockError(
            "The watcher got no sockets; start it with luks-unlock-watcher.socket."
        )
    found = []
    for offset in range(int(os.environ["LISTEN_FDS"])):
        sock = socket.socket(fileno=FIRST_SOCKET + offset)
        onion = sock.family == socket.AF_UNIX
        found.append(Listener(sock, "tor" if onion else "wireguard"))
    return found


def route_of(listener: Listener, peer: tuple | str) -> channel.Route:
    if listener.transport == "wireguard":
        return channel.Route("wireguard", str(peer[0]))
    return channel.Route("tor", Path(listener.sock.getsockname()).name)


def _happened(ctx: dispatch.Context, event: journal.Event, runner: Runner) -> None:
    if event.kind in LOGGED:
        outcome = LOGGED[event.kind](event.server, event.source, event.at)
    else:
        try:
            with state.locked(ctx.state_path) as data:
                outcome = events.on_served(data, event.server, event.at)
        except state.DamageError as exc:
            outcome = events.on_served(state.empty(), event.server, event.at)
            effects.tell(ctx.settings, outcome.alarms, runner)
            raise state.DamageError(str(exc)) from exc
    effects.apply(ctx.settings, outcome, runner)


def journal_event(ctx: dispatch.Context, raw: bytes, runner: Runner) -> None:
    try:
        entry = json.loads(raw)
    except ValueError:
        return
    if not isinstance(entry, dict) or "MESSAGE" not in entry or journal.handled(entry):
        return
    event = journal.classify(entry)
    if event is not None and event.server in ctx.settings.servers:
        _happened(ctx, event, runner)
    journal.remember(entry)


def endpoint_lookup(settings: Settings, runner: Runner) -> Callable[[str], str]:
    def lookup(probe: str) -> str:
        text = runner(["wg", "show", wireguard.INTERFACE, "endpoints"], b"").decode()
        key = settings.probes[probe].watcher_public_key
        found = wireguard.endpoints(text)
        if key not in found:
            raise LuksUnlockError(f"Probe {probe} has no WireGuard endpoint yet.")
        return found[key]

    return lookup


def resolve(name: str) -> set[str]:
    try:
        return {str(info[4][0]) for info in socket.getaddrinfo(name, None)}
    except (OSError, UnicodeError):
        return set()


def reconcile(ctx: dispatch.Context, runner: Runner) -> None:
    notes.renew(ctx.state_path, ctx.tell)
    with state.locked(ctx.state_path) as data:
        keep = effects.wanted(ctx.settings, data, time.time())
        effects.prune(ctx.settings, keep, runner)


def reconciled(ctx: dispatch.Context, runner: Runner) -> str:
    try:
        reconcile(ctx, runner)
    except state.DamageError as exc:
        notes.shut(ctx.settings, exc, time.time(), runner)
        return f"every window closed ({exc})"
    except (LuksUnlockError, OSError) as exc:
        return f"open_paths not reconciled ({exc})"
    return "open_paths reconciled"


def guarded(ctx: dispatch.Context, runner: Runner, step: Callable[[], None]) -> None:
    try:
        step()
    except state.DamageError as exc:
        notes.shut(ctx.settings, exc, time.time(), runner)
    except (LuksUnlockError, OSError) as exc:
        reason = f"watcher event failed, {reconciled(ctx, runner)}: {exc}"
        effects.host_alarm(ctx.settings, reason, runner)


def pause(intake: Intake) -> None:
    if intake.open:
        for listener in intake.listeners:
            intake.selector.unregister(listener.sock)
        intake.open = False


def resume(intake: Intake, now: float) -> None:
    if intake.open or now < intake.retry_at:
        return
    if len(connections.held(intake.selector)) < intake.limit:
        for listener in intake.listeners:
            intake.selector.register(listener.sock, selectors.EVENT_READ, listener)
        intake.open = True


def starve(ctx: dispatch.Context, intake: Intake, runner: Runner, exc: OSError) -> None:
    pause(intake)
    intake.retry_at = time.time() + TICK_SECONDS
    if not intake.exhausted:
        intake.exhausted = True
        reason = f"watcher out of file descriptors, accepting paused: {exc}"
        effects.host_alarm(ctx.settings, reason, runner)


def admit(
    ctx: dispatch.Context, intake: Intake, listener: Listener, runner: Runner
) -> None:
    if not intake.open:
        return
    try:
        conn, peer = listener.sock.accept()
    except OSError as exc:
        if exc.errno not in DESCRIPTORS_EXHAUSTED:
            raise
        starve(ctx, intake, runner, exc)
        return
    intake.exhausted = False
    connections.register(intake.selector, conn, route_of(listener, peer), time.time())
    full = len(connections.held(intake.selector)) >= intake.limit
    if full and not connections.evict(intake.selector):
        pause(intake)


def on_ready(
    ctx: dispatch.Context,
    intake: Intake,
    key: selectors.SelectorKey,
    runner: Runner,
) -> None:
    if isinstance(key.data, journal.Follower):
        for raw in key.data.lines():
            guarded(ctx, runner, partial(journal_event, ctx, raw, runner))
    elif isinstance(key.data, Listener):
        admit(ctx, intake, key.data, runner)
    else:
        line = connections.receive(key.fileobj, key.data)
        if line is not None:
            intake.selector.unregister(key.fileobj)
            connections.answer(ctx, key.fileobj, key.data.route, line, runner)


def expire(
    ctx: dispatch.Context, selector: selectors.BaseSelector, runner: Runner
) -> None:
    for conn, pending in connections.expired(selector, time.time()):
        selector.unregister(conn)
        line = connections.receive(conn, pending) or b""
        answer = partial(connections.answer, ctx, conn, pending.route, line, runner)
        guarded(ctx, runner, answer)


def cycle(ctx: dispatch.Context, intake: Intake, runner: Runner) -> None:
    ready = [key for key, _ in intake.selector.select(TICK_SECONDS)]
    for key in sorted(ready, key=lambda key: isinstance(key.data, Listener)):
        guarded(ctx, runner, partial(on_ready, ctx, intake, key, runner))
    expire(ctx, intake.selector, runner)
    resume(intake, time.time())


def run(ctx: dispatch.Context, runner: Runner) -> None:
    guarded(ctx, runner, partial(reconcile, ctx, runner))
    intake = Intake(
        selector=selectors.DefaultSelector(),
        listeners=listeners(),
        limit=ctx.settings.tang.watcher_max_pending,
        open=False,
        exhausted=False,
        retry_at=0.0,
    )
    resume(intake, time.time())
    follower = journal.follow()
    intake.selector.register(follower.process.stdout, selectors.EVENT_READ, follower)
    pulse = notes.Pulse()
    while follower.process.poll() is None:
        cycle(ctx, intake, runner)
        pulse.check(ctx.settings, runner)
    raise LuksUnlockError("The journal follower ended; the watcher stops.")
