import errno
import json
import selectors
import socket
import time
from collections.abc import Callable
from dataclasses import dataclass
from functools import partial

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
    state,
)

TICK_SECONDS = 1
DESCRIPTORS_EXHAUSTED = (errno.EMFILE, errno.ENFILE)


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


def tor_ports(settings: Settings) -> list[int]:
    return sorted(
        server.watcher_port
        for server in settings.servers.values()
        if server.watcher_port is not None
    )


def listeners(ctx: dispatch.Context) -> list[Listener]:
    tang = ctx.settings.tang
    wg = socket.create_server((tang.address, tang.watcher_port))
    tor = [
        Listener(socket.create_server(("127.0.0.1", port)), "tor")
        for port in tor_ports(ctx.settings)
    ]
    return [Listener(wg, "wireguard"), *tor]


def route_of(listener: Listener, peer: tuple) -> channel.Route:
    if listener.transport == "wireguard":
        return channel.Route("wireguard", str(peer[0]))
    return channel.Route("tor", str(listener.sock.getsockname()[1]))


def journal_event(ctx: dispatch.Context, raw: bytes, runner: Runner) -> None:
    try:
        entry = json.loads(raw)
    except ValueError:
        return
    if not isinstance(entry, dict) or "MESSAGE" not in entry:
        return
    unit = str(entry["_SYSTEMD_UNIT"]) if "_SYSTEMD_UNIT" in entry else ""
    event = journal.classify(unit, str(entry["MESSAGE"]))
    if event is None or event.server not in ctx.settings.servers:
        return
    now = time.time()
    if event.kind == journal.REFUSED_EVENT:
        outcome = events.on_refused(event.server, now)
    else:
        with state.locked(ctx.state_path) as data:
            outcome = events.on_served(data, event.server, now)
    effects.apply(ctx.settings, outcome, runner)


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
    with state.locked(ctx.state_path) as data:
        keep = effects.wanted(ctx.settings, data, time.time())
        effects.prune(ctx.settings, keep, runner)


def reconciled(ctx: dispatch.Context, runner: Runner) -> str:
    try:
        reconcile(ctx, runner)
    except (LuksUnlockError, OSError) as exc:
        return f"open_paths not reconciled ({exc})"
    return "open_paths reconciled"


def guarded(ctx: dispatch.Context, runner: Runner, step: Callable[[], None]) -> None:
    try:
        step()
    except (LuksUnlockError, OSError) as exc:
        restored = reconciled(ctx, runner)
        reason = f"watcher event failed, {restored}: {exc}"
        effects.host_alarm(ctx.settings, reason, runner)


def pause(intake: Intake) -> None:
    if intake.open:
        for listener in intake.listeners:
            intake.selector.unregister(listener.sock)
        intake.open = False


def resume(intake: Intake, now: float) -> None:
    if intake.open or now < intake.retry_at:
        return
    if connections.pending(intake.selector) < intake.limit:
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
    if connections.pending(intake.selector) >= intake.limit:
        pause(intake)


def on_ready(
    ctx: dispatch.Context,
    intake: Intake,
    key: selectors.SelectorKey,
    runner: Runner,
) -> None:
    if key.data is None:
        journal_event(ctx, key.fileobj.readline(), runner)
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
    for key, _ in intake.selector.select(TICK_SECONDS):
        guarded(ctx, runner, partial(on_ready, ctx, intake, key, runner))
    expire(ctx, intake.selector, runner)
    resume(intake, time.time())


def run(ctx: dispatch.Context, runner: Runner) -> None:
    reconcile(ctx, runner)
    intake = Intake(
        selector=selectors.DefaultSelector(),
        listeners=listeners(ctx),
        limit=ctx.settings.tang.watcher_max_pending,
        open=False,
        exhausted=False,
        retry_at=0.0,
    )
    resume(intake, time.time())
    follower = journal.follow()
    intake.selector.register(follower.stdout, selectors.EVENT_READ, None)
    while follower.poll() is None:
        cycle(ctx, intake, runner)
    raise LuksUnlockError("The journal follower ended; the watcher stops.")
