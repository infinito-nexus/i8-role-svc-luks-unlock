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


@dataclass(frozen=True)
class Listener:
    sock: socket.socket
    transport: str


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
    except OSError:
        return set()


def reconcile(ctx: dispatch.Context, runner: Runner) -> None:
    with state.locked(ctx.state_path) as data:
        effects.prune(ctx.settings, effects.wanted(ctx.settings, data), runner)


def guarded(ctx: dispatch.Context, runner: Runner, step: Callable[[], None]) -> None:
    try:
        step()
    except (LuksUnlockError, OSError) as exc:
        reason = f"watcher event failed, open_paths reconciled: {exc}"
        effects.host_alarm(ctx.settings, reason, runner)
        reconcile(ctx, runner)


def on_ready(
    ctx: dispatch.Context,
    selector: selectors.BaseSelector,
    key: selectors.SelectorKey,
    runner: Runner,
) -> None:
    if key.data is None:
        journal_event(ctx, key.fileobj.readline(), runner)
    elif isinstance(key.data, Listener):
        conn, peer = key.data.sock.accept()
        connections.register(selector, conn, route_of(key.data, peer), time.time())
    else:
        line = connections.receive(key.fileobj, key.data)
        if line is not None:
            selector.unregister(key.fileobj)
            connections.answer(ctx, key.fileobj, key.data.route, line, runner)


def expire(
    ctx: dispatch.Context, selector: selectors.BaseSelector, runner: Runner
) -> None:
    for conn, pending in connections.expired(selector, time.time()):
        selector.unregister(conn)
        answer = partial(connections.answer, ctx, conn, pending.route, b"", runner)
        guarded(ctx, runner, answer)


def run(ctx: dispatch.Context, runner: Runner) -> None:
    reconcile(ctx, runner)
    selector = selectors.DefaultSelector()
    for listener in listeners(ctx):
        selector.register(listener.sock, selectors.EVENT_READ, listener)
    follower = journal.follow()
    selector.register(follower.stdout, selectors.EVENT_READ, None)
    while follower.poll() is None:
        for key, _ in selector.select(TICK_SECONDS):
            guarded(ctx, runner, partial(on_ready, ctx, selector, key, runner))
        expire(ctx, selector, runner)
    raise LuksUnlockError("The journal follower ended; the watcher stops.")
