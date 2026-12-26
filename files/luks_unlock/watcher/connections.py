import json
import selectors
import socket
import time
from collections import Counter
from contextlib import suppress
from dataclasses import dataclass

from luks_unlock.deploy.keygen import Runner
from luks_unlock.watcher import channel, dispatch, effects, protocol, state

READ_TIMEOUT = 10
UNREADABLE_STATE = "The watcher cannot read its state; its own log says why."


@dataclass
class Pending:
    route: channel.Route
    buffer: bytearray
    deadline: float


def register(
    selector: selectors.BaseSelector,
    conn: socket.socket,
    route: channel.Route,
    now: float,
) -> None:
    conn.settimeout(0)
    pending = Pending(route, bytearray(), now + READ_TIMEOUT)
    selector.register(conn, selectors.EVENT_READ, pending)


def receive(conn: socket.socket, pending: Pending) -> bytes | None:
    try:
        chunk = conn.recv(protocol.MAX_LINE - len(pending.buffer))
    except BlockingIOError:
        return None
    except OSError:
        chunk = b""
    pending.buffer += chunk
    line, newline, _ = bytes(pending.buffer).partition(b"\n")
    if chunk and not newline and len(pending.buffer) < protocol.MAX_LINE:
        return None
    return line + newline


def held(selector: selectors.BaseSelector) -> list[selectors.SelectorKey]:
    keys = selector.get_map().values()
    return [key for key in keys if isinstance(key.data, Pending)]


def expired(selector: selectors.BaseSelector, now: float) -> list:
    return [
        (key.fileobj, key.data) for key in held(selector) if key.data.deadline <= now
    ]


def evict(selector: selectors.BaseSelector) -> bool:
    keys = held(selector)
    [(route, places)] = Counter(key.data.route for key in keys).most_common(1)
    if places == 1:
        return False
    crowd = [key for key in keys if key.data.route == route]
    oldest = min(crowd, key=lambda key: key.data.deadline)
    selector.unregister(oldest.fileobj)
    oldest.fileobj.close()
    return True


def _reply(conn: socket.socket, reply: dict) -> None:
    conn.settimeout(0)
    with suppress(BlockingIOError, BrokenPipeError, ConnectionResetError):
        conn.sendall(json.dumps(reply).encode() + b"\n")


def answer(
    ctx: dispatch.Context,
    conn: socket.socket,
    route: channel.Route,
    line: bytes,
    runner: Runner,
) -> None:
    with conn:
        try:
            reply, outcome = dispatch.handle(ctx, route, line, time.time())
            with state.locked(ctx.state_path):
                effects.change(ctx.settings, outcome, runner)
        except state.DamageError:
            _reply(conn, {"ok": False, "error": UNREADABLE_STATE})
            raise
        _reply(conn, reply)
