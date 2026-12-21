import json
import selectors
import socket
import time
from contextlib import suppress
from dataclasses import dataclass

from luks_unlock.deploy.keygen import Runner
from luks_unlock.watcher import channel, dispatch, effects, protocol, state

READ_TIMEOUT = 10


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


def pending(selector: selectors.BaseSelector) -> int:
    return sum(isinstance(key.data, Pending) for key in selector.get_map().values())


def expired(selector: selectors.BaseSelector, now: float) -> list:
    return [
        (key.fileobj, key.data)
        for key in list(selector.get_map().values())
        if isinstance(key.data, Pending) and key.data.deadline <= now
    ]


def answer(
    ctx: dispatch.Context,
    conn: socket.socket,
    route: channel.Route,
    line: bytes,
    runner: Runner,
) -> None:
    with conn:
        reply, outcome = dispatch.handle(ctx, route, line, time.time())
        with state.locked(ctx.state_path):
            effects.apply(ctx.settings, outcome, runner)
        conn.settimeout(READ_TIMEOUT)
        with suppress(BrokenPipeError, ConnectionResetError):
            conn.sendall(json.dumps(reply).encode() + b"\n")
