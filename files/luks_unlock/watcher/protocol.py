import json
import socket
import struct
from dataclasses import dataclass
from pathlib import Path

from luks_unlock import fields
from luks_unlock.errors import LuksUnlockError

MAX_LINE = 65536
TIMEOUT_SECONDS = 30
SOCKS_OK = b"\x05\x00"


@dataclass(frozen=True)
class Target:
    transport: str
    host: str
    port: int
    socks: str | None


def load_target(path: Path) -> Target:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise LuksUnlockError(
            f"Watcher target {path} is unreadable or no JSON."
        ) from exc
    where = str(path)
    transport = fields.choice(data, "transport", where, ("wireguard", "tor"))
    return Target(
        transport=transport,
        host=fields.text(data, "host", where),
        port=fields.integer(data, "port", where),
        socks=fields.text(data, "socks", where) if transport == "tor" else None,
    )


def encode(kind: str, payload: dict) -> bytes:
    if not isinstance(payload, dict):
        raise LuksUnlockError("The watcher payload must be a JSON object.")
    return (
        json.dumps({"kind": kind, "payload": payload}, sort_keys=True).encode() + b"\n"
    )


def decode(line: bytes) -> tuple[str, dict]:
    try:
        message = json.loads(line)
    except (ValueError, RecursionError) as exc:
        raise LuksUnlockError("Watcher message is no JSON.") from exc
    kind = fields.text(message, "kind", "message")
    payload = fields.mapping(
        fields.require(message, "payload", "message"), "message.payload"
    )
    return kind, payload


def _readline(sock: socket.socket) -> bytes:
    with sock.makefile("rb") as stream:
        return stream.readline(MAX_LINE)


def _socks_connect(sock: socket.socket, host: str, port: int) -> None:
    sock.sendall(b"\x05\x01\x00")
    if sock.recv(2) != SOCKS_OK:
        raise LuksUnlockError("The Tor SOCKS proxy refused the handshake.")
    name = host.encode()
    sock.sendall(
        b"\x05\x01\x00\x03" + bytes([len(name)]) + name + struct.pack(">H", port)
    )
    reply = sock.recv(10)
    if reply[:2] != SOCKS_OK:
        raise LuksUnlockError(f"The Tor SOCKS proxy could not reach {host}:{port}.")


def _connect(target: Target) -> socket.socket:
    if target.transport == "wireguard":
        return socket.create_connection((target.host, target.port), TIMEOUT_SECONDS)
    sock = socket.socket(socket.AF_UNIX)
    sock.settimeout(TIMEOUT_SECONDS)
    sock.connect(target.socks)
    _socks_connect(sock, target.host, target.port)
    return sock


def send(target: Target, kind: str, payload: dict) -> None:
    data = encode(kind, payload)
    try:
        with _connect(target) as sock:
            sock.sendall(data)
            answer = _readline(sock)
    except OSError as exc:
        raise LuksUnlockError(
            f"The watcher at {target.host}:{target.port} is unreachable."
        ) from exc
    try:
        reply = json.loads(answer)
    except (RecursionError, ValueError) as exc:
        raise LuksUnlockError("The watcher sent no JSON answer.") from exc
    if not isinstance(reply, dict) or "ok" not in reply or reply["ok"] is not True:
        raise LuksUnlockError(f"The watcher refused the {kind} report.")
