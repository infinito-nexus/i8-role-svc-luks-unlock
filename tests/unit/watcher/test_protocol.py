import json
import socket
import struct
import threading

import pytest
from luks_unlock.errors import LuksUnlockError
from luks_unlock.watcher import protocol


def serve_once(answer, handshake):
    listener = socket.create_server(("127.0.0.1", 0))
    received = []

    def run():
        conn, _ = listener.accept()
        with conn, conn.makefile("rb") as stream:
            handshake(conn, received)
            received.append(stream.readline())
            conn.sendall(answer)
        listener.close()

    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    return listener.getsockname()[1], received, thread


def plain(conn, received):
    return None


def socks(conn, received):
    assert conn.recv(3) == b"\x05\x01\x00"
    conn.sendall(b"\x05\x00")
    head = conn.recv(5)
    name = conn.recv(head[4])
    (port,) = struct.unpack(">H", conn.recv(2))
    received.append((name.decode(), port))
    conn.sendall(b"\x05\x00\x00\x01" + bytes(6))


def test_wireguard_send_delivers_one_json_line(tmp_path):
    port, received, thread = serve_once(b'{"ok": true}\n', plain)
    target = protocol.Target("wireguard", "127.0.0.1", port, None)
    protocol.send(target, "confirm", {"sha256": "a" * 64})
    thread.join(5)
    assert protocol.decode(received[0]) == ("confirm", {"sha256": "a" * 64})


def test_tor_send_goes_through_socks_with_the_onion_name():
    port, received, thread = serve_once(b'{"ok": true}\n', socks)
    target = protocol.Target("tor", "watcher.onion", 7400, port)
    protocol.send(target, "tamper", {"source": "boot", "paths": []})
    thread.join(5)
    assert received[0] == ("watcher.onion", 7400)
    assert protocol.decode(received[1])[0] == "tamper"


def test_refusal_from_the_watcher_fails_the_sender():
    port, _, thread = serve_once(b'{"ok": false, "error": "no"}\n', plain)
    target = protocol.Target("wireguard", "127.0.0.1", port, None)
    with pytest.raises(LuksUnlockError, match="refused"):
        protocol.send(target, "reboot", {})
    thread.join(5)


def test_target_file_missing_key_names_it(tmp_path):
    path = tmp_path / "target.json"
    path.write_text(json.dumps({"transport": "tor", "host": "x.onion", "port": 7400}))
    with pytest.raises(LuksUnlockError, match="socks_port"):
        protocol.load_target(path)
