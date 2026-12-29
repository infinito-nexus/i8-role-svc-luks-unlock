import io
import json
import socket
import struct
import threading
from dataclasses import asdict

import pytest
from luks_unlock import cli
from luks_unlock.errors import LuksUnlockError
from luks_unlock.watcher import protocol

NO_JSON = {
    "cut": b'{"ok": tr',
    "deep": b"[" * 60000 + b"\n",
    "nothing": b"",
    "text": b"busy\n",
}


def serve_once(listener, answer, handshake):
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
    return received, thread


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


@pytest.fixture
def watcher():
    listener = socket.create_server(("127.0.0.1", 0))
    port = listener.getsockname()[1]
    return listener, protocol.Target("wireguard", "127.0.0.1", port, None)


def test_wireguard_send_delivers_one_json_line(watcher):
    listener, target = watcher
    received, thread = serve_once(listener, b'{"ok": true}\n', plain)
    protocol.send(target, "confirm", {"sha256": "a" * 64})
    thread.join(5)
    assert protocol.decode(received[0]) == ("confirm", {"sha256": "a" * 64})


def test_tor_send_goes_through_the_socket_file_with_the_onion_name(
    tmp_path, monkeypatch
):
    monkeypatch.chdir(tmp_path)
    listener = socket.socket(socket.AF_UNIX)
    listener.bind("socks")
    listener.listen()
    received, thread = serve_once(listener, b'{"ok": true}\n', socks)
    target = protocol.Target("tor", "watcher.onion", 7400, "socks")
    protocol.send(target, "tamper", {"source": "boot", "paths": []})
    thread.join(5)
    assert received[0] == ("watcher.onion", 7400)
    assert protocol.decode(received[1])[0] == "tamper"


def test_refusal_from_the_watcher_fails_the_sender(watcher):
    listener, target = watcher
    _, thread = serve_once(listener, b'{"ok": false, "error": "no"}\n', plain)
    with pytest.raises(LuksUnlockError, match="refused"):
        protocol.send(target, "reboot", {})
    thread.join(5)


@pytest.mark.parametrize("name", NO_JSON)
def test_server_that_gets_text_for_an_answer_says_so_in_one_line(
    tmp_path, monkeypatch, capsys, watcher, name
):
    listener, target = watcher
    _, thread = serve_once(listener, NO_JSON[name], plain)
    path = tmp_path / "target.json"
    path.write_text(json.dumps(asdict(target)))
    monkeypatch.setattr("sys.stdin", io.TextIOWrapper(io.BytesIO(b"{}")))
    assert cli.main(["send", "tamper", "--target", str(path)]) == 1
    assert capsys.readouterr().err == "luks-unlock: The watcher sent no JSON answer.\n"
    thread.join(5)


def test_target_file_missing_key_names_it(tmp_path):
    path = tmp_path / "target.json"
    path.write_text(json.dumps({"transport": "tor", "host": "x.onion", "port": 7400}))
    with pytest.raises(LuksUnlockError, match="socks"):
        protocol.load_target(path)
