import copy
import hashlib
import json
from functools import partial
from pathlib import Path

import pytest
from luks_unlock import cli
from luks_unlock import runner as runner_module
from luks_unlock import settings as settings_module
from luks_unlock.commands.tang import KEYS
from luks_unlock.deploy import keygen, keys
from luks_unlock.errors import LuksUnlockError
from luks_unlock.watcher import channel, dispatch, effects, state

RAW = {
    "tang": {
        "host": "tang",
        "tpm2": False,
        "address": "10.77.0.1",
        "watcher_port": 7400,
        "watcher_max_pending": 2,
        "wireguard_port": 51871,
        "endpoint": "198.51.100.7:51871",
    },
    "alarm_target": "sys-ctl-alm-compose@",
    "servers": {
        "alpha": {
            "lost": False,
            "transport": "wireguard",
            "site": "home",
            "lan_address": "192.168.1.10",
            "mac": "AA:BB:CC:DD:EE:01",
            "dropbear_host_key": "ssh-ed25519 AAAAalpha root@alpha",
            "tang_port": 7501,
            "window_minutes": 10,
            "grace_minutes": 5,
            "retry_seconds": 60,
            "daily_limit": 2,
            "wireguard": {
                "transport_address": "10.77.1.10",
                "watcher_address": "10.77.2.10",
            },
        },
        "beta": {
            "lost": False,
            "transport": "tor",
            "site": "home",
            "lan_address": "192.168.1.11",
            "mac": "aa:bb:cc:dd:ee:02",
            "dropbear_host_key": "ssh-ed25519 AAAAbeta root@beta",
            "tang_port": 7502,
            "window_minutes": 10,
            "grace_minutes": 5,
            "retry_seconds": 60,
            "daily_limit": 2,
        },
    },
    "probes": {
        "home": {
            "endpoint": "203.0.113.5",
            "tunnel_address": "10.77.3.1",
            "relay_address": "192.168.1.2",
            "watcher_public_key": "PROBE00000000000000000000000000000000000000=",
            "boot_grace_minutes": 15,
        },
    },
}


ADV = b'{"payload": "eyJrZXlzIjpbXX0", "signatures": []}'
CLIENT_AUTH = keygen.x25519_pair(lambda *_: bytes(48))[0]
FIXED = {
    ("systemd-creds", "decrypt", "--name=client_auth.key"): CLIENT_AUTH,
    ("systemd-creds", "decrypt"): b"decrypted-secret\n",
    ("wg", "genkey"): b"PRIVATEKEY=\n",
    ("wg", "pubkey"): b"PUBLICKEY=\n",
    ("openssl", "genpkey"): bytes(16) + bytes(range(32)),
    ("openssl", "pkey"): bytes(12) + bytes(range(32, 64)),
    ("systemd-run", "--quiet"): b"HTTP/1.1 200 OK\r\nContent-Type: x\r\n\r\n" + ADV,
}


class FakeRunner:
    def __init__(self):
        self.calls = []
        self.elements = set()

    def _nft(self, argv):
        if argv[1] == "--json":
            pairs = [e.strip("{} ").split(" . ") for e in self.elements]
            elem = [{"concat": [source, int(port)]} for source, port in pairs]
            listing = [
                {"metainfo": {"json_schema_version": 1}},
                {"set": {"elem": elem}},
            ]
            return json.dumps({"nftables": listing}).encode()
        if argv[1] == "list":
            return b""
        if argv[1] == "add":
            self.elements.add(argv[-1])
        elif argv[-1] not in self.elements:
            raise LuksUnlockError("absent")
        else:
            self.elements.discard(argv[-1])
        return b""

    def __call__(self, argv, stdin):
        self.calls.append(argv)
        if argv[:3] == ["jose", "jwk", "gen"]:
            return argv[-1].encode()
        if argv[:3] == ["jose", "jwk", "thp"]:
            return hashlib.sha256(stdin).hexdigest().encode() + b"\n"
        if argv[0] == "systemd-creds" and argv[1] == "encrypt":
            Path(argv[-1]).touch()
        if argv[0] == "nft":
            return self._nft(argv)
        if argv[0] == "systemd-escape":
            return argv[1].replace(" ", "-").encode()
        for size in (3, 2):
            if tuple(argv[:size]) in FIXED:
                return FIXED[tuple(argv[:size])]
        return b""

    def commands(self, *head):
        return [argv for argv in self.calls if tuple(argv[: len(head)]) == head]


@pytest.fixture
def runner():
    return FakeRunner()


@pytest.fixture
def raw():
    return copy.deepcopy(RAW)


@pytest.fixture
def settings(raw):
    return settings_module.parse(raw)


@pytest.fixture
def data():
    return state.empty()


@pytest.fixture
def ctx(settings, runner, tmp_path):
    path = tmp_path / "state.json"
    state.init(path)
    return dispatch.Context(
        settings=settings,
        table=channel.senders(settings),
        state_path=path,
        resolve=lambda _name: set(),
        endpoint_of=lambda _probe: "203.0.113.5",
        tell=partial(effects.tell, settings, runner=runner),
        close=partial(effects.close, settings, runner=runner),
    )


class Host:
    def __init__(self, folder, raw):
        self.folder, self.raw = folder, raw
        self.layout = keys.Layout(
            folder / "keys", folder / "public", folder / "exports"
        )
        self.options = [
            word for name in KEYS for word in (f"--{name}", self.path(name))
        ]

    def path(self, name):
        return str(self.folder / name)

    def flag(self, *, lost):
        self.raw["servers"]["alpha"]["lost"] = lost
        (self.folder / "settings").write_text(json.dumps(self.raw))

    def take_marked(self, runner):
        with state.locked(self.folder / "state") as data:
            data["lost"]["alpha"] = {"reason": "tamper report", "at": 1.0}
        settings = settings_module.parse(self.raw)
        keys.deploy(self.layout, settings, {"alpha"}, self.folder, runner)

    def export(self):
        more = ["--onions", self.path("onions"), "--tangd", "tangd"]
        return cli.main(["export", *self.options, *more])


@pytest.fixture
def host(raw, settings, tmp_path, runner, monkeypatch):
    monkeypatch.setattr(runner_module, "run", runner)
    made = Host(tmp_path, raw)
    keys.deploy(made.layout, settings, set(), tmp_path, runner)
    hostname = tmp_path / "onions" / "luks-unlock-beta-tang" / "hostname"
    hostname.parent.mkdir(parents=True)
    hostname.write_text("a" * 56 + ".onion\n")
    state.init(tmp_path / "state")
    made.flag(lost=False)
    assert made.export() == 0
    return made
