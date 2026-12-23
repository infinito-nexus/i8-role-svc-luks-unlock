import shutil
from dataclasses import dataclass
from pathlib import Path

from luks_unlock.deploy import keygen, wireguard
from luks_unlock.errors import LuksUnlockError
from luks_unlock.settings import Server, Settings

Runner = keygen.Runner
WATCHER_FILES = {
    "wireguard": "peers/{server}/watcher.pub",
    "tor": "tor/{server}/watcher.auth",
}


@dataclass(frozen=True)
class Layout:
    keys: Path
    public: Path

    def tang(self, server: str) -> Path:
        return self.keys / "tang" / server

    def transport(self, server: str) -> Path:
        return self.keys / "transport" / server

    def watcher(self, server: str, transport: str) -> Path:
        return self.public / WATCHER_FILES[transport].format(server=server)

    def held(self, server: str) -> list[Path]:
        folders = (
            self.tang(server),
            self.transport(server),
            self.public / "peers" / server,
            self.public / "tor" / server,
        )
        return [folder for folder in folders if folder.exists()]

    def host_key(self) -> Path:
        return self.keys / "wireguard" / "private.key.cred"

    def host_public(self) -> Path:
        return self.public / "wireguard" / "public.key"

    def revoked(self, server: str) -> Path:
        return self.public / "revoked" / server


def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8").strip()


def _revoke(layout: Layout, server: str) -> None:
    found = [layout.watcher(server, transport) for transport in WATCHER_FILES]
    keys = [_read(path) for path in found if path.exists()]
    if keys:
        target = layout.revoked(server)
        target.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
        with target.open("a", encoding="utf-8") as handle:
            handle.writelines(f"{key}\n" for key in keys)


def _cut(peers: list[str], runner: Runner) -> None:
    running = runner(["wg", "show", "interfaces"], b"").decode().split()
    if wireguard.INTERFACE in running:
        for key in peers:
            runner(["wg", "set", wireguard.INTERFACE, "peer", key, "remove"], b"")


def kill_switch(layout: Layout, lost: set[str], runner: Runner) -> list[Path]:
    removed, peers = [], []
    for server in sorted(lost):
        _revoke(layout, server)
        for directory in layout.held(server):
            peers += map(_read, directory.glob("*.pub"))
            shutil.rmtree(directory)
            removed.append(directory)
    if peers:
        _cut(peers, runner)
    return removed


def with_key(host: str, tpm2: bool, device: Path) -> str:
    if not tpm2:
        return "host"
    if not device.exists():
        raise LuksUnlockError(
            f"Tang host {host} is marked with a TPM2, but {device} is unavailable; "
            "no credential was created."
        )
    return "host+tpm2"


def _check_seal(layout: Layout, key: str) -> None:
    note = layout.public / "sealed-with"
    if layout.host_key().exists():
        found = _read(note) if note.exists() else "host"
        if found != key:
            raise LuksUnlockError(
                f"The keys in {layout.keys} count as sealed with {found}, but "
                f"tang.tpm2 now asks for {key}. Set tang.tpm2 back, or delete that "
                "folder: the next deploy then makes new keys, and every disk has to "
                "be bound again."
            )
    keygen.write_public(note, key)


def _transport_keys(layout: Layout, server: Server, key: str, runner: Runner) -> None:
    directory = layout.transport(server.name)
    if server.transport == "wireguard":
        target = directory / "wireguard.key.cred"
        if not target.exists():
            private, public = keygen.wireguard_pair(runner)
            path = layout.public / "peers" / server.name / "transport.pub"
            keygen.write_public(path, public)
            keygen.encrypt(runner, key, "wireguard.key", private, target)
        return
    target = directory / "client_auth.key.cred"
    if not target.exists():
        private, public = keygen.x25519_pair(runner)
        keygen.write_public(
            layout.public / "tor" / server.name / "transport.auth", public
        )
        keygen.encrypt(runner, key, "client_auth.key", private, target)


def _shut_watcher(layout: Layout, server: Server, runner: Runner) -> None:
    # Exception: an onion service without a client key is open to everyone, so a
    # server that never answered stands in with a key whose private half is dropped.
    target = layout.watcher(server.name, server.transport)
    if not target.exists():
        _, public = keygen.PAIRS[server.transport](runner)
        keygen.write_public(target, public)


def _host_key(layout: Layout, key: str, runner: Runner) -> None:
    if not layout.host_key().exists():
        private, public = keygen.wireguard_pair(runner)
        keygen.write_public(layout.host_public(), public)
        keygen.encrypt(runner, key, "private.key", private, layout.host_key())


def _tang_keys(layout: Layout, server: str, key: str, runner: Runner) -> None:
    directory = layout.tang(server)
    found, wanted = len(list(directory.glob("*.jwk.cred"))), len(keygen.TANG_ALGORITHMS)
    if not found:
        keygen.tang_keys(runner, key, directory)
    elif found < wanted:
        raise LuksUnlockError(
            f"{directory} holds {found} of {wanted} Tang keys of {server}. Restore the "
            "missing file; delete the folder only when no disk is bound to it."
        )


def deploy(
    layout: Layout, settings: Settings, lost: set[str], device: Path, runner: Runner
) -> list[Path]:
    removed = kill_switch(layout, lost, runner)
    key = with_key(settings.tang.host, settings.tang.tpm2, device)
    _check_seal(layout, key)
    _host_key(layout, key, runner)
    for name in sorted(set(settings.servers) - lost):
        _tang_keys(layout, name, key, runner)
        _transport_keys(layout, settings.servers[name], key, runner)
        _shut_watcher(layout, settings.servers[name], runner)
    return removed


def _in_use(layout: Layout, settings: Settings, own: Path) -> set[str]:
    files = set(layout.host_public().parent.glob("*.key"))
    for name in settings.servers:
        for folder in layout.held(name):
            files.update(folder.glob("*.pub"), folder.glob("*.auth"))
    probes = {probe.watcher_public_key for probe in settings.probes.values()}
    return probes | {_read(path) for path in files - {own}}


def register_watcher(layout: Layout, settings: Settings, server: str, key: str) -> bool:
    transport = settings.servers[server].transport
    if not keygen.PUBLIC_FORMS[transport].fullmatch(key):
        raise LuksUnlockError(
            f"{server} sent something else than one {transport} public key; "
            "nothing was registered. Check that server before the next deploy."
        )
    revoked = layout.revoked(server)
    if revoked.exists() and key in _read(revoked).split():
        raise LuksUnlockError(
            f"The watcher key of {server} was revoked by the kill switch; "
            "the server has to generate a new one."
        )
    target = layout.watcher(server, transport)
    if key in _in_use(layout, settings, target):
        raise LuksUnlockError(
            f"{server} sent a key that is already in use for something else; "
            "nothing was registered. Check that server before the next deploy."
        )
    changed = not target.exists() or _read(target) != key
    keygen.write_public(target, key)
    return changed


def check_taken(layout: Layout, server: str) -> None:
    left = layout.held(server)
    if left:
        raise LuksUnlockError(
            f"{left[0]} still holds keys of {server}, the lost mark stays. Run the "
            "deploy first: it takes the old keys away, and only then can a new one "
            "be made."
        )
