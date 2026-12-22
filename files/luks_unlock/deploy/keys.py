import shutil
from dataclasses import dataclass
from pathlib import Path

from luks_unlock.deploy import keygen
from luks_unlock.errors import LuksUnlockError
from luks_unlock.settings import Server, Settings

Runner = keygen.Runner
WATCHER_FILES = ("peers/{server}/watcher.pub", "tor/{server}/watcher.auth")


@dataclass(frozen=True)
class Layout:
    keys: Path
    public: Path

    def tang(self, server: str) -> Path:
        return self.keys / "tang" / server

    def transport(self, server: str) -> Path:
        return self.keys / "transport" / server

    def peer_dirs(self, server: str) -> tuple[Path, ...]:
        return (
            self.transport(server),
            self.public / "peers" / server,
            self.public / "tor" / server,
        )

    def host_key(self) -> Path:
        return self.keys / "wireguard" / "private.key.cred"

    def host_public(self) -> Path:
        return self.public / "wireguard" / "public.key"

    def revoked(self, server: str) -> Path:
        return self.public / "revoked" / server


def _revoke(layout: Layout, server: str) -> None:
    found = [layout.public / item.format(server=server) for item in WATCHER_FILES]
    keys = [path.read_text(encoding="utf-8").strip() for path in found if path.exists()]
    if keys:
        target = layout.revoked(server)
        target.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
        with target.open("a", encoding="utf-8") as handle:
            handle.writelines(f"{key}\n" for key in keys)


def kill_switch(layout: Layout, lost: set[str]) -> list[Path]:
    removed = []
    for server in sorted(lost):
        _revoke(layout, server)
        for directory in (layout.tang(server), *layout.peer_dirs(server)):
            if directory.exists():
                shutil.rmtree(directory)
                removed.append(directory)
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
    removed = kill_switch(layout, lost)
    key = with_key(settings.tang.host, settings.tang.tpm2, device)
    _host_key(layout, key, runner)
    for name in sorted(set(settings.servers) - lost):
        _tang_keys(layout, name, key, runner)
        _transport_keys(layout, settings.servers[name], key, runner)
    return removed


def register_watcher(layout: Layout, settings: Settings, server: str, key: str) -> bool:
    entry = settings.servers[server]
    revoked = layout.revoked(server)
    if revoked.exists() and key.strip() in revoked.read_text(encoding="utf-8").split():
        raise LuksUnlockError(
            f"The watcher key of {server} was revoked by the kill switch; "
            "the server has to generate a new one."
        )
    name = "peers/{server}/watcher.pub"
    if entry.transport == "tor":
        name = "tor/{server}/watcher.auth"
    target = layout.public / name.format(server=server)
    changed = not target.exists() or target.read_text(encoding="utf-8").strip() != key
    keygen.write_public(target, key)
    return changed
