from dataclasses import dataclass
from pathlib import Path

from luks_unlock import storage
from luks_unlock.errors import LuksUnlockError

WATCHER_FILES = {
    "wireguard": "peers/{server}/watcher.pub",
    "tor": "tor/{server}/watcher.auth",
}
TRANSPORT_FILES = {
    "wireguard": "peers/{server}/transport.pub",
    "tor": "tor/{server}/transport.auth",
}
EXPORT_FILES = {
    "config": "{server}.transport.json",
    "advertisement": "{server}.adv.jws",
}


def _existing(*paths: Path) -> list[Path]:
    return [path for path in paths if path.exists()]


@dataclass(frozen=True)
class Layout:
    keys: Path
    public: Path
    exports: Path

    def tang(self, server: str) -> Path:
        return self.keys / "tang" / server

    def transport(self, server: str) -> Path:
        return self.keys / "transport" / server

    def watcher(self, server: str, transport: str) -> Path:
        return self.public / WATCHER_FILES[transport].format(server=server)

    def published(self, server: str) -> list[Path]:
        names = (name.format(server=server) for name in TRANSPORT_FILES.values())
        return [path for name in names for path in self.public.glob(name)]

    def exported(self, server: str, kind: str) -> Path:
        return self.exports / EXPORT_FILES[kind].format(server=server)

    def private(self, server: str) -> list[Path]:
        return _existing(self.tang(server), self.transport(server))

    def _export_names(self) -> set[str]:
        try:
            return {path.name for path in self.exports.iterdir()}
        except FileNotFoundError:
            return set()
        except OSError as exc:
            raise LuksUnlockError(
                f"{self.exports} cannot be searched: {exc.strerror}."
            ) from exc

    def export_paths(self, server: str) -> list[Path]:
        files = [self.exported(server, kind) for kind in EXPORT_FILES]
        return files + [storage.scratch(path) for path in files]

    def exports_of(self, server: str) -> list[Path]:
        names = self._export_names()
        return [path for path in self.export_paths(server) if path.name in names]

    def halves(self, server: str) -> list[Path]:
        return _existing(self.public / "peers" / server, self.public / "tor" / server)

    def key_folders(self, server: str) -> list[Path]:
        return self.private(server) + self.halves(server)

    def held(self, server: str) -> list[Path]:
        return self.key_folders(server) + self.exports_of(server)

    def key_owners(self) -> set[str]:
        halves = [self.public / name for name in ("peers", "tor", "revoked")]
        private = [self.tang("*").parent, self.transport("*").parent]
        return {path.name for folder in halves + private for path in folder.glob("*")}

    def known(self) -> set[str]:
        names = self.key_owners()
        files = [name for name in self._export_names() if not name.startswith(".")]
        for file in EXPORT_FILES.values():
            end = file.format(server="")
            names |= {name.removesuffix(end) for name in files if name.endswith(end)}
        return names

    def host_key(self) -> Path:
        return self.keys / "wireguard" / "private.key.cred"

    def host_public(self) -> Path:
        return self.public / "wireguard" / "public.key"

    def seal(self) -> Path:
        return self.keys / "sealed-with"

    def published_seal(self) -> Path:
        return self.public / "sealed-with"

    def revoked(self, server: str) -> Path:
        return self.public / "revoked" / server
