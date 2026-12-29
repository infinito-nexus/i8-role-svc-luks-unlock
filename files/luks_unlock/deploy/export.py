import json
import re
from dataclasses import dataclass
from pathlib import Path

from luks_unlock import storage
from luks_unlock.deploy import keygen, transport, wireguard
from luks_unlock.deploy.keys import Layout
from luks_unlock.errors import LuksUnlockError
from luks_unlock.settings import Settings
from luks_unlock.watcher import events

ADV_REQUEST = b"GET /adv HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
ONION = re.compile(rb"[a-z2-7]{56}\.onion")


class UnbuiltError(LuksUnlockError):
    def __init__(self, failed: dict[str, str]) -> None:
        super().__init__(" ".join(failed.values()))
        self.failed = failed


@dataclass(frozen=True)
class Paths:
    layout: Layout
    onions: Path
    tangd: str


def write_private(target: Path, content: bytes) -> None:
    target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    storage.save(target, content, storage.PRIVATE)


def onion(onions: Path, server: str, service: str) -> str:
    hostname = onions / f"luks-unlock-{server}-{service}" / "hostname"
    if not hostname.exists():
        raise LuksUnlockError(f"Onion hostname {hostname} of {server} is missing.")
    # Exception: the Tor user owns that folder and can put a link to a root-only
    # file there, so nothing but an onion address may leave this function.
    address = hostname.read_bytes().strip()
    if not ONION.fullmatch(address):
        raise LuksUnlockError(f"{hostname} of {server} holds no onion address.")
    return address.decode()


def _section(
    settings: Settings, server: str, paths: Paths, runner: keygen.Runner
) -> dict:
    layout = paths.layout
    if settings.servers[server].transport == "wireguard":
        private = keygen.decrypt(
            runner, layout.transport(server) / "wireguard.key.cred"
        )
        tang_public = layout.host_public().read_text(encoding="utf-8").strip()
        text = wireguard.transport_config(
            settings, server, private.decode().strip(), tang_public
        )
        return {"config": text}
    secret = keygen.decrypt(runner, layout.transport(server) / "client_auth.key.cred")
    return {
        "onion": onion(paths.onions, server, "tang"),
        "client_auth_key": secret.decode().strip(),
    }


def advertisement(paths: Paths, server: str, runner: keygen.Runner) -> bytes:
    credentials = sorted(paths.layout.tang(server).glob("*.jwk.cred"))
    if not credentials:
        raise LuksUnlockError(f"Tang keys of {server} are missing; run the deploy.")
    argv = ["systemd-run", "--quiet", "--wait", "--pipe", "-p", "DynamicUser=yes"]
    argv += ["-p", "RuntimeMaxSec=30"]
    for path in credentials:
        argv += ["-p", f"LoadCredentialEncrypted={path.name[:-5]}:{path}"]
    argv += ["/bin/sh", "-c", f'exec {paths.tangd} "$CREDENTIALS_DIRECTORY"']
    try:
        response = runner(argv, ADV_REQUEST)
    except LuksUnlockError as exc:
        raise LuksUnlockError(f"Tang of {server} did not finish: {exc}") from exc
    head, _, body = response.partition(b"\r\n\r\n")
    if head.split(b"\r\n")[0].split()[1:2] != [b"200"]:
        raise LuksUnlockError(f"Tang of {server} answered no advertisement.")
    try:
        document = json.loads(body)
    except (RecursionError, ValueError) as exc:
        raise LuksUnlockError(f"Tang of {server} answered no JSON.") from exc
    if not isinstance(document, dict) or "payload" not in document:
        raise LuksUnlockError(f"Tang of {server} answered no signed advertisement.")
    return body


def _built(
    settings: Settings, server: str, paths: Paths, runner: keygen.Runner
) -> tuple[bytes, bytes]:
    try:
        section = _section(settings, server, paths, runner)
        config = transport.build(settings, server, section)
        return config, advertisement(paths, server, runner)
    except (OSError, ValueError) as exc:
        raise LuksUnlockError(f"Files of {server} cannot be built: {exc}.") from exc


def _all_built(
    settings: Settings, lost: set[str], paths: Paths, runner: keygen.Runner
) -> dict[str, tuple[bytes, bytes]]:
    built, failed = {}, {}
    for server in sorted(set(settings.servers) - lost):
        try:
            built[server] = _built(settings, server, paths, runner)
        except LuksUnlockError as exc:
            failed[server] = str(exc)
    if failed:
        raise UnbuiltError(failed)
    return built


def run(
    settings: Settings, data: dict, lost: set[str], paths: Paths, runner: keygen.Runner
) -> tuple[list[str], dict[str, str]]:
    built = _all_built(settings, lost, paths, runner)
    changed, failed = [], {}
    for server, (content, signed) in built.items():
        try:
            write_private(paths.layout.exported(server, "config"), content)
            write_private(paths.layout.exported(server, "advertisement"), signed)
        except OSError as exc:
            failed[server] = f"Files of {server} cannot be written: {exc.strerror}."
            continue
        if events.on_export(data, server, transport.record(settings, server, content)):
            changed.append(server)
    return changed, failed
