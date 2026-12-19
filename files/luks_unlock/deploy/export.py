import json
import os
from dataclasses import dataclass
from pathlib import Path

from luks_unlock.deploy import keygen, transport, wireguard
from luks_unlock.deploy.keys import Layout
from luks_unlock.errors import LuksUnlockError
from luks_unlock.settings import Settings
from luks_unlock.watcher import events

ADV_REQUEST = b"GET /adv HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"


@dataclass(frozen=True)
class Paths:
    layout: Layout
    out: Path
    onions: Path
    tangd: str


def write_private(target: Path, content: bytes) -> None:
    target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    scratch = target.with_suffix(target.suffix + ".new")
    descriptor = os.open(scratch, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(descriptor, "wb") as handle:
        handle.write(content)
    scratch.replace(target)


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
    hostname = paths.onions / f"luks-unlock-{server}-tang" / "hostname"
    if not hostname.exists():
        raise LuksUnlockError(f"Onion hostname {hostname} of {server} is missing.")
    secret = keygen.decrypt(runner, layout.transport(server) / "client_auth.key.cred")
    return {
        "onion": hostname.read_text(encoding="utf-8").strip(),
        "client_auth_key": secret.decode().strip(),
    }


def advertisement(paths: Paths, server: str, runner: keygen.Runner) -> bytes:
    credentials = sorted(paths.layout.tang(server).glob("*.jwk.cred"))
    if not credentials:
        raise LuksUnlockError(f"Tang keys of {server} are missing; run the deploy.")
    argv = ["systemd-run", "--quiet", "--wait", "--pipe", "-p", "DynamicUser=yes"]
    for path in credentials:
        argv += ["-p", f"LoadCredentialEncrypted={path.name[:-5]}:{path}"]
    argv += ["/bin/sh", "-c", f'exec {paths.tangd} "$CREDENTIALS_DIRECTORY"']
    response = runner(argv, ADV_REQUEST)
    head, _, body = response.partition(b"\r\n\r\n")
    if head.split(b"\r\n")[0].split()[1:2] != [b"200"]:
        raise LuksUnlockError(f"Tang of {server} answered no advertisement.")
    document = json.loads(body)
    if not isinstance(document, dict) or "payload" not in document:
        raise LuksUnlockError(f"Tang of {server} answered no signed advertisement.")
    return body


def run(
    settings: Settings, data: dict, lost: set[str], paths: Paths, runner: keygen.Runner
) -> list[str]:
    changed = []
    for server in sorted(set(settings.servers) - lost):
        section = _section(settings, server, paths, runner)
        content = transport.build(settings, server, section)
        write_private(paths.out / f"{server}.transport.json", content)
        write_private(
            paths.out / f"{server}.adv.jws", advertisement(paths, server, runner)
        )
        if events.on_export(data, server, transport.record(settings, server, content)):
            changed.append(server)
    return changed
