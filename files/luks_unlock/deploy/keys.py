import shutil
from pathlib import Path

from luks_unlock import storage
from luks_unlock.deploy import keygen, wireguard
from luks_unlock.deploy.layout import TRANSPORT_FILES, WATCHER_FILES, Layout
from luks_unlock.errors import LuksUnlockError
from luks_unlock.settings import Server, Settings

Runner = keygen.Runner
CREDENTIALS = {"wireguard": "wireguard.key", "tor": "client_auth.key"}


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
    if not peers:
        return
    running = runner(["wg", "show", "interfaces"], b"").decode().split()
    if wireguard.INTERFACE in running:
        for key in peers:
            runner(["wg", "set", wireguard.INTERFACE, "peer", key, "remove"], b"")


def _delete(paths: list[Path]) -> list[Path]:
    for path in paths:
        if path.is_dir():
            shutil.rmtree(path)
        else:
            path.unlink()
    return paths


def kill_switch(layout: Layout, lost: set[str], runner: Runner) -> list[Path]:
    removed, halves = [], []
    known = sorted(lost & layout.key_owners())
    for server in known:
        removed += _delete(layout.private(server))
        halves += layout.halves(server)
    _cut([_read(path) for half in halves for path in half.glob("*.pub")], runner)
    for server in known:
        _revoke(layout, server)
        removed += _delete(layout.halves(server))
    return removed


def take_exports(layout: Layout, lost: set[str]) -> tuple[list[Path], list[str]]:
    removed, left = [], []
    for server in sorted(lost & layout.known()):
        for path in layout.exports_of(server):
            try:
                removed += _delete([path])
            except OSError as exc:
                left.append(f"{path} ({exc.strerror})")
    return removed, left


def refuse_left(left: list[str], written: list[str]) -> None:
    if not left:
        return
    copy = (
        f" New files of {', '.join(written)} were written; copy them now, the next "
        "deploy does not name them again."
    )
    raise LuksUnlockError(
        f"Files of lost servers cannot be deleted: {', '.join(left)}. Delete them "
        f"by hand and deploy again.{copy if written else ''}"
    )


def with_key(host: str, tpm2: bool, device: Path) -> str:
    if not tpm2:
        return "host"
    if not device.exists():
        raise LuksUnlockError(
            f"Tang host {host} is marked with a TPM2, but {device} is unavailable; "
            "no credential was created."
        )
    return "host+tpm2"


def _noted(*notes: Path) -> str:
    found = [_read(note) for note in notes if note.exists()]
    return found[0] if found else "host"


def _note_seal(layout: Layout, key: str) -> None:
    storage.save(layout.seal(), f"{key}\n".encode(), storage.PRIVATE)


def _sealed(layout: Layout) -> bool:
    return any(layout.keys.rglob("*.cred"))


def _check_seal(layout: Layout, key: str) -> None:
    found = _noted(layout.seal(), layout.published_seal())
    if found != key and _sealed(layout):
        _note_seal(layout, found)
        raise LuksUnlockError(
            f"The keys in {layout.keys} count as sealed with {found}, but "
            f"tang.tpm2 now asks for {key}. Set tang.tpm2 back: these keys stay "
            "good. For new keys move that folder away and deploy again; every disk "
            "loses its binding then, opens with its passphrase only and has to be "
            "bound again."
        )


def _forget_halves(layout: Layout, runner: Runner) -> None:
    halves = layout.published("*")
    _cut([_read(path) for path in halves if path.suffix == ".pub"], runner)
    for path in (*halves, layout.host_public()):
        path.unlink(missing_ok=True)


def _take_seal(layout: Layout, key: str, runner: Runner) -> None:
    _check_seal(layout, key)
    if _noted(layout.published_seal()) != key and not _sealed(layout):
        _forget_halves(layout, runner)
    layout.keys.mkdir(mode=0o700, parents=True, exist_ok=True)
    _note_seal(layout, key)
    keygen.write_public(layout.published_seal(), key)


def _check_tang(layout: Layout, servers: list[str]) -> None:
    wanted, broken = len(keygen.TANG_ALGORITHMS), []
    for name in servers:
        found = len(list(layout.tang(name).glob("*.jwk.cred")))
        known = layout.published(name) or layout.transport(name).exists()
        if found < wanted and (found or known):
            broken.append(name)
    if broken:
        raise LuksUnlockError(
            f"{layout.keys / 'tang'} lacks Tang keys of {', '.join(broken)} that no "
            "kill switch took. Restore the folders of these servers and no others: "
            "every disk of theirs is bound to these keys. When they are gone for good, "
            "set lost for these servers and deploy, then unset it and deploy again. "
            "That makes new keys, and every disk has to be bound again."
        )


def _transport_keys(layout: Layout, server: Server, key: str, runner: Runner) -> None:
    target = layout.transport(server.name) / f"{CREDENTIALS[server.transport]}.cred"
    published = TRANSPORT_FILES[server.transport].format(server=server.name)
    public = layout.public / published
    keygen.ensure_pair(runner, server.transport, key, target, public)


def _shut_watcher(layout: Layout, server: Server, runner: Runner) -> None:
    # Exception: an onion service without a client key is open to everyone, so a
    # server that never answered stands in with a key whose private half is dropped.
    target = layout.watcher(server.name, server.transport)
    if not target.exists():
        _, public = keygen.PAIRS[server.transport](runner)
        keygen.write_public(target, public)


def _tang_keys(layout: Layout, server: str, key: str, runner: Runner) -> None:
    directory = layout.tang(server)
    if not any(directory.glob("*.jwk.cred")):
        keygen.tang_keys(runner, key, directory)


def deploy(
    layout: Layout, settings: Settings, lost: set[str], device: Path, runner: Runner
) -> list[Path]:
    removed = kill_switch(layout, lost, runner)
    key = with_key(settings.tang.host, settings.tang.tpm2, device)
    active = sorted(set(settings.servers) - lost)
    _take_seal(layout, key, runner)
    _check_tang(layout, active)
    keygen.ensure_pair(
        runner, "wireguard", key, layout.host_key(), layout.host_public()
    )
    for name in active:
        _tang_keys(layout, name, key, runner)
        _transport_keys(layout, settings.servers[name], key, runner)
        _shut_watcher(layout, settings.servers[name], runner)
    return removed


def _in_use(layout: Layout, settings: Settings, own: Path) -> set[str]:
    files = set(layout.host_public().parent.glob("*.key"))
    for name in settings.servers:
        for folder in layout.key_folders(name):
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
