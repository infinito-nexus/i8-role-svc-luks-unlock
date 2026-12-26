from pathlib import Path

from luks_unlock import fields
from luks_unlock.deploy import keygen
from luks_unlock.errors import LuksUnlockError
from luks_unlock.settings import ROOT, Probe, Settings

INTERFACE = "wg-luks"
KEEPALIVE = 25
ENDPOINT_FIELDS = 2


def _peer(public_key: str, address: str) -> str:
    return f"[Peer]\nPublicKey = {public_key}\nAllowedIPs = {address}/32\n"


def _read(path: Path, server: str) -> str:
    if not path.exists():
        raise LuksUnlockError(
            f"Public key {path} of {server} is missing; run the deploy."
        )
    return path.read_text(encoding="utf-8").strip()


def _probe_key(probe: Probe) -> str:
    # Exception: one malformed key makes wg refuse the whole file, after wg-up.sh has
    # taken the old tunnel down. The probe's own deploy names the key, so it has to run
    # with a placeholder first: settings.parse cannot refuse one.
    if not keygen.PUBLIC_FORMS["wireguard"].fullmatch(probe.watcher_public_key):
        raise LuksUnlockError(
            f"Inventory key {ROOT}.probes.{probe.name}.watcher_public_key is no "
            "WireGuard public key. Deploy that probe first: it names its key."
        )
    return probe.watcher_public_key


def host_peers(settings: Settings, public: Path, lost: set[str]) -> str:
    blocks = []
    for name in sorted(set(settings.servers) - lost):
        server = settings.servers[name]
        if server.transport != "wireguard":
            continue
        peers = public / "peers" / name
        blocks.append(
            _peer(_read(peers / "transport.pub", name), str(server.transport_address))
        )
        blocks.append(
            _peer(_read(peers / "watcher.pub", name), str(server.watcher_address))
        )
    probes = sorted(settings.probes.values(), key=lambda entry: entry.name)
    blocks.extend(_peer(_probe_key(p), p.tunnel_address) for p in probes)
    return "\n".join(blocks)


def tang_peer(settings: Settings, tang_public_key: str) -> str:
    return (
        f"[Peer]\nPublicKey = {tang_public_key}\n"
        f"AllowedIPs = {settings.tang.address}/32\n"
        f"Endpoint = {settings.tang.endpoint}\n"
        f"PersistentKeepalive = {KEEPALIVE}\n"
    )


def transport_config(
    settings: Settings, server: str, private_key: str, tang_public_key: str
) -> str:
    if not fields.is_literal_endpoint(settings.tang.endpoint):
        raise LuksUnlockError(
            f"Inventory key {ROOT}.tang.endpoint is {settings.tang.endpoint!r}, but "
            f"the initramfs of {server} dials it over WireGuard and asks no name "
            "server. Give an IP address with a port, IPv6 as [address]:port."
        )
    address = settings.servers[server].transport_address
    interface = f"[Interface]\nPrivateKey = {private_key}\nAddress = {address}/32\n"
    return f"{interface}\n{tang_peer(settings, tang_public_key)}"


def endpoints(text: str) -> dict[str, str]:
    found = {}
    for line in text.splitlines():
        parts = line.split()
        if len(parts) == ENDPOINT_FIELDS and parts[1] != "(none)":
            found[parts[0]] = parts[1].rsplit(":", 1)[0].strip("[]")
    return found
