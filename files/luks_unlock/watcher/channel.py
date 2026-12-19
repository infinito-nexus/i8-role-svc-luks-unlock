from dataclasses import dataclass

from luks_unlock.settings import Settings

SERVER_KINDS = ("reboot", "tamper", "failed-update", "confirm")
PROBE_KINDS = ("presence",)
WATCHER = "watcher"
TRANSPORT = "transport"
PROBE = "probe"


@dataclass(frozen=True)
class Route:
    transport: str
    source: str


@dataclass(frozen=True)
class Sender:
    role: str
    name: str


@dataclass(frozen=True)
class Verdict:
    accepted: bool
    sender: str | None
    reason: str


def senders(settings: Settings) -> dict[Route, Sender]:
    table: dict[Route, Sender] = {}
    for server in settings.servers.values():
        if server.transport == "wireguard":
            table[Route("wireguard", str(server.watcher_address))] = Sender(
                WATCHER, server.name
            )
            table[Route("wireguard", str(server.transport_address))] = Sender(
                TRANSPORT, server.name
            )
        else:
            table[Route("tor", str(server.watcher_port))] = Sender(WATCHER, server.name)
    for probe in settings.probes.values():
        table[Route("wireguard", probe.tunnel_address)] = Sender(PROBE, probe.name)
    return table


def _refused(reason: str) -> Verdict:
    return Verdict(accepted=False, sender=None, reason=reason)


def authenticate(table: dict[Route, Sender], route: Route, kind: str) -> Verdict:
    if kind not in SERVER_KINDS + PROBE_KINDS:
        return _refused(
            f"unknown message kind {kind!r} via {route.transport} {route.source}"
        )
    if route not in table:
        return _refused(f"{kind} via unknown route {route.transport} {route.source}")
    sender = table[route]
    if sender.role == TRANSPORT:
        return _refused(f"{kind} via the initramfs transport key of {sender.name}")
    expected = WATCHER if kind in SERVER_KINDS else PROBE
    if sender.role != expected:
        return _refused(f"{kind} via the {sender.role} key of {sender.name}")
    return Verdict(
        accepted=True, sender=sender.name, reason=f"{kind} from {sender.name}"
    )
