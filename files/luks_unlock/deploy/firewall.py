from luks_unlock.policy import decision
from luks_unlock.settings import Server, Settings
from luks_unlock.watcher import journal

TABLE = ("inet", "luks_unlock")
OPEN_SET = "open_paths"


def _peers(settings: Settings, server: Server) -> list[dict]:
    if server.transport != "wireguard":
        return []
    return [
        {"address": server.transport_address, "port": server.tang_port},
        {"address": server.watcher_address, "port": settings.tang.watcher_port},
    ]


def _probes(settings: Settings) -> list[dict]:
    return [
        {
            "address": probe.tunnel_address,
            "ports": sorted(
                [settings.tang.watcher_port]
                + [
                    s.tang_port
                    for s in settings.servers.values()
                    if s.site == probe.name
                ]
            ),
        }
        for probe in sorted(settings.probes.values(), key=lambda entry: entry.name)
    ]


def rules(settings: Settings) -> dict:
    return {
        "set": OPEN_SET,
        "servers": [
            {
                "name": server.name,
                "tang_port": server.tang_port,
                "log_prefix": journal.log_prefix(server.name),
                "peers": _peers(settings, server),
            }
            for server in sorted(
                settings.servers.values(), key=lambda entry: entry.name
            )
        ],
        "probes": _probes(settings),
    }


def element(settings: Settings, server: str, path: str) -> str:
    entry = settings.servers[server]
    if path == decision.RELAY:
        source = settings.probes[entry.site].tunnel_address
    elif entry.transport == "wireguard":
        source = str(entry.transport_address)
    else:
        source = settings.tang.address
    return f"{{ {source} . {entry.tang_port} }}"


def argv(action: str, settings: Settings, server: str, path: str) -> list[str]:
    return ["nft", action, "element", *TABLE, OPEN_SET, element(settings, server, path)]
