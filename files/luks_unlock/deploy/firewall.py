import json

from luks_unlock.errors import LuksUnlockError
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
                "misuse_prefix": journal.misuse_prefix(server.name),
                "transport_address": server.transport_address,
                "peers": _peers(settings, server),
                "onion": server.transport == "tor",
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


def element_argv(action: str, value: str) -> list[str]:
    return ["nft", action, "element", *TABLE, OPEN_SET, value]


def table_argv() -> list[str]:
    return ["nft", "list", "table", *TABLE]


def list_argv() -> list[str]:
    return ["nft", "--json", "list", "set", *TABLE, OPEN_SET]


def _elements(text: bytes) -> set[str]:
    found = set()
    for item in json.loads(text)["nftables"]:
        if "set" not in item:
            continue
        for entry in {"elem": [], **item["set"]}["elem"]:
            source, port = entry["concat"]
            found.add(f"{{ {source} . {port} }}")
    return found


def listed(text: bytes) -> set[str]:
    try:
        return _elements(text)
    except (ValueError, KeyError, TypeError) as exc:
        raise LuksUnlockError(f"Unexpected nft listing of {OPEN_SET}: {exc!r}") from exc
