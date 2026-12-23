import json
from dataclasses import dataclass
from pathlib import Path

from luks_unlock import fields
from luks_unlock.errors import LuksUnlockError

TRANSPORTS = ("wireguard", "tor")
ROOT = "services.luks-unlock"
UNIT_NAME_BYTES = 255
ALARM_INSTANCE_MIN_BYTES = 16
MIN_PLACES = 2


@dataclass(frozen=True)
class Tang:
    host: str
    tpm2: bool
    address: str
    watcher_port: int
    watcher_max_pending: int
    wireguard_port: int
    endpoint: str


@dataclass(frozen=True)
class Server:
    name: str
    lost: bool
    transport: str
    site: str
    lan_address: str
    mac: str
    dropbear_host_key: str
    tang_port: int
    transport_address: str | None
    watcher_address: str | None
    window_minutes: int
    grace_minutes: int
    retry_seconds: int
    daily_limit: int


@dataclass(frozen=True)
class Probe:
    name: str
    endpoint: str
    tunnel_address: str
    relay_address: str
    watcher_public_key: str
    boot_grace_minutes: int


@dataclass(frozen=True)
class Settings:
    tang: Tang
    alarm_target: str
    servers: dict[str, Server]
    probes: dict[str, Probe]


def _tang(data: dict) -> Tang:
    where = f"{ROOT}.tang"
    section = fields.mapping(fields.require(data, "tang", ROOT), where)
    return Tang(
        host=fields.text(section, "host", where),
        tpm2=fields.flag(section, "tpm2", where),
        address=fields.ipv4(section, "address", where),
        watcher_port=fields.port(section, "watcher_port", where),
        watcher_max_pending=fields.integer(section, "watcher_max_pending", where),
        wireguard_port=fields.port(section, "wireguard_port", where),
        endpoint=fields.text(section, "endpoint", where),
    )


def _addresses(data: dict, transport: str, where: str) -> dict:
    if transport == "tor":
        return {"transport_address": None, "watcher_address": None}
    inner = f"{where}.{transport}"
    section = fields.mapping(fields.require(data, transport, where), inner)
    return {
        "transport_address": fields.ipv4(section, "transport_address", inner),
        "watcher_address": fields.ipv4(section, "watcher_address", inner),
    }


def _server(name: str, data: dict) -> Server:
    where = f"{ROOT}.servers.{fields.name(name, f'{ROOT}.servers')}"
    transport = fields.choice(data, "transport", where, TRANSPORTS)
    return Server(
        name=name,
        lost=fields.flag(data, "lost", where),
        transport=transport,
        site=fields.text(data, "site", where),
        lan_address=fields.ipv4(data, "lan_address", where),
        mac=fields.mac(data, "mac", where),
        dropbear_host_key=fields.host_key(data, "dropbear_host_key", where),
        tang_port=fields.port(data, "tang_port", where),
        window_minutes=fields.integer(data, "window_minutes", where),
        grace_minutes=fields.integer(data, "grace_minutes", where),
        retry_seconds=fields.integer(data, "retry_seconds", where),
        daily_limit=fields.integer(data, "daily_limit", where),
        **_addresses(data, transport, where),
    )


def _probe(name: str, data: dict) -> Probe:
    where = f"{ROOT}.probes.{fields.name(name, f'{ROOT}.probes')}"
    return Probe(
        name=name,
        endpoint=fields.text(data, "endpoint", where),
        tunnel_address=fields.ipv4(data, "tunnel_address", where),
        relay_address=fields.ipv4(data, "relay_address", where),
        watcher_public_key=fields.text(data, "watcher_public_key", where),
        boot_grace_minutes=fields.integer(data, "boot_grace_minutes", where),
    )


def _alarm_target(data: dict) -> str:
    target = fields.text(data, "alarm_target", ROOT)
    if not target.endswith("@"):
        raise LuksUnlockError(
            f"Inventory key {ROOT}.alarm_target must name a template unit ending "
            f"in '@', such as sys-ctl-alm-compose@, got {target!r}."
        )
    size = len(f"{target}.service".encode())
    if size > UNIT_NAME_BYTES - ALARM_INSTANCE_MIN_BYTES:
        raise LuksUnlockError(
            f"Inventory key {ROOT}.alarm_target makes a {size}-byte unit "
            f"name; it must leave at least {ALARM_INSTANCE_MIN_BYTES} of the "
            f"{UNIT_NAME_BYTES} bytes for the alarm."
        )
    return target


def _check_retry(server: Server) -> None:
    retry = server.retry_seconds
    if retry >= server.window_minutes * 60 or retry >= server.grace_minutes * 60:
        raise LuksUnlockError(
            f"Server {server.name}: retry_seconds {retry} must be shorter than "
            f"window_minutes {server.window_minutes} and grace_minutes "
            f"{server.grace_minutes}."
        )


def _check_kinds(names: list[str]) -> None:
    for name in names:
        if names.count(name) > 1:
            raise LuksUnlockError(
                f"Host {name} is listed twice in {ROOT}: a host is either tang.host, "
                "a server or a probe, because each kind brings its own tunnel and "
                "firewall."
            )


def _check_places(tang: Tang) -> None:
    if tang.watcher_max_pending < MIN_PLACES:
        raise LuksUnlockError(
            f"Inventory key {ROOT}.tang.watcher_max_pending must be at least "
            f"{MIN_PLACES}: with {tang.watcher_max_pending} one sender keeps every "
            "other one out."
        )


def _check_links(
    tang: Tang, servers: dict[str, Server], probes: dict[str, Probe]
) -> None:
    ports = {tang.watcher_port: "the watcher"}
    for server in servers.values():
        if server.site not in probes:
            raise LuksUnlockError(
                f"Inventory key {ROOT}.servers.{server.name}.site names "
                f"{server.site!r}, which is no entry of {ROOT}.probes."
            )
        port = server.tang_port
        if port in ports:
            raise LuksUnlockError(
                f"Server {server.name} and {ports[port]} share port {port}; the "
                "firewall needs one port for each server."
            )
        ports[port] = f"server {server.name}"
        _check_retry(server)


def parse(data: dict) -> Settings:
    fields.mapping(data, ROOT)
    servers_data = fields.mapping(
        fields.require(data, "servers", ROOT), f"{ROOT}.servers"
    )
    probes_data = fields.mapping(fields.require(data, "probes", ROOT), f"{ROOT}.probes")
    servers = {name: _server(name, value) for name, value in servers_data.items()}
    probes = {name: _probe(name, value) for name, value in probes_data.items()}
    tang = _tang(data)
    _check_places(tang)
    _check_kinds([tang.host, *servers, *probes])
    _check_links(tang, servers, probes)
    return Settings(
        tang=tang,
        alarm_target=_alarm_target(data),
        servers=servers,
        probes=probes,
    )


def load(path: Path) -> Settings:
    try:
        return parse(json.loads(path.read_text(encoding="utf-8")))
    except OSError as exc:
        raise LuksUnlockError(f"Settings file {path} is unreadable.") from exc
    except ValueError as exc:
        raise LuksUnlockError(f"Settings file {path} holds no valid JSON.") from exc
