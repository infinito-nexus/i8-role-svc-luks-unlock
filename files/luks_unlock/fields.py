import ipaddress
import re

from luks_unlock.errors import LuksUnlockError

NAME = re.compile(r"[a-z0-9][a-z0-9-]{0,30}")
HOST_KEY = re.compile(
    r"(?<!\S)(?P<type>ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp(256|384|521))\s+"
    r"(?P<blob>AAAA[A-Za-z0-9+/]+=*)(?!\S)"
)
PORT_MAX = 65535
IPV6 = 6
MAC = re.compile(r"[0-9a-f]{2}(:[0-9a-f]{2}){5}")


def mapping(data: object, where: str) -> dict:
    if not isinstance(data, dict):
        raise LuksUnlockError(f"Key {where} must be a mapping.")
    return data


def require(data: dict, key: str, where: str) -> object:
    if key not in mapping(data, where) or data[key] is None:
        raise LuksUnlockError(f"Missing key {where}.{key}.")
    return data[key]


def integer(data: dict, key: str, where: str) -> int:
    value = require(data, key, where)
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise LuksUnlockError(f"Key {where}.{key} must be a positive integer.")
    return value


def port(data: dict, key: str, where: str) -> int:
    value = integer(data, key, where)
    if value > PORT_MAX:
        raise LuksUnlockError(f"Key {where}.{key} must be a port up to {PORT_MAX}.")
    return value


def sequence(data: dict, key: str, where: str) -> list:
    value = require(data, key, where)
    if not isinstance(value, list):
        raise LuksUnlockError(f"Key {where}.{key} must be a list.")
    return value


def string(data: dict, key: str, where: str) -> str:
    value = require(data, key, where)
    if not isinstance(value, str):
        raise LuksUnlockError(f"Key {where}.{key} must be a string.")
    return value.strip()


def text(data: dict, key: str, where: str) -> str:
    value = string(data, key, where)
    if not value:
        raise LuksUnlockError(f"Key {where}.{key} must be a non-empty string.")
    return value


def flag(data: dict, key: str, where: str) -> bool:
    value = require(data, key, where)
    if not isinstance(value, bool):
        raise LuksUnlockError(f"Key {where}.{key} must be true or false.")
    return value


def ipv4(data: dict, key: str, where: str) -> str:
    value = text(data, key, where)
    try:
        return str(ipaddress.IPv4Address(value))
    except ValueError as exc:
        raise LuksUnlockError(
            f"Key {where}.{key} must be a literal IPv4 address, got {value!r}."
        ) from exc


def is_literal_endpoint(value: str) -> bool:
    host, _, port = value.rpartition(":")
    bracketed = host.startswith("[") and host.endswith("]")
    try:
        address = ipaddress.ip_address(host[1:-1] if bracketed else host)
    except ValueError:
        return False
    return port.isdigit() and bracketed == (address.version == IPV6)


def choice(data: dict, key: str, where: str, allowed: tuple[str, ...]) -> str:
    value = text(data, key, where)
    if value not in allowed:
        raise LuksUnlockError(f"Key {where}.{key} must be one of {list(allowed)}.")
    return value


def mac(data: dict, key: str, where: str) -> str:
    value = text(data, key, where).lower()
    if not MAC.fullmatch(value):
        raise LuksUnlockError(f"Key {where}.{key} must be a MAC address.")
    return value


def host_key(data: dict, key: str, where: str) -> str:
    found = HOST_KEY.search(text(data, key, where))
    if found is None:
        raise LuksUnlockError(
            f"Key {where}.{key} must hold a public host key such as "
            "'ssh-ed25519 AAAA...', no path and no fingerprint."
        )
    return " ".join(found.group("type", "blob"))


def name(value: str, where: str) -> str:
    if not NAME.fullmatch(value):
        raise LuksUnlockError(
            f"Inventory name {where}.{value} must match {NAME.pattern}, "
            "because it names systemd units and nftables log prefixes."
        )
    return value
