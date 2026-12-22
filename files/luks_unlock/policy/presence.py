import ipaddress
from collections.abc import Callable
from dataclasses import dataclass

from luks_unlock import fields


@dataclass(frozen=True)
class Presence:
    waiting: bool
    present: bool


@dataclass(frozen=True)
class EndpointCheck:
    match: bool
    expected: tuple[str, ...]
    observed: str


def _key(text: str) -> tuple[str, ...]:
    words = text.split()
    for index, word in enumerate(words):
        if word.startswith(("ssh-", "ecdsa-")) and index + 1 < len(words):
            return (word, words[index + 1])
    return ()


def check(pinned_key: str, pinned_mac: str, observed: dict | None) -> Presence:
    if observed is None:
        return Presence(waiting=False, present=False)
    key = _key(fields.string(observed, "host_key", "payload.servers"))
    mac = fields.string(observed, "mac", "payload.servers").lower()
    present = bool(key) and key == _key(pinned_key) and mac == pinned_mac.lower()
    return Presence(waiting=True, present=present)


def _literal(endpoint: str) -> str | None:
    try:
        return str(ipaddress.ip_address(endpoint))
    except ValueError:
        return None


def endpoint(
    site_endpoint: str,
    observed: str,
    resolve: Callable[[str], set[str]],
) -> EndpointCheck:
    literal = _literal(site_endpoint)
    expected = {literal} if literal is not None else resolve(site_endpoint)
    normalized = _literal(observed)
    return EndpointCheck(
        match=normalized is not None and normalized in expected,
        expected=tuple(sorted(expected)),
        observed=observed,
    )
