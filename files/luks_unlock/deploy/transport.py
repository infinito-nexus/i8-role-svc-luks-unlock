import hashlib
import json

from luks_unlock.errors import LuksUnlockError
from luks_unlock.policy import history
from luks_unlock.settings import Settings

SCHEMA_VERSION = 1
SECTION_KEYS = {"wireguard": {"config"}, "tor": {"onion", "client_auth_key"}}


def build(settings: Settings, server: str, section: dict[str, str]) -> bytes:
    entry = settings.servers[server]
    if set(section) != SECTION_KEYS[entry.transport]:
        raise LuksUnlockError(
            f"Server {server}: the {entry.transport} section needs exactly "
            f"{sorted(SECTION_KEYS[entry.transport])}."
        )
    document = {
        "version": SCHEMA_VERSION,
        "transport": entry.transport,
        entry.transport: section,
        "relay_address": settings.probes[entry.site].relay_address,
        "window_minutes": entry.window_minutes,
        "grace_minutes": entry.grace_minutes,
        "retry_seconds": entry.retry_seconds,
    }
    return (json.dumps(document, indent=2, sort_keys=True) + "\n").encode()


def record(settings: Settings, server: str, content: bytes) -> history.Entry:
    return history.Entry(
        sha256=hashlib.sha256(content).hexdigest(),
        retry_seconds=settings.servers[server].retry_seconds,
    )
