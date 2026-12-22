import json
from collections.abc import Callable
from pathlib import Path

from luks_unlock import fields
from luks_unlock.errors import LuksUnlockError

Look = Callable[[list[str]], str]
KEYSCAN_TIMEOUT = "5"
KEYSCAN_FIELDS = 3
DROPBEAR = "SSH-2.0-dropbear"


def load_config(path: Path) -> list[dict]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise LuksUnlockError(f"Probe config {path} is unreadable or no JSON.") from exc
    servers = fields.require(data, "servers", str(path))
    if not isinstance(servers, list):
        raise LuksUnlockError(f"Key {path}.servers must be a list.")
    return [
        {
            "lan_address": fields.ipv4(entry, "lan_address", f"{path}.servers"),
            "key_type": fields.text(entry, "key_type", f"{path}.servers"),
        }
        for entry in servers
    ]


def _host_key(look: Look, server: dict) -> str | None:
    address = server["lan_address"]
    argv = ["ssh-keyscan", "-T", KEYSCAN_TIMEOUT, "-t", server["key_type"], address]
    lines = look(argv).splitlines()
    if not any(line.startswith(f"# {address}:22 {DROPBEAR}") for line in lines):
        return None
    for words in map(str.split, lines):
        if len(words) >= KEYSCAN_FIELDS and words[0] == address:
            return f"{words[1]} {words[2]}"
    return None


def _mac(look: Look, address: str) -> str:
    words = look(["ip", "neigh", "show", address]).split()
    if "lladdr" in words and words.index("lladdr") + 1 < len(words):
        return words[words.index("lladdr") + 1].lower()
    return ""


def observe(look: Look, server: dict) -> dict | None:
    key = _host_key(look, server)
    if key is None:
        return None
    return {"host_key": key, "mac": _mac(look, server["lan_address"])}


def report(look: Look, servers: list[dict], boot_id: Path, uptime: Path) -> dict:
    seconds = uptime.read_text(encoding="utf-8").split()[0]
    return {
        "boot_id": boot_id.read_text(encoding="utf-8").strip(),
        "uptime_seconds": int(float(seconds)),
        "servers": {entry["lan_address"]: observe(look, entry) for entry in servers},
    }
