import importlib
import sys
from dataclasses import asdict
from pathlib import Path

from ansible.errors import AnsibleFilterError

FILES = str(Path(__file__).resolve().parent.parent / "files")
if FILES not in sys.path:
    sys.path.insert(0, FILES)
settings = importlib.import_module("luks_unlock.settings")
firewall = importlib.import_module("luks_unlock.deploy.firewall")
channel = importlib.import_module("luks_unlock.watcher.channel")
LuksUnlockError = importlib.import_module("luks_unlock.errors").LuksUnlockError


def luks_unlock_settings(data: dict) -> dict:
    try:
        parsed = settings.parse(data)
        channel.senders(parsed)
        return asdict(parsed)
    except LuksUnlockError as exc:
        raise AnsibleFilterError(str(exc)) from exc


def luks_unlock_rules(data: dict) -> dict:
    try:
        return firewall.rules(settings.parse(data))
    except LuksUnlockError as exc:
        raise AnsibleFilterError(str(exc)) from exc


def luks_unlock_probe_entry(server: dict) -> dict:
    return {
        "lan_address": server["lan_address"],
        "key_type": server["dropbear_host_key"].split()[0],
    }


class FilterModule:
    def filters(self) -> dict:
        return {
            "luks_unlock_settings": luks_unlock_settings,
            "luks_unlock_rules": luks_unlock_rules,
            "luks_unlock_probe_entry": luks_unlock_probe_entry,
        }
