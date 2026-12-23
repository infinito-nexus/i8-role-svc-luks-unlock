from pathlib import Path

import yaml
from ansible.parsing.dataloader import DataLoader
from ansible.plugins.loader import filter_loader, init_plugin_loader
from ansible.template import Templar, trust_as_template

REPO = Path(__file__).resolve().parents[2]
TEMPLATES = REPO / "templates"


def _trust(value):
    if isinstance(value, dict):
        return {key: _trust(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_trust(item) for item in value]
    return trust_as_template(value) if isinstance(value, str) else value


def _load_plugins():
    if not hasattr(_load_plugins, "done"):
        init_plugin_loader([])
        filter_loader.add_directory(str(REPO / "filter_plugins"))
        _load_plugins.done = True


class Role:
    def __init__(self, raw, host, **overrides):
        _load_plugins()
        self.variables = _trust(yaml.safe_load((REPO / "vars/main.yml").read_text()))
        self.variables |= {
            "LUKS_UNLOCK_SETTINGS_RAW": raw,
            "inventory_hostname": host,
            "ansible_facts": {"os_family": "Debian"},
            "luks_unlock_lost": [],
            "luks_unlock_settings": trust_as_template(
                "{{ LUKS_UNLOCK_SETTINGS_RAW | luks_unlock_settings }}"
            ),
            **overrides,
        }

    def evaluate(self, text, **task_vars):
        variables = self.variables | _trust(task_vars)
        return Templar(DataLoader(), variables).template(trust_as_template(text))

    def render(self, template, **task_vars):
        return self.evaluate((TEMPLATES / template).read_text(), **task_vars)
