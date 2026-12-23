from contextlib import ExitStack
from pathlib import Path

import pytest
from luks_unlock import settings as settings_module

from tests.integration.nft.lab import TOR_USER, Lab
from tests.integration.render import Role

RULESET = "{{ LUKS_UNLOCK_SETTINGS_RAW | luks_unlock_rules }}"


@pytest.fixture
def settings(raw):
    return settings_module.parse(raw)


@pytest.fixture
def role(raw, tmp_path):
    overrides = {"LUKS_UNLOCK_ETC_DIR": str(tmp_path), "LUKS_UNLOCK_TOR_USER": TOR_USER}
    return Role(raw, raw["tang"]["host"], **overrides)


@pytest.fixture
def rules(role):
    path = Path(role.evaluate("{{ LUKS_UNLOCK_NFT_FILE }}"))
    path.write_text(
        role.render("tang/nftables.conf.j2", ruleset=role.evaluate(RULESET))
    )
    return path


@pytest.fixture
def lab(needs, rules):
    needs("nft", "ip", "sysctl")
    with ExitStack() as stack:
        lab = Lab(stack)
        lab.run(["nft", "--file", str(rules)], b"")
        yield lab
