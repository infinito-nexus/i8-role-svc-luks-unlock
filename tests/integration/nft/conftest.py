from contextlib import ExitStack

import pytest
from luks_unlock import settings as settings_module

from tests.integration.nft.lab import Lab
from tests.integration.render import Role

RULESET = "{{ LUKS_UNLOCK_SETTINGS_RAW | luks_unlock_rules }}"


@pytest.fixture
def settings(raw):
    return settings_module.parse(raw)


@pytest.fixture
def rules(raw, tmp_path):
    role = Role(raw, "tang")
    path = tmp_path / "nftables.conf"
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
