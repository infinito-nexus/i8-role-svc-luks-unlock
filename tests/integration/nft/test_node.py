import pytest

from tests.integration.nft.lab import INSIDE, INSIDE_HOST, KEY_HOST, TANG
from tests.integration.render import Role

NODE, FAR_END, WATCHER, RELAYED = KEY_HOST, "10.77.3.1", 7400, 7501


@pytest.fixture
def node(lab, raw, tmp_path):
    rules = tmp_path / "node.conf"
    rules.write_text(Role(raw, "home").render("node/nftables.conf.j2"))
    lab.run(["nft", "flush", "ruleset"], b"")
    assert lab.reaches(INSIDE_HOST, FAR_END, WATCHER, INSIDE)
    lab.run(["nft", "--file", str(rules)], b"")
    return lab


def test_only_root_of_a_node_reaches_the_watcher(node):
    assert node.connects(NODE, "root", TANG, FAR_END, WATCHER)
    assert not node.connects(NODE, "nobody", TANG, FAR_END, WATCHER)


def test_relay_of_a_probe_reaches_tang_without_root(node):
    assert node.connects(NODE, "nobody", TANG, FAR_END, RELAYED)


def test_no_other_machine_gets_through_a_node_into_the_tunnel(node):
    assert not node.reaches(INSIDE_HOST, FAR_END, WATCHER, INSIDE)
    assert not node.reaches(INSIDE_HOST, FAR_END, RELAYED, INSIDE)
