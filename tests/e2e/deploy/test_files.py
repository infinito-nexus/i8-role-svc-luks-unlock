from tests.e2e.lab import known
from tests.e2e.lab.site import EXPORT

KEYS = "/var/lib/luks-unlock/keys"
SEARCH = (
    "grep --recursive --no-messages --devices=skip --files-with-matches"
    " --fixed-strings --file=- /etc /root /tmp /usr/local /var"
)


def test_keys_lie_on_the_key_host_only_as_credentials(lab):
    names = lab.keyhost.run(f"find {KEYS} -type f").splitlines()
    others = [name for name in names if not name.endswith(".cred")]
    assert others == [f"{KEYS}/sealed-with"]
    assert len(names) > len(others)


def test_only_the_config_for_the_server_holds_a_key_in_plain(lab):
    keys = "\n".join(known.of_key_host(lab))
    found = lab.keyhost.attempt(SEARCH, keys).stdout.split()
    assert found == [f"{EXPORT}.transport.json"]


def test_exported_transport_config_belongs_to_root_alone(lab):
    shown = lab.keyhost.run(f"stat --format '%U:%G %a' {EXPORT}.transport.json")
    assert shown.strip() == "root:root 600"
