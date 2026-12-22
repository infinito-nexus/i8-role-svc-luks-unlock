from luks_unlock.policy import presence

PINNED = "ssh-ed25519 AAAAalpha root@alpha"
MAC = "aa:bb:cc:dd:ee:01"
PRESENT = presence.Presence(waiting=True, present=True)
DECOY = presence.Presence(waiting=True, present=False)
ABSENT = presence.Presence(waiting=False, present=False)


def test_pinned_host_key_and_mac_count_as_present():
    seen = {
        "host_key": "192.168.1.10 ssh-ed25519 AAAAalpha",
        "mac": "AA:BB:CC:DD:EE:01",
    }
    assert presence.check(PINNED, MAC, seen) == PRESENT


def test_wrong_host_key_counts_as_absent_but_waiting():
    seen = {"host_key": "ssh-ed25519 AAAAdecoy", "mac": MAC}
    assert presence.check(PINNED, MAC, seen) == DECOY


def test_wrong_mac_counts_as_absent_but_waiting():
    seen = {"host_key": "ssh-ed25519 AAAAalpha", "mac": "aa:bb:cc:dd:ee:99"}
    assert presence.check(PINNED, MAC, seen) == DECOY


def test_nothing_answering_is_not_waiting():
    assert presence.check(PINNED, MAC, None) == ABSENT


def test_literal_site_endpoint_compares_without_resolving():
    def resolve(name):
        raise AssertionError(name)

    assert presence.endpoint("203.0.113.5", "203.0.113.5", resolve).match


def test_ddns_site_endpoint_is_resolved_at_check_time():
    names = {"home.example.org": {"198.51.100.7"}}
    check = presence.endpoint("home.example.org", "203.0.113.5", names.__getitem__)
    assert not check.match
    assert check.expected == ("198.51.100.7",)
    assert presence.endpoint(
        "home.example.org", "198.51.100.7", names.__getitem__
    ).match
