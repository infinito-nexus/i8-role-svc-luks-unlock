from luks_unlock import settings as settings_module
from luks_unlock.watcher import outage

WAITING = {"host_key": "ssh-ed25519 AAAAalpha", "mac": "aa:bb:cc:dd:ee:01"}


def report(boot_id, uptime, alpha):
    return {
        "boot_id": boot_id,
        "uptime_seconds": uptime,
        "servers": {"192.168.1.10": alpha, "192.168.1.11": None},
    }


def test_server_never_seen_running_counts_as_single_outage(settings, data):
    found = outage.observe(settings, data, "home", report("b1", 9000, WAITING))
    assert found["alpha"] is False


def test_new_probe_boot_after_a_running_server_is_a_power_cut(settings, data):
    outage.observe(settings, data, "home", report("b1", 9000, None))
    found = outage.observe(settings, data, "home", report("b2", 120, WAITING))
    assert found["alpha"] is True


def test_server_that_moved_to_another_site_had_no_power_cut(raw, data):
    raw["probes"]["office"] = raw["probes"]["home"] | {
        "tunnel_address": "10.77.3.2",
        "relay_address": "192.168.1.3",
        "watcher_public_key": "office-public-key",
    }
    before = settings_module.parse(raw)
    outage.observe(before, data, "home", report("home-1", 9000, None))
    raw["servers"]["alpha"]["site"] = "office"
    after = settings_module.parse(raw)
    found = outage.observe(after, data, "office", report("office-1", 9000, WAITING))
    assert found["alpha"] is False
    outage.observe(after, data, "office", report("office-1", 9000, None))
    found = outage.observe(after, data, "office", report("office-2", 120, WAITING))
    assert found["alpha"] is True


def test_reports_inside_the_boot_grace_do_not_mark_the_server_running(settings, data):
    outage.observe(settings, data, "home", report("b1", 9000, None))
    outage.observe(settings, data, "home", report("b2", 60, None))
    found = outage.observe(settings, data, "home", report("b2", 120, WAITING))
    assert found["alpha"] is True


def test_settled_probe_boot_turns_a_later_wait_into_a_single_outage(settings, data):
    outage.observe(settings, data, "home", report("b1", 9000, None))
    outage.observe(settings, data, "home", report("b2", 900, None))
    found = outage.observe(settings, data, "home", report("b2", 1200, WAITING))
    assert found["alpha"] is False
