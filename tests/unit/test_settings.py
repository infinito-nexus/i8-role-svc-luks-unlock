import pytest
from luks_unlock import settings as settings_module
from luks_unlock.errors import LuksUnlockError


@pytest.mark.parametrize(
    ("path", "key"),
    [
        (("tang",), "services.luks-unlock.tang"),
        (("tang", "tpm2"), "services.luks-unlock.tang.tpm2"),
        (
            ("tang", "watcher_max_pending"),
            "services.luks-unlock.tang.watcher_max_pending",
        ),
        (("alarm_target",), "services.luks-unlock.alarm_target"),
        (("servers", "alpha", "mac"), "services.luks-unlock.servers.alpha.mac"),
        (
            ("servers", "alpha", "dropbear_host_key"),
            "services.luks-unlock.servers.alpha.dropbear_host_key",
        ),
        (("servers", "alpha", "lost"), "services.luks-unlock.servers.alpha.lost"),
        (
            ("servers", "alpha", "wireguard", "watcher_address"),
            "services.luks-unlock.servers.alpha.wireguard.watcher_address",
        ),
        (("probes", "home", "endpoint"), "services.luks-unlock.probes.home.endpoint"),
        (
            ("probes", "home", "watcher_public_key"),
            "services.luks-unlock.probes.home.watcher_public_key",
        ),
    ],
)
def test_missing_setting_fails_naming_the_key(raw, path, key):
    parent = raw
    for part in path[:-1]:
        parent = parent[part]
    del parent[path[-1]]
    with pytest.raises(LuksUnlockError, match=key.replace(".", r"\.")):
        settings_module.parse(raw)


@pytest.mark.parametrize("field", ["window_minutes", "grace_minutes"])
def test_retry_not_shorter_than_window_and_grace_is_refused(raw, field):
    raw["servers"]["alpha"][field] = 1
    raw["servers"]["alpha"]["retry_seconds"] = 60
    with pytest.raises(LuksUnlockError) as caught:
        settings_module.parse(raw)
    message = str(caught.value)
    assert "alpha" in message
    assert "retry_seconds 60" in message


def test_site_must_name_a_probe(raw):
    raw["servers"]["alpha"]["site"] = "elsewhere"
    with pytest.raises(LuksUnlockError, match="elsewhere"):
        settings_module.parse(raw)


@pytest.mark.parametrize("port", [7400, 7501])
def test_tang_port_that_is_already_taken_is_refused(raw, port):
    raw["servers"]["beta"]["tang_port"] = port
    with pytest.raises(LuksUnlockError, match=f"beta and .* share port {port}"):
        settings_module.parse(raw)


def test_watcher_with_one_place_for_every_sender_is_refused(raw):
    raw["tang"]["watcher_max_pending"] = 1
    with pytest.raises(LuksUnlockError, match="watcher_max_pending"):
        settings_module.parse(raw)


@pytest.mark.parametrize("name", ["alpha", "home"])
def test_key_host_that_is_also_a_server_or_a_probe_is_refused(raw, name):
    raw["tang"]["host"] = name
    with pytest.raises(LuksUnlockError, match=f"{name} is listed twice"):
        settings_module.parse(raw)


def test_server_that_is_also_a_probe_is_refused(raw):
    raw["servers"]["home"] = raw["servers"].pop("alpha")
    with pytest.raises(LuksUnlockError, match="home is listed twice"):
        settings_module.parse(raw)


@pytest.mark.parametrize(
    "line",
    [
        "ssh-ed25519 AAAAalpha",
        "192.168.1.10 ssh-ed25519 AAAAalpha",
        "|1|c2FsdA==|aGFzaA== ssh-ed25519 AAAAalpha root@alpha",
    ],
)
def test_host_key_is_read_from_any_usual_line(raw, line):
    raw["servers"]["alpha"]["dropbear_host_key"] = line
    server = settings_module.parse(raw).servers["alpha"]
    assert server.dropbear_host_key == "ssh-ed25519 AAAAalpha"


@pytest.mark.parametrize(
    "line",
    [
        "AAAAalpha",
        "256 SHA256:abcdef root@alpha (ED25519)",
        "ssh-ed25519",
        "ssh-ed25519 /etc/dropbear/key",
        "ssh-unknown AAAAalpha",
    ],
)
def test_host_key_the_probe_cannot_ask_for_is_refused(raw, line):
    raw["servers"]["alpha"]["dropbear_host_key"] = line
    with pytest.raises(LuksUnlockError, match=r"alpha\.dropbear_host_key"):
        settings_module.parse(raw)


def test_alarm_target_must_leave_room_for_the_alarm(raw):
    room = settings_module.UNIT_NAME_BYTES - settings_module.ALARM_INSTANCE_MIN_BYTES
    longest = "a" * (room - len("@.service")) + "@"
    raw["alarm_target"] = longest
    assert settings_module.parse(raw).alarm_target == longest
    raw["alarm_target"] = "a" + longest
    with pytest.raises(LuksUnlockError, match="alarm_target"):
        settings_module.parse(raw)


def test_complete_inventory_parses(settings):
    assert settings.servers["alpha"].mac == "aa:bb:cc:dd:ee:01"
