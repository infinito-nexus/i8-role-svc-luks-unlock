from tests.e2e.lab import seed

KEYHOST, PROBE, SERVER = "keyhost", "probe", "server"
WAN = {KEYHOST: "192.0.2.1", PROBE: "192.0.2.2", SERVER: "192.0.2.3"}
LAN = {PROBE: "198.51.100.2", SERVER: "198.51.100.3"}
AWAY = "192.0.2.66"
SEGMENTS = ("wan0", "lan0")
TANG, TRANSPORT = "10.77.0.1", "10.77.1.10"
WATCHER, TUNNEL = "10.77.2.10", "10.77.3.1"
TANG_PORT, WATCHER_PORT, WIREGUARD_PORT = 7501, 7400, 51871
RELAY_PATH = f"{{ {TUNNEL} . {TANG_PORT} }}"
DIRECT_PATH = f"{{ {TRANSPORT} . {TANG_PORT} }}"
RELAY_URL = f"http://{LAN[PROBE]}:{TANG_PORT}"
DIRECT_URL = f"http://{TANG}:{TANG_PORT}"
BOOT_GRACE = {"kvm": 1, "tcg": 4}


def nics(name: str) -> dict[str, seed.Nic]:
    number = [KEYHOST, PROBE, SERVER].index(name) + 1
    cards = {
        "mgmt0": seed.Nic(f"52:54:00:00:00:0{number}", None),
        "wan0": seed.Nic(f"52:54:00:00:01:0{number}", f"{WAN[name]}/24"),
    }
    if name in LAN:
        cards["lan0"] = seed.Nic(f"52:54:00:00:02:0{number}", f"{LAN[name]}/24")
    return cards


def raw(host_key: str, accel: str) -> dict:
    return {
        "tang": {
            "host": KEYHOST,
            "tpm2": False,
            "address": TANG,
            "watcher_port": WATCHER_PORT,
            "watcher_max_pending": 4,
            "wireguard_port": WIREGUARD_PORT,
            "endpoint": f"{WAN[KEYHOST]}:{WIREGUARD_PORT}",
        },
        "alarm_target": "lab-alarm@",
        "servers": {
            SERVER: {
                "lost": False,
                "transport": "wireguard",
                "site": PROBE,
                "lan_address": LAN[SERVER],
                "mac": nics(SERVER)["lan0"].mac,
                "dropbear_host_key": host_key,
                "tang_port": TANG_PORT,
                "window_minutes": 30,
                "grace_minutes": 30,
                "retry_seconds": 20,
                "daily_limit": 9,
                "wireguard": {
                    "transport_address": TRANSPORT,
                    "watcher_address": WATCHER,
                },
            },
        },
        "probes": {
            PROBE: {
                "endpoint": WAN[PROBE],
                "tunnel_address": TUNNEL,
                "relay_address": LAN[PROBE],
                "watcher_public_key": "deploy the probe first",
                "boot_grace_minutes": BOOT_GRACE[accel],
            },
        },
    }
