from pathlib import Path

from tests.integration.render import Role

FAKE_ONION = "a" * 56 + ".onion"
RULESET = "{{ LUKS_UNLOCK_SETTINGS_RAW | luks_unlock_rules }}"
CREDENTIAL = "/var/lib/luks-unlock/keys/tang/alpha/thumbprint.jwk.cred"
KEY_HOST_UNITS = (
    "firewall.service",
    "watcher.socket",
    "watcher.service",
    "tick.service",
    "tick.timer",
)


def programs(root: Path) -> dict:
    paths = {
        "LUKS_UNLOCK_CLI": root / "luks-unlock",
        "LUKS_UNLOCK_PORT_FREE": root / "port-free.sh",
        "LUKS_UNLOCK_WG_UP": root / "wg-up.sh",
        "LUKS_UNLOCK_ANNOUNCE": root / "announce-reboot.sh",
    }
    for path in paths.values():
        path.write_text("#!/bin/sh\n")
        path.chmod(0o755)
    return {name: str(path) for name, path in paths.items()}


def _node_wireguard(role, address):
    return role.render(
        "wg.service.j2",
        wg_credential="",
        wg_key="/etc/luks-unlock/watcher/wireguard.key",
        wg_address=address,
        wg_listen_port=0,
    )


def key_host(raw, **overrides) -> dict[str, str]:
    role = Role(raw, raw["tang"]["host"], **overrides)
    files = {
        "nftables.conf": role.render(
            "tang/nftables.conf.j2", ruleset=role.evaluate(RULESET)
        ),
        "torrc": role.render("tang/torrc.j2"),
        "luks-unlock-wg.service": role.render(
            "wg.service.j2",
            wg_credential="/var/lib/luks-unlock/keys/wireguard/private.key.cred",
            wg_key="%d/private.key",
            wg_address="10.77.0.1",
            wg_listen_port=51871,
        ),
        "luks-unlock-tor.service": role.render(
            "tor.service.j2", tor_name="onion services", tor_config="/etc/torrc"
        ),
    }
    for unit in KEY_HOST_UNITS:
        files[f"luks-unlock-{unit}"] = role.render(f"tang/{unit}.j2")
    for name, server in role.evaluate("{{ luks_unlock_settings.servers }}").items():
        files[f"luks-unlock-tang-{name}.socket"] = role.render(
            "tang/tang.socket.j2", server=server
        )
        files[f"luks-unlock-tang-{name}@.service"] = role.render(
            "tang/tang.service.j2", server=server, credentials=[CREDENTIAL]
        )
    return files


def probe(raw, **overrides) -> dict[str, str]:
    role = Role(raw, "home", **overrides)
    settings = role.evaluate("{{ luks_unlock_settings }}")
    files = {
        "luks-unlock-wg.service": _node_wireguard(role, "10.77.3.1"),
        "nftables.conf": role.render("node/nftables.conf.j2"),
        "probe.json": role.render("node/probe.json.j2"),
        "wg-peers.conf": role.render(
            "node/tang-peer.conf.j2", luks_unlock_tang_public="PUBLIC="
        ),
    }
    for unit in ("report.service", "report.timer"):
        files[f"luks-unlock-probe-{unit}"] = role.render(f"node/probe/{unit}.j2")
    for kind in ("socket", "service"):
        files[f"luks-unlock-relay-alpha.{kind}"] = role.render(
            f"node/relay.{kind}.j2",
            server=settings["servers"]["alpha"],
            probe=settings["probes"]["home"],
        )
    return files


def server(raw, **overrides) -> dict[str, str]:
    role = Role(raw, "beta", **overrides)
    target = {"transport": "tor", "host": FAKE_ONION, "port": "7400"}
    return {
        "luks-unlock-announce.service": role.render("node/announce.service.j2"),
        "luks-unlock-wg.service": _node_wireguard(role, "10.77.2.10"),
        "luks-unlock-tor.service": role.render(
            "tor.service.j2", tor_name="watcher client", tor_config="/etc/torrc"
        ),
        "torrc": role.render("node/torrc-client.j2"),
        "watcher-target.json": role.render(
            "node/watcher-target.json.j2", luks_unlock_target=target
        ),
    }
