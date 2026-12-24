import json
import subprocess
from dataclasses import dataclass
from pathlib import Path

SSH_PORT = 2222
SSHD = f"Port {SSH_PORT}\n"
ALARM_UNIT = """[Unit]
Description=Alarm of the lab

[Service]
Type=oneshot
ExecStart=/usr/bin/logger --tag lab-alarm -- %I
"""
QUIET = ("apt-daily.timer", "apt-daily-upgrade.timer", "unattended-upgrades.service")


@dataclass(frozen=True)
class Nic:
    mac: str
    address: str | None


def _keypair(path: Path) -> tuple[str, str]:
    argv = ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "lab", "-f", path]
    subprocess.run(argv, check=True)
    return path.read_text(), path.with_suffix(".pub").read_text()


def login(path: Path) -> None:
    _keypair(path)


def _network(nics: dict[str, Nic]) -> dict:
    ethernets = {}
    for name, nic in nics.items():
        card = {"match": {"macaddress": nic.mac}, "set-name": name}
        card |= {"addresses": [nic.address]} if nic.address else {"dhcp4": True}
        ethernets[name] = card
    return {"version": 2, "ethernets": ethernets}


def _user(private: str, public: str, login_key: str) -> dict:
    return {
        "disable_root": False,
        "ssh_authorized_keys": [login_key],
        "ssh_keys": {"ed25519_private": private, "ed25519_public": public},
        "bootcmd": [["systemctl", "mask", "--now", *QUIET]],
        "package_update": True,
        "write_files": [
            {"path": "/etc/ssh/sshd_config.d/lab.conf", "content": SSHD},
            {
                "path": "/etc/systemd/system/lab-alarm@.service",
                "content": ALARM_UNIT,
            },
        ],
    }


def write(
    folder: Path, name: str, nics: dict[str, Nic], login_key: Path, port: int
) -> None:
    private, public = _keypair(folder / "host_key")
    (folder / "known_hosts").write_text(f"[127.0.0.1]:{port} {public}")
    seed = folder / "seed"
    seed.mkdir()
    user = _user(private, public, login_key.with_suffix(".pub").read_text())
    meta = {"instance-id": name, "local-hostname": name}
    (seed / "user-data").write_text(f"#cloud-config\n{json.dumps(user)}\n")
    (seed / "meta-data").write_text(json.dumps(meta))
    (seed / "network-config").write_text(json.dumps(_network(nics)))
