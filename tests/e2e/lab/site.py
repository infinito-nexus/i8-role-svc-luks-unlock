import json
import shlex
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

from luks_unlock.deploy import firewall

from tests.e2e.lab import inventory
from tests.e2e.lab.machine import SSH_FAILED, LabError, Machine
from tests.e2e.lab.play import Deploy

GUEST = Path(__file__).parent / "guest"
STATE = "/var/lib/luks-unlock/state.json"
EXPORT = f"/var/lib/luks-unlock/export/{inventory.SERVER}"
WATCHERS = "-u luks-unlock-watcher.service -u luks-unlock-tick.service"
PLAIN = "opens only inside a window"
URLS = {"relay": inventory.RELAY_URL, "direct": inventory.DIRECT_URL}
WAYS = {"relay": "", "direct": "ip netns exec initramfs "}
WAITS = {"kvm": 10, "tcg": 20}
COUNTERS = "nft --json list chain inet luks_unlock input"


@dataclass
class Site:
    machines: dict[str, Machine]
    deploy: Deploy
    accel: str

    @property
    def keyhost(self) -> Machine:
        return self.machines[inventory.KEYHOST]

    @property
    def probe(self) -> Machine:
        return self.machines[inventory.PROBE]

    @property
    def server(self) -> Machine:
        return self.machines[inventory.SERVER]

    def stop(self) -> None:
        for machine in self.machines.values():
            machine.cut()

    def bring_transport_up(self) -> None:
        exported = json.loads(self.keyhost.run(f"cat {EXPORT}.transport.json"))
        words = ["sh", "-c", (GUEST / "transport.sh").read_text(), "transport"]
        script = shlex.join([*words, inventory.TRANSPORT, inventory.TANG])
        self.server.run(script, exported["wireguard"]["config"])

    def recovers(self, way: str) -> bool:
        ask = f"timeout {WAITS[self.accel]} clevis decrypt </root/{way}.jwe"
        done = self.server.attempt(f"{WAYS[way]}{ask}")
        if done.returncode == SSH_FAILED:
            raise LabError(f"The server could not ask: {done.stderr}")
        return done.stdout == PLAIN

    def refused(self) -> int:
        parts = json.loads(self.keyhost.run(COUNTERS))["nftables"]
        rules = [part["rule"]["expr"] for part in parts if "rule" in part]
        counted = [word for rule in rules for word in rule if "counter" in word]
        return sum(word["counter"]["packets"] for word in counted)

    def refuses(self, way: str) -> bool:
        before = self.refused()
        return not self.recovers(way) and self.refused() > before

    def open_paths(self) -> set[str]:
        listing = self.keyhost.run(" ".join(firewall.list_argv()))
        return firewall.listed(listing.encode())

    def state(self) -> dict:
        return json.loads(self.keyhost.run(f"cat {STATE}"))

    def close(self) -> None:
        self.probe.run(f"systemctl stop luks-unlock-relay-{inventory.SERVER}.service")
        script = "PYTHONPATH=/usr/lib/luks-unlock/current python3 -"
        self.keyhost.run(script, (GUEST / "close.py").read_text())
        self.keyhost.run("systemctl reload luks-unlock-firewall.service")

    def mark(self) -> str:
        shown = self.keyhost.run("journalctl --lines=0 --show-cursor")
        return shown.split("-- cursor: ")[1].strip()

    def alarms(self, mark: str) -> list[str]:
        after = shlex.quote(f"--after-cursor={mark}")
        text = self.keyhost.run(f"journalctl --output=cat {after} {WATCHERS}")
        return [row for row in text.splitlines() if row.startswith("luks-unlock-al")]

    def reasons(self, mark: str) -> set[str]:
        return {row.partition(" reason=")[2] for row in self.alarms(mark)}

    def alarm(self, mark: str, reason: str) -> None:
        def look() -> bool:
            return any(reason in row for row in self.alarms(mark))

        self.keyhost.until(look, 60, f"an alarm said {reason!r}")

    def delivered(self, mark: str) -> str:
        after = shlex.quote(f"--after-cursor={mark}")
        return self.keyhost.run(f"journalctl --output=cat {after} -t lab-alarm")

    def seen_running(self) -> None:
        wanted = [inventory.PROBE, self.probe.boot_id()]

        def look() -> bool:
            return self.state()["clear"].get(inventory.SERVER) == wanted

        self.keyhost.until(look, 150, "the settled probe had seen the server running")

    @contextmanager
    def locked(self) -> Iterator[None]:
        self.server.run("touch /etc/lab-locked && sync")
        try:
            yield
        finally:
            self.server.run("rm /etc/lab-locked && systemctl stop lab-waiting && sync")

    def send(self, kind: str, **payload: object) -> None:
        self.server.run(f"/usr/lib/lim/watcher-send {kind}", json.dumps(payload))
