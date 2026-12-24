import socket
import subprocess
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

from tests.e2e.lab import seed

SSH_FAILED = 255
LOGIN = "root@127.0.0.1"
MEMORY = "1024"
DISK = "8G"
GROUP = "230.0.0.1"
CPUS = {"kvm": "host", "tcg": "max"}
ENGINES = {"kvm": "kvm", "tcg": "tcg,thread=multi,tb-size=256"}
PATIENCE = {"kvm": 1, "tcg": 6}
LOOK_SECONDS = 10
CMDLINE = "root=/dev/mapper/vault ro console=ttyS0 net.ifnames=0"


class LabError(Exception):
    pass


def free_port(kind: socket.SocketKind) -> int:
    probe = socket.socket(type=kind)
    with probe:
        probe.bind(("localhost", 0))
        _, number = probe.getsockname()
    return number


@dataclass
class Machine:
    name: str
    folder: Path
    image: Path
    accel: str
    nics: dict[str, seed.Nic]
    segments: dict[str, int]
    encrypted: bool = False
    port: int = field(default_factory=lambda: free_port(socket.SOCK_STREAM))
    process: subprocess.Popen | None = None

    @property
    def key(self) -> Path:
        return self.folder.parent / "key"

    @property
    def known_hosts(self) -> Path:
        return self.folder / "known_hosts"

    def build(self) -> None:
        self.folder.mkdir()
        seed.write(self.folder, self.name, self.nics, self.key, self.port)
        argv = ["qemu-img", "create", "-q", "-f", "qcow2", "-F", "qcow2"]
        disk = self.folder / "disk.qcow2"
        subprocess.run([*argv, "-b", self.image, disk, DISK], check=True)
        vault = self.folder / "vault.qcow2"
        subprocess.run([*argv[:5], vault, DISK], check=True)

    def _disk(self, name: str, place: int) -> list[str]:
        source = f"file={self.folder / name}.qcow2,format=qcow2,if=none,id={name}"
        device = f"virtio-blk-pci,drive={name},serial={name},bootindex={place}"
        return ["-drive", source, "-device", device]

    def _drives(self) -> list[str]:
        folder = self.folder / "seed"
        config = f"file.driver=vvfat,file.dir={folder},file.label=CIDATA"
        argv = ["-drive", f"{config},if=virtio,read-only=on", *self._disk("vault", 1)]
        if not self.encrypted:
            return [*argv, *self._disk("disk", 0)]
        boot = ["-kernel", str(self.folder / "vmlinuz"), "-append", CMDLINE]
        return [*argv, *boot, "-initrd", str(self.folder / "initrd")]

    def _network(self) -> list[str]:
        forward = f"hostfwd=tcp:127.0.0.1:{self.port}-:{seed.SSH_PORT}"
        argv = []
        for name, nic in self.nics.items():
            back = f"user,id={name},{forward}"
            if name in self.segments:
                cable = f"{GROUP}:{self.segments[name]},localaddr=127.0.0.1"
                back = f"socket,id={name},mcast={cable}"
            card = f"virtio-net-pci,netdev={name},mac={nic.mac}"
            argv += ["-netdev", back, "-device", card]
        return argv

    def start(self) -> None:
        serial = f"file,id=serial,path={self.folder / 'serial.log'},append=on"
        argv = ["qemu-system-x86_64", "-machine", "q35", "-smp", "2"]
        argv += ["-accel", ENGINES[self.accel], "-cpu", CPUS[self.accel]]
        argv += ["-m", MEMORY, "-display", "none", "-device", "virtio-rng-pci"]
        argv += ["-chardev", serial, "-serial", "chardev:serial"]
        argv += [*self._drives(), *self._network()]
        with (self.folder / "qemu.log").open("a") as log:
            self.process = subprocess.Popen(
                argv, stdout=log, stderr=log, start_new_session=True
            )

    def cut(self) -> None:
        if self.process is not None:
            self.process.kill()
            self.process.wait()
            self.process = None

    def options(self) -> list[str]:
        options = [f"UserKnownHostsFile={self.known_hosts}", "BatchMode=yes"]
        options += ["StrictHostKeyChecking=yes", "ConnectTimeout=5", "LogLevel=ERROR"]
        options += ["ServerAliveInterval=5", "ServerAliveCountMax=6"]
        pairs = [word for option in options for word in ("-o", option)]
        return ["-i", str(self.key), *pairs]

    def copy(self, source: str, target: str) -> None:
        argv = ["scp", "-r", "-q", "-P", str(self.port), *self.options()]
        subprocess.run([*argv, source, target], check=True)

    def attempt(self, script: str, stdin: str = "") -> subprocess.CompletedProcess:
        argv = ["ssh", "-p", str(self.port), *self.options(), LOGIN, script]
        return subprocess.run(
            argv, input=stdin, capture_output=True, text=True, check=False
        )

    def run(self, script: str, stdin: str = "") -> str:
        done = self.attempt(script, stdin)
        if done.returncode != 0:
            raise LabError(
                f"{self.name}: {script!r} ended with {done.returncode}: {done.stderr}"
            )
        return done.stdout

    def until(self, check: Callable[[], bool], seconds: int, what: str) -> None:
        deadline = time.monotonic() + seconds * PATIENCE[self.accel]
        while time.monotonic() < deadline:
            if check():
                return
            time.sleep(1)
        raise LabError(f"{self.name}: waited too long until {what}")

    def _booted(self) -> bool:
        if self.process is None or self.process.poll() is not None:
            log = (self.folder / "qemu.log").read_text()
            raise LabError(f"{self.name}: QEMU ended: {log}")
        limit = LOOK_SECONDS * PATIENCE[self.accel]
        ask = "cloud-init status --wait && systemctl is-system-running --wait"
        state = self.attempt(f"timeout {limit} sh -c '{ask}'").stdout.split()
        return bool(state) and state[-1] in ("running", "degraded")

    def wait(self) -> None:
        self.until(self._booted, 120, "it had booted")

    def serial(self) -> str:
        return (self.folder / "serial.log").read_text(errors="replace")

    def boot_id(self) -> str:
        return self.run("cat /proc/sys/kernel/random/boot_id").strip()
