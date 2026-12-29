import subprocess
import sys
from contextlib import ExitStack
from pathlib import Path

from luks_unlock.runner import run

PEER_SCRIPT = str(Path(__file__).with_name("peer.py"))
KEY_HOST = "luks-key-host"
PEERS = "luks-peers"
INSIDE = "luks-inside"
TANG = "10.77.0.1"
INSIDE_HOST = "192.168.50.9"
KEY_HOST_INSIDE = "192.168.50.1"
INSIDE_PORT = 8080
PEER_ADDRESSES = ("10.77.1.10", "10.77.1.11", "10.77.2.10", "10.77.3.1")
KEY_HOST_PORTS = ("22", "7400", "7501", "7502")
PEER_PORTS = ("7400", "7501")
TOR_USER = "nobody"

LINKS = (
    f"link add wg-luks netns {KEY_HOST} type veth peer name wg-luks netns {PEERS}",
    f"link add inside netns {KEY_HOST} type veth peer name inside netns {INSIDE}",
    f"-n {KEY_HOST} address add {TANG}/32 dev wg-luks",
    f"-n {KEY_HOST} address add {KEY_HOST_INSIDE}/24 dev inside",
    f"-n {INSIDE} address add {INSIDE_HOST}/24 dev inside",
    *(f"-n {PEERS} address add {address}/32 dev wg-luks" for address in PEER_ADDRESSES),
    *(f"-n {name} link set lo up" for name in (KEY_HOST, PEERS, INSIDE)),
    *(f"-n {name} link set wg-luks up" for name in (KEY_HOST, PEERS)),
    *(f"-n {name} link set inside up" for name in (KEY_HOST, INSIDE)),
    *(f"-n {KEY_HOST} route add {addr}/32 dev wg-luks" for addr in PEER_ADDRESSES),
    f"-n {PEERS} route add {TANG}/32 dev wg-luks",
    f"-n {PEERS} route add 192.168.50.0/24 via {TANG} dev wg-luks onlink",
    f"-n {INSIDE} route add default via {KEY_HOST_INSIDE}",
)


def _ip(line):
    subprocess.run(["ip", *line.split()], check=True)


def _inside(name, argv):
    return ["ip", "netns", "exec", name, *argv]


class Lab:
    def __init__(self, stack: ExitStack):
        for name in (KEY_HOST, PEERS, INSIDE):
            _ip(f"netns add {name}")
            stack.callback(_ip, f"netns delete {name}")
        for line in LINKS:
            _ip(line)
        forward = ["sysctl", "-qw", "net.ipv4.ip_forward=1"]
        subprocess.run(_inside(KEY_HOST, forward), check=True)
        self._listen(stack, KEY_HOST, KEY_HOST_PORTS)
        self._listen(stack, PEERS, PEER_PORTS)
        self._listen(stack, INSIDE, (str(INSIDE_PORT),))

    def _listen(self, stack, name, ports):
        argv = _inside(name, [sys.executable, PEER_SCRIPT, "listen", *ports])
        server = subprocess.Popen(argv, stdout=subprocess.PIPE)
        stack.callback(server.wait)
        stack.callback(server.kill)
        assert server.stdout.readline()

    def run(self, argv, stdin):
        return run(_inside(KEY_HOST, argv), stdin)

    def reaches(self, source, target, port, name=PEERS):
        return self.connects(name, "root", source, target, port)

    def connects(self, name, user, *way):
        script = [sys.executable, PEER_SCRIPT, "connect", user, *map(str, way)]
        done = subprocess.run(_inside(name, script), check=False)
        return done.returncode == 0
