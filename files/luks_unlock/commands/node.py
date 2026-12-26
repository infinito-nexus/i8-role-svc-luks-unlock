import argparse
import json
import sys
from pathlib import Path

from luks_unlock import runner
from luks_unlock.errors import LuksUnlockError
from luks_unlock.node import initramfs, probe, watcher_key
from luks_unlock.watcher import protocol

BOOT_ID = Path("/proc/sys/kernel/random/boot_id")
UPTIME = Path("/proc/uptime")
LISTERS = {"lsinitramfs": ["lsinitramfs"], "lsinitcpio": ["lsinitcpio", "--list"]}


def send(args: argparse.Namespace) -> None:
    payload = json.loads(sys.stdin.buffer.read())
    protocol.send(protocol.load_target(args.target), args.kind, payload)


def probe_report(args: argparse.Namespace) -> None:
    servers = probe.load_config(args.config)
    payload = probe.report(runner.look, servers, BOOT_ID, UPTIME)
    protocol.send(protocol.load_target(args.target), "presence", payload)


def ensure_watcher_key(args: argparse.Namespace) -> None:
    print(watcher_key.ensure(args.dir, args.transport, runner.run))


def rotate_watcher_key(args: argparse.Namespace) -> None:
    print(watcher_key.rotate(args.dir, args.transport, runner.run))


def watcher_auth(args: argparse.Namespace) -> None:
    written = watcher_key.tor_auth(args.dir, args.onion, args.out)
    print("changed" if written else "unchanged")


def check_initramfs(args: argparse.Namespace) -> None:
    if args.lister not in LISTERS:
        raise LuksUnlockError(f"--lister must be one of {sorted(LISTERS)}.")

    def list_image(image: Path) -> str:
        return runner.run([*LISTERS[args.lister], str(image.resolve())], b"").decode()

    initramfs.check(args.image, args.dir, list_image)
    print(f"{args.image} holds no watcher key.")


COMMANDS = {
    "probe-report": (probe_report, ("config", "target")),
    "watcher-key": (ensure_watcher_key, ("dir", "transport")),
    "rotate-watcher-key": (rotate_watcher_key, ("dir", "transport")),
    "watcher-auth": (watcher_auth, ("dir", "onion", "out")),
    "check-initramfs": (check_initramfs, ("dir", "image", "lister")),
}
