import argparse
import sys
from pathlib import Path

from luks_unlock.commands import node, tang
from luks_unlock.errors import LuksUnlockError
from luks_unlock.watcher import channel

TEXT_OPTIONS = {"server", "key", "transport", "onion", "lister", "tangd", "shown"}
COMMANDS = {**tang.COMMANDS, **node.COMMANDS}


def parser() -> argparse.ArgumentParser:
    root = argparse.ArgumentParser(prog="luks-unlock")
    commands = root.add_subparsers(dest="command", required=True)
    for name, (handler, options) in COMMANDS.items():
        sub = commands.add_parser(name)
        sub.set_defaults(handler=handler)
        for option in options:
            kind = str if option in TEXT_OPTIONS else Path
            sub.add_argument(f"--{option}", required=True, type=kind)
    send = commands.add_parser("send")
    send.set_defaults(handler=node.send)
    send.add_argument("kind", choices=channel.SERVER_KINDS)
    send.add_argument("--target", required=True, type=Path)
    return root


def main(argv: list[str]) -> int:
    args = parser().parse_args(argv)
    try:
        args.handler(args)
    except (LuksUnlockError, ValueError) as exc:
        print(f"luks-unlock: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
