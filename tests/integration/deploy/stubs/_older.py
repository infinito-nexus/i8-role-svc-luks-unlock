import sys

from luks_unlock import cli

if __name__ == "__main__":
    del cli.COMMANDS["watcher-onion"]
    sys.exit(cli.main(sys.argv[1:]))
