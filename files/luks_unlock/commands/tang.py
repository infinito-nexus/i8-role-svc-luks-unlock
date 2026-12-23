import argparse
import json
import time
from pathlib import Path

from luks_unlock import runner
from luks_unlock import settings as settings_module
from luks_unlock.deploy import export, keys, wireguard
from luks_unlock.errors import LuksUnlockError
from luks_unlock.watcher import channel, daemon, dispatch, effects, events, state

RULES = "nftables.conf"


def _layout(args: argparse.Namespace) -> keys.Layout:
    return keys.Layout(keys=args.keys, public=args.public)


def _lost_now(args: argparse.Namespace) -> tuple[settings_module.Settings, set[str]]:
    loaded = settings_module.load(args.settings)
    with state.locked(args.state) as data:
        return loaded, state.lost(loaded, data)


def init_state(args: argparse.Namespace) -> None:
    print("created" if state.init(args.state) else "kept")


def lost(args: argparse.Namespace) -> None:
    _, found = _lost_now(args)
    print(json.dumps(sorted(found)))


def deploy_keys(args: argparse.Namespace) -> None:
    loaded, found = _lost_now(args)
    removed = keys.deploy(_layout(args), loaded, found, args.tpm_device, runner.run)
    print(json.dumps({"lost": sorted(found), "removed": [str(p) for p in removed]}))


def clear_lost(args: argparse.Namespace) -> None:
    loaded = settings_module.load(args.settings)
    with state.locked(args.state) as data:
        state.clear_lost(loaded, data, args.server)
        keys.check_taken(_layout(args), args.server)
    print(f"Lost mark of {args.server} cleared; the next deploy exports new keys.")


def register_watcher(args: argparse.Namespace) -> None:
    loaded = settings_module.load(args.settings)
    changed = keys.register_watcher(_layout(args), loaded, args.server, args.key)
    print("changed" if changed else "unchanged")


def render_peers(args: argparse.Namespace) -> None:
    loaded, found = _lost_now(args)
    text = wireguard.host_peers(loaded, args.public, found)
    export.write_private(args.out, text.encode())


def export_configs(args: argparse.Namespace) -> None:
    loaded = settings_module.load(args.settings)
    paths = export.Paths(_layout(args), args.out, args.onions, args.tangd)
    with state.locked(args.state) as data:
        found = state.lost(loaded, data)
        changed = export.run(loaded, data, found, paths, runner.run)
    print(json.dumps({"changed": changed}))


def watcher_onion(args: argparse.Namespace) -> None:
    print(export.onion(args.onions, args.server, "watcher"))


def _close_expired(loaded: settings_module.Settings, path: Path) -> None:
    with state.locked(path) as data:
        now = time.time()
        result = events.tick(loaded, data, now)
        effects.apply(loaded, result, runner.run)
        effects.prune(loaded, effects.wanted(loaded, data, now), runner.run)


def tick(args: argparse.Namespace) -> None:
    loaded = settings_module.load(args.settings)
    effects.restore_rules(loaded, args.settings.with_name(RULES), runner.run)
    try:
        _close_expired(loaded, args.state)
    except LuksUnlockError as exc:
        effects.prune(loaded, set(), runner.run)
        effects.host_alarm(loaded, f"every window closed: {exc}", runner.run)
        raise


def watch(args: argparse.Namespace) -> None:
    loaded = settings_module.load(args.settings)
    ctx = dispatch.Context(
        settings=loaded,
        table=channel.senders(loaded),
        state_path=args.state,
        resolve=daemon.resolve,
        endpoint_of=daemon.endpoint_lookup(loaded, runner.run),
    )
    daemon.run(ctx, runner.run)


KEYS = ("settings", "state", "keys", "public")
COMMANDS = {
    "init-state": (init_state, ("state",)),
    "lost": (lost, ("settings", "state")),
    "deploy-keys": (deploy_keys, (*KEYS, "tpm-device")),
    "clear-lost": (clear_lost, (*KEYS, "server")),
    "register-watcher": (register_watcher, (*KEYS, "server", "key")),
    "render-peers": (render_peers, ("settings", "state", "public", "out")),
    "export": (export_configs, (*KEYS, "out", "onions", "tangd")),
    "watcher-onion": (watcher_onion, ("onions", "server")),
    "tick": (tick, ("settings", "state")),
    "watch": (watch, ("settings", "state")),
}
