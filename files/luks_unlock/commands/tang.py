import argparse
import json
import time
from functools import partial
from pathlib import Path
from typing import NoReturn

from luks_unlock import runner
from luks_unlock import settings as settings_module
from luks_unlock.deploy import export, keys, wireguard
from luks_unlock.errors import LuksUnlockError
from luks_unlock.watcher import (
    channel,
    daemon,
    dispatch,
    effects,
    events,
    notes,
    state,
)

RULES = "nftables.conf"


def _layout(args: argparse.Namespace) -> keys.Layout:
    return keys.Layout(keys=args.keys, public=args.public, exports=args.exports)


def _lost_now(args: argparse.Namespace) -> tuple[settings_module.Settings, set[str]]:
    loaded = settings_module.load(args.settings)
    with state.locked(args.state) as data:
        return loaded, state.lost(loaded, data)


def _take_without_the_state(
    args: argparse.Namespace, loaded: settings_module.Settings, cause: str
) -> NoReturn:
    marks = state.marked(args.state) | notes.pending(args.state)
    layout, found = _layout(args), state.flagged(loaded) | marks
    keys.kill_switch(layout, found, runner.run)
    _, left = keys.take_exports(layout, found)
    raise LuksUnlockError(" ".join([cause, *keys.advised(left)]))


def init_state(args: argparse.Namespace) -> None:
    layout = _layout(args)
    if not args.state.exists() and (layout.key_owners() or layout.known()):
        _take_without_the_state(
            args,
            settings_module.load(args.settings),
            f"State file {args.state} is gone, and with it every lost mark of a tamper "
            "report, but this host still knows servers. Put the file back from a "
            "backup, and set lost for every server that was reported since. When there "
            "is none, set lost for every server that was ever reported and deploy: "
            "that takes their keys and stops here once more. Then run "
            f"`luks-unlock new-state --state {args.state}` and deploy again.",
        )
    new_state(args)


def new_state(args: argparse.Namespace) -> None:
    created = state.init(args.state)
    notes.prepare(args.state)
    print("created" if created else "kept")


def lost(args: argparse.Namespace) -> None:
    noted = notes.pending(args.state)
    found = state.lost(settings_module.load(args.settings), state.read(args.state))
    print(json.dumps(sorted(found | noted)))


def deploy_keys(args: argparse.Namespace) -> None:
    loaded = settings_module.load(args.settings)
    try:
        notes.recover(args.state, partial(effects.tell, loaded, runner=runner.run))
        _, found = _lost_now(args)
    except state.DamageError as exc:
        _take_without_the_state(args, loaded, str(exc))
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
    content = wireguard.host_peers(loaded, args.public, found).encode()
    kept = args.out.exists() and args.out.read_bytes() == content
    export.write_private(args.out, content)
    print("unchanged" if kept else "changed")


def _exported(
    args: argparse.Namespace,
    paths: export.Paths,
    answers: dict[str, export.Answer],
    gone: list[str],
) -> list[str]:
    problems: list[str] = []
    unbuilt: dict[str, str] = {}
    try:
        with state.locked(args.state) as data:
            loaded = settings_module.load(args.settings)
            found = state.lost(loaded, data)
            removed, left = keys.take_exports(paths.layout, found)
            gone += [str(path) for path in removed]
            missing = export.unasked(paths, set(loaded.servers) - found, answers)
            if missing:
                return missing
            problems += left
            try:
                built = export.build(loaded, found, paths, answers, runner.run)
                changed, failed = export.write(loaded, data, paths, built)
            except export.UnbuiltError as exc:
                changed, failed, unbuilt = [], {}, exc.failed
            problems += failed.values()
            whole = set(loaded.servers) - found - set(failed) - set(unbuilt)
            pending = events.unannounced(data, sorted(whole))
            said = {"changed": changed, "unannounced": pending, "removed": gone}
            print(json.dumps(said))
    except LuksUnlockError as exc:
        causes = [str(exc), *unbuilt.values(), *keys.advised(problems)]
        raise LuksUnlockError(" ".join(causes)) from exc
    if unbuilt or problems:
        causes = [*unbuilt.values(), *keys.advised(problems)]
        raise LuksUnlockError(" ".join(causes))
    return []


def export_configs(args: argparse.Namespace) -> None:
    paths = export.Paths(_layout(args), args.onions, args.tangd)
    answers: dict[str, export.Answer] = {}
    gone: list[str] = []
    while missing := _exported(args, paths, answers, gone):
        answers |= export.ask(paths, missing, runner.run)


def _shown(text: str) -> dict[str, str]:
    try:
        found = json.loads(text)
    except (RecursionError, ValueError):
        found = None
    if not isinstance(found, dict) or None in found.values():
        raise LuksUnlockError(
            f"--shown needs the JSON object `unannounced` of the export, not {text!r}."
        )
    return found


def mark_announced(args: argparse.Namespace) -> None:
    shown = _shown(args.shown)
    with state.locked(args.state) as data:
        events.on_announced(data, shown)


def watcher_onion(args: argparse.Namespace) -> None:
    print(export.onion(args.onions, args.server, "watcher"))


def _close_expired(loaded: settings_module.Settings, path: Path) -> None:
    with state.locked(path) as data:
        now = time.time()
        result = events.tick(loaded, data, now)
        effects.apply(loaded, result, runner.run)
        effects.prune(loaded, effects.wanted(loaded, data, now), runner.run)


def tick(args: argparse.Namespace) -> None:
    begun = time.time()
    loaded = settings_module.load(args.settings)
    effects.restore_rules(loaded, args.settings.with_name(RULES), runner.run)
    try:
        notes.recover(args.state, partial(effects.tell, loaded, runner=runner.run))
        _close_expired(loaded, args.state)
        notes.hold(loaded, runner.run)
    except LuksUnlockError as exc:
        notes.shut(loaded, exc, begun, runner.run)
        notes.ticked()
        raise
    notes.ticked()


def watch(args: argparse.Namespace) -> None:
    loaded = settings_module.load(args.settings)
    ctx = dispatch.Context(
        settings=loaded,
        table=channel.senders(loaded),
        state_path=args.state,
        resolve=daemon.resolve,
        endpoint_of=daemon.endpoint_lookup(loaded, runner.run),
        tell=partial(effects.tell, loaded, runner=runner.run),
        close=partial(effects.close, loaded, runner=runner.run),
    )
    daemon.run(ctx, runner.run)


KEYS = ("settings", "state", "keys", "public", "exports")
COMMANDS = {
    "init-state": (init_state, KEYS),
    "new-state": (new_state, ("state",)),
    "lost": (lost, ("settings", "state")),
    "deploy-keys": (deploy_keys, (*KEYS, "tpm-device")),
    "clear-lost": (clear_lost, (*KEYS, "server")),
    "register-watcher": (register_watcher, (*KEYS, "server", "key")),
    "render-peers": (render_peers, ("settings", "state", "public", "out")),
    "export": (export_configs, (*KEYS, "onions", "tangd")),
    "mark-announced": (mark_announced, ("state", "shown")),
    "watcher-onion": (watcher_onion, ("onions", "server")),
    "tick": (tick, ("settings", "state")),
    "watch": (watch, ("settings", "state")),
}
