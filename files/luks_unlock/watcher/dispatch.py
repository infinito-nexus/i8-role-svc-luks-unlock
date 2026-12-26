import sys
from collections.abc import Callable
from dataclasses import dataclass
from functools import partial
from pathlib import Path

from luks_unlock import fields
from luks_unlock.errors import LuksUnlockError
from luks_unlock.policy import presence
from luks_unlock.settings import Settings
from luks_unlock.watcher import channel, events, notes, outage, protocol, state


@dataclass(frozen=True)
class Context:
    settings: Settings
    table: dict[channel.Route, channel.Sender]
    state_path: Path
    resolve: Callable[[str], set[str]]
    endpoint_of: Callable[[str], str]
    tell: Callable[[list[events.Alarm]], None]
    close: Callable[[list[tuple[str, str]]], None]


@dataclass(frozen=True)
class Call:
    ctx: Context
    data: dict
    sender: str
    payload: dict
    now: float


DIGEST = "transport_config_sha256"
TAMPER = "tamper"


def _digest_anomaly(call: Call) -> list[events.Alarm]:
    if DIGEST in call.payload and call.payload[DIGEST] is None:
        reason = "report without transport config digest: the digest file is missing"
        return [events.Alarm(call.sender, reason, call.now)]
    return []


def _reboot(call: Call) -> events.Outcome:
    return events.on_reboot(call.ctx.settings, call.data, call.sender, call.now)


def _tamper(call: Call) -> events.Outcome:
    result = events.on_tamper(call.data, call.sender, call.now)
    return events.merge([result, events.outcome(_digest_anomaly(call))])


def _failed(call: Call) -> events.Outcome:
    fields.sequence(call.payload, "paths", "payload")
    result = events.on_failed_update(call.sender, call.payload, call.now)
    return events.merge([result, events.outcome(_digest_anomaly(call))])


def _confirm(call: Call) -> events.Outcome:
    if DIGEST not in call.payload:
        return events.outcome([])
    sha256 = fields.text(call.payload, DIGEST, "payload")
    return events.on_confirm(call.data, call.sender, sha256, call.now)


def _presence(call: Call) -> events.Outcome:
    ctx = call.ctx
    servers = fields.require(call.payload, "servers", "payload")
    report = {
        "probe": call.sender,
        "servers": fields.mapping(servers, "payload.servers"),
        "probe_was_down": outage.observe(
            ctx.settings, call.data, call.sender, call.payload
        ),
    }
    endpoint = presence.endpoint(
        ctx.settings.probes[call.sender].endpoint,
        ctx.endpoint_of(call.sender),
        ctx.resolve,
    )
    return events.on_presence(ctx.settings, call.data, report, endpoint, call.now)


HANDLERS: dict[str, Callable[[Call], events.Outcome]] = {
    "reboot": _reboot,
    TAMPER: _tamper,
    "failed-update": _failed,
    "confirm": _confirm,
    "presence": _presence,
}


def _refusal(
    ctx: Context, name: str, reason: str, now: float
) -> tuple[dict, events.Outcome]:
    result = events.outcome([events.Alarm(name, reason, now)])
    ctx.tell(result.alarms)
    return {"ok": False, "error": reason}, result


def _close(ctx: Context, results: list[events.Outcome]) -> None:
    for result in results:
        ctx.close(result.closed)


def _announce(ctx: Context, results: list[events.Outcome]) -> None:
    _close(ctx, results)
    for result in results:
        ctx.tell(result.alarms)


def _event(
    ctx: Context, kind: str, sender: str, payload: dict, now: float
) -> events.Outcome:
    notes.recover(ctx.state_path, ctx.tell)
    lost = kind == TAMPER
    if lost:
        notes.tampered(ctx.state_path, sender)
    results: list[events.Outcome] = []
    act = partial(_close if lost else _announce, ctx, results)
    with state.locked_until(ctx.state_path, act) as data:
        results.append(HANDLERS[kind](Call(ctx, data, sender, payload, now)))
    if lost:
        ctx.tell(results[0].alarms)
        notes.settled(ctx.state_path, sender)
    return results[0]


def handle(
    ctx: Context, route: channel.Route, line: bytes, now: float
) -> tuple[dict, events.Outcome]:
    origin = f"{route.transport}:{route.source}"
    try:
        kind, payload = protocol.decode(line)
    except LuksUnlockError as exc:
        return _refusal(ctx, origin, f"malformed message via {origin}: {exc}", now)
    verdict = channel.authenticate(ctx.table, route, kind)
    if not verdict.accepted or verdict.sender is None:
        return _refusal(ctx, origin, verdict.reason, now)
    try:
        result = _event(ctx, kind, verdict.sender, payload, now)
    except state.DamageError as exc:
        if kind == TAMPER:
            notes.tampered(ctx.state_path, verdict.sender)
            reason = f"tamper report, lost mark pending: {exc}"
            _refusal(ctx, verdict.sender, reason, now)
        elif kind not in channel.PROBE_KINDS:
            _refusal(ctx, verdict.sender, f"{kind} rejected: {exc}", now)
        raise
    except LuksUnlockError as exc:
        return _refusal(ctx, verdict.sender, f"{kind} rejected: {exc}", now)
    if kind in channel.SERVER_KINDS and not result.alarms:
        print(f"luks-unlock-accepted: {verdict.reason}", file=sys.stderr, flush=True)
    return {"ok": True}, result
