from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from luks_unlock import fields
from luks_unlock.errors import LuksUnlockError
from luks_unlock.policy import presence
from luks_unlock.settings import Settings
from luks_unlock.watcher import channel, events, outage, protocol, state


@dataclass(frozen=True)
class Context:
    settings: Settings
    table: dict[channel.Route, channel.Sender]
    state_path: Path
    resolve: Callable[[str], set[str]]
    endpoint_of: Callable[[str], str]


@dataclass(frozen=True)
class Call:
    ctx: Context
    data: dict
    sender: str
    payload: dict
    now: float


DIGEST = "transport_config_sha256"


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
    "tamper": _tamper,
    "failed-update": _failed,
    "confirm": _confirm,
    "presence": _presence,
}


def _refusal(name: str, reason: str, now: float) -> tuple[dict, events.Outcome]:
    alarms = [events.Alarm(name, reason, now)]
    return {"ok": False, "error": reason}, events.outcome(alarms)


def handle(
    ctx: Context, route: channel.Route, line: bytes, now: float
) -> tuple[dict, events.Outcome]:
    origin = f"{route.transport}:{route.source}"
    try:
        kind, payload = protocol.decode(line)
    except LuksUnlockError as exc:
        return _refusal(origin, f"malformed message via {origin}: {exc}", now)
    verdict = channel.authenticate(ctx.table, route, kind)
    if not verdict.accepted or verdict.sender is None:
        return _refusal(origin, verdict.reason, now)
    try:
        with state.locked(ctx.state_path) as data:
            result = HANDLERS[kind](Call(ctx, data, verdict.sender, payload, now))
    except LuksUnlockError as exc:
        return _refusal(verdict.sender, f"{kind} rejected: {exc}", now)
    return {"ok": True}, result
