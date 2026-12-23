from luks_unlock import fields
from luks_unlock.settings import Settings


def observe(
    settings: Settings, data: dict, probe: str, payload: dict
) -> dict[str, bool]:
    boot_id = fields.text(payload, "boot_id", "payload")
    uptime = fields.integer(payload, "uptime_seconds", "payload")
    settled = uptime >= settings.probes[probe].boot_grace_minutes * 60
    observed = fields.mapping(fields.require(payload, "servers", "payload"), "servers")
    clear, boot = data["clear"], [probe, boot_id]
    was_down: dict[str, bool] = {}
    for server in settings.servers.values():
        if server.site != probe or server.lan_address not in observed:
            continue
        if observed[server.lan_address] is not None:
            last = {server.name: boot, **clear}[server.name]
            was_down[server.name] = last[0] == probe and last != boot
            continue
        was_down[server.name] = False
        if settled:
            clear[server.name] = boot
    return was_down
